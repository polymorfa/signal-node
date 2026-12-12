// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Polymorfa (Softium Sarl)

#![allow(dead_code)]

/// Build a generated protobuf message, whose structs are `#[non_exhaustive]`
/// and cannot be written as struct literals outside their crate: start from
/// `Default` and set the listed fields.
#[allow(unused_macros)]
macro_rules! proto {
    ($ty:path { $($field:ident: $value:expr),* $(,)? }) => {{
        let mut message = <$ty>::default();
        $(message.$field = $value;)*
        message
    }};
}
use futures_util::{SinkExt, StreamExt};
use prost::Message;
use signal_node::{
    config::Config,
    proto::{self, frame::Body, runner_response, service_request},
    store::Backend,
};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, mpsc, oneshot},
    task::JoinHandle,
};
use tokio_tungstenite::tungstenite;

pub const APP_SECRET: &str = "fixture-application-secret";
pub const CONNECTION: &str = "connection-fixture";
type SendGate = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);
struct State {
    connections: Mutex<HashMap<String, mpsc::UnboundedSender<Vec<u8>>>>,
    pending: Mutex<HashMap<u64, PendingReply>>,
    claims: Mutex<HashMap<String, (u64, String)>>,
    disconnects: Mutex<HashMap<String, oneshot::Sender<()>>>,
    next: AtomicU64,
    sends: Mutex<Vec<(tokio::time::Instant, Vec<u8>)>>,
    bundles: Mutex<HashMap<String, proto::Bundle>>,
    send_reply: AtomicU8,
    mismatch_next_send: AtomicBool,
    resend_failure: AtomicU8,
    send_gate: Mutex<Option<SendGate>>,
}
enum PendingReply {
    Frame(oneshot::Sender<proto::Frame>),
    Lost(oneshot::Sender<()>),
}
impl PendingReply {
    fn complete(self, frame: proto::Frame) {
        match self {
            Self::Frame(sender) => {
                let _ = sender.send(frame);
            }
            // Deliberately discard the serialized service response while
            // informing the test that it reached the transport boundary.
            Self::Lost(sender) => {
                let _ = sender.send(());
            }
        }
    }
}
#[derive(prost::Message)]
struct RawRunnerFrame {
    #[prost(uint64, tag = "1")]
    id: u64,
    #[prost(bytes = "vec", tag = "4")]
    request: Vec<u8>,
}
struct ContractHandshake;
impl tungstenite::handshake::server::Callback for ContractHandshake {
    fn on_request(
        self,
        request: &tungstenite::handshake::server::Request,
        mut response: tungstenite::handshake::server::Response,
    ) -> Result<
        tungstenite::handshake::server::Response,
        tungstenite::handshake::server::ErrorResponse,
    > {
        assert_eq!(
            request.headers()["sec-websocket-protocol"],
            proto::SUBPROTOCOL
        );
        assert_eq!(
            request.headers()["authorization"],
            "Bearer fixture-project-principal"
        );
        assert!(!request.headers().contains_key("origin"));
        response.headers_mut().insert(
            "sec-websocket-protocol",
            proto::SUBPROTOCOL.parse().unwrap(),
        );
        Ok(response)
    }
}
pub struct Hub {
    pub url: String,
    state: Arc<State>,
    task: JoinHandle<()>,
}
#[derive(Clone, Copy, Debug)]
pub enum ResendFailure {
    DisconnectLookup = 1,
    RefuseSend = 2,
    LoseReply = 3,
}
impl Hub {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/signal", listener.local_addr().unwrap());
        let state = Arc::new(State {
            connections: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            claims: Mutex::new(HashMap::new()),
            disconnects: Mutex::new(HashMap::new()),
            next: AtomicU64::new(10000),
            sends: Mutex::new(vec![]),
            bundles: Mutex::new(HashMap::new()),
            send_reply: AtomicU8::new(0),
            mismatch_next_send: AtomicBool::new(false),
            resend_failure: AtomicU8::new(0),
            send_gate: Mutex::new(None),
        });
        let shared = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let state = shared.clone();
                tokio::spawn(async move {
                    let socket = match tokio_tungstenite::accept_hdr_async(
                        socket,
                        ContractHandshake,
                    )
                    .await
                    {
                        Ok(socket) => socket,
                        // Crash/reconnect scenarios may close before the
                        // handshake completes. Keep contract failures visible.
                        Err(tungstenite::Error::Io(error))
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::UnexpectedEof
                                    | std::io::ErrorKind::BrokenPipe
                            ) =>
                        {
                            return;
                        }
                        Err(error) => panic!("fixture handshake failed: {error}"),
                    };
                    let (mut sink, mut stream) = socket.split();
                    let first = stream.next().await.unwrap().unwrap();
                    let first = proto::Frame::decode(first.into_data()).unwrap();
                    let Some(Body::Hello(hello)) = first.body else {
                        panic!("Expected Hello")
                    };
                    assert_eq!(hello.protocol_version, 1);
                    let node_id = hello.node_id;
                    let link_id =
                        format!("{node_id}:{}", state.next.fetch_add(1, Ordering::SeqCst));
                    let (disconnect_tx, mut disconnect_rx) = oneshot::channel();
                    state
                        .disconnects
                        .lock()
                        .await
                        .insert(node_id.clone(), disconnect_tx);
                    sink.send(tungstenite::Message::Binary(
                        proto::Frame::with(
                            0,
                            Body::Welcome(proto::Welcome {
                                protocol_version: 1,
                                project_id: "project-fixture".into(),
                                heartbeat_interval_ms: 100,
                                max_sends_per_second: 5,
                            }),
                        )
                        .encode_to_vec()
                        .into(),
                    ))
                    .await
                    .unwrap();
                    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                    state
                        .connections
                        .lock()
                        .await
                        .insert(node_id.clone(), tx.clone());
                    loop {
                        tokio::select! {
                            _ = &mut disconnect_rx => break,
                            out = rx.recv() => {
                                let Some(frame) = out else { break };
                                if sink.send(tungstenite::Message::Binary(frame.into())).await.is_err() { break; }
                            }
                            incoming = stream.next() => {
                                let Some(Ok(tungstenite::Message::Binary(bytes))) = incoming else { break };
                                let frame = proto::Frame::decode(bytes).unwrap();
                                match frame.body {
                                    Some(Body::ServiceRequest(request)) => {
                                        let op = request.op.unwrap();
                                        let mut failure = None;
                                        let result = match op {
                                            service_request::Op::ClaimConnection(claim) => {
                                                let mut claims = state.claims.lock().await;
                                                if claims.get(&request.connection_id).is_some_and(|(generation, owner)| *generation > claim.generation || *generation == claim.generation && *owner != link_id) {
                                                    failure = Some(proto::Error::new(proto::Code::NotLeaseHolder, "stale claim"));
                                                } else {
                                                    claims.insert(request.connection_id.clone(), (claim.generation, link_id.clone()));
                                                }
                                                runner_response::Result::ConnectionClaimed(proto::ConnectionClaimed { state: proto::connection_event::State::Connected as i32, pn: "222:1@s.whatsapp.net".into(), lid: String::new() })
                                            }
                                            service_request::Op::ResolveDevices(_) => runner_response::Result::Devices(proto::Devices { jids: state.bundles.lock().await.keys().cloned().collect() }),
                                            service_request::Op::FetchPreKeys(query) => runner_response::Result::Bundles(proto::Bundles { bundles: state.bundles.lock().await.iter().filter(|(jid, _)| query.jids.contains(jid)).map(|(jid, bundle)| (jid.clone(), bundle.clone())).collect() }),
                                            service_request::Op::ResolveGroup(_) => {
                                                if state.resend_failure.load(Ordering::SeqCst) == ResendFailure::DisconnectLookup as u8 && !state.sends.lock().await.is_empty() {
                                                    break;
                                                }
                                                runner_response::Result::GroupRouting(proto::GroupRouting {
                                                participants: vec!["111@s.whatsapp.net".into(), "222@s.whatsapp.net".into()],
                                                addressing_mode: "pn".into(),
                                                lid_to_pn: HashMap::new(),
                                                })
                                            },
                                            service_request::Op::SendStanza(stanza) => {
                                                assert!(!stanza.node.windows(b"application-private-text".len()).any(|b| b == b"application-private-text"));
                                                let resend = {
                                                    let mut sends = state.sends.lock().await;
                                                    sends.push((tokio::time::Instant::now(), stanza.node));
                                                    sends.len() > 1
                                                };
                                                if let Some((observed, release)) = state.send_gate.lock().await.take() {
                                                    observed.notify_one();
                                                    release.notified().await;
                                                }
                                                match state.send_reply.load(Ordering::SeqCst) {
                                                    1 => continue, // Accepted, but its reply is lost.
                                                    2 => break, // Link lost after accepting the stanza.
                                                    _ => {}
                                                }
                                                if resend {
                                                    match state.resend_failure.load(Ordering::SeqCst) {
                                                        2 => failure = Some(proto::Error::new(proto::Code::Unavailable, "synthetic resend refusal")),
                                                        3 => continue,
                                                        _ => {}
                                                    }
                                                }
                                                runner_response::Result::Send(proto::SendResult { server_timestamp: 1720000000, participant_hash_mismatch: state.mismatch_next_send.swap(false, Ordering::SeqCst) })
                                            }
                                            service_request::Op::Ping(_) | service_request::Op::ReleaseConnection(_) => runner_response::Result::Ok(proto::Ok {}),
                                        };
                                        let body = match failure { Some(error) => Body::Error(error), None => Body::RunnerResponse(proto::RunnerResponse { result: Some(result) }) };
                                        tx.send(proto::Frame::with(frame.id, body).encode_to_vec()).unwrap();
                                    }
                                    Some(Body::ServiceResponse(response)) => {
                                        if let Some(pending) = state.pending.lock().await.remove(&frame.id) { pending.complete(proto::Frame::with(frame.id, Body::ServiceResponse(response))); }
                                    }
                                    Some(Body::Error(error)) => {
                                        if let Some(pending) = state.pending.lock().await.remove(&frame.id) { pending.complete(proto::Frame::with(frame.id, Body::Error(error))); }
                                    }
                                    _ => panic!("Unexpected fixture frame"),
                                }
                            }
                        }
                    }
                });
            }
        });
        Self { url, state, task }
    }
    pub async fn command(
        &self,
        node: &str,
        generation: u64,
        op: proto::runner_request::Op,
    ) -> proto::Frame {
        self.request(
            node,
            proto::RunnerRequest {
                connection_id: CONNECTION.into(),
                lease_generation: generation,
                op: Some(op),
            },
        )
        .await
    }
    pub async fn request(&self, node: &str, request: proto::RunnerRequest) -> proto::Frame {
        self.raw_request(node, request.encode_to_vec()).await
    }
    pub async fn raw_request(&self, node: &str, request: Vec<u8>) -> proto::Frame {
        let id = self.state.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.state
            .pending
            .lock()
            .await
            .insert(id, PendingReply::Frame(tx));
        let out = self
            .state
            .connections
            .lock()
            .await
            .get(node)
            .unwrap()
            .clone();
        out.send(RawRunnerFrame { id, request }.encode_to_vec())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
    }
    pub async fn request_losing_response(&self, node: &str, request: proto::RunnerRequest) {
        let id = self.state.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.state
            .pending
            .lock()
            .await
            .insert(id, PendingReply::Lost(tx));
        self.state
            .connections
            .lock()
            .await
            .get(node)
            .unwrap()
            .send(
                RawRunnerFrame {
                    id,
                    request: request.encode_to_vec(),
                }
                .encode_to_vec(),
            )
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap();
    }
    pub async fn send_unanswered_frame(&self, node: &str, bytes: Vec<u8>) {
        self.state
            .connections
            .lock()
            .await
            .get(node)
            .unwrap()
            .send(bytes)
            .unwrap();
    }
    pub async fn disconnect(&self, node: &str) {
        self.state
            .disconnects
            .lock()
            .await
            .remove(node)
            .unwrap()
            .send(())
            .unwrap();
    }
    pub async fn bundle(&self, jid: &str, bundle: proto::Bundle) {
        self.state.bundles.lock().await.insert(jid.into(), bundle);
    }
    pub async fn sends(&self) -> Vec<(tokio::time::Instant, Vec<u8>)> {
        self.state.sends.lock().await.clone()
    }
    pub fn lose_send_reply(&self, disconnect: bool) {
        self.state
            .send_reply
            .store(if disconnect { 2 } else { 1 }, Ordering::SeqCst);
    }
    pub fn mismatch_next_send(&self) {
        self.state.mismatch_next_send.store(true, Ordering::SeqCst);
    }
    pub fn fail_resend(&self, failure: ResendFailure) {
        self.mismatch_next_send();
        self.state
            .resend_failure
            .store(failure as u8, Ordering::SeqCst);
    }
    pub async fn gate_next_send(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let observed = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *self.state.send_gate.lock().await = Some((observed.clone(), release.clone()));
        (observed, release)
    }
}
impl Drop for Hub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn config(node: &str, url: &str, history: bool) -> signal_node::config::Resolved {
    let file = format!(
        r#"node_id="{node}"
 [polymorfa]
 url="{url}"
 credential="fixture-project-principal"
 connections=["{CONNECTION}"]
 request_timeout_ms=1000
 reconnect_min_ms=10
 reconnect_max_ms=50
 [storage]
 driver="memory"
 master_key="CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="
 [http]
 listen="127.0.0.1:0"
 secret="{APP_SECRET}"
 [leases]
 ttl_ms=500
 renew_interval_ms=100
 [delivery]
 ack_timeout_ms=250
 [history]
 deliver={history}
 "#
    );
    Config::from_toml(&file).unwrap().resolve().unwrap()
}
pub async fn start(hub: &Hub, node: &str, backend: Backend, history: bool) -> signal_node::Running {
    let running = signal_node::start(config(node, &hub.url, history), backend)
        .await
        .unwrap();
    wait(|| {
        running
            .node
            .connection(CONNECTION)
            .is_some_and(|s| s.is_claimed())
    })
    .await;
    running
}
pub async fn wait(test: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !test() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}
pub async fn peer(
    scope: &str,
) -> (
    Arc<
        wacore_signal_ops::SignalOps<
            wacore_recordstore::RecordSignalStore<
                wacore_recordstore::MemoryRecordStore,
                wacore_recordstore::AesGcmSealer,
            >,
        >,
    >,
    proto::Bundle,
) {
    peer_under(scope, None).await
}
/// A fixture peer paired under `account` when given (another device of that
/// account), otherwise under a fresh account of its own.
pub async fn peer_under(
    scope: &str,
    account: Option<&wacore::libsignal::protocol::KeyPair>,
) -> (
    Arc<
        wacore_signal_ops::SignalOps<
            wacore_recordstore::RecordSignalStore<
                wacore_recordstore::MemoryRecordStore,
                wacore_recordstore::AesGcmSealer,
            >,
        >,
    >,
    proto::Bundle,
) {
    use wacore_recordstore::{AesGcmSealer, LeaseStore, MemoryRecordStore, RecordSignalStore};
    let records = Arc::new(MemoryRecordStore::new());
    let lease = records
        .acquire(scope, "peer", 0, 60000)
        .await
        .unwrap()
        .unwrap();
    let store = Arc::new(RecordSignalStore::new(
        records,
        Arc::new(AesGcmSealer::new(&[7; 32])),
        lease.fence,
    ));
    let ops = Arc::new(wacore_signal_ops::SignalOps::create(store).await.unwrap());
    // Every fixture peer is a paired companion, so its bundle carries the
    // device identity a sender verifies it with.
    let device_identity = match account {
        Some(account) => pair_under(&*ops, account).await,
        None => pair(&*ops).await.device_identity,
    };
    let identity = ops.public_identity().await;
    let pre = ops
        .generate_prekeys(&signal_node::resolver::TokioRuntime, 1)
        .await
        .unwrap()
        .remove(0);
    let bundle = proto::Bundle {
        registration_id: identity.registration_id,
        device_id: 1,
        identity_key: identity.identity_key.to_vec(),
        signed_pre_key_id: identity.signed_prekey.id,
        signed_pre_key: identity.signed_prekey.public_key.to_vec(),
        signed_pre_key_signature: identity.signed_prekey.signature.to_vec(),
        pre_key: Some(proto::PreKey {
            id: pre.id,
            public_key: pre.public_key.to_vec(),
        }),
        device_identity,
    };
    (ops, bundle)
}
/// A paired device as its peers see it: the account key that signed it, and
/// the `<device-identity>` its bundles and prekey messages carry.
pub struct Paired {
    pub account: [u8; 32],
    /// The account key pair, to pair another device under the same account.
    pub account_keys: wacore::libsignal::protocol::KeyPair,
    pub device_identity: Vec<u8>,
}

/// Pin the account that signed `device_identity` for `jid` on `ops`, as a
/// sender does once it has met that account's primary device.
pub async fn vouch<S: wacore_signal_ops::ServiceStore>(
    ops: &wacore_signal_ops::SignalOps<S>,
    jid: &str,
    device_identity: &[u8],
) {
    let signed = waproto::codec::adv_signed_device_identity_decode(device_identity).unwrap();
    let account: [u8; 32] = signed
        .account_signature_key
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    ops.trust_account_identity(&jid.parse().unwrap(), account)
        .await
        .unwrap();
}

pub async fn pair<S: wacore_signal_ops::ServiceStore>(
    ops: &wacore_signal_ops::SignalOps<S>,
) -> Paired {
    use wacore::libsignal::protocol::KeyPair;
    let mut rng = rand10::make_rng::<rand10::rngs::StdRng>();
    let account = KeyPair::generate(&mut rng);
    let device_identity = pair_under(ops, &account).await;
    Paired {
        account: *account.public_key.public_key_bytes(),
        account_keys: account,
        device_identity,
    }
}

/// Pair `ops` under an existing `account` key, as a primary does for another
/// device of the same account. Returns its `<device-identity>`.
pub async fn pair_under<S: wacore_signal_ops::ServiceStore>(
    ops: &wacore_signal_ops::SignalOps<S>,
    account: &wacore::libsignal::protocol::KeyPair,
) -> Vec<u8> {
    use hmac::Mac;
    use wacore::libsignal::protocol::{KeyPair, PublicKey};
    use waproto::whatsapp as wa;
    let mut rng = rand10::make_rng::<rand10::rngs::StdRng>();
    let identity = ops.public_identity().await;
    let device = KeyPair::new(
        PublicKey::from_djb_public_key_bytes(&identity.identity_key).unwrap(),
        KeyPair::generate(&mut rng).private_key,
    );
    let details = signal_node::message::encode(&proto!(wa::ADVDeviceIdentity {
        raw_id: Some(1),
        timestamp: Some(0),
        key_index: Some(1),
        account_type: Some(wa::ADVEncryptionType::E2EE),
        device_type: Some(wa::ADVEncryptionType::E2EE)
    }));
    let signed = signal_node::message::encode(&wacore::adv::test_util::signed_identity(
        account,
        &device,
        &details,
        wacore::adv::test_util::account_prefix(Some(wa::ADVEncryptionType::E2EE)),
        None,
        true,
    ));
    let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(&identity.adv_secret).unwrap();
    mac.update(&signed);
    let container = signal_node::message::encode(&proto!(wa::ADVSignedDeviceIdentityHMAC {
        details: Some(signed),
        hmac: Some(mac.finalize().into_bytes().to_vec()),
        account_type: Some(wa::ADVEncryptionType::E2EE)
    }));
    ops.sign_pairing(&container).await.unwrap().signed_identity
}
