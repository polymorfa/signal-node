// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Polymorfa (Softium Sarl)

//! The node: which connections it holds, its link to Polymorfa, and the loops
//! that keep both current.
//!
//! Every configured connection is tried on each lease tick. A node serves a
//! connection only while it holds the connection's lease in the shared store.
//! Holding the lease, it claims the connection from Polymorfa at that lease's
//! generation; Polymorfa routes to the highest generation it accepted. If
//! the node stops renewing (crash, partition), the lease expires and another
//! node takes it at a higher generation. Any write the old node still
//! attempts carries the old generation and the store refuses it.

use crate::config::Resolved;
use crate::delivery::{Delivery, Webhook};
use crate::keys::MasterKey;
use crate::link::{self, Handler, Link, LinkError, LinkSettings};
use crate::proto::{
    self, ClaimConnection, Code, ConnectionEvent, ReleaseConnection, RunnerRequest,
    ServiceResponse, connection_event::State, runner_response, service_request,
};
use crate::ratelimit::SendLimiter;
use crate::share_replay::ShareReplay;
use crate::store::Backend;
use async_trait::async_trait;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::{Mutex, OnceCell, watch};
use tokio::task::JoinHandle;
use wacore_recordstore::{AesGcmSealer, Lease, LeaseStore, RecordSignalStore};
use wacore_signal_ops::{OpsError, SignalOps};

pub type Store = RecordSignalStore<Backend, AesGcmSealer>;
pub type Ops = SignalOps<Store>;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// What the application sees about a connection on this node.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ConnectionView {
    pub state: String,
    pub pn: Option<String>,
    pub lid: Option<String>,
}

fn state_name(state: i32) -> String {
    State::try_from(state)
        .unwrap_or(State::Unspecified)
        .as_str_name()
        .trim_start_matches("STATE_")
        .to_ascii_lowercase()
}

/// A connection this node holds the lease for.
pub struct ActiveConnection {
    pub id: String,
    pub generation: u64,
    lease: Mutex<Lease>,
    store: Arc<Store>,
    shares: ShareReplay<Backend, AesGcmSealer>,
    ops: OnceCell<Arc<Ops>>,
    claimed: AtomicBool,
    claiming: AtomicBool,
    lost: AtomicBool,
    pub limiter: SendLimiter,
    view: RwLock<ConnectionView>,
}

impl ActiveConnection {
    /// The Signal operations, if the device keys exist.
    pub fn ops(&self) -> Option<Arc<Ops>> {
        self.ops.get().cloned()
    }

    /// Surviving local uploaded prekeys, checked against this store's fence.
    pub(crate) async fn uploaded_prekey_count(&self) -> Result<u32, OpsError> {
        Ok(self.store.uploaded_prekey_count().await?)
    }

    pub(crate) async fn save_app_state_share(
        &self,
        receipt: &str,
        share: &[u8],
    ) -> Result<(), OpsError> {
        Ok(self.shares.save(receipt, share, now_ms()).await?)
    }

    pub(crate) async fn replay_app_state_share(
        &self,
        receipt: &str,
        cutoff: u64,
    ) -> Result<Vec<u8>, OpsError> {
        Ok(self.shares.load(receipt, cutoff).await?)
    }

    /// The Signal operations, creating the device keys on first use.
    pub async fn ops_or_create(&self) -> Result<Arc<Ops>, OpsError> {
        self.ops
            .get_or_try_init(|| async {
                match SignalOps::create(self.store.clone()).await {
                    Ok(ops) => Ok(Arc::new(ops)),
                    // Created by an earlier holder after this lease opened.
                    Err(OpsError::InvalidInput(_)) => {
                        Ok(Arc::new(SignalOps::open(self.store.clone()).await?))
                    }
                    Err(e) => Err(e),
                }
            })
            .await
            .cloned()
    }

    pub fn is_claimed(&self) -> bool {
        self.claimed.load(Ordering::SeqCst)
    }

    pub fn is_lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    /// Fail closed when a paused process resumes beyond its lease deadline.
    pub async fn can_serve(&self) -> bool {
        !self.is_lost() && now_ms() < self.lease.lock().await.expires_at_ms
    }

    pub fn view(&self) -> ConnectionView {
        self.view.read().expect("view lock").clone()
    }

    fn set_view(&self, state: i32, pn: &str, lid: &str) {
        let mut view = self.view.write().expect("view lock");
        view.state = state_name(state);
        if !pn.is_empty() {
            view.pn = Some(pn.to_owned());
        }
        if !lid.is_empty() {
            view.lid = Some(lid.to_owned());
        }
    }

    pub async fn lease(&self) -> Lease {
        self.lease.lock().await.clone()
    }
}

pub struct Node {
    me: std::sync::Weak<Node>,
    pub cfg: Arc<Resolved>,
    backend: Arc<Backend>,
    master: MasterKey,
    /// Unique process incarnation; stable diagnostic node IDs cannot share a fence.
    lease_holder: String,
    connections: RwLock<HashMap<String, Arc<ActiveConnection>>>,
    /// Connections Polymorfa reported logged out; not taken again until restart.
    retired: RwLock<HashSet<String>>,
    /// Highest generation this process stopped serving without a confirmed
    /// release. A reacquired lease at or below it shares the old fence, so it is
    /// released again instead of served.
    abandoned: RwLock<HashMap<String, u64>>,
    link: RwLock<Option<Arc<Link>>>,
    pub delivery: Delivery,
    shutdown: watch::Sender<bool>,
}

impl Node {
    pub fn new(cfg: Resolved, backend: Backend) -> Arc<Self> {
        let webhook = cfg.webhook_url.clone().map(|url| Webhook {
            url,
            secret: cfg.webhook_secret.clone(),
        });
        let delivery = Delivery::new(webhook, cfg.sse, cfg.ack_timeout);
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            master: MasterKey::new(&cfg.master_key),
            lease_holder: format!(
                "{}:{}",
                cfg.node_id,
                hex::encode(rand::random::<[u8; 16]>())
            ),
            cfg: Arc::new(cfg),
            backend: Arc::new(backend),
            connections: RwLock::new(HashMap::new()),
            retired: RwLock::new(HashSet::new()),
            abandoned: RwLock::new(HashMap::new()),
            link: RwLock::new(None),
            delivery,
            shutdown: watch::channel(false).0,
        })
    }

    pub fn backend(&self) -> &Arc<Backend> {
        &self.backend
    }

    pub fn connection(&self, id: &str) -> Option<Arc<ActiveConnection>> {
        self.connections
            .read()
            .expect("connections lock")
            .get(id)
            .cloned()
    }

    pub fn connections(&self) -> Vec<Arc<ActiveConnection>> {
        let mut all: Vec<_> = self
            .connections
            .read()
            .expect("connections lock")
            .values()
            .cloned()
            .collect();
        all.sort_by(|a, b| a.id.cmp(&b.id));
        all
    }

    pub fn is_configured(&self, id: &str) -> bool {
        self.cfg.connections.iter().any(|s| s == id)
    }

    pub fn link(&self) -> Option<Arc<Link>> {
        self.link
            .read()
            .expect("link lock")
            .clone()
            .filter(|l| !l.is_closed())
    }

    pub fn shutdown_signal(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// Stop serving `id` because another node owns it now. The lease is not
    /// released: it is no longer ours.
    pub fn lose(&self, id: &str, generation: u64, why: &str) {
        let removed = {
            let mut connections = self.connections.write().expect("connections lock");
            let Some(connection) = connections.get(id).filter(|s| s.generation == generation)
            else {
                return;
            };
            // A lease tick must see the refused fence before the missing
            // connection, even when the later durable release fails.
            connection.lost.store(true, Ordering::SeqCst);
            self.remember_abandoned(id, generation);
            connections.remove(id)
        };
        if let Some(connection) = removed {
            tracing::warn!(
                connection = id,
                generation = connection.generation,
                reason = why,
                "stopped serving connection"
            );
        }
    }

    /// Give a connection up voluntarily: tell Polymorfa, then release the lease
    /// so another node can take it at once.
    pub async fn release(&self, id: &str) {
        let removed = {
            let mut connections = self.connections.write().expect("connections lock");
            let removed = connections.remove(id);
            if let Some(connection) = &removed {
                connection.lost.store(true, Ordering::SeqCst);
                // Publish the refusal before a lease tick can observe the
                // missing connection, and before either release can suspend.
                self.remember_abandoned(id, connection.generation);
            }
            removed
        };
        let Some(connection) = removed else { return };
        if let Some(link) = self.link()
            && connection.is_claimed()
        {
            let op = service_request::Op::ReleaseConnection(ReleaseConnection {});
            if let Err(e) = link.request(id, connection.generation, op).await {
                tracing::debug!(connection = id, error = %e, "ReleaseConnection was not acknowledged");
            }
        }
        let lease = connection.lease().await;
        self.abandon(id, &lease).await;
        tracing::info!(
            connection = id,
            generation = connection.generation,
            "released connection"
        );
    }

    /// Map an operation error to a contract error, dropping the connection if
    /// the store says another node took it.
    pub fn ops_error(&self, connection: &ActiveConnection, error: &OpsError) -> proto::Error {
        if error.is_fence_lost() {
            self.lose(
                &connection.id,
                connection.generation,
                "store refused a write: lease moved to another node",
            );
            return proto::Error::new(
                Code::NotLeaseHolder,
                "this node no longer holds the connection",
            );
        }
        match error {
            OpsError::Store(_) => proto::Error::new(Code::Unavailable, "storage is unavailable"),
            OpsError::InvalidInput(message) => {
                proto::Error::new(Code::InvalidArgument, message.clone())
            }
            OpsError::NotInitialised => proto::Error::new(
                Code::ConnectionUnavailable,
                "device keys do not exist yet; GetIdentity creates them",
            ),
            OpsError::Pairing { code, text } => proto::Error::new(
                Code::InvalidArgument,
                format!("pairing refused: {code} {text}"),
            ),
            OpsError::Send(_) => proto::Error::new(Code::Unavailable, "building the stanza failed"),
            OpsError::BundleRefused(rejection) => proto::Error::new(
                Code::Refused,
                format!("recipient identity not verified: {rejection}"),
            ),
            OpsError::Signal(_) => proto::Error::new(Code::Internal, "signal protocol error"),
        }
    }

    async fn activate(&self, lease: Lease) -> anyhow::Result<Arc<ActiveConnection>> {
        let data_key = self
            .master
            .data_key_for(self.backend.as_ref(), &lease.fence)
            .await?;
        let sealer = Arc::new(AesGcmSealer::new(&data_key));
        let store = Arc::new(RecordSignalStore::new(
            self.backend.clone(),
            sealer.clone(),
            lease.fence.clone(),
        ));
        let shares = ShareReplay::new(self.backend.clone(), sealer, lease.fence.clone());
        let ops = OnceCell::new();
        match SignalOps::open(store.clone()).await {
            Ok(opened) => {
                let _ = ops.set(Arc::new(opened));
            }
            Err(OpsError::NotInitialised) => {}
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "opening the connection's Signal state: {e}"
                ));
            }
        }
        Ok(Arc::new(ActiveConnection {
            id: lease.fence.scope.to_string(),
            generation: lease.fence.generation,
            lease: Mutex::new(lease),
            store,
            shares,
            ops,
            claimed: AtomicBool::new(false),
            claiming: AtomicBool::new(false),
            lost: AtomicBool::new(false),
            limiter: SendLimiter::new(),
            view: RwLock::new(ConnectionView {
                state: "unclaimed".into(),
                ..Default::default()
            }),
        }))
    }

    /// Publish only while the connection that began acquisition is current.
    /// Holding the link read lock through insertion orders publication before
    /// disconnect's link removal and subsequent connection snapshot.
    fn publish_acquired(
        &self,
        id: &str,
        connection: Arc<ActiveConnection>,
        origin: &Arc<Link>,
    ) -> bool {
        let current = self.link.read().expect("link lock");
        if *self.shutdown.borrow()
            || !current
                .as_ref()
                .is_some_and(|link| Arc::ptr_eq(link, origin) && !link.is_closed())
        {
            return false;
        }
        self.connections
            .write()
            .expect("connections lock")
            .insert(id.to_owned(), connection);
        true
    }

    /// One pass over every configured connection: renew what we hold, try to
    /// take what is free, and claim anything Polymorfa has not accepted yet.
    pub async fn tick_leases(self: &Arc<Self>) {
        let ttl = self.cfg.lease_ttl_ms;
        for id in &self.cfg.connections {
            if *self.shutdown.borrow() {
                return;
            }
            if self.retired.read().expect("retired lock").contains(id) {
                continue;
            }
            match self.connection(id) {
                Some(connection) => {
                    let lease = connection.lease().await;
                    let now = now_ms();
                    if now >= lease.expires_at_ms {
                        self.lose(id, connection.generation, "lease expired before renewal");
                        self.abandon(id, &lease).await;
                        continue;
                    }
                    match self.backend.renew(&lease, now, ttl).await {
                        Ok(Some(renewed)) => *connection.lease.lock().await = renewed,
                        Ok(None) => {
                            self.lose(id, connection.generation, "lease taken over");
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(connection = %id, error = %e, "lease renewal failed");
                            // Stop before another node can take it.
                            let margin = self.cfg.lease_renew.as_millis() as u64;
                            if now.saturating_add(margin) >= lease.expires_at_ms {
                                self.lose(
                                    id,
                                    connection.generation,
                                    "lease could not be renewed before it expired",
                                );
                                self.abandon(id, &lease).await;
                                continue;
                            }
                        }
                    }
                    if !connection.is_claimed() {
                        self.spawn_claim(connection);
                    }
                }
                None => {
                    // A partitioned replica must leave free leases for a healthy one.
                    let Some(origin) = self.link() else { continue };
                    let acquired = self
                        .backend
                        .acquire(id, &self.lease_holder, now_ms(), ttl)
                        .await;
                    match acquired {
                        Ok(Some(lease)) => {
                            let generation = lease.fence.generation;
                            let stale = self
                                .abandoned
                                .read()
                                .expect("abandoned lock")
                                .get(id)
                                .is_some_and(|g| generation <= *g);
                            if stale {
                                // Same holder, same fence: release so the next
                                // acquisition increments the generation.
                                if self.backend.release(&lease).await.is_ok() {
                                    tracing::info!(connection = %id, generation, "released an abandoned fence before reacquiring");
                                }
                                continue;
                            }
                            match self.activate(lease.clone()).await {
                                Ok(connection) => {
                                    if !self.publish_acquired(id, connection.clone(), &origin) {
                                        self.abandon(id, &lease).await;
                                        continue;
                                    }
                                    tracing::info!(connection = %id, generation, "took connection lease");
                                    self.spawn_claim(connection);
                                }
                                Err(e) => {
                                    tracing::error!(connection = %id, error = %e, "cannot serve connection; releasing its lease");
                                    self.abandon(id, &lease).await;
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            tracing::warn!(connection = %id, error = %e, "lease acquire failed")
                        }
                    }
                }
            }
        }
    }

    /// Polymorfa refused this connection's generation, for example after a
    /// runner-side pause. Stop serving it and release the durable lease, so the
    /// next acquisition claims a strictly higher generation instead of
    /// retrying the refused one forever.
    pub(crate) async fn refused_generation(&self, connection: &ActiveConnection, why: &str) {
        let lease = connection.lease().await;
        self.lose(&connection.id, connection.generation, why);
        self.abandon(&connection.id, &lease).await;
    }

    /// Stop owning `lease` after serving stopped without a renewal. Release it so
    /// the next acquisition increments the generation; remember the generation in
    /// case the release fails, so this process never serves that fence again.
    async fn abandon(&self, id: &str, lease: &Lease) {
        let generation = lease.fence.generation;
        self.remember_abandoned(id, generation);
        if let Err(e) = self.backend.release(lease).await {
            tracing::warn!(connection = id, generation, error = %e, "abandoned lease release failed; its fence stays refused");
        }
    }

    fn remember_abandoned(&self, id: &str, generation: u64) {
        let mut abandoned = self.abandoned.write().expect("abandoned lock");
        let entry = abandoned.entry(id.to_owned()).or_insert(generation);
        *entry = (*entry).max(generation);
    }

    fn spawn_claim(&self, connection: Arc<ActiveConnection>) {
        let Some(link) = self.link() else { return };
        let Some(node) = self.me.upgrade() else {
            return;
        };
        if connection.claiming.swap(true, Ordering::SeqCst) {
            return;
        }
        tokio::spawn(async move {
            node.claim(&connection, &link).await;
            connection.claiming.store(false, Ordering::SeqCst);
        });
    }

    async fn claim(&self, connection: &Arc<ActiveConnection>, link: &Arc<Link>) {
        if !connection.can_serve().await {
            return;
        }
        let op = service_request::Op::ClaimConnection(ClaimConnection {
            generation: connection.generation,
        });
        match link.request(&connection.id, 0, op).await {
            Ok(runner_response::Result::ConnectionClaimed(claimed)) => {
                if !connection.can_serve().await {
                    return;
                }
                connection.claimed.store(true, Ordering::SeqCst);
                connection.set_view(claimed.state, &claimed.pn, &claimed.lid);
                tracing::info!(
                    connection = %connection.id,
                    generation = connection.generation,
                    state = %state_name(claimed.state),
                    "Polymorfa accepted the claim"
                );
                if claimed.state == State::LoggedOut as i32 {
                    self.retire(&connection.id).await;
                    return;
                }
                if !claimed.pn.is_empty()
                    && let Some(ops) = connection.ops()
                {
                    let lid = Some(claimed.lid.as_str()).filter(|l| !l.is_empty());
                    if let Err(e) = ops.set_own_jids(&claimed.pn, lid).await {
                        let error = self.ops_error(connection, &e);
                        tracing::warn!(connection = %connection.id, error = %error, "could not record own JIDs");
                    }
                }
            }
            Ok(_) => {
                tracing::warn!(connection = %connection.id, "unexpected answer to ClaimConnection")
            }
            Err(LinkError::Remote(error)) => match error.code_enum() {
                Code::NotLeaseHolder => {
                    self.refused_generation(connection, "Polymorfa refused this claim generation")
                        .await;
                }
                Code::ConnectionUnavailable => tracing::warn!(
                    connection = %connection.id,
                    "Polymorfa refused the claim: the connection is not in this project or is logged out"
                ),
                _ => tracing::warn!(connection = %connection.id, error = %error, "claim refused"),
            },
            Err(e) => tracing::warn!(connection = %connection.id, error = %e, "claim failed"),
        }
    }

    async fn retire(&self, id: &str) {
        self.retired
            .write()
            .expect("retired lock")
            .insert(id.to_owned());
        tracing::warn!(
            connection = id,
            "connection is logged out; stopped serving it. Its sealed state is kept; remove it from the configuration and delete its records when no longer needed"
        );
        self.release(id).await;
    }

    async fn prune(self: &Arc<Self>) {
        let now = now_ms();
        let buffer_cutoff =
            now.saturating_sub(self.cfg.decrypt_buffer_retention.as_millis() as u64);
        let sent_cutoff = now.saturating_sub(self.cfg.sent_message_retention.as_millis() as u64);
        for connection in self.connections() {
            if !connection.can_serve().await {
                continue;
            }
            let Some(ops) = connection.ops() else {
                continue;
            };
            let result = async {
                let buffered = ops.prune_decrypt_buffer(buffer_cutoff).await?;
                let sent = ops.prune_sent_messages(sent_cutoff).await?;
                let shares = connection.shares.prune(buffer_cutoff).await?;
                Ok::<_, OpsError>((buffered, sent, shares))
            }
            .await;
            match result {
                Ok((buffered, sent, shares)) if buffered + sent + shares > 0 => {
                    tracing::info!(connection = %connection.id, buffered, sent, shares, "pruned expired records")
                }
                Ok(_) => {}
                Err(e) => {
                    let error = self.ops_error(&connection, &e);
                    tracing::warn!(connection = %connection.id, error = %error, "pruning failed");
                }
            }
        }
    }

    /// Start the link, lease and pruning loops.
    pub fn spawn_loops(self: &Arc<Self>, service_version: &str) -> Vec<JoinHandle<()>> {
        let settings = LinkSettings {
            url: self.cfg.polymorfa_url.clone(),
            credential: self.cfg.credential.clone(),
            node_id: self.cfg.node_id.clone(),
            service_version: service_version.to_owned(),
            request_timeout: self.cfg.request_timeout,
            reconnect_min: self.cfg.reconnect_min,
            reconnect_max: self.cfg.reconnect_max,
        };
        let link_task = tokio::spawn(link::run(
            settings,
            self.clone() as Arc<dyn Handler>,
            self.shutdown_signal(),
        ));
        let leases = {
            let node = self.clone();
            let mut stop = self.shutdown_signal();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(node.cfg.lease_renew);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = ticker.tick() => node.tick_leases().await,
                        _ = stop.changed() => break,
                    }
                }
            })
        };
        let pruner = {
            let node = self.clone();
            let mut stop = self.shutdown_signal();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(node.cfg.prune_interval);
                loop {
                    tokio::select! {
                        _ = ticker.tick() => node.prune().await,
                        _ = stop.changed() => break,
                    }
                }
            })
        };
        vec![link_task, leases, pruner]
    }

    /// Release every connection, then stop the loops.
    pub async fn shutdown(&self) {
        // Prevent renewal/reacquisition while releasing connections. Socket closure
        // removes routing claims even if ReleaseConnection races the stop signal.
        self.shutdown.send_replace(true);
        // Wait for publications that read the previous flag before taking the
        // connection snapshot. Later publications observe shutdown and refuse.
        drop(self.link.write().expect("link lock"));
        let ids: Vec<String> = self.connections().iter().map(|s| s.id.clone()).collect();
        for id in ids {
            self.release(&id).await;
        }
    }
}

#[async_trait]
impl Handler for Node {
    async fn runner_request(
        &self,
        request: RunnerRequest,
    ) -> Result<ServiceResponse, proto::Error> {
        let Some(connection) = self.connection(&request.connection_id) else {
            return Err(proto::Error::new(
                Code::NotLeaseHolder,
                "this node does not hold the connection",
            ));
        };
        if request.lease_generation != connection.generation || !connection.can_serve().await {
            return Err(proto::Error::new(
                Code::NotLeaseHolder,
                format!(
                    "request generation {} is not this node's generation {}",
                    request.lease_generation, connection.generation
                ),
            ));
        }
        let Some(op) = request.op else {
            return Err(proto::Error::new(Code::Unsupported, "unknown operation"));
        };
        crate::serve::handle(self, &connection, op).await
    }

    async fn connection_event(&self, event: ConnectionEvent, origin: Arc<Link>) {
        // Events carry no generation. One from a replaced link describes the
        // old connection and must not retire or reclaim its successor.
        if !self
            .link()
            .is_some_and(|current| Arc::ptr_eq(&current, &origin))
        {
            tracing::debug!(connection = %event.connection_id, "ignored a connection event from a previous link");
            return;
        }
        let Some(connection) = self.connection(&event.connection_id) else {
            return;
        };
        connection.set_view(event.state, &event.pn, &event.lid);
        tracing::info!(connection = %connection.id, state = %state_name(event.state), "connection state changed");
        match State::try_from(event.state).unwrap_or(State::Unspecified) {
            State::LoggedOut => self.retire(&connection.id).await,
            // Polymorfa no longer routes to us; claim again.
            State::Paused => {
                connection.claimed.store(false, Ordering::SeqCst);
                self.spawn_claim(connection);
            }
            _ => {}
        }
    }

    async fn connected(&self, link: Arc<Link>) {
        *self.link.write().expect("link lock") = Some(link);
        for connection in self.connections() {
            self.spawn_claim(connection);
        }
    }

    async fn disconnected(&self) {
        *self.link.write().expect("link lock") = None;
        // A new socket must claim a strictly higher generation. Relinquish
        // these fences before reconnect so the durable store increments them.
        let ids: Vec<_> = self.connections().iter().map(|s| s.id.clone()).collect();
        for id in ids {
            self.release(&id).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    use wacore_recordstore::MemoryRecordStore;

    const CONNECTION: &str = "fixture-session";

    fn node() -> Arc<Node> {
        let cfg = Config::from_toml(
            r#"
node_id = "fixture-node"
[polymorfa]
url = "ws://127.0.0.1:1/signal"
credential = "fixture-project-principal"
connections = ["fixture-session"]
[storage]
driver = "memory"
master_key = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="
[http]
listen = "127.0.0.1:0"
secret = "fixture-application-secret"
"#,
        )
        .unwrap()
        .resolve()
        .unwrap();
        Node::new(cfg, Backend::Memory(Arc::new(MemoryRecordStore::new())))
    }

    async fn acquired(node: &Node) -> (Lease, Arc<ActiveConnection>) {
        let lease = node
            .backend
            .acquire(
                CONNECTION,
                &node.lease_holder,
                now_ms(),
                node.cfg.lease_ttl_ms,
            )
            .await
            .unwrap()
            .unwrap();
        let connection = node.activate(lease.clone()).await.unwrap();
        (lease, connection)
    }

    #[tokio::test]
    async fn release_refuses_the_fence_before_waiting_for_storage() {
        let node = node();
        let (lease, connection) = acquired(&node).await;
        node.connections
            .write()
            .unwrap()
            .insert(CONNECTION.into(), connection.clone());
        // Suspend release before durable storage can acknowledge it. Even if
        // that operation later fails, acquisition must already refuse the fence.
        let held = connection.lease.lock().await;
        let mut release = std::pin::pin!(node.release(CONNECTION));
        assert!(matches!(
            release
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        ));
        assert!(connection.is_lost());
        assert!(node.connection(CONNECTION).is_none());
        assert_eq!(
            node.abandoned.read().unwrap().get(CONNECTION),
            Some(&lease.fence.generation)
        );
        drop(held);
        release.await;
        let (next, _) = acquired(&node).await;
        assert!(next.fence.generation > lease.fence.generation);
    }

    #[tokio::test]
    async fn losing_a_fence_records_refusal_before_exposing_a_missing_connection() {
        let node = node();
        let (lease, connection) = acquired(&node).await;
        node.connections
            .write()
            .unwrap()
            .insert(CONNECTION.into(), connection.clone());
        let removal_is_locked = {
            let held = node.abandoned.write().unwrap();
            let losing = {
                let node = node.clone();
                std::thread::spawn(move || {
                    node.lose(CONNECTION, lease.fence.generation, "fixture refusal")
                })
            };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while !connection.is_lost() {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::yield_now();
            }
            // Refusal is waiting for the held map. No lease tick may observe a
            // missing connection until that refusal has become visible.
            let locked = connection.is_lost() && node.connections.try_read().is_err();
            drop(held);
            losing.join().unwrap();
            locked
        };
        assert!(removal_is_locked);
        assert!(node.connection(CONNECTION).is_none());
        assert_eq!(
            node.abandoned.read().unwrap().get(CONNECTION),
            Some(&connection.generation)
        );
        *node.link.write().unwrap() = Some(Link::fixture());
        node.tick_leases().await;
        assert!(
            node.connection(CONNECTION).is_none(),
            "the refused generation was served again"
        );
        let (next, _) = acquired(&node).await;
        assert!(next.fence.generation > connection.generation);
    }

    #[tokio::test]
    async fn shutdown_refuses_a_late_acquisition_even_without_watch_receivers() {
        let node = node();
        let origin = Link::fixture();
        *node.link.write().unwrap() = Some(origin.clone());
        let (lease, connection) = acquired(&node).await;
        node.shutdown().await;
        assert!(*node.shutdown.borrow());
        assert!(!node.publish_acquired(CONNECTION, connection, &origin));
        assert!(node.connection(CONNECTION).is_none());
        node.abandon(CONNECTION, &lease).await;
    }

    #[tokio::test]
    async fn acquisition_cannot_publish_after_its_link_disconnects_or_is_replaced() {
        let node = node();
        let origin = Link::fixture();
        *node.link.write().unwrap() = Some(origin.clone());
        let (lease, connection) = acquired(&node).await;

        // Acquisition/activation awaited storage while disconnect took its
        // connection snapshot. The late result must never become a live connection.
        node.disconnected().await;
        assert!(!node.publish_acquired(CONNECTION, connection.clone(), &origin));
        assert!(node.connection(CONNECTION).is_none());
        let successor = Link::fixture();
        *node.link.write().unwrap() = Some(successor.clone());
        assert!(!node.publish_acquired(CONNECTION, connection.clone(), &origin));
        node.abandon(CONNECTION, &lease).await;

        let (_, next) = acquired(&node).await;
        assert!(node.publish_acquired(CONNECTION, next, &successor));
        node.disconnected().await;
        assert!(node.connection(CONNECTION).is_none());
    }
}
