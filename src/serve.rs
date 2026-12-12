// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Polymorfa (Softium Sarl)

//! Serving `RunnerRequest` operations with `wacore-signal-ops`.
//!
//! Nothing returned here carries plaintext, with the contract's one
//! exception: an explicitly enabled app-state key share from an own device.
//! Error messages name the failure, never content or key material.

use crate::message::{self, Event};
use crate::node::{ActiveConnection, Node};
use crate::proto::{
    self, Code, DecryptFailure, Identity, MigrateResult, PreKey, PreKeyCount, PreKeyUploadBatch,
    PreKeys, ReceiveResult, ServiceResponse, SignedPairing, Stanza, runner_request::Op,
    service_response::Result as Out,
};
use crate::resolver::{RemoteResolver, TokioRuntime, remote_bundle};
use std::sync::Arc;
use wacore::libsignal::protocol::SignalProtocolError;
use wacore::types::jid::JidExt as _;
use wacore::types::message::AddressingMode;
use wacore_binary::Jid;
use wacore_signal_ops::{
    OpsError, ReceiveKind, ReceiveRequest, Received, RetryRequest, RetryRoute,
};
use waproto::whatsapp as wa;

fn respond(result: Out) -> Result<ServiceResponse, proto::Error> {
    Ok(ServiceResponse {
        result: Some(result),
    })
}

fn invalid(message: impl Into<String>) -> proto::Error {
    proto::Error::new(Code::InvalidArgument, message)
}

fn jid(value: &str, field: &str) -> Result<Jid, proto::Error> {
    value
        .parse()
        .map_err(|_| invalid(format!("{field} is not a valid JID")))
}

pub async fn handle(
    node: &Node,
    connection: &Arc<ActiveConnection>,
    op: Op,
) -> Result<ServiceResponse, proto::Error> {
    if let Op::GetIdentity(_) = op {
        let ops = connection
            .ops_or_create()
            .await
            .map_err(|e| node.ops_error(connection, &e))?;
        let identity = ops.public_identity().await;
        return respond(Out::Identity(Identity {
            registration_id: identity.registration_id,
            identity_key: identity.identity_key.to_vec(),
            signed_pre_key_id: identity.signed_prekey.id,
            signed_pre_key: identity.signed_prekey.public_key.to_vec(),
            signed_pre_key_signature: identity.signed_prekey.signature.to_vec(),
            adv_secret: identity.adv_secret.to_vec(),
        }));
    }
    let Some(ops) = connection.ops() else {
        return Err(proto::Error::new(
            Code::ConnectionUnavailable,
            "device keys do not exist yet; GetIdentity creates them",
        ));
    };
    let fail = |e: OpsError| node.ops_error(connection, &e);
    match op {
        Op::GetIdentity(_) => unreachable!("handled above"),
        Op::Receive(receive) => self::receive(node, connection, &ops, receive, None, false).await,
        Op::StatusReceive(request) => {
            let receive = request
                .payload
                .ok_or_else(|| invalid("status payload is required"))?;
            let valid = match request.status_kind.as_str() {
                "personal" => receive.chat == "status@broadcast",
                "group" => receive.chat.ends_with("@g.us"),
                "channel" => receive.chat.ends_with("@newsletter"),
                _ => false,
            };
            if !valid {
                return Err(invalid("status scope does not match publication origin"));
            }
            self::receive(
                node,
                connection,
                &ops,
                receive,
                Some(&request.status_kind),
                request.status_session,
            )
            .await
        }
        Op::GeneratePreKeys(request) => {
            let keys = ops
                .generate_prekeys(&TokioRuntime, request.count)
                .await
                .map_err(fail)?;
            respond(Out::PreKeys(PreKeys {
                pre_keys: keys
                    .into_iter()
                    .map(|k| PreKey {
                        id: k.id,
                        public_key: k.public_key.to_vec(),
                    })
                    .collect(),
            }))
        }
        Op::MarkPreKeysUploaded(request) => {
            ops.mark_prekeys_uploaded(&request.ids)
                .await
                .map_err(fail)?;
            respond(Out::Ok(proto::Ok {}))
        }
        Op::PreparePreKeyUpload(request) => {
            let batch = ops
                .prepare_prekey_upload(&TokioRuntime, request.count)
                .await
                .map_err(fail)?;
            respond(Out::PreKeyUploadBatch(PreKeyUploadBatch {
                batch_id: batch.batch_id,
                pre_keys: batch
                    .pre_keys
                    .into_iter()
                    .map(|key| PreKey {
                        id: key.id,
                        public_key: key.public_key.to_vec(),
                    })
                    .collect(),
            }))
        }
        Op::AcknowledgePreKeyUpload(request) => {
            ops.acknowledge_prekey_upload(&request.batch_id, &request.ids)
                .await
                .map_err(fail)?;
            respond(Out::Ok(proto::Ok {}))
        }
        Op::UploadedPreKeyCount(_) => {
            let count = uploaded_prekey_count(node, connection).await?;
            respond(Out::PreKeyCount(PreKeyCount { count }))
        }
        Op::SignPairing(request) => {
            let signed = ops
                .sign_pairing(&request.device_identity_container)
                .await
                .map_err(fail)?;
            respond(Out::SignedPairing(SignedPairing {
                signed_device_identity: signed.signed_identity,
            }))
        }
        Op::SetOwnJids(request) => {
            jid(&request.pn, "pn")?;
            let lid = Some(request.lid.as_str()).filter(|l| !l.is_empty());
            ops.set_own_jids(&request.pn, lid).await.map_err(fail)?;
            respond(Out::Ok(proto::Ok {}))
        }
        Op::Resend(request) => {
            let Some(link) = node.link() else {
                return Err(proto::Error::new(Code::Unavailable, "not connected"));
            };
            let chat = jid(&request.chat, "chat")?;
            let requester = jid(&request.requester, "requester")?;
            let encryption_jid = if request.encryption_jid.is_empty() {
                requester.clone()
            } else {
                jid(&request.encryption_jid, "encryption_jid")?
            };
            let route = if request.is_group {
                RetryRoute::Group {
                    addressing_mode: match request.addressing_mode.as_str() {
                        "lid" => AddressingMode::Lid,
                        "pn" => AddressingMode::Pn,
                        _ => return Err(invalid("group addressing_mode must be pn or lid")),
                    },
                }
            } else if request.is_broadcast {
                RetryRoute::BroadcastList
            } else {
                RetryRoute::Direct {
                    recipient: if request.recipient.is_empty() {
                        None
                    } else {
                        Some(jid(&request.recipient, "recipient")?)
                    },
                }
            };
            let bundle = match &request.bundle {
                Some(b) => Some(remote_bundle(b).map_err(|e| invalid(e.to_string()))?),
                None => None,
            };
            let resolver = RemoteResolver {
                link,
                connection_id: connection.id.clone(),
                generation: connection.generation,
            };
            let node_bytes = ops
                .resend(
                    &resolver,
                    RetryRequest {
                        chat: &chat,
                        message_id: &request.message_id,
                        requester: &requester,
                        encryption_jid: &encryption_jid,
                        route,
                        retry_count: u8::try_from(request.retry_count).unwrap_or(u8::MAX),
                        bundle: bundle.as_ref(),
                    },
                )
                .await
                .map_err(fail)?;
            respond(Out::Stanza(Stanza { node: node_bytes }))
        }
        Op::ForgetIdentity(request) => {
            let user = jid(&request.user, "user")?;
            ops.forget_user(&user).await.map_err(fail)?;
            // Polymorfa is trusted to report identity changes (README), so
            // its report also releases the account's pin: the next primary
            // identity seen is pinned in its place.
            ops.forget_account_identity(&user).await.map_err(fail)?;
            respond(Out::Ok(proto::Ok {}))
        }
        Op::MigratePnToLid(request) => {
            let pn = jid(&request.pn, "pn")?;
            let lid = jid(&request.lid, "lid")?;
            let moved = ops.migrate_pn_to_lid(&pn, &lid).await.map_err(fail)?;
            respond(Out::Migrate(MigrateResult {
                moved: u32::try_from(moved).unwrap_or(u32::MAX),
            }))
        }
    }
}

/// Map a receive failure to the contract's decrypt failures.
pub fn receive_error(node: &Node, connection: &ActiveConnection, error: &OpsError) -> proto::Error {
    if error.is_fence_lost() {
        return node.ops_error(connection, error);
    }
    match error {
        OpsError::Store(_) | OpsError::Signal(SignalProtocolError::BackendError(..)) => {
            proto::Error::new(Code::Unavailable, "storage is unavailable")
        }
        OpsError::Signal(SignalProtocolError::DuplicatedMessage(..)) => {
            proto::Error::decrypt_failed(DecryptFailure::OldCounter, "message counter already used")
        }
        OpsError::Signal(
            SignalProtocolError::NoSenderKeyState(_) | SignalProtocolError::InvalidSenderKeySession,
        ) => proto::Error::decrypt_failed(
            DecryptFailure::NoSenderKey,
            "no sender key for this sender",
        ),
        OpsError::InvalidInput(message) if message.starts_with("plaintext did not decode") => {
            proto::Error::decrypt_failed(
                DecryptFailure::Undecodable,
                "decrypted payload is not a message",
            )
        }
        OpsError::NotInitialised => node.ops_error(connection, error),
        _ => proto::Error::decrypt_failed(DecryptFailure::Unspecified, "decryption failed"),
    }
}

async fn receive(
    node: &Node,
    connection: &Arc<ActiveConnection>,
    ops: &crate::node::Ops,
    receive: proto::Receive,
    status_kind: Option<&str>,
    status_session: bool,
) -> Result<ServiceResponse, proto::Error> {
    let sender = jid(&receive.sender, "sender")?;
    let address = sender.to_protocol_address();
    let kind = match receive.kind.as_str() {
        "pkmsg" => ReceiveKind::PreKey,
        "msg" => ReceiveKind::Message,
        "skmsg" => ReceiveKind::SenderKey,
        _ => return Err(invalid("kind must be pkmsg, msg or skmsg")),
    };
    let padding_version = u8::try_from(receive.padding_version)
        .map_err(|_| invalid("padding_version out of range"))?;
    let request = ReceiveRequest {
        chat: &receive.chat,
        sender: &address,
        kind,
        ciphertext: &receive.ciphertext,
        padding_version,
        is_from_me: receive.is_from_me,
        device_identity: (!receive.device_identity.is_empty())
            .then_some(receive.device_identity.as_slice()),
    };
    let result = if status_kind.is_some() {
        ops.receive_status(request, status_session).await
    } else {
        ops.receive(request).await
    };
    let received = result.map_err(|e| {
        let error = receive_error(node, connection, &e);
        tracing::info!(
            connection = %connection.id,
            message_id = %receive.message_id,
            kind = %receive.kind,
            code = error.code_enum().as_str_name(),
            "receive failed"
        );
        error
    })?;
    let message = match received {
        Received::AlreadyDelivered {
            receipt_key,
            group_status_wrapper,
        } => {
            let app_state_key_share = if node.cfg.share_app_state_keys && receive.is_from_me {
                let cutoff = crate::node::now_ms()
                    .saturating_sub(node.cfg.decrypt_buffer_retention.as_millis() as u64);
                connection
                    .replay_app_state_share(&receipt_key, cutoff)
                    .await
                    .map_err(|e| node.ops_error(connection, &e))?
            } else {
                Vec::new()
            };
            if !connection.can_serve().await {
                return Err(proto::Error::new(
                    Code::NotLeaseHolder,
                    "the lease expired before receive replay",
                ));
            }
            return respond(Out::Receive(ReceiveResult {
                status_kind: publication_kind(
                    &receive,
                    status_kind,
                    group_status_wrapper == Some(true),
                )
                .unwrap_or("")
                .to_owned(),
                already_delivered: true,
                app_state_key_share,
                ..Default::default()
            }));
        }
        Received::Message(message) => message,
    };

    let status_kind = publication_kind(
        &receive,
        status_kind,
        message.content.message.group_status_message_v2.is_set(),
    );

    // Explicit operator consent in addition to the pinned core own-device gate.
    let app_state_key_share = if node.cfg.share_app_state_keys && receive.is_from_me {
        message
            .app_state_key_share
            .as_ref()
            .map(message::encode)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if let Some(event) = event_for(node, connection, &receive, &message, status_kind) {
        let kind = event.kind;
        if let Err(e) = node.delivery.deliver(event).await {
            tracing::info!(
                connection = %connection.id,
                message_id = %receive.message_id,
                error = %e,
                "delivery not acknowledged; the message stays sealed in the buffer for redelivery"
            );
            return Err(proto::Error::new(Code::Unavailable, e.to_string()));
        }
        tracing::debug!(connection = %connection.id, message_id = %receive.message_id, kind, "delivered");
    }
    if !connection.can_serve().await {
        return Err(proto::Error::new(
            Code::NotLeaseHolder,
            "the lease expired before delivery was recorded",
        ));
    }
    // The runner has not acknowledged this response. Preserve only the share
    // before dropping buffered plaintext, so a lost reply remains replayable.
    if !app_state_key_share.is_empty() {
        connection
            .save_app_state_share(&message.receipt_key, &app_state_key_share)
            .await
            .map_err(|e| node.ops_error(connection, &e))?;
    }
    ops.mark_delivered(&message.receipt_key)
        .await
        .map_err(|e| node.ops_error(connection, &e))?;
    respond(Out::Receive(ReceiveResult {
        status_kind: status_kind.unwrap_or("").to_owned(),
        already_delivered: false,
        redelivered: message.redelivered,
        sender_key_rejected: message.sender_key_rejected,
        app_state_key_share,
    }))
}

/// The application event ID for a received payload. The receipt key keys
/// the connection's own decrypt buffer and is identical for every connection that
/// receives the same ciphertext (two connections in one group), so the event ID
/// also binds the connection: acknowledging one connection's event never completes
/// another's. Stable across redelivery to the same connection.
pub fn event_id(connection_id: &str, receipt_key: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"signal-node app event v1\0");
    hash.update((connection_id.len() as u64).to_be_bytes());
    hash.update(connection_id.as_bytes());
    hash.update(receipt_key.as_bytes());
    hex::encode(hash.finalize())
}

/// The application event for a received message, or `None` when the
/// message is protocol-only (sender keys, app-state keys, peer data
/// operations) or is history and history delivery is off.
fn publication_kind<'a>(
    receive: &proto::Receive,
    explicit: Option<&'a str>,
    group_wrapper: bool,
) -> Option<&'a str> {
    explicit
        .or_else(|| (receive.chat.ends_with("@g.us") && group_wrapper).then_some("group"))
        .or_else(|| (receive.chat == "status@broadcast").then_some("personal"))
}

fn event_for(
    node: &Node,
    connection: &ActiveConnection,
    receive: &proto::Receive,
    received: &wacore_signal_ops::ReceivedMessage,
    status_kind: Option<&str>,
) -> Option<Event> {
    let content = &received.content;
    if content.is_skdm_only {
        return None;
    }
    let status_kind = publication_kind(
        receive,
        status_kind,
        content.message.group_status_message_v2.is_set(),
    );
    let id = event_id(&connection.id, &received.receipt_key);
    let base = |kind: &'static str| Event {
        id: id.clone(),
        kind,
        connection_id: connection.id.clone(),
        status_scope: status_kind.map(str::to_owned),
        chat: receive.chat.clone(),
        sender: receive.sender.clone(),
        sender_alt: Some(receive.sender_alt.clone()).filter(|s| !s.is_empty()),
        message_id: receive.message_id.clone(),
        timestamp: receive.timestamp,
        is_from_me: receive.is_from_me,
        redelivered: received.redelivered,
        identity_changed: received.identity_changed,
        text: None,
        media: None,
        history: None,
        message_proto: String::new(),
    };
    // Protocol fields are independent of ordinary fields in waE2E.Message.
    // Preserve mixed-message content while removing protocol keys/descriptors
    // from its application protobuf (including history when consent is off).
    let mut app_message = content.message.clone();
    app_message.protocol_message = Default::default();
    app_message.sender_key_distribution_message = Default::default();
    // Context accompanies content; by itself it is not an application event.
    // Clear only the probe so mixed-message output retains its context.
    let mut content_probe = app_message.clone();
    content_probe.message_context_info = Default::default();
    let has_app_content = !message::encode(&content_probe).is_empty();
    let has_protocol_request =
        content
            .message
            .protocol_message
            .as_option()
            .is_some_and(|protocol| {
                protocol.app_state_sync_key_request.is_set()
                    || protocol.peer_data_operation_request_message.is_set()
                    || matches!(protocol.r#type, Some(wa::message::protocol_message::Type::AppStateSyncKeyShare | wa::message::protocol_message::Type::AppStateSyncKeyRequest | wa::message::protocol_message::Type::PeerDataOperationRequestMessage | wa::message::protocol_message::Type::PeerDataOperationRequestResponseMessage))
            });
    if has_protocol_request && !has_app_content {
        return None;
    }
    if let Some(protocol) = &content.protocol_message {
        if let Some(history) = &protocol.history_sync_notification
            && !has_app_content
        {
            // History comes only from this account's own devices.
            if !node.cfg.deliver_history || !receive.is_from_me {
                tracing::debug!(connection = %connection.id, "history notification not delivered (history delivery is off)");
                return None;
            }
            return Some(Event {
                history: Some(message::history_descriptor(history)),
                ..base("history.sync")
            });
        }
        if !has_app_content
            && (protocol.app_state_sync_key_share.is_some()
                || protocol.peer_data_operation_request_response.is_some())
        {
            return None;
        }
    }
    let wa_message = if has_app_content {
        &app_message
    } else {
        &content.message
    };
    let display_message = if status_kind == Some("group") {
        wa_message
            .group_status_message_v2
            .as_option()
            .and_then(|wrapped| wrapped.message.as_option())
            .unwrap_or(wa_message)
    } else {
        wa_message
    };
    Some(Event {
        text: message::text_of(display_message),
        media: message::media_of(display_message),
        message_proto: base64_of(&message::encode(wa_message)),
        history: content
            .protocol_message
            .as_ref()
            .and_then(|p| p.history_sync_notification.as_ref())
            .filter(|_| node.cfg.deliver_history && receive.is_from_me)
            .map(message::history_descriptor),
        ..base(if status_kind.is_some() {
            "status.received"
        } else {
            "message"
        })
    })
}

fn base64_of(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Surviving uploaded keys in customer-local state, not a provider pool count.
pub async fn uploaded_prekey_count(
    node: &Node,
    connection: &ActiveConnection,
) -> Result<u32, proto::Error> {
    connection
        .uploaded_prekey_count()
        .await
        .map_err(|error| node.ops_error(connection, &error))
}

#[cfg(test)]
mod tests {
    use super::event_id;

    #[test]
    fn event_ids_are_stable_per_connection_and_distinct_across_connections() {
        let receipt = "same-group-ciphertext";
        assert_eq!(event_id("alpha", receipt), event_id("alpha", receipt));
        assert_ne!(event_id("alpha", receipt), event_id("beta", receipt));
        assert_ne!(event_id("alpha", receipt), event_id("alpha", "other"));
        // Length-prefixing the connection keeps ("ab", "c…") apart from ("a", "bc…").
        assert_ne!(event_id("ab", "cd"), event_id("a", "bcd"));
        assert_eq!(event_id("alpha", receipt).len(), 64);
    }
}
