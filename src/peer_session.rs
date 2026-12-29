//! Per-connection BRC-103 session lifecycle, shared by server and client.
//!
//! [`PeerHandle`] owns one bsv-sdk [`Peer`] plus the channel ends of its
//! [`ChannelTransport`]. Inbound frames are feed-only; the server adapter takes
//! exclusive ownership of the observer receivers and drains them for the life
//! of the connection.
//!  - [`PeerHandle::emit_existing`] / [`PeerHandle::emit_existing_encoded`] —
//!    sign an application event for an **already-authenticated** session and
//!    return the `AuthMessage` to emit. Fails closed (`SessionNotFound`) if no
//!    authenticated session exists; never initiates a handshake. This is the
//!    ONLY correct primitive for server→client emits and room broadcasts.
//!
//! The bsv-sdk `Peer` owns its receive task. Observer results are asynchronous
//! and intentionally are not correlated back to individual inbound frames.
//!
//! [`Peer`]: bsv::auth::peer::Peer
//! [`ChannelTransport`]: crate::transport::ChannelTransport

use std::sync::Arc;
#[cfg(feature = "server")]
use std::time::Duration;

#[cfg(feature = "server")]
use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::error::AuthError;
#[cfg(feature = "server")]
use bsv::auth::peer::BackgroundError;
use bsv::auth::peer::Peer;
#[cfg(feature = "server")]
use bsv::auth::peer::{OnCertificateRequestReceived, OnCertificatesReceived};
#[cfg(feature = "server")]
use bsv::auth::session_manager::SessionManager;
use bsv::auth::types::AuthMessage;
#[cfg(feature = "server")]
use bsv::auth::types::{MessageType, RequestedCertificateSet};
use bsv::wallet::interfaces::WalletInterface;
use parking_lot::Mutex as SyncMutex;
use serde_json::Value;
use tokio::sync::mpsc;
#[cfg(feature = "server")]
use tokio::sync::Mutex;

use crate::transport::ChannelTransport;
use crate::wire::{encode_event_checked, DEFAULT_MAX_EVENT_PAYLOAD_BYTES};

/// Callback invoked when the underlying SDK `Peer` reports a background
/// verification or dispatch error.
#[cfg(feature = "server")]
pub(crate) type PeerErrorCallback = Arc<dyn Fn(Option<MessageType>, String) + Send + Sync>;

/// Default per-connection replay seen-nonce cap for server-owned sessions.
///
/// Sized for single-socket ordered TLS/TCP connections so 10,000 long-lived
/// sockets cannot balloon RAM into tens of gigabytes under periodic signed
/// keepalives, while leaving ample headroom for BRC-103 session rotation.
/// Override via [`crate::server::AuthSocketServer::set_seen_nonce_cap`].
#[cfg(feature = "server")]
pub const DEFAULT_SERVER_SEEN_NONCE_CAP: usize = 8_192;

/// The default session lifetime for a server `PeerHandle` that is owned by one
/// Socket.IO connection.
///
/// The connection registry drops the whole handle on transport disconnect or
/// replacement, so idle expiry is neither the ownership boundary nor needed
/// to bound its lifetime unless a host explicitly configures a finite TTL via
/// [`crate::server::AuthSocketServer::set_session_idle_ttl`]. Keeping this
/// separate from the SDK default is essential: HTTP and shared-peer callers
/// still need idle expiry to evict detached sessions. Replay state remains
/// bounded by the per-socket `seen_nonce_cap` (default:
/// [`DEFAULT_SERVER_SEEN_NONCE_CAP`]); the SDK `Peer` (rather than
/// `SessionManager` itself) admits handshakes through its 1,024-session LRU
/// cap.
#[cfg(feature = "server")]
const CONNECTION_LIFETIME_SESSION_IDLE_TTL_MS: u64 = u64::MAX;

#[cfg(feature = "server")]
fn server_session_manager(idle_ttl: Option<Duration>, seen_nonce_cap: usize) -> SessionManager {
    let ttl_ms = match idle_ttl {
        Some(ttl) => u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1),
        None => CONNECTION_LIFETIME_SESSION_IDLE_TTL_MS,
    };
    SessionManager::with_config(ttl_ms, seen_nonce_cap.max(1))
}

/// A verified application event decoded from a BRC-103 general message.
///
/// `sender` is the general message's envelope `identity_key` field — but by the
/// time it reaches here it is **self-proving**, not a bare claim. The bsv-sdk
/// `Peer` pushes onto its general-message channel only after
/// `verify_general_message` succeeds, and that verification derives its check
/// key from this exact field (`counterparty = msg.identity_key`) — so a valid
/// signature proves the sender holds the private key behind `sender`. A frame
/// with a forged `identity_key` verifies under a key the attacker cannot sign
/// for, fails, and produces no event. This is the ONLY sender value that may be
/// trusted; the same field on a *raw*, undriven `AuthMessage` is unverified.
#[derive(Debug, Clone)]
pub struct VerifiedEvent {
    /// Verified sender identity key (compressed pubkey, hex).
    pub sender: String,
    /// Application event name (e.g. `sendMessage`, `joinRoom`).
    pub event_name: String,
    /// Application event data.
    pub data: Value,
}

/// SDK-verified general-message sender and encoded application payload.
pub type VerifiedGeneralMessage = (String, Vec<u8>);
/// Take-once receiver for SDK-verified general messages.
pub type GeneralMessageReceiver = mpsc::Receiver<VerifiedGeneralMessage>;

/// Take-once observer receivers owned by a connection's long-lived pump.
pub struct PeerPumpReceivers {
    /// Outbound BRC-103 frames produced by the SDK `Peer` (boxed so Tokio's
    /// 32-slot channel slab stores 8-byte pointers instead of inline structs).
    pub outgoing: mpsc::Receiver<Box<AuthMessage>>,
    pub general: GeneralMessageReceiver,
    /// Server-registry identity of the connection these receivers belong to.
    /// Absent on a client-side `PeerHandle`, which has no connection registry.
    #[cfg(feature = "server")]
    pub(crate) connection_id: Option<crate::server::ConnectionId>,
    /// Server-side bounded single-dispatch channel for deferred events released
    /// by async certificate authorization (eliminates C-2 concurrent-sink races
    /// and unbounded channel growth).
    #[cfg(feature = "server")]
    pub(crate) released_events: Option<mpsc::Receiver<Vec<VerifiedEvent>>>,
    /// Server-side SDK background error receiver multiplexed directly into
    /// `run_connection_pump` (avoids spawning an extra idle Tokio task per socket).
    #[cfg(feature = "server")]
    pub(crate) error_rx: Option<mpsc::Receiver<BackgroundError>>,
    /// Server-side error handler callback paired with `error_rx`.
    #[cfg(feature = "server")]
    pub(crate) on_peer_error: Option<PeerErrorCallback>,
}

#[cfg(feature = "server")]
impl PeerPumpReceivers {
    /// The exact connection registration these take-once receivers belong to,
    /// or `None` when taken from a client-side [`PeerHandle`].
    #[must_use]
    pub fn connection_id(&self) -> Option<&crate::server::ConnectionId> {
        self.connection_id.as_ref()
    }
}

/// Owns a `Peer` and the channels bridging it to a Socket.IO connection.
pub struct PeerHandle<W: WalletInterface + 'static> {
    /// The SDK Peer is cloneable and internally synchronized.
    peer: Peer<W>,
    /// Push inbound `"authMessage"` frames here (Socket.IO → Peer).
    incoming_tx: mpsc::Sender<AuthMessage>,
    /// Drain Peer → Socket.IO frames here (then `emit` each as `"authMessage"`).
    ///
    /// Read by `take_pump_receivers` in every configuration — a client
    /// consumer pumps its own `PeerHandle` too.
    outgoing_rx: SyncMutex<Option<mpsc::Receiver<Box<AuthMessage>>>>,
    /// Decoded, verified BRC-103 general-message payloads with their verified
    /// sender key (app events).
    general_rx: SyncMutex<Option<GeneralMessageReceiver>>,
    /// Server-owned SDK background error receiver transferred to the connection
    /// pump instead of spawning a per-connection error task.
    #[cfg(feature = "server")]
    error_rx: SyncMutex<Option<mpsc::Receiver<BackgroundError>>>,
    #[cfg(feature = "server")]
    on_peer_error: Option<PeerErrorCallback>,
    /// Serializes server-side certificate response production on this peer.
    #[cfg(feature = "server")]
    certificate_io: Mutex<()>,
}

impl<W: WalletInterface + 'static> PeerHandle<W> {
    /// Build a fresh session for one connection.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Tokio runtime because bsv-sdk starts the
    /// Peer's background receive task during construction.
    #[must_use]
    pub fn new(wallet: W) -> Self {
        #[cfg(feature = "server")]
        {
            Self::build(
                wallet,
                None,
                false,
                None,
                DEFAULT_SERVER_SEEN_NONCE_CAP,
                None,
            )
        }
        #[cfg(not(feature = "server"))]
        {
            Self::build(wallet)
        }
    }

    /// Internal server construction path with optional idle TTL, seen-nonce
    /// cap, and error hook.
    ///
    /// The server owns this handle for exactly one Socket.IO connection. By
    /// default (`idle_ttl == None`) its session store lives until that
    /// connection is removed; hosts may also set a finite idle TTL (e.g. 24h)
    /// via [`crate::server::AuthSocketServer::set_session_idle_ttl`] and bound
    /// replay memory via [`crate::server::AuthSocketServer::set_seen_nonce_cap`].
    #[cfg(feature = "server")]
    pub(crate) fn new_for_server(
        wallet: W,
        requested: Option<RequestedCertificateSet>,
        idle_ttl: Option<Duration>,
        seen_nonce_cap: usize,
        on_peer_error: Option<PeerErrorCallback>,
    ) -> Self {
        Self::build(
            wallet,
            requested,
            true,
            idle_ttl,
            seen_nonce_cap,
            on_peer_error,
        )
    }

    fn build(
        wallet: W,
        #[cfg(feature = "server")] requested: Option<RequestedCertificateSet>,
        #[cfg(feature = "server")] server_connection_owned: bool,
        #[cfg(feature = "server")] idle_ttl: Option<Duration>,
        #[cfg(feature = "server")] seen_nonce_cap: usize,
        #[cfg(feature = "server")] on_peer_error: Option<PeerErrorCallback>,
    ) -> Self {
        let (transport, incoming_tx, outgoing_rx) = ChannelTransport::new_boxed();
        let transport = Arc::new(transport);
        #[cfg(feature = "server")]
        let peer = if server_connection_owned {
            Peer::with_session_manager(
                wallet,
                transport.clone(),
                server_session_manager(idle_ttl, seen_nonce_cap),
            )
        } else {
            Peer::new(wallet, transport.clone())
        };
        #[cfg(not(feature = "server"))]
        let peer = Peer::new(wallet, transport.clone());
        #[cfg(feature = "server")]
        if let Some(requested) = requested {
            peer.set_certificates_to_request(requested);
            // The SDK completes a certificate exchange for an empty batch only
            // when an SDK-level authorizer is configured. Admission on this
            // server is decided by [`crate::server::AuthSocketServer`]'s own
            // authorizer, after the SDK's structural validation and behind the
            // deferred-event gate, so the SDK-level decision is "structurally
            // valid ⇒ continue": it lets an empty batch reach that authorizer
            // instead of leaving the SDK session pending forever.
            peer.set_certificate_authorizer(Arc::new(|_context| {
                Box::pin(async { bsv::auth::CertificateAuthorizationDecision::Accept })
            }));
        }
        // Take-once: must be called on the fresh Peer before it is stored.
        let general_rx = peer
            .on_general_message()
            .expect("on_general_message must succeed on a fresh Peer");
        // The certificate-request observer is unused. Take and drop it so the
        // SDK's bounded observer channel can never retain stale notifications.
        drop(
            peer.on_certificate_request()
                .expect("on_certificate_request must succeed on a fresh Peer"),
        );
        let error_rx = peer
            .on_error()
            .expect("on_error must succeed on a fresh Peer");

        #[cfg(feature = "server")]
        let stored_error_rx = if server_connection_owned {
            // Server connections multiplex `error_rx` directly inside
            // `run_connection_pump`, saving 1 idle Tokio task per socket.
            Some(error_rx)
        } else {
            let mut error_rx = error_rx;
            tokio::spawn(async move {
                while let Some(background) = error_rx.recv().await {
                    tracing::warn!(
                        message_type = ?background.message_type,
                        error = %background.error,
                        "authsocket: background peer dispatch failed"
                    );
                }
            });
            None
        };
        #[cfg(not(feature = "server"))]
        {
            let mut error_rx = error_rx;
            tokio::spawn(async move {
                while let Some(background) = error_rx.recv().await {
                    tracing::warn!(
                        message_type = ?background.message_type,
                        error = %background.error,
                        "authsocket: background peer dispatch failed"
                    );
                }
            });
        }

        Self {
            peer,
            incoming_tx,
            outgoing_rx: SyncMutex::new(Some(outgoing_rx)),
            general_rx: SyncMutex::new(Some(general_rx)),
            #[cfg(feature = "server")]
            error_rx: SyncMutex::new(stored_error_rx),
            #[cfg(feature = "server")]
            on_peer_error,
            #[cfg(feature = "server")]
            certificate_io: Mutex::new(()),
        }
    }

    /// Sign pre-encoded, pre-validated application envelope bytes for an
    /// **already-authenticated** session and return the `AuthMessage`s to
    /// `emit`.
    ///
    /// Used by room and multi-recipient broadcasts so validation and JSON
    /// serialization execute **once** before fanning out across recipients.
    /// Fails closed (`SessionNotFound | NotAuthenticated`) if no authenticated
    /// session exists; never initiates a handshake.
    pub async fn emit_existing_encoded(
        &self,
        identity_key: &str,
        encoded_payload: &[u8],
    ) -> Result<Vec<AuthMessage>, AuthError> {
        let msg = self
            .peer
            .create_general_message(identity_key, encoded_payload.to_vec())
            .await?;
        Ok(vec![msg])
    }

    /// Sign an application event for an **already-authenticated** session and
    /// return the `AuthMessage`s to `emit`, enforcing `max_bytes` and TS/Go
    /// envelope validation.
    pub async fn emit_existing_checked(
        &self,
        identity_key: &str,
        event_name: &str,
        data: &Value,
        max_bytes: usize,
    ) -> Result<Vec<AuthMessage>, AuthError> {
        let payload = encode_event_checked(event_name, data, max_bytes)
            .map_err(|e| AuthError::SerializationError(e.to_string()))?;
        self.emit_existing_encoded(identity_key, &payload).await
    }

    /// Sign an application event for an **already-authenticated** session and
    /// return the `AuthMessage`s to `emit`. Fails closed: if the session for
    /// `identity_key` does not exist or is not authenticated, this returns
    /// `Err(SessionNotFound | NotAuthenticated)` and NEVER initiates a
    /// handshake — so a server emit/broadcast can only ever reach a peer that
    /// has completed mutual auth.
    pub async fn emit_existing(
        &self,
        identity_key: &str,
        event_name: &str,
        data: &Value,
    ) -> Result<Vec<AuthMessage>, AuthError> {
        self.emit_existing_checked(
            identity_key,
            event_name,
            data,
            DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
        )
        .await
    }

    /// Direct access to the owned, internally synchronized `Peer`.
    #[must_use]
    pub fn peer(&self) -> &Peer<W> {
        &self.peer
    }

    /// Register a handler for certificate requests received by this peer.
    #[cfg(feature = "server")]
    pub(crate) fn listen_for_certificates_requested(
        &self,
        callback: Arc<OnCertificateRequestReceived>,
    ) -> u64 {
        self.peer.listen_for_certificates_requested(callback)
    }

    /// Stop a certificate-request handler registered on this peer.
    #[cfg(feature = "server")]
    pub(crate) fn stop_listening_for_certificates_requested(&self, callback_id: u64) {
        self.peer
            .stop_listening_for_certificates_requested(callback_id);
    }

    /// Register the awaited certificate listener used by server authorization.
    #[cfg(feature = "server")]
    pub(crate) fn listen_for_certificates_received(
        &self,
        callback: Arc<OnCertificatesReceived>,
    ) -> u64 {
        self.peer.listen_for_certificates_received(callback)
    }

    /// Send certificates only when `identity_key` already resolves an
    /// authenticated session. The connection pump owns and emits the produced
    /// frame. This method cannot initiate a handshake: the TTL-honoring
    /// `create_general_message` preflight fails before the SDK's potentially
    /// initiating certificate-response API is called.
    #[cfg(feature = "server")]
    pub(crate) async fn send_certificate_response_existing(
        &self,
        identity_key: &str,
        certificates: Vec<VerifiableCertificate>,
    ) -> Result<(), AuthError> {
        let _guard = self.certificate_io.lock().await;
        // Prefer the TTL-honoring active-session check when already authenticated;
        // on a responder session in bsv-sdk 0.8.1+ answering `requestedCertificates`
        // from an `InitialRequest`, `is_authenticated` is still `false` while
        // `!peer_nonce.is_empty()`. Either way, fail closed with `SessionNotFound`
        // if no matching session exists so `send_certificate_response` never
        // initiates a handshake.
        if let Err(err) = self
            .peer
            .create_general_message(identity_key, Vec::new())
            .await
        {
            let has_responder_session = self
                .peer
                .session_by_identifier(identity_key)
                .await
                .is_some_and(|s| !s.is_authenticated && !s.peer_nonce.is_empty());
            if !has_responder_session {
                return Err(err);
            }
        }
        self.peer
            .send_certificate_response(identity_key, certificates)
            .await?;
        Ok(())
    }

    /// Non-blocking enqueue of one inbound frame to the SDK-owned background
    /// receive task, enforcing the [`crate::transport::MAX_PENDING_AUTH_MESSAGES`]
    /// queue cap without parking Tokio tasks.
    pub fn try_feed(
        &self,
        inbound: AuthMessage,
    ) -> Result<(), Box<mpsc::error::TrySendError<AuthMessage>>> {
        self.incoming_tx.try_send(inbound).map_err(Box::new)
    }

    /// Push one inbound frame to the SDK-owned background receive task.
    pub async fn feed(&self, inbound: AuthMessage) {
        let _ = self.incoming_tx.send(inbound).await;
    }

    /// Transfer observer ownership to the one long-lived connection pump.
    ///
    /// Take-once, and **mandatory**: `PeerHandle` has no other way to surface
    /// outbound frames or verified events, and an un-pumped handle wedges once
    /// the transport's bounded outbound channel fills. Returns `None` on a
    /// second call, and never drops one receiver if the other is absent (B-6).
    ///
    /// Available to client consumers as well as server ones. `mpc-enterprise-
    /// wallet` drives a client-side wallet lane through `PeerHandle` directly,
    /// so gating this on the `server` feature leaves that configuration able to
    /// `feed` frames in with no way to get anything back.
    #[must_use]
    pub fn take_pump_receivers(&self) -> Option<PeerPumpReceivers> {
        let mut outgoing_guard = self.outgoing_rx.lock();
        let mut general_guard = self.general_rx.lock();
        if outgoing_guard.is_none() || general_guard.is_none() {
            return None;
        }
        let outgoing = outgoing_guard.take()?;
        let general = general_guard.take()?;
        #[cfg(feature = "server")]
        let error_rx = self.error_rx.lock().take();
        Some(PeerPumpReceivers {
            outgoing,
            general,
            #[cfg(feature = "server")]
            connection_id: None,
            #[cfg(feature = "server")]
            released_events: None,
            #[cfg(feature = "server")]
            error_rx,
            #[cfg(feature = "server")]
            on_peer_error: self.on_peer_error.clone(),
        })
    }

    #[must_use]
    pub fn normalize_outbound(mut message: AuthMessage) -> AuthMessage {
        if message
            .requested_certificates
            .as_ref()
            .is_some_and(bsv::auth::types::RequestedCertificateSet::is_empty)
        {
            message.requested_certificates = None;
        }
        message
    }

    #[cfg(all(test, feature = "server"))]
    pub(crate) async fn lock_certificate_io_for_test(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.certificate_io.lock().await
    }
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;
    use bsv::auth::session_manager::{MarkSeen, DEFAULT_SESSION_IDLE_TTL_MS};
    use bsv::auth::types::PeerSession;
    use bsv::primitives::private_key::PrivateKey;
    use bsv::wallet::proto_wallet::ProtoWallet;

    fn authenticated_session() -> PeerSession {
        PeerSession {
            session_nonce: "connection-session".into(),
            peer_identity_key: "connection-peer".into(),
            peer_nonce: "peer-nonce".into(),
            is_authenticated: true,
            requested_certificates: None,
            certificates_required: false,
            certificates_validated: true,
        }
    }

    #[tokio::test]
    async fn client_peer_pump_receivers_connection_id_returns_none_without_panicking() {
        let wallet = ProtoWallet::new(
            PrivateKey::from_hex(
                "0000000000000000000000000000000000000000000000000000000000000011",
            )
            .expect("key"),
        );
        let handle = PeerHandle::new(wallet);
        let receivers = handle.take_pump_receivers().expect("receivers");
        assert!(receivers.connection_id().is_none());
    }

    #[test]
    fn server_connection_session_manager_keeps_idle_sessions_and_replay_guard() {
        let mut sessions = server_session_manager(None, DEFAULT_SERVER_SEEN_NONCE_CAP);
        let session = authenticated_session();
        sessions.add_session(session);
        sessions.touch("connection-session", 1);

        assert!(
            sessions
                .get_active_session("connection-peer", 1 + DEFAULT_SESSION_IDLE_TTL_MS + 1)
                .is_some(),
            "a server-owned session is owned by its live Socket.IO connection, not the SDK idle TTL",
        );
        assert_eq!(
            sessions.mark_message_seen("connection-session", "message-nonce", 2),
            MarkSeen::Fresh,
        );
        assert_eq!(
            sessions.mark_message_seen("connection-session", "message-nonce", 3),
            MarkSeen::Replay,
            "connection-lifetime sessions retain the SDK replay guard",
        );
    }

    #[test]
    fn server_session_manager_honors_explicit_finite_idle_ttl() {
        let ttl = Duration::from_secs(24 * 60 * 60);
        let mut sessions = server_session_manager(Some(ttl), DEFAULT_SERVER_SEEN_NONCE_CAP);
        sessions.add_session(authenticated_session());
        sessions.touch("connection-session", 1_000);

        let ttl_ms = ttl.as_millis() as u64;
        assert!(
            sessions
                .get_active_session("connection-peer", 1_000 + ttl_ms - 1)
                .is_some(),
            "session must remain active before the configured 24h TTL"
        );
        assert!(
            sessions
                .get_active_session("connection-peer", 1_000 + ttl_ms + 1)
                .is_none(),
            "session must expire once the configured finite idle TTL elapses"
        );
    }

    #[test]
    fn server_session_manager_honors_custom_seen_nonce_cap() {
        let mut sessions = server_session_manager(None, 4);
        sessions.add_session(authenticated_session());
        for i in 0..4u64 {
            assert_eq!(
                sessions.mark_message_seen("connection-session", &format!("n-{i}"), i + 1),
                MarkSeen::Fresh
            );
        }
        assert_eq!(
            sessions.mark_message_seen("connection-session", "n-0", 10),
            MarkSeen::Replay
        );
        // 5th distinct nonce hits the bounded cap of 4 and fails closed (bsv-sdk 0.8.1+).
        assert_eq!(
            sessions.mark_message_seen("connection-session", "n-4", 11),
            MarkSeen::CapExceeded
        );
        assert_eq!(
            sessions.mark_message_seen("connection-session", "n-3", 12),
            MarkSeen::Replay
        );
    }

    #[test]
    fn default_server_seen_nonce_cap_is_8192() {
        assert_eq!(DEFAULT_SERVER_SEEN_NONCE_CAP, 8_192);
    }
}
