//! Server-side authenticated room core.
//!
//! This is deliberately **Socket.IO-implementation-agnostic**: it owns the
//! per-connection [`PeerHandle`]s and room membership, and turns "emit/broadcast
//! an app event" into a list of signed `AuthMessage`s tagged with the socket id
//! to send them over. The consumer (e.g. `rust-messagebox-server`, using
//! `socketioxide`) wires the actual socket I/O to these calls:
//!
//! - on a new connection: [`AuthSocketServer::add_connection`], retaining its
//!   returned [`ConnectionId`].
//! - on an inbound `"authMessage"` event:
//!   [`AuthSocketServer::on_auth_message_for`] feeds that exact connection; the
//!   socket adapter's long-lived pump emits outbound messages and dispatches
//!   verified events.
//! - on disconnect: [`AuthSocketServer::remove_connection_if_current`].
//! - to push a live message to a room: [`AuthSocketServer::emit_to_room`], then
//!   `emit` each `(socket_id, AuthMessage)` over the matching socket.
//!
//! ## Security invariants
//!
//! - **Identity comes only from the verified sender.** A socket's identity key
//!   is set exclusively from [`VerifiedEvent::sender`] — the general message's
//!   `identity_key` field *after* the bsv-sdk `Peer` verified the signature
//!   against a key derived from that same field. A valid signature therefore
//!   proves the sender holds that key's private half; a forged envelope
//!   `identity_key` fails verification, yields no event, and never owns a room.
//!   The same field on a raw, undriven `AuthMessage` is an unverified claim.
//! - **Per-socket `Peer` isolation is the backbone.** Each connection gets its
//!   own `Peer` + `SessionManager` ([`Self::add_connection`]), so a genuine
//!   signed frame from one socket's session cannot be replayed onto another
//!   (its `your_nonce` resolves no session there). Do NOT consolidate to a
//!   shared `Peer` — the `genuine_general_frame_does_not_replay_onto_another_socket`
//!   test locks this.
//! - **Broadcasts fail closed.** [`AuthSocketServer::emit_to_room`] /
//!   [`AuthSocketServer::emit_to_socket`] sign via
//!   [`PeerHandle::emit_existing`], which requires an existing authenticated
//!   session and never initiates a handshake — an emit can only reach a socket
//!   that completed mutual auth.
//! - **No global lock across crypto.** Connection and room maps are behind
//!   brief `parking_lot::RwLock`s; per-socket handles are `Arc`s cloned out
//!   under the lock, and all Peer work (feed/sign) runs outside any map lock.
//!   Fan-out signs run concurrently (`join_all`), not in a sequential loop.
//! - **One per-connection lock order, stated on `Connection::deferred_events`.**
//!   Read it before adding a lock to any path. socketioxide spawns a task per
//!   inbound frame, so one socket's handlers run concurrently and these are
//!   blocking locks: an inversion wedges tokio workers permanently rather than
//!   parking them. That is not hypothetical — a rejection path once acquired
//!   the deferral lock while holding the session-identity guard, inverting a
//!   path that already held them the other way round.
//! - **Server-map lock order is connections, then rooms.** Replacement and
//!   compare-and-remove keep the connection-map write guard through room
//!   cleanup, so a new registration cannot appear between the generation
//!   comparison and removal of the old registration's SID memberships. No path
//!   may hold a room guard while acquiring the connection map.
//!
//! **The fix this replaces:** the old server `broadcast_to_room` did a RAW,
//! unsigned `io.to(room).emit(...)`, which only hit the client's fallback
//! receive path. Here every broadcast is a per-recipient **signed** general
//! message, so it lands on the client's authenticated primary path — instant
//! and authenticated.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::error::AuthError;
use bsv::auth::peer::OnCertificateRequestReceived;
use bsv::auth::types::{AuthMessage, MessageType, RequestedCertificateSet};
use bsv::wallet::interfaces::WalletInterface;
use futures_util::future::join_all;
use parking_lot::{Mutex, RwLock};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::peer_session::{PeerErrorCallback, PeerHandle, PeerPumpReceivers, VerifiedEvent};
use crate::wire::{is_valid_identity_key, DEFAULT_MAX_EVENT_PAYLOAD_BYTES};

/// Default maximum number of BRC-103 `initialRequest` handshakes accepted on a
/// single connection (matches Go `go-authsocket` `defaultMaxHandshakes = 8`).
///
/// An `initialRequest` is unsigned and costs the server a signature plus a
/// session entry; capping it per connection prevents unbounded CPU/session DoS
/// while still allowing normal re-handshakes. Set to `0` via
/// [`AuthSocketServer::set_max_handshakes_per_connection`] to disable.
pub const DEFAULT_MAX_HANDSHAKES_PER_CONNECTION: usize = 8;

/// Decides whether a BRC-103-verified identity may hold a connection
/// (`rust-mpc#458` D4). Consulted on each connection's first verified event.
pub type IdentityAuthorizer = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Connection caps for one server (`rust-mpc#458` D4). `0` means no cap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Sockets held at once, verified or not.
    pub max_total: usize,
    /// Sockets whose verified identity is the same key.
    pub max_per_identity: usize,
}

/// Phase in which a server-side authsocket error occurred (matches TS & Go).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerErrorPhase {
    Authentication,
    Application,
    Connection,
    Send,
}

/// Structured context accompanying an error reported to [`ServerErrorHandler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerErrorContext {
    pub phase: ServerErrorPhase,
    pub socket_id: Option<String>,
    pub event_name: Option<String>,
}

/// Hook for observing contained server-side authsocket errors (matches TS
/// `onError` and Go `OnError`).
pub type ServerErrorHandler = Arc<dyn Fn(String, ServerErrorContext) + Send + Sync>;

/// Outcome of admitting one SDK-verified general event through identity &
/// certificate policy.
enum EventAdmission {
    Admitted(Vec<VerifiedEvent>),
    Deferred,
    Rejected(String),
}

/// The blocking authorization decision returned by a server certificate
/// authorizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateAuthorizationDecision {
    /// Admit the peer and allow its verified application events to proceed.
    Accept,
    /// Reject the peer. The socketioxide adapter closes the socket and the
    /// transport-agnostic core suppresses all application events.
    Reject(String),
}

/// Current certificate-authorization state for one socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateAuthorization {
    /// This server did not request certificates; legacy behavior is unchanged.
    NotRequired,
    /// Certificates were requested and no authorization decision exists yet.
    Pending,
    /// The configured authorizer accepted certificates signed by this socket's
    /// BRC-103 session peer.
    Accepted { identity_key: String },
    /// The configured authorizer rejected this identity.
    Rejected {
        identity_key: String,
        reason: String,
    },
}

/// Default maximum time a certificate-gated connection may remain pending.
///
/// This spans the BRC-103 handshake, certificate retrieval and network round
/// trips, and the configured authorizer (which commonly performs a revocation
/// lookup). Use [`AuthSocketServer::set_certificate_authorization_timeout`] to
/// tune it before adding connections.
pub const CERTIFICATE_AUTHORIZATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum number of verified application events retained while a
/// certificate decision is pending.
pub const MAX_DEFERRED_EVENTS: usize = 32;

/// Default maximum encoded size of verified application events retained while
/// a certificate decision is pending.
///
/// This counts the sender and event-name strings plus compact serialized JSON.
/// It is an admission bound, not a measurement of resident heap memory:
/// [`serde_json::Value`] and its allocations can occupy several times their
/// encoded size.
pub const MAX_DEFERRED_EVENT_BYTES: usize = 256 * 1024;

impl CertificateAuthorization {
    /// The rejection reason, if authorization failed.
    pub fn rejection_reason(&self) -> Option<&str> {
        match self {
            Self::Rejected { reason, .. } => Some(reason),
            _ => None,
        }
    }
}

type CertificateAuthorizerFuture =
    Pin<Box<dyn Future<Output = CertificateAuthorizationDecision> + Send + 'static>>;
type CertificateAuthorizer =
    Arc<dyn Fn(String, Vec<VerifiableCertificate>) -> CertificateAuthorizerFuture + Send + Sync>;

/// One admitted batch tied to the exact connection that produced it.
#[derive(Debug)]
pub struct VerifiedEventBatch {
    connection_id: ConnectionId,
    events: Vec<VerifiedEvent>,
}

impl VerifiedEventBatch {
    fn new(connection_id: ConnectionId, events: Vec<VerifiedEvent>) -> Self {
        Self {
            connection_id,
            events,
        }
    }

    /// Exact connection registration that produced these events.
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// Consume the batch and return its admitted events.
    pub fn into_events(self) -> Vec<VerifiedEvent> {
        self.events
    }
}

impl std::ops::Deref for VerifiedEventBatch {
    type Target = [VerifiedEvent];

    fn deref(&self) -> &Self::Target {
        &self.events
    }
}

impl IntoIterator for VerifiedEventBatch {
    type Item = VerifiedEvent;
    type IntoIter = std::vec::IntoIter<VerifiedEvent>;

    fn into_iter(self) -> Self::IntoIter {
        self.events.into_iter()
    }
}

/// Future returned by a [`VerifiedEventSink`].
pub type VerifiedEventSinkFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Async consumer for application events admitted by the certificate gate.
///
/// Register one with [`AuthSocketServer::set_verified_event_sink`] before
/// starting [`AuthSocketServer::run_connection_pump`]. The connection keeps a
/// strong clone of the sink until it is removed, so the caller may drop its
/// own [`Arc`] without stopping delivery. Both events admitted immediately and
/// events released after certificate authorization use this same sink.
/// Authsocket drops a batch when its [`ConnectionId`] has already been
/// superseded; the id remains in the public batch so consumers can also fence
/// application work that spans an await. A terminal certificate transition may
/// invoke the sink with an empty batch so an adapter can observe rejection and
/// close its transport.
pub type VerifiedEventSink =
    Arc<dyn Fn(VerifiedEventBatch) -> VerifiedEventSinkFuture + Send + Sync>;
type WeakVerifiedEventSink =
    Weak<dyn Fn(VerifiedEventBatch) -> VerifiedEventSinkFuture + Send + Sync>;

/// A transport-agnostic connection pump could not be started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionPumpError {
    /// The socket id no longer names a registered connection.
    ConnectionUnavailable(String),
    /// No admitted-event consumer was registered for the connection.
    VerifiedEventSinkNotRegistered(String),
}

impl std::fmt::Display for ConnectionPumpError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConnectionUnavailable(socket_id) => {
                write!(formatter, "connection is unavailable: {socket_id}")
            }
            Self::VerifiedEventSinkNotRegistered(socket_id) => write!(
                formatter,
                "verified-event sink is not registered for connection: {socket_id}"
            ),
        }
    }
}

impl std::error::Error for ConnectionPumpError {}

/// Stable identity of one connection registration.
///
/// Socket ids may be reused. The generation distinguishes successive
/// registrations that use the same transport-level id.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionId {
    socket_id: String,
    generation: u64,
}

impl ConnectionId {
    /// Transport-level socket id shared by reconnects and replacements.
    pub fn socket_id(&self) -> &str {
        &self.socket_id
    }

    /// Server-wide monotonically increasing registration generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

#[derive(Default)]
struct DeferredEvents {
    events: Vec<VerifiedEvent>,
    bytes: usize,
}

impl DeferredEvents {
    fn clear(&mut self) {
        self.events.clear();
        self.bytes = 0;
    }

    fn take(&mut self) -> Vec<VerifiedEvent> {
        self.bytes = 0;
        std::mem::take(&mut self.events)
    }
}

#[derive(Default)]
struct ByteCounter(usize);

impl Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn deferred_event_bytes(event: &VerifiedEvent) -> usize {
    let mut counter = ByteCounter(event.sender.len().saturating_add(event.event_name.len()));
    // Serializing a serde_json::Value cannot fail with this infallible writer.
    serde_json::to_writer(&mut counter, &event.data).expect("Value serialization is infallible");
    counter.0
}

/// Server-wide listener for inbound certificate requests.
///
/// Arguments are `(socket_id, requester_identity_key, requested_certificates)`.
/// Like the SDK listener, this callback is synchronous and may spawn async work
/// that calls [`AuthSocketServer::send_certificate_response`].
pub type OnCertificatesRequested =
    dyn Fn(String, String, RequestedCertificateSet) + Send + Sync + 'static;

struct Connection<W: WalletInterface + 'static> {
    id: ConnectionId,
    active: AtomicBool,
    lifecycle_changed: tokio::sync::Notify,
    handle: PeerHandle<W>,
    /// Set exclusively from a verified general-message sender — never from the
    /// unverified envelope claim. Write-once per connection.
    identity_key: RwLock<Option<String>>,
    /// Whether this connection passed identity-policy admission (`IdentityAuthorizer`
    /// and `ConnectionLimits::max_per_identity`).
    identity_admitted: AtomicBool,
    /// Terminal rejection by identity/handshake policy (authorizer denial,
    /// per-identity cap, identity change on one socket, handshake cap, or
    /// handshake timeout).
    identity_rejected: AtomicBool,
    /// Number of inbound `InitialRequest` frames processed on this connection.
    handshakes: AtomicUsize,
    max_handshakes: usize,
    max_event_payload_bytes: usize,
    handshake_deadline: Option<Instant>,
    handshake_completed: AtomicBool,
    /// Issue #6 defense-in-depth: while `Some(queue)`, inbound certificate
    /// request listener notifications triggered during `InitialRequest` are
    /// buffered until `InitialResponse` finishes emitting so the server's
    /// `CertificateResponse` cannot overtake `InitialResponse` on the wire.
    pending_certificate_requests: Mutex<Option<Vec<(String, RequestedCertificateSet)>>>,
    /// Identity recorded by the SDK for this socket's successfully processed
    /// responder-side BRC-103 session. Certificate responses must be signed by
    /// this same key before application authorization can accept them.
    session_peer_identity_key: RwLock<Option<String>>,
    certificate_authorization: RwLock<CertificateAuthorization>,
    certificate_deadline: Option<Instant>,
    certificate_timeout: Option<Duration>,
    max_deferred_events: usize,
    max_deferred_event_bytes: usize,
    /// Serializes short authorization transitions with pending-event deferral.
    /// It is never held across an await, so a hung authorizer cannot strand
    /// concurrent frame handlers behind it.
    ///
    /// Per-connection blocking locks follow one order: snapshot and release
    /// `session_peer_identity_key` first; then, when a transition needs more
    /// than one lock, take `deferred_events`, `certificate_authorization`, and
    /// `identity_key` in that order. Never nest the session-identity lock with
    /// any of the transition locks.
    deferred_events: Mutex<DeferredEvents>,
    /// Claims the one consumer-authorizer future allowed for this Pending
    /// decision. The claim is acquired under `deferred_events` before awaiting
    /// and cleared by every terminal transition.
    certificate_authorizer_in_flight: AtomicBool,
    /// SDK callback id for the bridge to the server-wide listener registry.
    certificate_request_bridge_id: RwLock<Option<u64>>,
    /// Installed by the socket adapter. Kept for public registration lifetime.
    verified_event_sink: RwLock<Option<WeakVerifiedEventSink>>,
    /// Public registration owns the sink for the connection lifetime. Keeping
    /// this separate from the weak callback reference also lets internal test
    /// pumps retain their deliberately scoped sink ownership.
    owned_verified_event_sink: RwLock<Option<VerifiedEventSink>>,
    /// Single-dispatch channel (C-2): asynchronous certificate decisions push
    /// released deferred batches (or an empty batch on terminal rejection) here
    /// so [`AuthSocketServer::run_connection_pump`] invokes `verified_event_sink`
    /// strictly sequentially without racing live `general` events.
    released_events_tx: mpsc::UnboundedSender<Vec<VerifiedEvent>>,
    released_events_rx: Mutex<Option<mpsc::UnboundedReceiver<Vec<VerifiedEvent>>>>,
    #[cfg(test)]
    test_pump: tokio::sync::Mutex<Option<TestPumpState>>,
}

impl<W: WalletInterface + 'static> Connection<W> {
    fn is_emittable(&self) -> bool {
        if !self.active.load(Ordering::Acquire) || self.identity_rejected.load(Ordering::Acquire) {
            return false;
        }
        matches!(
            *self.certificate_authorization.read(),
            CertificateAuthorization::NotRequired | CertificateAuthorization::Accepted { .. }
        )
    }

    fn is_rejected(&self) -> bool {
        self.identity_rejected.load(Ordering::Acquire)
            || matches!(
                *self.certificate_authorization.read(),
                CertificateAuthorization::Rejected { .. }
            )
    }
}

struct CertificateAuthorizerInFlightGuard<W: WalletInterface + 'static> {
    conn: Weak<Connection<W>>,
}

impl<W: WalletInterface + 'static> CertificateAuthorizerInFlightGuard<W> {
    fn new(conn: &Arc<Connection<W>>) -> Self {
        Self {
            conn: Arc::downgrade(conn),
        }
    }
}

impl<W: WalletInterface + 'static> Drop for CertificateAuthorizerInFlightGuard<W> {
    fn drop(&mut self) {
        // Invariant: no cancellation of the authorizer, from any cause, may
        // leave `certificate_authorizer_in_flight` set.
        if let Some(conn) = self.conn.upgrade() {
            conn.certificate_authorizer_in_flight
                .store(false, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
struct TestPumpState {
    receivers: PeerPumpReceivers,
    released_rx: tokio::sync::mpsc::UnboundedReceiver<VerifiedEvent>,
    _sink: VerifiedEventSink,
}

/// Owns all authenticated connections + room membership for one server.
pub struct AuthSocketServer<W: WalletInterface + 'static> {
    /// Serializes connection-cap and per-identity admission checks.
    ///
    /// Server-map lock order: `admission` -> `conns` -> `rooms`.
    admission: Mutex<()>,
    /// socket id -> connection. Brief lock only — handles are cloned out as
    /// `Arc`s and all Peer work happens outside this lock.
    conns: RwLock<HashMap<String, Arc<Connection<W>>>>,
    /// room id -> set of socket ids.
    rooms: RwLock<HashMap<String, HashSet<String>>>,
    /// Applied to every Peer created after configuration, matching AuthFetch's
    /// per-peer wiring pattern.
    certificates_to_request: RwLock<Option<RequestedCertificateSet>>,
    /// Awaited by the SDK's certificate listener. No deferred application
    /// event is released until it accepts.
    certificate_authorizer: RwLock<Option<CertificateAuthorizer>>,
    /// Snapshotted by each newly-created connection.
    certificate_authorization_timeout: RwLock<Duration>,
    /// Snapshotted by each newly-created connection.
    certificate_authorization_deferral_limits: RwLock<(usize, usize)>,
    certificate_request_listeners: Arc<RwLock<HashMap<u64, Arc<OnCertificatesRequested>>>>,
    certificate_request_listener_id: AtomicU64,
    connection_generation: AtomicU64,
    identity_authorizer: RwLock<Option<IdentityAuthorizer>>,
    connection_limits: RwLock<ConnectionLimits>,
    session_idle_ttl: RwLock<Option<Duration>>,
    max_handshakes_per_connection: RwLock<usize>,
    handshake_timeout: RwLock<Option<Duration>>,
    max_event_payload_bytes: RwLock<usize>,
    fast_fail_on_certificate_error: AtomicBool,
    on_error: Arc<RwLock<Option<ServerErrorHandler>>>,
}

impl<W: WalletInterface + 'static> Default for AuthSocketServer<W> {
    fn default() -> Self {
        Self::new()
    }
}

impl<W: WalletInterface + 'static> AuthSocketServer<W> {
    pub fn new() -> Self {
        Self {
            admission: Mutex::new(()),
            conns: RwLock::new(HashMap::new()),
            rooms: RwLock::new(HashMap::new()),
            certificates_to_request: RwLock::new(None),
            certificate_authorizer: RwLock::new(None),
            certificate_authorization_timeout: RwLock::new(CERTIFICATE_AUTHORIZATION_TIMEOUT),
            certificate_authorization_deferral_limits: RwLock::new((
                MAX_DEFERRED_EVENTS,
                MAX_DEFERRED_EVENT_BYTES,
            )),
            certificate_request_listeners: Arc::new(RwLock::new(HashMap::new())),
            certificate_request_listener_id: AtomicU64::new(0),
            connection_generation: AtomicU64::new(0),
            identity_authorizer: RwLock::new(None),
            connection_limits: RwLock::new(ConnectionLimits::default()),
            session_idle_ttl: RwLock::new(None),
            max_handshakes_per_connection: RwLock::new(DEFAULT_MAX_HANDSHAKES_PER_CONNECTION),
            handshake_timeout: RwLock::new(None),
            max_event_payload_bytes: RwLock::new(DEFAULT_MAX_EVENT_PAYLOAD_BYTES),
            fast_fail_on_certificate_error: AtomicBool::new(false),
            on_error: Arc::new(RwLock::new(None)),
        }
    }

    /// Gate verified identities on first authenticated event (`rust-mpc#458` D4).
    /// Returning `false` rejects the connection before any application event is
    /// dispatched.
    pub fn set_identity_authorizer(&self, auth: IdentityAuthorizer) {
        *self.identity_authorizer.write() = Some(auth);
    }

    /// Cap total and per-identity connections (`rust-mpc#458` D4). `0` means
    /// unlimited.
    pub fn set_connection_limits(&self, limits: ConnectionLimits) {
        *self.connection_limits.write() = limits;
    }

    /// Current number of tracked connections.
    pub fn connection_count(&self) -> usize {
        self.conns.read().len()
    }

    /// Configure an explicit idle TTL for server-side BRC-103 sessions created
    /// for subsequent connections. `None` (the default) disables idle expiry
    /// (`u64::MAX` ms), matching long-lived Socket.IO connections that rely on
    /// transport/keepalive liveness.
    pub fn set_session_idle_ttl(&self, ttl: Option<Duration>) {
        if let Some(d) = ttl {
            assert!(!d.is_zero(), "session idle TTL must be non-zero");
        }
        *self.session_idle_ttl.write() = ttl;
    }

    /// Cap inbound `InitialRequest` handshakes per connection (default:
    /// [`DEFAULT_MAX_HANDSHAKES_PER_CONNECTION`], `0` disables the cap).
    /// Snapshotted when each connection is added.
    pub fn set_max_handshakes_per_connection(&self, max_handshakes: usize) {
        *self.max_handshakes_per_connection.write() = max_handshakes;
    }

    /// Configure a maximum deadline for completing the initial BRC-103
    /// handshake on subsequently created connections. `None` (default) disables
    /// the standalone handshake timeout.
    pub fn set_handshake_timeout(&self, timeout: Option<Duration>) {
        if let Some(d) = timeout {
            assert!(!d.is_zero(), "handshake timeout must be non-zero");
        }
        *self.handshake_timeout.write() = timeout;
    }

    /// Configure the maximum decoded/encoded application event payload size in
    /// bytes (default: [`DEFAULT_MAX_EVENT_PAYLOAD_BYTES`], `0` disables the
    /// size cap). Snapshotted when each connection is added.
    pub fn set_max_event_payload_bytes(&self, max_bytes: usize) {
        *self.max_event_payload_bytes.write() = max_bytes;
    }

    /// When `true`, an SDK-level certificate verification error on a `Pending`
    /// connection immediately transitions it to `Rejected` and terminates the
    /// connection instead of waiting for the certificate authorization deadline.
    /// Defaults to `false` to preserve retry/deadline behavior for existing
    /// consumers.
    pub fn set_fast_fail_on_certificate_error(&self, fast_fail: bool) {
        self.fast_fail_on_certificate_error
            .store(fast_fail, Ordering::Relaxed);
    }

    /// Register a hook for observing contained server-side errors (matches TS
    /// `onError` and Go `OnError`).
    pub fn set_on_error(&self, handler: ServerErrorHandler) {
        *self.on_error.write() = Some(handler);
    }

    pub(crate) fn report_error(&self, message: impl Into<String>, context: ServerErrorContext) {
        Self::report_error_with(&self.on_error, message.into(), context);
    }

    fn report_error_with(
        on_error: &RwLock<Option<ServerErrorHandler>>,
        message: String,
        context: ServerErrorContext,
    ) {
        let handler = on_error.read().clone();
        if let Some(handler) = handler {
            if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handler(message, context);
            })) {
                let msg = payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("non-string panic");
                tracing::error!(panic = %msg, "authsocket: server on_error handler panicked");
            }
        }
    }

    /// Set certificate types that every subsequently-created peer requests in
    /// its BRC-103 handshake. Existing connections keep their original Peer
    /// configuration.
    pub fn set_certificates_to_request(&self, requested: RequestedCertificateSet) {
        *self.certificates_to_request.write() = Some(requested);
    }

    /// Set the pending certificate-authorization deadline for subsequently
    /// created connections. Existing connections retain their snapshotted
    /// deadline. Configure this before [`crate::server_io::attach`].
    pub fn set_certificate_authorization_timeout(&self, timeout: Duration) {
        assert!(
            !timeout.is_zero(),
            "certificate authorization timeout must be non-zero"
        );
        *self.certificate_authorization_timeout.write() = timeout;
    }

    /// Set the pending-event admission limits for subsequently-created
    /// connections. Existing connections retain their snapshotted limits.
    ///
    /// The defaults are [`MAX_DEFERRED_EVENTS`] and
    /// [`MAX_DEFERRED_EVENT_BYTES`]. A pending peer is terminally rejected when
    /// either limit would be exceeded. The standard client sends a verified
    /// `authenticated` keepalive every 10 seconds even before
    /// `authenticationSuccess`, so authorization timeouts around 320 seconds
    /// or longer can require a larger event limit. Raising either limit trades
    /// a larger per-connection resource budget for a longer pending window.
    /// The byte limit counts encoded JSON, not the larger resident footprint
    /// of the retained [`serde_json::Value`] tree.
    pub fn set_certificate_authorization_deferral_limits(
        &self,
        max_events: usize,
        max_encoded_bytes: usize,
    ) {
        assert!(max_events > 0, "maximum deferred events must be non-zero");
        assert!(
            max_encoded_bytes > 0,
            "maximum deferred encoded bytes must be non-zero"
        );
        *self.certificate_authorization_deferral_limits.write() = (max_events, max_encoded_bytes);
    }

    /// Register the async accept/reject decision for received certificates.
    ///
    /// The future is awaited by the SDK certificate listener. While a requested
    /// certificate decision is pending, verified application events are
    /// suppressed. Rejection is terminal for the core connection and is also
    /// exposed through [`Self::certificate_authorization`]; [`crate::server_io::attach`]
    /// closes the corresponding socket immediately.
    pub fn set_certificate_authorizer<F, Fut>(&self, authorizer: F)
    where
        F: Fn(String, Vec<VerifiableCertificate>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = CertificateAuthorizationDecision> + Send + 'static,
    {
        *self.certificate_authorizer.write() = Some(Arc::new(move |identity, certificates| {
            Box::pin(authorizer(identity, certificates))
        }));
    }

    /// Register a freshly-connected socket with its own BRC-103 session,
    /// enforcing [`ConnectionLimits::max_total`]. Returns `None` if the server
    /// is already at its total connection cap.
    pub fn try_add_connection(
        &self,
        socket_id: impl Into<String>,
        wallet: W,
    ) -> Option<ConnectionId> {
        let socket_id = socket_id.into();
        let _guard = self.admission.lock();
        let max_total = self.connection_limits.read().max_total;
        if max_total > 0 {
            let conns = self.conns.read();
            if conns.len() >= max_total && !conns.contains_key(&socket_id) {
                return None;
            }
        }
        Some(self.add_connection_inner(socket_id, wallet))
    }

    /// Register a freshly-connected socket with its own BRC-103 session.
    /// `wallet` is the server wallet (e.g. a `ProtoWallet` over the server key).
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime because bsv-sdk starts the per-connection
    /// Peer's background receive task during construction.
    pub fn add_connection(&self, socket_id: impl Into<String>, wallet: W) -> ConnectionId {
        let socket_id = socket_id.into();
        let _guard = self.admission.lock();
        self.add_connection_inner(socket_id, wallet)
    }

    fn add_connection_inner(&self, socket_id: String, wallet: W) -> ConnectionId {
        let generation = self
            .connection_generation
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .expect("authsocket connection generation exhausted");
        let id = ConnectionId {
            socket_id: socket_id.clone(),
            generation,
        };
        let requested = self.certificates_to_request.read().clone();
        let authorizer = self.certificate_authorizer.read().clone();
        let has_authorizer = authorizer.is_some();
        let authorization_timeout = *self.certificate_authorization_timeout.read();
        let (max_deferred_events, max_deferred_event_bytes) =
            *self.certificate_authorization_deferral_limits.read();
        let idle_ttl = *self.session_idle_ttl.read();
        let max_handshakes = *self.max_handshakes_per_connection.read();
        let max_event_payload_bytes = *self.max_event_payload_bytes.read();
        let handshake_deadline = self.handshake_timeout.read().map(|d| Instant::now() + d);
        let fast_fail = self.fast_fail_on_certificate_error.load(Ordering::Relaxed);
        let (authorization, certificate_deadline) = match (requested.is_some(), has_authorizer) {
            (_, true) => (
                CertificateAuthorization::Pending,
                Some(Instant::now() + authorization_timeout),
            ),
            (true, false) => {
                tracing::error!(socket = %socket_id,
                    "authsocket: certificates requested without a certificate authorizer; connection rejected");
                (
                    CertificateAuthorization::Rejected {
                        identity_key: String::new(),
                        reason: "server requested certificates but no certificate authorizer is configured"
                            .into(),
                    },
                    None,
                )
            }
            (false, false) => (CertificateAuthorization::NotRequired, None),
        };
        let (released_events_tx, released_events_rx) = mpsc::unbounded_channel();
        let on_error_slot = self.on_error.clone();
        let err_sid = socket_id.clone();
        let err_conn_slot: Arc<RwLock<Option<Weak<Connection<W>>>>> = Arc::new(RwLock::new(None));
        let err_conn_slot_cb = err_conn_slot.clone();
        let peer_error_cb: PeerErrorCallback = Arc::new(move |msg_type, err_msg: String| {
            Self::report_error_with(
                &on_error_slot,
                err_msg.clone(),
                ServerErrorContext {
                    phase: ServerErrorPhase::Authentication,
                    socket_id: Some(err_sid.clone()),
                    event_name: None,
                },
            );
            if fast_fail {
                let lower = err_msg.to_ascii_lowercase();
                let is_cert_error = msg_type
                    == Some(bsv::auth::types::MessageType::CertificateResponse)
                    || lower.contains("certificate")
                    || lower.contains("certifier");
                if is_cert_error {
                    if let Some(conn) = err_conn_slot_cb.read().as_ref().and_then(Weak::upgrade) {
                        let transitioned =
                            Self::reject_pending_certificate_response(&conn, err_msg);
                        if transitioned && conn.active.load(Ordering::Acquire) {
                            let _ = conn.released_events_tx.send(Vec::new());
                        }
                    }
                }
            }
        });
        let listeners = self.certificate_request_listeners.read();
        let conn = Arc::new(Connection {
            id: id.clone(),
            active: AtomicBool::new(true),
            lifecycle_changed: tokio::sync::Notify::new(),
            handle: PeerHandle::new_for_server(wallet, requested, idle_ttl, Some(peer_error_cb)),
            identity_key: RwLock::new(None),
            identity_admitted: AtomicBool::new(false),
            identity_rejected: AtomicBool::new(false),
            handshakes: AtomicUsize::new(0),
            max_handshakes,
            max_event_payload_bytes,
            handshake_deadline,
            handshake_completed: AtomicBool::new(false),
            pending_certificate_requests: Mutex::new(Some(Vec::new())),
            session_peer_identity_key: RwLock::new(None),
            certificate_authorization: RwLock::new(authorization),
            certificate_deadline,
            certificate_timeout: has_authorizer.then_some(authorization_timeout),
            max_deferred_events,
            max_deferred_event_bytes,
            deferred_events: Mutex::new(DeferredEvents::default()),
            certificate_authorizer_in_flight: AtomicBool::new(false),
            certificate_request_bridge_id: RwLock::new(None),
            verified_event_sink: RwLock::new(None),
            owned_verified_event_sink: RwLock::new(None),
            released_events_tx,
            released_events_rx: Mutex::new(Some(released_events_rx)),
            #[cfg(test)]
            test_pump: tokio::sync::Mutex::new(None),
        });
        *err_conn_slot.write() = Some(Arc::downgrade(&conn));
        let weak_conn: Weak<Connection<W>> = Arc::downgrade(&conn);
        conn.handle.listen_for_certificates_received(Arc::new(
            move |identity_key, certificates| {
                let weak_conn = weak_conn.clone();
                let authorizer = authorizer.clone();
                Box::pin(async move {
                    // The SDK awaits this callback under its own short listener
                    // deadline. Policy may legitimately run for minutes, so the
                    // callback only transfers ownership to a detached task.
                    // The decision pushes released events (or an empty terminal
                    // batch on rejection) onto `conn.released_events_tx` under
                    // `deferred_events` so the connection pump dispatches them
                    // strictly sequentially before any newer general event.
                    let _authorization_task = tokio::spawn(async move {
                        let _ = Self::authorize_verified_certificates_with(
                            weak_conn,
                            authorizer,
                            identity_key,
                            certificates,
                        )
                        .await;
                    });
                    Ok(())
                })
            },
        ));
        // Listener check, bridge installation, and insertion are one atomic
        // critical section with respect to listen/stop operations.
        let mut conns = self.conns.write();
        if !listeners.is_empty() {
            self.install_certificate_request_bridge(&socket_id, &conn);
        }
        let replaced = conns.get(&socket_id).cloned();
        if let Some(replaced) = &replaced {
            Self::deactivate_connection(replaced);
        }
        conns.insert(socket_id.clone(), conn);
        if replaced.is_some() {
            self.remove_room_memberships(&socket_id);
        }
        id
    }

    /// Check identity policy (authorizer + `max_per_identity`) for `socket_id`
    /// and `identity`. Provided for compatibility with consumers that check
    /// admission explicitly; `AuthSocketServer` also enforces the same policy
    /// automatically before dispatching verified events.
    pub fn admit_identity(&self, socket_id: &str, identity: &str) -> bool {
        let Some(conn) = self.conn(socket_id) else {
            return false;
        };
        self.admit_identity_for_conn(&conn, identity).is_ok()
    }

    fn admit_identity_for_conn(&self, conn: &Connection<W>, identity: &str) -> Result<(), String> {
        if !is_valid_identity_key(identity) {
            return Err("invalid verified identity key".into());
        }
        if conn.identity_rejected.load(Ordering::Acquire) {
            return Err("connection rejected by identity policy".into());
        }
        if conn.identity_admitted.load(Ordering::Acquire) {
            let bound = conn.identity_key.read();
            if bound.as_deref() == Some(identity) {
                return Ok(());
            }
            drop(bound);
            conn.identity_rejected.store(true, Ordering::Release);
            let mut deferred = conn.deferred_events.lock();
            let mut auth = conn.certificate_authorization.write();
            if !matches!(*auth, CertificateAuthorization::Rejected { .. }) {
                *auth = CertificateAuthorization::Rejected {
                    identity_key: identity.to_string(),
                    reason: "verified sender identity changed on one socket".into(),
                };
                conn.certificate_authorizer_in_flight
                    .store(false, Ordering::SeqCst);
                deferred.clear();
            }
            return Err("verified sender identity changed on one socket".into());
        }

        let _guard = self.admission.lock();
        if conn.identity_rejected.load(Ordering::Acquire) {
            return Err("connection rejected by identity policy".into());
        }
        if conn.identity_admitted.load(Ordering::Acquire) {
            let bound = conn.identity_key.read();
            return if bound.as_deref() == Some(identity) {
                Ok(())
            } else {
                drop(bound);
                conn.identity_rejected.store(true, Ordering::Release);
                Err("verified sender identity changed on one socket".into())
            };
        }
        if let Some(existing) = conn.identity_key.read().as_deref() {
            if existing != identity {
                conn.identity_rejected.store(true, Ordering::Release);
                return Err("verified sender identity changed on one socket".into());
            }
        }

        let authorizer = self.identity_authorizer.read().clone();
        if let Some(auth) = authorizer {
            if !auth(identity) {
                conn.identity_rejected.store(true, Ordering::Release);
                return Err("identity rejected by identity authorizer".into());
            }
        }

        let max_per_identity = self.connection_limits.read().max_per_identity;
        if max_per_identity > 0 {
            let conns = self.conns.read();
            let current = conns
                .values()
                .filter(|other| {
                    other.id != conn.id
                        && other.active.load(Ordering::Acquire)
                        && !other.identity_rejected.load(Ordering::Acquire)
                        && other.identity_key.read().as_deref() == Some(identity)
                })
                .count();
            if current >= max_per_identity {
                conn.identity_rejected.store(true, Ordering::Release);
                return Err(format!(
                    "per-identity connection limit exceeded ({max_per_identity})"
                ));
            }
        }

        *conn.identity_key.write() = Some(identity.to_string());
        conn.identity_admitted.store(true, Ordering::Release);
        Ok(())
    }

    /// Whether this registration has been terminally rejected by certificate,
    /// identity, or handshake policy.
    pub fn is_rejected_for(&self, id: &ConnectionId) -> bool {
        let Some(conn) = self.conn_for_id(id) else {
            return true;
        };
        Self::expire_connection(&conn);
        conn.is_rejected()
    }

    /// Drop whichever connection currently owns `socket_id` and its rooms.
    ///
    /// Transport callbacks tied to a particular physical connection should use
    /// [`Self::remove_connection_if_current`] instead, because socket ids may be
    /// reused before an old callback runs.
    pub fn remove_connection(&self, socket_id: &str) {
        let mut conns = self.conns.write();
        if let Some(conn) = conns.get(socket_id) {
            Self::deactivate_connection(conn);
        }
        conns.remove(socket_id);
        self.remove_room_memberships(socket_id);
    }

    fn deactivate_connection(conn: &Connection<W>) {
        conn.active.store(false, Ordering::Release);
        conn.lifecycle_changed.notify_one();
    }

    fn remove_room_memberships(&self, socket_id: &str) {
        let mut rooms = self.rooms.write();
        for members in rooms.values_mut() {
            members.remove(socket_id);
        }
        rooms.retain(|_, m| !m.is_empty());
    }

    /// Remove a connection and its rooms only if this registration still owns
    /// its socket id. Returns `false` for late teardown from a superseded
    /// connection and leaves replacement state untouched.
    pub fn remove_connection_if_current(&self, id: &ConnectionId) -> bool {
        let mut conns = self.conns.write();
        let removed = match conns.get(id.socket_id()) {
            Some(conn) if conn.id == *id => {
                Self::deactivate_connection(conn);
                conns.remove(id.socket_id())
            }
            _ => None,
        };
        let Some(conn) = removed else {
            return false;
        };
        drop(conn);
        self.remove_room_memberships(id.socket_id());
        true
    }

    /// Whether this registration still owns its socket id.
    pub fn is_current_connection(&self, id: &ConnectionId) -> bool {
        self.conns
            .read()
            .get(id.socket_id())
            .is_some_and(|conn| conn.id == *id)
    }

    /// Whether `id` has been superseded by a newer registration of the same
    /// socket id. An absent socket is not a replacement.
    pub fn is_connection_superseded(&self, id: &ConnectionId) -> bool {
        self.conns
            .read()
            .get(id.socket_id())
            .is_some_and(|conn| conn.id != *id)
    }

    /// Look up a connection handle (brief lock, `Arc` cloned out).
    fn conn(&self, socket_id: &str) -> Option<Arc<Connection<W>>> {
        self.conns.read().get(socket_id).cloned()
    }

    fn conn_for_id(&self, id: &ConnectionId) -> Option<Arc<Connection<W>>> {
        self.conns
            .read()
            .get(id.socket_id())
            .filter(|conn| conn.id == *id)
            .cloned()
    }

    /// Current certificate authorization state for `socket_id`.
    pub fn certificate_authorization(&self, socket_id: &str) -> Option<CertificateAuthorization> {
        let conn = self.conn(socket_id)?;
        Self::expire_connection(&conn);
        let authorization = conn.certificate_authorization.read().clone();
        Some(authorization)
    }

    /// Current authorization state only if this registration is still current.
    pub fn certificate_authorization_for(
        &self,
        id: &ConnectionId,
    ) -> Option<CertificateAuthorization> {
        let conn = self.conn_for_id(id)?;
        Self::expire_connection(&conn);
        let authorization = conn.certificate_authorization.read().clone();
        Some(authorization)
    }

    /// Transition an overdue `Pending` connection to terminal rejection.
    /// Returns `true` only when this call performed the transition.
    pub fn expire_certificate_authorization(&self, socket_id: &str) -> bool {
        let Some(conn) = self.conn(socket_id) else {
            return false;
        };
        Self::expire_connection(&conn)
    }

    fn expire_connection(conn: &Connection<W>) -> bool {
        if !matches!(conn.certificate_deadline, Some(deadline) if Instant::now() >= deadline) {
            return false;
        }
        let mut deferred = conn.deferred_events.lock();
        let mut authorization = conn.certificate_authorization.write();
        if !matches!(*authorization, CertificateAuthorization::Pending) {
            return false;
        }
        *authorization = CertificateAuthorization::Rejected {
            identity_key: conn.identity_key.read().clone().unwrap_or_default(),
            reason: format!(
                "certificate authorization timed out after {}s",
                conn.certificate_timeout.unwrap_or_default().as_secs_f64()
            ),
        };
        conn.certificate_authorizer_in_flight
            .store(false, Ordering::SeqCst);
        deferred.clear();
        drop(authorization);
        drop(deferred);
        true
    }

    /// Register a server-wide certificate-request listener and install an SDK
    /// listener bridge on every current and future peer. While at least one
    /// listener is registered, SDK auto-response is overridden, matching
    /// `Peer::listen_for_certificates_requested`.
    pub fn listen_for_certificates_requested(&self, callback: Arc<OnCertificatesRequested>) -> u64 {
        let id = self
            .certificate_request_listener_id
            .fetch_add(1, Ordering::Relaxed);
        let mut listeners = self.certificate_request_listeners.write();
        listeners.insert(id, callback);
        let conns = self.conns.read();
        for (sid, conn) in conns.iter() {
            self.install_certificate_request_bridge(sid, conn);
        }
        id
    }

    /// Stop a server-wide certificate-request listener. Removing the final
    /// listener restores SDK auto-response behavior on all current peers.
    pub fn stop_listening_for_certificates_requested(&self, callback_id: u64) {
        let mut listeners = self.certificate_request_listeners.write();
        listeners.remove(&callback_id);
        let empty = listeners.is_empty();
        if !empty {
            return;
        }
        let conns = self.conns.read();
        for conn in conns.values() {
            if let Some(id) = conn.certificate_request_bridge_id.write().take() {
                conn.handle.stop_listening_for_certificates_requested(id);
            }
        }
    }

    fn install_certificate_request_bridge(&self, socket_id: &str, conn: &Arc<Connection<W>>) {
        let mut bridge_id = conn.certificate_request_bridge_id.write();
        if bridge_id.is_some() {
            return;
        }
        let listeners = self.certificate_request_listeners.clone();
        let socket_id = socket_id.to_string();
        let weak_conn = Arc::downgrade(conn);
        let callback: Arc<OnCertificateRequestReceived> = Arc::new(
            move |identity_key: String, requested: RequestedCertificateSet| {
                if let Some(conn) = weak_conn.upgrade() {
                    let mut pending = conn.pending_certificate_requests.lock();
                    if let Some(queue) = pending.as_mut() {
                        queue.push((identity_key, requested));
                        return;
                    }
                }
                let callbacks: Vec<Arc<OnCertificatesRequested>> =
                    listeners.read().values().cloned().collect();
                for callback in callbacks {
                    callback(socket_id.clone(), identity_key.clone(), requested.clone());
                }
            },
        );
        *bridge_id = Some(conn.handle.listen_for_certificates_requested(callback));
    }

    fn flush_pending_certificate_requests(&self, conn: &Connection<W>) {
        let queued = {
            let mut pending = conn.pending_certificate_requests.lock();
            pending.take()
        };
        let Some(queued) = queued else {
            return;
        };
        if queued.is_empty() || !conn.active.load(Ordering::Acquire) {
            return;
        }
        let callbacks: Vec<Arc<OnCertificatesRequested>> = self
            .certificate_request_listeners
            .read()
            .values()
            .cloned()
            .collect();
        let socket_id = conn.id.socket_id().to_string();
        for (identity_key, requested) in queued {
            for callback in &callbacks {
                callback(socket_id.clone(), identity_key.clone(), requested.clone());
            }
        }
    }

    /// Send a certificate response on one connection. Its pump emits the
    /// signed BRC-103 frame as `authMessage`.
    pub async fn send_certificate_response(
        &self,
        socket_id: &str,
        identity_key: &str,
        certificates: Vec<VerifiableCertificate>,
    ) -> Result<(), AuthError> {
        let conn = self.conn(socket_id).ok_or_else(|| {
            AuthError::SessionNotFound(format!("socket connection not found: {socket_id}"))
        })?;
        conn.handle
            .send_certificate_response_existing(identity_key, certificates)
            .await
    }

    /// Feed one inbound `"authMessage"` to the SDK-owned receive task.
    pub async fn on_auth_message(&self, socket_id: &str, msg: AuthMessage) {
        let Some(conn) = self.conn(socket_id) else {
            return;
        };
        self.feed_connection(&conn, msg).await;
    }

    /// Feed an inbound frame only if this exact registration is still current.
    pub async fn on_auth_message_for(&self, id: &ConnectionId, msg: AuthMessage) {
        let Some(conn) = self.conn_for_id(id) else {
            return;
        };
        self.feed_connection(&conn, msg).await;
    }

    async fn feed_connection(&self, conn: &Connection<W>, msg: AuthMessage) {
        Self::expire_connection(conn);

        if !conn.active.load(Ordering::Acquire) || conn.is_rejected() {
            return;
        }
        if msg.message_type == MessageType::InitialRequest && conn.max_handshakes > 0 {
            let count = conn.handshakes.fetch_add(1, Ordering::Relaxed) + 1;
            if count > conn.max_handshakes {
                let reason = format!(
                    "handshake limit exceeded (max {} initialRequests per connection)",
                    conn.max_handshakes
                );
                tracing::warn!(
                    socket = %conn.id.socket_id(),
                    count,
                    max = conn.max_handshakes,
                    "authsocket: {reason}"
                );
                conn.identity_rejected.store(true, Ordering::Release);
                self.report_error(
                    reason,
                    ServerErrorContext {
                        phase: ServerErrorPhase::Authentication,
                        socket_id: Some(conn.id.socket_id().to_string()),
                        event_name: None,
                    },
                );
                if conn.active.load(Ordering::Acquire) {
                    let _ = conn.released_events_tx.send(Vec::new());
                }
                return;
            }
        }
        conn.handle.feed(msg).await;
    }

    /// Take the SDK observer channels for this connection exactly once.
    ///
    /// After [`Self::add_connection`], taking these receivers and continuously
    /// running [`Self::run_connection_pump`] is mandatory. If no pump drains
    /// them, the bounded outbound channel fills after 32 queued frames and SDK
    /// sends wait indefinitely while the connection appears live. Draining
    /// `general` directly exposes verified but not yet certificate-admitted
    /// payloads and therefore is not a substitute for the pump's event sink.
    pub fn take_pump_receivers(&self, socket_id: &str) -> Option<PeerPumpReceivers> {
        let conn = self.conn(socket_id)?;
        Self::take_connection_pump_receivers(&conn)
    }

    /// Take pump receivers only for this exact connection registration.
    pub fn take_pump_receivers_for(&self, id: &ConnectionId) -> Option<PeerPumpReceivers> {
        let conn = self.conn_for_id(id)?;
        Self::take_connection_pump_receivers(&conn)
    }

    fn take_connection_pump_receivers(conn: &Connection<W>) -> Option<PeerPumpReceivers> {
        let mut receivers = conn.handle.take_pump_receivers()?;
        receivers.connection_id = Some(conn.id.clone());
        receivers.released_events = conn.released_events_rx.lock().take();
        Some(receivers)
    }

    /// Register the admitted-event consumer for a connection.
    ///
    /// The connection strongly owns a clone until [`Self::remove_connection`],
    /// so dropping the caller's [`Arc`] does not silently stop event delivery.
    /// Register before feeding inbound frames and before starting
    /// [`Self::run_connection_pump`]. A missing connection is logged as an
    /// error; the pump independently refuses to start without a registered
    /// sink.
    pub fn set_verified_event_sink(&self, socket_id: &str, sink: &VerifiedEventSink) {
        if let Some(conn) = self.conn(socket_id) {
            Self::register_verified_event_sink(&conn, sink);
        } else {
            tracing::error!(socket = %socket_id,
                "authsocket: cannot register verified-event sink for missing connection");
        }
    }

    /// Register a sink only for this exact connection registration.
    pub fn set_verified_event_sink_for(&self, id: &ConnectionId, sink: &VerifiedEventSink) -> bool {
        let Some(conn) = self.conn_for_id(id) else {
            return false;
        };
        Self::register_verified_event_sink(&conn, sink);
        true
    }

    fn register_verified_event_sink(conn: &Connection<W>, sink: &VerifiedEventSink) {
        *conn.verified_event_sink.write() = Some(Arc::downgrade(sink));
        *conn.owned_verified_event_sink.write() = Some(sink.clone());
    }

    fn registered_verified_event_sink(conn: &Connection<W>) -> Option<VerifiedEventSink> {
        conn.owned_verified_event_sink.read().clone().or_else(|| {
            conn.verified_event_sink
                .read()
                .as_ref()
                .and_then(Weak::upgrade)
        })
    }

    /// Run both halves of a connection's SDK observer pump without assuming a
    /// transport implementation.
    ///
    /// `emit` receives each wire-ready [`AuthMessage`] after outbound
    /// normalization and session bookkeeping. SDK-verified general messages
    /// are decoded and passed through the certificate & identity gates; only
    /// admitted [`VerifiedEvent`] batches reach the sink registered with
    /// [`Self::set_verified_event_sink`]. Deferred events released by a later
    /// certificate decision are routed through the same pump loop so the sink
    /// is never invoked concurrently and deferred events strictly precede
    /// subsequent live events.
    pub async fn run_connection_pump<F, Fut>(
        &self,
        socket_id: &str,
        mut receivers: PeerPumpReceivers,
        emit: F,
    ) -> Result<(), ConnectionPumpError>
    where
        W: Send + Sync,
        F: Fn(AuthMessage) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let connection_id = receivers.connection_id().clone();
        if connection_id.socket_id() != socket_id {
            return Err(ConnectionPumpError::ConnectionUnavailable(
                socket_id.to_string(),
            ));
        }
        let Some(conn) = self.conn_for_id(&connection_id) else {
            return if self.conn(socket_id).is_some() {
                Ok(())
            } else {
                Err(ConnectionPumpError::ConnectionUnavailable(
                    socket_id.to_string(),
                ))
            };
        };
        let Some(event_sink) = Self::registered_verified_event_sink(&conn) else {
            return Err(ConnectionPumpError::VerifiedEventSinkNotRegistered(
                socket_id.to_string(),
            ));
        };

        let mut released_rx = receivers.released_events.take();
        let mut released_open = released_rx.is_some();
        let mut outgoing_open = true;
        let mut general_open = true;
        let mut emitting: Option<(bool, Pin<Box<Fut>>)> = None;
        let mut dispatching: Option<VerifiedEventSinkFuture> = None;
        let mut cert_deadline = conn
            .certificate_deadline
            .map(tokio::time::sleep_until)
            .map(Box::pin);
        let mut handshake_deadline = conn
            .handshake_deadline
            .map(tokio::time::sleep_until)
            .map(Box::pin);
        let mut terminal_close = false;

        while outgoing_open || general_open || emitting.is_some() || dispatching.is_some() {
            if !conn.active.load(Ordering::Acquire) {
                break;
            }
            if terminal_close && dispatching.is_none() {
                self.remove_connection_if_current(&connection_id);
                break;
            }
            tokio::select! {
                biased;

                _ = conn.lifecycle_changed.notified() => {
                    if !conn.active.load(Ordering::Acquire) {
                        break;
                    }
                }
                () = async {
                    let (_, fut) = emitting.as_mut().expect("emit branch is guarded");
                    fut.as_mut().await;
                }, if emitting.is_some() => {
                    let (was_initial_response, _) = emitting.take().expect("emit branch is guarded");
                    if was_initial_response {
                        conn.handshake_completed.store(true, Ordering::Release);
                        handshake_deadline = None;
                        self.flush_pending_certificate_requests(&conn);
                    }
                }
                () = async {
                    dispatching
                        .as_mut()
                        .expect("dispatch branch is guarded")
                        .as_mut()
                        .await;
                }, if dispatching.is_some() => {
                    dispatching = None;
                }
                _ = async {
                    cert_deadline
                        .as_mut()
                        .expect("cert deadline branch is guarded")
                        .as_mut()
                        .await;
                }, if cert_deadline.is_some() && !terminal_close => {
                    cert_deadline = None;
                    let expired = Self::expire_connection(&conn);
                    let rejected = conn.is_rejected();
                    if conn.active.load(Ordering::Acquire) && (expired || rejected) {
                        if expired {
                            self.report_error(
                                "certificate authorization timed out",
                                ServerErrorContext {
                                    phase: ServerErrorPhase::Authentication,
                                    socket_id: Some(socket_id.to_string()),
                                    event_name: None,
                                },
                            );
                        }
                        terminal_close = true;
                        dispatching = Some(event_sink(VerifiedEventBatch::new(
                            connection_id.clone(),
                            Vec::new(),
                        )));
                    }
                }
                _ = async {
                    handshake_deadline
                        .as_mut()
                        .expect("handshake deadline branch is guarded")
                        .as_mut()
                        .await;
                }, if handshake_deadline.is_some() && !terminal_close => {
                    handshake_deadline = None;
                    if !conn.handshake_completed.load(Ordering::Acquire)
                        && conn.active.load(Ordering::Acquire)
                    {
                        conn.identity_rejected.store(true, Ordering::Release);
                        self.report_error(
                            "handshake timed out",
                            ServerErrorContext {
                                phase: ServerErrorPhase::Authentication,
                                socket_id: Some(socket_id.to_string()),
                                event_name: None,
                            },
                        );
                        terminal_close = true;
                        dispatching = Some(event_sink(VerifiedEventBatch::new(
                            connection_id.clone(),
                            Vec::new(),
                        )));
                    }
                }
                batch = async {
                    released_rx
                        .as_mut()
                        .expect("released_events branch is guarded")
                        .recv()
                        .await
                }, if released_open && dispatching.is_none() && !terminal_close => {
                    match batch {
                        Some(batch) => {
                            if !conn.active.load(Ordering::Acquire) {
                                continue;
                            }
                            if conn.is_rejected() {
                                terminal_close = true;
                                dispatching = Some(event_sink(VerifiedEventBatch::new(
                                    connection_id.clone(),
                                    Vec::new(),
                                )));
                            } else {
                                match self.admit_released_batch(&conn, batch) {
                                    Ok(events) if !events.is_empty() => {
                                        dispatching = Some(event_sink(VerifiedEventBatch::new(
                                            connection_id.clone(),
                                            events,
                                        )));
                                    }
                                    Ok(_) => {}
                                    Err(reason) => {
                                        self.report_error(
                                            reason,
                                            ServerErrorContext {
                                                phase: ServerErrorPhase::Authentication,
                                                socket_id: Some(socket_id.to_string()),
                                                event_name: None,
                                            },
                                        );
                                        terminal_close = true;
                                        dispatching = Some(event_sink(VerifiedEventBatch::new(
                                            connection_id.clone(),
                                            Vec::new(),
                                        )));
                                    }
                                }
                            }
                        }
                        None => released_open = false,
                    }
                }
                message = receivers.outgoing.recv(), if outgoing_open && emitting.is_none() && !terminal_close => {
                    match message {
                        Some(message) => {
                            let message = PeerHandle::<W>::normalize_outbound(message);
                            let is_initial_response =
                                message.message_type == MessageType::InitialResponse;
                            Self::record_outbound_session_peer_identity_for(&conn, &message).await;
                            emitting = Some((is_initial_response, Box::pin(emit(message))));
                        }
                        None => outgoing_open = false,
                    }
                }
                message = receivers.general.recv(), if general_open && dispatching.is_none() && !terminal_close => {
                    match message {
                        Some((sender, payload)) => {
                            let (event_name, data) = match crate::wire::decode_event_checked(
                                &payload,
                                conn.max_event_payload_bytes,
                            ) {
                                Ok(decoded) => decoded,
                                Err(err) => {
                                    tracing::warn!(
                                        socket = %socket_id,
                                        error = %err,
                                        "authsocket: invalid verified general event payload dropped"
                                    );
                                    self.report_error(
                                        err.to_string(),
                                        ServerErrorContext {
                                            phase: ServerErrorPhase::Application,
                                            socket_id: Some(socket_id.to_string()),
                                            event_name: None,
                                        },
                                    );
                                    continue;
                                }
                            };
                            conn.handshake_completed.store(true, Ordering::Release);
                            handshake_deadline = None;
                            match self.admit_verified_event_outcome(
                                &conn,
                                VerifiedEvent { sender, event_name, data },
                            ) {
                                EventAdmission::Admitted(mut events) => {
                                    // Preserve strict FIFO ordering if a certificate decision
                                    // released deferred events immediately before this live event.
                                    let mut prefix = Vec::new();
                                    let mut rejected_reason = None;
                                    if let Some(rx) = released_rx.as_mut() {
                                        while let Ok(released) = rx.try_recv() {
                                            if conn.is_rejected() {
                                                rejected_reason = Some("connection rejected".to_string());
                                                break;
                                            }
                                            match self.admit_released_batch(&conn, released) {
                                                Ok(admitted) => prefix.extend(admitted),
                                                Err(reason) => {
                                                    rejected_reason = Some(reason);
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    if let Some(reason) = rejected_reason {
                                        self.report_error(
                                            reason,
                                            ServerErrorContext {
                                                phase: ServerErrorPhase::Authentication,
                                                socket_id: Some(socket_id.to_string()),
                                                event_name: None,
                                            },
                                        );
                                        if conn.active.load(Ordering::Acquire) {
                                            terminal_close = true;
                                            dispatching = Some(event_sink(VerifiedEventBatch::new(
                                                connection_id.clone(),
                                                Vec::new(),
                                            )));
                                        }
                                        continue;
                                    }
                                    if !prefix.is_empty() {
                                        prefix.append(&mut events);
                                        events = prefix;
                                    }
                                    if conn.active.load(Ordering::Acquire) && !events.is_empty() {
                                        dispatching = Some(event_sink(VerifiedEventBatch::new(
                                            connection_id.clone(),
                                            events,
                                        )));
                                    }
                                }
                                EventAdmission::Deferred => {}
                                EventAdmission::Rejected(reason) => {
                                    self.report_error(
                                        reason,
                                        ServerErrorContext {
                                            phase: ServerErrorPhase::Authentication,
                                            socket_id: Some(socket_id.to_string()),
                                            event_name: None,
                                        },
                                    );
                                    if conn.active.load(Ordering::Acquire) {
                                        terminal_close = true;
                                        dispatching = Some(event_sink(VerifiedEventBatch::new(
                                            connection_id.clone(),
                                            Vec::new(),
                                        )));
                                    }
                                }
                            }
                        }
                        None => general_open = false,
                    }
                }
            }
        }
        Ok(())
    }

    /// Bind an emitted responder handshake to the identity held by the SDK
    /// session identified by the nonce this server issued.
    #[cfg(test)]
    async fn record_outbound_session_peer_identity(&self, socket_id: &str, message: &AuthMessage) {
        let Some(conn) = self.conn(socket_id) else {
            return;
        };
        Self::record_outbound_session_peer_identity_for(&conn, message).await;
    }

    async fn record_outbound_session_peer_identity_for(
        conn: &Connection<W>,
        message: &AuthMessage,
    ) {
        if message.message_type != MessageType::InitialResponse {
            return;
        }
        let Some(session_nonce) = message.initial_nonce.as_deref() else {
            return;
        };
        if let Some(identity_key) = conn
            .handle
            .peer()
            .session_peer_identity_for(session_nonce)
            .await
        {
            Self::record_session_peer_identity(conn, identity_key);
        }
    }

    /// Apply authorization state to one SDK-verified general event.
    #[cfg(test)]
    fn admit_verified_event(&self, socket_id: &str, event: VerifiedEvent) -> Vec<VerifiedEvent> {
        let Some(conn) = self.conn(socket_id) else {
            return Vec::new();
        };
        match self.admit_verified_event_outcome(&conn, event) {
            EventAdmission::Admitted(events) => events,
            EventAdmission::Deferred | EventAdmission::Rejected(_) => Vec::new(),
        }
    }

    fn admit_verified_event_outcome(
        &self,
        conn: &Connection<W>,
        event: VerifiedEvent,
    ) -> EventAdmission {
        if !conn.active.load(Ordering::Acquire) {
            return EventAdmission::Deferred;
        }
        Self::expire_connection(conn);
        if conn.is_rejected() {
            return EventAdmission::Rejected("connection rejected".into());
        }
        let mut events = vec![event];
        self.gate_or_defer_events(conn.id.socket_id(), conn, &mut events);
        if conn.is_rejected() {
            let reason = conn
                .certificate_authorization
                .read()
                .rejection_reason()
                .unwrap_or("connection rejected")
                .to_string();
            return EventAdmission::Rejected(reason);
        }
        if events.is_empty() {
            return EventAdmission::Deferred;
        }
        match self.admit_released_batch(conn, events) {
            Ok(admitted) => EventAdmission::Admitted(admitted),
            Err(reason) => EventAdmission::Rejected(reason),
        }
    }

    fn admit_released_batch(
        &self,
        conn: &Connection<W>,
        events: Vec<VerifiedEvent>,
    ) -> Result<Vec<VerifiedEvent>, String> {
        if events.is_empty() {
            return Ok(events);
        }
        for event in &events {
            self.admit_identity_for_conn(conn, &event.sender)?;
        }
        Ok(events)
    }

    fn reject_pending_certificate_response(conn: &Connection<W>, reason: String) -> bool {
        let mut deferred = conn.deferred_events.lock();
        Self::reject_pending_with_deferred(conn, &mut deferred, reason)
    }

    fn record_session_peer_identity(conn: &Connection<W>, identity_key: String) {
        // Never call a transition while holding the session lock. In
        // particular, rejection takes deferred_events; authorize takes its
        // session snapshot before deferred_events, so nesting these would
        // recreate a session/deferred lock-order cycle.
        let identity_changed = {
            let mut session_identity = conn.session_peer_identity_key.write();
            match session_identity.as_ref() {
                None => {
                    *session_identity = Some(identity_key);
                    false
                }
                Some(identity) => identity != &identity_key,
            }
        };
        if identity_changed {
            let transitioned = Self::reject_pending_certificate_response(
                conn,
                "BRC-103 session identity changed on one socket".into(),
            );
            if transitioned && conn.active.load(Ordering::Acquire) {
                let _ = conn.released_events_tx.send(Vec::new());
            }
        }
    }

    fn reject_pending_with_deferred(
        conn: &Connection<W>,
        deferred: &mut DeferredEvents,
        reason: String,
    ) -> bool {
        let mut authorization = conn.certificate_authorization.write();
        if matches!(*authorization, CertificateAuthorization::Pending) {
            *authorization = CertificateAuthorization::Rejected {
                identity_key: conn.identity_key.read().clone().unwrap_or_default(),
                reason,
            };
            conn.certificate_authorizer_in_flight
                .store(false, Ordering::SeqCst);
            deferred.clear();
            drop(authorization);
            return true;
        }
        false
    }

    fn gate_or_defer_events(
        &self,
        socket_id: &str,
        conn: &Connection<W>,
        events: &mut Vec<VerifiedEvent>,
    ) {
        if events.is_empty()
            || matches!(
                *conn.certificate_authorization.read(),
                CertificateAuthorization::NotRequired
            )
        {
            return;
        }

        // The same short-held mutex covers the pending queue and authorization
        // transitions. The consumer authorizer runs without this lock.
        let mut deferred = conn.deferred_events.lock();
        let authorization = conn.certificate_authorization.read().clone();
        match authorization {
            CertificateAuthorization::NotRequired => {}
            CertificateAuthorization::Accepted { identity_key } => {
                if events.iter().any(|event| event.sender != identity_key) {
                    *conn.certificate_authorization.write() = CertificateAuthorization::Rejected {
                        identity_key,
                        reason: "certificate identity does not match general-message sender".into(),
                    };
                    conn.certificate_authorizer_in_flight
                        .store(false, Ordering::SeqCst);
                    deferred.clear();
                    events.clear();
                }
            }
            CertificateAuthorization::Pending => {
                let incoming_bytes = events.iter().fold(0usize, |bytes, event| {
                    bytes.saturating_add(deferred_event_bytes(event))
                });
                let exceeds_count =
                    deferred.events.len().saturating_add(events.len()) > conn.max_deferred_events;
                let exceeds_bytes =
                    deferred.bytes.saturating_add(incoming_bytes) > conn.max_deferred_event_bytes;
                if exceeds_count || exceeds_bytes {
                    let reason = format!(
                        "certificate authorization deferral limit exceeded (max {} events / {} encoded bytes)",
                        conn.max_deferred_events, conn.max_deferred_event_bytes
                    );
                    Self::reject_pending_with_deferred(conn, &mut deferred, reason);
                    events.clear();
                    return;
                }
                tracing::debug!(socket = %socket_id,
                    count = events.len(),
                    "authsocket: application events deferred pending certificate authorization");
                deferred.bytes += incoming_bytes;
                deferred.events.append(events);
            }
            CertificateAuthorization::Rejected { .. } => {
                deferred.clear();
                events.clear();
            }
        }
    }

    #[cfg(test)]
    async fn authorize_verified_certificates(
        &self,
        conn: &Arc<Connection<W>>,
        identity_key: String,
        certificates: Vec<VerifiableCertificate>,
    ) -> Vec<VerifiedEvent> {
        let authorizer = self.certificate_authorizer.read().clone();
        Self::authorize_verified_certificates_with(
            Arc::downgrade(conn),
            authorizer,
            identity_key,
            certificates,
        )
        .await
    }

    async fn authorize_verified_certificates_with(
        weak_conn: Weak<Connection<W>>,
        authorizer: Option<CertificateAuthorizer>,
        identity_key: String,
        certificates: Vec<VerifiableCertificate>,
    ) -> Vec<VerifiedEvent> {
        let Some(conn) = weak_conn.upgrade() else {
            return Vec::new();
        };
        // Session identity is deliberately snapshotted before deferred_events
        // and its guard is dropped immediately. No path may nest the session
        // lock with authorization-transition locks.
        let session_identity_matches =
            conn.session_peer_identity_key.read().as_deref() == Some(identity_key.as_str());
        {
            let mut deferred = conn.deferred_events.lock();
            if !matches!(
                *conn.certificate_authorization.read(),
                CertificateAuthorization::Pending
            ) {
                deferred.clear();
                return Vec::new();
            }

            if !session_identity_matches {
                let transitioned = Self::reject_pending_with_deferred(
                    &conn,
                    &mut deferred,
                    "certificate-response signer does not match the BRC-103 session peer".into(),
                );
                if transitioned && conn.active.load(Ordering::Acquire) {
                    let _ = conn.released_events_tx.send(Vec::new());
                }
                return Vec::new();
            }

            // Pending means no terminal decision exists, but it no longer
            // implies that no authorizer is running. Claim the single allowed
            // authorizer before releasing the transition mutex and awaiting.
            if conn
                .certificate_authorizer_in_flight
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return Vec::new();
            }
        }
        let _in_flight = CertificateAuthorizerInFlightGuard::new(&conn);

        let Some(authorizer) = authorizer else {
            let transitioned = Self::reject_pending_certificate_response(
                &conn,
                "SDK-verified certificates received but no certificate authorizer is configured"
                    .into(),
            );
            if transitioned && conn.active.load(Ordering::Acquire) {
                let _ = conn.released_events_tx.send(Vec::new());
            }
            return Vec::new();
        };

        // `identity_key` and the batch come exclusively from the SDK's awaited
        // certificate listener after response and certificate authentication.
        let Some(deadline) = conn.certificate_deadline else {
            let transitioned = Self::reject_pending_certificate_response(
                &conn,
                "certificate authorizer has no authorization deadline".into(),
            );
            if transitioned && conn.active.load(Ordering::Acquire) {
                let _ = conn.released_events_tx.send(Vec::new());
            }
            return Vec::new();
        };
        drop(conn);
        let decision =
            match tokio::time::timeout_at(deadline, authorizer(identity_key.clone(), certificates))
                .await
            {
                Ok(decision) => decision,
                Err(_) => {
                    // Dropping timeout_at's inner future cancels the consumer
                    // authorizer. The terminal transition also releases retained
                    // events even for transport-agnostic Connection owners.
                    if let Some(conn) = weak_conn.upgrade() {
                        if Self::expire_connection(&conn) && conn.active.load(Ordering::Acquire) {
                            let _ = conn.released_events_tx.send(Vec::new());
                        }
                    }
                    return Vec::new();
                }
            };

        let Some(conn) = weak_conn.upgrade() else {
            return Vec::new();
        };

        // This is the sole post-await transition guard. A timeout/rejection that
        // won concurrently is terminal and cannot be revived by a late Accept.
        let mut deferred = conn.deferred_events.lock();
        let mut authorization = conn.certificate_authorization.write();
        if !matches!(*authorization, CertificateAuthorization::Pending) {
            conn.certificate_authorizer_in_flight
                .store(false, Ordering::SeqCst);
            deferred.clear();
            return Vec::new();
        }
        let accepted = matches!(decision, CertificateAuthorizationDecision::Accept);
        *authorization = match decision {
            CertificateAuthorizationDecision::Accept => {
                CertificateAuthorization::Accepted { identity_key }
            }
            CertificateAuthorizationDecision::Reject(reason) => {
                CertificateAuthorization::Rejected {
                    identity_key,
                    reason,
                }
            }
        };
        conn.certificate_authorizer_in_flight
            .store(false, Ordering::SeqCst);
        drop(authorization);
        let events = if accepted {
            deferred.take()
        } else {
            deferred.clear();
            Vec::new()
        };
        // Enqueue onto `released_events_tx` WHILE STILL HOLDING `deferred_events`
        // so no concurrent live general event can observe `Accepted` and overtake
        // the deferred batch.
        if conn.active.load(Ordering::Acquire) {
            let _ = conn.released_events_tx.send(events.clone());
        }
        events
    }

    /// This socket's verified identity key, if a verified general message has
    /// established one.
    pub fn identity_key(&self, socket_id: &str) -> Option<String> {
        self.conn(socket_id)
            .and_then(|c| c.identity_key.read().clone())
    }

    /// Join `socket_id` to `room_id`. Prefer [`Self::join_room_for`] from
    /// per-connection handlers so a late join cannot outlive disconnect.
    pub fn join_room(&self, socket_id: impl Into<String>, room_id: impl Into<String>) {
        self.rooms
            .write()
            .entry(room_id.into())
            .or_default()
            .insert(socket_id.into());
    }

    /// Generation-pinned room join: acquires `conns` read lock before `rooms`
    /// write lock (matching the server lock order) and refuses to insert if the
    /// connection has already been removed or superseded.
    pub fn join_room_for(&self, id: &ConnectionId, room_id: impl Into<String>) -> bool {
        let conns = self.conns.read();
        let is_live = conns
            .get(id.socket_id())
            .is_some_and(|c| c.id == *id && c.active.load(Ordering::Acquire) && !c.is_rejected());
        if !is_live {
            return false;
        }
        self.rooms
            .write()
            .entry(room_id.into())
            .or_default()
            .insert(id.socket_id().to_string());
        true
    }

    pub fn leave_room(&self, socket_id: &str, room_id: &str) {
        let mut rooms = self.rooms.write();
        if let Some(members) = rooms.get_mut(room_id) {
            members.remove(socket_id);
            if members.is_empty() {
                rooms.remove(room_id);
            }
        }
    }

    /// Socket ids currently joined to `room_id`.
    pub fn room_members(&self, room_id: &str) -> Vec<String> {
        self.rooms
            .read()
            .get(room_id)
            .map(|m| m.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// All room ids that `socket_id` currently belongs to (TS/Go `getRooms` parity).
    pub fn rooms_of(&self, socket_id: &str) -> Vec<String> {
        self.rooms
            .read()
            .iter()
            .filter(|(_, members)| members.contains(socket_id))
            .map(|(room_id, _)| room_id.clone())
            .collect()
    }

    fn snapshot_room_emittable(&self, room_id: &str) -> Vec<(String, Arc<Connection<W>>, String)> {
        let member_ids = self.room_members(room_id);
        let conns = self.conns.read();
        member_ids
            .into_iter()
            .filter_map(|sid| {
                let conn = conns.get(&sid)?.clone();
                if !conn.is_emittable() {
                    return None;
                }
                let key = conn.identity_key.read().clone()?;
                Some((sid, conn, key))
            })
            .collect()
    }

    fn snapshot_identity_emittable(
        &self,
        identity_key: &str,
    ) -> Vec<(String, Arc<Connection<W>>, String)> {
        let conns = self.conns.read();
        conns
            .iter()
            .filter_map(|(sid, conn)| {
                if !conn.is_emittable() {
                    return None;
                }
                let key = conn.identity_key.read().clone()?;
                (key == identity_key).then(|| (sid.clone(), conn.clone(), key))
            })
            .collect()
    }

    fn snapshot_all_emittable(&self) -> Vec<(String, Arc<Connection<W>>, String)> {
        let conns = self.conns.read();
        conns
            .iter()
            .filter_map(|(sid, conn)| {
                if !conn.is_emittable() {
                    return None;
                }
                let key = conn.identity_key.read().clone()?;
                Some((sid.clone(), conn.clone(), key))
            })
            .collect()
    }

    async fn sign_for_members(
        &self,
        members: Vec<(String, Arc<Connection<W>>, String)>,
        event_name: &str,
        data: &Value,
        context_label: &str,
    ) -> Vec<(String, AuthMessage)> {
        let signs = members.iter().map(|(sid, conn, key)| async move {
            (
                sid,
                conn.handle
                    .emit_existing_checked(key, event_name, data, conn.max_event_payload_bytes)
                    .await,
            )
        });
        let mut out = Vec::new();
        for (sid, result) in join_all(signs).await {
            match result {
                Ok(msgs) => out.extend(msgs.into_iter().map(|m| (sid.clone(), m))),
                Err(e) => {
                    tracing::warn!(
                        socket = %sid,
                        target = %context_label,
                        error = %e,
                        "authsocket: sign failed — member skipped"
                    );
                    self.report_error(
                        e.to_string(),
                        ServerErrorContext {
                            phase: ServerErrorPhase::Send,
                            socket_id: Some(sid.clone()),
                            event_name: Some(event_name.to_string()),
                        },
                    );
                }
            }
        }
        out
    }

    /// Streaming fan-out for `server_io`: signs for each emittable member of
    /// `room_id` concurrently and invokes `on_signed(sid, msgs)` as each
    /// signature completes rather than waiting for the slowest member.
    pub(crate) async fn emit_to_room_streaming<F>(
        &self,
        room_id: &str,
        event_name: &str,
        data: &Value,
        mut on_signed: F,
    ) where
        W: Send + Sync,
        F: FnMut(String, Vec<AuthMessage>),
    {
        use futures_util::stream::{FuturesUnordered, StreamExt};

        let members = self.snapshot_room_emittable(room_id);
        let mut futs = FuturesUnordered::new();
        for (sid, conn, key) in members {
            let max_bytes = conn.max_event_payload_bytes;
            futs.push(async move {
                let res = conn
                    .handle
                    .emit_existing_checked(&key, event_name, data, max_bytes)
                    .await;
                (sid, res)
            });
        }
        while let Some((sid, result)) = futs.next().await {
            match result {
                Ok(msgs) => on_signed(sid, msgs),
                Err(e) => {
                    tracing::warn!(
                        socket = %sid,
                        room = %room_id,
                        error = %e,
                        "emit_to_room: sign failed — member skipped"
                    );
                    self.report_error(
                        e.to_string(),
                        ServerErrorContext {
                            phase: ServerErrorPhase::Send,
                            socket_id: Some(sid),
                            event_name: Some(event_name.to_string()),
                        },
                    );
                }
            }
        }
    }

    /// Sign `event`/`data` for every **authenticated** member of `room_id` and
    /// return `(socket_id, AuthMessage)` pairs to `emit` as `"authMessage"`.
    /// THE signed broadcast — replaces the raw `io.to(room).emit`.
    ///
    /// Fails closed per member: a socket without a verified identity, still
    /// pending/rejected by certificate or identity policy, or without an
    /// authenticated session is skipped (`emit_existing` never initiates a
    /// handshake). Signs run concurrently across members.
    pub async fn emit_to_room(
        &self,
        room_id: &str,
        event_name: &str,
        data: &Value,
    ) -> Vec<(String, AuthMessage)> {
        let members = self.snapshot_room_emittable(room_id);
        self.sign_for_members(members, event_name, data, room_id)
            .await
    }

    /// Sign `event`/`data` for every authenticated socket belonging to
    /// `identity_key` (TS/Go `sendMessage` parity).
    pub async fn emit_to_identity(
        &self,
        identity_key: &str,
        event_name: &str,
        data: &Value,
    ) -> Vec<(String, AuthMessage)> {
        let members = self.snapshot_identity_emittable(identity_key);
        self.sign_for_members(members, event_name, data, identity_key)
            .await
    }

    /// Sign `event`/`data` for every authenticated socket connected to this
    /// server (TS/Go `broadcast` parity).
    pub async fn emit_all(&self, event_name: &str, data: &Value) -> Vec<(String, AuthMessage)> {
        let members = self.snapshot_all_emittable();
        self.sign_for_members(members, event_name, data, "*").await
    }

    /// Sign an app event for a single **authenticated** socket; returns the
    /// `AuthMessage`s to emit. Fails closed like [`Self::emit_to_room`].
    pub async fn emit_to_socket(
        &self,
        socket_id: &str,
        event_name: &str,
        data: &Value,
    ) -> Vec<AuthMessage> {
        let Some(conn) = self.conn(socket_id) else {
            return vec![];
        };
        self.emit_to_conn(&conn, event_name, data).await
    }

    /// Generation-pinned variant of [`Self::emit_to_socket`].
    pub async fn emit_to_socket_for(
        &self,
        id: &ConnectionId,
        event_name: &str,
        data: &Value,
    ) -> Vec<AuthMessage> {
        let Some(conn) = self.conn_for_id(id) else {
            return vec![];
        };
        self.emit_to_conn(&conn, event_name, data).await
    }

    async fn emit_to_conn(
        &self,
        conn: &Connection<W>,
        event_name: &str,
        data: &Value,
    ) -> Vec<AuthMessage> {
        if !conn.is_emittable() {
            return vec![];
        }
        let Some(key) = conn.identity_key.read().clone() else {
            return vec![];
        };
        match conn
            .handle
            .emit_existing_checked(&key, event_name, data, conn.max_event_payload_bytes)
            .await
        {
            Ok(msgs) => msgs,
            Err(e) => {
                tracing::debug!(socket = %conn.id.socket_id(), error = %e,
                    "emit_to_socket: no authenticated session or invalid payload, skipping");
                self.report_error(
                    e.to_string(),
                    ServerErrorContext {
                        phase: ServerErrorPhase::Send,
                        socket_id: Some(conn.id.socket_id().to_string()),
                        event_name: Some(event_name.to_string()),
                    },
                );
                vec![]
            }
        }
    }
}

/// Convenience alias for sharing the server across socketioxide handlers.
pub type SharedAuthSocketServer<W> = Arc<AuthSocketServer<W>>;

#[cfg(test)]
mod tests {
    use super::*;
    use bsv::auth::certificates::master::default_get_revocation_outpoint;
    use bsv::auth::certificates::{MasterCertificate, VerifiableCertificate};
    use bsv::auth::peer::Peer;
    use bsv::auth::types::{AuthMessage, MessageType, RequestedCertificateSet};
    use bsv::primitives::private_key::PrivateKey;
    use bsv::primitives::public_key::PublicKey;
    use bsv::wallet::interfaces::{CertificateType, SerialNumber};
    use bsv::wallet::proto_wallet::ProtoWallet;
    use serde_json::json;
    use std::sync::atomic::AtomicUsize;

    use crate::transport::ChannelTransport;
    use crate::wire::{decode_event, encode_event};

    impl AuthSocketServer<ProtoWallet> {
        async fn ensure_test_pump(&self, sid: &str) {
            let conn = self.conn(sid).expect("test connection");
            let mut state = conn.test_pump.lock().await;
            if state.is_some() {
                return;
            }
            let receivers = Self::take_connection_pump_receivers(&conn)
                .expect("test pump takes observers once");
            let (released_tx, released_rx) = tokio::sync::mpsc::unbounded_channel();
            let sink: VerifiedEventSink = Arc::new(move |events| {
                let released_tx = released_tx.clone();
                Box::pin(async move {
                    for event in events {
                        let _ = released_tx.send(event);
                    }
                })
            });
            *conn.verified_event_sink.write() = Some(Arc::downgrade(&sink));
            *state = Some(TestPumpState {
                receivers,
                released_rx,
                _sink: sink,
            });
        }

        async fn pump_once_for_test(&self, sid: &str) -> (Vec<AuthMessage>, Vec<VerifiedEvent>) {
            self.ensure_test_pump(sid).await;
            let conn = self.conn(sid).expect("test connection");
            let mut state = conn.test_pump.lock().await;
            let state = state.as_mut().expect("test pump state");
            let mut outbound = Vec::new();
            while let Ok(message) = state.receivers.outgoing.try_recv() {
                let message = PeerHandle::<ProtoWallet>::normalize_outbound(message);
                let is_initial_response = message.message_type == MessageType::InitialResponse;
                self.record_outbound_session_peer_identity(sid, &message)
                    .await;
                outbound.push(message);
                if is_initial_response {
                    conn.handshake_completed.store(true, Ordering::Release);
                    self.flush_pending_certificate_requests(&conn);
                }
            }
            let mut events = Vec::new();
            if let Some(rx) = state.receivers.released_events.as_mut() {
                while let Ok(batch) = rx.try_recv() {
                    if !conn.is_rejected() {
                        if let Ok(admitted) = self.admit_released_batch(&conn, batch) {
                            events.extend(admitted);
                        }
                    }
                }
            }
            while let Ok((sender, payload)) = state.receivers.general.try_recv() {
                if let Some((event_name, data)) = decode_event(&payload) {
                    events.extend(self.admit_verified_event(
                        sid,
                        VerifiedEvent {
                            sender,
                            event_name,
                            data,
                        },
                    ));
                }
            }
            while let Ok(event) = state.released_rx.try_recv() {
                events.push(event);
            }
            (outbound, events)
        }

        async fn pump_until_for_test<F, T>(&self, sid: &str, mut found: F) -> T
        where
            F: FnMut(Vec<AuthMessage>, Vec<VerifiedEvent>) -> Option<T>,
        {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let (outbound, events) = self.pump_once_for_test(sid).await;
                    if let Some(value) = found(outbound, events) {
                        return value;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("test pump observation timed out")
        }
    }

    fn wallet(scalar_hex_byte: u8) -> ProtoWallet {
        let mut hex = String::new();
        for _ in 0..31 {
            hex.push_str("00");
        }
        hex.push_str(&format!("{scalar_hex_byte:02x}"));
        ProtoWallet::new(PrivateKey::from_hex(&hex).expect("test key"))
    }

    /// A client-side Peer wired to raw channels, plus its identity key.
    struct TestClient {
        peer: Arc<Peer<ProtoWallet>>,
        /// Frames the client produced (to hand to the server).
        out_rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<AuthMessage>>,
        /// Feed server->client frames here.
        in_tx: tokio::sync::mpsc::Sender<AuthMessage>,
        identity: String,
        peer_identity: tokio::sync::Mutex<Option<String>>,
    }

    async fn test_client(scalar: u8) -> TestClient {
        use bsv::wallet::interfaces::{GetPublicKeyArgs, WalletInterface};
        let w = wallet(scalar);
        let identity = w
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: true,
                    protocol_id: None,
                    key_id: None,
                    counterparty: None,
                    privileged: false,
                    privileged_reason: None,
                    for_self: None,
                    seek_permission: None,
                },
                None,
            )
            .await
            .expect("identity key")
            .public_key
            .to_der_hex();
        let (transport, in_tx, out_rx) = ChannelTransport::new();
        let peer = Arc::new(Peer::new(w, Arc::new(transport)));
        TestClient {
            peer,
            out_rx: tokio::sync::Mutex::new(out_rx),
            in_tx,
            identity,
            peer_identity: tokio::sync::Mutex::new(None),
        }
    }

    /// Complete a full BRC-103 handshake + first general message between a
    /// client Peer and `server` socket `sid`, forwarding frames both ways.
    /// Returns once the client's `send_message` future resolves.
    async fn client_send(
        server: &AuthSocketServer<ProtoWallet>,
        sid: &str,
        client: &TestClient,
        event: &str,
        data: &Value,
    ) {
        let _ = client_send_collect(server, sid, client, event, data).await;
    }

    async fn client_send_collect(
        server: &AuthSocketServer<ProtoWallet>,
        sid: &str,
        client: &TestClient,
        event: &str,
        data: &Value,
    ) -> Vec<VerifiedEvent> {
        let payload = encode_event(event, data);
        let peer = client.peer.clone();
        let peer_identity = client
            .peer_identity
            .lock()
            .await
            .clone()
            .unwrap_or_default();
        // send_message("") initiates the handshake and awaits the SDK-owned
        // receiver's initialResponse routing — forward frames concurrently.
        let send = tokio::spawn(async move { peer.send_message(&peer_identity, payload).await });
        server.ensure_test_pump(sid).await;

        // Forward frames until the send completes AND its frames are drained
        // (send_message enqueues the general frame before resolving, so one
        // more empty try_recv after observing completion is a true quiescence).
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut finished = false;
        let mut idle_after_finished = 0usize;
        let mut events = Vec::new();
        loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "handshake forwarding timed out"
            );
            // client -> server
            let frame = {
                let mut rx = client.out_rx.lock().await;
                rx.try_recv().ok()
            };
            let mut activity = false;
            if let Some(frame) = frame {
                server.on_auth_message(sid, frame).await;
                activity = true;
            }
            let (outbound, pumped_events) = server.pump_once_for_test(sid).await;
            activity |= !outbound.is_empty() || !pumped_events.is_empty();
            events.extend(pumped_events);
            for m in outbound {
                if m.message_type == MessageType::InitialResponse {
                    *client.peer_identity.lock().await = Some(m.identity_key.clone());
                }
                let _ = client.in_tx.send(m).await;
                activity = true;
            }
            finished |= send.is_finished();
            if finished && !activity {
                idle_after_finished += 1;
                if idle_after_finished >= 2 {
                    break;
                }
            } else {
                idle_after_finished = 0;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        send.await.expect("send task").expect("client send_message");
        events
    }

    async fn identity_for_scalar(scalar: u8) -> String {
        use bsv::wallet::interfaces::{GetPublicKeyArgs, WalletInterface};
        wallet(scalar)
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: true,
                    protocol_id: None,
                    key_id: None,
                    counterparty: None,
                    privileged: false,
                    privileged_reason: None,
                    for_self: None,
                    seek_permission: None,
                },
                None,
            )
            .await
            .expect("identity key")
            .public_key
            .to_der_hex()
    }

    fn requested_certificates(certifier: String) -> RequestedCertificateSet {
        let mut requested = RequestedCertificateSet {
            certifiers: vec![certifier],
            ..RequestedCertificateSet::default()
        };
        // base64([7; 32])
        requested.insert(
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".to_string(),
            vec!["membership".to_string()],
        );
        requested
    }

    async fn membership_certificate(
        subject_scalar: u8,
        certifier_scalar: u8,
        verifier: &str,
    ) -> VerifiableCertificate {
        let subject_wallet = wallet(subject_scalar);
        let subject = PublicKey::from_string(&identity_for_scalar(subject_scalar).await)
            .expect("subject key");
        let certifier_wallet = wallet(certifier_scalar);
        let fields = [("membership".to_string(), "active".to_string())]
            .into_iter()
            .collect();
        let master = MasterCertificate::issue_certificate_for_subject(
            &CertificateType([7; 32]),
            &subject,
            fields,
            &certifier_wallet,
            default_get_revocation_outpoint,
            Some(SerialNumber([9; 32])),
        )
        .await
        .expect("issue membership certificate");
        let keyring = master
            .create_keyring_for_verifier(
                &PublicKey::from_string(verifier).expect("verifier key"),
                &["membership".to_string()],
                &master.certificate.certifier,
                &subject_wallet,
            )
            .await
            .expect("create verifier keyring");
        VerifiableCertificate::new(master.certificate, keyring)
    }

    async fn send_certificates(
        server: &AuthSocketServer<ProtoWallet>,
        sid: &str,
        client: &TestClient,
        server_identity: &str,
        certificates: Vec<VerifiableCertificate>,
    ) {
        let _ = send_certificates_collect(server, sid, client, server_identity, certificates).await;
    }

    async fn send_certificates_collect(
        server: &AuthSocketServer<ProtoWallet>,
        sid: &str,
        client: &TestClient,
        server_identity: &str,
        certificates: Vec<VerifiableCertificate>,
    ) -> Vec<VerifiedEvent> {
        let frame = certificate_response_frame(client, server_identity, certificates).await;
        server.on_auth_message(sid, frame).await;
        server
            .pump_until_for_test(sid, |_, events| {
                (!events.is_empty()
                    || !matches!(
                        server.certificate_authorization(sid),
                        Some(CertificateAuthorization::Pending)
                    ))
                .then_some(events)
            })
            .await
    }

    async fn certificate_response_frame(
        client: &TestClient,
        server_identity: &str,
        certificates: Vec<VerifiableCertificate>,
    ) -> AuthMessage {
        client
            .peer
            .send_certificate_response(server_identity, certificates)
            .await
            .expect("send certificateResponse");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let frame = {
                let mut rx = client.out_rx.lock().await;
                rx.try_recv().ok()
            };
            if let Some(frame) = frame {
                return frame;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "certificateResponse was not emitted"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn requested_certificates_are_received_and_acceptance_gates_session() {
        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        client
            .peer
            .listen_for_certificates_requested(Arc::new(|_, _| {}));
        let mut request_rx = client
            .peer
            .on_certificate_request()
            .expect("fresh certificate request receiver");

        let server = AuthSocketServer::new();
        server.set_certificates_to_request(requested_certificates(server_identity.clone()));
        let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, usize)>::new()));
        let seen_cb = seen.clone();
        let expected_identity = client.identity.clone();
        server.set_certificate_authorizer(move |identity, certificates| {
            let seen = seen_cb.clone();
            let expected_identity = expected_identity.clone();
            async move {
                seen.lock()
                    .expect("seen mutex")
                    .push((identity.clone(), certificates.len()));
                if identity == expected_identity
                    && certificates.len() == 1
                    && certificates[0].cert_type == CertificateType([7; 32])
                {
                    CertificateAuthorizationDecision::Accept
                } else {
                    CertificateAuthorizationDecision::Reject(
                        "membership certificate did not match".into(),
                    )
                }
            }
        });
        server.add_connection("sock1", wallet(0x11));

        // The first general event completes BRC-103 structurally, but cannot
        // establish application identity before certificate authorization.
        let events =
            client_send_collect(&server, "sock1", &client, "authenticated", &json!({})).await;
        assert!(
            events.is_empty(),
            "pending certificate gate must suppress events"
        );
        assert_eq!(server.identity_key("sock1"), None);
        assert_eq!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Pending)
        );

        let (requester, requested) = request_rx
            .try_recv()
            .expect("handshake certificate request");
        assert_eq!(requester, server_identity);
        assert!(requested.contains_key("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="));

        let certificate = membership_certificate(0x22, 0x11, &server_identity).await;
        send_certificates(
            &server,
            "sock1",
            &client,
            &server_identity,
            vec![certificate],
        )
        .await;
        assert_eq!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Accepted {
                identity_key: client.identity.clone()
            })
        );
        assert_eq!(
            *seen.lock().expect("seen mutex"),
            vec![(client.identity.clone(), 1)],
            "the blocking authorizer receives the peer identity and certificates"
        );

        let events =
            client_send_collect(&server, "sock1", &client, "authenticated", &json!({})).await;
        assert_eq!(events.len(), 1, "accepted peer may proceed");
        assert_eq!(server.identity_key("sock1"), Some(client.identity.clone()));
    }

    #[tokio::test]
    async fn acceptance_releases_events_deferred_while_pending() {
        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        client
            .peer
            .listen_for_certificates_requested(Arc::new(|_, _| {}));
        let server = AuthSocketServer::new();
        server.set_certificates_to_request(requested_certificates(server_identity.clone()));
        server
            .set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
        server.add_connection("sock1", wallet(0x11));

        let events = client_send_collect(
            &server,
            "sock1",
            &client,
            "queuedBeforeCertificate",
            &json!({ "sequence": 1 }),
        )
        .await;
        assert!(
            events.is_empty(),
            "pending event must initially be withheld"
        );

        let released = send_certificates_collect(
            &server,
            "sock1",
            &client,
            &server_identity,
            vec![membership_certificate(0x22, 0x11, &server_identity).await],
        )
        .await;
        assert_eq!(released.len(), 1, "accept must release the deferred event");
        assert_eq!(released[0].event_name, "queuedBeforeCertificate");
        assert_eq!(released[0].data, json!({ "sequence": 1 }));
    }

    #[tokio::test]
    async fn concurrent_certificate_responses_invoke_authorizer_once() {
        const RESPONSE_COUNT: usize = 8;

        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        client
            .peer
            .listen_for_certificates_requested(Arc::new(|_, _| {}));
        let server = Arc::new(AuthSocketServer::new());
        server.set_certificates_to_request(requested_certificates(server_identity.clone()));
        let invocations = Arc::new(AtomicUsize::new(0));
        let invocations_cb = invocations.clone();
        let started = Arc::new(tokio::sync::Notify::new());
        let started_cb = started.clone();
        let release = Arc::new(tokio::sync::Notify::new());
        let release_cb = release.clone();
        server.set_certificate_authorizer(move |_, _| {
            let invocations = invocations_cb.clone();
            let started = started_cb.clone();
            let release = release_cb.clone();
            async move {
                invocations.fetch_add(1, Ordering::SeqCst);
                started.notify_one();
                release.notified().await;
                CertificateAuthorizationDecision::Accept
            }
        });
        server.add_connection("sock1", wallet(0x11));
        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;

        let certificate = membership_certificate(0x22, 0x11, &server_identity).await;
        let mut frames = Vec::with_capacity(RESPONSE_COUNT);
        for _ in 0..RESPONSE_COUNT {
            frames.push(
                certificate_response_frame(&client, &server_identity, vec![certificate.clone()])
                    .await,
            );
        }

        let drives = frames.into_iter().map(|frame| {
            let server = server.clone();
            tokio::spawn(async move { server.on_auth_message("sock1", frame).await })
        });
        let drives = drives.collect::<Vec<_>>();
        started.notified().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            1,
            "one Pending decision must have exactly one in-flight authorizer"
        );

        release.notify_waiters();
        for drive in drives {
            drive.await.expect("certificate-response drive");
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while !matches!(
                server.certificate_authorization("sock1"),
                Some(CertificateAuthorization::Accepted { .. })
            ) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("authorizer must reach its terminal decision");
        assert!(matches!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Accepted { .. })
        ));
        assert!(
            !server
                .conn("sock1")
                .expect("connection")
                .certificate_authorizer_in_flight
                .load(Ordering::SeqCst),
            "the terminal transition must clear the in-flight claim"
        );
    }

    #[tokio::test]
    async fn session_identity_lock_is_released_before_pending_rejection() {
        let server = AuthSocketServer::new();
        server
            .set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
        server.add_connection("sock1", wallet(0x11));
        let conn = server.conn("sock1").expect("connection");
        *conn.session_peer_identity_key.write() = Some("original identity".into());

        // Hold both locks that reproduce the old inversion window. The worker
        // first blocks on session_identity. Once released, fixed code drops
        // that guard before it blocks on deferred_events for rejection.
        let deferred = conn.deferred_events.lock();
        let session = conn.session_peer_identity_key.read();
        let (attempting_tx, attempting_rx) = std::sync::mpsc::sync_channel(0);
        let conn_worker = conn.clone();
        let worker = std::thread::spawn(move || {
            attempting_tx.send(()).expect("signal lock attempt");
            AuthSocketServer::record_session_peer_identity(
                &conn_worker,
                "different identity".into(),
            );
        });
        attempting_rx.recv().expect("worker lock attempt");
        // The rendezvous only proves the worker sent, not that it has queued on
        // `session_peer_identity_key`. Without this park the main thread usually
        // re-acquires the lock in the handful of instructions after `drop`, and
        // the inversion is never exercised: restoring the pre-fix body of
        // `record_session_peer_identity` passed 27 of 40 runs, so a reintroduced
        // deadlock would clear CI roughly two times in three. Once the worker is
        // genuinely queued, parking_lot hands it the write on release, so the
        // buggy ordering holds the guard and the `try_write_for` below times out
        // deterministically.
        std::thread::sleep(Duration::from_millis(50));
        drop(session);

        let session = conn
            .session_peer_identity_key
            .try_write_for(Duration::from_secs(1))
            .expect("rejection must not hold session identity while waiting for deferred events");
        drop(session);
        drop(deferred);
        worker.join().expect("identity mismatch worker");

        assert!(matches!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Rejected { reason, .. })
                if reason.contains("session identity changed")
        ));
    }

    #[tokio::test]
    async fn pending_event_overflow_is_terminal_and_releases_retained_payloads() {
        let server = AuthSocketServer::new();
        server
            .set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
        server.add_connection("sock1", wallet(0x11));
        let conn = server.conn("sock1").expect("connection");
        let sender = identity_for_scalar(0x22).await;
        let mut events = (0..=MAX_DEFERRED_EVENTS)
            .map(|sequence| VerifiedEvent {
                sender: sender.clone(),
                event_name: "unauthorized".into(),
                data: json!({ "sequence": sequence }),
            })
            .collect::<Vec<_>>();

        server.gate_or_defer_events("sock1", &conn, &mut events);

        assert!(events.is_empty());
        assert!(matches!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Rejected { reason, .. })
                if reason.contains("deferral limit exceeded")
        ));
        let deferred = conn.deferred_events.lock();
        assert!(deferred.events.is_empty());
        assert_eq!(deferred.bytes, 0);
    }

    #[tokio::test]
    async fn pending_event_byte_overflow_is_terminal() {
        let server = AuthSocketServer::new();
        server
            .set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
        server.add_connection("sock1", wallet(0x11));
        let conn = server.conn("sock1").expect("connection");
        let mut events = vec![VerifiedEvent {
            sender: identity_for_scalar(0x22).await,
            event_name: "oversizedUnauthorized".into(),
            data: json!({ "payload": "x".repeat(MAX_DEFERRED_EVENT_BYTES) }),
        }];

        server.gate_or_defer_events("sock1", &conn, &mut events);

        assert!(events.is_empty());
        assert!(matches!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Rejected { reason, .. })
                if reason.contains("deferral limit exceeded")
        ));
        assert!(conn.deferred_events.lock().events.is_empty());
    }

    #[tokio::test]
    async fn configured_deferral_limits_are_snapshotted_by_new_connections() {
        let server = AuthSocketServer::new();
        server
            .set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
        server.set_certificate_authorization_deferral_limits(
            MAX_DEFERRED_EVENTS + 1,
            MAX_DEFERRED_EVENT_BYTES,
        );
        server.add_connection("sock1", wallet(0x11));
        let conn = server.conn("sock1").expect("connection");
        let mut events = (0..=MAX_DEFERRED_EVENTS)
            .map(|sequence| VerifiedEvent {
                sender: "pending peer".into(),
                event_name: "withinConfiguredLimit".into(),
                data: json!({ "sequence": sequence }),
            })
            .collect::<Vec<_>>();

        server.gate_or_defer_events("sock1", &conn, &mut events);

        assert!(events.is_empty());
        assert_eq!(conn.deferred_events.lock().events.len(), 33);
        assert_eq!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Pending)
        );
    }

    #[tokio::test]
    async fn certificate_rejection_is_surfaced_and_never_silently_passes() {
        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        client
            .peer
            .listen_for_certificates_requested(Arc::new(|_, _| {}));
        let server = AuthSocketServer::new();
        server.set_certificates_to_request(requested_certificates(server_identity.clone()));
        let decisions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let decisions_cb = decisions.clone();
        server.set_certificate_authorizer(move |_, _| {
            let attempt = decisions_cb.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt == 0 {
                    CertificateAuthorizationDecision::Reject("membership revoked".into())
                } else {
                    CertificateAuthorizationDecision::Accept
                }
            }
        });
        server.add_connection("sock1", wallet(0x11));

        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;
        send_certificates(
            &server,
            "sock1",
            &client,
            &server_identity,
            vec![membership_certificate(0x22, 0x11, &server_identity).await],
        )
        .await;

        assert_eq!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Rejected {
                identity_key: client.identity.clone(),
                reason: "membership revoked".into(),
            }),
            "the rejection and reason are observable by transport consumers"
        );
        let rejected_frame = client
            .peer
            .create_general_message(&server_identity, encode_event("appPing", &json!({})))
            .await
            .expect("sign against existing session");
        server.on_auth_message("sock1", rejected_frame).await;
        let (_, events) = server.pump_once_for_test("sock1").await;
        assert!(
            events.is_empty(),
            "a rejected peer must never dispatch events"
        );
        assert_eq!(server.identity_key("sock1"), None);

        // A later valid batch whose callback would accept must not run and must
        // never revive a terminal rejection.
        send_certificates(
            &server,
            "sock1",
            &client,
            &server_identity,
            vec![membership_certificate(0x22, 0x11, &server_identity).await],
        )
        .await;
        assert_eq!(decisions.load(Ordering::SeqCst), 1);
        assert!(matches!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Rejected { reason, .. })
                if reason == "membership revoked"
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn no_certificate_configuration_preserves_legacy_handshake() {
        let server = AuthSocketServer::new();
        server.add_connection("sock1", wallet(0x11));
        let conn = server.conn("sock1").expect("default connection");
        server.ensure_test_pump("sock1").await;
        let client = test_client(0x22).await;

        let payload = encode_event("authenticated", &json!({}));
        let peer = client.peer.clone();
        let send = tokio::spawn(async move { peer.send_message("", payload).await });
        let initial_request = loop {
            if let Ok(frame) = client.out_rx.lock().await.try_recv() {
                break frame;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        };
        let certificate_io = conn.handle.lock_certificate_io_for_test().await;
        let before = tokio::time::Instant::now();
        tokio::time::timeout(
            std::time::Duration::from_millis(1),
            server.on_auth_message("sock1", initial_request),
        )
        .await
        .expect("legacy drive must not acquire the certificate I/O mutex");
        assert_eq!(
            tokio::time::Instant::now(),
            before,
            "legacy initialRequest drive must introduce no timer await"
        );
        drop(certificate_io);
        let outbound = server
            .pump_until_for_test("sock1", |outbound, _| {
                (!outbound.is_empty()).then_some(outbound)
            })
            .await;
        assert_eq!(outbound.len(), 1);
        assert_eq!(outbound[0].message_type, MessageType::InitialResponse);
        assert!(
            outbound[0].requested_certificates.is_none(),
            "default-off must not add requestedCertificates to the wire"
        );
        assert!(outbound[0].certificates.is_none());
        assert!(outbound[0].payload.is_none());
        assert!(outbound[0].signature.is_some());
        assert_eq!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::NotRequired)
        );
        for response in outbound {
            let _ = client.in_tx.send(response).await;
        }

        let general = loop {
            if let Ok(frame) = client.out_rx.lock().await.try_recv() {
                break frame;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        };
        let certificate_io = conn.handle.lock_certificate_io_for_test().await;
        let before = tokio::time::Instant::now();
        tokio::time::timeout(
            std::time::Duration::from_millis(1),
            server.on_auth_message("sock1", general),
        )
        .await
        .expect("legacy drive must not acquire the certificate I/O mutex");
        assert_eq!(
            tokio::time::Instant::now(),
            before,
            "legacy general-message drive must introduce no timer await"
        );
        let event = server
            .pump_until_for_test("sock1", |outbound, mut events| {
                assert!(outbound.is_empty(), "legacy event ordering is unchanged");
                (!events.is_empty()).then(|| events.remove(0))
            })
            .await;
        assert_eq!(event.event_name, "authenticated");
        drop(certificate_io);
        send.await.expect("send task").expect("send message");
    }

    #[tokio::test]
    async fn default_server_drains_unsolicited_verified_certificate_batches() {
        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        let server = AuthSocketServer::new();
        server.add_connection("sock1", wallet(0x11));
        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;
        let certificate = membership_certificate(0x22, 0x11, &server_identity).await;

        for response_number in 1..=33 {
            let frame =
                certificate_response_frame(&client, &server_identity, vec![certificate.clone()])
                    .await;
            tokio::time::timeout(
                Duration::from_millis(250),
                server.on_auth_message("sock1", frame),
            )
            .await
            .unwrap_or_else(|_| panic!("certificateResponse {response_number} wedged"));
        }
    }

    #[tokio::test]
    async fn late_certificate_listener_does_not_wedge_response_processing() {
        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        let server = Arc::new(AuthSocketServer::new());
        server.add_connection("sock1", wallet(0x11));
        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;
        server.listen_for_certificates_requested(Arc::new(|_, _, _| {}));
        let certificate = membership_certificate(0x22, 0x11, &server_identity).await;

        for response_number in 1..=33 {
            let frame =
                certificate_response_frame(&client, &server_identity, vec![certificate.clone()])
                    .await;
            tokio::time::timeout(
                Duration::from_millis(250),
                server.on_auth_message("sock1", frame),
            )
            .await
            .unwrap_or_else(|_| panic!("certificateResponse {response_number} wedged"));
        }

        tokio::time::timeout(
            Duration::from_millis(250),
            server.send_certificate_response("sock1", &client.identity, Vec::new()),
        )
        .await
        .expect("a later server certificate response must not wedge")
        .expect("the established session accepts a certificate response");
    }

    #[tokio::test]
    async fn tampered_certificate_batch_and_garbage_signature_never_reach_authorizer() {
        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        client
            .peer
            .listen_for_certificates_requested(Arc::new(|_, _| {}));

        let invocations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let invocations_cb = invocations.clone();
        let server = AuthSocketServer::new();
        server.set_certificates_to_request(requested_certificates(server_identity.clone()));
        server.set_certificate_authorizer(move |_, _| {
            invocations_cb.fetch_add(1, Ordering::SeqCst);
            async { CertificateAuthorizationDecision::Accept }
        });
        server.add_connection("sock1", wallet(0x11));
        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;

        let genuine = membership_certificate(0x22, 0x11, &server_identity).await;
        let mut tampered =
            certificate_response_frame(&client, &server_identity, vec![genuine]).await;
        tampered.certificates = Some(vec![
            membership_certificate(0x33, 0x11, &server_identity).await,
        ]);
        tampered.signature = Some(vec![0xde, 0xad, 0xbe, 0xef]);

        server.on_auth_message("sock1", tampered).await;
        tokio::task::yield_now().await;
        let (outbound, events) = server.pump_once_for_test("sock1").await;
        assert!(outbound.is_empty() && events.is_empty());
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            0,
            "only SDK-verified batches may reach the authorizer"
        );
        assert_eq!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Pending),
            "an SDK-rejected batch remains pending until the authorization deadline"
        );
    }

    #[tokio::test]
    async fn unsigned_pre_handshake_certificate_response_never_reaches_authorizer() {
        let server_identity = identity_for_scalar(0x11).await;
        let client_identity = identity_for_scalar(0x22).await;
        let invocations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let invocations_cb = invocations.clone();
        let server = AuthSocketServer::new();
        server.set_certificate_authorizer(move |_, _| {
            invocations_cb.fetch_add(1, Ordering::SeqCst);
            async { CertificateAuthorizationDecision::Accept }
        });
        server.add_connection("sock1", wallet(0x11));

        server
            .on_auth_message(
                "sock1",
                AuthMessage {
                    version: "0.1".into(),
                    message_type: MessageType::CertificateResponse,
                    identity_key: client_identity.clone(),
                    nonce: Some("attacker-nonce".into()),
                    your_nonce: Some("forged-session-nonce".into()),
                    initial_nonce: None,
                    certificates: Some(vec![
                        membership_certificate(0x22, 0x11, &server_identity).await,
                    ]),
                    requested_certificates: None,
                    payload: None,
                    signature: None,
                },
            )
            .await;
        server.ensure_test_pump("sock1").await;
        tokio::task::yield_now().await;
        let (outbound, events) = server.pump_once_for_test("sock1").await;
        assert!(outbound.is_empty() && events.is_empty());
        assert_eq!(invocations.load(Ordering::SeqCst), 0);
        assert_eq!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Pending)
        );

        // The invalid frame does not become an application decision. A later
        // genuine handshake can still proceed structurally while authorization
        // remains pending.
        let client = test_client(0x22).await;
        let peer = client.peer.clone();
        let send = tokio::spawn(async move {
            peer.send_message("", encode_event("authenticated", &json!({})))
                .await
        });
        let initial_request = loop {
            if let Ok(frame) = client.out_rx.lock().await.try_recv() {
                break frame;
            }
            tokio::task::yield_now().await;
        };
        server.on_auth_message("sock1", initial_request).await;
        let outbound = server
            .pump_until_for_test("sock1", |outbound, events| {
                assert!(events.is_empty());
                (!outbound.is_empty()).then_some(outbound)
            })
            .await;
        assert_eq!(outbound[0].message_type, MessageType::InitialResponse);
        send.abort();
    }

    #[tokio::test]
    async fn half_configurations_fail_closed_and_are_observable() {
        let authorizer_only = AuthSocketServer::new();
        authorizer_only.set_certificate_authorizer(|_, _| async {
            CertificateAuthorizationDecision::Reject("denied".into())
        });
        authorizer_only.add_connection("sock-authorizer", wallet(0x11));
        assert_eq!(
            authorizer_only.certificate_authorization("sock-authorizer"),
            Some(CertificateAuthorization::Pending),
            "an authorizer by itself must gate instead of silently admitting"
        );

        let requested_only = AuthSocketServer::new();
        requested_only
            .set_certificates_to_request(requested_certificates(identity_for_scalar(0x11).await));
        requested_only.add_connection("sock-request", wallet(0x11));
        assert!(matches!(
            requested_only.certificate_authorization("sock-request"),
            Some(CertificateAuthorization::Rejected { reason, .. })
                if reason.contains("no certificate authorizer")
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn pending_certificate_authorization_has_a_terminal_deadline() {
        let server = AuthSocketServer::new();
        assert!(CERTIFICATE_AUTHORIZATION_TIMEOUT >= Duration::from_secs(30));
        server.set_certificate_authorization_timeout(Duration::from_secs(45));
        server
            .set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
        server.add_connection("sock1", wallet(0x11));
        let conn = server.conn("sock1").expect("pending connection");
        let mut events = vec![VerifiedEvent {
            sender: identity_for_scalar(0x22).await,
            event_name: "retainedUntilDeadline".into(),
            data: json!({ "payload": "pending" }),
        }];
        server.gate_or_defer_events("sock1", &conn, &mut events);
        assert_eq!(conn.deferred_events.lock().events.len(), 1);
        assert_eq!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Pending)
        );
        tokio::time::advance(Duration::from_secs(44)).await;
        assert_eq!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Pending),
            "the per-server timeout must be snapshotted by the connection"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Rejected { reason, .. })
                if reason.contains("timed out")
        ));
        assert!(
            conn.deferred_events.lock().events.is_empty(),
            "deadline expiry must release retained pending events"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn authorization_deadline_cancels_a_hung_authorizer() {
        let started = Arc::new(tokio::sync::Notify::new());
        let started_cb = started.clone();
        let server = Arc::new(AuthSocketServer::new());
        server.set_certificate_authorization_timeout(Duration::from_secs(5));
        server.set_certificate_authorizer(move |_, _| {
            let started = started_cb.clone();
            async move {
                started.notify_one();
                std::future::pending::<CertificateAuthorizationDecision>().await
            }
        });
        server.add_connection("sock1", wallet(0x11));
        let conn = server.conn("sock1").expect("pending connection");
        let identity = identity_for_scalar(0x22).await;
        *conn.session_peer_identity_key.write() = Some(identity.clone());
        let mut events = vec![VerifiedEvent {
            sender: identity.clone(),
            event_name: "parked".into(),
            data: json!({ "payload": true }),
        }];
        server.gate_or_defer_events("sock1", &conn, &mut events);

        let server_drive = server.clone();
        let conn_drive = conn.clone();
        let drive = tokio::spawn(async move {
            server_drive
                .authorize_verified_certificates(&conn_drive, identity, Vec::new())
                .await
        });
        started.notified().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        let released = drive.await.expect("timed authorizer task must finish");

        assert!(released.is_empty());
        assert!(matches!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Rejected { reason, .. })
                if reason.contains("timed out")
        ));
        assert!(conn.deferred_events.lock().events.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn legitimate_slow_authorizer_completes_with_the_sane_default() {
        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        client
            .peer
            .listen_for_certificates_requested(Arc::new(|_, _| {}));
        let server = AuthSocketServer::new();
        server.set_certificates_to_request(requested_certificates(server_identity.clone()));
        let started = Arc::new(tokio::sync::Notify::new());
        let started_cb = started.clone();
        server.set_certificate_authorizer(move |_, _| {
            let started = started_cb.clone();
            async move {
                started.notify_one();
                tokio::time::sleep(Duration::from_millis(3_500)).await;
                CertificateAuthorizationDecision::Accept
            }
        });
        server.add_connection("sock1", wallet(0x11));
        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;
        let frame = certificate_response_frame(
            &client,
            &server_identity,
            vec![membership_certificate(0x22, 0x11, &server_identity).await],
        )
        .await;
        server.on_auth_message("sock1", frame).await;
        started.notified().await;
        tokio::time::advance(Duration::from_millis(3_500)).await;
        tokio::task::yield_now().await;
        assert!(matches!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Accepted { .. })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn authorizer_outlives_sdk_listener_timeout_and_still_reaches_a_decision() {
        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        client
            .peer
            .listen_for_certificates_requested(Arc::new(|_, _| {}));
        let started = Arc::new(tokio::sync::Notify::new());
        let started_cb = started.clone();
        let invocations = Arc::new(AtomicUsize::new(0));
        let invocations_cb = invocations.clone();
        let server = AuthSocketServer::new();
        server.set_certificate_authorization_timeout(Duration::from_secs(60));
        server.set_certificates_to_request(requested_certificates(server_identity.clone()));
        server.set_certificate_authorizer(move |_, _| {
            let started = started_cb.clone();
            let invocations = invocations_cb.clone();
            async move {
                invocations.fetch_add(1, Ordering::SeqCst);
                started.notify_one();
                // Deliberately exceed bsv-sdk's 30-second certificate-listener
                // cap while remaining inside this crate's configured deadline.
                tokio::time::sleep(Duration::from_secs(31)).await;
                CertificateAuthorizationDecision::Accept
            }
        });
        server.add_connection("sock1", wallet(0x11));
        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;
        let certificate = membership_certificate(0x22, 0x11, &server_identity).await;
        let first =
            certificate_response_frame(&client, &server_identity, vec![certificate.clone()]).await;
        server.on_auth_message("sock1", first).await;
        started.notified().await;

        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Pending),
            "the crate's 60-second policy deadline, not the SDK listener cap, owns the decision"
        );

        // A retry arriving after the SDK listener budget must not expose a
        // permanently stuck in-flight latch. The original long lookup may
        // still own the single-flight claim and must reach its terminal result.
        let retry = certificate_response_frame(&client, &server_identity, vec![certificate]).await;
        server.on_auth_message("sock1", retry).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(
            matches!(
                server.certificate_authorization("sock1"),
                Some(CertificateAuthorization::Accepted { .. })
            ),
            "long authorizer must reach its terminal decision"
        );
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            1,
            "a retry must not start a concurrent policy lookup"
        );
    }

    #[tokio::test]
    async fn superseded_authorizer_drops_deferred_events_before_sink_invocation() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let server_identity = identity_for_scalar(0x11).await;
            let client = test_client(0x22).await;
            let started = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let started_cb = started.clone();
            let release_cb = release.clone();
            let server = AuthSocketServer::new();
            server.set_certificate_authorizer(move |_, _| {
                let started = started_cb.clone();
                let release = release_cb.clone();
                async move {
                    started.notify_one();
                    release.notified().await;
                    CertificateAuthorizationDecision::Accept
                }
            });
            server.add_connection("sock1", wallet(0x11));
            client_send(
                &server,
                "sock1",
                &client,
                "deferredFromOldConnection",
                &json!({ "generation": "old" }),
            )
            .await;
            let old_conn = server.conn("sock1").expect("retain old connection");

            let certificate =
                certificate_response_frame(&client, &server_identity, Vec::new()).await;
            server.on_auth_message("sock1", certificate).await;
            started.notified().await;

            server.add_connection("sock1", wallet(0x11));
            release.notify_one();

            let mut old_pump = old_conn.test_pump.lock().await;
            let old_pump = old_pump.as_mut().expect("old test pump");
            let delivery =
                tokio::time::timeout(Duration::from_millis(300), old_pump.released_rx.recv()).await;
            assert!(
                !matches!(delivery, Ok(Some(_))),
                "superseded authorizer invoked its retained sink: {delivery:?}"
            );
        })
        .await
        .expect("superseded-authorizer regression must not hang");
    }

    #[tokio::test]
    async fn cancelled_authorizer_releases_single_flight_latch_for_retry() {
        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        client
            .peer
            .listen_for_certificates_requested(Arc::new(|_, _| {}));
        let started = Arc::new(tokio::sync::Notify::new());
        let started_cb = started.clone();
        let invocations = Arc::new(AtomicUsize::new(0));
        let invocations_cb = invocations.clone();
        let server = Arc::new(AuthSocketServer::new());
        server.set_certificate_authorizer(move |_, _| {
            let started = started_cb.clone();
            let invocation = invocations_cb.fetch_add(1, Ordering::SeqCst);
            async move {
                if invocation == 0 {
                    started.notify_one();
                    std::future::pending::<CertificateAuthorizationDecision>().await
                } else {
                    CertificateAuthorizationDecision::Accept
                }
            }
        });
        server.add_connection("sock1", wallet(0x11));
        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;
        let conn = server.conn("sock1").expect("pending connection");
        let identity = client.identity.clone();
        let server_drive = server.clone();
        let conn_drive = conn.clone();
        let first = tokio::spawn(async move {
            server_drive
                .authorize_verified_certificates(&conn_drive, identity, Vec::new())
                .await
        });
        started.notified().await;
        first.abort();
        assert!(first
            .await
            .expect_err("first authorizer is cancelled")
            .is_cancelled());

        let retry = certificate_response_frame(&client, &server_identity, Vec::new()).await;
        server.on_auth_message("sock1", retry).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while !matches!(
                server.certificate_authorization("sock1"),
                Some(CertificateAuthorization::Accepted { .. })
            ) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a subsequent certificateResponse must invoke the authorizer");
        assert_eq!(invocations.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_winning_during_authorizer_is_terminal_after_late_accept() {
        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        client
            .peer
            .listen_for_certificates_requested(Arc::new(|_, _| {}));
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let server = Arc::new(AuthSocketServer::new());
        server.set_certificate_authorization_timeout(Duration::from_secs(5));
        server.set_certificates_to_request(requested_certificates(server_identity.clone()));
        let started_cb = started.clone();
        let release_cb = release.clone();
        server.set_certificate_authorizer(move |_, _| {
            let started = started_cb.clone();
            let release = release_cb.clone();
            async move {
                started.notify_one();
                release.notified().await;
                CertificateAuthorizationDecision::Accept
            }
        });
        server.add_connection("sock1", wallet(0x11));
        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;
        let frame = certificate_response_frame(
            &client,
            &server_identity,
            vec![membership_certificate(0x22, 0x11, &server_identity).await],
        )
        .await;
        let server_drive = server.clone();
        let drive = tokio::spawn(async move { server_drive.on_auth_message("sock1", frame).await });
        started.notified().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(server.expire_certificate_authorization("sock1"));
        release.notify_one();
        drive.await.expect("certificate drive");
        assert!(matches!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Rejected { reason, .. }) if reason.contains("timed out")
        ));
    }

    #[tokio::test]
    async fn accepted_identity_mismatch_is_terminally_rejected() {
        let server_identity = identity_for_scalar(0x11).await;
        let client = test_client(0x22).await;
        client
            .peer
            .listen_for_certificates_requested(Arc::new(|_, _| {}));
        let server = AuthSocketServer::new();
        server.set_certificates_to_request(requested_certificates(server_identity.clone()));
        server
            .set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
        server.add_connection("sock1", wallet(0x11));
        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;
        send_certificates(
            &server,
            "sock1",
            &client,
            &server_identity,
            vec![membership_certificate(0x22, 0x11, &server_identity).await],
        )
        .await;

        let victim_identity = identity_for_scalar(0x33).await;
        let conn = server.conn("sock1").expect("connection");
        *conn.certificate_authorization.write() = CertificateAuthorization::Accepted {
            identity_key: victim_identity,
        };
        let frame = client
            .peer
            .create_general_message(&server_identity, encode_event("appPing", &json!({})))
            .await
            .expect("signed general frame");
        server.on_auth_message("sock1", frame).await;
        let events = server
            .pump_until_for_test("sock1", |outbound, events| {
                assert!(outbound.is_empty());
                (!matches!(
                    server.certificate_authorization("sock1"),
                    Some(CertificateAuthorization::Accepted { .. })
                ))
                .then_some(events)
            })
            .await;
        assert!(events.is_empty());
        assert!(matches!(
            server.certificate_authorization("sock1"),
            Some(CertificateAuthorization::Rejected { reason, .. })
                if reason.contains("does not match general-message sender")
        ));
    }

    #[tokio::test]
    async fn server_certificate_response_never_initiates_a_handshake() {
        let server = AuthSocketServer::new();
        server.listen_for_certificates_requested(Arc::new(|_, _, _| {}));
        server.add_connection("sock1", wallet(0x11));
        let unknown_identity = identity_for_scalar(0x22).await;
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            server.send_certificate_response("sock1", &unknown_identity, Vec::new()),
        )
        .await
        .expect("must fail immediately without polling for a handshake");
        assert!(matches!(result, Err(AuthError::SessionNotFound(_))));
        server.ensure_test_pump("sock1").await;
        let (outbound, _) = server.pump_once_for_test("sock1").await;
        assert!(
            outbound.is_empty(),
            "non-initiating response must not queue an initialRequest"
        );
    }

    #[tokio::test]
    async fn certificate_request_listener_applies_to_peers_and_can_be_stopped() {
        let server = AuthSocketServer::new();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_cb = seen.clone();
        let listener_id = server.listen_for_certificates_requested(Arc::new(
            move |socket_id, identity_key, requested| {
                seen_cb.lock().expect("seen mutex").push((
                    socket_id,
                    identity_key,
                    requested.types.len(),
                ));
            },
        ));
        server.add_connection("sock1", wallet(0x11));

        let client = test_client(0x22).await;
        client
            .peer
            .set_certificates_to_request(requested_certificates(client.identity.clone()));
        let peer = client.peer.clone();
        let handshake = tokio::spawn(async move { peer.get_authenticated_session("").await });
        let initial_request = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(frame) = client.out_rx.lock().await.try_recv() {
                    break frame;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("client initialRequest");
        server.ensure_test_pump("sock1").await;
        server.on_auth_message("sock1", initial_request).await;
        let outbound = server
            .pump_until_for_test("sock1", |outbound, _| {
                (!outbound.is_empty()).then_some(outbound)
            })
            .await;
        for response in outbound {
            let _ = client.in_tx.send(response).await;
        }
        handshake
            .await
            .expect("handshake task")
            .expect("certificate-request handshake");

        assert_eq!(
            *seen.lock().expect("seen mutex"),
            vec![("sock1".to_string(), client.identity.clone(), 1)],
            "the server-wide listener receives socket, requester, and requested set"
        );
        let conn = server.conn("sock1").expect("connection");
        assert!(conn.certificate_request_bridge_id.read().is_some());

        server.stop_listening_for_certificates_requested(listener_id);
        assert!(conn.certificate_request_bridge_id.read().is_none());
    }

    #[tokio::test]
    async fn verified_sender_sets_identity() {
        let server = AuthSocketServer::new();
        server.add_connection("sock1", wallet(0x11));
        let client = test_client(0x22).await;

        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;

        assert_eq!(
            server.identity_key("sock1").as_deref(),
            Some(client.identity.as_str()),
            "identity must be the cryptographically verified sender"
        );
    }

    /// A1a: a general message whose envelope `identity_key` is forged (differs
    /// from the actual signer) must NOT set the room identity — the signature
    /// does not verify under the forged key, so the frame yields no event and
    /// no identity.
    #[tokio::test]
    async fn forged_envelope_identity_does_not_own_the_socket() {
        let server = AuthSocketServer::new();
        server.add_connection("sock1", wallet(0x11));
        let client = test_client(0x22).await;
        // The victim key the attacker claims to be.
        let victim = test_client(0x33).await;
        assert_ne!(client.identity, victim.identity);

        let payload = encode_event("authenticated", &json!({}));
        let peer = client.peer.clone();
        let send = tokio::spawn(async move { peer.send_message("", payload).await });

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut saw_general = false;
        let mut finished = false;
        loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "handshake forwarding timed out"
            );
            let frame = {
                let mut rx = client.out_rx.lock().await;
                rx.try_recv().ok()
            };
            if let Some(mut frame) = frame {
                let is_general = frame.message_type == MessageType::General;
                if is_general {
                    // Forge the unverified envelope claim.
                    frame.identity_key = victim.identity.clone();
                    saw_general = true;
                }
                server.ensure_test_pump("sock1").await;
                server.on_auth_message("sock1", frame).await;
                let (outbound, events) = server.pump_once_for_test("sock1").await;
                if is_general {
                    assert!(
                        events.is_empty(),
                        "forged general message must not verify into an event"
                    );
                }
                for m in outbound {
                    let _ = client.in_tx.send(m).await;
                }
            } else {
                finished = send.is_finished();
            }
            let (outbound, events) = server.pump_once_for_test("sock1").await;
            assert!(
                events.is_empty(),
                "forged general message must not verify into an event"
            );
            for message in outbound {
                let _ = client.in_tx.send(message).await;
            }
            if finished {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let _ = send.await.expect("send task"); // client-side send may report success
        assert!(saw_general, "test must exercise the forged general frame");

        // The forged claim must not have become the socket identity.
        assert_ne!(
            server.identity_key("sock1").as_deref(),
            Some(victim.identity.as_str()),
            "A1a: forged envelope identity_key must never own the socket"
        );
        assert_eq!(
            server.identity_key("sock1"),
            None,
            "no verified general message -> no identity at all"
        );
    }

    /// A1b: an emit/broadcast to a socket that has not completed mutual auth
    /// must produce nothing — and must NOT initiate a handshake toward it.
    #[tokio::test]
    async fn emit_to_unauthenticated_socket_fails_closed() {
        let server = AuthSocketServer::new();
        server.add_connection("sock1", wallet(0x11));
        // Socket joined a room but never authenticated.
        server.join_room("sock1", "roomA");

        let msgs = server
            .emit_to_room("roomA", "sendMessage-roomA", &json!({"x": 1}))
            .await;
        assert!(
            msgs.is_empty(),
            "no signed frames for unauthenticated members"
        );

        let msgs = server.emit_to_socket("sock1", "hello", &json!({})).await;
        assert!(
            msgs.is_empty(),
            "no signed frames for unauthenticated socket"
        );

        // Crucially: nothing was queued toward the socket — no handshake was
        // initiated by the broadcast path (send_message would have produced an
        // initialRequest on the outbound channel).
        server.ensure_test_pump("sock1").await;
        let (outbound, _) = server.pump_once_for_test("sock1").await;
        assert!(
            outbound.is_empty(),
            "A1b: broadcast must never initiate a handshake"
        );
    }

    /// A1a backbone — per-socket `Peer`/`SessionManager` isolation. A genuine,
    /// fully-signed general frame captured from one socket's completed handshake
    /// must NOT verify when replayed onto a *different* socket: its `your_nonce`
    /// names a session that lives only in the origin socket's independent
    /// `Peer`, so the replay resolves no session and yields no event/identity.
    /// This is the invariant the forged-envelope test does not exercise, and the
    /// one a future consolidation to a shared `Peer` (e.g. for per-server memory
    /// at scale) would silently break — this test fails if that ever happens.
    #[tokio::test]
    async fn genuine_general_frame_does_not_replay_onto_another_socket() {
        let server = AuthSocketServer::new();
        // Same server key on both sockets — only the per-socket Peer/session
        // isolation (not a key difference) stops the replay.
        server.add_connection("sockA", wallet(0x11));
        server.add_connection("sockB", wallet(0x11));
        let client = test_client(0x22).await;

        // Drive the client's handshake against sockA, capturing the signed
        // General frame it emits after the handshake completes.
        let payload = encode_event("authenticated", &json!({}));
        let peer = client.peer.clone();
        let send = tokio::spawn(async move { peer.send_message("", payload).await });

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut captured_general: Option<AuthMessage> = None;
        let mut finished = false;
        loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "handshake forwarding timed out"
            );
            let frame = {
                let mut rx = client.out_rx.lock().await;
                rx.try_recv().ok()
            };
            if let Some(frame) = frame {
                if frame.message_type == MessageType::General {
                    captured_general = Some(frame.clone());
                }
                server.ensure_test_pump("sockA").await;
                server.on_auth_message("sockA", frame).await;
                let (outbound, _) = server.pump_once_for_test("sockA").await;
                for m in outbound {
                    let _ = client.in_tx.send(m).await;
                }
            } else {
                finished = send.is_finished();
            }
            let (outbound, _) = server.pump_once_for_test("sockA").await;
            for message in outbound {
                let _ = client.in_tx.send(message).await;
            }
            if finished {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let _ = send.await.expect("send task");

        let general = captured_general.expect("must capture a signed general frame");
        // Sanity: on its origin socket the frame genuinely established identity.
        assert_eq!(
            server.identity_key("sockA").as_deref(),
            Some(client.identity.as_str()),
            "the captured frame is a genuine, identity-establishing general message"
        );

        // Replay the exact signed frame onto sockB's independent Peer/session.
        server.ensure_test_pump("sockB").await;
        server.on_auth_message("sockB", general).await;
        tokio::task::yield_now().await;
        let (_, events) = server.pump_once_for_test("sockB").await;
        assert!(
            events.is_empty(),
            "cross-socket replay must not verify into an event"
        );
        assert_eq!(
            server.identity_key("sockB"),
            None,
            "A1a backbone: a frame from another socket's session owns nothing here"
        );
    }

    #[tokio::test]
    async fn unmatched_general_errors_do_not_wedge_certificate_exchange_or_valid_event() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let server_identity = identity_for_scalar(0x11).await;
            let client = test_client(0x22).await;
            client
                .peer
                .listen_for_certificates_requested(Arc::new(|_, _| {}));
            let server = AuthSocketServer::new();
            server.set_certificates_to_request(requested_certificates(server_identity.clone()));
            server.set_certificate_authorizer(|_, _| async {
                CertificateAuthorizationDecision::Accept
            });
            server.add_connection("sock1", wallet(0x11));
            client_send(&server, "sock1", &client, "pending", &json!({})).await;

            for sequence in 0..200 {
                server
                    .on_auth_message(
                        "sock1",
                        AuthMessage {
                            version: "0.1".into(),
                            message_type: MessageType::General,
                            identity_key: client.identity.clone(),
                            nonce: Some(format!("unmatched-{sequence}")),
                            initial_nonce: None,
                            your_nonce: Some(format!("unresolvable-{sequence}")),
                            certificates: None,
                            requested_certificates: None,
                            payload: Some(encode_event("ignored", &json!(sequence))),
                            signature: Some(vec![0]),
                        },
                    )
                    .await;
            }

            send_certificates(
                &server,
                "sock1",
                &client,
                &server_identity,
                vec![membership_certificate(0x22, 0x11, &server_identity).await],
            )
            .await;
            let events = client_send_collect(
                &server,
                "sock1",
                &client,
                "afterErrorFlood",
                &json!({ "valid": true }),
            )
            .await;
            assert!(
                events
                    .iter()
                    .any(|event| event.event_name == "afterErrorFlood"),
                "the valid post-certificate frame must reach the pump"
            );
        })
        .await
        .expect("error-flood regression must not wedge");
    }

    #[tokio::test]
    async fn stray_general_before_handshake_does_not_consume_initial_response() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let server = AuthSocketServer::new();
            server.add_connection("sock1", wallet(0x11));
            server.ensure_test_pump("sock1").await;
            let client = test_client(0x22).await;
            server
                .on_auth_message(
                    "sock1",
                    AuthMessage {
                        version: "0.1".into(),
                        message_type: MessageType::General,
                        identity_key: client.identity.clone(),
                        nonce: Some("stray".into()),
                        initial_nonce: None,
                        your_nonce: Some("no-session".into()),
                        certificates: None,
                        requested_certificates: None,
                        payload: Some(encode_event("stray", &json!({}))),
                        signature: Some(vec![0]),
                    },
                )
                .await;
            let events =
                client_send_collect(&server, "sock1", &client, "handshakeStillWorks", &json!({}))
                    .await;
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].event_name, "handshakeStillWorks");
        })
        .await
        .expect("stray frame must not break the handshake");
    }

    #[tokio::test]
    async fn pump_preserves_general_arrival_order_without_sentinel_frame() {
        const EVENT_COUNT: usize = 8;

        tokio::time::timeout(Duration::from_secs(15), async {
            let server_identity = identity_for_scalar(0x11).await;
            let client = test_client(0x22).await;
            client
                .peer
                .listen_for_certificates_requested(Arc::new(|_, _| {}));
            let started = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let server = AuthSocketServer::new();
            server.set_certificates_to_request(requested_certificates(server_identity.clone()));
            let started_cb = started.clone();
            let release_cb = release.clone();
            server.set_certificate_authorizer(move |_, _| {
                let started = started_cb.clone();
                let release = release_cb.clone();
                async move {
                    started.notify_one();
                    release.notified().await;
                    CertificateAuthorizationDecision::Accept
                }
            });
            server.add_connection("sock1", wallet(0x11));
            client_send(&server, "sock1", &client, "handshake", &json!({})).await;

            let certificate = certificate_response_frame(
                &client,
                &server_identity,
                vec![membership_certificate(0x22, 0x11, &server_identity).await],
            )
            .await;
            server.on_auth_message("sock1", certificate).await;
            started.notified().await;

            for sequence in 0..EVENT_COUNT {
                let frame = client
                    .peer
                    .create_general_message(
                        &server_identity,
                        encode_event("ordered", &json!(sequence)),
                    )
                    .await
                    .expect("ordered frame");
                server.on_auth_message("sock1", frame).await;
            }
            server
                .pump_until_for_test("sock1", |_, events| {
                    assert!(events.is_empty());
                    (server
                        .conn("sock1")
                        .expect("connection")
                        .deferred_events
                        .lock()
                        .events
                        .len()
                        == EVENT_COUNT + 1)
                        .then_some(())
                })
                .await;
            release.notify_one();

            let mut observed = Vec::new();
            server
                .pump_until_for_test("sock1", |_, events| {
                    observed.extend(events);
                    matches!(
                        server.certificate_authorization("sock1"),
                        Some(CertificateAuthorization::Accepted { .. })
                    )
                    .then_some(())
                })
                .await;
            server
                .pump_until_for_test("sock1", |_, events| {
                    observed.extend(events);
                    (observed
                        .iter()
                        .filter(|event| event.event_name == "ordered")
                        .count()
                        == EVENT_COUNT)
                        .then_some(())
                })
                .await;

            let sequence: Vec<usize> = observed
                .iter()
                .filter(|event| event.event_name == "ordered")
                .map(|event| event.data.as_u64().expect("sequence number") as usize)
                .collect();
            assert_eq!(sequence, (0..EVENT_COUNT).collect::<Vec<_>>());
        })
        .await
        .expect("ordered events must arrive without an extra sentinel frame");
    }

    /// An empty batch reaches the authorizer with the session identity, and
    /// `Accept` admits the peer without a certificate: events deferred while
    /// pending are released and the connection carries the peer's identity.
    #[tokio::test]
    async fn empty_certificate_batch_is_decided_by_the_authorizer() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let server_identity = identity_for_scalar(0x11).await;
            let client = test_client(0x22).await;
            client
                .peer
                .listen_for_certificates_requested(Arc::new(|_, _| {}));
            let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, usize)>::new()));
            let seen_cb = seen.clone();
            let server = AuthSocketServer::new();
            server.set_certificates_to_request(requested_certificates(server_identity.clone()));
            server.set_certificate_authorizer(move |identity, certificates| {
                let seen = seen_cb.clone();
                async move {
                    seen.lock()
                        .expect("seen mutex")
                        .push((identity, certificates.len()));
                    if certificates.is_empty() {
                        CertificateAuthorizationDecision::Accept
                    } else {
                        CertificateAuthorizationDecision::Reject("unexpected certificate".into())
                    }
                }
            });
            server.add_connection("sock1", wallet(0x11));
            let events =
                client_send_collect(&server, "sock1", &client, "pending", &json!({})).await;
            assert!(
                events.is_empty(),
                "pending event must initially be withheld"
            );

            let released =
                send_certificates_collect(&server, "sock1", &client, &server_identity, Vec::new())
                    .await;
            assert_eq!(released.len(), 1, "accept must release the deferred event");
            assert_eq!(released[0].event_name, "pending");
            assert_eq!(
                *seen.lock().expect("seen mutex"),
                vec![(client.identity.clone(), 0)],
                "the authorizer receives the session identity and an empty batch"
            );
            assert_eq!(
                server.certificate_authorization("sock1"),
                Some(CertificateAuthorization::Accepted {
                    identity_key: client.identity.clone()
                })
            );
            let events =
                client_send_collect(&server, "sock1", &client, "authenticated", &json!({})).await;
            assert_eq!(
                events.len(),
                1,
                "an admitted certificate-less peer may proceed"
            );
            assert_eq!(server.identity_key("sock1"), Some(client.identity.clone()));
        })
        .await
        .expect("empty certificate batch admission must complete");
    }

    /// `Reject` on an empty batch is terminal: no identity, no released
    /// events, and the reason is the authorizer's.
    #[tokio::test]
    async fn empty_certificate_batch_rejected_by_the_authorizer_stays_rejected() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let server_identity = identity_for_scalar(0x11).await;
            let client = test_client(0x22).await;
            client
                .peer
                .listen_for_certificates_requested(Arc::new(|_, _| {}));
            let invocations = Arc::new(AtomicUsize::new(0));
            let invocations_cb = invocations.clone();
            let server = AuthSocketServer::new();
            server.set_certificates_to_request(requested_certificates(server_identity.clone()));
            server.set_certificate_authorizer(move |_, certificates| {
                invocations_cb.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert!(certificates.is_empty());
                    CertificateAuthorizationDecision::Reject("no delegation record".into())
                }
            });
            server.add_connection("sock1", wallet(0x11));
            client_send(&server, "sock1", &client, "pending", &json!({})).await;

            let released =
                send_certificates_collect(&server, "sock1", &client, &server_identity, Vec::new())
                    .await;
            assert!(released.is_empty());
            assert_eq!(invocations.load(Ordering::SeqCst), 1);
            assert!(matches!(
                server.certificate_authorization("sock1"),
                Some(CertificateAuthorization::Rejected { reason, .. })
                    if reason == "no delegation record"
            ));
            assert_eq!(server.identity_key("sock1"), None);
        })
        .await
        .expect("empty certificate batch rejection must complete");
    }

    /// A1b (positive): after real mutual auth, emit_to_room signs exactly one
    /// frame for the member, bound to its verified identity.
    #[tokio::test]
    async fn emit_to_authenticated_room_member_signs() {
        let server = AuthSocketServer::new();
        server.add_connection("sock1", wallet(0x11));
        let client = test_client(0x22).await;

        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;
        server.join_room("sock1", "roomA");

        let msgs = server
            .emit_to_room("roomA", "sendMessage-roomA", &json!({"x": 1}))
            .await;
        assert_eq!(msgs.len(), 1, "one signed frame for the authed member");
        assert_eq!(msgs[0].0, "sock1");
        assert_eq!(msgs[0].1.message_type, MessageType::General);
        assert!(msgs[0].1.signature.is_some(), "broadcast frame is signed");
    }

    #[tokio::test]
    async fn removing_an_authenticated_connection_revokes_room_routability() {
        let server = AuthSocketServer::new();
        let connection = server.add_connection("sock1", wallet(0x11));
        let client = test_client(0x22).await;

        client_send(&server, "sock1", &client, "authenticated", &json!({})).await;
        server.join_room("sock1", "roomA");
        assert_eq!(
            server
                .emit_to_room("roomA", "sendMessage-roomA", &json!({"x": 1}))
                .await
                .len(),
            1,
        );

        assert!(server.remove_connection_if_current(&connection));
        assert!(server.room_members("roomA").is_empty());
        assert!(
            server
                .emit_to_room("roomA", "sendMessage-roomA", &json!({"x": 2}))
                .await
                .is_empty(),
            "a disconnected Socket.IO generation owns no routable session",
        );
    }

    #[tokio::test]
    async fn room_membership_lifecycle() {
        let server: AuthSocketServer<ProtoWallet> = AuthSocketServer::new();
        server.add_connection("sock1", wallet(0x11));
        server.add_connection("sock2", wallet(0x11));

        server.join_room("sock1", "room");
        server.join_room("sock2", "room");
        let mut members = server.room_members("room");
        members.sort();
        assert_eq!(members, vec!["sock1".to_string(), "sock2".to_string()]);

        server.leave_room("sock1", "room");
        assert_eq!(server.room_members("room"), vec!["sock2".to_string()]);

        // Disconnect clears membership + connection.
        server.remove_connection("sock2");
        assert!(server.room_members("room").is_empty());
        assert!(server.conn("sock2").is_none());
    }

    #[test]
    fn identity_key_shape_check() {
        let good = format!("02{}", "a".repeat(64));
        assert!(is_valid_identity_key(&good));
        assert!(!is_valid_identity_key(""));
        assert!(!is_valid_identity_key("02abc"));
        assert!(!is_valid_identity_key(&format!("04{}", "a".repeat(64))));
        assert!(!is_valid_identity_key(&format!("02{}", "g".repeat(64))));
    }

    #[tokio::test]
    async fn connection_limits_enforce_max_total_and_max_per_identity() {
        let server: AuthSocketServer<ProtoWallet> = AuthSocketServer::new();
        server.set_connection_limits(ConnectionLimits {
            max_total: 2,
            max_per_identity: 1,
        });
        let id1 = server.try_add_connection("s1", wallet(0x11));
        assert!(id1.is_some());
        let id2 = server.try_add_connection("s2", wallet(0x11));
        assert!(id2.is_some());
        assert!(
            server.try_add_connection("s3", wallet(0x11)).is_none(),
            "3rd connection must be rejected when max_total=2"
        );
        assert_eq!(server.connection_count(), 2);

        let key = format!("02{}", "1".repeat(64));
        assert!(server.admit_identity("s1", &key));
        assert!(
            !server.admit_identity("s2", &key),
            "2nd socket with same identity must fail when max_per_identity=1"
        );
        assert!(server.is_rejected_for(&id2.unwrap()));

        // Re-adding an existing socket id is a replacement, not exceeding max_total.
        assert!(server.try_add_connection("s1", wallet(0x11)).is_some());
        assert_eq!(server.connection_count(), 2);
    }

    #[tokio::test]
    async fn identity_authorizer_and_write_once_identity_binding() {
        let server: AuthSocketServer<ProtoWallet> = AuthSocketServer::new();
        let allowed = format!("02{}", "a".repeat(64));
        let other = format!("03{}", "b".repeat(64));
        let allowed_cb = allowed.clone();
        server.set_identity_authorizer(Arc::new(move |id| id == allowed_cb));

        let c1 = server.add_connection("s1", wallet(0x11));
        let c2 = server.add_connection("s2", wallet(0x11));

        // Disallowed identity fails closed.
        assert!(!server.admit_identity("s1", &other));
        assert!(server.is_rejected_for(&c1));

        // Allowed identity binds once and cannot later change on the same socket.
        assert!(server.admit_identity("s2", &allowed));
        assert!(server.admit_identity("s2", &allowed));
        assert!(
            !server.admit_identity("s2", &other),
            "identity change on already-bound socket must fail closed"
        );
        assert!(server.is_rejected_for(&c2));
    }

    #[tokio::test]
    async fn join_room_for_rooms_of_emit_to_identity_and_emit_all() {
        let server = AuthSocketServer::new();
        let c1 = server.add_connection("sock1", wallet(0x11));
        let c2 = server.add_connection("sock2", wallet(0x11));
        let client1 = test_client(0x22).await;
        let client2 = test_client(0x33).await;

        client_send(&server, "sock1", &client1, "authenticated", &json!({})).await;
        client_send(&server, "sock2", &client2, "authenticated", &json!({})).await;

        assert!(server.join_room_for(&c1, "room1"));
        assert!(server.join_room_for(&c1, "room2"));
        let mut rooms = server.rooms_of("sock1");
        rooms.sort();
        assert_eq!(rooms, vec!["room1".to_string(), "room2".to_string()]);

        // Superseded connection id cannot join rooms.
        let _replacement = server.add_connection("sock2", wallet(0x11));
        assert!(!server.join_room_for(&c2, "stale-room"));

        // emit_to_identity targets only sock1's verified identity.
        let id1 = server.identity_key("sock1").expect("sock1 identity");
        let targeted = server
            .emit_to_identity(&id1, "direct", &json!({"ok": true}))
            .await;
        assert_eq!(targeted.len(), 1);
        assert_eq!(targeted[0].0, "sock1");

        // emit_all reaches only authenticated connections (sock1; replacement sock2 is unauthenticated).
        let all = server.emit_all("broadcast", &json!({"n": 1})).await;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].0, "sock1");
    }

    #[tokio::test]
    async fn handshake_cap_terminally_rejects_excess_initial_requests() {
        let server: AuthSocketServer<ProtoWallet> = AuthSocketServer::new();
        server.set_max_handshakes_per_connection(2);
        let errors = Arc::new(Mutex::new(Vec::<String>::new()));
        let errors_cb = errors.clone();
        server.set_on_error(Arc::new(move |msg, _ctx| {
            errors_cb.lock().push(msg);
        }));

        let cid = server.add_connection("sock-flood", wallet(0x11));
        let dummy_req = AuthMessage {
            version: "0.1".into(),
            message_type: MessageType::InitialRequest,
            identity_key: format!("02{}", "1".repeat(64)),
            nonce: None,
            your_nonce: None,
            initial_nonce: Some("AAAA".into()),
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        };

        server.on_auth_message_for(&cid, dummy_req.clone()).await;
        assert!(!server.is_rejected_for(&cid));
        server.on_auth_message_for(&cid, dummy_req.clone()).await;
        assert!(!server.is_rejected_for(&cid));
        // 3rd initialRequest exceeds cap of 2 and terminally rejects the connection.
        server.on_auth_message_for(&cid, dummy_req).await;
        assert!(server.is_rejected_for(&cid));
        assert!(
            errors
                .lock()
                .iter()
                .any(|m| m.contains("handshake limit exceeded")),
            "on_error must observe handshake cap breach"
        );
    }

    #[test]
    fn on_error_handler_panics_are_contained() {
        let server: AuthSocketServer<ProtoWallet> = AuthSocketServer::new();
        server.set_on_error(Arc::new(|_, _| panic!("boom from on_error")));
        server.report_error(
            "test error",
            ServerErrorContext {
                phase: ServerErrorPhase::Application,
                socket_id: Some("s1".into()),
                event_name: Some("ping".into()),
            },
        );
    }
}
