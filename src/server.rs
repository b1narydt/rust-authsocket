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
//!   own `Peer` + `SessionManager` ([`AuthSocketServer::add_connection`]), so a
//!   genuine signed frame from one socket's session cannot be replayed onto
//!   another (its `your_nonce` resolves no session there). Do NOT consolidate to
//!   a shared `Peer` — the `genuine_general_frame_does_not_replay_onto_another_socket`
//!   test locks this.
//! - **Broadcasts fail closed.** [`AuthSocketServer::emit_to_room`] /
//!   [`AuthSocketServer::emit_to_socket`] sign via
//!   [`PeerHandle::emit_existing_encoded`], which requires an existing
//!   authenticated session and never initiates a handshake — an emit can only
//!   reach a socket that completed mutual auth.
//! - **No global lock across crypto.** Connection and room maps are behind
//!   brief `parking_lot::RwLock`s; per-socket handles are `Arc`s cloned out
//!   under the lock, and all Peer work (feed/sign) runs outside any map lock.
//!   Fan-out encodes and validates the payload **once** by reference before
//!   signing concurrently with bounded concurrency (`buffer_unordered`).
//! - **One per-connection lock order, stated on `Connection::deferred_events`.**
//!   Read it before adding a lock to any path. socketioxide spawns a task per
//!   inbound frame, so one socket's handlers run concurrently and these are
//!   blocking locks: an inversion wedges tokio workers permanently rather than
//!   parking them. That is not hypothetical — a rejection path once acquired
//!   the deferral lock while holding the session-identity guard, inverting a
//!   path that already held them the other way round.
//! - **Server-map lock order is `certificate_request_listeners` → `admission` → `conns` → `rooms`.**
//!   Replacement and compare-and-remove keep the connection-map write guard
//!   through room cleanup, so a new registration cannot appear between the
//!   generation comparison and removal of the old registration's SID
//!   memberships. No path may hold a room guard while acquiring the connection
//!   map, and no heavy work (`Peer::new`, `IdentityAuthorizer`) runs under
//!   `admission`.
//!
//! **The fix this replaces:** the old server `broadcast_to_room` did a RAW,
//! unsigned `io.to(room).emit(...)`, which only hit the client's fallback
//! receive path. Here every broadcast is a per-recipient **signed** general
//! message, so it lands on the client's authenticated primary path — instant
//! and authenticated.

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::Write;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::error::AuthError;
use bsv::auth::peer::OnCertificateRequestReceived;
use bsv::auth::types::{AuthMessage, MessageType, RequestedCertificateSet};
use bsv::wallet::interfaces::WalletInterface;
use futures_util::stream::{self, StreamExt};
use futures_util::FutureExt;
use parking_lot::{Mutex, RwLock};
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::peer_session::{
    PeerErrorCallback, PeerHandle, PeerPumpReceivers, VerifiedEvent, DEFAULT_SERVER_SEEN_NONCE_CAP,
};
use crate::transport::MAX_PENDING_AUTH_MESSAGES;
use crate::wire::{encode_event_checked, is_valid_identity_key, DEFAULT_MAX_EVENT_PAYLOAD_BYTES};

/// Bounded concurrency for fan-out broadcast signing (`emit_to_room`,
/// `emit_to_identity`, `emit_all`), keeping memory `O(concurrency)` instead of
/// `O(N)` at 10k-socket scale.
const FANOUT_SIGN_CONCURRENCY: usize = 128;

/// Bounded capacity for `Connection::released_events_tx`. At most one accepted
/// deferred batch plus one idempotent terminal-rejection signal are ever
/// enqueued per connection lifetime.
const RELEASED_EVENTS_CHANNEL_CAP: usize = 4;

/// Upper bound on queued certificate requests buffered while an
/// `InitialResponse` is in flight on one connection (prevents unbounded growth
/// when `max_handshakes == 0`).
const MAX_PENDING_CERTIFICATE_REQUESTS: usize = 32;

/// Default maximum number of BRC-103 `initialRequest` handshakes accepted on a
/// single connection (matches Go `go-authsocket` `defaultMaxHandshakes = 8`).
///
/// An `initialRequest` is unsigned and costs the server a signature plus a
/// session entry; capping it per connection prevents unbounded CPU/session DoS
/// while still allowing normal re-handshakes. Set to `0` via
/// [`AuthSocketServer::set_max_handshakes_per_connection`] to disable.
pub const DEFAULT_MAX_HANDSHAKES_PER_CONNECTION: usize = 8;

/// Default maximum time a newly connected socket has to complete the initial
/// BRC-103 handshake (proving key possession via a verified general event or
/// accepted certificate authorization) before being disconnected (P1-7).
///
/// Prevents silent post-ACK connections from holding
/// [`ConnectionLimits::max_total`] slots indefinitely. When a server also
/// configures a longer `certificate_authorization_timeout`, the default
/// deadline automatically expands to at least that timeout unless overridden
/// via [`AuthSocketServer::set_handshake_timeout`].
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default minimum wall-clock interval between time-based post-auth BRC-103
/// session rotations that earn free rotation credit without consuming a
/// `max_handshakes` slot (P1-2). Comfortably below the client's 6-hour default
/// rotation cadence while still blocking rapid handshake floods.
pub const DEFAULT_MIN_ROTATION_INTERVAL: Duration = Duration::from_secs(30 * 60);

/// Default maximum number of distinct rooms a single connection may hold in
/// `RoomIndex` simultaneously (P0-3). Set to `0` via
/// [`AuthSocketServer::set_max_rooms_per_connection`] to disable.
pub const DEFAULT_MAX_ROOMS_PER_CONNECTION: usize = 256;

/// Maximum UTF-8 byte length permitted for a room identifier (P0-3). A BSV
/// compressed pubkey is 66 hex bytes plus `-` (67 bytes), leaving 189 bytes for
/// the message-box name while bounding `RoomIndex` key memory.
pub use crate::wire::MAX_ROOM_ID_BYTES;

/// Why a generation-pinned room join was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoomJoinError {
    ConnectionInactive,
    InvalidRoomId,
    LimitExceeded,
}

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
#[non_exhaustive]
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
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateAuthorizationDecision {
    /// Admit the peer and allow its verified application events to proceed.
    Accept,
    /// Reject the peer. The socketioxide adapter closes the socket and the
    /// transport-agnostic core suppresses all application events.
    Reject(String),
}

/// Current certificate-authorization state for one socket.
#[non_exhaustive]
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
    #[must_use]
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
    #[must_use]
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// Consume the batch and return its admitted events.
    #[must_use]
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
#[non_exhaustive]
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

/// Hysteretic hash-map compaction helper (M-6): shrinks high-water-mark bucket
/// tables after disconnect/reconnect storms without thrashing around steady
/// state (`hashbrown`'s 64-bucket table has capacity 56 <= 64, so shrinking to
/// `>= 32` stops re-triggering once compacted).
pub(crate) fn maybe_shrink_map<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    let cap = map.capacity();
    if cap > 64 && map.len().saturating_mul(4) < cap {
        map.shrink_to(map.len().saturating_mul(2).max(32));
    }
}

/// Hysteretic hash-set compaction helper (M-6).
pub(crate) fn maybe_shrink_set<T: Eq + std::hash::Hash>(set: &mut HashSet<T>) {
    let cap = set.capacity();
    if cap > 64 && set.len().saturating_mul(4) < cap {
        set.shrink_to(set.len().saturating_mul(2).max(32));
    }
}

/// Stable identity of one connection registration.
///
/// Socket ids may be reused. The generation distinguishes successive
/// registrations that use the same transport-level id.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionId {
    socket_id: Arc<str>,
    generation: u64,
}

impl ConnectionId {
    /// Transport-level socket id shared by reconnects and replacements.
    #[must_use]
    pub fn socket_id(&self) -> &str {
        &self.socket_id
    }

    pub(crate) fn socket_id_arc(&self) -> Arc<str> {
        Arc::clone(&self.socket_id)
    }

    /// Server-wide monotonically increasing registration generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

fn panic_payload_message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload")
}

#[derive(Default)]
struct DeferredEvents {
    events: Vec<VerifiedEvent>,
    bytes: usize,
}

impl DeferredEvents {
    fn clear(&mut self) {
        // Release the backing allocation immediately on rejection/timeout so a
        // rejected socket never retains up to MAX_DEFERRED_EVENT_BYTES until drop.
        self.events = Vec::new();
        self.bytes = 0;
    }

    fn take(&mut self) -> Vec<VerifiedEvent> {
        self.bytes = 0;
        std::mem::take(&mut self.events)
    }
}

/// Bounded buffer for inbound certificate-request notifications triggered while
/// an `InitialResponse` is still emitting (Issue #6 Race 1). Re-armed on every
/// inbound `InitialRequest` so re-handshakes preserve wire ordering, and capped
/// at [`MAX_PENDING_CERTIFICATE_REQUESTS`] even when `max_handshakes == 0`.
struct PendingCertificateRequests {
    buffering: bool,
    queue: Vec<(String, RequestedCertificateSet)>,
}

impl Default for PendingCertificateRequests {
    fn default() -> Self {
        Self {
            buffering: true,
            queue: Vec::new(),
        }
    }
}

/// Bidirectional room index: `room_id -> socket_ids` and `socket_id -> room_ids`.
///
/// Drops disconnect cleanup and `rooms_of` from `O(R)` full-table scans to
/// `O(k)` where `k` is the number of rooms joined by that single socket.
/// Keys are interned as `Arc<str>` so each `socket_id` and `room_id` shares a
/// single heap allocation across both maps (M-8).
#[derive(Default)]
struct RoomIndex {
    by_room: HashMap<Arc<str>, HashSet<Arc<str>>>,
    by_socket: HashMap<Arc<str>, HashSet<Arc<str>>>,
}

impl RoomIndex {
    fn join_bounded(
        &mut self,
        socket_id: Arc<str>,
        room_id: Arc<str>,
        max_rooms_per_socket: usize,
    ) -> bool {
        if let Some(existing) = self.by_socket.get(&socket_id) {
            if existing.contains(&room_id) {
                return true;
            }
            if max_rooms_per_socket > 0 && existing.len() >= max_rooms_per_socket {
                return false;
            }
        }
        self.by_room
            .entry(Arc::clone(&room_id))
            .or_default()
            .insert(Arc::clone(&socket_id));
        self.by_socket.entry(socket_id).or_default().insert(room_id);
        true
    }

    fn leave(&mut self, socket_id: &str, room_id: &str) {
        if let Some(members) = self.by_room.get_mut(room_id) {
            members.remove(socket_id);
            if members.is_empty() {
                self.by_room.remove(room_id);
                maybe_shrink_map(&mut self.by_room);
            } else {
                maybe_shrink_set(members);
            }
        }
        if let Some(rooms) = self.by_socket.get_mut(socket_id) {
            rooms.remove(room_id);
            if rooms.is_empty() {
                self.by_socket.remove(socket_id);
                maybe_shrink_map(&mut self.by_socket);
            } else {
                maybe_shrink_set(rooms);
            }
        }
    }

    fn remove_socket(&mut self, socket_id: &str) {
        if let Some(joined) = self.by_socket.remove(socket_id) {
            for room_id in joined {
                if let Some(members) = self.by_room.get_mut(&room_id) {
                    members.remove(socket_id);
                    if members.is_empty() {
                        self.by_room.remove(&room_id);
                    } else {
                        maybe_shrink_set(members);
                    }
                }
            }
            maybe_shrink_map(&mut self.by_socket);
            maybe_shrink_map(&mut self.by_room);
        }
    }
}

/// Connection registry with a secondary `identity_key -> socket_ids` index so
/// `admit_identity` (`max_per_identity`) and `emit_to_identity` run in `O(m)`
/// (sockets for that identity) instead of `O(N)` full scans across all sockets.
/// Keys are interned as `Arc<str>` to avoid per-map string duplication (M-8).
struct ConnectionRegistry<W: WalletInterface + 'static> {
    by_socket: HashMap<Arc<str>, Arc<Connection<W>>>,
    by_identity: HashMap<Arc<str>, HashSet<Arc<str>>>,
}

impl<W: WalletInterface + 'static> Default for ConnectionRegistry<W> {
    fn default() -> Self {
        Self {
            by_socket: HashMap::new(),
            by_identity: HashMap::new(),
        }
    }
}

impl<W: WalletInterface + 'static> ConnectionRegistry<W> {
    fn bind_identity(&mut self, identity: Arc<str>, socket_id: Arc<str>) {
        self.by_identity
            .entry(identity)
            .or_default()
            .insert(socket_id);
    }

    fn unbind_identity_of(&mut self, socket_id: &str, conn: &Connection<W>) {
        if let Some(identity) = conn.identity_key.read().as_deref() {
            if let Some(sockets) = self.by_identity.get_mut(identity) {
                sockets.remove(socket_id);
                if sockets.is_empty() {
                    self.by_identity.remove(identity);
                    maybe_shrink_map(&mut self.by_identity);
                } else {
                    maybe_shrink_set(sockets);
                }
            }
        }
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
    /// Broadcast deactivation watch so detached tasks (such as async
    /// certificate authorization) cancel immediately when the socket
    /// disconnects without retaining a strong `Arc<Connection>` (M-7).
    deactivated_tx: watch::Sender<bool>,
    handle: PeerHandle<W>,
    /// Set exclusively from a verified general-message sender — never from the
    /// unverified envelope claim. Write-once per connection.
    identity_key: RwLock<Option<Arc<str>>>,
    /// Whether this connection passed identity-policy admission (`IdentityAuthorizer`
    /// and `ConnectionLimits::max_per_identity`).
    identity_admitted: AtomicBool,
    /// Terminal rejection by identity/handshake policy (authorizer denial,
    /// per-identity cap, identity change on one socket, handshake cap, or
    /// handshake timeout).
    identity_rejected: AtomicBool,
    /// Number of inbound `InitialRequest` frames counted against `max_handshakes`.
    handshakes: AtomicUsize,
    /// Number of cryptographically verified general messages admitted since the
    /// last handshake, used to grant earned post-auth session-rotation credit
    /// so long-lived connections can rotate BRC-103 sessions cleanly (M-2).
    verified_messages_since_handshake: AtomicUsize,
    /// Snapshotted per-connection replay seen-nonce cap.
    seen_nonce_cap: usize,
    /// Snapshotted minimum interval for time-based post-auth rotation credit (P1-2).
    min_rotation_interval: Duration,
    /// Timestamp of the last accepted handshake or rotation credit grant (P1-2).
    last_handshake_at: Mutex<Instant>,
    /// Number of concurrent inbound `feed_connection` callers currently in flight
    /// on this connection (bounds backpressure retries under flood).
    in_flight_feeds: AtomicUsize,
    max_handshakes: usize,
    max_event_payload_bytes: usize,
    handshake_deadline: Option<Instant>,
    handshake_completed: AtomicBool,
    /// Issue #6 defense-in-depth: buffers inbound certificate-request listener
    /// notifications while `InitialResponse` is emitting so `CertificateResponse`
    /// cannot overtake `InitialResponse` on the wire. Re-armed on re-handshakes
    /// and capped at [`MAX_PENDING_CERTIFICATE_REQUESTS`].
    pending_certificate_requests: Mutex<PendingCertificateRequests>,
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
    /// this separate from the weak callback reference also lets `server_io`
    /// and internal test pumps retain their deliberately scoped sink ownership
    /// without forming an `AuthSocketServer -> Connection -> SocketRef` cycle.
    owned_verified_event_sink: RwLock<Option<VerifiedEventSink>>,
    /// Single-dispatch bounded channel (C-2 / M-8): asynchronous certificate
    /// decisions push released deferred batches (or one idempotent empty batch
    /// on terminal rejection) here so [`AuthSocketServer::run_connection_pump`]
    /// invokes `verified_event_sink` strictly sequentially without racing live
    /// `general` events.
    released_events_tx: mpsc::Sender<Vec<VerifiedEvent>>,
    released_events_rx: Mutex<Option<mpsc::Receiver<Vec<VerifiedEvent>>>>,
    /// Ensures at most one empty terminal-rejection signal is queued on the
    /// bounded `released_events_tx` channel even under concurrent floods.
    terminal_signal_sent: AtomicBool,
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

    fn notify_released_events(&self, events: Vec<VerifiedEvent>) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        match self.released_events_tx.try_send(events) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(
                    socket = %self.id.socket_id(),
                    "authsocket: bounded released_events channel full; dropping redundant signal"
                );
            }
        }
    }

    fn notify_terminal_rejection(&self) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        if self.terminal_signal_sent.swap(true, Ordering::AcqRel) {
            return;
        }
        self.notify_released_events(Vec::new());
    }
}

type FanoutMember<W> = (Arc<str>, Arc<Connection<W>>, Arc<str>);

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeTimeoutSetting {
    Default,
    Explicit(Option<Duration>),
}

/// Owns all authenticated connections + room membership for one server.
///
/// Dropping an `AuthSocketServer` immediately aborts tracked background tasks
/// (such as the `server_io` pending-connection reaper) and deactivates all
/// live connections so their pumps exit cleanly.
pub struct AuthSocketServer<W: WalletInterface + 'static> {
    /// Serializes per-identity admission checks. Never held across `Peer::new`
    /// or user-supplied `IdentityAuthorizer` calls.
    ///
    /// Server-map lock order: `certificate_request_listeners` -> `admission` -> `conns` -> `rooms`.
    admission: Mutex<()>,
    /// socket id -> connection + secondary identity -> socket ids index.
    /// Brief lock only — handles are cloned out as `Arc`s and all Peer work
    /// happens outside this lock.
    conns: RwLock<ConnectionRegistry<W>>,
    /// Bidirectional room membership index (`by_room` and `by_socket`).
    rooms: RwLock<RoomIndex>,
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
    seen_nonce_cap: RwLock<usize>,
    max_handshakes_per_connection: RwLock<usize>,
    min_rotation_interval: RwLock<Duration>,
    max_rooms_per_connection: RwLock<usize>,
    handshake_timeout: RwLock<HandshakeTimeoutSetting>,
    max_event_payload_bytes: RwLock<usize>,
    fast_fail_on_certificate_error: AtomicBool,
    on_error: Arc<RwLock<Option<ServerErrorHandler>>>,
    /// Background maintenance tasks (e.g. `server_io` pre-ACK pending reaper)
    /// aborted on [`Self::shutdown`] or `Drop`.
    background_tasks: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl<W: WalletInterface + 'static> Drop for AuthSocketServer<W> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl<W: WalletInterface + 'static> Default for AuthSocketServer<W> {
    fn default() -> Self {
        Self::new()
    }
}

impl<W: WalletInterface + 'static> AuthSocketServer<W> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            admission: Mutex::new(()),
            conns: RwLock::new(ConnectionRegistry::default()),
            rooms: RwLock::new(RoomIndex::default()),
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
            seen_nonce_cap: RwLock::new(DEFAULT_SERVER_SEEN_NONCE_CAP),
            max_handshakes_per_connection: RwLock::new(DEFAULT_MAX_HANDSHAKES_PER_CONNECTION),
            min_rotation_interval: RwLock::new(DEFAULT_MIN_ROTATION_INTERVAL),
            max_rooms_per_connection: RwLock::new(DEFAULT_MAX_ROOMS_PER_CONNECTION),
            handshake_timeout: RwLock::new(HandshakeTimeoutSetting::Default),
            max_event_payload_bytes: RwLock::new(DEFAULT_MAX_EVENT_PAYLOAD_BYTES),
            fast_fail_on_certificate_error: AtomicBool::new(false),
            on_error: Arc::new(RwLock::new(None)),
            background_tasks: Mutex::new(Vec::new()),
        }
    }

    /// Track a server-scoped background task so it is aborted on
    /// [`Self::shutdown`] or `Drop`.
    pub(crate) fn register_background_task(&self, handle: tokio::task::AbortHandle) {
        let mut tasks = self.background_tasks.lock();
        tasks.retain(|h| !h.is_finished());
        tasks.push(handle);
    }

    /// Abort server-scoped background tasks, deactivate all live connections
    /// (clearing any registered sinks and waking pumps / authorizer tasks),
    /// clear registered server callbacks (breaking any callback -> server
    /// ownership cycles, P2-11), and clear all connection and room registries.
    pub fn shutdown(&self) {
        {
            let mut tasks = self.background_tasks.lock();
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
        // Clear callbacks outside `conns` lock so dropping user closures cannot
        // re-enter `conns` while the map lock is held.
        let _cleared_listeners: HashMap<u64, Arc<OnCertificatesRequested>> =
            std::mem::take(&mut *self.certificate_request_listeners.write());
        let _cleared_on_error: Option<ServerErrorHandler> = self.on_error.write().take();
        let drained: Vec<Arc<Connection<W>>> = {
            let mut conns = self.conns.write();
            let list = conns.by_socket.drain().map(|(_, c)| c).collect();
            conns.by_identity.clear();
            maybe_shrink_map(&mut conns.by_socket);
            maybe_shrink_map(&mut conns.by_identity);
            let mut rooms = self.rooms.write();
            rooms.by_room.clear();
            rooms.by_socket.clear();
            maybe_shrink_map(&mut rooms.by_room);
            maybe_shrink_map(&mut rooms.by_socket);
            list
        };
        for conn in drained {
            Self::deactivate_connection(&conn);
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
        if limits.max_total > 0
            && *self.handshake_timeout.read() == HandshakeTimeoutSetting::Explicit(None)
        {
            tracing::warn!(
                max_total = limits.max_total,
                "authsocket: ConnectionLimits::max_total configured with handshake_timeout disabled; silent post-ACK sockets can hold slots indefinitely"
            );
        }
        *self.connection_limits.write() = limits;
    }

    /// Current number of tracked connections.
    #[must_use]
    pub fn connection_count(&self) -> usize {
        self.conns.read().by_socket.len()
    }

    /// Configure an explicit idle TTL for server-side BRC-103 sessions created
    /// for subsequent connections. `None` (the default) disables idle expiry
    /// (`u64::MAX` ms), matching long-lived Socket.IO connections that rely on
    /// transport/keepalive liveness. Setting a finite TTL (e.g. 1h–24h) also
    /// lets rotated BRC-103 sessions be reaped automatically on re-handshake.
    ///
    /// # Panics
    ///
    /// Panics if `ttl` is `Some(Duration::ZERO)`.
    pub fn set_session_idle_ttl(&self, ttl: Option<Duration>) {
        if let Some(d) = ttl {
            assert!(!d.is_zero(), "session idle TTL must be non-zero");
        }
        *self.session_idle_ttl.write() = ttl;
    }

    /// Configure the per-session replay seen-nonce cap for subsequently created
    /// connections (default: [`DEFAULT_SERVER_SEEN_NONCE_CAP`]).
    ///
    /// Bounding this cap keeps per-socket RAM bounded on long-lived connections
    /// while BRC-103 session rotation refreshes the session cleanly before cap
    /// exhaustion.
    ///
    /// # Panics
    ///
    /// Panics if `cap == 0`.
    pub fn set_seen_nonce_cap(&self, cap: usize) {
        assert!(cap > 0, "seen_nonce_cap must be > 0");
        *self.seen_nonce_cap.write() = cap;
    }

    /// Configured per-session replay seen-nonce cap for new connections.
    #[must_use]
    pub fn seen_nonce_cap(&self) -> usize {
        *self.seen_nonce_cap.read()
    }

    /// Cap inbound `InitialRequest` handshakes per connection (default:
    /// [`DEFAULT_MAX_HANDSHAKES_PER_CONNECTION`], `0` disables the cap).
    /// Snapshotted when each connection is added.
    pub fn set_max_handshakes_per_connection(&self, max_handshakes: usize) {
        *self.max_handshakes_per_connection.write() = max_handshakes;
    }

    /// Configure the minimum wall-clock interval between time-based post-auth
    /// BRC-103 session rotations that earn free rotation credit without
    /// consuming a `max_handshakes` slot (default:
    /// [`DEFAULT_MIN_ROTATION_INTERVAL`]). Snapshotted when each connection is
    /// added.
    ///
    /// # Panics
    ///
    /// Panics if `interval` is zero.
    pub fn set_min_rotation_interval(&self, interval: Duration) {
        assert!(
            !interval.is_zero(),
            "min rotation interval must be non-zero"
        );
        *self.min_rotation_interval.write() = interval;
    }

    /// Configured minimum wall-clock interval for time-based post-auth session
    /// rotation credit.
    #[must_use]
    pub fn min_rotation_interval(&self) -> Duration {
        *self.min_rotation_interval.read()
    }

    /// Cap the number of distinct rooms a single connection may hold in
    /// `RoomIndex` simultaneously (default:
    /// [`DEFAULT_MAX_ROOMS_PER_CONNECTION`], `0` disables the cap).
    ///
    /// **Security note:** setting `0` on untrusted networks allows an
    /// authenticated peer to accumulate unbounded entries in `RoomIndex` across
    /// requests (each keepalive probe is still bounded per frame by
    /// `MAX_KEEPALIVE_ROOMS_PER_FRAME`). Prefer a finite limit in production.
    pub fn set_max_rooms_per_connection(&self, max_rooms: usize) {
        *self.max_rooms_per_connection.write() = max_rooms;
    }

    /// Configured per-connection room cap (`0` means unlimited).
    #[must_use]
    pub fn max_rooms_per_connection(&self) -> usize {
        *self.max_rooms_per_connection.read()
    }

    /// Configure a maximum deadline for completing the initial BRC-103
    /// handshake (until a cryptographically verified peer message or accepted
    /// certificate proves peer identity) on subsequently created connections.
    ///
    /// Defaults to `Some(DEFAULT_HANDSHAKE_TIMEOUT)` (30s, automatically
    /// expanding to `certificate_authorization_timeout` when a certificate
    /// authorizer is configured). Pass `None` to disable the standalone
    /// handshake timeout explicitly.
    ///
    /// # Panics
    ///
    /// Panics if `timeout` is `Some(Duration::ZERO)`.
    pub fn set_handshake_timeout(&self, timeout: Option<Duration>) {
        if let Some(d) = timeout {
            assert!(!d.is_zero(), "handshake timeout must be non-zero");
        } else if self.connection_limits.read().max_total > 0 {
            tracing::warn!(
                max_total = self.connection_limits.read().max_total,
                "authsocket: disabling handshake_timeout while ConnectionLimits::max_total is set allows silent post-ACK sockets to hold slots indefinitely"
            );
        }
        *self.handshake_timeout.write() = HandshakeTimeoutSetting::Explicit(timeout);
    }

    /// Configured handshake timeout for new connections, if any.
    #[must_use]
    pub fn handshake_timeout(&self) -> Option<Duration> {
        match *self.handshake_timeout.read() {
            HandshakeTimeoutSetting::Default => Some(DEFAULT_HANDSHAKE_TIMEOUT),
            HandshakeTimeoutSetting::Explicit(timeout) => timeout,
        }
    }

    /// Configure the maximum decoded/encoded application event payload size in
    /// bytes (default: [`DEFAULT_MAX_EVENT_PAYLOAD_BYTES`]). Snapshotted when
    /// each connection is added.
    ///
    /// Unbounded payloads are intentionally disallowed on untrusted sockets
    /// (matching TS `@bsv/authsocket` and Go `go-authsocket`).
    ///
    /// # Panics
    ///
    /// Panics if `max_bytes == 0`.
    pub fn set_max_event_payload_bytes(&self, max_bytes: usize) {
        assert!(max_bytes > 0, "max_event_payload_bytes must be > 0");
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
            if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| {
                handler(message, context);
            })) {
                let msg = panic_payload_message(payload.as_ref());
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
    ///
    /// # Panics
    ///
    /// Panics if `timeout` is zero.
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
    ///
    /// # Panics
    ///
    /// Panics if `max_events == 0` or `max_encoded_bytes == 0`.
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
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime because bsv-sdk starts the per-connection
    /// Peer's background receive task during construction.
    #[must_use]
    pub fn try_add_connection(
        &self,
        socket_id: impl Into<String>,
        wallet: W,
    ) -> Option<ConnectionId> {
        let socket_id: Arc<str> = Arc::from(socket_id.into());
        let max_total = self.connection_limits.read().max_total;
        // Fast-path pre-check before allocating a Peer when already at cap.
        if max_total > 0 {
            let conns = self.conns.read();
            if conns.by_socket.len() >= max_total && !conns.by_socket.contains_key(&socket_id) {
                return None;
            }
        }
        self.add_connection_inner(socket_id, wallet, true)
    }

    /// Register a freshly-connected socket with its own BRC-103 session.
    /// `wallet` is the server wallet (e.g. a `ProtoWallet` over the server key).
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime because bsv-sdk starts the per-connection
    /// Peer's background receive task during construction.
    pub fn add_connection(&self, socket_id: impl Into<String>, wallet: W) -> ConnectionId {
        let socket_id: Arc<str> = Arc::from(socket_id.into());
        self.add_connection_inner(socket_id, wallet, false)
            .expect("unbounded add_connection always registers")
    }

    fn add_connection_inner(
        &self,
        socket_id: Arc<str>,
        wallet: W,
        enforce_max_total: bool,
    ) -> Option<ConnectionId> {
        let generation = loop {
            let current = self.connection_generation.load(Ordering::Relaxed);
            let next = current
                .checked_add(1)
                .expect("authsocket connection generation exhausted");
            if self
                .connection_generation
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break current;
            }
        };
        let id = ConnectionId {
            socket_id: Arc::clone(&socket_id),
            generation,
        };
        let requested = self.certificates_to_request.read().clone();
        let authorizer = self.certificate_authorizer.read().clone();
        let has_authorizer = authorizer.is_some();
        let authorization_timeout = *self.certificate_authorization_timeout.read();
        let (max_deferred_events, max_deferred_event_bytes) =
            *self.certificate_authorization_deferral_limits.read();
        let idle_ttl = *self.session_idle_ttl.read();
        let seen_nonce_cap = *self.seen_nonce_cap.read();
        let max_handshakes = *self.max_handshakes_per_connection.read();
        let min_rotation_interval = *self.min_rotation_interval.read();
        let max_event_payload_bytes = *self.max_event_payload_bytes.read();
        let now = Instant::now();
        let effective_handshake_timeout = match *self.handshake_timeout.read() {
            HandshakeTimeoutSetting::Default => Some(if has_authorizer {
                DEFAULT_HANDSHAKE_TIMEOUT.max(authorization_timeout)
            } else {
                DEFAULT_HANDSHAKE_TIMEOUT
            }),
            HandshakeTimeoutSetting::Explicit(timeout) => timeout,
        };
        let handshake_deadline = effective_handshake_timeout.map(|d| now + d);
        let fast_fail = self.fast_fail_on_certificate_error.load(Ordering::Relaxed);
        let (authorization, certificate_deadline) = match (requested.is_some(), has_authorizer) {
            (_, true) => (
                CertificateAuthorization::Pending,
                Some(now + authorization_timeout),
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
        let (released_events_tx, released_events_rx) = mpsc::channel(RELEASED_EVENTS_CHANNEL_CAP);
        let (deactivated_tx, _deactivated_rx) = watch::channel(false);
        let on_error_slot = self.on_error.clone();
        let on_error_for_cert_auth = self.on_error.clone();
        let err_sid = Arc::clone(&socket_id);
        // Construct Peer and register SDK callbacks completely outside global
        // `admission`, `certificate_request_listeners`, `conns`, and `rooms`
        // locks (P1-6), using `Arc::new_cyclic` to eliminate the extra
        // `err_conn_slot` heap allocation (M-8).
        let conn = Arc::new_cyclic(|weak_conn: &Weak<Connection<W>>| {
            let err_conn = weak_conn.clone();
            let peer_error_cb: PeerErrorCallback = Arc::new(move |msg_type, err_msg: String| {
                Self::report_error_with(
                    &on_error_slot,
                    err_msg.clone(),
                    ServerErrorContext {
                        phase: ServerErrorPhase::Authentication,
                        socket_id: Some(err_sid.to_string()),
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
                        if let Some(conn) = err_conn.upgrade() {
                            let transitioned =
                                Self::reject_pending_certificate_response(&conn, err_msg);
                            if transitioned {
                                conn.notify_terminal_rejection();
                            }
                        }
                    }
                }
            });
            Connection {
                id: id.clone(),
                active: AtomicBool::new(true),
                lifecycle_changed: tokio::sync::Notify::new(),
                deactivated_tx,
                handle: PeerHandle::new_for_server(
                    wallet,
                    requested,
                    idle_ttl,
                    seen_nonce_cap,
                    Some(peer_error_cb),
                ),
                identity_key: RwLock::new(None),
                identity_admitted: AtomicBool::new(false),
                identity_rejected: AtomicBool::new(false),
                handshakes: AtomicUsize::new(0),
                verified_messages_since_handshake: AtomicUsize::new(0),
                seen_nonce_cap,
                min_rotation_interval,
                last_handshake_at: Mutex::new(now),
                in_flight_feeds: AtomicUsize::new(0),
                max_handshakes,
                max_event_payload_bytes,
                handshake_deadline,
                handshake_completed: AtomicBool::new(false),
                pending_certificate_requests: Mutex::new(PendingCertificateRequests::default()),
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
                terminal_signal_sent: AtomicBool::new(false),
                #[cfg(test)]
                test_pump: tokio::sync::Mutex::new(None),
            }
        });
        let weak_conn: Weak<Connection<W>> = Arc::downgrade(&conn);
        conn.handle.listen_for_certificates_received(Arc::new(
            move |identity_key, certificates| {
                let weak_conn = weak_conn.clone();
                let authorizer = authorizer.clone();
                let on_error = on_error_for_cert_auth.clone();
                Box::pin(async move {
                    // Pre-check before spawning so repeated CertificateResponse
                    // frames while already authorized, rejected, inactive, or
                    // in-flight cannot churn Tokio tasks (P2-4).
                    let should_spawn = weak_conn.upgrade().is_some_and(|conn| {
                        conn.active.load(Ordering::Acquire)
                            && !conn
                                .certificate_authorizer_in_flight
                                .load(Ordering::Acquire)
                            && matches!(
                                *conn.certificate_authorization.read(),
                                CertificateAuthorization::Pending
                            )
                    });
                    if !should_spawn {
                        return Ok(());
                    }
                    // The SDK awaits this callback under its own short listener
                    // deadline. Policy may legitimately run for minutes, so the
                    // callback transfers ownership to a task that cancels
                    // immediately via `conn.deactivated_tx` if the socket
                    // disconnects (M-7).
                    let _authorization_task = tokio::spawn(async move {
                        let _ = Self::authorize_verified_certificates_with(
                            weak_conn,
                            authorizer,
                            on_error,
                            identity_key,
                            certificates,
                        )
                        .await;
                    });
                    Ok(())
                })
            },
        ));
        // Listener check, cap re-check, bridge installation, and insertion are
        // one atomic critical section with respect to listen/stop operations,
        // honoring lock order `certificate_request_listeners` -> `conns` -> `rooms`.
        // Any replaced or rejected `Connection<W>` is deactivated and dropped
        // strictly AFTER releasing these locks so re-entrant `Drop` impls on
        // `W` or `VerifiedEventSink` can never deadlock on `conns` (P0-4).
        let (rejected_conn, replaced_conn) = {
            let listeners = self.certificate_request_listeners.read();
            let mut conns = self.conns.write();
            let exceeds_max_total = enforce_max_total && {
                let max_total = self.connection_limits.read().max_total;
                max_total > 0
                    && conns.by_socket.len() >= max_total
                    && !conns.by_socket.contains_key(&socket_id)
            };
            if exceeds_max_total {
                (Some(conn), None)
            } else {
                if !listeners.is_empty() {
                    self.install_certificate_request_bridge(&socket_id, &conn);
                }
                let replaced = conns.by_socket.get(&socket_id).cloned();
                if let Some(replaced) = &replaced {
                    replaced.active.store(false, Ordering::Release);
                    conns.unbind_identity_of(&socket_id, replaced);
                }
                conns.by_socket.insert(Arc::clone(&socket_id), conn);
                if replaced.is_some() {
                    self.remove_room_memberships(&socket_id);
                }
                (None, replaced)
            }
        };
        if let Some(rejected) = rejected_conn {
            Self::deactivate_connection(&rejected);
            drop(rejected);
            return None;
        }
        if let Some(replaced) = replaced_conn {
            Self::deactivate_connection(&replaced);
            drop(replaced);
        }
        Some(id)
    }

    /// Check identity policy (authorizer + `max_per_identity`) for `socket_id`
    /// and `identity`. Provided for compatibility with consumers that check
    /// admission explicitly; `AuthSocketServer` also enforces the same policy
    /// automatically before dispatching verified events.
    #[must_use]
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

        // Run user-supplied `IdentityAuthorizer` OUTSIDE `self.admission` and
        // `self.conns`, wrapped in `catch_unwind` so a slow or panicking
        // authorizer can never stall or poison server-wide handshakes (P1-6, P1-11).
        let authorizer = self.identity_authorizer.read().clone();
        if let Some(auth) = authorizer {
            let allowed = match std::panic::catch_unwind(AssertUnwindSafe(|| auth(identity))) {
                Ok(allowed) => allowed,
                Err(payload) => {
                    let msg = panic_payload_message(payload.as_ref()).to_string();
                    tracing::error!(
                        socket = %conn.id.socket_id(),
                        panic = %msg,
                        "authsocket: identity authorizer panicked — rejecting connection"
                    );
                    conn.identity_rejected.store(true, Ordering::Release);
                    self.report_error(
                        format!("identity authorizer panicked: {msg}"),
                        ServerErrorContext {
                            phase: ServerErrorPhase::Authentication,
                            socket_id: Some(conn.id.socket_id().to_string()),
                            event_name: None,
                        },
                    );
                    return Err(format!("identity authorizer panicked: {msg}"));
                }
            };
            if !allowed {
                conn.identity_rejected.store(true, Ordering::Release);
                return Err("identity rejected by identity authorizer".into());
            }
        }

        let _guard = self.admission.lock();
        if !conn.active.load(Ordering::Acquire) {
            return Err("connection closed during identity admission".into());
        }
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

        let max_per_identity = self.connection_limits.read().max_per_identity;
        let mut conns = self.conns.write();
        // Verify this exact connection registration is still live before
        // binding it into `by_identity`.
        let still_current = conns
            .by_socket
            .get(conn.id.socket_id())
            .is_some_and(|c| c.id == conn.id && c.active.load(Ordering::Acquire));
        if !still_current {
            return Err("connection closed during identity admission".into());
        }
        if max_per_identity > 0 {
            // O(m) lookup over sockets for this identity (P1-5).
            let current = conns
                .by_identity
                .get(identity)
                .map(|sids| {
                    sids.iter()
                        .filter(|sid| {
                            conns.by_socket.get(sid.as_ref()).is_some_and(|other| {
                                other.id != conn.id
                                    && other.active.load(Ordering::Acquire)
                                    && !other.identity_rejected.load(Ordering::Acquire)
                            })
                        })
                        .count()
                })
                .unwrap_or(0);
            if current >= max_per_identity {
                conn.identity_rejected.store(true, Ordering::Release);
                return Err(format!(
                    "per-identity connection limit exceeded ({max_per_identity})"
                ));
            }
        }

        let identity_arc: Arc<str> = Arc::from(identity);
        *conn.identity_key.write() = Some(Arc::clone(&identity_arc));
        conns.bind_identity(identity_arc, conn.id.socket_id_arc());
        conn.identity_admitted.store(true, Ordering::Release);
        Ok(())
    }

    /// Whether this registration has been terminally rejected by certificate,
    /// identity, or handshake policy.
    #[must_use]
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
        let removed = {
            let mut conns = self.conns.write();
            let conn = conns.by_socket.remove(socket_id);
            if let Some(conn) = &conn {
                conn.active.store(false, Ordering::Release);
                conns.unbind_identity_of(socket_id, conn);
                maybe_shrink_map(&mut conns.by_socket);
            }
            self.remove_room_memberships(socket_id);
            conn
        };
        // Deactivate and drop outside `conns`/`rooms` locks so re-entrant
        // `Drop` impls on `W` or `VerifiedEventSink` cannot deadlock (P0-4).
        if let Some(conn) = removed {
            Self::deactivate_connection(&conn);
            drop(conn);
        }
    }

    fn deactivate_connection(conn: &Connection<W>) {
        conn.active.store(false, Ordering::Release);
        // Break any `Connection -> VerifiedEventSink -> SocketRef` retention
        // immediately on deactivation (M-4).
        *conn.owned_verified_event_sink.write() = None;
        *conn.verified_event_sink.write() = None;
        let _ = conn.deactivated_tx.send(true);
        conn.lifecycle_changed.notify_waiters();
    }

    fn remove_room_memberships(&self, socket_id: &str) {
        self.rooms.write().remove_socket(socket_id);
    }

    /// Remove a connection and its rooms only if this registration still owns
    /// its socket id. Returns `false` for late teardown from a superseded
    /// connection and leaves replacement state untouched.
    #[must_use]
    pub fn remove_connection_if_current(&self, id: &ConnectionId) -> bool {
        let removed = {
            let mut conns = self.conns.write();
            let removed = match conns.by_socket.get(id.socket_id()) {
                Some(conn) if conn.id == *id => {
                    conn.active.store(false, Ordering::Release);
                    conns.by_socket.remove(id.socket_id())
                }
                _ => None,
            };
            let Some(conn) = removed else {
                return false;
            };
            conns.unbind_identity_of(id.socket_id(), &conn);
            maybe_shrink_map(&mut conns.by_socket);
            self.remove_room_memberships(id.socket_id());
            conn
        };
        // Deactivate and drop outside `conns`/`rooms` locks (P0-4).
        Self::deactivate_connection(&removed);
        drop(removed);
        true
    }

    /// Whether this registration still owns its socket id.
    #[must_use]
    pub fn is_current_connection(&self, id: &ConnectionId) -> bool {
        self.conns
            .read()
            .by_socket
            .get(id.socket_id())
            .is_some_and(|conn| conn.id == *id)
    }

    /// Whether `id` has been superseded by a newer registration of the same
    /// socket id. An absent socket is not a replacement.
    #[must_use]
    pub fn is_connection_superseded(&self, id: &ConnectionId) -> bool {
        self.conns
            .read()
            .by_socket
            .get(id.socket_id())
            .is_some_and(|conn| conn.id != *id)
    }

    /// Look up a connection handle (brief lock, `Arc` cloned out).
    fn conn(&self, socket_id: &str) -> Option<Arc<Connection<W>>> {
        self.conns.read().by_socket.get(socket_id).cloned()
    }

    fn conn_for_id(&self, id: &ConnectionId) -> Option<Arc<Connection<W>>> {
        self.conns
            .read()
            .by_socket
            .get(id.socket_id())
            .filter(|conn| conn.id == *id)
            .cloned()
    }

    /// Current certificate authorization state for `socket_id`.
    #[must_use]
    pub fn certificate_authorization(&self, socket_id: &str) -> Option<CertificateAuthorization> {
        let conn = self.conn(socket_id)?;
        Self::expire_connection(&conn);
        let authorization = conn.certificate_authorization.read().clone();
        Some(authorization)
    }

    /// Current authorization state only if this registration is still current.
    #[must_use]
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
            identity_key: conn
                .identity_key
                .read()
                .as_deref()
                .unwrap_or_default()
                .to_string(),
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
        for (sid, conn) in &conns.by_socket {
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
        for conn in conns.by_socket.values() {
            if let Some(id) = conn.certificate_request_bridge_id.write().take() {
                conn.handle.stop_listening_for_certificates_requested(id);
            }
        }
    }

    fn invoke_certificate_request_listener(
        on_error: &Arc<RwLock<Option<ServerErrorHandler>>>,
        callback: &OnCertificatesRequested,
        socket_id: String,
        identity_key: String,
        requested: RequestedCertificateSet,
    ) {
        let sid_for_err = socket_id.clone();
        if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(move || {
            callback(socket_id, identity_key, requested);
        })) {
            let reason = format!(
                "certificate request listener panicked: {}",
                panic_payload_message(payload.as_ref())
            );
            tracing::error!(socket = %sid_for_err, "{reason}");
            Self::report_error_with(
                on_error,
                reason,
                ServerErrorContext {
                    phase: ServerErrorPhase::Application,
                    socket_id: Some(sid_for_err),
                    event_name: None,
                },
            );
        }
    }

    fn install_certificate_request_bridge(&self, socket_id: &str, conn: &Arc<Connection<W>>) {
        let mut bridge_id = conn.certificate_request_bridge_id.write();
        if bridge_id.is_some() {
            return;
        }
        let listeners = self.certificate_request_listeners.clone();
        let on_error = self.on_error.clone();
        let socket_id = socket_id.to_string();
        let weak_conn = Arc::downgrade(conn);
        let callback: Arc<OnCertificateRequestReceived> = Arc::new(
            move |identity_key: String, requested: RequestedCertificateSet| {
                let Some(conn) = weak_conn.upgrade() else {
                    return;
                };
                if !conn.active.load(Ordering::Acquire) || conn.is_rejected() {
                    return;
                }
                {
                    let mut pending = conn.pending_certificate_requests.lock();
                    if pending.buffering {
                        if pending.queue.len() < MAX_PENDING_CERTIFICATE_REQUESTS {
                            pending.queue.push((identity_key, requested));
                        } else {
                            tracing::warn!(
                                socket = %socket_id,
                                cap = MAX_PENDING_CERTIFICATE_REQUESTS,
                                "authsocket: pending certificate request buffer full; dropping excess request"
                            );
                        }
                        return;
                    }
                }
                let callbacks: Vec<Arc<OnCertificatesRequested>> =
                    listeners.read().values().cloned().collect();
                for callback in callbacks {
                    Self::invoke_certificate_request_listener(
                        &on_error,
                        callback.as_ref(),
                        socket_id.clone(),
                        identity_key.clone(),
                        requested.clone(),
                    );
                }
            },
        );
        *bridge_id = Some(conn.handle.listen_for_certificates_requested(callback));
    }

    fn flush_pending_certificate_requests(&self, conn: &Connection<W>) {
        let queued = {
            let mut pending = conn.pending_certificate_requests.lock();
            pending.buffering = false;
            std::mem::take(&mut pending.queue)
        };
        if queued.is_empty() || !conn.active.load(Ordering::Acquire) || conn.is_rejected() {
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
                Self::invoke_certificate_request_listener(
                    &self.on_error,
                    callback.as_ref(),
                    socket_id.clone(),
                    identity_key.clone(),
                    requested.clone(),
                );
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
        struct InFlightFeedGuard<'a>(&'a AtomicUsize);
        impl Drop for InFlightFeedGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }

        Self::expire_connection(conn);

        if !conn.active.load(Ordering::Acquire) || conn.is_rejected() {
            return;
        }
        let prev_in_flight = conn.in_flight_feeds.fetch_add(1, Ordering::AcqRel);
        let _in_flight_guard = InFlightFeedGuard(&conn.in_flight_feeds);
        if prev_in_flight >= MAX_PENDING_AUTH_MESSAGES {
            let reason = format!(
                "inbound authMessage concurrency limit exceeded (max {MAX_PENDING_AUTH_MESSAGES} pending)"
            );
            tracing::warn!(
                socket = %conn.id.socket_id(),
                pending = prev_in_flight + 1,
                max = MAX_PENDING_AUTH_MESSAGES,
                "authsocket: {reason}"
            );
            conn.identity_rejected.store(true, Ordering::Release);
            self.report_error(
                reason,
                ServerErrorContext {
                    phase: ServerErrorPhase::Connection,
                    socket_id: Some(conn.id.socket_id().to_string()),
                    event_name: None,
                },
            );
            conn.notify_terminal_rejection();
            return;
        }

        let mut prev_buffering: Option<bool> = None;
        if msg.message_type == MessageType::InitialRequest {
            // Defense-in-depth (P1-1): if this socket is already bound to a
            // BRC-103 session peer identity, reject a foreign `InitialRequest`
            // fail-closed before it reaches the SDK `Peer` (preventing foreign
            // session creation or wasted server signing CPU).
            let bound_mismatch = conn
                .session_peer_identity_key
                .read()
                .as_deref()
                .is_some_and(|bound| bound != msg.identity_key);
            if bound_mismatch {
                let reason = "BRC-103 session identity changed on one socket";
                tracing::warn!(
                    socket = %conn.id.socket_id(),
                    "authsocket: {reason} (inbound initialRequest)"
                );
                let _ = Self::reject_session_identity_change(conn);
                self.report_error(
                    reason,
                    ServerErrorContext {
                        phase: ServerErrorPhase::Authentication,
                        socket_id: Some(conn.id.socket_id().to_string()),
                        event_name: None,
                    },
                );
                return;
            }
            if conn.max_handshakes > 0 {
                // Legitimate long-lived authenticated sessions rotate BRC-103
                // nonces periodically so `SessionManager`'s bounded seen-nonce
                // table stays fresh (M-2) and idle/low-traffic sessions can
                // rotate on the client's wall-clock cadence (P1-2). Grant
                // rotation credit only after the connection has completed
                // authentication AND either exchanged a meaningful batch of
                // verified messages OR waited at least `min_rotation_interval`
                // since the last handshake. Unauthenticated or rapid handshake
                // floods still hit `max_handshakes` fail-closed.
                let rotation_threshold = (conn.seen_nonce_cap / 4).max(1);
                let mut earned_rotation_credit = false;
                if conn.handshake_completed.load(Ordering::Acquire) {
                    let earned_by_count = {
                        let mut current = conn
                            .verified_messages_since_handshake
                            .load(Ordering::Acquire);
                        loop {
                            if current < rotation_threshold {
                                break false;
                            }
                            match conn
                                .verified_messages_since_handshake
                                .compare_exchange_weak(
                                    current,
                                    0,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                ) {
                                Ok(_) => break true,
                                Err(observed) => current = observed,
                            }
                        }
                    };
                    if earned_by_count {
                        *conn.last_handshake_at.lock() = Instant::now();
                        earned_rotation_credit = true;
                    } else {
                        let now = Instant::now();
                        let mut last = conn.last_handshake_at.lock();
                        if now.saturating_duration_since(*last) >= conn.min_rotation_interval {
                            *last = now;
                            conn.verified_messages_since_handshake
                                .store(0, Ordering::Release);
                            earned_rotation_credit = true;
                        }
                    }
                }
                if !earned_rotation_credit {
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
                        conn.notify_terminal_rejection();
                        return;
                    }
                    *conn.last_handshake_at.lock() = Instant::now();
                }
            }
            // Re-arm certificate-request buffering only for structurally valid
            // `InitialRequest` frames so malformed requests that never produce
            // an `InitialResponse` cannot wedge buffering (Issue #6 Race 1 /
            // P1-3).
            let valid_initial_request = msg.version == "0.1"
                && is_valid_identity_key(&msg.identity_key)
                && msg.initial_nonce.as_deref().is_some_and(|n| !n.is_empty());
            if valid_initial_request {
                let mut pending = conn.pending_certificate_requests.lock();
                prev_buffering = Some(pending.buffering);
                pending.buffering = true;
            }
        }

        // Enforce bounded inbound backpressure (P1-2). Allow a brief cooperative
        // yield budget so sequential single-threaded callers give the SDK Peer
        // receive task a scheduling turn to drain `in_rx`; fail closed if the
        // queue stays full.
        let mut pending_msg = msg;
        const FULL_RETRY_YIELDS: usize = 4;
        for attempt in 0..=FULL_RETRY_YIELDS {
            match conn.handle.try_feed(pending_msg) {
                Ok(()) => return,
                Err(err) => match *err {
                    mpsc::error::TrySendError::Closed(_) => {
                        if let Some(prev) = prev_buffering {
                            conn.pending_certificate_requests.lock().buffering = prev;
                        }
                        return;
                    }
                    mpsc::error::TrySendError::Full(returned) => {
                        if attempt == FULL_RETRY_YIELDS {
                            if let Some(prev) = prev_buffering {
                                conn.pending_certificate_requests.lock().buffering = prev;
                            }
                            let reason = format!(
                                "inbound authMessage queue full (max {MAX_PENDING_AUTH_MESSAGES} pending)"
                            );
                            tracing::warn!(
                                socket = %conn.id.socket_id(),
                                max = MAX_PENDING_AUTH_MESSAGES,
                                "authsocket: {reason}"
                            );
                            conn.identity_rejected.store(true, Ordering::Release);
                            self.report_error(
                                reason,
                                ServerErrorContext {
                                    phase: ServerErrorPhase::Connection,
                                    socket_id: Some(conn.id.socket_id().to_string()),
                                    event_name: None,
                                },
                            );
                            conn.notify_terminal_rejection();
                            return;
                        }
                        pending_msg = returned;
                        tokio::task::yield_now().await;
                    }
                },
            }
        }
    }

    /// Take the SDK observer channels for this connection exactly once.
    ///
    /// After [`Self::add_connection`], taking these receivers and continuously
    /// running [`Self::run_connection_pump`] is mandatory. If no pump drains
    /// them, the bounded outbound channel fills after 32 queued frames and SDK
    /// sends wait indefinitely while the connection appears live. Draining
    /// `general` directly exposes verified but not yet certificate-admitted
    /// payloads and therefore is not a substitute for the pump's event sink.
    #[must_use]
    pub fn take_pump_receivers(&self, socket_id: &str) -> Option<PeerPumpReceivers> {
        let conn = self.conn(socket_id)?;
        Self::take_connection_pump_receivers(&conn)
    }

    /// Take pump receivers only for this exact connection registration.
    #[must_use]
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
    #[must_use]
    pub fn set_verified_event_sink_for(&self, id: &ConnectionId, sink: &VerifiedEventSink) -> bool {
        let Some(conn) = self.conn_for_id(id) else {
            return false;
        };
        Self::register_verified_event_sink(&conn, sink);
        true
    }

    /// Register a weak-only verified-event sink for adapters (such as
    /// `server_io`) whose pump task already strongly owns the sink and where
    /// the sink captures transport handles (`SocketRef` -> `Namespace` ->
    /// `AuthSocketServer`) that would otherwise create a strong reference cycle
    /// (M-4).
    #[must_use]
    pub(crate) fn set_weak_verified_event_sink_for(
        &self,
        id: &ConnectionId,
        sink: &VerifiedEventSink,
    ) -> bool {
        let Some(conn) = self.conn_for_id(id) else {
            return false;
        };
        *conn.verified_event_sink.write() = Some(Arc::downgrade(sink));
        *conn.owned_verified_event_sink.write() = None;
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
        let Some(connection_id) = receivers.connection_id().cloned() else {
            return Err(ConnectionPumpError::ConnectionUnavailable(
                socket_id.to_string(),
            ));
        };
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
        let mut error_rx = receivers.error_rx.take();
        let on_peer_error = receivers.on_peer_error.take();
        let mut error_open = error_rx.is_some();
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
                let _ = self.remove_connection_if_current(&connection_id);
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
                        // Do NOT disarm `handshake_deadline` or set
                        // `handshake_completed` here: an unsigned
                        // `InitialRequest` triggers `InitialResponse` without
                        // proving key possession (P1-8). Completion happens
                        // only upon an admitted verified general message or
                        // accepted certificate authorization.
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
                // Deadlines and terminal/released signals MUST rank strictly
                // above `outgoing`, `general`, and `error_rx` so peer error or
                // traffic floods can never starve timeout enforcement (P0-2).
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
                                if conn.handshake_completed.load(Ordering::Acquire) {
                                    handshake_deadline = None;
                                }
                                match self.admit_released_batch(&conn, batch) {
                                    Ok(events) if !events.is_empty() => {
                                        conn.handshake_completed.store(true, Ordering::Release);
                                        conn.verified_messages_since_handshake
                                            .fetch_add(events.len(), Ordering::Relaxed);
                                        handshake_deadline = None;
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
                            let message = PeerHandle::<W>::normalize_outbound(*message);
                            let is_initial_response =
                                message.message_type == MessageType::InitialResponse;
                            let identity_changed =
                                Self::record_outbound_session_peer_identity_for(&conn, &message)
                                    .await;
                            if identity_changed {
                                self.report_error(
                                    "BRC-103 session identity changed on one socket",
                                    ServerErrorContext {
                                        phase: ServerErrorPhase::Authentication,
                                        socket_id: Some(socket_id.to_string()),
                                        event_name: None,
                                    },
                                );
                            }
                            if identity_changed || conn.is_rejected() {
                                continue;
                            }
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
                                        "authsocket: invalid verified general event payload; closing connection"
                                    );
                                    conn.identity_rejected.store(true, Ordering::Release);
                                    self.report_error(
                                        err.to_string(),
                                        ServerErrorContext {
                                            phase: ServerErrorPhase::Application,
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
                            };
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
                                    // Mark handshake complete and credit rotation
                                    // ONLY after admission succeeds (P1-4): deferred
                                    // or rejected events must never disarm
                                    // `handshake_deadline` or earn rotation credit.
                                    if !events.is_empty() {
                                        conn.handshake_completed.store(true, Ordering::Release);
                                        conn.verified_messages_since_handshake
                                            .fetch_add(events.len(), Ordering::Relaxed);
                                        handshake_deadline = None;
                                        if conn.active.load(Ordering::Acquire) {
                                            dispatching = Some(event_sink(VerifiedEventBatch::new(
                                                connection_id.clone(),
                                                events,
                                            )));
                                        }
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
                err = async {
                    error_rx
                        .as_mut()
                        .expect("error_rx branch is guarded")
                        .recv()
                        .await
                }, if error_open && !terminal_close => {
                    match err {
                        Some(err) => {
                            tracing::debug!(
                                socket = %socket_id,
                                error = %err.error,
                                "authsocket: peer background error"
                            );
                            if err.message_type == Some(MessageType::InitialRequest) {
                                // Clear any re-armed certificate-request buffer if
                                // the SDK failed to process an InitialRequest and
                                // will not emit an InitialResponse (P1-3).
                                self.flush_pending_certificate_requests(&conn);
                            }
                            if let Some(cb) = on_peer_error.as_ref() {
                                cb(err.message_type, err.error.to_string());
                            }
                        }
                        None => error_open = false,
                    }
                }
            }
        }
        Ok(())
    }

    /// Bind an emitted responder handshake to the identity held by the SDK
    /// session identified by the nonce this server issued. Returns `true` if
    /// the session peer identity conflicted with an earlier binding.
    #[cfg(test)]
    async fn record_outbound_session_peer_identity(
        &self,
        socket_id: &str,
        message: &AuthMessage,
    ) -> bool {
        let Some(conn) = self.conn(socket_id) else {
            return false;
        };
        Self::record_outbound_session_peer_identity_for(&conn, message).await
    }

    async fn record_outbound_session_peer_identity_for(
        conn: &Connection<W>,
        message: &AuthMessage,
    ) -> bool {
        if message.message_type != MessageType::InitialResponse {
            return false;
        }
        let Some(session_nonce) = message.initial_nonce.as_deref() else {
            return false;
        };
        // In bsv-sdk 0.8.1+, responder sessions start with `is_authenticated = false`
        // until the client's first signed frame (`certificateResponse` or `general`)
        // promotes them, so `session_peer_identity_for` returns `None` at `InitialResponse`
        // emit time. Bind to the active responder session (`!peer_nonce.is_empty()`)
        // via `session_by_identifier`; cryptographic proof still happens when the
        // client's signed follow-up arrives.
        if let Some(identity_key) = conn
            .handle
            .peer()
            .session_by_identifier(session_nonce)
            .await
            .filter(|s| {
                s.session_nonce == session_nonce
                    && (s.is_authenticated || !s.peer_nonce.is_empty())
                    && !s.peer_identity_key.is_empty()
            })
            .map(|s| s.peer_identity_key)
        {
            return Self::record_session_peer_identity(conn, identity_key);
        }
        false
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

    /// Unconditionally reject a connection whose BRC-103 session peer identity
    /// changed across handshakes (`NotRequired`, `Pending`, or `Accepted`),
    /// preserving the per-connection lock order (`deferred_events` ->
    /// `certificate_authorization` -> `identity_key`) and never holding
    /// `session_peer_identity_key` (P1-1).
    fn reject_session_identity_change(conn: &Connection<W>) -> bool {
        conn.identity_rejected.store(true, Ordering::Release);
        let transitioned = {
            let mut deferred = conn.deferred_events.lock();
            let mut authorization = conn.certificate_authorization.write();
            let changed = !matches!(*authorization, CertificateAuthorization::Rejected { .. });
            if changed {
                *authorization = CertificateAuthorization::Rejected {
                    identity_key: conn
                        .identity_key
                        .read()
                        .as_deref()
                        .unwrap_or_default()
                        .to_string(),
                    reason: "BRC-103 session identity changed on one socket".into(),
                };
                conn.certificate_authorizer_in_flight
                    .store(false, Ordering::SeqCst);
                deferred.clear();
            }
            changed
        };
        {
            let mut pending = conn.pending_certificate_requests.lock();
            pending.buffering = false;
            pending.queue.clear();
        }
        conn.notify_terminal_rejection();
        transitioned
    }

    fn record_session_peer_identity(conn: &Connection<W>, identity_key: String) -> bool {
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
            let _ = Self::reject_session_identity_change(conn);
        }
        identity_changed
    }

    fn reject_pending_with_deferred(
        conn: &Connection<W>,
        deferred: &mut DeferredEvents,
        reason: String,
    ) -> bool {
        let mut authorization = conn.certificate_authorization.write();
        if matches!(*authorization, CertificateAuthorization::Pending) {
            *authorization = CertificateAuthorization::Rejected {
                identity_key: conn
                    .identity_key
                    .read()
                    .as_deref()
                    .unwrap_or_default()
                    .to_string(),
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
    ) -> usize {
        let authorizer = self.certificate_authorizer.read().clone();
        Self::authorize_verified_certificates_with(
            Arc::downgrade(conn),
            authorizer,
            self.on_error.clone(),
            identity_key,
            certificates,
        )
        .await
    }

    async fn authorize_verified_certificates_with(
        weak_conn: Weak<Connection<W>>,
        authorizer: Option<CertificateAuthorizer>,
        on_error: Arc<RwLock<Option<ServerErrorHandler>>>,
        identity_key: String,
        certificates: Vec<VerifiableCertificate>,
    ) -> usize {
        let Some(conn) = weak_conn.upgrade() else {
            return 0;
        };
        if !conn.active.load(Ordering::Acquire) {
            return 0;
        }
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
                return 0;
            }

            if !session_identity_matches {
                let transitioned = Self::reject_pending_with_deferred(
                    &conn,
                    &mut deferred,
                    "certificate-response signer does not match the BRC-103 session peer".into(),
                );
                if transitioned {
                    conn.notify_terminal_rejection();
                }
                return 0;
            }

            // Pending means no terminal decision exists, but it no longer
            // implies that no authorizer is running. Claim the single allowed
            // authorizer before releasing the transition mutex and awaiting.
            if conn
                .certificate_authorizer_in_flight
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return 0;
            }
        }
        let _in_flight = CertificateAuthorizerInFlightGuard::new(&conn);

        let Some(authorizer) = authorizer else {
            let transitioned = Self::reject_pending_certificate_response(
                &conn,
                "SDK-verified certificates received but no certificate authorizer is configured"
                    .into(),
            );
            if transitioned {
                conn.notify_terminal_rejection();
            }
            return 0;
        };

        // `identity_key` and the batch come exclusively from the SDK's awaited
        // certificate listener after response and certificate authentication.
        let Some(deadline) = conn.certificate_deadline else {
            let transitioned = Self::reject_pending_certificate_response(
                &conn,
                "certificate authorizer has no authorization deadline".into(),
            );
            if transitioned {
                conn.notify_terminal_rejection();
            }
            return 0;
        };
        // Subscribe to connection deactivation BEFORE releasing `conn` so we
        // cancel the consumer authorizer immediately on disconnect/drop without
        // retaining a strong `Arc<Connection>` (M-7).
        let mut deactivated_rx = conn.deactivated_tx.subscribe();
        if *deactivated_rx.borrow() || !conn.active.load(Ordering::Acquire) {
            return 0;
        }
        drop(conn);

        let authorizer_fut = match std::panic::catch_unwind(AssertUnwindSafe(|| {
            authorizer(identity_key.clone(), certificates)
        })) {
            Ok(fut) => fut,
            Err(payload) => {
                let reason = format!(
                    "certificate authorizer panicked: {}",
                    panic_payload_message(payload.as_ref())
                );
                tracing::error!(reason = %reason, "authsocket: certificate authorizer panicked");
                if let Some(conn) = weak_conn.upgrade() {
                    Self::report_error_with(
                        &on_error,
                        reason.clone(),
                        ServerErrorContext {
                            phase: ServerErrorPhase::Authentication,
                            socket_id: Some(conn.id.socket_id().to_string()),
                            event_name: None,
                        },
                    );
                    let transitioned = Self::reject_pending_certificate_response(&conn, reason);
                    if transitioned {
                        conn.notify_terminal_rejection();
                    }
                }
                return 0;
            }
        };

        let wait_deactivated = async {
            while !*deactivated_rx.borrow() {
                if deactivated_rx.changed().await.is_err() {
                    break;
                }
            }
        };

        let decision = tokio::select! {
            biased;
            () = wait_deactivated => {
                // Connection deactivated or dropped before the authorizer
                // resolved; dropping `authorizer_fut` cancels it immediately.
                return 0;
            }
            outcome = tokio::time::timeout_at(
                deadline,
                AssertUnwindSafe(authorizer_fut).catch_unwind(),
            ) => match outcome {
                Ok(Ok(decision)) => decision,
                Ok(Err(payload)) => {
                    let reason = format!(
                        "certificate authorizer panicked: {}",
                        panic_payload_message(payload.as_ref())
                    );
                    tracing::error!(reason = %reason, "authsocket: certificate authorizer panicked");
                    if let Some(conn) = weak_conn.upgrade() {
                        Self::report_error_with(
                            &on_error,
                            reason.clone(),
                            ServerErrorContext {
                                phase: ServerErrorPhase::Authentication,
                                socket_id: Some(conn.id.socket_id().to_string()),
                                event_name: None,
                            },
                        );
                        let transitioned = Self::reject_pending_certificate_response(&conn, reason);
                        if transitioned {
                            conn.notify_terminal_rejection();
                        }
                    }
                    return 0;
                }
                Err(_) => {
                    // Dropping timeout_at's inner future cancels the consumer
                    // authorizer. The terminal transition also releases retained
                    // events even for transport-agnostic Connection owners.
                    if let Some(conn) = weak_conn.upgrade() {
                        if Self::expire_connection(&conn) {
                            conn.notify_terminal_rejection();
                        }
                    }
                    return 0;
                }
            }
        };

        let Some(conn) = weak_conn.upgrade() else {
            return 0;
        };

        // This is the sole post-await transition guard. A timeout/rejection that
        // won concurrently is terminal and cannot be revived by a late Accept.
        let mut deferred = conn.deferred_events.lock();
        let mut authorization = conn.certificate_authorization.write();
        if !matches!(*authorization, CertificateAuthorization::Pending) {
            conn.certificate_authorizer_in_flight
                .store(false, Ordering::SeqCst);
            deferred.clear();
            return 0;
        }
        let accepted = matches!(decision, CertificateAuthorizationDecision::Accept);
        *authorization = match decision {
            CertificateAuthorizationDecision::Accept => {
                conn.handshake_completed.store(true, Ordering::Release);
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
        let released_count = events.len();
        // Enqueue onto `released_events_tx` WHILE STILL HOLDING `deferred_events`
        // so no concurrent live general event can observe `Accepted` and overtake
        // the deferred batch. Move `events` directly without cloning (P2-5).
        if accepted {
            conn.notify_released_events(events);
        } else {
            conn.notify_terminal_rejection();
        }
        released_count
    }

    /// This socket's verified identity key, if a verified general message has
    /// established one.
    #[must_use]
    pub fn identity_key(&self, socket_id: &str) -> Option<String> {
        self.conn(socket_id)
            .and_then(|c| c.identity_key.read().as_deref().map(str::to_string))
    }

    /// Generation-pinned variant of [`Self::identity_key`]. Returns `None` if
    /// `id` has been removed or superseded.
    #[must_use]
    pub fn identity_key_for(&self, id: &ConnectionId) -> Option<String> {
        self.conn_for_id(id)
            .and_then(|c| c.identity_key.read().as_deref().map(str::to_string))
    }

    /// Join `socket_id` to `room_id`. Prefer [`Self::join_room_for`] from
    /// per-connection handlers so a late join cannot outlive disconnect.
    ///
    /// Refuses unregistered socket ids (acquires `conns` read lock before
    /// `rooms` write lock), empty or oversized room ids (> [`MAX_ROOM_ID_BYTES`]),
    /// and rooms beyond [`Self::max_rooms_per_connection`].
    pub fn join_room(&self, socket_id: impl Into<String>, room_id: impl Into<String>) {
        let room_id = room_id.into();
        if room_id.is_empty() || room_id.len() > MAX_ROOM_ID_BYTES {
            return;
        }
        let socket_id = socket_id.into();
        let max_rooms = *self.max_rooms_per_connection.read();
        let conns = self.conns.read();
        let Some(conn) = conns.by_socket.get(socket_id.as_str()) else {
            return;
        };
        let sid = conn.id.socket_id_arc();
        let _ = self
            .rooms
            .write()
            .join_bounded(sid, Arc::from(room_id), max_rooms);
    }

    /// Generation-pinned room join returning the specific rejection reason
    /// (inactive connection, empty/oversized room id, or per-connection room
    /// cap exceeded) so `server_io` can emit exact `joinFailed` reasons (P0-3).
    pub(crate) fn try_join_room_for(
        &self,
        id: &ConnectionId,
        room_id: impl Into<String>,
    ) -> Result<(), RoomJoinError> {
        let room_id = room_id.into();
        if room_id.is_empty() || room_id.len() > MAX_ROOM_ID_BYTES {
            return Err(RoomJoinError::InvalidRoomId);
        }
        let max_rooms = *self.max_rooms_per_connection.read();
        let conns = self.conns.read();
        let is_live = conns
            .by_socket
            .get(id.socket_id())
            .is_some_and(|c| c.id == *id && c.active.load(Ordering::Acquire) && !c.is_rejected());
        if !is_live {
            return Err(RoomJoinError::ConnectionInactive);
        }
        if self
            .rooms
            .write()
            .join_bounded(id.socket_id_arc(), Arc::from(room_id), max_rooms)
        {
            Ok(())
        } else {
            Err(RoomJoinError::LimitExceeded)
        }
    }

    /// Generation-pinned room join: acquires `conns` read lock before `rooms`
    /// write lock (matching the server lock order) and refuses to insert if the
    /// connection has already been removed/superseded, if `room_id` is empty
    /// or exceeds [`MAX_ROOM_ID_BYTES`], or if [`Self::max_rooms_per_connection`]
    /// would be exceeded.
    #[must_use]
    pub fn join_room_for(&self, id: &ConnectionId, room_id: impl Into<String>) -> bool {
        self.try_join_room_for(id, room_id).is_ok()
    }

    pub fn leave_room(&self, socket_id: &str, room_id: &str) {
        self.rooms.write().leave(socket_id, room_id);
    }

    /// Generation-pinned variant of [`Self::leave_room`]: refuses to remove
    /// room membership if `id` has already been superseded by a newer
    /// registration reusing the same socket id.
    #[must_use]
    pub fn leave_room_for(&self, id: &ConnectionId, room_id: &str) -> bool {
        let conns = self.conns.read();
        let is_current = conns
            .by_socket
            .get(id.socket_id())
            .is_some_and(|c| c.id == *id);
        if !is_current {
            return false;
        }
        self.rooms.write().leave(id.socket_id(), room_id);
        true
    }

    /// Socket ids currently joined to `room_id`.
    #[must_use]
    pub fn room_members(&self, room_id: &str) -> Vec<String> {
        self.rooms
            .read()
            .by_room
            .get(room_id)
            .map(|m| m.iter().map(|s| s.to_string()).collect())
            .unwrap_or_default()
    }

    /// Number of sockets currently joined to `room_id` in `O(1)` without
    /// allocating a `Vec<String>` (P2-1).
    #[must_use]
    pub fn room_member_count(&self, room_id: &str) -> usize {
        self.rooms
            .read()
            .by_room
            .get(room_id)
            .map_or(0, HashSet::len)
    }

    /// All room ids that `socket_id` currently belongs to (TS/Go `getRooms` parity).
    /// Runs in `O(k)` where `k` is the number of rooms joined by `socket_id`.
    #[must_use]
    pub fn rooms_of(&self, socket_id: &str) -> Vec<String> {
        self.rooms
            .read()
            .by_socket
            .get(socket_id)
            .map(|r| r.iter().map(|s| s.to_string()).collect())
            .unwrap_or_default()
    }

    fn snapshot_room_emittable(&self, room_id: &str) -> Vec<FanoutMember<W>> {
        // Lock order: `conns` -> `rooms`. Single pass with no intermediate
        // `Vec<String>` allocation (P1-7).
        let conns = self.conns.read();
        let rooms = self.rooms.read();
        let Some(members) = rooms.by_room.get(room_id) else {
            return Vec::new();
        };
        members
            .iter()
            .filter_map(|sid| {
                let conn = conns.by_socket.get(sid)?.clone();
                if !conn.is_emittable() {
                    return None;
                }
                let key = conn.identity_key.read().clone()?;
                Some((Arc::clone(sid), conn, key))
            })
            .collect()
    }

    fn snapshot_identity_emittable(&self, identity_key: &str) -> Vec<FanoutMember<W>> {
        // `O(m)` lookup via secondary `by_identity` index (P1-5).
        let conns = self.conns.read();
        let Some(socket_ids) = conns.by_identity.get(identity_key) else {
            return Vec::new();
        };
        socket_ids
            .iter()
            .filter_map(|sid| {
                let conn = conns.by_socket.get(sid)?.clone();
                if !conn.is_emittable() {
                    return None;
                }
                let key = conn.identity_key.read().clone()?;
                (key.as_ref() == identity_key).then(|| (Arc::clone(sid), conn, key))
            })
            .collect()
    }

    fn snapshot_all_emittable(&self) -> Vec<FanoutMember<W>> {
        let conns = self.conns.read();
        conns
            .by_socket
            .iter()
            .filter_map(|(sid, conn)| {
                if !conn.is_emittable() {
                    return None;
                }
                let key = conn.identity_key.read().clone()?;
                Some((Arc::clone(sid), conn.clone(), key))
            })
            .collect()
    }

    /// Encode and validate `(event_name, data)` ONCE by reference (P0-3), then
    /// sign for each recipient with bounded concurrency (`buffer_unordered`,
    /// P1-7) and stream results to `on_signed` as they complete.
    async fn stream_sign_for_members<F>(
        &self,
        members: Vec<FanoutMember<W>>,
        event_name: &str,
        data: &Value,
        context_label: &str,
        mut on_signed: F,
    ) -> usize
    where
        W: Send + Sync,
        F: FnMut(&str, Vec<AuthMessage>),
    {
        if members.is_empty() {
            return 0;
        }
        let max_limit = members
            .iter()
            .map(|(_, conn, _)| conn.max_event_payload_bytes)
            .max()
            .unwrap_or(DEFAULT_MAX_EVENT_PAYLOAD_BYTES);
        let encoded: Arc<[u8]> = match encode_event_checked(event_name, data, max_limit) {
            Ok(bytes) => Arc::from(bytes),
            Err(err) => {
                tracing::warn!(
                    target = %context_label,
                    event = %event_name,
                    error = %err,
                    "authsocket: invalid outbound broadcast payload — fan-out aborted"
                );
                self.report_error(
                    err.to_string(),
                    ServerErrorContext {
                        phase: ServerErrorPhase::Send,
                        socket_id: None,
                        event_name: Some(event_name.to_string()),
                    },
                );
                return 0;
            }
        };
        let mut delivered = 0usize;
        let mut stream = stream::iter(members)
            .map(|(sid, conn, key)| {
                let encoded = Arc::clone(&encoded);
                async move {
                    if encoded.len() > conn.max_event_payload_bytes {
                        let err = AuthError::InvalidMessage(format!(
                            "event payload exceeds {} byte limit",
                            conn.max_event_payload_bytes
                        ));
                        return (sid, Err(err));
                    }
                    let res = conn.handle.emit_existing_encoded(&key, &encoded).await;
                    (sid, res)
                }
            })
            .buffer_unordered(FANOUT_SIGN_CONCURRENCY);

        while let Some((sid, result)) = stream.next().await {
            match result {
                Ok(msgs) => {
                    if !msgs.is_empty() {
                        delivered += 1;
                    }
                    on_signed(sid.as_ref(), msgs);
                }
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
                            socket_id: Some(sid.to_string()),
                            event_name: Some(event_name.to_string()),
                        },
                    );
                }
            }
        }
        delivered
    }

    async fn sign_for_members(
        &self,
        members: Vec<FanoutMember<W>>,
        event_name: &str,
        data: &Value,
        context_label: &str,
    ) -> Vec<(String, AuthMessage)>
    where
        W: Send + Sync,
    {
        let mut out = Vec::with_capacity(members.len());
        self.stream_sign_for_members(members, event_name, data, context_label, |sid, msgs| {
            out.extend(msgs.into_iter().map(|m| (sid.to_string(), m)));
        })
        .await;
        out
    }

    /// Streaming fan-out for `server_io`: encodes once, signs for each
    /// emittable member of `room_id` with bounded concurrency, and invokes
    /// `on_signed(sid, msgs)` as each signature completes.
    pub(crate) async fn emit_to_room_streaming<F>(
        &self,
        room_id: &str,
        event_name: &str,
        data: &Value,
        on_signed: F,
    ) -> usize
    where
        W: Send + Sync,
        F: FnMut(&str, Vec<AuthMessage>),
    {
        let members = self.snapshot_room_emittable(room_id);
        self.stream_sign_for_members(members, event_name, data, room_id, on_signed)
            .await
    }

    /// Streaming fan-out for `server_io`: encodes once and signs for every
    /// emittable socket bound to `identity_key`.
    pub(crate) async fn emit_to_identity_streaming<F>(
        &self,
        identity_key: &str,
        event_name: &str,
        data: &Value,
        on_signed: F,
    ) -> usize
    where
        W: Send + Sync,
        F: FnMut(&str, Vec<AuthMessage>),
    {
        let members = self.snapshot_identity_emittable(identity_key);
        self.stream_sign_for_members(members, event_name, data, identity_key, on_signed)
            .await
    }

    /// Streaming fan-out for `server_io`: encodes once and signs for every
    /// emittable socket connected to this server.
    pub(crate) async fn emit_all_streaming<F>(
        &self,
        event_name: &str,
        data: &Value,
        on_signed: F,
    ) -> usize
    where
        W: Send + Sync,
        F: FnMut(&str, Vec<AuthMessage>),
    {
        let members = self.snapshot_all_emittable();
        self.stream_sign_for_members(members, event_name, data, "*", on_signed)
            .await
    }

    /// Sign `event`/`data` for every **authenticated** member of `room_id` and
    /// return `(socket_id, AuthMessage)` pairs to `emit` as `"authMessage"`.
    /// THE signed broadcast — replaces the raw `io.to(room).emit`.
    ///
    /// Fails closed per member: a socket without a verified identity, still
    /// pending/rejected by certificate or identity policy, or without an
    /// authenticated session is skipped (`emit_existing` never initiates a
    /// handshake). Signs run with bounded concurrency after encoding the
    /// payload once.
    pub async fn emit_to_room(
        &self,
        room_id: &str,
        event_name: &str,
        data: &Value,
    ) -> Vec<(String, AuthMessage)>
    where
        W: Send + Sync,
    {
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
    ) -> Vec<(String, AuthMessage)>
    where
        W: Send + Sync,
    {
        let members = self.snapshot_identity_emittable(identity_key);
        self.sign_for_members(members, event_name, data, identity_key)
            .await
    }

    /// Sign `event`/`data` for every authenticated socket connected to this
    /// server (TS/Go `broadcast` parity).
    pub async fn emit_all(&self, event_name: &str, data: &Value) -> Vec<(String, AuthMessage)>
    where
        W: Send + Sync,
    {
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
            if let Some(error_rx) = state.receivers.error_rx.as_mut() {
                while let Ok(err) = error_rx.try_recv() {
                    if err.message_type == Some(MessageType::InitialRequest) {
                        self.flush_pending_certificate_requests(&conn);
                    }
                    if let Some(cb) = state.receivers.on_peer_error.as_ref() {
                        cb(err.message_type, err.error.to_string());
                    }
                }
            }
            let mut outbound = Vec::new();
            while let Ok(message) = state.receivers.outgoing.try_recv() {
                let message = PeerHandle::<ProtoWallet>::normalize_outbound(*message);
                let is_initial_response = message.message_type == MessageType::InitialResponse;
                let identity_changed = self
                    .record_outbound_session_peer_identity(sid, &message)
                    .await;
                if identity_changed || conn.is_rejected() {
                    continue;
                }
                outbound.push(message);
                if is_initial_response {
                    self.flush_pending_certificate_requests(&conn);
                }
            }
            let mut events = Vec::new();
            if let Some(rx) = state.receivers.released_events.as_mut() {
                while let Ok(batch) = rx.try_recv() {
                    if !conn.is_rejected() {
                        if let Ok(admitted) = self.admit_released_batch(&conn, batch) {
                            if !admitted.is_empty() {
                                conn.handshake_completed.store(true, Ordering::Release);
                                conn.verified_messages_since_handshake
                                    .fetch_add(admitted.len(), Ordering::Relaxed);
                            }
                            events.extend(admitted);
                        }
                    }
                }
            }
            while let Ok((sender, payload)) = state.receivers.general.try_recv() {
                if let Some((event_name, data)) = decode_event(&payload) {
                    let admitted = self.admit_verified_event(
                        sid,
                        VerifiedEvent {
                            sender,
                            event_name,
                            data,
                        },
                    );
                    if !admitted.is_empty() {
                        conn.handshake_completed.store(true, Ordering::Release);
                        conn.verified_messages_since_handshake
                            .fetch_add(admitted.len(), Ordering::Relaxed);
                        events.extend(admitted);
                    }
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
        VerifiableCertificate::new(master.certificate.clone(), keyring)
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

        // E-4: verify the SDK receive task actually drained all 33 batches by
        // sending and observing a follow-up signed general event through the pump.
        let follow_up = client
            .peer
            .create_general_message(
                &server_identity,
                encode_event("afterUnsolicited", &json!(33)),
            )
            .await
            .expect("sign follow-up general event");
        server.on_auth_message("sock1", follow_up).await;
        let seen = server
            .pump_until_for_test("sock1", |_, events| {
                events
                    .into_iter()
                    .find(|e| e.event_name == "afterUnsolicited")
            })
            .await;
        assert_eq!(seen.data, json!(33));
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

        // E-4: prove the SDK receive task processed all 33 batches and remains responsive.
        let follow_up = client
            .peer
            .create_general_message(
                &server_identity,
                encode_event("afterLateListener", &json!(true)),
            )
            .await
            .expect("sign follow-up general event");
        server.on_auth_message("sock1", follow_up).await;
        let seen = server
            .pump_until_for_test("sock1", |_, events| {
                events
                    .into_iter()
                    .find(|e| e.event_name == "afterLateListener")
            })
            .await;
        assert_eq!(seen.data, json!(true));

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

        assert_eq!(released, 0);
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

    #[test]
    #[should_panic(expected = "max_event_payload_bytes must be > 0")]
    fn set_max_event_payload_bytes_zero_panics() {
        let server: AuthSocketServer<ProtoWallet> = AuthSocketServer::new();
        server.set_max_event_payload_bytes(0);
    }

    #[tokio::test]
    async fn room_index_scales_and_enforces_registration_and_generation() {
        let server: AuthSocketServer<ProtoWallet> = AuthSocketServer::new();
        // P2-6: unregistered socket cannot create phantom room entries.
        server.join_room("phantom", "room-x");
        assert!(server.room_members("room-x").is_empty());
        assert!(server.rooms_of("phantom").is_empty());

        let c1 = server.add_connection("sock1", wallet(0x11));
        assert!(server.join_room_for(&c1, "r1"));
        assert!(server.join_room_for(&c1, "r2"));
        let mut r = server.rooms_of("sock1");
        r.sort();
        assert_eq!(r, vec!["r1".to_string(), "r2".to_string()]);
        assert!(server.leave_room_for(&c1, "r1"));
        assert_eq!(server.rooms_of("sock1"), vec!["r2".to_string()]);

        // Superseded connection id cannot leave a room belonging to the replacement.
        let c2 = server.add_connection("sock1", wallet(0x11));
        assert!(server.join_room_for(&c2, "r-new"));
        assert!(!server.leave_room_for(&c1, "r-new"));
        assert_eq!(server.rooms_of("sock1"), vec!["r-new".to_string()]);
        assert_eq!(server.identity_key_for(&c1), None);

        // P0-2: 1,000 sockets x 5 rooms = 5,000 memberships; disconnect + rooms_of are O(k).
        for i in 0..1_000usize {
            let sid = format!("scale-{i}");
            let cid = server.add_connection(sid.clone(), wallet(0x11));
            for j in 0..5usize {
                assert!(server.join_room_for(&cid, format!("room-{i}-{j}")));
            }
        }
        assert_eq!(server.rooms_of("scale-42").len(), 5);
        server.remove_connection("scale-42");
        assert!(server.rooms_of("scale-42").is_empty());
        assert!(server.room_members("room-42-0").is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn unsigned_initial_request_does_not_disarm_handshake_timeout() {
        let server = Arc::new(AuthSocketServer::new());
        server.set_handshake_timeout(Some(Duration::from_secs(5)));
        let errors = Arc::new(Mutex::new(Vec::<String>::new()));
        let errors_cb = errors.clone();
        server.set_on_error(Arc::new(move |msg, _| {
            errors_cb.lock().push(msg);
        }));

        let cid = server.add_connection("sock-slowloris", wallet(0x11));
        let receivers = server
            .take_pump_receivers_for(&cid)
            .expect("pump receivers");
        let empty_batches = Arc::new(AtomicUsize::new(0));
        let empty_batches_cb = empty_batches.clone();
        let sink: VerifiedEventSink = Arc::new(move |batch| {
            let empty_batches = empty_batches_cb.clone();
            Box::pin(async move {
                if batch.is_empty() {
                    empty_batches.fetch_add(1, Ordering::SeqCst);
                }
            })
        });
        assert!(server.set_verified_event_sink_for(&cid, &sink));

        let emitted_initial_response = Arc::new(tokio::sync::Notify::new());
        let emitted_cb = emitted_initial_response.clone();
        let server_pump = server.clone();
        let pump = tokio::spawn(async move {
            server_pump
                .run_connection_pump("sock-slowloris", receivers, move |msg| {
                    let emitted = emitted_cb.clone();
                    async move {
                        if msg.message_type == MessageType::InitialResponse {
                            emitted.notify_one();
                        }
                    }
                })
                .await
        });

        // Send an unsigned InitialRequest — triggers InitialResponse, but no
        // signed General message ever follows.
        let dummy_req = AuthMessage {
            version: "0.1".into(),
            message_type: MessageType::InitialRequest,
            identity_key: identity_for_scalar(0x22).await,
            nonce: None,
            your_nonce: None,
            initial_nonce: Some("AAAA".into()),
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        };
        server.on_auth_message_for(&cid, dummy_req).await;
        emitted_initial_response.notified().await;

        // P1-8: handshake_timeout must STILL fire after 5s!
        tokio::time::advance(Duration::from_secs(6)).await;
        pump.await
            .expect("pump join")
            .expect("pump exits cleanly on handshake timeout");
        assert!(
            errors
                .lock()
                .iter()
                .any(|m| m.contains("handshake timed out")),
            "unsigned InitialRequest must not disarm handshake timeout"
        );
        assert!(
            empty_batches.load(Ordering::SeqCst) >= 1,
            "timeout must emit terminal empty batch so transport disconnects"
        );
    }

    #[tokio::test]
    async fn re_handshake_rearms_certificate_request_buffer_and_caps_queue() {
        let server = AuthSocketServer::new();
        server.set_max_handshakes_per_connection(0);
        let cid = server.add_connection("sock-rearm", wallet(0x11));
        let conn = server.conn_for_id(&cid).expect("conn");

        // Flush once to simulate completion of first InitialResponse.
        server.flush_pending_certificate_requests(&conn);
        assert!(!conn.pending_certificate_requests.lock().buffering);

        // Sending a second InitialRequest re-arms buffering (P1-10).
        let dummy_req = AuthMessage {
            version: "0.1".into(),
            message_type: MessageType::InitialRequest,
            identity_key: identity_for_scalar(0x22).await,
            nonce: None,
            your_nonce: None,
            initial_nonce: Some("BBBB".into()),
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        };
        server.on_auth_message_for(&cid, dummy_req).await;
        assert!(conn.pending_certificate_requests.lock().buffering);

        // Direct buffer check: cap is enforced at MAX_PENDING_CERTIFICATE_REQUESTS.
        let delivered = Arc::new(AtomicUsize::new(0));
        let delivered_cb = delivered.clone();
        server.listen_for_certificates_requested(Arc::new(move |_, _, _| {
            delivered_cb.fetch_add(1, Ordering::SeqCst);
        }));
        let requester_id = identity_for_scalar(0x22).await;
        {
            let mut pending = conn.pending_certificate_requests.lock();
            for _ in 0..(MAX_PENDING_CERTIFICATE_REQUESTS + 10) {
                if pending.queue.len() < MAX_PENDING_CERTIFICATE_REQUESTS {
                    pending
                        .queue
                        .push((requester_id.clone(), RequestedCertificateSet::default()));
                }
            }
            assert_eq!(pending.queue.len(), MAX_PENDING_CERTIFICATE_REQUESTS);
        }
        server.flush_pending_certificate_requests(&conn);
        assert_eq!(
            delivered.load(Ordering::SeqCst),
            MAX_PENDING_CERTIFICATE_REQUESTS
        );
    }

    #[tokio::test]
    async fn panicking_authorizers_and_listeners_fail_closed_and_are_contained() {
        let server = Arc::new(AuthSocketServer::new());
        let errors = Arc::new(Mutex::new(Vec::<String>::new()));
        let errors_cb = errors.clone();
        server.set_on_error(Arc::new(move |msg, _| {
            errors_cb.lock().push(msg);
        }));

        // 1. Panicking IdentityAuthorizer fails closed without poisoning locks.
        server.set_identity_authorizer(Arc::new(|_| panic!("identity boom")));
        let cid1 = server.add_connection("s-id-panic", wallet(0x11));
        let key = identity_for_scalar(0x22).await;
        assert!(!server.admit_identity("s-id-panic", &key));
        assert!(server.is_rejected_for(&cid1));
        assert!(errors
            .lock()
            .iter()
            .any(|m| m.contains("identity authorizer panicked")));

        // 2. Panicking CertificateAuthorizer (inside async future) rejects immediately.
        let server2 = Arc::new(AuthSocketServer::new());
        let errors2 = Arc::new(Mutex::new(Vec::<String>::new()));
        let errors2_cb = errors2.clone();
        server2.set_on_error(Arc::new(move |msg, _| {
            errors2_cb.lock().push(msg);
        }));
        server2.set_certificate_authorizer(|_, _| async move {
            panic!("cert async boom");
        });
        let cid2 = server2.add_connection("s-cert-panic", wallet(0x11));
        let conn2 = server2.conn_for_id(&cid2).expect("conn2");
        *conn2.session_peer_identity_key.write() = Some(key.clone());
        let released = server2
            .authorize_verified_certificates(&conn2, key.clone(), Vec::new())
            .await;
        assert_eq!(released, 0);
        assert!(matches!(
            server2.certificate_authorization("s-cert-panic"),
            Some(CertificateAuthorization::Rejected { reason, .. })
                if reason.contains("certificate authorizer panicked")
        ));
        assert!(errors2
            .lock()
            .iter()
            .any(|m| m.contains("certificate authorizer panicked")));

        // 3. Panicking OnCertificatesRequested listener is contained.
        let server3 = AuthSocketServer::new();
        let errors3 = Arc::new(Mutex::new(Vec::<String>::new()));
        let errors3_cb = errors3.clone();
        server3.set_on_error(Arc::new(move |msg, _| {
            errors3_cb.lock().push(msg);
        }));
        server3.listen_for_certificates_requested(Arc::new(|_, _, _| {
            panic!("listener boom");
        }));
        let cid3 = server3.add_connection("s-listen-panic", wallet(0x11));
        let conn3 = server3.conn_for_id(&cid3).expect("conn3");
        conn3
            .pending_certificate_requests
            .lock()
            .queue
            .push((key, RequestedCertificateSet::default()));
        server3.flush_pending_certificate_requests(&conn3);
        assert!(errors3
            .lock()
            .iter()
            .any(|m| m.contains("certificate request listener panicked")));
    }

    #[tokio::test]
    async fn malformed_verified_general_payload_fails_closed_in_pump() {
        let server = Arc::new(AuthSocketServer::new());
        let client = test_client(0x22).await;
        let cid = server.add_connection("sock-bad-env", wallet(0x11));
        let receivers = server.take_pump_receivers_for(&cid).expect("receivers");

        let empty_batches = Arc::new(AtomicUsize::new(0));
        let empty_batches_cb = empty_batches.clone();
        let sink: VerifiedEventSink = Arc::new(move |batch| {
            let empty_batches = empty_batches_cb.clone();
            Box::pin(async move {
                if batch.is_empty() {
                    empty_batches.fetch_add(1, Ordering::SeqCst);
                }
            })
        });
        assert!(server.set_verified_event_sink_for(&cid, &sink));

        let client_in_tx = client.in_tx.clone();
        let server_pump = server.clone();
        let pump = tokio::spawn(async move {
            server_pump
                .run_connection_pump("sock-bad-env", receivers, move |msg| {
                    let tx = client_in_tx.clone();
                    async move {
                        let _ = tx.send(msg).await;
                    }
                })
                .await
        });

        // Drive client send with a malformed JSON envelope (invalid UTF-8/JSON).
        let peer = client.peer.clone();
        let send = tokio::spawn(async move { peer.send_message("", b"not-json".to_vec()).await });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !pump.is_finished() {
            assert!(tokio::time::Instant::now() < deadline, "pump timed out");
            let frame = client.out_rx.lock().await.try_recv().ok();
            if let Some(frame) = frame {
                server.on_auth_message_for(&cid, frame).await;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        pump.await
            .expect("pump join")
            .expect("pump exits cleanly on malformed verified payload");
        let _ = send.await;
        assert!(
            empty_batches.load(Ordering::SeqCst) >= 1,
            "malformed verified general payload must fail closed with terminal empty batch"
        );
        assert!(
            server.conn("sock-bad-env").is_none(),
            "connection must be removed after malformed verified general payload"
        );
    }

    #[tokio::test]
    async fn inbound_auth_message_concurrency_cap_fails_closed() {
        let server: AuthSocketServer<ProtoWallet> = AuthSocketServer::new();
        let cid = server.add_connection("sock-cap", wallet(0x11));
        let conn = server.conn_for_id(&cid).expect("conn");
        // Simulate MAX_PENDING_AUTH_MESSAGES already in flight.
        conn.in_flight_feeds
            .store(MAX_PENDING_AUTH_MESSAGES, Ordering::SeqCst);
        let dummy = AuthMessage {
            version: "0.1".into(),
            message_type: MessageType::General,
            identity_key: identity_for_scalar(0x22).await,
            nonce: None,
            your_nonce: None,
            initial_nonce: None,
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        };
        server.on_auth_message_for(&cid, dummy).await;
        assert!(server.is_rejected_for(&cid));
        assert_eq!(
            conn.in_flight_feeds.load(Ordering::SeqCst),
            MAX_PENDING_AUTH_MESSAGES
        );
    }

    #[tokio::test]
    async fn connection_and_room_storm_compacts_registry_and_room_index_maps() {
        let server: AuthSocketServer<ProtoWallet> = AuthSocketServer::new();
        let mut cids = Vec::with_capacity(400);
        for i in 0..400u64 {
            let sid = format!("storm-sock-{i}");
            let cid = server.add_connection(&sid, wallet(0x11));
            let conn = server.conn_for_id(&cid).expect("conn");
            let identity = format!("02{:064x}", i + 1);
            server
                .admit_identity_for_conn(&conn, &identity)
                .expect("admit identity");
            assert!(server.join_room_for(&cid, format!("{identity}-inbox")));
            cids.push(cid);
        }

        {
            let conns = server.conns.read();
            let rooms = server.rooms.read();
            assert!(conns.by_socket.capacity() >= 400);
            assert!(conns.by_identity.capacity() >= 400);
            assert!(rooms.by_room.capacity() >= 400);
            assert!(rooms.by_socket.capacity() >= 400);
        }

        for cid in cids {
            assert!(server.remove_connection_if_current(&cid));
        }

        let conns = server.conns.read();
        let rooms = server.rooms.read();
        assert!(conns.by_socket.is_empty());
        assert!(conns.by_identity.is_empty());
        assert!(rooms.by_room.is_empty());
        assert!(rooms.by_socket.is_empty());
        assert!(
            conns.by_socket.capacity() <= 64,
            "by_socket capacity did not compact: {}",
            conns.by_socket.capacity()
        );
        assert!(
            conns.by_identity.capacity() <= 64,
            "by_identity capacity did not compact: {}",
            conns.by_identity.capacity()
        );
        assert!(
            rooms.by_room.capacity() <= 64,
            "by_room capacity did not compact: {}",
            rooms.by_room.capacity()
        );
        assert!(
            rooms.by_socket.capacity() <= 64,
            "by_socket (rooms) capacity did not compact: {}",
            rooms.by_socket.capacity()
        );
    }

    #[tokio::test]
    async fn certificate_authorizer_task_cancels_immediately_on_connection_removal() {
        let server = Arc::new(AuthSocketServer::<ProtoWallet>::new());
        // Keep the full 30s default timeout to prove cancellation is driven by
        // socket deactivation rather than waiting out the deadline.
        server.set_certificates_to_request(RequestedCertificateSet::default());

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let started_tx = Arc::new(parking_lot::Mutex::new(Some(started_tx)));
        let probe = Arc::new(());
        let weak_probe = Arc::downgrade(&probe);
        let probe_slot = Arc::new(parking_lot::Mutex::new(Some(probe)));

        server.set_certificate_authorizer(move |_identity, _certs| {
            let started_tx = started_tx.clone();
            let held_probe = probe_slot.lock().take();
            async move {
                let _probe = held_probe;
                if let Some(tx) = started_tx.lock().take() {
                    let _ = tx.send(());
                }
                std::future::pending::<CertificateAuthorizationDecision>().await
            }
        });

        let cid = server.add_connection("sock-cancel-auth", wallet(0x11));
        let conn = server.conn_for_id(&cid).expect("conn");
        let weak_conn = Arc::downgrade(&conn);
        let identity = identity_for_scalar(0x22).await;
        *conn.session_peer_identity_key.write() = Some(identity.clone());

        let authorizer = server.certificate_authorizer.read().clone();
        let on_error = server.on_error.clone();
        let weak_for_task = Arc::downgrade(&conn);
        drop(conn);

        let task = tokio::spawn(async move {
            AuthSocketServer::<ProtoWallet>::authorize_verified_certificates_with(
                weak_for_task,
                authorizer,
                on_error,
                identity,
                Vec::new(),
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(2), started_rx)
            .await
            .expect("authorizer must start promptly")
            .expect("started signal");
        assert_eq!(weak_probe.strong_count(), 1, "authorizer holds probe");

        let started_cancel = tokio::time::Instant::now();
        assert!(server.remove_connection_if_current(&cid));

        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("authorizer task must cancel immediately on disconnect, not wait 30s")
            .expect("authorizer task must not panic");

        assert!(
            started_cancel.elapsed() < Duration::from_millis(500),
            "cancellation took too long: {:?}",
            started_cancel.elapsed()
        );
        assert_eq!(
            weak_probe.strong_count(),
            0,
            "authorizer future and its captured state must be dropped immediately"
        );
        assert_eq!(
            weak_conn.strong_count(),
            0,
            "Connection must be completely dropped with zero residual strong refs"
        );
    }

    #[tokio::test]
    async fn room_index_enforces_max_rooms_and_length_bounds() {
        let server = AuthSocketServer::<ProtoWallet>::new();
        server.set_max_rooms_per_connection(2);
        assert_eq!(server.max_rooms_per_connection(), 2);

        let cid = server.add_connection("sock-rooms", wallet(0x11));

        // Empty and oversized room IDs are rejected as InvalidRoomId.
        assert_eq!(
            server.try_join_room_for(&cid, ""),
            Err(RoomJoinError::InvalidRoomId)
        );
        let oversized = "a".repeat(MAX_ROOM_ID_BYTES + 1);
        assert_eq!(
            server.try_join_room_for(&cid, &oversized),
            Err(RoomJoinError::InvalidRoomId)
        );
        // Exact boundary length is accepted.
        let exact = "b".repeat(MAX_ROOM_ID_BYTES);
        assert_eq!(server.try_join_room_for(&cid, &exact), Ok(()));
        assert_eq!(server.try_join_room_for(&cid, "room-2"), Ok(()));
        assert_eq!(server.room_member_count(&exact), 1);
        assert_eq!(server.room_member_count("room-2"), 1);

        // Idempotent re-join of an already-joined room succeeds even at cap.
        assert_eq!(server.try_join_room_for(&cid, "room-2"), Ok(()));

        // Third distinct room fails with LimitExceeded.
        assert_eq!(
            server.try_join_room_for(&cid, "room-3"),
            Err(RoomJoinError::LimitExceeded)
        );
        assert!(!server.join_room_for(&cid, "room-3"));
        assert_eq!(server.room_member_count("room-3"), 0);
        assert_eq!(server.rooms_of("sock-rooms").len(), 2);

        // Leaving one room frees a slot.
        assert!(server.leave_room_for(&cid, "room-2"));
        assert_eq!(server.room_member_count("room-2"), 0);
        assert_eq!(server.try_join_room_for(&cid, "room-3"), Ok(()));
        assert_eq!(server.room_member_count("room-3"), 1);
    }

    #[tokio::test]
    async fn foreign_key_rehandshake_rejected_fail_closed_across_auth_states() {
        let alice = identity_for_scalar(0x22).await;
        let bob = identity_for_scalar(0x33).await;

        // Case 1: NotRequired connection bound to Alice receives Bob InitialRequest.
        let server = Arc::new(AuthSocketServer::<ProtoWallet>::new());
        let cid = server.add_connection("sock-notreq", wallet(0x11));
        let conn = server.conn_for_id(&cid).expect("conn");
        *conn.session_peer_identity_key.write() = Some(alice.clone());

        let emitted = Arc::new(Mutex::new(Vec::<AuthMessage>::new()));
        let emitted_cb = emitted.clone();
        let empty_batches = Arc::new(AtomicUsize::new(0));
        let empty_cb = empty_batches.clone();
        let sink: VerifiedEventSink = Arc::new(move |batch| {
            let empty_cb = empty_cb.clone();
            Box::pin(async move {
                if batch.events.is_empty() {
                    empty_cb.fetch_add(1, Ordering::SeqCst);
                }
            })
        });
        assert!(server.set_verified_event_sink_for(&cid, &sink));
        let receivers = server.take_pump_receivers_for(&cid).expect("receivers");
        let pump_server = server.clone();
        let pump = tokio::spawn(async move {
            pump_server
                .run_connection_pump("sock-notreq", receivers, move |msg| {
                    let emitted_cb = emitted_cb.clone();
                    async move {
                        emitted_cb.lock().push(msg);
                    }
                })
                .await
        });

        let bob_req = AuthMessage {
            version: "0.1".into(),
            message_type: MessageType::InitialRequest,
            identity_key: bob.clone(),
            nonce: None,
            your_nonce: None,
            initial_nonce: Some("NONCE_BOB".into()),
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        };
        server.on_auth_message_for(&cid, bob_req).await;

        tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .expect("pump must exit promptly on foreign key re-handshake")
            .expect("pump task ok")
            .expect("pump result ok");

        assert!(conn.is_rejected(), "connection must be terminally rejected");
        assert!(
            matches!(
                *conn.certificate_authorization.read(),
                CertificateAuthorization::Rejected { ref reason, .. }
                    if reason.contains("session identity changed")
            ),
            "NotRequired connection must transition to Rejected on foreign session key"
        );
        assert!(
            emitted.lock().is_empty(),
            "server must not emit an InitialResponse for a foreign identity"
        );
        assert!(empty_batches.load(Ordering::SeqCst) >= 1);

        // Case 2: Accepted connection transitions to Rejected via record_session_peer_identity.
        let server2 = AuthSocketServer::<ProtoWallet>::new();
        let cid2 = server2.add_connection("sock-accepted", wallet(0x11));
        let conn2 = server2.conn_for_id(&cid2).expect("conn2");
        *conn2.session_peer_identity_key.write() = Some(alice.clone());
        *conn2.certificate_authorization.write() = CertificateAuthorization::Accepted {
            identity_key: alice,
        };
        assert!(AuthSocketServer::record_session_peer_identity(&conn2, bob));
        assert!(conn2.is_rejected());
        assert!(matches!(
            *conn2.certificate_authorization.read(),
            CertificateAuthorization::Rejected { .. }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn time_based_rotation_credit_allows_low_traffic_rotation_and_blocks_floods() {
        let server = AuthSocketServer::<ProtoWallet>::new();
        server.set_max_handshakes_per_connection(2);
        server.set_min_rotation_interval(Duration::from_secs(60));
        server.set_handshake_timeout(None);

        let cid = server.add_connection("sock-rotate", wallet(0x11));
        let conn = server.conn_for_id(&cid).expect("conn");
        let alice = identity_for_scalar(0x22).await;

        let make_req = |nonce: &str| AuthMessage {
            version: "0.1".into(),
            message_type: MessageType::InitialRequest,
            identity_key: alice.clone(),
            nonce: None,
            your_nonce: None,
            initial_nonce: Some(nonce.into()),
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        };

        // Mark authenticated (zero general messages since handshake).
        conn.handshake_completed.store(true, Ordering::Release);

        // First two rapid handshakes consume the 2 max_handshakes slots.
        server.on_auth_message_for(&cid, make_req("N1")).await;
        server.on_auth_message_for(&cid, make_req("N2")).await;
        assert!(!conn.is_rejected());
        assert_eq!(conn.handshakes.load(Ordering::Relaxed), 2);

        // Advance past min_rotation_interval: low-traffic rotation earns free credit!
        tokio::time::advance(Duration::from_secs(61)).await;
        server.on_auth_message_for(&cid, make_req("N3")).await;
        assert!(
            !conn.is_rejected(),
            "post-auth rotation after min_rotation_interval must succeed without hitting cap"
        );
        assert_eq!(conn.handshakes.load(Ordering::Relaxed), 2);

        // An immediate follow-up flood before min_rotation_interval elapses
        // again has no credit and fails closed at max_handshakes.
        server.on_auth_message_for(&cid, make_req("N4")).await;
        assert!(
            conn.is_rejected(),
            "rapid post-auth flood without traffic or interval must still fail closed"
        );

        // Unauthenticated connection never earns time-based credit even after advancing time.
        let cid_unauth = server.add_connection("sock-unauth", wallet(0x11));
        let conn_unauth = server.conn_for_id(&cid_unauth).expect("conn_unauth");
        server
            .on_auth_message_for(&cid_unauth, make_req("U1"))
            .await;
        tokio::time::advance(Duration::from_secs(120)).await;
        server
            .on_auth_message_for(&cid_unauth, make_req("U2"))
            .await;
        tokio::time::advance(Duration::from_secs(120)).await;
        server
            .on_auth_message_for(&cid_unauth, make_req("U3"))
            .await;
        assert!(
            conn_unauth.is_rejected(),
            "unauthenticated connection must never earn time-based rotation credit"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn error_rx_flood_cannot_starve_handshake_deadline() {
        let server = Arc::new(AuthSocketServer::<ProtoWallet>::new());
        server.set_handshake_timeout(Some(Duration::from_millis(200)));

        let cid = server.add_connection("sock-err-flood", wallet(0x11));
        let empty_batches = Arc::new(AtomicUsize::new(0));
        let empty_cb = empty_batches.clone();
        let sink: VerifiedEventSink = Arc::new(move |batch| {
            let empty_cb = empty_cb.clone();
            Box::pin(async move {
                if batch.events.is_empty() {
                    empty_cb.fetch_add(1, Ordering::SeqCst);
                }
            })
        });
        assert!(server.set_verified_event_sink_for(&cid, &sink));
        let mut receivers = server.take_pump_receivers_for(&cid).expect("receivers");

        // Replace `error_rx` with a flooded channel carrying continuous errors.
        let (err_tx, err_rx) = mpsc::channel(64);
        receivers.error_rx = Some(err_rx);
        let flooder = tokio::spawn(async move {
            loop {
                let err = bsv::auth::peer::BackgroundError {
                    message_type: None,
                    request_id: None,
                    error: AuthError::InvalidMessage("synthetic peer error flood".into()),
                };
                if err_tx.send(err).await.is_err() {
                    break;
                }
            }
        });

        let pump_server = server.clone();
        let pump = tokio::spawn(async move {
            pump_server
                .run_connection_pump("sock-err-flood", receivers, |_| async {})
                .await
        });

        // Advance past handshake_deadline while the error channel is saturated.
        tokio::time::advance(Duration::from_millis(250)).await;
        tokio::task::yield_now().await;

        tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .expect("handshake_deadline must not be starved by error_rx flood")
            .expect("pump task ok")
            .expect("pump result ok");
        flooder.abort();

        assert!(empty_batches.load(Ordering::SeqCst) >= 1);
        assert!(server.conn_for_id(&cid).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn pending_deferred_event_does_not_disarm_handshake_deadline_and_malformed_initial_request_does_not_wedge_buffering(
    ) {
        // Part A (P1-3): malformed InitialRequest must not re-arm buffering.
        let server = Arc::new(AuthSocketServer::<ProtoWallet>::new());
        let cid = server.add_connection("sock-malformed-req", wallet(0x11));
        let conn = server.conn_for_id(&cid).expect("conn");
        server.flush_pending_certificate_requests(&conn);
        assert!(!conn.pending_certificate_requests.lock().buffering);

        let bad_req = AuthMessage {
            version: "9.9".into(),
            message_type: MessageType::InitialRequest,
            identity_key: "not-a-pubkey".into(),
            nonce: None,
            your_nonce: None,
            initial_nonce: None,
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        };
        server.on_auth_message_for(&cid, bad_req).await;
        assert!(
            !conn.pending_certificate_requests.lock().buffering,
            "malformed InitialRequest must not wedge certificate-request buffering"
        );

        // Part B (P1-4): verified general event deferred under Pending cert auth
        // must NOT set handshake_completed or disarm an explicit handshake_timeout.
        let server2 = Arc::new(AuthSocketServer::<ProtoWallet>::new());
        server2.set_certificates_to_request(RequestedCertificateSet::default());
        server2.set_certificate_authorization_timeout(Duration::from_secs(60));
        server2.set_handshake_timeout(Some(Duration::from_millis(300)));
        server2.set_certificate_authorizer(|_, _| async {
            std::future::pending::<CertificateAuthorizationDecision>().await
        });

        let cid2 = server2.add_connection("sock-pending-deferred", wallet(0x11));
        let conn2 = server2.conn_for_id(&cid2).expect("conn2");
        let dispatched_non_empty = Arc::new(AtomicUsize::new(0));
        let empty_batches = Arc::new(AtomicUsize::new(0));
        let dne_cb = dispatched_non_empty.clone();
        let empty_cb = empty_batches.clone();
        let sink: VerifiedEventSink = Arc::new(move |batch| {
            let dne_cb = dne_cb.clone();
            let empty_cb = empty_cb.clone();
            Box::pin(async move {
                if batch.events.is_empty() {
                    empty_cb.fetch_add(1, Ordering::SeqCst);
                } else {
                    dne_cb.fetch_add(batch.events.len(), Ordering::SeqCst);
                }
            })
        });
        assert!(server2.set_verified_event_sink_for(&cid2, &sink));
        let mut receivers = server2.take_pump_receivers_for(&cid2).expect("receivers");

        // Inject a synthetic verified general event while cert auth is Pending.
        let (gen_tx, gen_rx) = mpsc::channel(8);
        receivers.general = gen_rx;
        let alice = identity_for_scalar(0x22).await;
        gen_tx
            .send((alice, encode_event("ping", &json!({ "n": 1 }))))
            .await
            .expect("send general");

        let pump_server = server2.clone();
        let pump = tokio::spawn(async move {
            pump_server
                .run_connection_pump("sock-pending-deferred", receivers, |_| async {})
                .await
        });

        // Give the pump a turn to process and defer the event.
        tokio::time::advance(Duration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert!(
            !conn2.handshake_completed.load(Ordering::Acquire),
            "deferred event under Pending cert auth must not mark handshake_completed"
        );
        assert_eq!(
            conn2
                .verified_messages_since_handshake
                .load(Ordering::Relaxed),
            0,
            "deferred event must not earn rotation credit"
        );

        // Advance past the 300ms handshake_timeout; it must still fire!
        tokio::time::advance(Duration::from_millis(300)).await;
        tokio::task::yield_now().await;

        tokio::time::timeout(Duration::from_secs(2), pump)
            .await
            .expect("explicit handshake_timeout must still fire after deferred event")
            .expect("pump task ok")
            .expect("pump result ok");

        assert_eq!(dispatched_non_empty.load(Ordering::SeqCst), 0);
        assert!(empty_batches.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn reentrant_drop_during_remove_or_replace_does_not_deadlock() {
        struct ReentrantDropGuard {
            server: Arc<AuthSocketServer<ProtoWallet>>,
            dropped: Arc<AtomicUsize>,
        }
        impl Drop for ReentrantDropGuard {
            fn drop(&mut self) {
                // Re-entering `conns` and `rooms` locks from Drop would deadlock
                // if `remove_connection*` or replacement still held `conns.write()`.
                let _ = self.server.connection_count();
                let _ = self.server.room_member_count("any");
                self.server.remove_connection("nonexistent-reentrant");
                self.dropped.fetch_add(1, Ordering::SeqCst);
            }
        }

        let server = Arc::new(AuthSocketServer::<ProtoWallet>::new());
        let dropped = Arc::new(AtomicUsize::new(0));

        let install_reentrant_sink = |cid: &ConnectionId| {
            let guard = ReentrantDropGuard {
                server: server.clone(),
                dropped: dropped.clone(),
            };
            let sink: VerifiedEventSink = Arc::new(move |_batch| {
                let _keep = &guard;
                Box::pin(async {})
            });
            assert!(server.set_verified_event_sink_for(cid, &sink));
        };

        // 1. remove_connection_if_current
        let cid1 = server.add_connection("sock-reentrant-1", wallet(0x11));
        install_reentrant_sink(&cid1);
        assert!(server.remove_connection_if_current(&cid1));

        // 2. remove_connection
        let cid2 = server.add_connection("sock-reentrant-2", wallet(0x11));
        install_reentrant_sink(&cid2);
        server.remove_connection("sock-reentrant-2");

        // 3. replacement via add_connection with same socket_id
        let cid3 = server.add_connection("sock-reentrant-3", wallet(0x11));
        install_reentrant_sink(&cid3);
        let _cid3_new = server.add_connection("sock-reentrant-3", wallet(0x11));

        assert_eq!(dropped.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn shutdown_clears_callbacks_and_breaks_cycles() {
        let server = Arc::new(AuthSocketServer::<ProtoWallet>::new());
        let probe_err = Arc::new(());
        let weak_err = Arc::downgrade(&probe_err);
        let probe_cert = Arc::new(());
        let weak_cert = Arc::downgrade(&probe_cert);

        server.set_on_error(Arc::new(move |_, _| {
            let _keep = &probe_err;
        }));
        server.listen_for_certificates_requested(Arc::new(move |_, _, _| {
            let _keep = &probe_cert;
        }));

        assert_eq!(weak_err.strong_count(), 1);
        assert_eq!(weak_cert.strong_count(), 1);

        server.shutdown();

        assert_eq!(
            weak_err.strong_count(),
            0,
            "shutdown must clear on_error callback"
        );
        assert_eq!(
            weak_cert.strong_count(),
            0,
            "shutdown must clear certificate_request_listeners"
        );
    }
}
