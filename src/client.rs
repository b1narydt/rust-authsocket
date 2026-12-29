//! Client backend over `rust_socketio` (feature `client`).
//!
//! Lifted from the working `rust-messagebox-client` transport half
//! (`socket_transport.rs` + the generic part of `websocket.rs`), with the
//! MessageBox application logic (payments, room app verbs, ack correlation)
//! left in the consumer. What lives here:
//!
//! - [`SocketIOTransport`] — the SDK `Transport` over a `rust_socketio` client.
//! - [`AuthSocketClient::connect`] — WebSocket-first connect, namespace
//!   connect-ack gate, client-initiated BRC-103 handshake
//!   (`peer.send_message("", authenticated-payload)`), `authenticationSuccess`
//!   oneshot.
//! - the SDK-owned background receiver, the general-message dispatcher
//!   (verified events → `on(event)` handlers or the fallback), the keepalive
//!   probe and the read-deadline watchdog.
//! - PROMPT DEATH DETECTION: the Socket.IO `error` callback wakes the keepalive
//!   for an immediate probe emit, so `is_connected()` tells the truth within
//!   milliseconds of a peer that vanished without a protocol goodbye (SIGKILL,
//!   container restart, TCP reset) — see the `Event::Error` handler in
//!   [`AuthSocketClient::connect`].
//! - [`AuthSocketClient::emit`] / [`AuthSocketClient::join_room`] /
//!   [`AuthSocketClient::leave_room`] — every outbound event is signed as a
//!   BRC-103 general message; there are no raw application events.
//!
//! Reconnect is intentionally OFF for v1 (a reconnect needs a fresh Peer +
//! Transport); the consumer supervises and reconnects.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use futures_util::FutureExt;
use parking_lot::Mutex as SyncMutex;
use rust_socketio::asynchronous::{Client as SocketClient, ClientBuilder};
use rust_socketio::{Event, Payload, TransportType};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinHandle;
use url::{Host, Url};

use async_trait::async_trait;
use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::error::AuthError;
use bsv::auth::peer::Peer;
use bsv::auth::session_manager::{SessionManager, DEFAULT_SESSION_IDLE_TTL_MS};
use bsv::auth::transports::Transport;
use bsv::auth::types::{AuthMessage, MessageType, RequestedCertificateSet};
use bsv::wallet::interfaces::WalletInterface;

use crate::peer_session::VerifiedEvent;
use crate::transport::MAX_PENDING_AUTH_MESSAGES;
use crate::wire::{
    decode_event_checked, encode_event_checked, is_valid_identity_key, AUTH_MESSAGE_EVENT,
    DEFAULT_MAX_EVENT_PAYLOAD_BYTES, MAX_ROOM_ID_BYTES,
};

/// Maximum URL length accepted by [`validate_socket_url`] (matches TS & Go).
pub const MAX_SOCKET_URL_LENGTH: usize = 2048;

/// Interval at which the keepalive task emits a probe to elicit inbound
/// traffic.
///
/// CRITICAL INVARIANT: this MUST be comfortably below [`READ_DEADLINE`].
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Inbound read deadline for half-open detection. If NO verified frame
/// arrives within this window, the socket is declared dead (`is_connected()`
/// flips false) so the consumer's supervisor can reconnect.
pub const READ_DEADLINE: Duration = Duration::from_secs(30);

/// How often the watchdog checks the inbound read deadline.
const WATCHDOG_TICK: Duration = Duration::from_secs(2);

/// Maximum time to wait for the Socket.IO namespace connect-ack ("40{sid}")
/// before failing the connection.
const CONNECT_ACK_TIMEOUT: Duration = Duration::from_secs(5);

/// Legacy servers complete authentication promptly because no certificate
/// authorization decision is involved. Preserve the pre-certificate failure
/// budget until an inbound handshake frame actually requests certificates.
const LEGACY_AUTHENTICATION_SUCCESS_TIMEOUT: Duration = Duration::from_secs(5);

/// Default maximum time to wait for the server's signed
/// `authenticationSuccess` after the BRC-103 handshake.
pub const AUTHENTICATION_SUCCESS_TIMEOUT: Duration = Duration::from_secs(30);

/// Default per-session seen-nonce cap for client `SessionManager` instances
/// (M-2). Bounds replay-cache memory per socket to 8,192 nonces instead of
/// `bsv-sdk`'s 10,000 default.
pub const DEFAULT_CLIENT_SEEN_NONCE_CAP: usize = 8_192;

/// Default number of outbound general messages sent on one BRC-103 session
/// before proactively rotating to a fresh handshake session nonce (M-2).
/// Comfortably below [`DEFAULT_CLIENT_SEEN_NONCE_CAP`] and the server default.
pub const DEFAULT_SESSION_ROTATION_MESSAGE_THRESHOLD: usize = 6_144;

/// Default maximum wall-clock age of one BRC-103 session before proactively
/// rotating on the next outbound send (M-2).
pub const DEFAULT_SESSION_ROTATION_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// Compact a `HashMap` when its capacity has grown far above its current
/// occupancy, using a 4x hysteresis threshold to avoid shrink/grow thrashing
/// (M-6).
fn maybe_shrink_map<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    let cap = map.capacity();
    if cap > 64 && map.len().saturating_mul(4) < cap {
        map.shrink_to(map.len().saturating_mul(2).max(32));
    }
}

fn authentication_success_wait_budget(
    certificate_requested: bool,
    configured_timeout: Duration,
) -> Duration {
    if certificate_requested {
        configured_timeout
    } else {
        configured_timeout.min(LEGACY_AUTHENTICATION_SUCCESS_TIMEOUT)
    }
}

/// Phase in which a client-side authsocket error occurred (matches TS & Go).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientErrorPhase {
    Authentication,
    Application,
    Connection,
    Send,
}

/// Structured context accompanying an error reported to [`ClientErrorHandler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientErrorContext {
    pub phase: ClientErrorPhase,
    /// Socket.IO session identifier, when exposed by the underlying transport
    /// (`None` with `rust_socketio` 0.6; retained for parity with
    /// `ServerErrorContext` and TS `AuthSocketClientErrorContext`).
    pub socket_id: Option<String>,
    pub event_name: Option<String>,
}

impl ClientErrorContext {
    fn new(phase: ClientErrorPhase, event_name: Option<String>) -> Self {
        Self {
            phase,
            socket_id: None,
            event_name,
        }
    }
}

/// Hook for observing contained client-side authsocket errors (matches TS
/// `onError` and Go `OnError`).
pub type ClientErrorHandler = Arc<dyn Fn(String, ClientErrorContext) + Send + Sync>;

/// Callback invoked when the server sends verified certificates in response to
/// [`AuthSocketClientOptions::set_requested_certificates`].
pub type ServerCertificatesHandler = Arc<dyn Fn(String, Vec<VerifiableCertificate>) + Send + Sync>;

/// Callback invoked once when the client transitions to disconnected/dead.
pub type DisconnectHandler = Arc<dyn Fn() + Send + Sync>;

/// Opaque identifier returned by [`AuthSocketClient::on_subscription`] and
/// [`AuthSocketClient::once`] so individual listeners can be removed with
/// [`AuthSocketClient::off_subscription`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HandlerId(u64);

/// Connection-time settings for [`AuthSocketClient`].
#[derive(Clone)]
pub struct AuthSocketClientOptions {
    authentication_success_timeout: Duration,
    require_authentication_success: bool,
    expected_server_identity_key: Option<String>,
    allow_insecure_transport: bool,
    max_event_payload_bytes: usize,
    on_error: Option<ClientErrorHandler>,
    requested_certificates: Option<RequestedCertificateSet>,
    on_certificates_received: Option<ServerCertificatesHandler>,
    seen_nonce_cap: usize,
    session_rotation_message_threshold: usize,
    session_rotation_interval: Duration,
    keepalive_interval: Duration,
    read_deadline: Duration,
}

impl std::fmt::Debug for AuthSocketClientOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSocketClientOptions")
            .field(
                "authentication_success_timeout",
                &self.authentication_success_timeout,
            )
            .field(
                "require_authentication_success",
                &self.require_authentication_success,
            )
            .field(
                "expected_server_identity_key",
                &self.expected_server_identity_key,
            )
            .field("allow_insecure_transport", &self.allow_insecure_transport)
            .field("max_event_payload_bytes", &self.max_event_payload_bytes)
            .field("has_on_error", &self.on_error.is_some())
            .field(
                "has_requested_certificates",
                &self.requested_certificates.is_some(),
            )
            .field(
                "has_on_certificates_received",
                &self.on_certificates_received.is_some(),
            )
            .field("seen_nonce_cap", &self.seen_nonce_cap)
            .field(
                "session_rotation_message_threshold",
                &self.session_rotation_message_threshold,
            )
            .field("session_rotation_interval", &self.session_rotation_interval)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("read_deadline", &self.read_deadline)
            .finish()
    }
}

impl Default for AuthSocketClientOptions {
    fn default() -> Self {
        Self {
            authentication_success_timeout: AUTHENTICATION_SUCCESS_TIMEOUT,
            require_authentication_success: true,
            expected_server_identity_key: None,
            allow_insecure_transport: false,
            max_event_payload_bytes: DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
            on_error: None,
            requested_certificates: None,
            on_certificates_received: None,
            seen_nonce_cap: DEFAULT_CLIENT_SEEN_NONCE_CAP,
            session_rotation_message_threshold: DEFAULT_SESSION_ROTATION_MESSAGE_THRESHOLD,
            session_rotation_interval: DEFAULT_SESSION_ROTATION_INTERVAL,
            keepalive_interval: KEEPALIVE_INTERVAL,
            read_deadline: READ_DEADLINE,
        }
    }
}

impl AuthSocketClientOptions {
    /// Preset for generic upstream `@bsv/authsocket` and `go-authsocket`
    /// servers that complete pure BRC-103 mutual auth without exchanging
    /// MessageBox `authenticated` / `authenticationSuccess` verbs.
    #[must_use]
    pub fn generic() -> Self {
        Self {
            require_authentication_success: false,
            ..Self::default()
        }
    }

    /// Set how long connection establishment waits for the server's signed
    /// `authenticationSuccess`, including any certificate authorization.
    ///
    /// # Panics
    ///
    /// Panics if `timeout` is zero.
    pub fn set_authentication_success_timeout(&mut self, timeout: Duration) {
        assert!(
            !timeout.is_zero(),
            "authentication success timeout must be non-zero"
        );
        self.authentication_success_timeout = timeout;
    }

    /// The configured authentication-success timeout.
    #[must_use]
    pub fn authentication_success_timeout(&self) -> Duration {
        self.authentication_success_timeout
    }

    /// Control whether `connect` exchanges the MessageBox `authenticated` /
    /// `authenticationSuccess` verbs and runs the `authenticated` keepalive.
    /// Defaults to `true`. Set to `false` for generic TS/Go authsocket servers.
    pub fn set_require_authentication_success(&mut self, require: bool) {
        self.require_authentication_success = require;
    }

    /// Whether `connect` requires `authenticationSuccess`.
    #[must_use]
    pub fn require_authentication_success(&self) -> bool {
        self.require_authentication_success
    }

    /// Pin the server's expected BRC-103 compressed identity key (66-hex).
    /// Connection fails closed immediately after `InitialResponse` verification
    /// if the server's verified identity key does not match.
    pub fn set_expected_server_identity_key(&mut self, key: impl Into<String>) {
        self.expected_server_identity_key = Some(key.into());
    }

    /// The pinned expected server identity key, if any.
    #[must_use]
    pub fn expected_server_identity_key(&self) -> Option<&str> {
        self.expected_server_identity_key.as_deref()
    }

    /// Permit plaintext `http://` / `ws://` connections to non-loopback hosts.
    /// Defaults to `false` (HTTPS/WSS required for all non-loopback targets,
    /// matching TS `@bsv/authsocket-client` and Go `go-authsocket`).
    pub fn set_allow_insecure_transport(&mut self, allow: bool) {
        self.allow_insecure_transport = allow;
    }

    /// Whether plaintext non-loopback transports are allowed.
    #[must_use]
    pub fn allow_insecure_transport(&self) -> bool {
        self.allow_insecure_transport
    }

    /// Configure the maximum application event payload size in bytes (default:
    /// [`DEFAULT_MAX_EVENT_PAYLOAD_BYTES`]).
    ///
    /// # Panics
    ///
    /// Panics if `max_bytes == 0`. Unbounded payloads are intentionally
    /// disallowed to prevent memory-exhaustion DoS (P0-1).
    pub fn set_max_event_payload_bytes(&mut self, max_bytes: usize) {
        assert!(max_bytes > 0, "max_event_payload_bytes must be > 0");
        self.max_event_payload_bytes = max_bytes;
    }

    /// The configured maximum event payload size in bytes.
    #[must_use]
    pub fn max_event_payload_bytes(&self) -> usize {
        self.max_event_payload_bytes
    }

    /// Register a hook for observing contained client-side errors.
    pub fn set_on_error(&mut self, handler: ClientErrorHandler) {
        self.on_error = Some(handler);
    }

    /// Request certificates from the server during the BRC-103 handshake.
    pub fn set_requested_certificates(&mut self, requested: RequestedCertificateSet) {
        self.requested_certificates = Some(requested);
    }

    /// Observe SDK-verified certificates returned by the server.
    pub fn set_on_certificates_received(&mut self, handler: ServerCertificatesHandler) {
        self.on_certificates_received = Some(handler);
    }

    /// Configure the per-session replay seen-nonce cap for the client's
    /// `SessionManager` (default: [`DEFAULT_CLIENT_SEEN_NONCE_CAP`], M-2).
    ///
    /// # Panics
    ///
    /// Panics if `cap == 0`.
    pub fn set_seen_nonce_cap(&mut self, cap: usize) {
        assert!(cap > 0, "seen_nonce_cap must be > 0");
        self.seen_nonce_cap = cap;
    }

    /// Configured client seen-nonce cap.
    #[must_use]
    pub fn seen_nonce_cap(&self) -> usize {
        self.seen_nonce_cap
    }

    /// Configure how many outbound messages are sent on one BRC-103 session
    /// before proactively rotating to a fresh handshake session nonce (default:
    /// [`DEFAULT_SESSION_ROTATION_MESSAGE_THRESHOLD`], M-2). Set to `0` to
    /// disable message-count rotation (reactive recovery on session expiry
    /// remains active).
    pub fn set_session_rotation_message_threshold(&mut self, threshold: usize) {
        self.session_rotation_message_threshold = threshold;
    }

    /// Configured message-count rotation threshold (`0` disables proactive
    /// message-count rotation).
    #[must_use]
    pub fn session_rotation_message_threshold(&self) -> usize {
        self.session_rotation_message_threshold
    }

    /// Configure the maximum wall-clock age of one BRC-103 session before
    /// proactively rotating on the next outbound send (default:
    /// [`DEFAULT_SESSION_ROTATION_INTERVAL`], M-2). Set to `Duration::ZERO` to
    /// disable time-based proactive rotation.
    pub fn set_session_rotation_interval(&mut self, interval: Duration) {
        self.session_rotation_interval = interval;
    }

    /// Configured session-rotation wall-clock interval.
    #[must_use]
    pub fn session_rotation_interval(&self) -> Duration {
        self.session_rotation_interval
    }

    /// Override the keepalive probe cadence (default: [`KEEPALIVE_INTERVAL`]).
    ///
    /// # Panics
    ///
    /// Panics if `interval` is zero.
    pub fn set_keepalive_interval(&mut self, interval: Duration) {
        assert!(!interval.is_zero(), "keepalive_interval must be non-zero");
        self.keepalive_interval = interval;
    }

    /// Configured keepalive probe interval.
    #[must_use]
    pub fn keepalive_interval(&self) -> Duration {
        self.keepalive_interval
    }

    /// Override the inbound read-deadline watchdog window (default:
    /// [`READ_DEADLINE`]).
    ///
    /// # Panics
    ///
    /// Panics if `deadline` is zero.
    pub fn set_read_deadline(&mut self, deadline: Duration) {
        assert!(!deadline.is_zero(), "read_deadline must be non-zero");
        self.read_deadline = deadline;
    }

    /// Configured inbound read-deadline window.
    #[must_use]
    pub fn read_deadline(&self) -> Duration {
        self.read_deadline
    }
}

/// Validate and normalize a Socket.IO server URL before connecting using the
/// WHATWG [`url::Url`] parser (the exact parser used by `rust_socketio`),
/// eliminating validator/transport parser differentials (P0-4):
/// - Rejects empty URLs, leading/trailing/embedded whitespace, C0/DEL/C1
///   control characters, backslashes (`\`), and URLs exceeding
///   [`MAX_SOCKET_URL_LENGTH`].
/// - Allows only `https`, `wss`, `http`, `ws` schemes.
/// - Rejects embedded credentials (`user:pass@host` or bare `@host`), port `0`,
///   and `#fragment`s.
/// - Requires `https`/`wss` unless the parsed host is exact loopback
///   (`localhost`, `127.0.0.1`, `[::1]`) or `allow_insecure_transport` is
///   `true`.
///
/// Returns the canonical normalized URL string that should be passed directly
/// to the transport.
#[must_use = "use the validated normalized URL when opening the transport"]
pub fn validate_socket_url(
    raw: &str,
    allow_insecure_transport: bool,
) -> Result<String, ClientError> {
    if raw.is_empty() {
        return Err(ClientError::WebSocket(
            "server URL must not be empty".into(),
        ));
    }
    if raw.len() > MAX_SOCKET_URL_LENGTH {
        return Err(ClientError::WebSocket(format!(
            "server URL exceeds maximum length of {MAX_SOCKET_URL_LENGTH} bytes"
        )));
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ClientError::WebSocket(
            "server URL contains control or whitespace characters".into(),
        ));
    }
    if raw.contains('\\') {
        return Err(ClientError::WebSocket(
            "server URL must not contain backslashes".into(),
        ));
    }
    if raw.contains('#') {
        return Err(ClientError::WebSocket(
            "server URL must not contain a fragment (#)".into(),
        ));
    }
    let Some((_, rest)) = raw.split_once("://") else {
        return Err(ClientError::WebSocket(
            "server URL must include an explicit scheme (https://, wss://, http://, or ws://)"
                .into(),
        ));
    };
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    if rest[..authority_end].contains('@') {
        return Err(ClientError::WebSocket(
            "server URL must not contain embedded credentials".into(),
        ));
    }

    let parsed =
        Url::parse(raw).map_err(|e| ClientError::WebSocket(format!("invalid server URL: {e}")))?;

    let is_secure = match parsed.scheme() {
        "https" | "wss" => true,
        "http" | "ws" => false,
        other => {
            return Err(ClientError::WebSocket(format!(
                "unsupported server URL scheme: {other}"
            )));
        }
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ClientError::WebSocket(
            "server URL must not contain embedded credentials".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(ClientError::WebSocket(
            "server URL must not contain a fragment (#)".into(),
        ));
    }
    if parsed.port() == Some(0) {
        return Err(ClientError::WebSocket(
            "server URL port must not be 0".into(),
        ));
    }

    let (is_loopback, host_display) = match parsed.host() {
        Some(Host::Domain(domain)) => {
            if domain.is_empty() {
                return Err(ClientError::WebSocket(
                    "server URL is missing a host".into(),
                ));
            }
            (domain.eq_ignore_ascii_case("localhost"), domain.to_string())
        }
        Some(Host::Ipv4(ipv4)) => (ipv4 == Ipv4Addr::LOCALHOST, ipv4.to_string()),
        Some(Host::Ipv6(ipv6)) => (ipv6 == Ipv6Addr::LOCALHOST, format!("[{ipv6}]")),
        None => {
            return Err(ClientError::WebSocket(
                "server URL is missing a host".into(),
            ));
        }
    };

    if !is_secure && !is_loopback && !allow_insecure_transport {
        return Err(ClientError::WebSocket(format!(
            "refusing insecure transport '{}://' for non-loopback host '{host_display}'; use https:// or wss://, or opt in via set_allow_insecure_transport(true)",
            parsed.scheme()
        )));
    }

    let normalized = parsed.to_string();
    if normalized.len() > MAX_SOCKET_URL_LENGTH {
        return Err(ClientError::WebSocket(format!(
            "normalized server URL exceeds maximum length of {MAX_SOCKET_URL_LENGTH} bytes"
        )));
    }
    Ok(normalized)
}

/// Client-side errors.
#[non_exhaustive]
#[derive(Debug)]
pub enum ClientError {
    /// Socket.IO / transport failure.
    WebSocket(String),
    /// BRC-103 handshake failure.
    Handshake(String),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::WebSocket(e) => write!(f, "authsocket websocket: {e}"),
            ClientError::Handshake(e) => write!(f, "authsocket handshake: {e}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// Exact-match event handler: receives the verified event's `data`.
pub type EventHandler = Arc<dyn Fn(Value) + Send + Sync>;
/// Exact-match handler that also receives the cryptographically verified
/// `sender` key alongside `event_name` and `data` (`rust-mpc#458` D3).
pub type VerifiedEventHandler = Arc<dyn Fn(VerifiedEvent) + Send + Sync>;
/// Fallback handler for events without an exact-match handler:
/// `(event_name, data)`.
pub type FallbackHandler = Arc<dyn Fn(String, Value) + Send + Sync>;

/// Async client-side certificate provider. Arguments are the authenticated
/// verifier identity and its requested certificate set. Returning an error
/// fails the connection with certificate-specific diagnostics.
pub type CertificateProvider = Arc<
    dyn Fn(
            String,
            RequestedCertificateSet,
        )
            -> Pin<Box<dyn Future<Output = Result<Vec<VerifiableCertificate>, String>> + Send>>
        + Send
        + Sync,
>;

#[derive(Clone)]
enum RegisteredCallback {
    Data(EventHandler),
    Verified(VerifiedEventHandler),
}

#[derive(Clone)]
struct RegisteredHandler {
    id: HandlerId,
    once: bool,
    callback: RegisteredCallback,
}

#[derive(Default)]
struct DisconnectState {
    fired: bool,
    handlers: Vec<DisconnectHandler>,
}

type HandlerMap = Arc<SyncMutex<HashMap<String, Vec<RegisteredHandler>>>>;
type SharedDisconnectState = Arc<SyncMutex<DisconnectState>>;
type AuthSuccessSender = Arc<SyncMutex<Option<oneshot::Sender<Result<(), String>>>>>;

/// Outcome error from the type-erased BRC-103 session signer.
enum SignError {
    /// The cached session was missing or evicted when `create_general_message`
    /// ran, and reactive rotation has already installed a fresh session nonce.
    /// Callers re-encode the payload once and retry signing without further
    /// reactive rotation.
    RotatedRetry,
    /// Unrecoverable signing error (does not imply local payload validation).
    Fatal(String),
    /// Terminal rotation or security failure (e.g., server identity mismatch
    /// during session rotation or rotation timeout) requiring immediate client
    /// teardown so the connection cannot continue on a compromised or wedged
    /// session.
    Terminal(String),
}

/// Error returned by [`sign_event_with_retry`], distinguishing local payload
/// validation errors (safe to return without tearing down a healthy socket)
/// from terminal rotation/security failures (which tear down the socket).
#[derive(Debug)]
enum SignOutcomeError {
    NonTerminal(String),
    Terminal(String),
}

impl SignOutcomeError {
    fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminal(_))
    }

    fn into_message(self) -> String {
        match self {
            Self::NonTerminal(msg) | Self::Terminal(msg) => msg,
        }
    }
}

impl std::fmt::Display for SignOutcomeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonTerminal(msg) | Self::Terminal(msg) => f.write_str(msg),
        }
    }
}

/// Type-erased BRC-103 signer pinned to the current handshake session nonce
/// (with proactive + lazy reactive session rotation, M-2).
///
/// The `bool` flag controls whether a session-missing signing failure may
/// trigger one reactive BRC-103 rotation (`true` on the initial attempt,
/// `false` on the post-rotation retry).
type Signer = Arc<
    dyn Fn(Vec<u8>, bool) -> Pin<Box<dyn Future<Output = Result<AuthMessage, SignError>> + Send>>
        + Send
        + Sync,
>;

/// Per-connection session rotation bookkeeping owned by the signer closure.
struct SessionRotationState {
    session_nonce: Arc<str>,
    messages_since_rotation: usize,
    last_rotated_at: tokio::time::Instant,
    /// Latch set on the first terminal rotation failure so queued `rotate_lock`
    /// waiters fail fast instead of serially waiting another `rotate_timeout`
    /// each (P1-9).
    failed_reason: Option<String>,
}

struct SessionSignerConfig {
    initial_session_nonce: String,
    expected_server_key: String,
    rotation_threshold: usize,
    rotation_interval: Duration,
    rotate_timeout: Duration,
    last_inbound_ms: Arc<AtomicU64>,
    rotation_count: Arc<AtomicU64>,
    dead: Arc<AtomicBool>,
    on_rotated: Arc<dyn Fn(&str) + Send + Sync>,
    on_terminal_failure: Arc<dyn Fn() + Send + Sync>,
}

#[allow(clippy::too_many_arguments)]
async fn rotate_peer_session<W>(
    peer: &Peer<W>,
    expected_server_key: &str,
    rotate_timeout: Duration,
    last_inbound: &AtomicU64,
    rotation_state: &SyncMutex<SessionRotationState>,
    rotation_count: &AtomicU64,
    on_rotated: &(dyn Fn(&str) + Send + Sync),
    on_terminal_failure: &(dyn Fn() + Send + Sync),
) -> Result<Arc<str>, String>
where
    W: WalletInterface + Send + Sync + 'static,
{
    let result: Result<Arc<str>, String> = async {
        let new_session = tokio::time::timeout(rotate_timeout, peer.get_authenticated_session(""))
            .await
            .map_err(|_| {
                format!(
                    "BRC-103 session rotation timed out after {}s",
                    rotate_timeout.as_secs_f64()
                )
            })?
            .map_err(|e| format!("BRC-103 session rotation failed: {e}"))?;
        if new_session.peer_identity_key != expected_server_key {
            return Err(format!(
                "server identity key changed during session rotation: expected {expected_server_key}, got {}",
                new_session.peer_identity_key
            ));
        }
        last_inbound.store(now_ms(), Ordering::SeqCst);
        on_rotated(&new_session.session_nonce);
        let new_nonce: Arc<str> = Arc::from(new_session.session_nonce);
        {
            let mut st = rotation_state.lock();
            st.session_nonce = Arc::clone(&new_nonce);
            st.messages_since_rotation = 0;
            st.last_rotated_at = tokio::time::Instant::now();
        }
        rotation_count.fetch_add(1, Ordering::Relaxed);
        Ok(new_nonce)
    }
    .await;

    if let Err(ref err) = result {
        rotation_state.lock().failed_reason = Some(err.clone());
        on_terminal_failure();
    }
    result
}

fn build_session_signer<W>(peer: Arc<Peer<W>>, config: SessionSignerConfig) -> Signer
where
    W: WalletInterface + Send + Sync + 'static,
{
    let expected_server_key: Arc<str> = Arc::from(config.expected_server_key);
    let rotation_state = Arc::new(SyncMutex::new(SessionRotationState {
        session_nonce: Arc::from(config.initial_session_nonce),
        messages_since_rotation: 0,
        last_rotated_at: tokio::time::Instant::now(),
        failed_reason: None,
    }));
    let rotate_lock = Arc::new(tokio::sync::Mutex::new(()));
    let rotation_threshold = config.rotation_threshold;
    let rotation_interval = config.rotation_interval;
    let rotate_timeout = config.rotate_timeout;
    let last_inbound_for_signer = config.last_inbound_ms;
    let rotation_count_for_signer = config.rotation_count;
    let dead_for_signer = config.dead;
    let on_rotated = config.on_rotated;
    let on_terminal_failure = config.on_terminal_failure;

    Arc::new(move |payload: Vec<u8>, allow_reactive_rotation: bool| {
        let peer = peer.clone();
        let expected_server_key = Arc::clone(&expected_server_key);
        let rotation_state = Arc::clone(&rotation_state);
        let rotate_lock = Arc::clone(&rotate_lock);
        let last_inbound = Arc::clone(&last_inbound_for_signer);
        let rotation_count = Arc::clone(&rotation_count_for_signer);
        let dead = Arc::clone(&dead_for_signer);
        let on_rotated = Arc::clone(&on_rotated);
        let on_terminal_failure = Arc::clone(&on_terminal_failure);

        Box::pin(async move {
            // Hot path: read the pinned `Arc<str>` session nonce and evaluate
            // ONLY the cheap in-memory proactive rotation thresholds. Avoid
            // calling `peer.session_peer_identity_for(&nonce).await` before
            // signing so outbound sends never acquire `Peer::session_manager`'s
            // async `RwLock` twice or clone the 66-byte identity string.
            let (mut nonce, needs_proactive) = {
                let st = rotation_state.lock();
                if let Some(ref reason) = st.failed_reason {
                    return Err(SignError::Terminal(reason.clone()));
                }
                if dead.load(Ordering::SeqCst) {
                    return Err(SignError::Terminal("socket is disconnected".into()));
                }
                let proactive = allow_reactive_rotation && {
                    let msg_due =
                        rotation_threshold > 0 && st.messages_since_rotation >= rotation_threshold;
                    let time_due = !rotation_interval.is_zero()
                        && st.last_rotated_at.elapsed() >= rotation_interval;
                    msg_due || time_due
                };
                (Arc::clone(&st.session_nonce), proactive)
            };

            if needs_proactive {
                let _rot_guard = rotate_lock.lock().await;
                let (latest_nonce, still_proactive) = {
                    let st = rotation_state.lock();
                    if let Some(ref reason) = st.failed_reason {
                        return Err(SignError::Terminal(reason.clone()));
                    }
                    if dead.load(Ordering::SeqCst) {
                        return Err(SignError::Terminal("socket is disconnected".into()));
                    }
                    let msg_due =
                        rotation_threshold > 0 && st.messages_since_rotation >= rotation_threshold;
                    let time_due = !rotation_interval.is_zero()
                        && st.last_rotated_at.elapsed() >= rotation_interval;
                    (Arc::clone(&st.session_nonce), msg_due || time_due)
                };
                if still_proactive {
                    nonce = rotate_peer_session(
                        &peer,
                        &expected_server_key,
                        rotate_timeout,
                        &last_inbound,
                        &rotation_state,
                        &rotation_count,
                        on_rotated.as_ref(),
                        on_terminal_failure.as_ref(),
                    )
                    .await
                    .map_err(SignError::Terminal)?;
                } else {
                    nonce = latest_nonce;
                }
            }

            match peer.create_general_message(&nonce, payload).await {
                Ok(signed) => {
                    let mut st = rotation_state.lock();
                    if Arc::ptr_eq(&st.session_nonce, &nonce) {
                        st.messages_since_rotation = st.messages_since_rotation.saturating_add(1);
                    }
                    Ok(signed)
                }
                Err(err) => {
                    // Slow reactive path: only inspect session liveness / rotate
                    // when signing actually failed because the session vanished
                    // (e.g. idle TTL expiry or out-of-band eviction).
                    let session_missing = allow_reactive_rotation
                        && (matches!(
                            err,
                            AuthError::SessionNotFound(_) | AuthError::NotAuthenticated(_)
                        ) || peer.session_peer_identity_for(&nonce).await.is_none());
                    if !session_missing {
                        return Err(SignError::Fatal(err.to_string()));
                    }

                    let _rot_guard = rotate_lock.lock().await;
                    let latest_nonce = {
                        let st = rotation_state.lock();
                        if let Some(ref reason) = st.failed_reason {
                            return Err(SignError::Terminal(reason.clone()));
                        }
                        if dead.load(Ordering::SeqCst) {
                            return Err(SignError::Terminal("socket is disconnected".into()));
                        }
                        Arc::clone(&st.session_nonce)
                    };
                    let still_missing = Arc::ptr_eq(&latest_nonce, &nonce)
                        || peer
                            .session_peer_identity_for(&latest_nonce)
                            .await
                            .is_none();
                    if still_missing {
                        rotate_peer_session(
                            &peer,
                            &expected_server_key,
                            rotate_timeout,
                            &last_inbound,
                            &rotation_state,
                            &rotation_count,
                            on_rotated.as_ref(),
                            on_terminal_failure.as_ref(),
                        )
                        .await
                        .map_err(SignError::Terminal)?;
                    }
                    Err(SignError::RotatedRetry)
                }
            }
        }) as Pin<Box<dyn Future<Output = Result<AuthMessage, SignError>> + Send>>
    })
}

async fn sign_event_with_retry<F>(
    signer: &Signer,
    mut build_payload: F,
) -> Result<AuthMessage, SignOutcomeError>
where
    F: FnMut() -> Result<Vec<u8>, String>,
{
    let payload = build_payload().map_err(SignOutcomeError::NonTerminal)?;
    match (signer)(payload, true).await {
        Ok(signed) => Ok(signed),
        Err(SignError::RotatedRetry) => {
            let retry_payload = build_payload().map_err(SignOutcomeError::NonTerminal)?;
            (signer)(retry_payload, false)
                .await
                .map_err(|err| match err {
                    SignError::RotatedRetry => {
                        SignOutcomeError::Terminal("session rotation retry exhausted".into())
                    }
                    SignError::Fatal(msg) => SignOutcomeError::NonTerminal(msg),
                    SignError::Terminal(msg) => SignOutcomeError::Terminal(msg),
                })
        }
        Err(SignError::Fatal(msg)) => Err(SignOutcomeError::NonTerminal(msg)),
        Err(SignError::Terminal(msg)) => Err(SignOutcomeError::Terminal(msg)),
    }
}

fn report_client_error(
    on_error: &Option<ClientErrorHandler>,
    message: String,
    context: ClientErrorContext,
) {
    if let Some(handler) = on_error {
        if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| {
            handler(message, context);
        })) {
            let msg = panic_payload_message(payload.as_ref());
            tracing::error!(panic = %msg, "authsocket: client on_error handler panicked");
        }
    }
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload")
}

fn trip_handshake_abort(tx: &watch::Sender<Option<String>>, reason: String) {
    tx.send_if_modified(|slot| {
        if slot.is_none() {
            *slot = Some(reason);
            true
        } else {
            false
        }
    });
}

async fn wait_handshake_abort(rx: &mut watch::Receiver<Option<String>>) -> String {
    loop {
        if let Some(reason) = rx.borrow().clone() {
            return reason;
        }
        if rx.changed().await.is_err() {
            return "handshake aborted".into();
        }
    }
}

fn invoke_disconnect_callback(cb: &DisconnectHandler, on_error: &Option<ClientErrorHandler>) {
    if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| cb())) {
        let msg = panic_payload_message(payload.as_ref()).to_string();
        tracing::error!(panic = %msg, "authsocket: client on_disconnect handler panicked");
        report_client_error(
            on_error,
            format!("on_disconnect handler panicked: {msg}"),
            ClientErrorContext::new(ClientErrorPhase::Application, Some("disconnect".into())),
        );
    }
}

fn fire_disconnect_once(state: &SharedDisconnectState, on_error: &Option<ClientErrorHandler>) {
    let callbacks = {
        let mut guard = state.lock();
        if guard.fired {
            return;
        }
        guard.fired = true;
        std::mem::take(&mut guard.handlers)
    };
    for cb in callbacks {
        invoke_disconnect_callback(&cb, on_error);
    }
}

/// Maximum number of concurrent certificate provider tasks retained on a client
/// (P1-6). Combined with single-flight deduplication this prevents unbounded
/// provider task growth across session rotations or repeated requests.
const MAX_PROVIDER_TASKS: usize = 4;

/// Maximum pending room-join records tracked for `joinFailed` cleanup (P2-9).
const MAX_PENDING_ROOM_JOINS: usize = 64;

/// Cooldown between `Event::Error`-triggered keepalive wakeups so transport
/// error bursts cannot spam signed `authenticated` probes (P2-7).
const ERROR_PROBE_COOLDOWN_MS: u64 = 1_000;

/// Atomic room membership state shared between `join_room`, `leave_room`,
/// keepalive probes, and the inbound `joinedRoom`/`joinFailed` dispatcher.
///
/// Keeping `joined` and `pending_joins` under one mutex with per-attempt
/// generation counters eliminates the `join_room` vs `joinFailed` TOCTOU race
/// (`R3-P1-2`) and ensures attributed `joinFailed` events clean both structures
/// atomically without extra allocations (`R3-P1-1`).
#[derive(Default)]
struct RoomMembershipState {
    /// Rooms currently believed joined, mapped to the join-attempt generation
    /// that inserted them. Optimistically inserted before `emit("joinRoom")`
    /// awaits; removed on emit error (matching generation only), `joinFailed`,
    /// or `leave_room`.
    joined: HashMap<String, u64>,
    /// Bounded FIFO queue of in-flight `(generation, room_id)` join requests
    /// (used for attributed cleanup and legacy room-less `joinFailed` fallback).
    pending_joins: VecDeque<(u64, String)>,
    next_gen: u64,
}

impl RoomMembershipState {
    /// Optimistically record `room_id` before emitting `joinRoom`. Returns
    /// `None` if `room_id` is already present (idempotent no-op), or
    /// `Some(gen)` identifying this join attempt for rollback if `emit` fails.
    fn begin_join(&mut self, room_id: &str) -> Option<u64> {
        if self.joined.contains_key(room_id) {
            return None;
        }
        self.next_gen = self.next_gen.wrapping_add(1);
        let gen = self.next_gen;
        self.joined.insert(room_id.to_string(), gen);
        if self.pending_joins.len() >= MAX_PENDING_ROOM_JOINS {
            self.pending_joins.pop_front();
        }
        self.pending_joins.push_back((gen, room_id.to_string()));
        Some(gen)
    }

    /// Roll back a failed `emit("joinRoom")` call without clobbering a newer
    /// concurrent `join_room` for the same `room_id`.
    fn rollback_join(&mut self, gen: u64, room_id: &str) {
        if let Some(pos) = self.pending_joins.iter().rposition(|(g, _)| *g == gen) {
            self.pending_joins.remove(pos);
        }
        if self.joined.get(room_id) == Some(&gen) {
            self.joined.remove(room_id);
            maybe_shrink_map(&mut self.joined);
        }
    }

    /// Server confirmed `joinedRoom` — drop its in-flight tracking entry.
    fn on_joined_room(&mut self, confirmed: &str) {
        if let Some(pos) = self.pending_joins.iter().position(|(_, r)| r == confirmed) {
            self.pending_joins.remove(pos);
        }
    }

    /// Server rejected a join (`joinFailed`) — evict from both `pending_joins`
    /// and `joined` so keepalive never re-asserts a refused room (`R3-P1-1`,
    /// `R3-P1-2`). Falls back to FIFO `pending_joins.pop_front()` only when a
    /// legacy server omits `roomId`.
    fn on_join_failed(&mut self, room_id: Option<&str>) {
        if let Some(rejected) = room_id {
            if let Some(pos) = self.pending_joins.iter().position(|(_, r)| r == rejected) {
                self.pending_joins.remove(pos);
            }
            if self.joined.remove(rejected).is_some() {
                maybe_shrink_map(&mut self.joined);
            } else if !rejected.is_empty() {
                // Server truncates oversized untrusted room IDs (> MAX_ROOM_ID_BYTES)
                // before echoing `roomId`; evict a matching oversized pending entry.
                if let Some(pos) = self
                    .pending_joins
                    .iter()
                    .position(|(_, r)| r.len() > MAX_ROOM_ID_BYTES && r.starts_with(rejected))
                {
                    if let Some((_, full_room)) = self.pending_joins.remove(pos) {
                        if self.joined.remove(&full_room).is_some() {
                            maybe_shrink_map(&mut self.joined);
                        }
                    }
                }
            }
        } else if let Some((_gen, rejected)) = self.pending_joins.pop_front() {
            if self.joined.remove(&rejected).is_some() {
                maybe_shrink_map(&mut self.joined);
            }
        }
    }

    /// Remove `room_id` unconditionally on local `leave_room`.
    fn leave_room(&mut self, room_id: &str) {
        if self.joined.remove(room_id).is_some() {
            maybe_shrink_map(&mut self.joined);
        }
        self.pending_joins.retain(|(_, r)| r != room_id);
    }

    /// Snapshot current room IDs for keepalive re-assertion.
    fn snapshot_joined(&self) -> Vec<String> {
        self.joined.keys().cloned().collect()
    }

    /// Clear all room state and release backing capacity on teardown.
    fn clear(&mut self) {
        self.joined = HashMap::new();
        self.pending_joins = VecDeque::new();
    }
}

/// Unified, idempotent teardown controller shared by `ConnectAbortGuard`,
/// `AuthSocketClient::disconnect`, `AuthSocketClient::drop`, the read-deadline
/// watchdog, keepalive, dispatcher, and socket close handlers (M-1, M-7).
///
/// Background tasks hold only `Weak<ClientTeardown>` so teardown never forms
/// an ownership cycle. Calling [`Self::terminate`] deregisters SDK `Peer`
/// listeners, drops the `Signer` (releasing `Arc<Peer<W>>` immediately even if
/// the caller still retains `AuthSocketClient`), closes the transport handshake
/// gate (aborting the bridge task), aborts all tracked tasks and certificate
/// provider tasks, frees map backing capacity, fires `on_disconnect` once, and
/// closes the underlying Socket.IO client.
struct ClientTeardown {
    client: SocketClient,
    connected: Arc<AtomicBool>,
    dead: Arc<AtomicBool>,
    transport_error: Arc<Notify>,
    handshake_gate: Arc<HandshakeGate>,
    handlers: HandlerMap,
    fallback: Arc<SyncMutex<Option<FallbackHandler>>>,
    disconnect_state: SharedDisconnectState,
    room_state: Arc<SyncMutex<RoomMembershipState>>,
    signer: SyncMutex<Option<Signer>>,
    peer_cleanup: SyncMutex<Option<Box<dyn FnOnce() + Send + Sync>>>,
    tasks: SyncMutex<Vec<JoinHandle<()>>>,
    provider_tasks: SyncMutex<Vec<tokio::task::AbortHandle>>,
    on_error: Option<ClientErrorHandler>,
    terminated: AtomicBool,
}

impl ClientTeardown {
    fn set_peer_cleanup(&self, cleanup: Box<dyn FnOnce() + Send + Sync>) {
        *self.peer_cleanup.lock() = Some(cleanup);
    }

    fn set_signer(&self, signer: Signer) {
        *self.signer.lock() = Some(signer);
    }

    fn current_signer(&self) -> Option<Signer> {
        self.signer.lock().clone()
    }

    fn push_task(&self, handle: JoinHandle<()>) {
        let mut tasks = self.tasks.lock();
        if self.terminated.load(Ordering::Acquire) {
            handle.abort();
            return;
        }
        tasks.push(handle);
    }

    fn push_provider_task(&self, handle: tokio::task::AbortHandle) -> bool {
        let mut tasks = self.provider_tasks.lock();
        tasks.retain(|h| !h.is_finished());
        if self.terminated.load(Ordering::Acquire)
            || self.dead.load(Ordering::SeqCst)
            || tasks.len() >= MAX_PROVIDER_TASKS
        {
            handle.abort();
            return false;
        }
        tasks.push(handle);
        true
    }

    fn terminate(&self, spawn_socket_disconnect: bool) {
        let first = !self.terminated.swap(true, Ordering::AcqRel);
        self.dead.store(true, Ordering::SeqCst);
        self.connected.store(false, Ordering::SeqCst);
        self.transport_error.notify_waiters();
        self.handshake_gate.close();

        // Extract before running so Edition 2021 temporary lifetime rules do
        // not keep `self.peer_cleanup` locked across `cleanup()` (P1-8).
        let cleanup = self.peer_cleanup.lock().take();
        if let Some(cleanup) = cleanup {
            cleanup();
        }
        let _dropped_signer = self.signer.lock().take();

        {
            let mut provider_tasks = self.provider_tasks.lock();
            for handle in provider_tasks.drain(..) {
                handle.abort();
            }
        }

        if first && spawn_socket_disconnect {
            let client = self.client.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = client.disconnect().await;
                });
            }
        }

        *self.handlers.lock() = HashMap::new();
        *self.fallback.lock() = None;
        self.room_state.lock().clear();

        fire_disconnect_once(&self.disconnect_state, &self.on_error);
        self.disconnect_state.lock().handlers = Vec::new();

        {
            let mut tasks = self.tasks.lock();
            for task in tasks.drain(..) {
                task.abort();
            }
        }
    }
}

/// Drop guard inside `connect_inner` ensuring that any early error return OR
/// caller-initiated future cancellation aborts every spawned task, deregisters
/// SDK callbacks, stops the transport gate task, and tears down the Socket.IO
/// connection cleanly.
struct ConnectAbortGuard {
    armed: bool,
    teardown: Arc<ClientTeardown>,
}

impl ConnectAbortGuard {
    fn new(teardown: Arc<ClientTeardown>) -> Self {
        Self {
            armed: true,
            teardown,
        }
    }

    fn push_task(&self, handle: JoinHandle<()>) {
        self.teardown.push_task(handle);
    }

    fn disarm(mut self) {
        self.armed = false;
    }

    async fn abort_now(mut self) {
        self.armed = false;
        self.teardown.terminate(false);
        let _ = self.teardown.client.disconnect().await;
    }
}

impl Drop for ConnectAbortGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.teardown.terminate(true);
    }
}

// ---------------------------------------------------------------------------
// SocketIOTransport
// ---------------------------------------------------------------------------

/// Fallback grace window for raw `Peer::new(..., SocketIOTransport::new(...))`
/// callers that do not call [`SocketIOTransport::notify_handshake_completed`].
///
/// In `bsv-sdk`, `Peer`'s background receive task routes `InitialResponse` to
/// `get_authenticated_session` over a oneshot and immediately spawns
/// `process_certificate_response` for any following `CertificateResponse` frame.
/// Under CPU contention (especially debug builds), `process_certificate_response`
/// can inspect `session.is_authenticated` before `complete_handshake` finishes
/// verifying the `InitialResponse` signature, dropping the certificate response
/// with `AuthError::NotAuthenticated`. Holding `CertificateResponse` frames for
/// that exact `your_nonce` until either [`SocketIOTransport::notify_handshake_completed`]
/// fires (0 ms delay for `AuthSocketClient`), an outbound post-handshake frame is
/// sent, or this grace window elapses closes the race cleanly.
const INITIAL_RESPONSE_VERIFY_GRACE: Duration = Duration::from_millis(250);

/// Upper bound on certificate frames buffered while awaiting handshake completion.
const MAX_DEFERRED_CERT_FRAMES: usize = 64;

/// Maximum tracked pending/completed nonces in [`HandshakeGate`] (FIFO eviction,
/// P1-10: never bulk-clears legitimate entries).
const HANDSHAKE_GATE_CAPACITY: usize = 256;

#[derive(Default)]
struct HandshakeGateState {
    closed: bool,
    pending: HashMap<String, tokio::time::Instant>,
    pending_order: VecDeque<String>,
    completed: HashSet<String>,
    completed_order: VecDeque<String>,
    bridge_task: Option<tokio::task::AbortHandle>,
}

#[derive(Default)]
struct HandshakeGate {
    state: SyncMutex<HandshakeGateState>,
    notify: Notify,
}

impl HandshakeGate {
    fn set_bridge_task(&self, handle: tokio::task::AbortHandle) {
        let mut state = self.state.lock();
        if state.closed {
            handle.abort();
            return;
        }
        if let Some(prev) = state.bridge_task.replace(handle) {
            prev.abort();
        }
    }

    fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        state.pending = HashMap::new();
        state.pending_order = VecDeque::new();
        state.completed = HashSet::new();
        state.completed_order = VecDeque::new();
        let bridge = state.bridge_task.take();
        drop(state);
        if let Some(handle) = bridge {
            handle.abort();
        }
        self.notify.notify_waiters();
    }

    fn is_closed(&self) -> bool {
        self.state.lock().closed
    }

    fn mark_initial_response(&self, your_nonce: &str) {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        if state.closed || state.completed.contains(your_nonce) {
            return;
        }
        let now = tokio::time::Instant::now();
        if state.pending.len() >= HANDSHAKE_GATE_CAPACITY && !state.pending.contains_key(your_nonce)
        {
            state.pending.retain(|_, deadline| *deadline > now);
            let live = &state.pending;
            state.pending_order.retain(|k| live.contains_key(k));
            while state.pending.len() >= HANDSHAKE_GATE_CAPACITY {
                if let Some(oldest) = state.pending_order.pop_front() {
                    state.pending.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        let is_new = state
            .pending
            .insert(your_nonce.to_string(), now + INITIAL_RESPONSE_VERIFY_GRACE)
            .is_none();
        if is_new {
            state.pending_order.push_back(your_nonce.to_string());
        }
    }

    fn mark_completed(&self, session_nonce: &str) {
        let mut state = self.state.lock();
        state.pending.remove(session_nonce);
        if !state.completed.contains(session_nonce) {
            while state.completed.len() >= HANDSHAKE_GATE_CAPACITY {
                if let Some(oldest) = state.completed_order.pop_front() {
                    state.completed.remove(&oldest);
                } else {
                    break;
                }
            }
            state.completed.insert(session_nonce.to_string());
            state.completed_order.push_back(session_nonce.to_string());
        }
        drop(state);
        self.notify.notify_waiters();
    }

    fn mark_all_completed(&self) {
        let mut state = self.state.lock();
        if state.pending.is_empty() {
            return;
        }
        state.pending.clear();
        state.pending_order.clear();
        drop(state);
        self.notify.notify_waiters();
    }

    fn is_pending(&self, your_nonce: &str) -> bool {
        let mut state = self.state.lock();
        let now = tokio::time::Instant::now();
        match state.pending.get(your_nonce).copied() {
            Some(deadline) if deadline > now => true,
            Some(_) => {
                state.pending.remove(your_nonce);
                false
            }
            None => false,
        }
    }

    fn expire_and_next_deadline(
        &self,
        deferred: &[(String, Box<AuthMessage>)],
    ) -> Option<tokio::time::Instant> {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let now = tokio::time::Instant::now();
        state.pending.retain(|_, deadline| *deadline > now);
        let live = &state.pending;
        state.pending_order.retain(|k| live.contains_key(k));
        deferred
            .iter()
            .filter_map(|(nonce, _)| state.pending.get(nonce).copied())
            .min()
    }
}

enum IncomingAuthRx {
    Unboxed(mpsc::Receiver<AuthMessage>),
    Boxed(mpsc::Receiver<Box<AuthMessage>>),
}

impl IncomingAuthRx {
    async fn recv(&mut self) -> Option<Box<AuthMessage>> {
        match self {
            Self::Unboxed(rx) => rx.recv().await.map(Box::new),
            Self::Boxed(rx) => rx.recv().await,
        }
    }
}

/// Socket.IO transport adapter implementing the SDK's `Transport` trait.
pub struct SocketIOTransport {
    client: SocketClient,
    incoming_rx: SyncMutex<Option<IncomingAuthRx>>,
    handshake_gate: Arc<HandshakeGate>,
}

impl SocketIOTransport {
    /// Create a new `SocketIOTransport` from an already-connected client and
    /// the receive end of the `on("authMessage")` channel.
    #[must_use]
    pub fn new(client: SocketClient, incoming_rx: mpsc::Receiver<AuthMessage>) -> Self {
        Self {
            client,
            incoming_rx: SyncMutex::new(Some(IncomingAuthRx::Unboxed(incoming_rx))),
            handshake_gate: Arc::new(HandshakeGate::default()),
        }
    }

    /// Create a `SocketIOTransport` backed by a boxed `AuthMessage` channel so
    /// idle bounded channel slots hold 8-byte pointers instead of inline
    /// `AuthMessage` structs (M-5).
    #[must_use]
    pub(crate) fn new_boxed(
        client: SocketClient,
        incoming_rx: mpsc::Receiver<Box<AuthMessage>>,
    ) -> Self {
        Self {
            client,
            incoming_rx: SyncMutex::new(Some(IncomingAuthRx::Boxed(incoming_rx))),
            handshake_gate: Arc::new(HandshakeGate::default()),
        }
    }

    /// Notify this transport that the BRC-103 `InitialResponse` for
    /// `session_nonce` has completed verification and promoted the session to
    /// authenticated, immediately releasing any deferred certificate frames.
    pub fn notify_handshake_completed(&self, session_nonce: &str) {
        self.handshake_gate.mark_completed(session_nonce);
    }

    fn handshake_gate(&self) -> Arc<HandshakeGate> {
        self.handshake_gate.clone()
    }
}

#[async_trait]
impl Transport for SocketIOTransport {
    /// Serialize `message` as JSON and emit it on the `authMessage` event.
    async fn send(&self, message: AuthMessage) -> Result<(), AuthError> {
        if message.message_type != MessageType::InitialRequest {
            self.handshake_gate.mark_all_completed();
        }
        let payload = auth_message_payload(&message)
            .map_err(|e| AuthError::SerializationError(e.to_string()))?;
        self.client
            .emit(AUTH_MESSAGE_EVENT, payload)
            .await
            .map_err(|e| AuthError::TransportError(e.to_string()))
    }

    /// Return the `mpsc::Receiver` for incoming `AuthMessage` events.
    ///
    /// If called more than once on the same transport, logs an error and
    /// returns an already-closed receiver rather than panicking (P1-11).
    fn subscribe(&self) -> mpsc::Receiver<AuthMessage> {
        let Some(mut incoming_rx) = self.incoming_rx.lock().take() else {
            tracing::error!(
                "authsocket: SocketIOTransport::subscribe() called more than once; returning closed receiver"
            );
            let (_tx, rx) = mpsc::channel(1);
            return rx;
        };
        let (peer_tx, peer_rx) = mpsc::channel(MAX_PENDING_AUTH_MESSAGES);
        let gate = self.handshake_gate.clone();
        let bridge_handle = tokio::spawn(async move {
            let mut deferred: Vec<(String, Box<AuthMessage>)> = Vec::new();
            let mut incoming_open = true;
            loop {
                // Register `notified` BEFORE checking `gate` state so a
                // concurrent `notify_waiters()` can never be lost between the
                // check and `tokio::select!` (P1-10).
                let notified = gate.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                if gate.is_closed() {
                    break;
                }

                let next_deadline = gate.expire_and_next_deadline(&deferred);
                if !deferred.is_empty() {
                    let mut remaining = Vec::with_capacity(deferred.len());
                    for (nonce, msg) in deferred.drain(..) {
                        if gate.is_pending(&nonce) {
                            remaining.push((nonce, msg));
                        } else if peer_tx.send(*msg).await.is_err() {
                            return;
                        }
                    }
                    deferred = remaining;
                }
                if !incoming_open && deferred.is_empty() {
                    break;
                }
                let wait_deadline = if deferred.is_empty() {
                    None
                } else {
                    next_deadline
                };
                tokio::select! {
                    biased;
                    _ = peer_tx.closed() => break,
                    _ = &mut notified => {
                        if gate.is_closed() {
                            break;
                        }
                    }
                    _ = async {
                        let d = wait_deadline.expect("guarded");
                        tokio::time::sleep_until(d).await;
                    }, if wait_deadline.is_some() => {}
                    incoming = incoming_rx.recv(), if incoming_open => {
                        match incoming {
                            Some(msg) => {
                                if msg.message_type == MessageType::InitialResponse {
                                    if let Some(ref nonce) = msg.your_nonce {
                                        gate.mark_initial_response(nonce);
                                    }
                                    if peer_tx.send(*msg).await.is_err() {
                                        break;
                                    }
                                } else if matches!(
                                    msg.message_type,
                                    MessageType::CertificateResponse | MessageType::CertificateRequest
                                ) {
                                    if let Some(nonce) = msg.your_nonce.clone().filter(|n| gate.is_pending(n)) {
                                        if deferred.len() < MAX_DEFERRED_CERT_FRAMES {
                                            deferred.push((nonce, msg));
                                            continue;
                                        }
                                    }
                                    if peer_tx.send(*msg).await.is_err() {
                                        break;
                                    }
                                } else if peer_tx.send(*msg).await.is_err() {
                                    break;
                                }
                            }
                            None => incoming_open = false,
                        }
                    }
                }
            }
        });
        self.handshake_gate
            .set_bridge_task(bridge_handle.abort_handle());
        peer_rx
    }
}

/// Extract an `AuthMessage` from a borrowed rust_socketio `Payload` (first Text
/// value).
#[must_use]
pub fn parse_auth_message_from_payload(payload: &Payload) -> Option<AuthMessage> {
    match payload {
        Payload::Text(values) => {
            let first = values.first()?;
            serde_json::from_value::<AuthMessage>(first.clone()).ok()
        }
        #[allow(deprecated)]
        Payload::String(raw) => serde_json::from_str::<AuthMessage>(raw).ok(),
        _ => None,
    }
}

/// Zero-clone extraction of an `AuthMessage` from an owned rust_socketio
/// `Payload`.
fn parse_auth_message_from_payload_owned(payload: Payload) -> Option<AuthMessage> {
    match payload {
        Payload::Text(values) => {
            let first = values.into_iter().next()?;
            serde_json::from_value::<AuthMessage>(first).ok()
        }
        #[allow(deprecated)]
        Payload::String(raw) => serde_json::from_str::<AuthMessage>(&raw).ok(),
        _ => None,
    }
}

/// Monotonic milliseconds since an arbitrary fixed epoch, for read-deadline math.
fn now_ms() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// The `authMessage` payload for one signed frame: the `AuthMessage`
/// serialized straight to JSON text, which `rust_socketio` puts into the
/// Socket.IO packet verbatim (`Payload::String`).
#[allow(deprecated)]
fn auth_message_payload(message: &AuthMessage) -> Result<Payload, serde_json::Error> {
    serde_json::to_string(message).map(Payload::String)
}

/// Serialize a signed `AuthMessage` and emit it as `authMessage`.
async fn emit_auth_message(client: &SocketClient, message: &AuthMessage) -> Result<(), String> {
    let payload = auth_message_payload(message).map_err(|e| e.to_string())?;
    client
        .emit(AUTH_MESSAGE_EVENT, payload)
        .await
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// AuthSocketClient
// ---------------------------------------------------------------------------

/// BRC-103 mutually-authenticated Socket.IO client.
///
/// Every application event, both directions, is a signed BRC-103 general
/// message carried on the single `authMessage` Socket.IO event. Verified
/// inbound events are dispatched to [`AuthSocketClient::on`] /
/// [`AuthSocketClient::on_verified`] / [`AuthSocketClient::once`] handlers
/// (exact event-name match, supporting multiple handlers per event) or the
/// [`AuthSocketClient::set_fallback`] handler.
///
/// Dropping an `AuthSocketClient` aborts its background tasks and closes the
/// underlying Socket.IO connection cleanly.
pub struct AuthSocketClient {
    /// Socket.IO client handle. `Client` is `Clone` (an `Arc` over the
    /// connection) and every emit takes `&self` — concurrent emits are safe.
    client: SocketClient,
    /// Unified teardown controller owning the signer (`Arc<Peer>`), listener
    /// cleanup, background tasks, and tracked certificate-provider tasks.
    teardown: Arc<ClientTeardown>,
    /// Exact-match handlers: event name → ordered list of callbacks.
    handlers: HandlerMap,
    next_handler_id: AtomicU64,
    /// Fallback for events without an exact-match handler.
    fallback: Arc<SyncMutex<Option<FallbackHandler>>>,
    /// Disconnect listeners and fired latch protected atomically (P2-7).
    disconnect_state: SharedDisconnectState,
    /// Atomic joined-room & pending-join tracking (idempotency on `join_room`,
    /// keepalive re-assertion, and race-free `joinFailed` eviction — R3-P1-1/2).
    room_state: Arc<SyncMutex<RoomMembershipState>>,
    /// True once authenticated AND the socket is live.
    connected: Arc<AtomicBool>,
    /// DEATH LATCH — set (never cleared) the moment any component declares the
    /// socket dead.
    dead: Arc<AtomicBool>,
    /// Monotonic millis of the last verified inbound frame.
    last_inbound_ms: Arc<AtomicU64>,
    /// Maximum encoded/decoded application payload size in bytes.
    max_event_payload_bytes: usize,
    on_error: Option<ClientErrorHandler>,
    /// The server's verified BRC-103 identity key pinned from the handshake.
    server_identity_key: String,
    /// Number of BRC-103 session rotations completed after the initial handshake.
    session_rotation_count: Arc<AtomicU64>,
}

impl Drop for AuthSocketClient {
    fn drop(&mut self) {
        self.teardown.terminate(true);
    }
}

impl AuthSocketClient {
    /// Connect to an authsocket server and complete the BRC-103 mutual
    /// authentication handshake before returning.
    pub async fn connect<W>(url: &str, identity_key: &str, wallet: W) -> Result<Self, ClientError>
    where
        W: WalletInterface + Send + Sync + 'static,
    {
        Self::connect_with_options(
            url,
            identity_key,
            wallet,
            AuthSocketClientOptions::default(),
        )
        .await
    }

    /// Connect with explicit connection-time settings.
    pub async fn connect_with_options<W>(
        url: &str,
        identity_key: &str,
        wallet: W,
        options: AuthSocketClientOptions,
    ) -> Result<Self, ClientError>
    where
        W: WalletInterface + Send + Sync + 'static,
    {
        Self::connect_inner(url, identity_key, wallet, None, options).await
    }

    /// Connect and answer certificate requests with `certificates` before the
    /// first signed `authenticated` event is sent.
    pub async fn connect_with_certificates<W>(
        url: &str,
        identity_key: &str,
        wallet: W,
        certificates: Vec<VerifiableCertificate>,
    ) -> Result<Self, ClientError>
    where
        W: WalletInterface + Send + Sync + 'static,
    {
        Self::connect_with_certificates_and_options(
            url,
            identity_key,
            wallet,
            certificates,
            AuthSocketClientOptions::default(),
        )
        .await
    }

    /// Connect with a fixed certificate batch and explicit connection-time
    /// settings.
    pub async fn connect_with_certificates_and_options<W>(
        url: &str,
        identity_key: &str,
        wallet: W,
        certificates: Vec<VerifiableCertificate>,
        options: AuthSocketClientOptions,
    ) -> Result<Self, ClientError>
    where
        W: WalletInterface + Send + Sync + 'static,
    {
        let certificates = Arc::new(certificates);
        let provider: CertificateProvider = Arc::new(move |_, _| {
            let certificates = certificates.clone();
            Box::pin(async move { Ok((*certificates).clone()) })
        });
        Self::connect_inner(url, identity_key, wallet, Some(provider), options).await
    }

    /// Connect with an async certificate provider.
    pub async fn connect_with_certificate_provider<W>(
        url: &str,
        identity_key: &str,
        wallet: W,
        provider: CertificateProvider,
    ) -> Result<Self, ClientError>
    where
        W: WalletInterface + Send + Sync + 'static,
    {
        Self::connect_with_certificate_provider_and_options(
            url,
            identity_key,
            wallet,
            provider,
            AuthSocketClientOptions::default(),
        )
        .await
    }

    /// Connect with an async certificate provider and explicit
    /// connection-time settings.
    pub async fn connect_with_certificate_provider_and_options<W>(
        url: &str,
        identity_key: &str,
        wallet: W,
        provider: CertificateProvider,
        options: AuthSocketClientOptions,
    ) -> Result<Self, ClientError>
    where
        W: WalletInterface + Send + Sync + 'static,
    {
        Self::connect_inner(url, identity_key, wallet, Some(provider), options).await
    }

    async fn connect_inner<W>(
        url: &str,
        identity_key: &str,
        wallet: W,
        certificate_provider: Option<CertificateProvider>,
        options: AuthSocketClientOptions,
    ) -> Result<Self, ClientError>
    where
        W: WalletInterface + Send + Sync + 'static,
    {
        let normalized_url = validate_socket_url(url, options.allow_insecure_transport)?;
        if let Some(expected) = options.expected_server_identity_key.as_deref() {
            if !is_valid_identity_key(expected) {
                return Err(ClientError::Handshake(
                    "expected_server_identity_key is not a valid 66-hex compressed public key"
                        .into(),
                ));
            }
        }

        let certificate_provider_configured = certificate_provider.is_some();
        let handlers: HandlerMap = Arc::new(SyncMutex::new(HashMap::new()));
        let fallback: Arc<SyncMutex<Option<FallbackHandler>>> = Arc::new(SyncMutex::new(None));
        let disconnect_state: SharedDisconnectState =
            Arc::new(SyncMutex::new(DisconnectState::default()));
        let room_state: Arc<SyncMutex<RoomMembershipState>> =
            Arc::new(SyncMutex::new(RoomMembershipState::default()));
        let connected = Arc::new(AtomicBool::new(false));
        let dead = Arc::new(AtomicBool::new(false));
        let last_inbound_ms = Arc::new(AtomicU64::new(now_ms()));
        let last_error_probe_ms = Arc::new(AtomicU64::new(0));
        let initial_handshake_complete = Arc::new(AtomicBool::new(false));
        let certificate_requested = Arc::new(AtomicBool::new(false));
        let pinned_server_key: Arc<parking_lot::RwLock<Option<String>>> =
            Arc::new(parking_lot::RwLock::new(None));
        let session_rotation_count = Arc::new(AtomicU64::new(0));
        let teardown_slot: Arc<SyncMutex<Option<Weak<ClientTeardown>>>> =
            Arc::new(SyncMutex::new(None));

        // Incoming BRC-103 authMessage events → SocketIOTransport → Peer.
        // Boxed so idle bounded channel slots hold 8-byte pointers (M-5).
        let (auth_msg_tx, auth_msg_rx) =
            mpsc::channel::<Box<AuthMessage>>(MAX_PENDING_AUTH_MESSAGES);
        // authenticationSuccess oneshot (fired by the dispatcher).
        let (auth_success_tx, auth_success_rx) = oneshot::channel::<Result<(), String>>();
        let auth_success_shared: AuthSuccessSender =
            Arc::new(SyncMutex::new(Some(auth_success_tx)));
        // Handshake fast-fail abort channel (P1-4): tripped on early socket
        // close, malformed auth frame, authenticationFailed, or fatal peer
        // certificate error so handshake awaits fail immediately instead of
        // hanging for 30s.
        let (handshake_abort_tx, mut handshake_abort_rx) = watch::channel::<Option<String>>(None);

        let transport_error: Arc<Notify> = Arc::new(Notify::new());
        let last_error_probe_cb = last_error_probe_ms.clone();

        let conn_clone = connected.clone();
        let conn_close_clone = connected.clone();
        let dead_close_clone = dead.clone();
        let auth_failure_close = auth_success_shared.clone();
        let transport_error_cb = transport_error.clone();
        let transport_error_close = transport_error.clone();
        let disconnect_state_close = disconnect_state.clone();
        let handshake_abort_close = handshake_abort_tx.clone();
        let teardown_slot_close = teardown_slot.clone();
        let on_error_close = options.on_error.clone();
        let on_error_auth = options.on_error.clone();
        let on_error_transport = options.on_error.clone();

        // Socket.IO connect-ack gate.
        let (connect_ready_tx, mut connect_ready_rx) = mpsc::channel::<()>(1);
        let connect_ready_tx_cb = connect_ready_tx.clone();

        let auth_msg_tx_clone = auth_msg_tx.clone();
        let certificate_requested_for_auth = certificate_requested.clone();
        let pinned_key_for_auth = pinned_server_key.clone();
        let conn_for_auth = connected.clone();
        let dead_for_auth = dead.clone();
        let auth_failure_auth = auth_success_shared.clone();
        let transport_error_auth = transport_error.clone();
        let disconnect_state_auth = disconnect_state.clone();
        let handshake_abort_auth = handshake_abort_tx.clone();
        let teardown_slot_auth = teardown_slot.clone();

        let client = ClientBuilder::new(&normalized_url)
            .on(AUTH_MESSAGE_EVENT, move |payload, socket| {
                let tx = auth_msg_tx_clone.clone();
                let certificate_requested = certificate_requested_for_auth.clone();
                let pinned_key = pinned_key_for_auth.clone();
                let conn = conn_for_auth.clone();
                let dead = dead_for_auth.clone();
                let auth_failure = auth_failure_auth.clone();
                let transport_error = transport_error_auth.clone();
                let disconnect_state = disconnect_state_auth.clone();
                let handshake_abort = handshake_abort_auth.clone();
                let teardown_slot = teardown_slot_auth.clone();
                let on_error = on_error_auth.clone();
                async move {
                    let Some(msg) = parse_auth_message_from_payload_owned(payload) else {
                        let reason = "received unparseable authMessage payload".to_string();
                        report_client_error(
                            &on_error,
                            reason.clone(),
                            ClientErrorContext::new(
                                ClientErrorPhase::Authentication,
                                Some(AUTH_MESSAGE_EVENT.into()),
                            ),
                        );
                        // Fail closed (P1-2): malformed authMessage indicates a
                        // broken or malicious peer; do not silently ignore.
                        dead.store(true, Ordering::SeqCst);
                        conn.store(false, Ordering::SeqCst);
                        transport_error.notify_waiters();
                        if let Some(tx) = auth_failure.lock().take() {
                            let _ = tx.send(Err(reason.clone()));
                        }
                        trip_handshake_abort(&handshake_abort, reason);
                        let td = teardown_slot.lock().as_ref().and_then(Weak::upgrade);
                        if let Some(td) = td {
                            td.terminate(false);
                        } else {
                            fire_disconnect_once(&disconnect_state, &on_error);
                        }
                        let _ = socket.disconnect().await;
                        return;
                    };
                    // Security invariant (P0-1 / PR #5): the client is always
                    // the BRC-103 initiator; never accept an unsolicited server
                    // InitialRequest (prevents secondary-session hijacking and
                    // attacker-controlled identity confusion).
                    if msg.message_type == MessageType::InitialRequest {
                        tracing::warn!(
                            sender = %msg.identity_key,
                            "authsocket client: rejected unsolicited inbound initialRequest"
                        );
                        report_client_error(
                            &on_error,
                            "rejected unsolicited inbound initialRequest from server".into(),
                            ClientErrorContext::new(
                                ClientErrorPhase::Authentication,
                                Some(AUTH_MESSAGE_EVENT.into()),
                            ),
                        );
                        return;
                    }
                    // Drop any frame claiming a foreign identity once the
                    // handshake has pinned the server's verified identity key.
                    if let Some(expected) = pinned_key.read().as_deref() {
                        if msg.identity_key != expected {
                            tracing::warn!(
                                expected = %expected,
                                got = %msg.identity_key,
                                message_type = ?msg.message_type,
                                "authsocket client: dropped authMessage from foreign identity"
                            );
                            report_client_error(
                                &on_error,
                                "dropped authMessage from foreign identity".into(),
                                ClientErrorContext::new(
                                    ClientErrorPhase::Authentication,
                                    Some(AUTH_MESSAGE_EVENT.into()),
                                ),
                            );
                            return;
                        }
                    }
                    if msg
                        .requested_certificates
                        .as_ref()
                        .is_some_and(|requested| {
                            !requested.is_empty() || !requested.certifiers.is_empty()
                        })
                    {
                        certificate_requested.store(true, Ordering::SeqCst);
                    }
                    // P1-9: NEVER stamp `last_inbound_ms` here before
                    // cryptographic signature verification! Liveness is only
                    // refreshed after `get_authenticated_session`, verified
                    // `CertificateResponse`, or verified pinned `General`.
                    //
                    // P1-2: Bounded non-blocking enqueue with a short yield
                    // grace; fail closed on sustained saturation rather than
                    // silently dropping frames or stalling the socket reader.
                    let mut pending = Box::new(msg);
                    let mut retries = 0u8;
                    loop {
                        match tx.try_send(pending) {
                            Ok(()) => break,
                            Err(mpsc::error::TrySendError::Full(returned)) => {
                                if retries >= 4 {
                                    let reason =
                                        "inbound authMessage queue saturated".to_string();
                                    tracing::warn!(
                                        "authsocket client: inbound authMessage queue full — disconnecting fail-closed"
                                    );
                                    report_client_error(
                                        &on_error,
                                        reason.clone(),
                                        ClientErrorContext::new(
                                            ClientErrorPhase::Authentication,
                                            Some(AUTH_MESSAGE_EVENT.into()),
                                        ),
                                    );
                                    dead.store(true, Ordering::SeqCst);
                                    conn.store(false, Ordering::SeqCst);
                                    transport_error.notify_waiters();
                                    if let Some(tx) = auth_failure.lock().take() {
                                        let _ = tx.send(Err(reason.clone()));
                                    }
                                    trip_handshake_abort(&handshake_abort, reason);
                                    let td = teardown_slot.lock().as_ref().and_then(Weak::upgrade);
                                    if let Some(td) = td {
                                        td.terminate(false);
                                    } else {
                                        fire_disconnect_once(&disconnect_state, &on_error);
                                    }
                                    let _ = socket.disconnect().await;
                                    return;
                                }
                                retries += 1;
                                pending = returned;
                                tokio::task::yield_now().await;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    }
                }
                .boxed()
            })
            .on(Event::Connect, move |_payload, _socket| {
                let conn = conn_clone.clone();
                let ready = connect_ready_tx_cb.clone();
                async move {
                    conn.store(true, Ordering::SeqCst);
                    let _ = ready.try_send(());
                }
                .boxed()
            })
            .on(Event::Close, move |_payload, _socket| {
                let conn = conn_close_clone.clone();
                let dead = dead_close_clone.clone();
                let auth_failure = auth_failure_close.clone();
                let transport_error = transport_error_close.clone();
                let disconnect_state = disconnect_state_close.clone();
                let handshake_abort = handshake_abort_close.clone();
                let teardown_slot = teardown_slot_close.clone();
                let on_error = on_error_close.clone();
                async move {
                    dead.store(true, Ordering::SeqCst);
                    conn.store(false, Ordering::SeqCst);
                    transport_error.notify_waiters();
                    if let Some(tx) = auth_failure.lock().take() {
                        let _ = tx.send(Err(
                            "socket closed before authenticationSuccess".to_string(),
                        ));
                    }
                    trip_handshake_abort(
                        &handshake_abort,
                        "socket closed before handshake completed".to_string(),
                    );
                    let td = teardown_slot.lock().as_ref().and_then(Weak::upgrade);
                    if let Some(td) = td {
                        td.terminate(false);
                    } else {
                        fire_disconnect_once(&disconnect_state, &on_error);
                    }
                }
                .boxed()
            })
            .on(Event::Error, move |payload, _socket| {
                let wake = transport_error_cb.clone();
                let last_probe = last_error_probe_cb.clone();
                let on_error = on_error_transport.clone();
                async move {
                    report_client_error(
                        &on_error,
                        format!("transport error: {payload:?}"),
                        ClientErrorContext::new(ClientErrorPhase::Connection, None),
                    );
                    // Debounce error-triggered keepalive probes so rapid
                    // Event::Error bursts do not spam signed probes (P2-7).
                    let now = now_ms();
                    let mut prev = last_probe.load(Ordering::Acquire);
                    loop {
                        if prev != 0 && now.saturating_sub(prev) < ERROR_PROBE_COOLDOWN_MS {
                            break;
                        }
                        match last_probe.compare_exchange_weak(
                            prev,
                            now.max(1),
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => {
                                wake.notify_one();
                                break;
                            }
                            Err(observed) => prev = observed,
                        }
                    }
                }
                .boxed()
            })
            .transport_type(TransportType::Websocket)
            .reconnect(false)
            .connect()
            .await
            .map_err(|e| ClientError::WebSocket(e.to_string()))?;

        let transport = Arc::new(SocketIOTransport::new_boxed(client.clone(), auth_msg_rx));
        let handshake_gate = transport.handshake_gate();
        let teardown = Arc::new(ClientTeardown {
            client: client.clone(),
            connected: connected.clone(),
            dead: dead.clone(),
            transport_error: transport_error.clone(),
            handshake_gate: handshake_gate.clone(),
            handlers: handlers.clone(),
            fallback: fallback.clone(),
            disconnect_state: disconnect_state.clone(),
            room_state: room_state.clone(),
            signer: SyncMutex::new(None),
            peer_cleanup: SyncMutex::new(None),
            tasks: SyncMutex::new(Vec::new()),
            provider_tasks: SyncMutex::new(Vec::new()),
            on_error: options.on_error.clone(),
            terminated: AtomicBool::new(false),
        });
        *teardown_slot.lock() = Some(Arc::downgrade(&teardown));

        // Any failure or future cancellation from here on tears down the socket,
        // deregisters Peer listeners, and aborts every spawned task cleanly.
        let guard = ConnectAbortGuard::new(teardown.clone());

        let session_manager =
            SessionManager::with_config(DEFAULT_SESSION_IDLE_TTL_MS, options.seen_nonce_cap);
        let peer = Arc::new(Peer::with_session_manager(
            wallet,
            transport.clone(),
            session_manager,
        ));

        let expects_server_certificates = options
            .requested_certificates
            .as_ref()
            .is_some_and(|r| !r.is_empty() || !r.certifiers.is_empty());
        if let Some(requested) = options.requested_certificates.clone() {
            peer.set_certificates_to_request(requested);
        }
        let (server_certs_ready_tx, mut server_certs_ready_rx) = mpsc::channel::<()>(1);
        let cert_received_cb_id = if expects_server_certificates
            || options.on_certificates_received.is_some()
        {
            let on_certs = options.on_certificates_received.clone();
            let on_error_cert = options.on_error.clone();
            let ready_tx = server_certs_ready_tx.clone();
            let last_inbound_cert = last_inbound_ms.clone();
            Some(peer.listen_for_certificates_received(Arc::new(move |sender_key, certs| {
                    let on_certs = on_certs.clone();
                    let on_error_cert = on_error_cert.clone();
                    let ready_tx = ready_tx.clone();
                    let last_inbound_cert = last_inbound_cert.clone();
                    Box::pin(async move {
                        // P1-9: Cryptographically verified certificate batch proves
                        // peer liveness.
                        last_inbound_cert.store(now_ms(), Ordering::SeqCst);
                        if let Some(on_certs) = on_certs {
                            if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| {
                                on_certs(sender_key, certs)
                            })) {
                                let msg = panic_payload_message(payload.as_ref()).to_string();
                                tracing::error!(panic = %msg, "authsocket: on_certificates_received handler panicked");
                                report_client_error(
                                    &on_error_cert,
                                    format!("on_certificates_received handler panicked: {msg}"),
                                    ClientErrorContext::new(ClientErrorPhase::Authentication, None),
                                );
                            }
                        }
                        let _ = ready_tx.try_send(());
                        Ok(())
                    })
                })))
        } else {
            None
        };

        // Drain and report the SDK error observer (P1-4: fast-fail handshake if
        // server certificate verification fails while we are awaiting certs).
        let mut peer_errors = peer.on_error().expect("on_error take-once: fresh Peer");
        let on_error_peer = options.on_error.clone();
        let handshake_abort_peer = handshake_abort_tx.clone();
        let handshake_complete_peer = initial_handshake_complete.clone();
        guard.push_task(tokio::spawn(async move {
            while let Some(background) = peer_errors.recv().await {
                let err_text = background.error.to_string();
                tracing::warn!(
                    message_type = ?background.message_type,
                    error = %err_text,
                    "authsocket: background peer dispatch failed"
                );
                report_client_error(
                    &on_error_peer,
                    err_text.clone(),
                    ClientErrorContext::new(ClientErrorPhase::Authentication, None),
                );
                if expects_server_certificates
                    && !handshake_complete_peer.load(Ordering::Acquire)
                    && (background.message_type == Some(MessageType::CertificateResponse)
                        || err_text.to_ascii_lowercase().contains("certificate")
                        || err_text.to_ascii_lowercase().contains("certifier"))
                {
                    trip_handshake_abort(
                        &handshake_abort_peer,
                        format!("server certificate validation failed: {err_text}"),
                    );
                }
            }
        }));

        // Provider mode takes control of the SDK callback before the handshake.
        // Capture ONLY `Weak<Peer>` and `Weak<ClientTeardown>` to break the
        // `Peer -> callback -> Arc<Peer>` reference cycle (M-1), deduplicate
        // concurrent invocations + skip redundant rotation re-provisioning
        // (P1-6), track spawned tasks for abort on disconnect/drop, and bound
        // provider futures with `authentication_success_timeout` (M-7).
        let (certificate_result_tx, mut certificate_result_rx) = mpsc::channel(1);
        let cert_requested_cb_id = if let Some(provider) = certificate_provider.clone() {
            struct InFlightFlagGuard(Arc<AtomicBool>);
            impl Drop for InFlightFlagGuard {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }

            let weak_peer = Arc::downgrade(&peer);
            let weak_teardown = Arc::downgrade(&teardown);
            let requested_flag = certificate_requested.clone();
            let on_error_provider = options.on_error.clone();
            let provider_timeout = options.authentication_success_timeout;
            let in_flight = Arc::new(AtomicBool::new(false));
            let last_provisioned: Arc<SyncMutex<Option<(String, RequestedCertificateSet)>>> =
                Arc::new(SyncMutex::new(None));
            let handshake_complete_provider = initial_handshake_complete.clone();
            Some(peer.listen_for_certificates_requested(Arc::new(move |verifier, requested| {
                requested_flag.store(true, Ordering::SeqCst);
                let Some(td) = weak_teardown.upgrade() else {
                    return;
                };
                if td.dead.load(Ordering::SeqCst) {
                    return;
                }
                // On post-connect session rotations the server re-sends its
                // configured `requested_certificates` in `InitialResponse`, but
                // server certificate authorization is connection-scoped. Skip
                // redundant re-provisioning for the exact same verified peer +
                // requested certificate set (P1-6).
                if handshake_complete_provider.load(Ordering::Acquire) {
                    let already_sent = last_provisioned.lock().as_ref().is_some_and(
                        |(prev_verifier, prev_req)| {
                            prev_verifier == &verifier
                                && prev_req.certifiers == requested.certifiers
                                && prev_req.types == requested.types
                        },
                    );
                    if already_sent {
                        tracing::debug!(
                            verifier = %verifier,
                            "authsocket client: skipping redundant certificate provisioning on session rotation"
                        );
                        return;
                    }
                }
                if in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    tracing::debug!(
                        verifier = %verifier,
                        "authsocket client: certificate provisioning already in flight; skipping duplicate request"
                    );
                    return;
                }
                let in_flight_guard = InFlightFlagGuard(Arc::clone(&in_flight));
                let provider = provider.clone();
                let weak_peer = weak_peer.clone();
                let result_tx = certificate_result_tx.clone();
                let on_error_provider = on_error_provider.clone();
                let last_provisioned_task = Arc::clone(&last_provisioned);
                let requested_for_record = requested.clone();
                let handle = tokio::spawn(async move {
                    let _in_flight_guard = in_flight_guard;
                    // P1-11: Isolate panics both in provider future creation
                    // and while polling the provider future so handshake never
                    // hangs waiting on a panicked task, and bound total
                    // execution time with `provider_timeout` (M-7).
                    let work = async {
                        let provider_result = match std::panic::catch_unwind(AssertUnwindSafe(|| {
                            provider(verifier.clone(), requested)
                        })) {
                            Ok(fut) => match AssertUnwindSafe(fut).catch_unwind().await {
                                Ok(res) => res,
                                Err(payload) => {
                                    let msg = panic_payload_message(payload.as_ref()).to_string();
                                    tracing::error!(panic = %msg, "authsocket: certificate provider future panicked");
                                    report_client_error(
                                        &on_error_provider,
                                        format!("certificate provider panicked: {msg}"),
                                        ClientErrorContext::new(
                                            ClientErrorPhase::Authentication,
                                            None,
                                        ),
                                    );
                                    Err(format!("certificate provider panicked: {msg}"))
                                }
                            },
                            Err(payload) => {
                                let msg = panic_payload_message(payload.as_ref()).to_string();
                                tracing::error!(panic = %msg, "authsocket: certificate provider panicked");
                                report_client_error(
                                    &on_error_provider,
                                    format!("certificate provider panicked: {msg}"),
                                    ClientErrorContext::new(
                                        ClientErrorPhase::Authentication,
                                        None,
                                    ),
                                );
                                Err(format!("certificate provider panicked: {msg}"))
                            }
                        };
                        match provider_result {
                            Ok(certificates) => match weak_peer.upgrade() {
                                Some(peer) => {
                                    let sent = peer
                                        .send_certificate_response(&verifier, certificates)
                                        .await
                                        .map_err(|error| error.to_string());
                                    if sent.is_ok() {
                                        *last_provisioned_task.lock() =
                                            Some((verifier.clone(), requested_for_record));
                                    }
                                    sent
                                }
                                None => Err("peer dropped before certificate response could be sent".into()),
                            },
                            Err(error) => Err(error),
                        }
                    };
                    let result = match tokio::time::timeout(provider_timeout, work).await {
                        Ok(res) => res,
                        Err(_) => {
                            let msg = format!(
                                "certificate provider timed out after {}s",
                                provider_timeout.as_secs_f64()
                            );
                            tracing::warn!("{msg}");
                            report_client_error(
                                &on_error_provider,
                                msg.clone(),
                                ClientErrorContext::new(ClientErrorPhase::Authentication, None),
                            );
                            Err(msg)
                        }
                    };
                    let _ = result_tx.try_send(result);
                });
                let _ = td.push_provider_task(handle.abort_handle());
            })))
        } else {
            None
        };

        // Register listener teardown immediately so even early handshake aborts
        // deregister SDK callbacks cleanly (M-1).
        {
            let weak_peer = Arc::downgrade(&peer);
            teardown.set_peer_cleanup(Box::new(move || {
                if let Some(peer) = weak_peer.upgrade() {
                    if let Some(id) = cert_received_cb_id {
                        peer.stop_listening_for_certificates_received(id);
                    }
                    if let Some(id) = cert_requested_cb_id {
                        peer.stop_listening_for_certificates_requested(id);
                    }
                }
            }));
        }

        let general_msg_rx = peer
            .on_general_message()
            .expect("on_general_message take-once: fresh Peer");

        // Hold the first emit until the namespace connect-ack arrives (P1-4:
        // fail immediately if socket closes before connect-ack).
        tokio::select! {
            biased;
            res = tokio::time::timeout(CONNECT_ACK_TIMEOUT, connect_ready_rx.recv()) => {
                match res {
                    Ok(Some(())) => {}
                    _ => {
                        guard.abort_now().await;
                        return Err(ClientError::WebSocket(
                            "Socket.IO connect-ack not received before timeout".into(),
                        ));
                    }
                }
            }
            reason = wait_handshake_abort(&mut handshake_abort_rx) => {
                guard.abort_now().await;
                return Err(ClientError::WebSocket(reason));
            }
        }

        // Establish the BRC-103 session FIRST and derive the authoritative
        // server identity key & session nonce directly from the verified
        // PeerSession (PR #5 / P0-1 & P0-2, plus P1-4 fast-fail on close and
        // P1-5 timeout against silent tarpits).
        let session = tokio::select! {
            biased;
            res = tokio::time::timeout(
                options.authentication_success_timeout,
                peer.get_authenticated_session(""),
            ) => match res {
                Ok(Ok(session)) => session,
                Ok(Err(e)) => {
                    guard.abort_now().await;
                    let message = if certificate_requested.load(Ordering::SeqCst)
                        && !certificate_provider_configured
                    {
                        format!(
                            "certificate provisioning failed after the server requested certificates: {e}; configure connect_with_certificates or connect_with_certificate_provider"
                        )
                    } else if certificate_requested.load(Ordering::SeqCst) {
                        format!(
                            "certificate provisioning failed after the server requested certificates: {e}"
                        )
                    } else {
                        e.to_string()
                    };
                    return Err(ClientError::Handshake(message));
                }
                Err(_) => {
                    guard.abort_now().await;
                    return Err(ClientError::Handshake(format!(
                        "BRC-103 handshake timed out after {}s",
                        options.authentication_success_timeout.as_secs_f64()
                    )));
                }
            },
            reason = wait_handshake_abort(&mut handshake_abort_rx) => {
                guard.abort_now().await;
                return Err(ClientError::Handshake(reason));
            }
        };

        // P1-9: Verified InitialResponse signature completed — stamp liveness.
        last_inbound_ms.store(now_ms(), Ordering::SeqCst);

        let server_identity_key = session.peer_identity_key.clone();
        let session_nonce = session.session_nonce.clone();
        if !is_valid_identity_key(&server_identity_key) {
            guard.abort_now().await;
            return Err(ClientError::Handshake(
                "handshake completed with an invalid server identity key".into(),
            ));
        }

        // Server identity key pinning (P0-2): verify BEFORE sending any
        // certificates or application events.
        if let Some(expected) = options.expected_server_identity_key.as_deref() {
            if server_identity_key != expected {
                guard.abort_now().await;
                return Err(ClientError::Handshake(format!(
                    "server identity key mismatch: expected {expected}, got {server_identity_key}"
                )));
            }
        }

        // Pin the verified server identity key so foreign frames are dropped.
        *pinned_server_key.write() = Some(server_identity_key.clone());
        // Immediately release any CertificateResponse that arrived right behind
        // InitialResponse now that Peer has promoted the session to authenticated.
        transport.notify_handshake_completed(&session_nonce);

        // If the client requested certificates from the server and the server
        // did not embed them inside InitialResponse, wait for the server's
        // separate CertificateResponse to complete SDK validation before
        // attempting to sign any general message.
        if expects_server_certificates && !session.certificates_validated {
            tokio::select! {
                biased;
                res = tokio::time::timeout(
                    options.authentication_success_timeout,
                    server_certs_ready_rx.recv(),
                ) => match res {
                    Ok(Some(())) => {}
                    Ok(None) => {
                        guard.abort_now().await;
                        return Err(ClientError::Handshake(
                            "server certificate channel closed before validation completed".into(),
                        ));
                    }
                    Err(_) => {
                        guard.abort_now().await;
                        return Err(ClientError::Handshake(format!(
                            "server certificates were not received and validated within {}s",
                            options.authentication_success_timeout.as_secs_f64()
                        )));
                    }
                },
                reason = wait_handshake_abort(&mut handshake_abort_rx) => {
                    guard.abort_now().await;
                    return Err(ClientError::Handshake(reason));
                }
            }
        }

        // If the server requested certificates and a provider is configured,
        // wait for the certificate response to be sent before emitting the
        // first application event.
        if certificate_provider_configured && certificate_requested.load(Ordering::SeqCst) {
            let cert_wait = tokio::select! {
                biased;
                res = tokio::time::timeout(
                    options.authentication_success_timeout,
                    certificate_result_rx.recv(),
                ) => match res {
                    Ok(Some(Ok(()))) => Ok(()),
                    Ok(Some(Err(error))) => Err(format!("certificate provisioning failed: {error}")),
                    Ok(None) => Err("certificate provider completion channel closed".into()),
                    Err(_) => Err(format!(
                        "certificate response was not sent within {}s",
                        options.authentication_success_timeout.as_secs_f64()
                    )),
                },
                reason = wait_handshake_abort(&mut handshake_abort_rx) => Err(reason),
            };
            if let Err(reason) = cert_wait {
                guard.abort_now().await;
                return Err(ClientError::Handshake(reason));
            }
        }

        // Type-erased signer pinned to the current handshake `session_nonce`
        // with proactive + lazy reactive BRC-103 session rotation (M-2).
        let signer: Signer = {
            let transport_for_signer = transport.clone();
            let weak_teardown_for_signer = Arc::downgrade(&teardown);
            build_session_signer(
                peer.clone(),
                SessionSignerConfig {
                    initial_session_nonce: session_nonce.clone(),
                    expected_server_key: server_identity_key.clone(),
                    rotation_threshold: options.session_rotation_message_threshold,
                    rotation_interval: options.session_rotation_interval,
                    rotate_timeout: options.authentication_success_timeout,
                    last_inbound_ms: last_inbound_ms.clone(),
                    rotation_count: session_rotation_count.clone(),
                    dead: dead.clone(),
                    on_rotated: Arc::new(move |new_nonce: &str| {
                        transport_for_signer.notify_handshake_completed(new_nonce);
                    }),
                    on_terminal_failure: Arc::new(move || {
                        if let Some(td) = weak_teardown_for_signer.upgrade() {
                            td.terminate(true);
                        }
                    }),
                },
            )
        };
        // Store the signer on `teardown` so watchdog/close/disconnect/drop all
        // release `Arc<Peer<W>>` immediately without waiting for `AuthSocketClient`
        // to be dropped (M-1, M-7).
        teardown.set_signer(signer.clone());
        drop(peer);
        drop(transport);

        // Start dispatcher BEFORE emitting `authenticated` so no reply can race.
        {
            let auth_success_shared = auth_success_shared.clone();
            let handlers = handlers.clone();
            let fallback = fallback.clone();
            let connected_for_dispatch = connected.clone();
            let room_state_dispatch = room_state.clone();
            let last_inbound_for_dispatch = last_inbound_ms.clone();
            let expected_sender = server_identity_key.clone();
            let max_bytes = options.max_event_payload_bytes;
            let on_error_dispatch = options.on_error.clone();
            let handshake_abort_dispatch = handshake_abort_tx.clone();
            let weak_teardown = Arc::downgrade(&teardown);
            let mut general_msg_rx = general_msg_rx;
            guard.push_task(tokio::spawn(async move {
                loop {
                    match general_msg_rx.recv().await {
                        Some((sender_key, payload_bytes)) => {
                            if sender_key != expected_sender {
                                tracing::warn!(
                                    expected = %expected_sender,
                                    got = %sender_key,
                                    "authsocket client: dropped verified general message from foreign identity"
                                );
                                report_client_error(
                                    &on_error_dispatch,
                                    "dropped general message from foreign identity".into(),
                                    ClientErrorContext::new(ClientErrorPhase::Authentication, None),
                                );
                                continue;
                            }
                            // P1-9: Verified, server-pinned general message is
                            // authentic proof of life.
                            last_inbound_for_dispatch.store(now_ms(), Ordering::SeqCst);
                            let (event_name, data) =
                                match decode_event_checked(&payload_bytes, max_bytes) {
                                    Ok(decoded) => decoded,
                                    Err(err) => {
                                        let reason = format!(
                                            "invalid verified general event payload: {err}"
                                        );
                                        tracing::warn!(
                                            error = %err,
                                            "authsocket client: invalid verified general event payload — disconnecting fail-closed"
                                        );
                                        report_client_error(
                                            &on_error_dispatch,
                                            err.to_string(),
                                            ClientErrorContext::new(
                                                ClientErrorPhase::Application,
                                                None,
                                            ),
                                        );
                                        if let Some(tx) = auth_success_shared.lock().take() {
                                            let _ = tx.send(Err(reason.clone()));
                                        }
                                        trip_handshake_abort(&handshake_abort_dispatch, reason);
                                        if let Some(td) = weak_teardown.upgrade() {
                                            td.terminate(true);
                                        }
                                        break;
                                    }
                                };
                            if event_name == "authenticationSuccess" {
                                connected_for_dispatch.store(true, Ordering::SeqCst);
                                if let Some(tx) = auth_success_shared.lock().take() {
                                    let _ = tx.send(Ok(()));
                                }
                            } else if event_name == "authenticationFailed" {
                                // P1-4: Fail handshake immediately when the
                                // server explicitly rejects authentication.
                                let reason = data
                                    .get("reason")
                                    .and_then(Value::as_str)
                                    .map(str::to_string)
                                    .unwrap_or_else(|| "authenticationFailed".to_string());
                                if let Some(tx) = auth_success_shared.lock().take() {
                                    let _ = tx.send(Err(reason.clone()));
                                }
                                trip_handshake_abort(&handshake_abort_dispatch, reason);
                            } else if event_name == "joinedRoom" {
                                if let Some(confirmed) =
                                    data.get("roomId").and_then(Value::as_str)
                                {
                                    room_state_dispatch.lock().on_joined_room(confirmed);
                                }
                            } else if event_name == "joinFailed" {
                                // Atomically evict rejected room from both
                                // `pending_joins` and `joined` so keepalive
                                // never re-asserts a refused membership
                                // (R3-P1-1, R3-P1-2).
                                let rejected = data.get("roomId").and_then(Value::as_str);
                                room_state_dispatch.lock().on_join_failed(rejected);
                            }

                            // Snapshot matching handlers and remove any `once`
                            // entries atomically before invoking callbacks.
                            let matched: Vec<RegisteredCallback> = {
                                let mut map = handlers.lock();
                                if let Some(entries) = map.get_mut(&event_name) {
                                    let callbacks =
                                        entries.iter().map(|e| e.callback.clone()).collect();
                                    entries.retain(|e| !e.once);
                                    if entries.is_empty() {
                                        map.remove(&event_name);
                                        maybe_shrink_map(&mut map);
                                    }
                                    callbacks
                                } else {
                                    Vec::new()
                                }
                            };

                            let panicked = if !matched.is_empty() {
                                // Move `data` (and `sender_key`) into the final
                                // handler to avoid cloning large JSON trees in
                                // the common single-handler case (P2-8).
                                let mut panic_msg = None;
                                let mut data_opt = Some(data);
                                let mut sender_opt = Some(sender_key);
                                let mut iter = matched.into_iter().peekable();
                                while let Some(cb) = iter.next() {
                                    let is_last = iter.peek().is_none();
                                    let ev_data = if is_last {
                                        data_opt.take().expect("data present for last handler")
                                    } else {
                                        data_opt
                                            .as_ref()
                                            .expect("data present for non-last handler")
                                            .clone()
                                    };
                                    let res = match cb {
                                        RegisteredCallback::Data(h) => {
                                            std::panic::catch_unwind(AssertUnwindSafe(move || {
                                                h(ev_data);
                                            }))
                                        }
                                        RegisteredCallback::Verified(h) => {
                                            let ev_sender = if is_last {
                                                sender_opt
                                                    .take()
                                                    .expect("sender present for last handler")
                                            } else {
                                                sender_opt
                                                    .as_ref()
                                                    .expect("sender present for non-last handler")
                                                    .clone()
                                            };
                                            let ev = VerifiedEvent {
                                                sender: ev_sender,
                                                event_name: event_name.clone(),
                                                data: ev_data,
                                            };
                                            std::panic::catch_unwind(AssertUnwindSafe(move || {
                                                h(ev);
                                            }))
                                        }
                                    };
                                    if let Err(payload) = res {
                                        panic_msg = Some(
                                            panic_payload_message(payload.as_ref()).to_string(),
                                        );
                                        break;
                                    }
                                }
                                panic_msg
                            } else if let Some(f) = fallback.lock().clone() {
                                let ev_name = event_name.clone();
                                std::panic::catch_unwind(AssertUnwindSafe(move || {
                                    f(ev_name, data);
                                }))
                                .err()
                                .map(|p| panic_payload_message(p.as_ref()).to_string())
                            } else {
                                None
                            };

                            if let Some(msg) = panicked {
                                let reason = format!("event handler panicked: {msg}");
                                tracing::error!(
                                    event = %event_name,
                                    panic = %msg,
                                    "authsocket client: event handler panicked — latching disconnect"
                                );
                                report_client_error(
                                    &on_error_dispatch,
                                    reason.clone(),
                                    ClientErrorContext::new(
                                        ClientErrorPhase::Application,
                                        Some(event_name),
                                    ),
                                );
                                if let Some(tx) = auth_success_shared.lock().take() {
                                    let _ = tx.send(Err(reason.clone()));
                                }
                                trip_handshake_abort(&handshake_abort_dispatch, reason);
                                if let Some(td) = weak_teardown.upgrade() {
                                    td.terminate(true);
                                }
                                break;
                            }
                        }
                        None => {
                            if let Some(tx) = auth_success_shared.lock().take() {
                                let _ = tx.send(Err(
                                    "general message channel closed before authenticationSuccess"
                                        .to_string(),
                                ));
                            }
                            trip_handshake_abort(
                                &handshake_abort_dispatch,
                                "general message channel closed".to_string(),
                            );
                            if let Some(td) = weak_teardown.upgrade() {
                                td.terminate(true);
                            }
                            break;
                        }
                    }
                }
            }));
        }

        // Keepalive + watchdog tasks are only active when talking to a server
        // that speaks the `authenticated` / `authenticationSuccess` keepalive
        // contract. Generic TS/Go servers do not answer `authenticated` probes.
        if options.require_authentication_success {
            // Send the initial signed `authenticated` event on the pinned session.
            let auth_data = json!({ "identityKey": identity_key });
            let auth_msg = match sign_event_with_retry(&signer, || {
                encode_event_checked("authenticated", &auth_data, options.max_event_payload_bytes)
                    .map_err(|e| e.to_string())
            })
            .await
            {
                Ok(signed) => signed,
                Err(e) => {
                    guard.abort_now().await;
                    return Err(ClientError::Handshake(e.into_message()));
                }
            };
            if let Err(e) = emit_auth_message(&client, &auth_msg).await {
                guard.abort_now().await;
                return Err(ClientError::Handshake(e));
            }
            drop(signer);

            // Keepalive task.
            {
                let keepalive_client = client.clone();
                let identity_for_keepalive = identity_key.to_string();
                let connected_for_keepalive = connected.clone();
                let dead_for_keepalive = dead.clone();
                let rooms_for_keepalive = room_state.clone();
                let transport_error_keepalive = transport_error.clone();
                let weak_teardown = Arc::downgrade(&teardown);
                let on_error_keepalive = options.on_error.clone();
                let max_bytes_ka = options.max_event_payload_bytes;
                let keepalive_interval = options.keepalive_interval;
                guard.push_task(tokio::spawn(async move {
                    let mut interval = tokio::time::interval(keepalive_interval);
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    interval.tick().await;
                    loop {
                        tokio::select! {
                            _ = interval.tick() => {}
                            _ = transport_error_keepalive.notified() => {}
                        }
                        if dead_for_keepalive.load(Ordering::SeqCst) {
                            break;
                        }
                        if !connected_for_keepalive.load(Ordering::SeqCst) {
                            continue;
                        }
                        let Some(td) = weak_teardown.upgrade() else {
                            break;
                        };
                        let Some(keepalive_signer) = td.current_signer() else {
                            break;
                        };
                        let rooms = rooms_for_keepalive.lock().snapshot_joined();
                        let ping_data =
                            json!({ "identityKey": identity_for_keepalive, "rooms": rooms });
                        match sign_event_with_retry(&keepalive_signer, || {
                            encode_event_checked("authenticated", &ping_data, max_bytes_ka)
                                .map_err(|e| e.to_string())
                        })
                        .await
                        {
                            Ok(signed) => {
                                if dead_for_keepalive.load(Ordering::SeqCst) {
                                    break;
                                }
                                if let Err(err) =
                                    emit_auth_message(&keepalive_client, &signed).await
                                {
                                    if !dead_for_keepalive.load(Ordering::SeqCst) {
                                        report_client_error(
                                            &on_error_keepalive,
                                            err,
                                            ClientErrorContext::new(
                                                ClientErrorPhase::Send,
                                                Some("authenticated".into()),
                                            ),
                                        );
                                    }
                                    td.terminate(true);
                                    break;
                                }
                            }
                            Err(err) => {
                                if !dead_for_keepalive.load(Ordering::SeqCst) {
                                    // Report keepalive signing/rotation failure before
                                    // terminating so consumers observe diagnostics (P2-6).
                                    report_client_error(
                                        &on_error_keepalive,
                                        err.into_message(),
                                        ClientErrorContext::new(
                                            ClientErrorPhase::Send,
                                            Some("authenticated".into()),
                                        ),
                                    );
                                }
                                td.terminate(true);
                                break;
                            }
                        }
                    }
                }));
            }

            // Watchdog task: triggers full `ClientTeardown::terminate` on
            // read-deadline expiry so half-open sockets never leak `Peer`,
            // bridge tasks, or Socket.IO connections (M-7).
            {
                let watchdog_last_inbound = last_inbound_ms.clone();
                let watchdog_connected = connected.clone();
                let watchdog_dead = dead.clone();
                let watchdog_handshake_complete = initial_handshake_complete.clone();
                let weak_teardown = Arc::downgrade(&teardown);
                let read_deadline = options.read_deadline;
                let read_deadline_ms = read_deadline.as_millis() as u64;
                let watchdog_tick =
                    (read_deadline / 4).clamp(Duration::from_millis(20), WATCHDOG_TICK);
                guard.push_task(tokio::spawn(async move {
                    let mut tick = tokio::time::interval(watchdog_tick);
                    loop {
                        tick.tick().await;
                        if watchdog_dead.load(Ordering::SeqCst) {
                            break;
                        }
                        if !watchdog_connected.load(Ordering::SeqCst)
                            || !watchdog_handshake_complete.load(Ordering::Acquire)
                        {
                            continue;
                        }
                        let last = watchdog_last_inbound.load(Ordering::SeqCst);
                        let elapsed = now_ms().saturating_sub(last);
                        if elapsed >= read_deadline_ms {
                            tracing::warn!(
                                elapsed_ms = elapsed,
                                "authsocket: read deadline expired — socket declared half-open dead"
                            );
                            if let Some(td) = weak_teardown.upgrade() {
                                td.terminate(true);
                            } else {
                                watchdog_dead.store(true, Ordering::SeqCst);
                                watchdog_connected.store(false, Ordering::SeqCst);
                            }
                            break;
                        }
                    }
                }));
            }

            let authentication_success_timeout = authentication_success_wait_budget(
                certificate_requested.load(Ordering::SeqCst),
                options.authentication_success_timeout,
            );
            let auth_wait = tokio::select! {
                biased;
                res = tokio::time::timeout(authentication_success_timeout, auth_success_rx) => {
                    match res {
                        Ok(Ok(Ok(()))) => Ok(()),
                        Ok(Ok(Err(reason))) => Err(Some(reason)),
                        Ok(Err(_)) => Err(Some("auth success channel dropped".into())),
                        Err(_) => Err(None),
                    }
                }
                reason = wait_handshake_abort(&mut handshake_abort_rx) => Err(Some(reason)),
            };
            match auth_wait {
                Ok(()) => {}
                Err(Some(reason)) => {
                    guard.abort_now().await;
                    let message = if certificate_requested.load(Ordering::SeqCst)
                        && !certificate_provider_configured
                    {
                        format!(
                            "{reason}; the server requested certificates, so configure connect_with_certificates or connect_with_certificate_provider and ensure the server accepts the batch"
                        )
                    } else if certificate_requested.load(Ordering::SeqCst) {
                        format!(
                            "{reason}; the server closed before certificate authorization completed"
                        )
                    } else {
                        reason
                    };
                    return Err(ClientError::Handshake(message));
                }
                Err(None) => {
                    guard.abort_now().await;
                    let message = if certificate_requested.load(Ordering::SeqCst)
                        && !certificate_provider_configured
                    {
                        format!(
                            "authenticationSuccess not received within {}s after the server requested certificates; configure connect_with_certificates or connect_with_certificate_provider and ensure the server accepts the batch",
                            authentication_success_timeout.as_secs_f64()
                        )
                    } else if certificate_requested.load(Ordering::SeqCst) {
                        format!(
                            "authenticationSuccess not received within {}s after the certificate response was sent; align AuthSocketClientOptions with the server's certificate-authorization timeout",
                            authentication_success_timeout.as_secs_f64()
                        )
                    } else {
                        format!(
                            "authenticationSuccess not received within {}s",
                            authentication_success_timeout.as_secs_f64()
                        )
                    };
                    return Err(ClientError::Handshake(message));
                }
            }
        } else {
            drop(signer);
            // Pure BRC-103 generic mode: mutual authentication is already
            // complete once `get_authenticated_session` returned.
            connected.store(true, Ordering::SeqCst);
        }

        initial_handshake_complete.store(true, Ordering::Release);
        guard.disarm();

        Ok(Self {
            client,
            teardown,
            handlers,
            next_handler_id: AtomicU64::new(1),
            fallback,
            disconnect_state,
            room_state,
            connected,
            dead,
            last_inbound_ms,
            max_event_payload_bytes: options.max_event_payload_bytes,
            on_error: options.on_error,
            server_identity_key,
            session_rotation_count,
        })
    }

    /// True if the connection is currently authenticated and live.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst) && !self.dead.load(Ordering::SeqCst)
    }

    /// Milliseconds since the last verified inbound frame.
    #[must_use]
    pub fn ms_since_last_inbound(&self) -> u64 {
        now_ms().saturating_sub(self.last_inbound_ms.load(Ordering::SeqCst))
    }

    /// The server's verified BRC-103 identity key pinned from the handshake
    /// (66-char compressed pubkey hex).
    #[must_use]
    pub fn server_identity_key(&self) -> &str {
        &self.server_identity_key
    }

    /// Number of BRC-103 session rotations completed after the initial
    /// handshake (M-2).
    #[must_use]
    pub fn session_rotation_count(&self) -> u64 {
        self.session_rotation_count.load(Ordering::Relaxed)
    }

    /// Register an exact-match handler for a verified inbound event. Multiple
    /// handlers may be registered for the same event name and run in
    /// registration order.
    pub async fn on(&self, event_name: impl Into<String>, handler: EventHandler) {
        let _ = self.on_subscription(event_name, handler).await;
    }

    /// Register an exact-match handler and return its [`HandlerId`] so it can
    /// be removed individually with [`Self::off_subscription`].
    #[must_use]
    pub async fn on_subscription(
        &self,
        event_name: impl Into<String>,
        handler: EventHandler,
    ) -> HandlerId {
        let id = HandlerId(self.next_handler_id.fetch_add(1, Ordering::Relaxed));
        self.handlers
            .lock()
            .entry(event_name.into())
            .or_default()
            .push(RegisteredHandler {
                id,
                once: false,
                callback: RegisteredCallback::Data(handler),
            });
        id
    }

    /// Register a one-shot exact-match handler that automatically unregisters
    /// before firing (TS/Go `once` parity).
    pub async fn once(&self, event_name: impl Into<String>, handler: EventHandler) -> HandlerId {
        let id = HandlerId(self.next_handler_id.fetch_add(1, Ordering::Relaxed));
        self.handlers
            .lock()
            .entry(event_name.into())
            .or_default()
            .push(RegisteredHandler {
                id,
                once: true,
                callback: RegisteredCallback::Data(handler),
            });
        id
    }

    /// Register an exact-match handler that receives the full [`VerifiedEvent`]
    /// including the cryptographically verified `sender` key (`rust-mpc#458` D3).
    pub async fn on_verified(&self, event_name: impl Into<String>, handler: VerifiedEventHandler) {
        let id = HandlerId(self.next_handler_id.fetch_add(1, Ordering::Relaxed));
        self.handlers
            .lock()
            .entry(event_name.into())
            .or_default()
            .push(RegisteredHandler {
                id,
                once: false,
                callback: RegisteredCallback::Verified(handler),
            });
    }

    /// Remove all exact-match handlers for `event_name`.
    pub async fn off(&self, event_name: &str) {
        let mut map = self.handlers.lock();
        if map.remove(event_name).is_some() {
            maybe_shrink_map(&mut map);
        }
    }

    /// Remove one specific handler previously registered with
    /// [`Self::on_subscription`] or [`Self::once`]. Returns `true` if removed.
    #[must_use]
    pub async fn off_subscription(&self, id: HandlerId) -> bool {
        let mut map = self.handlers.lock();
        let mut removed = false;
        map.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|e| e.id != id);
            if entries.len() != before {
                removed = true;
            }
            !entries.is_empty()
        });
        if removed {
            maybe_shrink_map(&mut map);
        }
        removed
    }

    /// Register a listener invoked once when the socket disconnects or dies
    /// (TS/Go `onDisconnect` parity). If already dead or disconnect has already
    /// fired, drains any previously registered listeners alongside `handler`
    /// atomically under the same mutex so concurrent teardown cannot drop
    /// earlier handlers (P0-1 / P2-7).
    pub async fn on_disconnect(&self, handler: DisconnectHandler) {
        let immediate = {
            let mut state = self.disconnect_state.lock();
            if state.fired || self.dead.load(Ordering::SeqCst) {
                state.fired = true;
                let mut pending = std::mem::take(&mut state.handlers);
                pending.push(handler);
                pending
            } else {
                state.handlers.push(handler);
                Vec::new()
            }
        };
        for cb in immediate {
            invoke_disconnect_callback(&cb, &self.on_error);
        }
    }

    /// Register the fallback handler for verified events with no exact-match
    /// handler (`(event_name, data)`).
    pub async fn set_fallback(&self, handler: FallbackHandler) {
        *self.fallback.lock() = Some(handler);
    }

    /// Sign an application event as a BRC-103 general message and emit it.
    pub async fn emit(&self, event_name: &str, data: &Value) -> Result<(), ClientError> {
        if self.dead.load(Ordering::SeqCst) {
            return Err(ClientError::WebSocket("socket is disconnected".into()));
        }
        let signer = self
            .teardown
            .current_signer()
            .ok_or_else(|| ClientError::WebSocket("socket is disconnected".into()))?;
        let signed = match sign_event_with_retry(&signer, || {
            encode_event_checked(event_name, data, self.max_event_payload_bytes)
                .map_err(|e| e.to_string())
        })
        .await
        {
            Ok(signed) => signed,
            Err(err) => {
                let terminal = err.is_terminal();
                let msg = err.into_message();
                report_client_error(
                    &self.on_error,
                    msg.clone(),
                    ClientErrorContext::new(ClientErrorPhase::Send, Some(event_name.to_string())),
                );
                if terminal {
                    // Fail closed on server identity mismatch or unrecoverable
                    // rotation failure so `is_connected()` never remains true
                    // on a compromised/wedged session (P1-5).
                    self.teardown.terminate(true);
                }
                return Err(ClientError::WebSocket(msg));
            }
        };
        if let Err(e) = emit_auth_message(&self.client, &signed).await {
            report_client_error(
                &self.on_error,
                e.clone(),
                ClientErrorContext::new(ClientErrorPhase::Send, Some(event_name.to_string())),
            );
            self.teardown.terminate(true);
            return Err(ClientError::WebSocket(e));
        }
        Ok(())
    }

    /// Join a room (idempotent). Sent as a signed `joinRoom` general message;
    /// the server only allows joining your own room.
    ///
    /// Membership is recorded optimistically under `room_state` BEFORE awaiting
    /// `emit("joinRoom", ...)` and rolled back on `emit` error or `joinFailed`,
    /// eliminating the fast-loopback TOCTOU race where `joinFailed` arrives
    /// before `emit()` resumes (`R3-P1-2`).
    pub async fn join_room(&self, room_id: &str) -> Result<(), ClientError> {
        let gen = {
            let mut state = self.room_state.lock();
            if self.dead.load(Ordering::SeqCst) {
                return Err(ClientError::WebSocket("socket is disconnected".into()));
            }
            let Some(gen) = state.begin_join(room_id) else {
                return Ok(());
            };
            gen
        };
        if let Err(err) = self.emit("joinRoom", &json!(room_id)).await {
            self.room_state.lock().rollback_join(gen, room_id);
            return Err(err);
        }
        Ok(())
    }

    /// Leave a room. Local state is torn down unconditionally before the wire
    /// emit, so a dead socket cannot leave stale membership behind.
    pub async fn leave_room(&self, room_id: &str) -> Result<(), ClientError> {
        self.room_state.lock().leave_room(room_id);
        self.emit("leaveRoom", &json!(room_id)).await
    }

    /// Disconnect, abort background tasks, deregister SDK callbacks, release
    /// the peer/signer, and clear all handlers/state (terminal — the death
    /// latch is set; this client can never report connected again).
    pub async fn disconnect(&self) -> Result<(), ClientError> {
        self.teardown.terminate(false);
        self.client
            .disconnect()
            .await
            .map_err(|e| ClientError::WebSocket(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_cycles_inside_read_deadline() {
        assert!(
            KEEPALIVE_INTERVAL < READ_DEADLINE,
            "keepalive must refresh liveness before the watchdog fires"
        );
        assert!(
            KEEPALIVE_INTERVAL * 2 <= READ_DEADLINE,
            "deadline must tolerate at least one missed keepalive round-trip"
        );
        assert!(
            READ_DEADLINE <= Duration::from_secs(60),
            "half-open detection must stay well inside the ceremony round deadlines \
             that depend on it (600s), with room to spare"
        );
        assert!(
            WATCHDOG_TICK < KEEPALIVE_INTERVAL,
            "the watchdog must sample faster than the signal it watches"
        );
    }

    #[test]
    fn authentication_timeout_defaults_to_server_budget_and_is_configurable() {
        let mut options = AuthSocketClientOptions::default();
        assert_eq!(
            options.authentication_success_timeout(),
            Duration::from_secs(30)
        );
        options.set_authentication_success_timeout(Duration::from_secs(45));
        assert_eq!(
            options.authentication_success_timeout(),
            Duration::from_secs(45)
        );
        assert_eq!(
            authentication_success_wait_budget(false, AUTHENTICATION_SUCCESS_TIMEOUT),
            Duration::from_secs(5),
            "legacy servers retain the pre-certificate failure latency"
        );
        assert_eq!(
            authentication_success_wait_budget(true, AUTHENTICATION_SUCCESS_TIMEOUT),
            Duration::from_secs(30),
            "a certificate request extends the wait to the authorization budget"
        );
        assert_eq!(
            authentication_success_wait_budget(false, Duration::from_secs(3)),
            Duration::from_secs(3),
            "an explicitly shorter consumer timeout still wins"
        );
    }

    #[test]
    #[should_panic(expected = "max_event_payload_bytes must be > 0")]
    fn set_max_event_payload_bytes_zero_panics() {
        let mut options = AuthSocketClientOptions::default();
        options.set_max_event_payload_bytes(0);
    }

    #[test]
    fn parse_auth_message_valid_and_invalid() {
        let valid = serde_json::json!({
            "version": "0.1",
            "messageType": "initialRequest",
            "identityKey": "03abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab"
        });
        let msg = parse_auth_message_from_payload(&Payload::Text(vec![valid]))
            .expect("valid AuthMessage parses");
        assert_eq!(msg.message_type, MessageType::InitialRequest);

        assert!(
            parse_auth_message_from_payload(&Payload::Text(vec![serde_json::json!({"x": 1})]))
                .is_none()
        );
        assert!(parse_auth_message_from_payload(&Payload::Text(vec![])).is_none());
        assert!(parse_auth_message_from_payload(&Payload::from(b"bin".to_vec())).is_none());
    }

    /// The Socket.IO event text `rust_socketio` 0.6 sends for `payload` on
    /// `authMessage` (`Packet::new_from_payload`, which is crate-private):
    /// `Text` values are joined into a `Value` array behind the event name;
    /// JSON `String` text is embedded verbatim as the one argument.
    #[allow(deprecated)]
    fn wire_text(payload: Payload) -> String {
        match payload {
            Payload::Text(values) => {
                let mut event = vec![Value::String(AUTH_MESSAGE_EVENT.into())];
                event.extend(values);
                Value::Array(event).to_string()
            }
            Payload::String(json) => {
                assert!(serde_json::from_str::<serde::de::IgnoredAny>(&json).is_ok());
                format!("[\"{AUTH_MESSAGE_EVENT}\",{json}]")
            }
            Payload::Binary(_) => panic!("an authMessage is never a binary attachment"),
        }
    }

    /// What the client emitted before: the frame's `serde_json::Value`.
    fn value_payload(msg: &AuthMessage) -> Payload {
        Payload::Text(vec![serde_json::to_value(msg).unwrap()])
    }

    /// The client hands `rust_socketio` the frame's JSON text, never a
    /// `serde_json::Value`, and that text is the same JSON document the
    /// `Value` emit put on the wire, for every frame type (a 1 MiB payload
    /// included): payload and signature stay JSON number arrays, and the
    /// frame decodes back to the message it came from.
    #[test]
    #[allow(deprecated)]
    fn a_client_frame_is_the_messages_json_text_not_a_value() {
        for msg in crate::test_frames::frames() {
            let payload = auth_message_payload(&msg).unwrap();
            assert!(
                matches!(payload, Payload::String(_)),
                "{:?}: no serde_json::Value",
                msg.message_type
            );
            let direct = wire_text(payload);
            let via_value = wire_text(value_payload(&msg));
            assert_eq!(
                serde_json::from_str::<Value>(&direct).unwrap(),
                serde_json::from_str::<Value>(&via_value).unwrap(),
                "{:?}",
                msg.message_type
            );
            let (event, decoded): (String, AuthMessage) = serde_json::from_str(&direct).unwrap();
            assert_eq!(event, AUTH_MESSAGE_EVENT);
            assert_eq!(
                serde_json::to_value(&decoded).unwrap(),
                serde_json::to_value(&msg).unwrap()
            );
            assert_eq!(decoded.payload, msg.payload);
            assert_eq!(decoded.signature, msg.signature);
        }
    }

    /// Key order is the one wire difference, as on the server
    /// (`server_io::emit_frame`): the direct frame keeps the SDK's order, in
    /// which the certificate pair's `requestedCertificates` /
    /// `certificates` are signed, so the signed JSON reaches the wire
    /// verbatim; the sorted `Value` frame did not carry it whenever a signed
    /// object's keys were out of order.
    #[test]
    fn the_clients_signed_certificate_json_reaches_the_wire_verbatim() {
        for msg in crate::test_frames::frames() {
            let direct = wire_text(auth_message_payload(&msg).unwrap());
            let via_value = wire_text(value_payload(&msg));
            assert!(direct.starts_with(r#"["authMessage",{"version":"0.1","messageType":"#));
            assert!(!via_value.starts_with(r#"["authMessage",{"version""#));
            let signed = match msg.message_type {
                MessageType::CertificateRequest => {
                    serde_json::to_string(msg.requested_certificates.as_ref().unwrap())
                }
                MessageType::CertificateResponse => {
                    serde_json::to_string(msg.certificates.as_ref().unwrap())
                }
                _ => continue,
            }
            .unwrap();
            assert!(direct.contains(&signed), "{:?}", msg.message_type);
            assert!(!via_value.contains(&signed), "{:?}", msg.message_type);
        }
    }

    #[test]
    fn validate_socket_url_enforces_tls_loopback_and_malformed_bounds() {
        // Secure schemes always pass for remote hosts.
        assert!(validate_socket_url("https://messagebox.babbage.systems", false).is_ok());
        assert!(
            validate_socket_url("wss://messagebox.babbage.systems:443/socket.io", false).is_ok()
        );

        // Plaintext loopback hosts pass without opt-in (including canonical
        // IPv6 loopback form).
        assert!(validate_socket_url("http://localhost:3000", false).is_ok());
        assert!(validate_socket_url("ws://127.0.0.1:8080/ns", false).is_ok());
        assert!(validate_socket_url("http://[::1]:9000", false).is_ok());
        assert!(validate_socket_url("http://[0:0:0:0:0:0:0:1]:9000", false).is_ok());

        // Plaintext non-loopback hosts fail closed by default (including
        // localhost-prefix spoofing and parser-differential vectors, P0-4!).
        assert!(validate_socket_url("http://example.com", false).is_err());
        assert!(validate_socket_url("ws://messagebox.babbage.systems", false).is_err());
        assert!(validate_socket_url("http://localhost.evil.com:3000", false).is_err());
        assert!(validate_socket_url("http://127.0.0.2:3000", false).is_err());
        assert!(validate_socket_url("http://localhost\\@evil.com", false).is_err());
        assert!(validate_socket_url("http://localhost@evil.com", false).is_err());
        assert!(validate_socket_url("http://evil.com\\localhost", false).is_err());
        assert!(validate_socket_url("http://localhost:0", false).is_err());
        assert!(validate_socket_url("https://@example.com", false).is_err());
        assert!(validate_socket_url(" https://example.com", false).is_err());
        assert!(validate_socket_url("https://example.com ", false).is_err());
        assert!(validate_socket_url("https://example.com/\u{0085}", false).is_err());

        // Explicit opt-in permits plaintext non-loopback.
        assert!(validate_socket_url("http://internal.mesh:3000", true).is_ok());

        // Reject unsupported schemes, credentials, fragments, control chars,
        // invalid ports, and overly long URLs.
        assert!(validate_socket_url("", false).is_err());
        assert!(validate_socket_url("ftp://example.com", false).is_err());
        assert!(validate_socket_url("https://user:pass@example.com", false).is_err());
        assert!(validate_socket_url("https://example.com#frag", false).is_err());
        assert!(validate_socket_url("https://example.com/\nfoo", false).is_err());
        assert!(validate_socket_url("https://example.com:notaport", false).is_err());
        assert!(validate_socket_url("https://[::1", false).is_err());
        let oversized = format!("https://example.com/{}", "a".repeat(MAX_SOCKET_URL_LENGTH));
        assert!(validate_socket_url(&oversized, false).is_err());
    }

    #[test]
    fn parse_auth_message_from_payload_owned_consumes_valid_and_rejects_invalid() {
        let valid = serde_json::json!({
            "version": "0.1",
            "messageType": "initialRequest",
            "identityKey": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        });
        let msg = parse_auth_message_from_payload_owned(Payload::Text(vec![valid]))
            .expect("owned parse succeeds");
        assert_eq!(msg.message_type, MessageType::InitialRequest);

        assert!(parse_auth_message_from_payload_owned(Payload::Text(vec![])).is_none());
        assert!(parse_auth_message_from_payload_owned(Payload::from(b"raw".to_vec())).is_none());
    }

    #[tokio::test]
    async fn handshake_gate_evicts_fifo_preserving_recent_entries_and_closes_cleanly() {
        let gate = HandshakeGate::default();
        for i in 0..HANDSHAKE_GATE_CAPACITY {
            gate.mark_initial_response(&format!("nonce-{i}"));
        }
        // Inserting one more must evict only the oldest (`nonce-0`), preserving
        // all 255 newer nonces (P1-10).
        gate.mark_initial_response("nonce-new");
        assert!(!gate.is_pending("nonce-0"));
        assert!(gate.is_pending("nonce-1"));
        assert!(gate.is_pending(&format!("nonce-{}", HANDSHAKE_GATE_CAPACITY - 1)));
        assert!(gate.is_pending("nonce-new"));

        // Completing a nonce wakes waiters and removes it from pending.
        gate.mark_completed("nonce-new");
        assert!(!gate.is_pending("nonce-new"));

        // `close()` clears pending entries and sets `is_closed()`.
        gate.close();
        assert!(gate.is_closed());
        assert!(!gate.is_pending("nonce-1"));
    }

    #[test]
    fn client_map_and_room_state_compaction_reclaims_storm_capacity() {
        let mut map: HashMap<String, usize> = HashMap::new();
        let mut rooms = RoomMembershipState::default();
        for i in 0..300 {
            map.insert(format!("event-{i}"), i);
            assert!(rooms.begin_join(&format!("room-{i}")).is_some());
        }
        assert!(map.capacity() >= 300);
        assert!(rooms.joined.capacity() >= 300);

        map.clear();
        maybe_shrink_map(&mut map);
        for i in 0..300 {
            rooms.leave_room(&format!("room-{i}"));
        }

        assert!(
            map.capacity() <= 64,
            "map did not compact: {}",
            map.capacity()
        );
        assert!(
            rooms.joined.capacity() <= 64,
            "room membership map did not compact: {}",
            rooms.joined.capacity()
        );
    }

    #[tokio::test]
    async fn handshake_gate_close_aborts_bridge_task_immediately() {
        let gate = HandshakeGate::default();
        let probe = Arc::new(());
        let weak_probe = Arc::downgrade(&probe);
        let handle = tokio::spawn(async move {
            let _hold = probe;
            std::future::pending::<()>().await;
        });
        gate.set_bridge_task(handle.abort_handle());
        assert_eq!(weak_probe.strong_count(), 1);

        gate.close();
        let _ = handle.await;
        assert_eq!(
            weak_probe.strong_count(),
            0,
            "bridge task and captured state must drop immediately on HandshakeGate::close()"
        );
    }

    #[test]
    fn default_client_seen_nonce_cap_and_rotation_threshold_match_perf_targets() {
        assert_eq!(DEFAULT_CLIENT_SEEN_NONCE_CAP, 8_192);
        assert_eq!(DEFAULT_SESSION_ROTATION_MESSAGE_THRESHOLD, 6_144);
        let opts = AuthSocketClientOptions::default();
        assert_eq!(opts.seen_nonce_cap(), 8_192);
        assert_eq!(opts.session_rotation_message_threshold(), 6_144);
    }

    async fn setup_in_memory_peer_pair(
        client_idle_ttl_ms: u64,
    ) -> (
        Arc<Peer<bsv::wallet::proto_wallet::ProtoWallet>>,
        Arc<Peer<bsv::wallet::proto_wallet::ProtoWallet>>,
        String,
        String,
        Vec<JoinHandle<()>>,
    ) {
        use crate::transport::ChannelTransport;
        use bsv::primitives::private_key::PrivateKey;
        use bsv::wallet::proto_wallet::ProtoWallet;

        let client_wallet = ProtoWallet::new(
            PrivateKey::from_hex(
                "0000000000000000000000000000000000000000000000000000000000000001",
            )
            .expect("client key"),
        );
        let server_wallet = ProtoWallet::new(
            PrivateKey::from_hex(
                "0000000000000000000000000000000000000000000000000000000000000002",
            )
            .expect("server key"),
        );

        let (client_transport, client_in_tx, mut client_out_rx) = ChannelTransport::new();
        let (server_transport, server_in_tx, mut server_out_rx) = ChannelTransport::new();

        let client_peer = Arc::new(Peer::with_session_manager(
            client_wallet,
            Arc::new(client_transport),
            SessionManager::with_config(client_idle_ttl_ms, 64),
        ));
        let server_peer = Arc::new(Peer::with_session_manager(
            server_wallet,
            Arc::new(server_transport),
            SessionManager::with_config(u64::MAX, 64),
        ));

        let c_to_s = tokio::spawn(async move {
            while let Some(msg) = client_out_rx.recv().await {
                if server_in_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });
        let s_to_c = tokio::spawn(async move {
            while let Some(msg) = server_out_rx.recv().await {
                if client_in_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });

        let session = client_peer
            .get_authenticated_session("")
            .await
            .expect("initial handshake");
        (
            client_peer,
            server_peer,
            session.session_nonce,
            session.peer_identity_key,
            vec![c_to_s, s_to_c],
        )
    }

    #[tokio::test]
    async fn signer_recovers_reactively_when_session_is_evicted_out_of_band() {
        let (client_peer, server_peer, initial_nonce, server_key, pumps) =
            setup_in_memory_peer_pair(250).await;
        let rotation_count = Arc::new(AtomicU64::new(0));
        let rotated_nonces = Arc::new(SyncMutex::new(Vec::<String>::new()));
        let rotated_nonces_cb = Arc::clone(&rotated_nonces);

        // Disable proactive rotation completely so recovery can ONLY come from
        // the lazy reactive path after `create_general_message` fails with
        // `SessionNotFound`.
        let signer = build_session_signer(
            Arc::clone(&client_peer),
            SessionSignerConfig {
                initial_session_nonce: initial_nonce.clone(),
                expected_server_key: server_key,
                rotation_threshold: 0,
                rotation_interval: Duration::ZERO,
                rotate_timeout: Duration::from_secs(5),
                last_inbound_ms: Arc::new(AtomicU64::new(now_ms())),
                rotation_count: Arc::clone(&rotation_count),
                dead: Arc::new(AtomicBool::new(false)),
                on_rotated: Arc::new(move |nonce: &str| {
                    rotated_nonces_cb.lock().push(nonce.to_string());
                }),
                on_terminal_failure: Arc::new(|| {}),
            },
        );

        // Hot-path send succeeds with zero rotations.
        let first_signed = sign_event_with_retry(&signer, || {
            encode_event_checked(
                "ping",
                &json!({ "seq": 0 }),
                DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
            )
            .map_err(|e| e.to_string())
        })
        .await
        .expect("initial hot-path sign succeeds");
        server_peer
            .verify_general_message(first_signed)
            .await
            .expect("server verifies initial message");
        assert_eq!(rotation_count.load(Ordering::Relaxed), 0);

        // Let the 250ms idle TTL expire the session out-of-band.
        tokio::time::sleep(Duration::from_millis(320)).await;
        assert!(
            client_peer
                .session_peer_identity_for(&initial_nonce)
                .await
                .is_none(),
            "precondition: initial session must be expired/evicted"
        );

        // Next send must transparently recover via reactive rotation and
        // succeed on the first try.
        let recovered_signed = sign_event_with_retry(&signer, || {
            encode_event_checked(
                "ping",
                &json!({ "seq": 1 }),
                DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
            )
            .map_err(|e| e.to_string())
        })
        .await
        .expect("reactive rotation sign must succeed on first try");
        server_peer
            .verify_general_message(recovered_signed)
            .await
            .expect("server verifies message signed on rotated session");
        assert_eq!(rotation_count.load(Ordering::Relaxed), 1);
        {
            let nonces = rotated_nonces.lock();
            assert_eq!(nonces.len(), 1);
            assert_ne!(nonces[0], initial_nonce);
        }

        // Immediate follow-up send uses the rotated session with no extra rotation.
        let followup_signed = sign_event_with_retry(&signer, || {
            encode_event_checked(
                "ping",
                &json!({ "seq": 2 }),
                DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
            )
            .map_err(|e| e.to_string())
        })
        .await
        .expect("follow-up hot-path sign succeeds");
        server_peer
            .verify_general_message(followup_signed)
            .await
            .expect("server verifies follow-up message");
        assert_eq!(rotation_count.load(Ordering::Relaxed), 1);

        for pump in pumps {
            pump.abort();
        }
    }

    #[tokio::test]
    async fn signer_coalesces_concurrent_reactive_rotations_on_evicted_session() {
        let (client_peer, server_peer, initial_nonce, server_key, pumps) =
            setup_in_memory_peer_pair(250).await;
        let rotation_count = Arc::new(AtomicU64::new(0));

        let signer = build_session_signer(
            Arc::clone(&client_peer),
            SessionSignerConfig {
                initial_session_nonce: initial_nonce.clone(),
                expected_server_key: server_key,
                rotation_threshold: 0,
                rotation_interval: Duration::ZERO,
                rotate_timeout: Duration::from_secs(5),
                last_inbound_ms: Arc::new(AtomicU64::new(now_ms())),
                rotation_count: Arc::clone(&rotation_count),
                dead: Arc::new(AtomicBool::new(false)),
                on_rotated: Arc::new(|_| {}),
                on_terminal_failure: Arc::new(|| {}),
            },
        );

        // Expire the initial session out-of-band.
        tokio::time::sleep(Duration::from_millis(320)).await;
        assert!(client_peer
            .session_peer_identity_for(&initial_nonce)
            .await
            .is_none());

        // Fan out 8 concurrent sends against the expired session; all 8 must
        // succeed on the first try while coalescing into a single rotation.
        let results = futures_util::future::join_all((0..8u64).map(|seq| {
            let signer = Arc::clone(&signer);
            async move {
                sign_event_with_retry(&signer, || {
                    encode_event_checked(
                        "ping",
                        &json!({ "seq": seq }),
                        DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
                    )
                    .map_err(|e| e.to_string())
                })
                .await
            }
        }))
        .await;

        assert_eq!(
            rotation_count.load(Ordering::Relaxed),
            1,
            "concurrent reactive failures must coalesce into a single BRC-103 rotation"
        );
        for (seq, res) in results.into_iter().enumerate() {
            let signed = res.unwrap_or_else(|e| panic!("concurrent send {seq} failed: {e}"));
            server_peer
                .verify_general_message(signed)
                .await
                .unwrap_or_else(|e| panic!("server verification failed for {seq}: {e}"));
        }

        for pump in pumps {
            pump.abort();
        }
    }

    #[test]
    fn on_disconnect_race_with_dead_latch_invokes_both_existing_and_new_handlers() {
        // Reproduces the exact P0-1 interleaving:
        // 1. h1 is registered while alive.
        // 2. terminate() sets dead = true before calling fire_disconnect_once.
        // 3. Concurrently, on_disconnect(h2) observes dead == true and flips
        //    state.fired = true.
        // Both h1 and h2 must fire exactly once (never dropping h1).
        let disconnect_state: SharedDisconnectState =
            Arc::new(SyncMutex::new(DisconnectState::default()));
        let dead = Arc::new(AtomicBool::new(false));
        let on_error: Option<ClientErrorHandler> = None;

        let h1_count = Arc::new(AtomicU64::new(0));
        let h2_count = Arc::new(AtomicU64::new(0));
        let h1_cb = Arc::clone(&h1_count);
        let h2_cb = Arc::clone(&h2_count);

        disconnect_state.lock().handlers.push(Arc::new(move || {
            h1_cb.fetch_add(1, Ordering::SeqCst);
        }));

        // Simulate terminate() setting dead=true before reaching fire_disconnect_once.
        dead.store(true, Ordering::SeqCst);

        // Execute the exact on_disconnect(h2) critical section.
        let h2: DisconnectHandler = Arc::new(move || {
            h2_cb.fetch_add(1, Ordering::SeqCst);
        });
        let immediate = {
            let mut state = disconnect_state.lock();
            if state.fired || dead.load(Ordering::SeqCst) {
                state.fired = true;
                let mut pending = std::mem::take(&mut state.handlers);
                pending.push(h2);
                pending
            } else {
                state.handlers.push(h2);
                Vec::new()
            }
        };
        for cb in immediate {
            invoke_disconnect_callback(&cb, &on_error);
        }

        // Now terminate() reaches fire_disconnect_once.
        fire_disconnect_once(&disconnect_state, &on_error);

        assert_eq!(
            h1_count.load(Ordering::SeqCst),
            1,
            "pre-existing disconnect handler must fire exactly once"
        );
        assert_eq!(
            h2_count.load(Ordering::SeqCst),
            1,
            "newly registered disconnect handler must fire exactly once"
        );
    }

    #[tokio::test]
    async fn signer_rotation_timeout_trips_terminal_failure_and_avoids_amplification() {
        let (client_peer, _server_peer, initial_nonce, server_key, pumps) =
            setup_in_memory_peer_pair(250).await;
        // Kill the in-memory transport pumps so rotation handshakes hang until timeout.
        for pump in pumps {
            pump.abort();
        }
        let rotation_count = Arc::new(AtomicU64::new(0));
        let terminal_calls = Arc::new(AtomicU64::new(0));
        let terminal_calls_cb = Arc::clone(&terminal_calls);
        let dead = Arc::new(AtomicBool::new(false));
        let dead_cb = Arc::clone(&dead);

        let rotate_timeout = Duration::from_millis(120);
        let signer = build_session_signer(
            Arc::clone(&client_peer),
            SessionSignerConfig {
                initial_session_nonce: initial_nonce,
                expected_server_key: server_key,
                // Force immediate proactive rotation on the first send.
                rotation_threshold: 1,
                rotation_interval: Duration::from_nanos(1),
                rotate_timeout,
                last_inbound_ms: Arc::new(AtomicU64::new(now_ms())),
                rotation_count,
                dead: Arc::clone(&dead),
                on_rotated: Arc::new(|_| {}),
                on_terminal_failure: Arc::new(move || {
                    dead_cb.store(true, Ordering::SeqCst);
                    terminal_calls_cb.fetch_add(1, Ordering::SeqCst);
                }),
            },
        );

        let started = tokio::time::Instant::now();
        // Launch 6 concurrent sends that all want to rotate against the dead peer.
        let results = futures_util::future::join_all((0..6u64).map(|seq| {
            let signer = Arc::clone(&signer);
            async move {
                sign_event_with_retry(&signer, || {
                    encode_event_checked(
                        "ping",
                        &json!({ "seq": seq }),
                        DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
                    )
                    .map_err(|e| e.to_string())
                })
                .await
            }
        }))
        .await;
        let elapsed = started.elapsed();

        // All 6 must fail with Terminal, invoking on_terminal_failure once,
        // and total time must be ~1x rotate_timeout (well below 6x = 720ms).
        assert!(
            elapsed < rotate_timeout * 3,
            "queued rotate_lock waiters must fail fast instead of amplifying N * rotate_timeout (elapsed={elapsed:?})"
        );
        assert_eq!(
            terminal_calls.load(Ordering::SeqCst),
            1,
            "only the first timed-out rotation should attempt and trip terminal failure"
        );
        for (i, res) in results.into_iter().enumerate() {
            let err = res.expect_err(&format!("send {i} must fail"));
            assert!(
                err.is_terminal(),
                "send {i} must return terminal failure, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn signer_identity_mismatch_during_rotation_trips_terminal_failure() {
        let (client_peer, _server_peer, initial_nonce, _real_server_key, pumps) =
            setup_in_memory_peer_pair(250).await;
        let terminal_calls = Arc::new(AtomicU64::new(0));
        let terminal_calls_cb = Arc::clone(&terminal_calls);

        // Pin a DIFFERENT expected server key so rotation observes a mismatch.
        let wrong_expected_key = "02".to_string() + &"ab".repeat(32);
        let signer = build_session_signer(
            Arc::clone(&client_peer),
            SessionSignerConfig {
                initial_session_nonce: initial_nonce,
                expected_server_key: wrong_expected_key,
                rotation_threshold: 1,
                rotation_interval: Duration::from_nanos(1),
                rotate_timeout: Duration::from_secs(5),
                last_inbound_ms: Arc::new(AtomicU64::new(now_ms())),
                rotation_count: Arc::new(AtomicU64::new(0)),
                dead: Arc::new(AtomicBool::new(false)),
                on_rotated: Arc::new(|_| {}),
                on_terminal_failure: Arc::new(move || {
                    terminal_calls_cb.fetch_add(1, Ordering::SeqCst);
                }),
            },
        );

        let err = sign_event_with_retry(&signer, || {
            encode_event_checked("ping", &json!({}), DEFAULT_MAX_EVENT_PAYLOAD_BYTES)
                .map_err(|e| e.to_string())
        })
        .await
        .expect_err("identity mismatch during rotation must fail");
        assert!(
            err.is_terminal(),
            "identity mismatch during rotation must be terminal"
        );
        assert!(
            err.into_message().contains("server identity key changed"),
            "error must report identity mismatch"
        );
        assert_eq!(
            terminal_calls.load(Ordering::SeqCst),
            1,
            "identity mismatch during rotation must trigger terminal teardown"
        );

        for pump in pumps {
            pump.abort();
        }
    }

    #[test]
    fn attributed_join_failed_evicts_both_joined_and_pending_joins_without_evicting_other_rooms() {
        // R3-P1-1 regression:
        // 1. Concurrent joins A (valid) and B (rejected) are both in flight.
        // 2. Attributed `joinFailed` for B arrives BEFORE `joinedRoom` for A.
        //    B must be removed from BOTH `joined` and `pending_joins` while A
        //    stays intact.
        // 3. A subsequent legacy room-less `joinFailed` (from an older server)
        //    must pop the next actual pending join (C), never stale B.
        let mut state = RoomMembershipState::default();
        assert!(state.begin_join("room-a").is_some());
        assert!(state.begin_join("room-b").is_some());
        assert!(state.begin_join("room-c").is_some());

        // Out-of-order attributed rejection for room-b.
        state.on_join_failed(Some("room-b"));
        assert!(!state.joined.contains_key("room-b"));
        assert!(state.joined.contains_key("room-a"));
        assert!(state.joined.contains_key("room-c"));
        assert!(
            state.pending_joins.iter().all(|(_, r)| r != "room-b"),
            "attributed joinFailed must also remove room-b from pending_joins"
        );

        // Confirm room-a.
        state.on_joined_room("room-a");
        assert!(state.joined.contains_key("room-a"));
        assert_eq!(state.pending_joins.len(), 1);
        assert_eq!(state.pending_joins[0].1, "room-c");

        // Legacy room-less joinFailed evicts room-c cleanly, leaving room-a intact.
        state.on_join_failed(None);
        assert!(!state.joined.contains_key("room-c"));
        assert!(state.joined.contains_key("room-a"));
        assert!(state.pending_joins.is_empty());

        // Oversized room truncated by server (> MAX_ROOM_ID_BYTES) is also evicted.
        let oversized = "x".repeat(MAX_ROOM_ID_BYTES + 32);
        assert!(state.begin_join(&oversized).is_some());
        let echoed_prefix = &oversized[..MAX_ROOM_ID_BYTES];
        state.on_join_failed(Some(echoed_prefix));
        assert!(!state.joined.contains_key(&oversized));
        assert!(state.pending_joins.is_empty());
    }

    #[test]
    fn fast_join_failed_during_in_flight_emit_never_leaves_rejected_room_joined() {
        // R3-P1-2 regression:
        // 1. `join_room` calls `begin_join("foreign")` BEFORE awaiting `emit`.
        // 2. On a fast loopback link, `joinFailed` arrives and invokes
        //    `on_join_failed(Some("foreign"))` BEFORE `emit` resumes.
        // 3. `emit` completes with Ok(()) — `join_room` does NOT re-insert.
        //    The keepalive snapshot must not contain "foreign", and a retry
        //    `begin_join("foreign")` must not be short-circuited as idempotent.
        let mut state = RoomMembershipState::default();
        let gen1 = state
            .begin_join("foreign-room")
            .expect("initial join attempt recorded");
        assert!(state.joined.contains_key("foreign-room"));

        // Duplicate concurrent join while in-flight is idempotent.
        assert!(state.begin_join("foreign-room").is_none());

        // Fast server rejection arrives while emit is still awaiting.
        state.on_join_failed(Some("foreign-room"));

        // After emit returns Ok(()), no re-insert occurs: keepalive sees nothing.
        assert!(
            state.snapshot_joined().is_empty(),
            "rejected room must never remain in joined set for keepalive"
        );
        assert!(state.pending_joins.is_empty());

        // A later retry is allowed (not blocked by stale idempotency entry),
        // and rolling back stale `gen1` cannot clobber the newer `gen2` join.
        let gen2 = state
            .begin_join("foreign-room")
            .expect("retry after rejection must be permitted");
        assert_ne!(gen1, gen2);
        state.rollback_join(gen1, "foreign-room");
        assert!(
            state.joined.contains_key("foreign-room"),
            "stale gen1 rollback must not clobber newer gen2 join"
        );

        // Rolling back matching `gen2` on emit error removes it cleanly.
        state.rollback_join(gen2, "foreign-room");
        assert!(state.joined.is_empty());
        assert!(state.pending_joins.is_empty());
    }
}
