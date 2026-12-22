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

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt;
use rust_socketio::asynchronous::{Client as SocketClient, ClientBuilder};
use rust_socketio::{Event, Payload, TransportType};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, Mutex, Notify};
use tokio::task::JoinHandle;

use async_trait::async_trait;
use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::error::AuthError;
use bsv::auth::peer::Peer;
use bsv::auth::transports::Transport;
use bsv::auth::types::{AuthMessage, MessageType, RequestedCertificateSet};
use bsv::wallet::interfaces::WalletInterface;

use crate::peer_session::VerifiedEvent;
use crate::wire::{
    decode_event_checked, encode_event, encode_event_checked, is_valid_identity_key,
    AUTH_MESSAGE_EVENT, DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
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
    pub event_name: Option<String>,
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
        }
    }
}

impl AuthSocketClientOptions {
    /// Preset for generic upstream `@bsv/authsocket` and `go-authsocket`
    /// servers that complete pure BRC-103 mutual auth without exchanging
    /// MessageBox `authenticated` / `authenticationSuccess` verbs.
    pub fn generic() -> Self {
        Self {
            require_authentication_success: false,
            ..Self::default()
        }
    }

    /// Set how long connection establishment waits for the server's signed
    /// `authenticationSuccess`, including any certificate authorization.
    pub fn set_authentication_success_timeout(&mut self, timeout: Duration) {
        assert!(
            !timeout.is_zero(),
            "authentication success timeout must be non-zero"
        );
        self.authentication_success_timeout = timeout;
    }

    /// The configured authentication-success timeout.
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
    pub fn allow_insecure_transport(&self) -> bool {
        self.allow_insecure_transport
    }

    /// Configure the maximum application event payload size in bytes (default:
    /// [`DEFAULT_MAX_EVENT_PAYLOAD_BYTES`], `0` disables the size cap).
    pub fn set_max_event_payload_bytes(&mut self, max_bytes: usize) {
        self.max_event_payload_bytes = max_bytes;
    }

    /// The configured maximum event payload size in bytes.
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
}

/// Validate a Socket.IO server URL before connecting (matches TS & Go):
/// - Rejects empty/control-char URLs and URLs exceeding [`MAX_SOCKET_URL_LENGTH`].
/// - Allows only `https`, `wss`, `http`, `ws` schemes.
/// - Rejects embedded credentials (`user:pass@host`) and `#fragment`s.
/// - Requires `https`/`wss` unless the host is exact loopback (`localhost`,
///   `127.0.0.1`, `[::1]`) or `allow_insecure_transport` is `true`.
pub fn validate_socket_url(raw: &str, allow_insecure_transport: bool) -> Result<(), ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::WebSocket(
            "server URL must not be empty".into(),
        ));
    }
    if trimmed.len() > MAX_SOCKET_URL_LENGTH {
        return Err(ClientError::WebSocket(format!(
            "server URL exceeds maximum length of {MAX_SOCKET_URL_LENGTH} bytes"
        )));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ClientError::WebSocket(
            "server URL contains control characters".into(),
        ));
    }
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err(ClientError::WebSocket(
            "server URL must include an explicit scheme (https://, wss://, http://, or ws://)"
                .into(),
        ));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let is_secure = match scheme.as_str() {
        "https" | "wss" => true,
        "http" | "ws" => false,
        _ => {
            return Err(ClientError::WebSocket(format!(
                "unsupported server URL scheme: {scheme}"
            )));
        }
    };
    if rest.contains('#') {
        return Err(ClientError::WebSocket(
            "server URL must not contain a fragment (#)".into(),
        ));
    }
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(ClientError::WebSocket(
            "server URL is missing a host".into(),
        ));
    }
    if authority.contains('@') {
        return Err(ClientError::WebSocket(
            "server URL must not contain embedded credentials".into(),
        ));
    }

    let host = if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err(ClientError::WebSocket(
                "server URL contains unterminated IPv6 literal".into(),
            ));
        };
        let after = &authority[end_bracket + 1..];
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(ClientError::WebSocket(
                    "server URL has malformed port after IPv6 literal".into(),
                ));
            };
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return Err(ClientError::WebSocket(
                    "server URL contains an invalid port".into(),
                ));
            }
        }
        &authority[..=end_bracket]
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(ClientError::WebSocket(
                "IPv6 hosts must be enclosed in brackets".into(),
            ));
        }
        if port_str.is_empty() || port_str.parse::<u16>().is_err() {
            return Err(ClientError::WebSocket(
                "server URL contains an invalid port".into(),
            ));
        }
        h
    } else {
        authority
    };

    if host.is_empty() {
        return Err(ClientError::WebSocket(
            "server URL is missing a host".into(),
        ));
    }

    let host_lower = host.to_ascii_lowercase();
    let is_loopback =
        host_lower == "localhost" || host_lower == "127.0.0.1" || host_lower == "[::1]";
    if !is_secure && !is_loopback && !allow_insecure_transport {
        return Err(ClientError::WebSocket(format!(
            "refusing insecure transport '{scheme}://' for non-loopback host '{host}'; use https:// or wss://, or opt in via set_allow_insecure_transport(true)"
        )));
    }
    Ok(())
}

/// Client-side errors.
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

type HandlerMap = Arc<Mutex<HashMap<String, Vec<RegisteredHandler>>>>;
type DisconnectHandlers = Arc<Mutex<Vec<DisconnectHandler>>>;
type AuthSuccessSender = Arc<Mutex<Option<oneshot::Sender<Result<(), String>>>>>;

/// Type-erased BRC-103 signer pinned to the exact handshake session nonce.
type Signer = Arc<
    dyn Fn(Vec<u8>) -> Pin<Box<dyn Future<Output = Result<AuthMessage, String>> + Send>>
        + Send
        + Sync,
>;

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

async fn fire_disconnect_once(
    notified: &AtomicBool,
    handlers: &DisconnectHandlers,
    on_error: &Option<ClientErrorHandler>,
) {
    if notified
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let callbacks: Vec<DisconnectHandler> = handlers.lock().await.clone();
    for cb in callbacks {
        if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| cb())) {
            let msg = panic_payload_message(payload.as_ref()).to_string();
            tracing::error!(panic = %msg, "authsocket: client on_disconnect handler panicked");
            report_client_error(
                on_error,
                format!("on_disconnect handler panicked: {msg}"),
                ClientErrorContext {
                    phase: ClientErrorPhase::Application,
                    event_name: Some("disconnect".into()),
                },
            );
        }
    }
}

/// Drop guard inside `connect_inner` ensuring that any early error return OR
/// caller-initiated future cancellation aborts every spawned task and tears
/// down the Socket.IO connection (fixes P1-2 task/socket leak).
struct ConnectAbortGuard {
    armed: bool,
    client: SocketClient,
    connected: Arc<AtomicBool>,
    dead: Arc<AtomicBool>,
    transport_error: Arc<Notify>,
    tasks: Vec<JoinHandle<()>>,
}

impl ConnectAbortGuard {
    fn new(
        client: SocketClient,
        connected: Arc<AtomicBool>,
        dead: Arc<AtomicBool>,
        transport_error: Arc<Notify>,
    ) -> Self {
        Self {
            armed: true,
            client,
            connected,
            dead,
            transport_error,
            tasks: Vec::new(),
        }
    }

    fn push_task(&mut self, handle: JoinHandle<()>) {
        self.tasks.push(handle);
    }

    fn disarm(mut self) -> Vec<JoinHandle<()>> {
        self.armed = false;
        std::mem::take(&mut self.tasks)
    }

    async fn abort_now(mut self) {
        self.armed = false;
        self.dead.store(true, Ordering::SeqCst);
        self.connected.store(false, Ordering::SeqCst);
        self.transport_error.notify_waiters();
        for task in self.tasks.drain(..) {
            task.abort();
        }
        let _ = self.client.disconnect().await;
    }
}

impl Drop for ConnectAbortGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.dead.store(true, Ordering::SeqCst);
        self.connected.store(false, Ordering::SeqCst);
        self.transport_error.notify_waiters();
        for task in self.tasks.drain(..) {
            task.abort();
        }
        let client = self.client.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = client.disconnect().await;
            });
        }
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

#[derive(Default)]
struct HandshakeGateState {
    pending: HashMap<String, tokio::time::Instant>,
    completed: std::collections::HashSet<String>,
}

#[derive(Default)]
struct HandshakeGate {
    state: parking_lot::Mutex<HandshakeGateState>,
    notify: Notify,
}

impl HandshakeGate {
    fn mark_initial_response(&self, your_nonce: &str) {
        let mut state = self.state.lock();
        if state.completed.contains(your_nonce) {
            return;
        }
        if state.pending.len() >= 256 {
            let now = tokio::time::Instant::now();
            state.pending.retain(|_, deadline| *deadline > now);
            if state.pending.len() >= 256 {
                state.pending.clear();
            }
        }
        state.pending.insert(
            your_nonce.to_string(),
            tokio::time::Instant::now() + INITIAL_RESPONSE_VERIFY_GRACE,
        );
    }

    fn mark_completed(&self, session_nonce: &str) {
        let mut state = self.state.lock();
        state.pending.remove(session_nonce);
        if state.completed.len() >= 256 {
            state.completed.clear();
        }
        state.completed.insert(session_nonce.to_string());
        drop(state);
        self.notify.notify_waiters();
    }

    fn mark_all_completed(&self) {
        let mut state = self.state.lock();
        if state.pending.is_empty() {
            return;
        }
        state.pending.clear();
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
        deferred: &[(String, AuthMessage)],
    ) -> Option<tokio::time::Instant> {
        let mut state = self.state.lock();
        let now = tokio::time::Instant::now();
        state.pending.retain(|_, deadline| *deadline > now);
        deferred
            .iter()
            .filter_map(|(nonce, _)| state.pending.get(nonce).copied())
            .min()
    }
}

/// Socket.IO transport adapter implementing the SDK's `Transport` trait.
pub struct SocketIOTransport {
    client: SocketClient,
    incoming_rx: Arc<Mutex<Option<mpsc::Receiver<AuthMessage>>>>,
    handshake_gate: Arc<HandshakeGate>,
}

impl SocketIOTransport {
    /// Create a new `SocketIOTransport` from an already-connected client and
    /// the receive end of the `on("authMessage")` channel.
    pub fn new(client: SocketClient, incoming_rx: mpsc::Receiver<AuthMessage>) -> Self {
        Self {
            client,
            incoming_rx: Arc::new(Mutex::new(Some(incoming_rx))),
            handshake_gate: Arc::new(HandshakeGate::default()),
        }
    }

    /// Notify this transport that the BRC-103 `InitialResponse` for
    /// `session_nonce` has completed verification and promoted the session to
    /// authenticated, immediately releasing any deferred certificate frames.
    pub fn notify_handshake_completed(&self, session_nonce: &str) {
        self.handshake_gate.mark_completed(session_nonce);
    }
}

#[async_trait]
impl Transport for SocketIOTransport {
    /// Serialize `message` as JSON and emit it on the `authMessage` event
    /// ([`auth_message_payload`]).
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
    fn subscribe(&self) -> mpsc::Receiver<AuthMessage> {
        let mut incoming_rx = self
            .incoming_rx
            .try_lock()
            .expect("subscribe() mutex should not be contended")
            .take()
            .expect("subscribe() can only be called once per SocketIOTransport");
        let (peer_tx, peer_rx) = mpsc::channel(64);
        let gate = self.handshake_gate.clone();
        tokio::spawn(async move {
            let mut deferred: Vec<(String, AuthMessage)> = Vec::new();
            let mut incoming_open = true;
            loop {
                let next_deadline = gate.expire_and_next_deadline(&deferred);
                if !deferred.is_empty() {
                    let mut remaining = Vec::with_capacity(deferred.len());
                    for (nonce, msg) in deferred.drain(..) {
                        if gate.is_pending(&nonce) {
                            remaining.push((nonce, msg));
                        } else if peer_tx.send(msg).await.is_err() {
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
                    _ = gate.notify.notified(), if !deferred.is_empty() => {}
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
                                    if peer_tx.send(msg).await.is_err() {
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
                                    if peer_tx.send(msg).await.is_err() {
                                        break;
                                    }
                                } else if peer_tx.send(msg).await.is_err() {
                                    break;
                                }
                            }
                            None => incoming_open = false,
                        }
                    }
                }
            }
        });
        peer_rx
    }
}

/// Extract an `AuthMessage` from a borrowed rust_socketio `Payload` (first Text
/// value).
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
    /// Type-erased BRC-103 signer pinned to the handshake session nonce.
    signer: Signer,
    /// Exact-match handlers: event name → ordered list of callbacks.
    handlers: HandlerMap,
    next_handler_id: AtomicU64,
    /// Fallback for events without an exact-match handler.
    fallback: Arc<Mutex<Option<FallbackHandler>>>,
    /// Disconnect listeners invoked once when the client dies or disconnects.
    disconnect_handlers: DisconnectHandlers,
    disconnect_notified: Arc<AtomicBool>,
    /// Rooms currently joined (idempotency on join_room; re-asserted in every
    /// keepalive probe so hub-side membership self-heals).
    joined_rooms: Arc<Mutex<HashSet<String>>>,
    /// True once authenticated AND the socket is live.
    connected: Arc<AtomicBool>,
    /// DEATH LATCH — set (never cleared) the moment any component declares the
    /// socket dead.
    dead: Arc<AtomicBool>,
    /// Monotonic millis of the last verified inbound frame.
    last_inbound_ms: Arc<AtomicU64>,
    /// Shared waker for Socket.IO `error` callback and keepalive shutdown.
    transport_error: Arc<Notify>,
    /// Spawned background task handles, aborted on `disconnect()` or `Drop`.
    tasks: parking_lot::Mutex<Vec<JoinHandle<()>>>,
    /// Maximum encoded/decoded application payload size in bytes.
    max_event_payload_bytes: usize,
    on_error: Option<ClientErrorHandler>,
    /// The server's verified BRC-103 identity key pinned from the handshake.
    server_identity_key: String,
}

impl Drop for AuthSocketClient {
    fn drop(&mut self) {
        self.dead.store(true, Ordering::SeqCst);
        self.connected.store(false, Ordering::SeqCst);
        self.transport_error.notify_waiters();
        for task in self.tasks.get_mut().drain(..) {
            task.abort();
        }
        let client = self.client.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = client.disconnect().await;
            });
        }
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
        validate_socket_url(url, options.allow_insecure_transport)?;
        if let Some(expected) = options.expected_server_identity_key.as_deref() {
            if !is_valid_identity_key(expected) {
                return Err(ClientError::Handshake(
                    "expected_server_identity_key is not a valid 66-hex compressed public key"
                        .into(),
                ));
            }
        }

        let certificate_provider_configured = certificate_provider.is_some();
        let handlers: HandlerMap = Arc::new(Mutex::new(HashMap::new()));
        let fallback: Arc<Mutex<Option<FallbackHandler>>> = Arc::new(Mutex::new(None));
        let disconnect_handlers: DisconnectHandlers = Arc::new(Mutex::new(Vec::new()));
        let disconnect_notified = Arc::new(AtomicBool::new(false));
        let joined_rooms: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        let connected = Arc::new(AtomicBool::new(false));
        let dead = Arc::new(AtomicBool::new(false));
        let last_inbound_ms = Arc::new(AtomicU64::new(now_ms()));
        let certificate_requested = Arc::new(AtomicBool::new(false));
        let pinned_server_key: Arc<parking_lot::RwLock<Option<String>>> =
            Arc::new(parking_lot::RwLock::new(None));

        // Incoming BRC-103 authMessage events → SocketIOTransport → Peer.
        let (auth_msg_tx, auth_msg_rx) = mpsc::channel(64);
        // authenticationSuccess oneshot (fired by the dispatcher).
        let (auth_success_tx, auth_success_rx) = oneshot::channel::<Result<(), String>>();
        let auth_success_shared: AuthSuccessSender = Arc::new(Mutex::new(Some(auth_success_tx)));

        let transport_error: Arc<Notify> = Arc::new(Notify::new());

        let conn_clone = connected.clone();
        let conn_close_clone = connected.clone();
        let dead_close_clone = dead.clone();
        let auth_failure_close = auth_success_shared.clone();
        let transport_error_cb = transport_error.clone();
        let disconnect_handlers_close = disconnect_handlers.clone();
        let disconnect_notified_close = disconnect_notified.clone();
        let on_error_close = options.on_error.clone();
        let on_error_auth = options.on_error.clone();
        let on_error_transport = options.on_error.clone();

        // Socket.IO connect-ack gate.
        let (connect_ready_tx, mut connect_ready_rx) = mpsc::channel::<()>(1);
        let connect_ready_tx_cb = connect_ready_tx.clone();

        let auth_msg_tx_clone = auth_msg_tx.clone();
        let last_inbound_for_auth = last_inbound_ms.clone();
        let certificate_requested_for_auth = certificate_requested.clone();
        let pinned_key_for_auth = pinned_server_key.clone();

        let client = ClientBuilder::new(url)
            .on(AUTH_MESSAGE_EVENT, move |payload, _socket| {
                let tx = auth_msg_tx_clone.clone();
                let last_inbound = last_inbound_for_auth.clone();
                let certificate_requested = certificate_requested_for_auth.clone();
                let pinned_key = pinned_key_for_auth.clone();
                let on_error = on_error_auth.clone();
                async move {
                    let Some(msg) = parse_auth_message_from_payload_owned(payload) else {
                        report_client_error(
                            &on_error,
                            "received unparseable authMessage payload".into(),
                            ClientErrorContext {
                                phase: ClientErrorPhase::Authentication,
                                event_name: Some(AUTH_MESSAGE_EVENT.into()),
                            },
                        );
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
                            ClientErrorContext {
                                phase: ClientErrorPhase::Authentication,
                                event_name: Some(AUTH_MESSAGE_EVENT.into()),
                            },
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
                                ClientErrorContext {
                                    phase: ClientErrorPhase::Authentication,
                                    event_name: Some(AUTH_MESSAGE_EVENT.into()),
                                },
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
                    // P2-3: Only stamp liveness here for valid non-foreign
                    // control frames; `General` frames stamp liveness in the
                    // dispatcher strictly AFTER cryptographic signature
                    // verification and pinned-key matching.
                    if msg.message_type != MessageType::General {
                        last_inbound.store(now_ms(), Ordering::SeqCst);
                    }
                    let _ = tx.send(msg).await;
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
                let disconnect_handlers = disconnect_handlers_close.clone();
                let disconnect_notified = disconnect_notified_close.clone();
                let on_error = on_error_close.clone();
                async move {
                    dead.store(true, Ordering::SeqCst);
                    conn.store(false, Ordering::SeqCst);
                    if let Some(tx) = auth_failure.lock().await.take() {
                        let _ =
                            tx.send(Err("socket closed before authenticationSuccess".to_string()));
                    }
                    fire_disconnect_once(&disconnect_notified, &disconnect_handlers, &on_error)
                        .await;
                }
                .boxed()
            })
            .on(Event::Error, move |payload, _socket| {
                let wake = transport_error_cb.clone();
                let on_error = on_error_transport.clone();
                async move {
                    report_client_error(
                        &on_error,
                        format!("transport error: {payload:?}"),
                        ClientErrorContext {
                            phase: ClientErrorPhase::Connection,
                            event_name: None,
                        },
                    );
                    wake.notify_one();
                }
                .boxed()
            })
            .transport_type(TransportType::Websocket)
            .reconnect(false)
            .connect()
            .await
            .map_err(|e| ClientError::WebSocket(e.to_string()))?;

        // Any failure or future cancellation from here on tears down the socket
        // and aborts every spawned task cleanly.
        let mut guard = ConnectAbortGuard::new(
            client.clone(),
            connected.clone(),
            dead.clone(),
            transport_error.clone(),
        );

        let transport = Arc::new(SocketIOTransport::new(client.clone(), auth_msg_rx));
        let peer = Arc::new(Peer::new(wallet, transport.clone()));

        let expects_server_certificates = options
            .requested_certificates
            .as_ref()
            .is_some_and(|r| !r.certifiers.is_empty());
        if let Some(requested) = options.requested_certificates.clone() {
            peer.set_certificates_to_request(requested);
        }
        let (server_certs_ready_tx, mut server_certs_ready_rx) = mpsc::channel::<()>(1);
        if expects_server_certificates || options.on_certificates_received.is_some() {
            let on_certs = options.on_certificates_received.clone();
            let on_error_cert = options.on_error.clone();
            let ready_tx = server_certs_ready_tx.clone();
            peer.listen_for_certificates_received(Arc::new(move |sender_key, certs| {
                let on_certs = on_certs.clone();
                let on_error_cert = on_error_cert.clone();
                let ready_tx = ready_tx.clone();
                Box::pin(async move {
                    if let Some(on_certs) = on_certs {
                        if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| {
                            on_certs(sender_key, certs)
                        })) {
                            let msg = panic_payload_message(payload.as_ref()).to_string();
                            tracing::error!(panic = %msg, "authsocket: on_certificates_received handler panicked");
                            report_client_error(
                                &on_error_cert,
                                format!("on_certificates_received handler panicked: {msg}"),
                                ClientErrorContext {
                                    phase: ClientErrorPhase::Authentication,
                                    event_name: None,
                                },
                            );
                        }
                    }
                    let _ = ready_tx.try_send(());
                    Ok(())
                })
            }));
        }

        // Drain and report the SDK error observer.
        let mut peer_errors = peer.on_error().expect("on_error take-once: fresh Peer");
        let on_error_peer = options.on_error.clone();
        guard.push_task(tokio::spawn(async move {
            while let Some(background) = peer_errors.recv().await {
                tracing::warn!(
                    message_type = ?background.message_type,
                    error = %background.error,
                    "authsocket: background peer dispatch failed"
                );
                report_client_error(
                    &on_error_peer,
                    background.error.to_string(),
                    ClientErrorContext {
                        phase: ClientErrorPhase::Authentication,
                        event_name: None,
                    },
                );
            }
        }));

        // Provider mode takes control of the SDK callback before the handshake.
        let (certificate_result_tx, mut certificate_result_rx) = mpsc::channel(1);
        if let Some(provider) = certificate_provider.clone() {
            let peer_for_certificates = peer.clone();
            let requested_flag = certificate_requested.clone();
            peer.listen_for_certificates_requested(Arc::new(move |verifier, requested| {
                requested_flag.store(true, Ordering::SeqCst);
                let provider = provider.clone();
                let peer = peer_for_certificates.clone();
                let result_tx = certificate_result_tx.clone();
                tokio::spawn(async move {
                    let result = match provider(verifier.clone(), requested).await {
                        Ok(certificates) => peer
                            .send_certificate_response(&verifier, certificates)
                            .await
                            .map_err(|error| error.to_string()),
                        Err(error) => Err(error),
                    };
                    let _ = result_tx.send(result).await;
                });
            }));
        }

        let general_msg_rx = peer
            .on_general_message()
            .expect("on_general_message take-once: fresh Peer");

        // Hold the first emit until the namespace connect-ack arrives.
        match tokio::time::timeout(CONNECT_ACK_TIMEOUT, connect_ready_rx.recv()).await {
            Ok(Some(())) => {}
            _ => {
                guard.abort_now().await;
                return Err(ClientError::WebSocket(
                    "Socket.IO connect-ack not received before timeout".into(),
                ));
            }
        }

        // Establish the BRC-103 session FIRST and derive the authoritative
        // server identity key & session nonce directly from the verified
        // PeerSession (PR #5 / P0-1 & P0-2).
        let session = match peer.get_authenticated_session("").await {
            Ok(session) => session,
            Err(e) => {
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
        };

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
            match tokio::time::timeout(
                options.authentication_success_timeout,
                server_certs_ready_rx.recv(),
            )
            .await
            {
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
            }
        }

        // If the server requested certificates and a provider is configured,
        // wait for the certificate response to be sent before emitting the
        // first application event.
        if certificate_provider_configured && certificate_requested.load(Ordering::SeqCst) {
            let cert_wait = match tokio::time::timeout(
                options.authentication_success_timeout,
                certificate_result_rx.recv(),
            )
            .await
            {
                Ok(Some(Ok(()))) => Ok(()),
                Ok(Some(Err(error))) => Err(format!("certificate provisioning failed: {error}")),
                Ok(None) => Err("certificate provider completion channel closed".into()),
                Err(_) => Err(format!(
                    "certificate response was not sent within {}s",
                    options.authentication_success_timeout.as_secs_f64()
                )),
            };
            if let Err(reason) = cert_wait {
                guard.abort_now().await;
                return Err(ClientError::Handshake(reason));
            }
        }

        // Type-erased signer pinned to the exact handshake `session_nonce`.
        let signer: Signer = {
            let peer_for_signer = peer.clone();
            let nonce = session_nonce.clone();
            Arc::new(move |payload: Vec<u8>| {
                let peer = peer_for_signer.clone();
                let nonce = nonce.clone();
                Box::pin(async move {
                    peer.create_general_message(&nonce, payload)
                        .await
                        .map_err(|e| e.to_string())
                })
                    as Pin<Box<dyn Future<Output = Result<AuthMessage, String>> + Send>>
            })
        };

        // Start dispatcher BEFORE emitting `authenticated` so no reply can race.
        {
            let auth_success_shared = auth_success_shared.clone();
            let handlers = handlers.clone();
            let fallback = fallback.clone();
            let connected_for_dispatch = connected.clone();
            let dead_for_dispatch = dead.clone();
            let last_inbound_for_dispatch = last_inbound_ms.clone();
            let expected_sender = server_identity_key.clone();
            let max_bytes = options.max_event_payload_bytes;
            let on_error_dispatch = options.on_error.clone();
            let client_for_dispatch = client.clone();
            let transport_error_dispatch = transport_error.clone();
            let disconnect_handlers_dispatch = disconnect_handlers.clone();
            let disconnect_notified_dispatch = disconnect_notified.clone();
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
                                    ClientErrorContext {
                                        phase: ClientErrorPhase::Authentication,
                                        event_name: None,
                                    },
                                );
                                continue;
                            }
                            // P2-3: Verified, server-pinned general message is
                            // authentic proof of life.
                            last_inbound_for_dispatch.store(now_ms(), Ordering::SeqCst);
                            let (event_name, data) =
                                match decode_event_checked(&payload_bytes, max_bytes) {
                                    Ok(decoded) => decoded,
                                    Err(err) => {
                                        tracing::warn!(
                                            error = %err,
                                            "authsocket client: invalid verified general event payload dropped"
                                        );
                                        report_client_error(
                                            &on_error_dispatch,
                                            err.to_string(),
                                            ClientErrorContext {
                                                phase: ClientErrorPhase::Application,
                                                event_name: None,
                                            },
                                        );
                                        continue;
                                    }
                                };
                            if event_name == "authenticationSuccess" {
                                connected_for_dispatch.store(true, Ordering::SeqCst);
                                let mut guard = auth_success_shared.lock().await;
                                if let Some(tx) = guard.take() {
                                    let _ = tx.send(Ok(()));
                                }
                            }

                            // Snapshot matching handlers and remove any `once`
                            // entries atomically before invoking callbacks.
                            let matched: Vec<RegisteredCallback> = {
                                let mut map = handlers.lock().await;
                                if let Some(entries) = map.get_mut(&event_name) {
                                    let callbacks =
                                        entries.iter().map(|e| e.callback.clone()).collect();
                                    entries.retain(|e| !e.once);
                                    if entries.is_empty() {
                                        map.remove(&event_name);
                                    }
                                    callbacks
                                } else {
                                    Vec::new()
                                }
                            };

                            let panicked = if !matched.is_empty() {
                                let mut panic_msg = None;
                                for cb in matched {
                                    let res = match cb {
                                        RegisteredCallback::Data(h) => {
                                            let data_clone = data.clone();
                                            std::panic::catch_unwind(AssertUnwindSafe(move || {
                                                h(data_clone);
                                            }))
                                        }
                                        RegisteredCallback::Verified(h) => {
                                            let ev = VerifiedEvent {
                                                sender: sender_key.clone(),
                                                event_name: event_name.clone(),
                                                data: data.clone(),
                                            };
                                            std::panic::catch_unwind(AssertUnwindSafe(move || {
                                                h(ev);
                                            }))
                                        }
                                    };
                                    if let Err(payload) = res {
                                        panic_msg =
                                            Some(panic_payload_message(payload.as_ref()).to_string());
                                        break;
                                    }
                                }
                                panic_msg
                            } else if let Some(f) = fallback.lock().await.clone() {
                                let ev_name = event_name.clone();
                                let data_clone = data.clone();
                                std::panic::catch_unwind(AssertUnwindSafe(move || {
                                    f(ev_name, data_clone);
                                }))
                                .err()
                                .map(|p| panic_payload_message(p.as_ref()).to_string())
                            } else {
                                None
                            };

                            if let Some(msg) = panicked {
                                tracing::error!(
                                    event = %event_name,
                                    panic = %msg,
                                    "authsocket client: event handler panicked — latching disconnect"
                                );
                                report_client_error(
                                    &on_error_dispatch,
                                    format!("event handler panicked: {msg}"),
                                    ClientErrorContext {
                                        phase: ClientErrorPhase::Application,
                                        event_name: Some(event_name),
                                    },
                                );
                                dead_for_dispatch.store(true, Ordering::SeqCst);
                                connected_for_dispatch.store(false, Ordering::SeqCst);
                                transport_error_dispatch.notify_waiters();
                                if let Some(tx) = auth_success_shared.lock().await.take() {
                                    let _ = tx.send(Err(format!("event handler panicked: {msg}")));
                                }
                                fire_disconnect_once(
                                    &disconnect_notified_dispatch,
                                    &disconnect_handlers_dispatch,
                                    &on_error_dispatch,
                                )
                                .await;
                                let _ = client_for_dispatch.disconnect().await;
                                break;
                            }
                        }
                        None => {
                            dead_for_dispatch.store(true, Ordering::SeqCst);
                            connected_for_dispatch.store(false, Ordering::SeqCst);
                            transport_error_dispatch.notify_waiters();
                            fire_disconnect_once(
                                &disconnect_notified_dispatch,
                                &disconnect_handlers_dispatch,
                                &on_error_dispatch,
                            )
                            .await;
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
            let auth_payload =
                encode_event("authenticated", &json!({ "identityKey": identity_key }));
            let auth_msg = match (signer)(auth_payload).await {
                Ok(signed) => signed,
                Err(e) => {
                    guard.abort_now().await;
                    return Err(ClientError::Handshake(e));
                }
            };
            if let Err(e) = emit_auth_message(&client, &auth_msg).await {
                guard.abort_now().await;
                return Err(ClientError::Handshake(e));
            }

            // Keepalive task.
            {
                let keepalive_signer = signer.clone();
                let keepalive_client = client.clone();
                let identity_for_keepalive = identity_key.to_string();
                let connected_for_keepalive = connected.clone();
                let dead_for_keepalive = dead.clone();
                let rooms_for_keepalive = joined_rooms.clone();
                let transport_error_keepalive = transport_error.clone();
                let disconnect_handlers_ka = disconnect_handlers.clone();
                let disconnect_notified_ka = disconnect_notified.clone();
                let on_error_ka = options.on_error.clone();
                guard.push_task(tokio::spawn(async move {
                    let mut interval = tokio::time::interval(KEEPALIVE_INTERVAL);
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
                        let rooms: Vec<String> = {
                            let guard = rooms_for_keepalive.lock().await;
                            guard.iter().cloned().collect()
                        };
                        let ping = encode_event(
                            "authenticated",
                            &json!({ "identityKey": identity_for_keepalive, "rooms": rooms }),
                        );
                        match keepalive_signer(ping).await {
                            Ok(signed) => {
                                if emit_auth_message(&keepalive_client, &signed).await.is_err() {
                                    dead_for_keepalive.store(true, Ordering::SeqCst);
                                    connected_for_keepalive.store(false, Ordering::SeqCst);
                                    fire_disconnect_once(
                                        &disconnect_notified_ka,
                                        &disconnect_handlers_ka,
                                        &on_error_ka,
                                    )
                                    .await;
                                    break;
                                }
                            }
                            Err(_) => {
                                dead_for_keepalive.store(true, Ordering::SeqCst);
                                connected_for_keepalive.store(false, Ordering::SeqCst);
                                fire_disconnect_once(
                                    &disconnect_notified_ka,
                                    &disconnect_handlers_ka,
                                    &on_error_ka,
                                )
                                .await;
                                break;
                            }
                        }
                    }
                }));
            }

            // Watchdog task.
            {
                let watchdog_last_inbound = last_inbound_ms.clone();
                let watchdog_connected = connected.clone();
                let watchdog_dead = dead.clone();
                let disconnect_handlers_wd = disconnect_handlers.clone();
                let disconnect_notified_wd = disconnect_notified.clone();
                let on_error_wd = options.on_error.clone();
                guard.push_task(tokio::spawn(async move {
                    let mut tick = tokio::time::interval(WATCHDOG_TICK);
                    loop {
                        tick.tick().await;
                        if watchdog_dead.load(Ordering::SeqCst) {
                            break;
                        }
                        if !watchdog_connected.load(Ordering::SeqCst) {
                            continue;
                        }
                        let last = watchdog_last_inbound.load(Ordering::SeqCst);
                        let elapsed = now_ms().saturating_sub(last);
                        if elapsed >= READ_DEADLINE.as_millis() as u64 {
                            watchdog_dead.store(true, Ordering::SeqCst);
                            watchdog_connected.store(false, Ordering::SeqCst);
                            tracing::warn!(
                                elapsed_ms = elapsed,
                                "authsocket: read deadline expired — socket declared half-open dead"
                            );
                            fire_disconnect_once(
                                &disconnect_notified_wd,
                                &disconnect_handlers_wd,
                                &on_error_wd,
                            )
                            .await;
                            break;
                        }
                    }
                }));
            }

            let authentication_success_timeout = authentication_success_wait_budget(
                certificate_requested.load(Ordering::SeqCst),
                options.authentication_success_timeout,
            );
            match tokio::time::timeout(authentication_success_timeout, auth_success_rx).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(reason))) => {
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
                Ok(Err(_)) => {
                    guard.abort_now().await;
                    return Err(ClientError::Handshake(
                        "auth success channel dropped".into(),
                    ));
                }
                Err(_) => {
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
            // Pure BRC-103 generic mode: mutual authentication is already
            // complete once `get_authenticated_session` returned.
            connected.store(true, Ordering::SeqCst);
        }

        let tasks = guard.disarm();

        Ok(Self {
            client,
            signer,
            handlers,
            next_handler_id: AtomicU64::new(1),
            fallback,
            disconnect_handlers,
            disconnect_notified,
            joined_rooms,
            connected,
            dead,
            last_inbound_ms,
            transport_error,
            tasks: parking_lot::Mutex::new(tasks),
            max_event_payload_bytes: options.max_event_payload_bytes,
            on_error: options.on_error,
            server_identity_key,
        })
    }

    /// True if the connection is currently authenticated and live.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst) && !self.dead.load(Ordering::SeqCst)
    }

    /// Milliseconds since the last verified inbound frame.
    pub fn ms_since_last_inbound(&self) -> u64 {
        now_ms().saturating_sub(self.last_inbound_ms.load(Ordering::SeqCst))
    }

    /// The server's verified BRC-103 identity key pinned from the handshake
    /// (66-char compressed pubkey hex).
    pub fn server_identity_key(&self) -> &str {
        &self.server_identity_key
    }

    /// Register an exact-match handler for a verified inbound event. Multiple
    /// handlers may be registered for the same event name and run in
    /// registration order.
    pub async fn on(&self, event_name: impl Into<String>, handler: EventHandler) {
        let _ = self.on_subscription(event_name, handler).await;
    }

    /// Register an exact-match handler and return its [`HandlerId`] so it can
    /// be removed individually with [`Self::off_subscription`].
    pub async fn on_subscription(
        &self,
        event_name: impl Into<String>,
        handler: EventHandler,
    ) -> HandlerId {
        let id = HandlerId(self.next_handler_id.fetch_add(1, Ordering::Relaxed));
        self.handlers
            .lock()
            .await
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
            .await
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
            .await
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
        self.handlers.lock().await.remove(event_name);
    }

    /// Remove one specific handler previously registered with
    /// [`Self::on_subscription`] or [`Self::once`]. Returns `true` if removed.
    pub async fn off_subscription(&self, id: HandlerId) -> bool {
        let mut map = self.handlers.lock().await;
        let mut removed = false;
        map.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|e| e.id != id);
            if entries.len() != before {
                removed = true;
            }
            !entries.is_empty()
        });
        removed
    }

    /// Register a listener invoked once when the socket disconnects or dies
    /// (TS/Go `onDisconnect` parity). If already dead, fires immediately.
    pub async fn on_disconnect(&self, handler: DisconnectHandler) {
        if self.dead.load(Ordering::SeqCst) {
            if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| handler())) {
                let msg = panic_payload_message(payload.as_ref()).to_string();
                tracing::error!(panic = %msg, "authsocket: client on_disconnect handler panicked");
            }
            return;
        }
        self.disconnect_handlers.lock().await.push(handler);
    }

    /// Register the fallback handler for verified events with no exact-match
    /// handler (`(event_name, data)`).
    pub async fn set_fallback(&self, handler: FallbackHandler) {
        *self.fallback.lock().await = Some(handler);
    }

    /// Sign an application event as a BRC-103 general message and emit it.
    pub async fn emit(&self, event_name: &str, data: &Value) -> Result<(), ClientError> {
        let payload = encode_event_checked(event_name, data, self.max_event_payload_bytes)
            .map_err(|e| {
                report_client_error(
                    &self.on_error,
                    e.to_string(),
                    ClientErrorContext {
                        phase: ClientErrorPhase::Send,
                        event_name: Some(event_name.to_string()),
                    },
                );
                ClientError::WebSocket(e.to_string())
            })?;
        let signed = (self.signer)(payload).await.map_err(|e| {
            report_client_error(
                &self.on_error,
                e.clone(),
                ClientErrorContext {
                    phase: ClientErrorPhase::Send,
                    event_name: Some(event_name.to_string()),
                },
            );
            ClientError::WebSocket(e)
        })?;
        if let Err(e) = emit_auth_message(&self.client, &signed).await {
            self.dead.store(true, Ordering::SeqCst);
            self.connected.store(false, Ordering::SeqCst);
            self.transport_error.notify_waiters();
            report_client_error(
                &self.on_error,
                e.clone(),
                ClientErrorContext {
                    phase: ClientErrorPhase::Send,
                    event_name: Some(event_name.to_string()),
                },
            );
            fire_disconnect_once(
                &self.disconnect_notified,
                &self.disconnect_handlers,
                &self.on_error,
            )
            .await;
            return Err(ClientError::WebSocket(e));
        }
        Ok(())
    }

    /// Join a room (idempotent). Sent as a signed `joinRoom` general message;
    /// the server only allows joining your own room.
    pub async fn join_room(&self, room_id: &str) -> Result<(), ClientError> {
        {
            let guard = self.joined_rooms.lock().await;
            if guard.contains(room_id) {
                return Ok(());
            }
        }
        self.emit("joinRoom", &json!(room_id)).await?;
        self.joined_rooms.lock().await.insert(room_id.to_string());
        Ok(())
    }

    /// Leave a room. Local state is torn down unconditionally before the wire
    /// emit, so a dead socket cannot leave stale membership behind.
    pub async fn leave_room(&self, room_id: &str) -> Result<(), ClientError> {
        self.joined_rooms.lock().await.remove(room_id);
        self.emit("leaveRoom", &json!(room_id)).await
    }

    /// Disconnect, abort background tasks, and clear all handlers/state
    /// (terminal — the death latch is set; this client can never report
    /// connected again).
    pub async fn disconnect(&self) -> Result<(), ClientError> {
        self.dead.store(true, Ordering::SeqCst);
        self.connected.store(false, Ordering::SeqCst);
        self.transport_error.notify_waiters();
        {
            let mut tasks = self.tasks.lock();
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        fire_disconnect_once(
            &self.disconnect_notified,
            &self.disconnect_handlers,
            &self.on_error,
        )
        .await;
        self.handlers.lock().await.clear();
        *self.fallback.lock().await = None;
        self.disconnect_handlers.lock().await.clear();
        self.joined_rooms.lock().await.clear();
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

        // Plaintext loopback hosts pass without opt-in.
        assert!(validate_socket_url("http://localhost:3000", false).is_ok());
        assert!(validate_socket_url("ws://127.0.0.1:8080/ns", false).is_ok());
        assert!(validate_socket_url("http://[::1]:9000", false).is_ok());

        // Plaintext non-loopback hosts fail closed by default (including
        // localhost-prefix spoofing!).
        assert!(validate_socket_url("http://example.com", false).is_err());
        assert!(validate_socket_url("ws://messagebox.babbage.systems", false).is_err());
        assert!(validate_socket_url("http://localhost.evil.com:3000", false).is_err());
        assert!(validate_socket_url("http://127.0.0.2:3000", false).is_err());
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
}
