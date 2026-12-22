//! socketioxide adapter — wires [`AuthSocketServer`] to a real Socket.IO
//! namespace (feature `server`).
//!
//! Ported from `rust-messagebox-server/src/ws.rs::setup_handlers`, minus the
//! application logic. The adapter owns exactly the protocol plumbing:
//!
//! - connect → [`AuthSocketServer::add_connection`] (fresh per-socket wallet
//!   from the caller-supplied factory).
//! - `"authMessage"` → parse → feed [`AuthSocketServer::on_auth_message_for`]. A
//!   per-connection pump emits outbound frames and handles **generic room verbs**
//!   (`authenticated`, `joinRoom` — including the "a client may only join its
//!   own room" check — and `leaveRoom`), and hand every other verified event to
//!   the caller-supplied [`AppDispatcher`].
//! - disconnect → [`AuthSocketServer::remove_connection_if_current`].
//!
//! Application verbs (e.g. the MessageBox `sendMessage`) stay in the consumer,
//! implemented on its [`AppDispatcher`]. Server→client pushes go through
//! [`emit_signed_to_socket`] / [`emit_signed_to_room`] — every one is a signed
//! BRC-103 general message; there are NO raw Socket.IO application events in
//! either direction (a raw event would be an authentication-bypass surface).

use std::any::Any;
use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::types::AuthMessage;
use bsv::wallet::interfaces::WalletInterface;
use futures_util::FutureExt;
use parking_lot::Mutex;
use serde_json::Value;
use socketioxide::extract::{SocketRef, TryData};
use socketioxide::handler::ConnectHandler;
use socketioxide::{SocketIo, SocketIoBuilder};
use tracing::{debug, error, info, warn};

use crate::peer_session::{PeerPumpReceivers, VerifiedEvent};
use crate::server::{
    maybe_shrink_map, AuthSocketServer, ConnectionId, RoomJoinError, ServerErrorContext,
    ServerErrorPhase, SharedAuthSocketServer, VerifiedEventSink, MAX_ROOM_ID_BYTES,
};
use crate::wire::AUTH_MESSAGE_EVENT;

/// Recommended Engine.IO `max_payload` size (5 MiB) for a `socketioxide`
/// server carrying BRC-103 `AuthMessage` frames.
///
/// `socketioxide` defaults to a 100 KB Engine.IO payload cap. Because BRC-103
/// `payload` and `signature` fields serialize as JSON `number[]` arrays (up to
/// ~4x worst-case expansion when every byte is `>= 100`, plus BRC-103 envelope
/// and signature metadata), 100 KB rejects application payloads larger than
/// ~25 KB and 4 MiB can reject worst-case 1 MiB payloads. Setting `max_payload`
/// to 5 MiB comfortably fits the default 1 MiB
/// (`DEFAULT_MAX_EVENT_PAYLOAD_BYTES`) application payload cap for all byte
/// distributions.
pub const RECOMMENDED_SOCKET_IO_MAX_PAYLOAD_BYTES: u64 = 5 * 1024 * 1024;

/// Default maximum time a socket registered in connect middleware may wait
/// without reaching the post-ACK connect handler before the pending-connection
/// reaper evicts it and releases its [`AuthSocketServer`] slot (M-3).
pub const DEFAULT_PENDING_CONNECT_TTL: Duration = Duration::from_secs(10);

/// Hard per-keepalive ceiling on room re-assertions when
/// [`AuthSocketServer::max_rooms_per_connection`] is set to `0` (unlimited),
/// bounding worst-case single-frame fan-in into `RoomIndex` (`R3-P2-3`).
pub const MAX_KEEPALIVE_ROOMS_PER_FRAME: usize = 1024;

const ERR_WEBSOCKET_INVALID_ROOM: &str = "ERR_WEBSOCKET_INVALID_ROOM";
const ERR_WEBSOCKET_ROOM_NOT_OWNED: &str = "ERR_WEBSOCKET_ROOM_NOT_OWNED";
const ERR_WEBSOCKET_ROOM_LIMIT_EXCEEDED: &str = "ERR_WEBSOCKET_ROOM_LIMIT_EXCEEDED";

type PendingConnections = Arc<Mutex<HashMap<Arc<str>, (ConnectionId, tokio::time::Instant)>>>;

/// Build a [`SocketIoBuilder`] preconfigured with
/// [`RECOMMENDED_SOCKET_IO_MAX_PAYLOAD_BYTES`] so 1 MiB application payloads
/// encoded as JSON `number[]` are not rejected at the Engine.IO layer.
#[must_use]
pub fn recommended_socket_io_builder() -> SocketIoBuilder {
    SocketIo::builder().max_payload(RECOMMENDED_SOCKET_IO_MAX_PAYLOAD_BYTES)
}

/// Configuration for [`attach_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachOptions {
    /// Handle the built-in MessageBox verbs (`authenticated`, `joinRoom`,
    /// `leaveRoom`) inside the adapter. Set to `false` for generic upstream
    /// `@bsv/authsocket` / `go-authsocket` servers where every verified event
    /// goes directly to [`AppDispatcher`]. Default: `true`.
    pub built_in_room_verbs: bool,
    /// Emit signed TS-parity failure events (`authenticationFailed`,
    /// `joinFailed`, `leaveFailed`) when built-in verbs or frame decoding fail
    /// on an authenticated socket. Default: `true`.
    pub emit_failure_events: bool,
    /// Maximum time a socket registered in connect middleware may sit in the
    /// pre-ACK `pending_connections` table before being reaped (M-3). When
    /// `None`, falls back to the server's configured handshake timeout or
    /// [`DEFAULT_PENDING_CONNECT_TTL`].
    pub pending_connect_ttl: Option<Duration>,
}

impl Default for AttachOptions {
    fn default() -> Self {
        Self {
            built_in_room_verbs: true,
            emit_failure_events: true,
            pending_connect_ttl: None,
        }
    }
}

impl AttachOptions {
    /// Generic BRC-103 mode: forwards all verified application events directly
    /// to [`AppDispatcher`] without intercepting `authenticated`, `joinRoom`,
    /// or `leaveRoom`.
    #[must_use]
    pub fn generic() -> Self {
        Self {
            built_in_room_verbs: false,
            emit_failure_events: true,
            pending_connect_ttl: None,
        }
    }

    /// Override the pre-ACK pending-connection reaper TTL.
    #[must_use]
    pub fn with_pending_connect_ttl(mut self, ttl: Duration) -> Self {
        self.pending_connect_ttl = Some(ttl);
        self
    }
}

/// Reap pre-ACK middleware registrations older than `ttl`, compacting the
/// pending map and freeing their [`AuthSocketServer`] slots so pre-ACK drops
/// cannot leak memory or starve `ConnectionLimits::max_total` (M-3).
fn reap_expired_pending_connections<W>(
    server: &AuthSocketServer<W>,
    pending: &PendingConnections,
    ttl: Duration,
) -> usize
where
    W: WalletInterface + 'static,
{
    let now = tokio::time::Instant::now();
    let expired: Vec<ConnectionId> = {
        let mut map = pending.lock();
        let mut stale = Vec::new();
        map.retain(|_, (cid, inserted_at)| {
            if now.saturating_duration_since(*inserted_at) >= ttl {
                stale.push(cid.clone());
                false
            } else {
                true
            }
        });
        if !stale.is_empty() {
            maybe_shrink_map(&mut map);
        }
        stale
    };
    let count = expired.len();
    for cid in expired {
        warn!(
            sid = %cid.socket_id(),
            generation = cid.generation(),
            ttl_ms = ttl.as_millis(),
            "authsocket: reaping orphaned pre-ACK pending connection"
        );
        let _ = server.remove_connection_if_current(&cid);
    }
    count
}

fn ensure_pending_reaper_started<W>(
    started: &AtomicBool,
    server: &Arc<AuthSocketServer<W>>,
    pending: &PendingConnections,
    ttl: Duration,
) where
    W: WalletInterface + Send + Sync + 'static,
{
    if started.load(Ordering::Acquire) {
        return;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    if started
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let weak_server = Arc::downgrade(server);
    let pending = Arc::clone(pending);
    let tick = (ttl / 2).clamp(Duration::from_millis(10), Duration::from_secs(5));
    let handle = runtime.spawn(async move {
        let mut interval = tokio::time::interval(tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            interval.tick().await;
            let Some(server) = weak_server.upgrade() else {
                break;
            };
            let _ = reap_expired_pending_connections(&server, &pending, ttl);
        }
    });
    server.register_background_task(handle.abort_handle());
}

/// Consumer hook for verified application events the adapter does not handle
/// itself (everything except `authenticated`/`joinRoom`/`leaveRoom` when
/// [`AttachOptions::built_in_room_verbs`] is enabled).
///
/// `event.sender` is the cryptographically verified sender key, and the
/// socket's identity has already been recorded from it — so
/// `server.identity_key(socket_id)` is safe to trust inside the dispatcher.
#[async_trait::async_trait]
pub trait AppDispatcher<W: WalletInterface + 'static>: Send + Sync {
    async fn dispatch(
        &self,
        io: &SocketIo,
        server: &AuthSocketServer<W>,
        socket: &SocketRef,
        event: VerifiedEvent,
    );
}

/// Attach the authsocket protocol to the root (`"/"`) namespace with default
/// [`AttachOptions`] (built-in room verbs and signed failure events enabled).
pub fn attach<W, F, D>(
    io: &SocketIo,
    server: SharedAuthSocketServer<W>,
    wallet_factory: F,
    dispatcher: Arc<D>,
) where
    W: WalletInterface + Send + Sync + 'static,
    F: Fn() -> Result<W, String> + Send + Sync + 'static,
    D: AppDispatcher<W> + ?Sized + 'static,
{
    attach_with_options(
        io,
        server,
        wallet_factory,
        dispatcher,
        AttachOptions::default(),
    );
}

/// Attach the authsocket protocol to the root (`"/"`) namespace with explicit
/// [`AttachOptions`].
///
/// `wallet_factory` builds the per-connection server wallet (e.g. a
/// `ProtoWallet` over the server private key). `dispatcher` receives verified
/// app events. Configure certificate, identity, connection-limit, and timeout
/// policies on `server` before calling `attach_with_options`.
///
/// Connection registration, `authMessage` listener attachment, and disconnect
/// listener attachment run in a `socketioxide` connect middleware **before**
/// the namespace `CONNECT` ack (`40{sid}`) is transmitted, eliminating the
/// post-connect pipelining race for fast clients (P1-3).
pub fn attach_with_options<W, F, D>(
    io: &SocketIo,
    server: SharedAuthSocketServer<W>,
    wallet_factory: F,
    dispatcher: Arc<D>,
    options: AttachOptions,
) where
    W: WalletInterface + Send + Sync + 'static,
    F: Fn() -> Result<W, String> + Send + Sync + 'static,
    D: AppDispatcher<W> + ?Sized + 'static,
{
    let wallet_factory = Arc::new(wallet_factory);
    let pending_connections: PendingConnections = Arc::new(Mutex::new(HashMap::new()));
    let pending_ttl = options.pending_connect_ttl.unwrap_or_else(|| {
        server
            .handshake_timeout()
            .map_or(DEFAULT_PENDING_CONNECT_TTL, |ht| {
                ht.min(DEFAULT_PENDING_CONNECT_TTL)
            })
    });
    let reaper_started = Arc::new(AtomicBool::new(false));
    ensure_pending_reaper_started(&reaper_started, &server, &pending_connections, pending_ttl);

    let mw_server = server.clone();
    let mw_wallet_factory = wallet_factory.clone();
    let mw_pending = pending_connections.clone();
    let mw_reaper_started = reaper_started.clone();

    // Extract `SocketIo` per connect instead of capturing `io.clone()` in the
    // namespace handler closure: capturing `SocketIo` inside its own namespace
    // handler creates an unbreakable `SocketIo -> Client -> Namespace ->
    // connect_handler -> SocketIo` reference cycle that leaks the entire server
    // and dispatcher on drop (M-4).
    let connect_handler = (move |socket: SocketRef, io_handle: SocketIo| {
        let sid = socket.id.to_string();
        let removed = {
            let mut pending = pending_connections.lock();
            let entry = pending.remove(sid.as_str());
            if entry.is_some() {
                maybe_shrink_map(&mut pending);
            }
            entry
        };
        let Some((connection_id, _)) = removed else {
            warn!(sid = %sid, "authsocket: missing pre-registered connection id — closing socket");
            socket.disconnect().ok();
            return;
        };

        // Half-configuration is a connection-time terminal error. Pending
        // lifetime is bounded inside the transport-agnostic pump.
        if let Some(authorization) = server.certificate_authorization_for(&connection_id) {
            if let Some(reason) = authorization.rejection_reason() {
                warn!(sid = %sid, reason = %reason,
                    "authsocket: certificate configuration rejected connection — closing socket");
                if server.remove_connection_if_current(&connection_id) {
                    socket.disconnect().ok();
                }
                return;
            }
        }

        let Some(receivers) = server.take_pump_receivers_for(&connection_id) else {
            warn!(sid = %sid, "authsocket: connection pump receivers unavailable");
            if server.remove_connection_if_current(&connection_id) {
                socket.disconnect().ok();
            }
            return;
        };
        let weak_server = Arc::downgrade(&server);
        let sink_io = io_handle;
        let sink_socket = socket.clone();
        let sink_dispatcher = Arc::downgrade(&dispatcher);
        let sink_server = weak_server.clone();
        let sink: VerifiedEventSink = Arc::new(move |batch| {
            let io = sink_io.clone();
            let socket = sink_socket.clone();
            let dispatcher = sink_dispatcher.clone();
            let server = sink_server.clone();
            let connection_id = batch.connection_id().clone();
            let events = batch.into_events();
            Box::pin(async move {
                let sid = connection_id.socket_id();
                let Some(dispatcher) = dispatcher.upgrade() else {
                    error!(sid = %sid, count = events.len(),
                        "authsocket: verified events dropped because dispatcher is unavailable");
                    if let Some(server) = server.upgrade() {
                        if server.remove_connection_if_current(&connection_id) {
                            socket.disconnect().ok();
                        }
                    }
                    return;
                };
                let dispatch = dispatch_admitted_events(
                    &io,
                    &server,
                    &connection_id,
                    &socket,
                    events,
                    dispatcher.as_ref(),
                    options,
                );
                if let Err(payload) = AssertUnwindSafe(dispatch).catch_unwind().await {
                    let msg = panic_message(payload.as_ref()).to_string();
                    error!(sid = %sid, panic = %msg,
                        "authsocket: verified-event dispatcher panicked — closing connection");
                    if let Some(server) = server.upgrade() {
                        server.report_error(
                            format!("dispatcher panicked: {msg}"),
                            ServerErrorContext {
                                phase: ServerErrorPhase::Application,
                                socket_id: Some(sid.to_string()),
                                event_name: None,
                            },
                        );
                        if server.remove_connection_if_current(&connection_id) {
                            socket.disconnect().ok();
                        }
                    }
                }
            })
        });
        // Register the sink weakly on `Connection`: `run_socket_connection_pump`
        // strongly owns `sink` for the pump's lifetime, avoiding a cross-crate
        // `AuthSocketServer -> Connection -> sink -> SocketRef/SocketIo ->
        // Namespace -> connect_handler -> AuthSocketServer` reference cycle (M-4).
        if !server.set_weak_verified_event_sink_for(&connection_id, &sink) {
            warn!(sid = %sid, "authsocket: connection replaced before sink registration");
            return;
        }
        tokio::spawn(run_socket_connection_pump(
            weak_server,
            socket,
            sid,
            receivers,
            Arc::downgrade(&dispatcher),
            sink,
        ));
    })
    .with(move |socket: SocketRef| {
        ensure_pending_reaper_started(&mw_reaper_started, &mw_server, &mw_pending, pending_ttl);

        let sid = socket.id.to_string();
        info!(sid = %sid, "authsocket: new Socket.IO connection");

        // Register the BRC-103 session for this socket BEFORE socketioxide
        // sends the namespace CONNECT ack (`40{sid}`), enforcing
        // `ConnectionLimits::max_total` before allocating pump resources.
        let wallet = match mw_wallet_factory() {
            Ok(wallet) => wallet,
            Err(e) => {
                warn!(sid = %sid, error = %e, "authsocket: wallet factory failed — rejecting connect");
                mw_server.report_error(
                    e.clone(),
                    ServerErrorContext {
                        phase: ServerErrorPhase::Connection,
                        socket_id: Some(sid),
                        event_name: None,
                    },
                );
                return Err(e);
            }
        };
        let Some(connection_id) = mw_server.try_add_connection(&sid, wallet) else {
            warn!(sid = %sid, "authsocket: connection limit reached — rejecting connect");
            mw_server.report_error(
                "total connection limit exceeded",
                ServerErrorContext {
                    phase: ServerErrorPhase::Connection,
                    socket_id: Some(sid),
                    event_name: None,
                },
            );
            return Err("total connection limit exceeded".to_string());
        };

        // Per-socket handlers capture `Weak<AuthSocketServer>` so a stuck or
        // retained socketioxide `Socket` can never form a strong ownership
        // cycle back to `AuthSocketServer` (M-4).
        let server_msg: Weak<AuthSocketServer<W>> = Arc::downgrade(&mw_server);
        let server_dc: Weak<AuthSocketServer<W>> = Arc::downgrade(&mw_server);
        let pending_dc = mw_pending.clone();
        let connection_id_msg = connection_id.clone();
        let connection_id_dc = connection_id.clone();

        // --- authMessage (BRC-103 mutual auth + general message routing) ---
        //
        // Installed in middleware BEFORE `40{sid}` is sent so fast clients
        // pipelining `InitialRequest` immediately after connect never drop a
        // frame (P1-3). Deserialize directly into `AuthMessage` via
        // `TryData<AuthMessage>` without an intermediate `serde_json::Value`.
        socket.on(
            AUTH_MESSAGE_EVENT,
            move |socket: SocketRef, TryData(incoming): TryData<AuthMessage>| {
                let server = server_msg.clone();
                let connection_id = connection_id_msg.clone();
                async move {
                    let Some(server) = server.upgrade() else {
                        socket.disconnect().ok();
                        return;
                    };
                    let sid = socket.id.to_string();
                    let incoming = match incoming {
                        Ok(m) => m,
                        Err(e) => {
                            warn!(sid = %sid, error = %e,
                                "authsocket: invalid authMessage payload — closing connection");
                            server.report_error(
                                format!("invalid authMessage payload: {e}"),
                                ServerErrorContext {
                                    phase: ServerErrorPhase::Authentication,
                                    socket_id: Some(sid),
                                    event_name: Some(AUTH_MESSAGE_EVENT.to_string()),
                                },
                            );
                            if options.emit_failure_events {
                                emit_signed_to_socket_for(
                                    &socket,
                                    &server,
                                    &connection_id,
                                    "authenticationFailed",
                                    &serde_json::json!({ "reason": "Invalid authMessage payload" }),
                                )
                                .await;
                            }
                            // Fail closed on malformed frames (P1-2).
                            if server.remove_connection_if_current(&connection_id) {
                                socket.disconnect().ok();
                            }
                            return;
                        }
                    };

                    server.on_auth_message_for(&connection_id, incoming).await;

                    // Immediate post-frame rejection check (C-6): disconnect
                    // promptly when handshake cap, queue cap, or certificate
                    // rejection marks the connection terminal.
                    if server.is_rejected_for(&connection_id)
                        && server.remove_connection_if_current(&connection_id)
                    {
                        socket.disconnect().ok();
                    }
                }
            },
        );

        // Record the pending entry BEFORE registering `on_disconnect` so an
        // immediate pre-ACK disconnect cannot race ahead of insertion and leave
        // an orphaned entry behind until the reaper runs (P2-10).
        mw_pending.lock().insert(
            connection_id.socket_id_arc(),
            (connection_id, tokio::time::Instant::now()),
        );

        // --- disconnect ---
        socket.on_disconnect(
            move |socket: SocketRef, reason: socketioxide::socket::DisconnectReason| {
                let server = server_dc.clone();
                let pending = pending_dc.clone();
                let connection_id = connection_id_dc.clone();
                async move {
                    let sid = socket.id.to_string();
                    {
                        let mut pending = pending.lock();
                        if pending.remove(sid.as_str()).is_some() {
                            maybe_shrink_map(&mut pending);
                        }
                    }
                    if let Some(server) = server.upgrade() {
                        let _ = server.remove_connection_if_current(&connection_id);
                    }
                    info!(sid = %sid, reason = ?reason, "authsocket: client disconnected");
                }
            },
        );

        Ok(())
    });

    io.ns("/", connect_handler);
}

async fn run_socket_connection_pump<W, D>(
    server: std::sync::Weak<AuthSocketServer<W>>,
    socket: SocketRef,
    sid: String,
    receivers: PeerPumpReceivers,
    _dispatcher: std::sync::Weak<D>,
    _certificate_sink: VerifiedEventSink,
) where
    W: WalletInterface + Send + Sync + 'static,
    D: AppDispatcher<W> + ?Sized + 'static,
{
    let Some(server) = server.upgrade() else {
        warn!(sid = %sid, "authsocket: connection pump lost its server — closing socket");
        socket.disconnect().ok();
        return;
    };
    let Some(connection_id) = receivers.connection_id().cloned() else {
        error!(sid = %sid, "authsocket: pump receivers missing connection id — closing socket");
        socket.disconnect().ok();
        return;
    };
    let emit_socket = socket.clone();
    let emit_sid = sid.clone();
    let pump = server.run_connection_pump(&sid, receivers, move |message| {
        let socket = emit_socket.clone();
        let sid = emit_sid.clone();
        async move {
            emit_frame(&socket, &sid, &message);
        }
    });
    match AssertUnwindSafe(pump).catch_unwind().await {
        Ok(Ok(())) => {
            debug!(sid = %sid, "authsocket: connection pump exited");
        }
        Ok(Err(error)) => {
            warn!(sid = %sid, error = %error, "authsocket: connection pump stopped");
        }
        Err(payload) => {
            error!(sid = %sid, panic = %panic_message(payload.as_ref()),
                "authsocket: connection pump panicked — closing connection");
        }
    }

    // No pump exit may leave an inert connection registered as live. This is
    // intentionally idempotent with both the disconnect callback and the
    // dispatcher-panic cleanup above.
    let superseded = server.is_connection_superseded(&connection_id);
    if server.remove_connection_if_current(&connection_id) || !superseded {
        if let Err(error) = socket.disconnect() {
            warn!(sid = %sid, error = %error,
                "authsocket: failed to disconnect socket during pump teardown");
        }
    } else {
        debug!(sid = %sid, generation = connection_id.generation(),
            "authsocket: superseded pump exited without touching current connection");
    }
}

#[cfg(test)]
async fn run_connection_pump<W, D>(
    _io: SocketIo,
    server: std::sync::Weak<AuthSocketServer<W>>,
    sid: String,
    receivers: PeerPumpReceivers,
    _dispatcher: std::sync::Weak<D>,
    _certificate_sink: VerifiedEventSink,
) where
    W: WalletInterface + Send + Sync + 'static,
    D: AppDispatcher<W> + ?Sized + 'static,
{
    let Some(server) = server.upgrade() else {
        return;
    };
    let Some(connection_id) = receivers.connection_id().cloned() else {
        return;
    };
    let _ = server
        .run_connection_pump(&sid, receivers, |_| async {})
        .await;
    let _ = server.remove_connection_if_current(&connection_id);
}

fn panic_message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload")
}

async fn dispatch_admitted_events<W>(
    io: &SocketIo,
    server: &std::sync::Weak<AuthSocketServer<W>>,
    connection_id: &ConnectionId,
    socket: &SocketRef,
    events: Vec<VerifiedEvent>,
    dispatcher: &(impl AppDispatcher<W> + ?Sized),
    options: AttachOptions,
) where
    W: WalletInterface + Send + Sync + 'static,
{
    let sid = connection_id.socket_id();
    let Some(server) = server.upgrade() else {
        error!(sid = %sid, count = events.len(),
            "authsocket: admitted events dropped because server is unavailable");
        return;
    };
    if !server.is_current_connection(connection_id) {
        debug!(sid = %sid, generation = connection_id.generation(), count = events.len(),
            "authsocket: superseded verified-event batch dropped");
        return;
    }
    if server.is_rejected_for(connection_id) {
        let reason = server
            .certificate_authorization_for(connection_id)
            .and_then(|a| a.rejection_reason().map(str::to_string))
            .unwrap_or_else(|| "connection rejected by policy".into());
        warn!(sid = %sid, reason = %reason,
            "authsocket: connection rejected — closing socket");
        if server.remove_connection_if_current(connection_id) {
            socket.clone().disconnect().ok();
        }
        return;
    }
    for event in events {
        if !server.is_current_connection(connection_id) {
            debug!(sid = %sid, generation = connection_id.generation(),
                "authsocket: remaining superseded verified events dropped");
            return;
        }
        handle_verified_event(
            io,
            &server,
            connection_id,
            socket,
            sid,
            event,
            dispatcher,
            options,
        )
        .await;
    }
}

/// The own-room rule: a socket may only ever be placed in `{identityKey}` or
/// `{identityKey}-{messageBox}`. Zero-allocation prefix + delimiter check
/// (`R3-P2-1`).
fn owns_room(identity: &str, room_id: &str) -> bool {
    !identity.is_empty()
        && room_id
            .strip_prefix(identity)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
}

/// Effective per-keepalive room re-assertion limit (`R3-P2-3`). When
/// `max_rooms_per_connection` is disabled (`0`), keepalive still bounds each
/// individual frame to [`MAX_KEEPALIVE_ROOMS_PER_FRAME`].
fn keepalive_room_iter_limit(max_rooms: usize) -> usize {
    if max_rooms > 0 {
        max_rooms
    } else {
        MAX_KEEPALIVE_ROOMS_PER_FRAME
    }
}

/// Build a signed `joinFailed` / `leaveFailed` payload carrying `roomId`,
/// `code`, and `reason` for TS `MessageBoxClient` & Rust `AuthSocketClient`
/// room attribution (`R3-P1-1`, `R3-P2-2`).
///
/// Oversized untrusted room identifiers are truncated at a UTF-8 character
/// boundary `<= MAX_ROOM_ID_BYTES` so arbitrary payloads are never echoed back
/// verbatim.
fn room_failure_payload(room_id: &str, code: &str, reason: &str) -> Value {
    let echoed_room = if room_id.len() <= MAX_ROOM_ID_BYTES {
        room_id
    } else {
        let mut end = MAX_ROOM_ID_BYTES;
        while !room_id.is_char_boundary(end) {
            end -= 1;
        }
        &room_id[..end]
    };
    serde_json::json!({
        "roomId": echoed_room,
        "code": code,
        "reason": reason,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_verified_event<W>(
    io: &SocketIo,
    server: &AuthSocketServer<W>,
    connection_id: &ConnectionId,
    socket: &SocketRef,
    sid: &str,
    ev: VerifiedEvent,
    dispatcher: &(impl AppDispatcher<W> + ?Sized),
    options: AttachOptions,
) where
    W: WalletInterface + Send + Sync + 'static,
{
    if !options.built_in_room_verbs {
        dispatcher.dispatch(io, server, socket, ev).await;
        return;
    }

    match ev.event_name.as_str() {
        "authenticated" => {
            // Identity was recorded from the verified sender before dispatch.
            // Confirm with a signed authenticationSuccess (the authsocket
            // contract — never a raw event). Also serves as the keepalive
            // reply that refreshes the client's read deadline.
            let Some(identity) = server.identity_key_for(connection_id) else {
                warn!(sid = %sid, "authsocket: authenticated event without a verified identity");
                if options.emit_failure_events {
                    emit_signed_to_socket_for(
                        socket,
                        server,
                        connection_id,
                        "authenticationFailed",
                        &serde_json::json!({ "reason": "Authentication failed" }),
                    )
                    .await;
                }
                return;
            };
            // Presence self-heal: the keepalive carries the rooms the client
            // believes it belongs to; re-assert each membership (same own-room
            // rule as joinRoom, bounded by `MAX_ROOM_ID_BYTES`,
            // `max_rooms_per_connection`, and `MAX_KEEPALIVE_ROOMS_PER_FRAME`).
            if let Some(rooms) = ev.data.get("rooms").and_then(Value::as_array) {
                let max_rooms = server.max_rooms_per_connection();
                let room_iter_limit = keepalive_room_iter_limit(max_rooms);
                if rooms.len() > room_iter_limit {
                    warn!(
                        sid = %sid,
                        requested = rooms.len(),
                        cap = room_iter_limit,
                        "authsocket: keepalive rooms array exceeds per-frame cap; truncating"
                    );
                }
                for room_id in rooms.iter().take(room_iter_limit).filter_map(Value::as_str) {
                    if room_id.is_empty() || room_id.len() > MAX_ROOM_ID_BYTES {
                        continue;
                    }
                    if !owns_room(&identity, room_id) {
                        warn!(sid = %sid, room = %room_id,
                            "authsocket: keepalive room re-assert rejected — identity mismatch");
                        continue;
                    }
                    match server.try_join_room_for(connection_id, room_id) {
                        Ok(()) | Err(RoomJoinError::InvalidRoomId) => {}
                        Err(RoomJoinError::LimitExceeded) => {
                            warn!(
                                sid = %sid,
                                cap = max_rooms,
                                "authsocket: keepalive room re-assert hit per-connection room cap"
                            );
                            break;
                        }
                        Err(RoomJoinError::ConnectionInactive) => return,
                    }
                }
            }
            emit_signed_to_socket_for(
                socket,
                server,
                connection_id,
                "authenticationSuccess",
                &serde_json::json!({ "status": "success", "identityKey": identity }),
            )
            .await;
            debug!(sid = %sid, "authsocket: signed authenticationSuccess sent");
        }
        "joinRoom" => {
            let room_id = ev.data.as_str().unwrap_or("");
            if room_id.is_empty() || room_id.len() > MAX_ROOM_ID_BYTES {
                warn!(
                    sid = %sid,
                    len = room_id.len(),
                    max = MAX_ROOM_ID_BYTES,
                    "authsocket: joinRoom with invalid room id"
                );
                if options.emit_failure_events {
                    emit_signed_to_socket_for(
                        socket,
                        server,
                        connection_id,
                        "joinFailed",
                        &room_failure_payload(
                            room_id,
                            ERR_WEBSOCKET_INVALID_ROOM,
                            "Invalid room ID",
                        ),
                    )
                    .await;
                }
                return;
            }
            let admitted = server
                .identity_key_for(connection_id)
                .is_some_and(|key| owns_room(&key, room_id));
            if !admitted {
                warn!(sid = %sid, room = %room_id,
                    "authsocket: joinRoom rejected — identity mismatch");
                if options.emit_failure_events {
                    emit_signed_to_socket_for(
                        socket,
                        server,
                        connection_id,
                        "joinFailed",
                        &room_failure_payload(
                            room_id,
                            ERR_WEBSOCKET_ROOM_NOT_OWNED,
                            "You may only join your own room",
                        ),
                    )
                    .await;
                }
                return;
            }
            match server.try_join_room_for(connection_id, room_id) {
                Ok(()) => {}
                Err(RoomJoinError::InvalidRoomId) => {
                    if options.emit_failure_events {
                        emit_signed_to_socket_for(
                            socket,
                            server,
                            connection_id,
                            "joinFailed",
                            &room_failure_payload(
                                room_id,
                                ERR_WEBSOCKET_INVALID_ROOM,
                                "Invalid room ID",
                            ),
                        )
                        .await;
                    }
                    return;
                }
                Err(RoomJoinError::LimitExceeded) => {
                    warn!(
                        sid = %sid,
                        cap = server.max_rooms_per_connection(),
                        "authsocket: joinRoom rejected — per-connection room limit exceeded"
                    );
                    if options.emit_failure_events {
                        emit_signed_to_socket_for(
                            socket,
                            server,
                            connection_id,
                            "joinFailed",
                            &room_failure_payload(
                                room_id,
                                ERR_WEBSOCKET_ROOM_LIMIT_EXCEEDED,
                                "Room limit exceeded",
                            ),
                        )
                        .await;
                    }
                    return;
                }
                Err(RoomJoinError::ConnectionInactive) => return,
            }
            debug!(sid = %sid, room = %room_id, "authsocket: joined room");
            emit_signed_to_socket_for(
                socket,
                server,
                connection_id,
                "joinedRoom",
                &serde_json::json!({ "roomId": room_id }),
            )
            .await;
        }
        "leaveRoom" => {
            let room_id = ev.data.as_str().unwrap_or("");
            if room_id.is_empty() || room_id.len() > MAX_ROOM_ID_BYTES {
                warn!(
                    sid = %sid,
                    len = room_id.len(),
                    max = MAX_ROOM_ID_BYTES,
                    "authsocket: leaveRoom with invalid room id"
                );
                if options.emit_failure_events {
                    emit_signed_to_socket_for(
                        socket,
                        server,
                        connection_id,
                        "leaveFailed",
                        &room_failure_payload(
                            room_id,
                            ERR_WEBSOCKET_INVALID_ROOM,
                            "Invalid room ID",
                        ),
                    )
                    .await;
                }
                return;
            }
            if !server.leave_room_for(connection_id, room_id) {
                return;
            }
            debug!(sid = %sid, room = %room_id, "authsocket: left room");
            emit_signed_to_socket_for(
                socket,
                server,
                connection_id,
                "leftRoom",
                &serde_json::json!({ "roomId": room_id }),
            )
            .await;
        }
        _ => dispatcher.dispatch(io, server, socket, ev).await,
    }
}

/// Emit one signed frame as `"authMessage"` on `socket`. Returns `true` on a
/// successful emit; a serialization failure is an emit failure.
fn emit_frame(socket: &SocketRef, sid: &str, msg: &AuthMessage) -> bool {
    match socket.emit(AUTH_MESSAGE_EVENT, msg) {
        Ok(()) => true,
        Err(e) => {
            warn!(sid = %sid, error = %e,
                "authsocket: emit failed — signed frame not delivered");
            false
        }
    }
}

/// Sign an app event for this socket's authenticated session and emit it.
///
/// Fails closed (returns `false`, emits nothing) when the socket has no
/// authenticated session — signing uses the non-mutating
/// `create_general_message`, so this can never initiate a handshake.
pub async fn emit_signed_to_socket<W>(
    socket: &SocketRef,
    server: &AuthSocketServer<W>,
    event_name: &str,
    data: &Value,
) -> bool
where
    W: WalletInterface + Send + Sync + 'static,
{
    let sid = socket.id.to_string();
    let msgs = server.emit_to_socket(&sid, event_name, data).await;
    if msgs.is_empty() {
        return false;
    }
    msgs.iter().all(|m| emit_frame(socket, &sid, m))
}

/// Generation-pinned variant of [`emit_signed_to_socket`]: refuses to sign or
/// emit if `connection_id` has been removed or superseded.
pub async fn emit_signed_to_socket_for<W>(
    socket: &SocketRef,
    server: &AuthSocketServer<W>,
    connection_id: &ConnectionId,
    event_name: &str,
    data: &Value,
) -> bool
where
    W: WalletInterface + Send + Sync + 'static,
{
    let sid = connection_id.socket_id();
    let msgs = server
        .emit_to_socket_for(connection_id, event_name, data)
        .await;
    if msgs.is_empty() || !server.is_current_connection(connection_id) {
        return false;
    }
    msgs.iter().all(|m| emit_frame(socket, sid, m))
}

/// Send a BRC-103 certificate response on `socket_id`. The connection pump
/// emits the signed frame through the socketioxide namespace.
pub async fn send_certificate_response<W>(
    io: &SocketIo,
    server: &AuthSocketServer<W>,
    socket_id: &str,
    identity_key: &str,
    certificates: Vec<VerifiableCertificate>,
) -> bool
where
    W: WalletInterface + Send + Sync + 'static,
{
    let socket_exists = socket_id
        .parse()
        .ok()
        .and_then(|id| io.of("/").and_then(|namespace| namespace.get_socket(id)))
        .is_some();
    if !socket_exists {
        return false;
    }
    match server
        .send_certificate_response(socket_id, identity_key, certificates)
        .await
    {
        Ok(()) => true,
        Err(error) => {
            warn!(sid = %socket_id, error = %error,
                "authsocket: certificate response signing failed");
            false
        }
    }
}

/// Sign an app event for every authenticated member of `room_id` and emit each
/// frame over its socket as soon as its signature completes (encode-once,
/// bounded-concurrency streaming fan-out).
///
/// Returns the number of frames successfully emitted.
pub async fn emit_signed_to_room<W>(
    io: &SocketIo,
    server: &AuthSocketServer<W>,
    room_id: &str,
    event_name: &str,
    data: &Value,
) -> usize
where
    W: WalletInterface + Send + Sync + 'static,
{
    let Some(ns) = io.of("/") else {
        return 0;
    };
    let member_count = server.room_member_count(room_id);
    let mut delivered = 0usize;
    server
        .emit_to_room_streaming(room_id, event_name, data, |sid, msgs| {
            let socket = match sid.parse() {
                Ok(id) => ns.get_socket(id),
                Err(e) => {
                    warn!(sid = %sid, error = %e,
                        "authsocket: unparseable socket id in room registry");
                    None
                }
            };
            let Some(socket) = socket else { return };
            for msg in &msgs {
                match socket.emit(AUTH_MESSAGE_EVENT, msg) {
                    Ok(()) => delivered += 1,
                    Err(e) => warn!(sid = %sid, room = %room_id, error = %e,
                        "authsocket: room emit failed — recipient misses this live push"),
                }
            }
        })
        .await;

    if member_count > 0 && delivered == 0 {
        warn!(room = %room_id, members = member_count,
            "authsocket: signed broadcast reached 0 of {member_count} room members — live push may be broken");
    }
    debug!(room = %room_id, event = %event_name, delivered, "authsocket: signed broadcast to room");
    delivered
}

/// Sign and emit an app event to every authenticated socket belonging to
/// `identity_key` (TS/Go `sendMessage` parity) via encode-once streaming
/// fan-out. Returns the count of frames successfully emitted.
pub async fn emit_signed_to_identity<W>(
    io: &SocketIo,
    server: &AuthSocketServer<W>,
    identity_key: &str,
    event_name: &str,
    data: &Value,
) -> usize
where
    W: WalletInterface + Send + Sync + 'static,
{
    let Some(ns) = io.of("/") else {
        return 0;
    };
    let mut delivered = 0usize;
    server
        .emit_to_identity_streaming(identity_key, event_name, data, |sid, msgs| {
            let socket = match sid.parse() {
                Ok(id) => ns.get_socket(id),
                Err(e) => {
                    warn!(sid = %sid, error = %e,
                        "authsocket: unparseable socket id in registry");
                    None
                }
            };
            let Some(socket) = socket else { return };
            for msg in &msgs {
                match socket.emit(AUTH_MESSAGE_EVENT, msg) {
                    Ok(()) => delivered += 1,
                    Err(e) => warn!(sid = %sid, target = %identity_key, error = %e,
                        "authsocket: signed emit failed — recipient misses this live push"),
                }
            }
        })
        .await;
    delivered
}

/// Sign and emit an app event to every authenticated socket connected to the
/// server (TS/Go `broadcast` parity) via encode-once streaming fan-out. Returns
/// the count of frames successfully emitted.
pub async fn emit_signed_to_all<W>(
    io: &SocketIo,
    server: &AuthSocketServer<W>,
    event_name: &str,
    data: &Value,
) -> usize
where
    W: WalletInterface + Send + Sync + 'static,
{
    let Some(ns) = io.of("/") else {
        return 0;
    };
    let mut delivered = 0usize;
    server
        .emit_all_streaming(event_name, data, |sid, msgs| {
            let socket = match sid.parse() {
                Ok(id) => ns.get_socket(id),
                Err(e) => {
                    warn!(sid = %sid, error = %e,
                        "authsocket: unparseable socket id in registry");
                    None
                }
            };
            let Some(socket) = socket else { return };
            for msg in &msgs {
                match socket.emit(AUTH_MESSAGE_EVENT, msg) {
                    Ok(()) => delivered += 1,
                    Err(e) => warn!(sid = %sid, target = "*", error = %e,
                        "authsocket: signed emit failed — recipient misses this live push"),
                }
            }
        })
        .await;
    delivered
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_frames::frames;
    use bsv::primitives::private_key::PrivateKey;
    use bsv::wallet::proto_wallet::ProtoWallet;

    struct NoopDispatcher;

    #[async_trait::async_trait]
    impl AppDispatcher<ProtoWallet> for NoopDispatcher {
        async fn dispatch(
            &self,
            _io: &SocketIo,
            _server: &AuthSocketServer<ProtoWallet>,
            _socket: &SocketRef,
            _event: VerifiedEvent,
        ) {
        }
    }

    fn wallet() -> ProtoWallet {
        ProtoWallet::new(
            PrivateKey::from_hex(
                "0000000000000000000000000000000000000000000000000000000000000011",
            )
            .expect("test key"),
        )
    }

    /// A key is 66-hex, so no real key can prefix another — but the rule must
    /// not DEPEND on that. A bare `starts_with` would admit `{key}evil`, and
    /// every downstream fork already re-hardened this by hand rather than
    /// inherit it. Pinned so it cannot regress back into the crate.
    #[test]
    fn own_room_is_anchored_on_the_delimiter_not_a_bare_prefix() {
        let key = "02aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

        // The two legitimate shapes.
        assert!(owns_room(key, key), "the bare identity room is your own");
        assert!(
            owns_room(key, &format!("{key}-mpc_inbox")),
            "{{key}}-{{messageBox}} is your own"
        );

        // The bare-prefix hole this rule exists to close.
        assert!(
            !owns_room(key, &format!("{key}evil")),
            "a room merely BEGINNING with the key is not your own"
        );
        assert!(
            !owns_room(key, &format!("{key}0-inbox")),
            "an extra character before the delimiter is not your own"
        );

        // Someone else's rooms.
        assert!(!owns_room(key, "03deadbeef-inbox"));
        assert!(!owns_room(key, "-mpc_inbox"));

        // Additional zero-alloc boundary cases (shorter, trailing dash, UTF-8,
        // non-dash punctuation, empty room).
        assert!(owns_room(key, &format!("{key}-")));
        assert!(owns_room(key, &format!("{key}-box-🔥")));
        assert!(!owns_room(key, &format!("{key}_inbox")));
        assert!(!owns_room(key, &format!("{key}🔥-inbox")));
        assert!(!owns_room(key, &key[..key.len() - 1]));
        assert!(!owns_room(key, ""));

        // Fail closed with no verified identity: an empty key must never own
        // anything, or an unauthenticated socket would own every room whose id
        // starts with the empty string — which is all of them.
        assert!(!owns_room("", "anything"));
        assert!(!owns_room("", ""));
        assert!(!owns_room("", "-inbox"));
    }

    #[test]
    fn room_failure_payload_includes_room_id_code_and_truncates_oversized_utf8_safely() {
        let normal = room_failure_payload(
            "02aa-inbox",
            ERR_WEBSOCKET_ROOM_NOT_OWNED,
            "You may only join your own room",
        );
        assert_eq!(
            normal,
            serde_json::json!({
                "roomId": "02aa-inbox",
                "code": "ERR_WEBSOCKET_ROOM_NOT_OWNED",
                "reason": "You may only join your own room",
            })
        );

        let empty = room_failure_payload("", ERR_WEBSOCKET_INVALID_ROOM, "Invalid room ID");
        assert_eq!(
            empty,
            serde_json::json!({
                "roomId": "",
                "code": "ERR_WEBSOCKET_INVALID_ROOM",
                "reason": "Invalid room ID",
            })
        );

        // Multi-byte UTF-8 string straddling MAX_ROOM_ID_BYTES must truncate on
        // a char boundary without panicking and never exceed MAX_ROOM_ID_BYTES.
        let mut oversized = "a".repeat(MAX_ROOM_ID_BYTES - 1);
        oversized.push('🔥'); // 4-byte char crossing the 256-byte mark
        let truncated =
            room_failure_payload(&oversized, ERR_WEBSOCKET_INVALID_ROOM, "Invalid room ID");
        let echoed = truncated
            .get("roomId")
            .and_then(Value::as_str)
            .expect("roomId string");
        assert_eq!(echoed.len(), MAX_ROOM_ID_BYTES - 1);
        assert_eq!(
            truncated.get("code").and_then(Value::as_str),
            Some(ERR_WEBSOCKET_INVALID_ROOM)
        );
    }

    #[test]
    fn keepalive_room_iter_limit_caps_unlimited_server_config_per_frame() {
        assert_eq!(keepalive_room_iter_limit(0), MAX_KEEPALIVE_ROOMS_PER_FRAME);
        assert_eq!(keepalive_room_iter_limit(16), 16);
        assert_eq!(keepalive_room_iter_limit(256), 256);
    }

    #[tokio::test]
    async fn connection_pump_exits_after_connection_removal() {
        let server = Arc::new(AuthSocketServer::new());
        server.add_connection("sock1", wallet());
        let receivers = server
            .take_pump_receivers("sock1")
            .expect("fresh pump receivers");
        let (_layer, io) = SocketIo::new_layer();
        let dispatcher = Arc::new(NoopDispatcher);
        let sink: VerifiedEventSink = Arc::new(|_| Box::pin(async {}));
        server.set_verified_event_sink("sock1", &sink);
        let pump = tokio::spawn(run_connection_pump(
            io,
            Arc::downgrade(&server),
            "sock1".into(),
            receivers,
            Arc::downgrade(&dispatcher),
            sink,
        ));

        server.remove_connection("sock1");
        tokio::time::timeout(std::time::Duration::from_secs(1), pump)
            .await
            .expect("pump must exit after connection removal")
            .expect("pump task must not panic");
    }

    /// What `socket.emit(AUTH_MESSAGE_EVENT, data)` writes for `data`:
    /// socketioxide's common-parser event text. Panics on binary attachments,
    /// which neither emit path may produce.
    fn wire_text<T: serde::Serialize + ?Sized>(data: &T) -> String {
        use socketioxide_core::parser::Parse;
        match socketioxide_parser_common::CommonParser
            .encode_value(data, Some(AUTH_MESSAGE_EVENT))
            .expect("encode")
        {
            socketioxide_core::Value::Str(text, None) => text.as_str().to_owned(),
            other => panic!("expected one text frame and no attachments, got {other:?}"),
        }
    }

    /// Emitting the `AuthMessage` itself puts the same JSON document on the
    /// wire as emitting its `serde_json::Value` did: every frame type parses
    /// to an identical `Value`, payload and signature stay JSON number arrays
    /// (no Socket.IO binary attachment), and the frame decodes back to the
    /// message it came from. Only key order differs (the next test).
    #[test]
    fn a_direct_emit_is_the_same_json_as_the_value_emit() {
        for msg in frames() {
            let direct = wire_text(&msg);
            let via_value = wire_text(&serde_json::to_value(&msg).unwrap());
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

    /// Key order is the one wire difference: a `Value` sorted every object,
    /// the direct emit keeps declaration and `IndexMap` order. For the
    /// certificate pair that is the order signed: the SDK signs
    /// `serde_json::to_vec` of `requestedCertificates` / `certificates`
    /// (`Peer`, TS `JSON.stringify`), and a TS peer verifies
    /// `JSON.stringify` of the field it parsed, which keeps wire order. The
    /// direct frame carries the signed bytes verbatim; the sorted one did not
    /// whenever a signed object's keys were out of order.
    #[test]
    fn the_signed_certificate_json_reaches_the_wire_verbatim() {
        for msg in frames() {
            let direct = wire_text(&msg);
            let via_value = wire_text(&serde_json::to_value(&msg).unwrap());
            // Declaration order leads with `version`; sorted order cannot.
            assert!(direct.starts_with(r#"["authMessage",{"version":"0.1","messageType":"#));
            assert!(!via_value.starts_with(r#"["authMessage",{"version""#));
            let signed = match msg.message_type {
                bsv::auth::types::MessageType::CertificateRequest => {
                    serde_json::to_string(msg.requested_certificates.as_ref().unwrap())
                }
                bsv::auth::types::MessageType::CertificateResponse => {
                    serde_json::to_string(msg.certificates.as_ref().unwrap())
                }
                _ => continue,
            }
            .unwrap();
            assert!(direct.contains(&signed), "{:?}", msg.message_type);
            assert!(!via_value.contains(&signed), "{:?}", msg.message_type);
        }
    }

    #[tokio::test]
    async fn pending_connections_reaper_evicts_orphans_compacts_map_and_frees_limit_slots() {
        let server = Arc::new(AuthSocketServer::new());
        server.set_connection_limits(crate::server::ConnectionLimits {
            max_total: 2,
            max_per_identity: 0,
        });
        let pending: PendingConnections = Arc::new(parking_lot::Mutex::new(HashMap::new()));

        let cid1 = server
            .try_add_connection("orphan-1", wallet())
            .expect("slot 1 available");
        let cid2 = server
            .try_add_connection("orphan-2", wallet())
            .expect("slot 2 available");
        assert!(
            server.try_add_connection("blocked-3", wallet()).is_none(),
            "max_total=2 must reject third connection while orphans occupy slots"
        );

        let stale_at = tokio::time::Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap_or_else(tokio::time::Instant::now);
        {
            let mut map = pending.lock();
            map.insert(Arc::from("orphan-1"), (cid1, stale_at));
            map.insert(Arc::from("orphan-2"), (cid2, stale_at));
        }

        let reaped = reap_expired_pending_connections(&server, &pending, Duration::from_millis(1));
        assert_eq!(reaped, 2);
        assert!(pending.lock().is_empty());
        assert_eq!(server.connection_count(), 0);

        // Slots recovered — a new connection can now register.
        let cid3 = server
            .try_add_connection("fresh-3", wallet())
            .expect("slot must be recovered after orphan reaping");
        assert!(server.remove_connection_if_current(&cid3));

        // M-6: verify pending_connections map compacts after an orphan storm.
        server.set_connection_limits(crate::server::ConnectionLimits::default());
        {
            let mut map = pending.lock();
            for i in 0..200 {
                let sid = format!("storm-{i}");
                let cid = server.add_connection(&sid, wallet());
                map.insert(Arc::from(sid), (cid, stale_at));
            }
            assert!(
                map.capacity() >= 200,
                "precondition: map grew to accommodate 200 entries"
            );
        }
        let storm_reaped =
            reap_expired_pending_connections(&server, &pending, Duration::from_millis(1));
        assert_eq!(storm_reaped, 200);
        assert!(pending.lock().is_empty());
        assert_eq!(server.connection_count(), 0);
        assert!(
            pending.lock().capacity() <= 64,
            "pending map must compact after reaping storm, got capacity {}",
            pending.lock().capacity()
        );
    }

    #[tokio::test]
    async fn attach_and_drop_has_no_arc_reference_cycle() {
        let (layer, io) = SocketIo::new_layer();
        let server = Arc::new(AuthSocketServer::<ProtoWallet>::new());
        let dispatcher = Arc::new(NoopDispatcher);
        let weak_server = Arc::downgrade(&server);
        let weak_dispatcher = Arc::downgrade(&dispatcher);

        attach(
            &io,
            Arc::clone(&server),
            || Ok(wallet()),
            Arc::clone(&dispatcher),
        );

        // Also start a reaper background task and verify server Drop aborts it cleanly.
        let pending: PendingConnections = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let reaper_started = AtomicBool::new(false);
        ensure_pending_reaper_started(&reaper_started, &server, &pending, Duration::from_secs(60));
        assert!(reaper_started.load(Ordering::Acquire));

        drop(layer);
        drop(io);
        drop(server);
        drop(dispatcher);

        // Yield briefly so the aborted reaper task finishes unwinding its future.
        for _ in 0..10 {
            if weak_server.strong_count() == 0 && weak_dispatcher.strong_count() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }

        assert_eq!(
            weak_server.strong_count(),
            0,
            "AuthSocketServer leaked via Arc reference cycle after attach + drop"
        );
        assert_eq!(
            weak_dispatcher.strong_count(),
            0,
            "AppDispatcher leaked via Arc reference cycle after attach + drop"
        );
    }
}
