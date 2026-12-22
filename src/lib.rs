#![forbid(unsafe_code)]

//! # authsocket
//!
//! BRC-103 mutually-authenticated Socket.IO for Rust — wire-compatible with the
//! TypeScript `@bsv/authsocket` / `@bsv/authsocket-client` and Go `authsocket`
//! stacks.
//!
//! ## Wire Contract
//!
//! - Every BRC-103 `AuthMessage` travels on one Socket.IO event:
//!   [`wire::AUTH_MESSAGE_EVENT`] (`"authMessage"`).
//! - Application events are encoded as `{"eventName": "...", "data": ...}` UTF-8
//!   JSON bytes inside the `payload` of a signed BRC-103 *general* message.
//!   There are no unsigned application or room-broadcast Socket.IO events.
//! - Rooms follow `{identityKey}-{messageBox}` ([`room_id`] / [`split_room_id`]);
//!   a socket may only join rooms owned by its verified BRC-103 identity key.
//!
//! ## Operating Modes
//!
//! - **MessageBox mode (default):** After BRC-103 mutual authentication, the
//!   client sends a signed `authenticated` event and awaits
//!   `authenticationSuccess`, then runs periodic signed keepalive probes and a
//!   read-deadline watchdog driven exclusively by cryptographically verified
//!   inbound frames.
//! - **Generic BRC-103 mode (`require_authentication_success(false)`):**
//!   Completes as soon as the BRC-103 handshake (and any optional certificate
//!   exchange) finishes, for interoperability with generic TS/Go authsocket
//!   servers that do not implement the `authenticated` / `authenticationSuccess`
//!   keepalive extension.
//!
//! ## Security & Performance Properties
//!
//! - **Zero `unsafe` code** (`#![forbid(unsafe_code)]`).
//! - **Single-pass bounded wire decoding:** [`decode_event_checked`] validates
//!   byte size, nesting depth ([`MAX_EVENT_DEPTH`]), total node budget
//!   ([`MAX_EVENT_NODES`]), duplicate keys, and prototype-pollution keys
//!   ([`UNSAFE_KEYS`]) in one streaming pass before allocating a `serde_json::Value`.
//! - **Fail-closed transport & handshake enforcement:** Malformed `authMessage`
//!   frames, saturated inbound queues, malformed verified general payloads, and
//!   rejected certificates disconnect fail-closed; handshake timeouts abort
//!   immediately on socket close or `authenticationFailed`.
//! - **Strict URL validation (feature `client`):** `validate_socket_url` uses
//!   the WHATWG `url` parser and rejects plaintext non-loopback endpoints unless
//!   explicitly opted in, as well as userinfo, fragments, control characters,
//!   backslashes, and port `0`.
//! - **Atlas-scale server dispatch (feature `server`):** `O(k)` bidirectional
//!   room indexing, `O(m)` identity-to-socket indexing, lock-free handshake
//!   setup, encode-once shared payload buffers, and concurrent streaming
//!   per-socket signing (`buffer_unordered`).
//!
//! ## Crate Layout
//!
//! - [`wire`] / [`transport`] / [`peer_session`] — transport-agnostic core
//!   (always built).
//! - `server` + `server_io` (feature `server`) — `AuthSocketServer` (the
//!   Socket.IO-agnostic room & policy core) and the `socketioxide` adapter
//!   (`server_io::attach`, `server_io::emit_signed_to_room`,
//!   `server_io::recommended_socket_io_builder`).
//! - `client` (feature `client`, over `rust_socketio`) — `AuthSocketClient`,
//!   `AuthSocketClientOptions`, `validate_socket_url`, and `SocketIOTransport`.
//!
//! ## Quick Example (Wire Core)
//!
//! ```rust
//! use authsocket::{
//!     decode_event_checked, encode_event_checked, DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
//! };
//! use serde_json::json;
//!
//! let bytes = encode_event_checked(
//!     "ping",
//!     &json!({ "seq": 1 }),
//!     DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
//! )
//! .expect("valid event encodes");
//! let (event_name, data) =
//!     decode_event_checked(&bytes, DEFAULT_MAX_EVENT_PAYLOAD_BYTES).expect("valid event decodes");
//! assert_eq!(event_name, "ping");
//! assert_eq!(data["seq"], 1);
//! ```
//!
//! ## End-to-End Server & Client Wiring
//!
//! ```rust,no_run
//! # #[cfg(all(feature = "server", feature = "client"))]
//! # async fn example<W>(wallet: W, identity_key: &str) -> Result<(), Box<dyn std::error::Error>>
//! # where
//! #     W: authsocket::bsv::wallet::interfaces::WalletInterface + Clone + Send + Sync + 'static,
//! # {
//! use std::sync::Arc;
//! use authsocket::{
//!     attach, recommended_socket_io_builder, AppDispatcher, AuthSocketClient, AuthSocketServer,
//!     VerifiedEvent,
//! };
//!
//! struct EchoDispatcher;
//!
//! #[async_trait::async_trait]
//! impl<W> AppDispatcher<W> for EchoDispatcher
//! where
//!     W: authsocket::bsv::wallet::interfaces::WalletInterface + Send + Sync + 'static,
//! {
//!     async fn dispatch(
//!         &self,
//!         _io: &socketioxide::SocketIo,
//!         _server: &AuthSocketServer<W>,
//!         _socket: &socketioxide::extract::SocketRef,
//!         _event: VerifiedEvent,
//!     ) {
//!     }
//! }
//!
//! // Server side: configure Socket.IO with the 5 MiB recommended payload cap.
//! let (_layer, io) = recommended_socket_io_builder().build_layer();
//! let server = Arc::new(AuthSocketServer::<W>::new());
//! let server_wallet = wallet.clone();
//! attach(
//!     &io,
//!     server,
//!     move || Ok(server_wallet.clone()),
//!     Arc::new(EchoDispatcher),
//! );
//!
//! // Client side: connect over TLS (or loopback in development).
//! let client = AuthSocketClient::connect("https://messagebox.example", identity_key, wallet).await?;
//! client.emit("hello", &serde_json::json!({ "ok": true })).await?;
//! client.disconnect().await?;
//! # Ok(())
//! # }
//! ```

pub mod peer_session;
pub mod transport;
pub mod wire;

#[cfg(all(test, any(feature = "server", feature = "client")))]
mod test_frames;

/// The exact bsv-sdk crate version used by authsocket, re-exported so consumers
/// can name the types appearing in this crate's public API without adding a
/// potentially divergent direct dependency.
pub use bsv;
pub use peer_session::{PeerHandle, VerifiedEvent};
#[cfg(feature = "server")]
pub use peer_session::{PeerPumpReceivers, DEFAULT_SERVER_SEEN_NONCE_CAP};
pub use transport::MAX_PENDING_AUTH_MESSAGES;

/// The client's liveness cadence, exposed so a consumer can size its own
/// timeouts from the real value instead of a magic number that silently rots
/// when the cadence changes. `KEEPALIVE_INTERVAL` is how often an idle client
/// proves it is alive; `READ_DEADLINE` is how long a peer may be silent before
/// the watchdog declares it dead.
#[cfg(feature = "client")]
pub use client::{
    AuthSocketClientOptions, AUTHENTICATION_SUCCESS_TIMEOUT, DEFAULT_CLIENT_SEEN_NONCE_CAP,
    DEFAULT_SESSION_ROTATION_INTERVAL, DEFAULT_SESSION_ROTATION_MESSAGE_THRESHOLD,
    KEEPALIVE_INTERVAL, MAX_SOCKET_URL_LENGTH, READ_DEADLINE,
};
pub use wire::{
    decode_event_checked, encode_event_checked, is_valid_identity_key, room_id, split_room_id,
    try_encode_event, validate_event_name, WireError, AUTH_MESSAGE_EVENT,
    DEFAULT_MAX_EVENT_PAYLOAD_BYTES, MAX_EVENT_DEPTH, MAX_EVENT_NAME_BYTES, MAX_EVENT_NODES,
    MAX_ROOM_ID_BYTES, RESERVED_EVENT_NAMES, UNSAFE_KEYS,
};

#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
pub mod server_io;
#[cfg(feature = "server")]
pub use server::{
    AuthSocketServer, CertificateAuthorization, CertificateAuthorizationDecision, ConnectionId,
    ConnectionLimits, ConnectionPumpError, IdentityAuthorizer, OnCertificatesRequested,
    ServerErrorContext, ServerErrorHandler, ServerErrorPhase, SharedAuthSocketServer,
    VerifiedEventBatch, VerifiedEventSink, VerifiedEventSinkFuture,
    CERTIFICATE_AUTHORIZATION_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT,
    DEFAULT_MAX_HANDSHAKES_PER_CONNECTION, DEFAULT_MAX_ROOMS_PER_CONNECTION,
    DEFAULT_MIN_ROTATION_INTERVAL, MAX_DEFERRED_EVENTS, MAX_DEFERRED_EVENT_BYTES,
};
#[cfg(feature = "server")]
pub use server_io::{
    attach, attach_with_options, emit_signed_to_all, emit_signed_to_identity, emit_signed_to_room,
    emit_signed_to_socket, emit_signed_to_socket_for, recommended_socket_io_builder,
    send_certificate_response, AppDispatcher, AttachOptions, DEFAULT_PENDING_CONNECT_TTL,
    MAX_KEEPALIVE_ROOMS_PER_FRAME, RECOMMENDED_SOCKET_IO_MAX_PAYLOAD_BYTES,
};

#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "client")]
pub use client::{
    validate_socket_url, AuthSocketClient, CertificateProvider, ClientError, ClientErrorContext,
    ClientErrorHandler, ClientErrorPhase, DisconnectHandler, EventHandler, FallbackHandler,
    HandlerId, ServerCertificatesHandler, SocketIOTransport, VerifiedEventHandler,
};
