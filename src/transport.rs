//! Channel-backed [`Transport`] adapter between a BRC-103 [`Peer`] and a
//! Socket.IO connection.
//!
//! The bsv-sdk `Peer` talks to a `Transport` (send `AuthMessage` / subscribe to
//! incoming `AuthMessage`s). Socket.IO is the actual pipe. This adapter is the
//! seam: the Peer's outgoing messages are pushed onto `outgoing` (which the
//! Socket.IO layer drains and `emit`s as `"authMessage"`), and inbound
//! `"authMessage"` frames are pushed onto `incoming` (which the Peer drains).
//!
//! Identical in shape on server (socketioxide) and client (rust_socketio) — only
//! the code that wires `outgoing`/`incoming` to the concrete socket differs, so
//! that wiring lives in the `server`/`client` modules and this stays shared.
//!
//! [`Peer`]: bsv::auth::peer::Peer

use bsv::auth::error::AuthError;
use bsv::auth::transports::Transport;
use bsv::auth::types::AuthMessage;
use parking_lot::Mutex;
use tokio::sync::mpsc;

/// Maximum number of inbound `"authMessage"` frames queued per connection
/// before backpressure fails closed (matches TS `maxPendingAuthMessages = 32`).
pub const MAX_PENDING_AUTH_MESSAGES: usize = 32;

/// Channel size for in-flight auth frames in each direction.
const CHANNEL_CAP: usize = MAX_PENDING_AUTH_MESSAGES;

enum OutgoingTx {
    Unboxed(mpsc::Sender<AuthMessage>),
    Boxed(mpsc::Sender<Box<AuthMessage>>),
}

/// A [`Transport`] whose two directions are plain bounded mpsc channels.
///
/// Construct with [`ChannelTransport::new`], which returns the transport plus
/// the two channel ends the Socket.IO layer owns:
/// - `incoming_tx`: push inbound `"authMessage"` frames here (Socket.IO → Peer).
/// - `outgoing_rx`: drain Peer → Socket.IO frames here and `emit` them.
///
/// Use [`ChannelTransport::new_boxed`] for high-connection-count servers so
/// Tokio's 32-slot channel slab stores 8-byte pointers (`Box<AuthMessage>`)
/// instead of inline `AuthMessage` structs (~8 KB saved per socket).
pub struct ChannelTransport {
    outgoing_tx: OutgoingTx,
    incoming_rx: Mutex<Option<mpsc::Receiver<AuthMessage>>>,
}

impl ChannelTransport {
    /// Returns `(transport, incoming_tx, outgoing_rx)`.
    #[must_use]
    pub fn new() -> (Self, mpsc::Sender<AuthMessage>, mpsc::Receiver<AuthMessage>) {
        let (in_tx, in_rx) = mpsc::channel(CHANNEL_CAP);
        let (out_tx, out_rx) = mpsc::channel(CHANNEL_CAP);
        let transport = Self {
            outgoing_tx: OutgoingTx::Unboxed(out_tx),
            incoming_rx: Mutex::new(Some(in_rx)),
        };
        (transport, in_tx, out_rx)
    }

    /// Returns `(transport, incoming_tx, outgoing_rx)` with a boxed outbound
    /// channel so Tokio's 32-slot channel slab only allocates pointer-sized
    /// slots when the connection is idle.
    #[must_use]
    pub fn new_boxed() -> (
        Self,
        mpsc::Sender<AuthMessage>,
        mpsc::Receiver<Box<AuthMessage>>,
    ) {
        let (in_tx, in_rx) = mpsc::channel(CHANNEL_CAP);
        let (out_tx, out_rx) = mpsc::channel(CHANNEL_CAP);
        let transport = Self {
            outgoing_tx: OutgoingTx::Boxed(out_tx),
            incoming_rx: Mutex::new(Some(in_rx)),
        };
        (transport, in_tx, out_rx)
    }
}

#[async_trait::async_trait]
impl Transport for ChannelTransport {
    async fn send(&self, message: AuthMessage) -> Result<(), AuthError> {
        match &self.outgoing_tx {
            OutgoingTx::Unboxed(tx) => tx
                .send(message)
                .await
                .map_err(|e| AuthError::TransportError(format!("authsocket transport send: {e}"))),
            OutgoingTx::Boxed(tx) => tx
                .send(Box::new(message))
                .await
                .map_err(|e| AuthError::TransportError(format!("authsocket transport send: {e}"))),
        }
    }

    fn subscribe(&self) -> mpsc::Receiver<AuthMessage> {
        if let Some(rx) = self.incoming_rx.lock().take() {
            rx
        } else {
            tracing::error!(
                "ChannelTransport::subscribe called more than once; returning closed receiver"
            );
            let (_tx, rx) = mpsc::channel(1);
            rx
        }
    }
}
