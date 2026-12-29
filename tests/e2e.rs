//! End-to-end: a real socketioxide server (behind axum, loopback TCP) and the
//! rust_socketio-based [`AuthSocketClient`], exercising the full BRC-103
//! handshake, room verbs, app-event dispatch, and the signed room broadcast.
//!
//! Requires `--features server,client`.
#![cfg(all(feature = "server", feature = "client"))]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use futures_util::FutureExt;
use rust_socketio::{Event, TransportType};
use serde_json::{json, Value};
use socketioxide::extract::{Data, SocketRef};
use socketioxide::SocketIo;
use tokio::sync::mpsc;

use authsocket::client::{
    parse_auth_message_from_payload, AuthSocketClient, CertificateProvider, SocketIOTransport,
};
use authsocket::peer_session::VerifiedEvent;
use authsocket::server::{
    AuthSocketServer, CertificateAuthorizationDecision, SharedAuthSocketServer,
};
use authsocket::server_io::{
    attach, emit_signed_to_room, emit_signed_to_socket, send_certificate_response, AppDispatcher,
};
use authsocket::{wire::decode_event, wire::encode_event, AUTH_MESSAGE_EVENT};

use bsv::auth::certificates::master::default_get_revocation_outpoint;
use bsv::auth::certificates::{MasterCertificate, VerifiableCertificate};
use bsv::auth::peer::Peer;
use bsv::auth::types::{AuthMessage, MessageType, RequestedCertificateSet};
use bsv::primitives::private_key::PrivateKey;
use bsv::primitives::public_key::PublicKey;
use bsv::wallet::interfaces::{CertificateType, GetPublicKeyArgs, SerialNumber, WalletInterface};
use bsv::wallet::proto_wallet::ProtoWallet;

const SERVER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000011";
const CLIENT_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000022";
const CERTIFIER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000033";

async fn identity_of(key_hex: &str) -> String {
    let w = ProtoWallet::new(PrivateKey::from_hex(key_hex).expect("key"));
    w.get_public_key(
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
    .expect("identity")
    .public_key
    .to_der_hex()
}

/// Test dispatcher: records every dispatched verified event; on `appPing`
/// it broadcasts a signed `appPong` to the room named in the payload.
struct TestDispatcher {
    seen: mpsc::UnboundedSender<VerifiedEvent>,
}

struct PanickingDispatcher {
    invoked: mpsc::UnboundedSender<String>,
}

#[async_trait::async_trait]
impl AppDispatcher<ProtoWallet> for PanickingDispatcher {
    async fn dispatch(
        &self,
        _io: &SocketIo,
        _server: &AuthSocketServer<ProtoWallet>,
        socket: &SocketRef,
        _event: VerifiedEvent,
    ) {
        let _ = self.invoked.send(socket.id.to_string());
        panic!("intentional dispatcher panic");
    }
}

#[derive(Clone, Default)]
struct CapturedLogs(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log buffer").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for CapturedLogs {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

impl CapturedLogs {
    fn contents(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("UTF-8 tracing output")
    }
}

#[async_trait::async_trait]
impl AppDispatcher<ProtoWallet> for TestDispatcher {
    async fn dispatch(
        &self,
        io: &SocketIo,
        server: &AuthSocketServer<ProtoWallet>,
        socket: &SocketRef,
        event: VerifiedEvent,
    ) {
        let _ = self.seen.send(event.clone());
        if event.event_name == "certificateFlood" {
            let certificate =
                membership_certificate(SERVER_KEY, CERTIFIER_KEY, &event.sender).await;
            let sid = socket.id.to_string();
            for _ in 0..33 {
                if !send_certificate_response(
                    io,
                    server,
                    &sid,
                    &event.sender,
                    vec![certificate.clone()],
                )
                .await
                {
                    return;
                }
            }
            emit_signed_to_socket(
                socket,
                server,
                "afterCertificateFlood",
                &json!({ "processed": 33 }),
            )
            .await;
        }
        if event.event_name == "appPing" {
            if let Some(room) = event.data.get("room").and_then(Value::as_str) {
                emit_signed_to_room(io, server, room, "appPong", &event.data).await;
            }
        }
    }
}

/// Boot a full authsocket server on an ephemeral loopback port. Returns the
/// URL, the shared core, and the dispatched-events receiver.
async fn boot_server() -> (
    String,
    SharedAuthSocketServer<ProtoWallet>,
    mpsc::UnboundedReceiver<VerifiedEvent>,
) {
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    boot_server_with_core(core).await
}

async fn boot_server_with_core(
    core: SharedAuthSocketServer<ProtoWallet>,
) -> (
    String,
    SharedAuthSocketServer<ProtoWallet>,
    mpsc::UnboundedReceiver<VerifiedEvent>,
) {
    let (layer, io) = SocketIo::new_layer();
    let (seen_tx, seen_rx) = mpsc::unbounded_channel();

    attach(
        &io,
        core.clone(),
        || {
            Ok(ProtoWallet::new(
                PrivateKey::from_hex(SERVER_KEY).expect("server key"),
            ))
        },
        Arc::new(TestDispatcher { seen: seen_tx }),
    );

    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    (format!("http://{addr}"), core, seen_rx)
}

/// Complete BRC-103 framing but intentionally discard the verified
/// `authenticated` event, modeling a legacy integration that never emits the
/// signed `authenticationSuccess` acknowledgement.
async fn boot_handshake_only_server() -> String {
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    let (layer, io) = SocketIo::new_layer();
    io.ns("/", move |socket: SocketRef| {
        let sid = socket.id.to_string();
        core.add_connection(
            &sid,
            ProtoWallet::new(PrivateKey::from_hex(SERVER_KEY).expect("server key")),
        );
        let mut pump = core
            .take_pump_receivers(&sid)
            .expect("fresh connection pump receivers");
        let pump_socket = socket.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    message = pump.outgoing.recv() => match message {
                        Some(message) => {
                            let message = authsocket::PeerHandle::<ProtoWallet>::normalize_outbound(*message);
                            // This deliberately certificate-free legacy harness
                            // never authorizes a certificate response, so it has
                            // no certificate signer to bind to the session. Real
                            // consumers must use `AuthSocketServer::run_connection_pump`,
                            // which performs that bookkeeping before every emit.
                            let json = serde_json::to_value(message).expect("serialize authMessage");
                            pump_socket.emit(AUTH_MESSAGE_EVENT, &json).expect("emit handshake response");
                        }
                        None => break,
                    },
                    message = pump.general.recv() => {
                        if message.is_none() {
                            break;
                        }
                        // Deliberately discard every verified application event.
                    }
                }
            }
        });
        let core = core.clone();
        socket.on(
            AUTH_MESSAGE_EVENT,
            move |socket: SocketRef, Data(data): Data<Value>| {
                let core = core.clone();
                async move {
                    let message: AuthMessage =
                        serde_json::from_value(data).expect("valid test authMessage");
                    core.on_auth_message(&socket.id.to_string(), message).await;
                }
            },
        );
    });

    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    format!("http://{addr}")
}

fn membership_request(certifier: String) -> RequestedCertificateSet {
    let mut requested = RequestedCertificateSet {
        certifiers: vec![certifier],
        ..RequestedCertificateSet::default()
    };
    requested.insert(
        "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=".to_string(),
        vec!["membership".to_string()],
    );
    requested
}

async fn membership_certificate(
    subject_key: &str,
    certifier_key: &str,
    verifier: &str,
) -> VerifiableCertificate {
    let subject_wallet = ProtoWallet::new(PrivateKey::from_hex(subject_key).expect("subject"));
    let subject = PublicKey::from_string(&identity_of(subject_key).await).expect("subject key");
    let certifier_wallet =
        ProtoWallet::new(PrivateKey::from_hex(certifier_key).expect("certifier"));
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

/// Deterministic stand-in for the consumer's network-backed revocation query.
async fn membership_is_revoked(revocation_outpoint: &str) -> bool {
    assert!(!revocation_outpoint.is_empty());
    false
}

async fn raw_socket_close_observer(
    url: &str,
) -> (
    rust_socketio::asynchronous::Client,
    mpsc::UnboundedReceiver<()>,
) {
    let (closed_tx, closed_rx) = mpsc::unbounded_channel();
    let socket = rust_socketio::asynchronous::ClientBuilder::new(url)
        .on(Event::Close, move |_, _| {
            let closed = closed_tx.clone();
            async move {
                let _ = closed.send(());
            }
            .boxed()
        })
        .transport_type(TransportType::Websocket)
        .reconnect(false)
        .connect()
        .await
        .expect("raw Socket.IO connect");
    (socket, closed_rx)
}

#[tokio::test]
async fn silent_pending_socket_is_disconnected_at_configured_deadline() {
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    core.set_certificate_authorization_timeout(std::time::Duration::from_millis(100));
    core.set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
    let (url, _core, _dispatched) = boot_server_with_core(core).await;
    let (_socket, mut closed) = raw_socket_close_observer(&url).await;

    tokio::time::timeout(std::time::Duration::from_secs(5), closed.recv())
        .await
        .expect("deadline task must disconnect a silent Pending socket")
        .expect("close observer");
}

#[tokio::test]
async fn half_configured_socket_is_disconnected_at_connect_time() {
    let server_identity = identity_of(SERVER_KEY).await;
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    core.set_certificates_to_request(membership_request(server_identity));
    let (url, _core, _dispatched) = boot_server_with_core(core).await;
    let (_socket, mut closed) = raw_socket_close_observer(&url).await;

    tokio::time::timeout(std::time::Duration::from_secs(5), closed.recv())
        .await
        .expect("connect-time half-configuration must disconnect the socket")
        .expect("close observer");
}

#[tokio::test]
async fn legacy_server_missing_authentication_success_fails_within_five_seconds() {
    let url = boot_handshake_only_server().await;
    let client_identity = identity_of(CLIENT_KEY).await;
    let wallet = ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key"));
    let started = tokio::time::Instant::now();

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        AuthSocketClient::connect(&url, &client_identity, wallet),
    )
    .await
    .expect("legacy failure budget regressed toward the 30-second default");
    let error = match result {
        Ok(client) => {
            let _ = client.disconnect().await;
            panic!("server intentionally omits authenticationSuccess");
        }
        Err(error) => error,
    };
    let elapsed = started.elapsed();

    assert!(
        error
            .to_string()
            .contains("authenticationSuccess not received within 5s"),
        "legacy timeout must report its five-second budget: {error}"
    );
    assert!(
        elapsed >= std::time::Duration::from_secs(5)
            && elapsed < std::time::Duration::from_secs(10),
        "legacy failure must occur near five seconds, observed {elapsed:?}"
    );
}

#[tokio::test]
async fn exported_server_certificate_response_reaches_awaited_client_listener() {
    let server_identity = identity_of(SERVER_KEY).await;
    let client_identity = identity_of(CLIENT_KEY).await;
    let certifier_identity = identity_of(CERTIFIER_KEY).await;
    let server_certificate =
        membership_certificate(SERVER_KEY, CERTIFIER_KEY, &client_identity).await;
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    let (layer, io) = SocketIo::new_layer();
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel();
    let callback_core = core.clone();
    let callback_io = io.clone();
    core.listen_for_certificates_requested(Arc::new(move |sid, requester, _| {
        let core = callback_core.clone();
        let io = callback_io.clone();
        let certificate = server_certificate.clone();
        let sent = sent_tx.clone();
        tokio::spawn(async move {
            let emitted =
                send_certificate_response(&io, &core, &sid, &requester, vec![certificate]).await;
            let _ = sent.send(emitted);
        });
    }));
    let (seen_tx, _seen_rx) = mpsc::unbounded_channel();
    attach(
        &io,
        core,
        || {
            Ok(ProtoWallet::new(
                PrivateKey::from_hex(SERVER_KEY).expect("server key"),
            ))
        },
        Arc::new(TestDispatcher { seen: seen_tx }),
    );
    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let (auth_tx, auth_rx) = mpsc::channel(64);
    let (ready_tx, mut ready_rx) = mpsc::channel(1);
    let socket = rust_socketio::asynchronous::ClientBuilder::new(format!("http://{addr}"))
        .on(AUTH_MESSAGE_EVENT, move |payload, _| {
            let tx = auth_tx.clone();
            async move {
                if let Some(message) = parse_auth_message_from_payload(&payload) {
                    let _ = tx.send(message).await;
                }
            }
            .boxed()
        })
        .on(Event::Connect, move |_, _| {
            let ready = ready_tx.clone();
            async move {
                let _ = ready.try_send(());
            }
            .boxed()
        })
        .transport_type(TransportType::Websocket)
        .reconnect(false)
        .connect()
        .await
        .expect("raw Socket.IO connect");
    tokio::time::timeout(std::time::Duration::from_secs(5), ready_rx.recv())
        .await
        .expect("namespace connect ack")
        .expect("connect channel");
    let peer = Peer::new(
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key")),
        Arc::new(SocketIOTransport::new(socket.clone(), auth_rx)),
    );
    let mut peer_errors_rx = peer.on_error().expect("peer on_error receiver");
    let peer_errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let peer_errors_bg = peer_errors.clone();
    let _error_drainer = tokio::spawn(async move {
        while let Some(bg) = peer_errors_rx.recv().await {
            peer_errors_bg
                .lock()
                .expect("peer_errors lock")
                .push(format!("{:?}: {}", bg.message_type, bg.error));
        }
    });
    peer.set_certificates_to_request(membership_request(certifier_identity));
    let (certificate_tx, mut certificates) = mpsc::unbounded_channel();
    peer.listen_for_certificates_received(Arc::new(move |signer, batch| {
        let certificate_tx = certificate_tx.clone();
        Box::pin(async move {
            let _ = certificate_tx.send((signer, batch));
            Ok(())
        })
    }));
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        peer.get_authenticated_session(""),
    )
    .await
    .expect("client handshake timeout")
    .expect("client handshake");

    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), sent_rx.recv())
            .await
            .expect("server response helper completion")
            .expect("response result channel"),
        "exported helper must emit the SDK-signed server response"
    );
    let (signer, batch) =
        tokio::time::timeout(std::time::Duration::from_secs(5), certificates.recv())
            .await
            .unwrap_or_else(|e| {
                let errs = peer_errors.lock().expect("peer_errors lock").clone();
                panic!("verified server certificate delivery: {e:?}; peer_errors={errs:?}");
            })
            .expect("certificate channel");
    assert_eq!(signer, server_identity);
    assert_eq!(batch.len(), 1);
    assert!(
        !batch[0].keyring.is_empty(),
        "wire keyring must be retained"
    );
    let verifier_wallet = ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key"));
    let fields = batch[0]
        .decrypt_fields(&verifier_wallet)
        .await
        .expect("client decrypts selectively disclosed membership field");
    assert_eq!(fields.get("membership").map(String::as_str), Some("active"));
    socket.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn rejected_certificate_closes_socket_before_authentication_success() {
    let server_identity = identity_of(SERVER_KEY).await;
    let client_identity = identity_of(CLIENT_KEY).await;
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    core.set_certificates_to_request(membership_request(server_identity.clone()));
    let authorizer_called = Arc::new(AtomicBool::new(false));
    let authorizer_called_cb = authorizer_called.clone();
    core.set_certificate_authorizer(move |_, _| {
        let called = authorizer_called_cb.clone();
        async move {
            called.store(true, Ordering::SeqCst);
            CertificateAuthorizationDecision::Reject("membership denied".into())
        }
    });
    let (url, _core, mut dispatched) = boot_server_with_core(core).await;

    #[derive(Debug)]
    enum Observed {
        Frame(Box<AuthMessage>),
        Closed,
    }

    let (auth_tx, auth_rx) = mpsc::channel(64);
    let auth_tx_cb = auth_tx.clone();
    let (observed_tx, mut observed_rx) = mpsc::unbounded_channel();
    let observed_frame_tx = observed_tx.clone();
    let (ready_tx, mut ready_rx) = mpsc::channel(1);
    let observed_close_tx = observed_tx.clone();
    let socket = rust_socketio::asynchronous::ClientBuilder::new(&url)
        .on(AUTH_MESSAGE_EVENT, move |payload, _| {
            let tx = auth_tx_cb.clone();
            let observed = observed_frame_tx.clone();
            async move {
                if let Some(message) = parse_auth_message_from_payload(&payload) {
                    let _ = observed.send(Observed::Frame(Box::new(message.clone())));
                    let _ = tx.send(message).await;
                }
            }
            .boxed()
        })
        .on(Event::Connect, move |_, _| {
            let tx = ready_tx.clone();
            async move {
                let _ = tx.try_send(());
            }
            .boxed()
        })
        .on(Event::Close, move |_, _| {
            let observed = observed_close_tx.clone();
            async move {
                let _ = observed.send(Observed::Closed);
            }
            .boxed()
        })
        .transport_type(TransportType::Websocket)
        .reconnect(false)
        .connect()
        .await
        .expect("raw Socket.IO connect");
    tokio::time::timeout(std::time::Duration::from_secs(5), ready_rx.recv())
        .await
        .expect("namespace connect ack")
        .expect("connect channel");

    let peer = Arc::new(Peer::new(
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key")),
        Arc::new(SocketIOTransport::new(socket.clone(), auth_rx)),
    ));
    let (request_tx, mut request_rx) = mpsc::unbounded_channel();
    peer.listen_for_certificates_requested(Arc::new(move |verifier, _| {
        let _ = request_tx.send(verifier);
    }));

    let session = peer
        .get_authenticated_session("")
        .await
        .expect("establish BRC-103 session without an app event");
    let verifier = request_rx
        .recv()
        .await
        .expect("server certificate request callback");

    // Exercise both adapter-owned and consumer-dispatched events while Pending.
    // If core suppression or close-before-dispatch ordering regresses, the test
    // observes authenticationSuccess on the wire and/or appPing in `dispatched`.
    peer.send_message(
        &session.peer_identity_key,
        encode_event("authenticated", &json!({ "identityKey": client_identity })),
    )
    .await
    .expect("send authenticated while pending");
    peer.send_message(
        &session.peer_identity_key,
        encode_event("appPing", &json!({ "probe": "must-not-dispatch" })),
    )
    .await
    .expect("send app event while pending");
    peer.send_certificate_response(
        &verifier,
        vec![membership_certificate(CLIENT_KEY, SERVER_KEY, &verifier).await],
    )
    .await
    .expect("send rejecting certificate response");

    let sequence = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut names_before_close = Vec::new();
        loop {
            match observed_rx.recv().await.expect("observation channel") {
                Observed::Frame(message) => {
                    if message.message_type == MessageType::General {
                        if let Some((name, _)) =
                            decode_event(message.payload.as_deref().unwrap_or_default())
                        {
                            names_before_close.push(name);
                        }
                    }
                }
                Observed::Closed => break names_before_close,
            }
        }
    })
    .await
    .expect("rejected certificate must close the socket");
    assert!(
        !sequence.iter().any(|name| name == "authenticationSuccess"),
        "authenticationSuccess was emitted before rejection close; sequence={sequence:?}"
    );
    assert!(
        authorizer_called.load(Ordering::SeqCst),
        "certificate authorizer must run before close"
    );
    assert!(
        dispatched.try_recv().is_err(),
        "pending/rejected connection dispatched appPing before close"
    );
}

#[tokio::test]
async fn authsocket_client_completes_with_slow_accepting_certificate_authorizer() {
    let server_identity = identity_of(SERVER_KEY).await;
    let client_identity = identity_of(CLIENT_KEY).await;
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    core.set_certificates_to_request(membership_request(server_identity.clone()));
    let authorizer_called = Arc::new(AtomicBool::new(false));
    let authorizer_called_cb = authorizer_called.clone();
    let expected_client = client_identity.clone();
    let trusted_certifier = server_identity.clone();
    let requested_type = CertificateType([7; 32]);
    core.set_certificate_authorizer(move |identity, certificates| {
        let called = authorizer_called_cb.clone();
        let expected_client = expected_client.clone();
        let trusted_certifier = trusted_certifier.clone();
        let requested_type = requested_type.clone();
        async move {
            called.store(true, Ordering::SeqCst);
            // Model a network-backed revocation lookup. The authenticated app
            // event may arrive while this decision is still pending.
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            // bsv-sdk has already authenticated `identity`, the response
            // signature/replay nonce, each certificate's subject/signature,
            // requested type, and selectively disclosed fields. Application
            // policy still checks certifier trust and live revocation status.
            let certificate = certificates.first();
            let trusted_metadata = certificates.len() == 1
                && identity == expected_client
                && certificate.is_some_and(|certificate| {
                    certificate.cert_type == requested_type
                        && certificate.certifier.to_der_hex() == trusted_certifier
                        && certificate.revocation_outpoint.is_some()
                });
            let is_revoked = match certificate.and_then(|cert| cert.revocation_outpoint.as_deref())
            {
                Some(outpoint) => membership_is_revoked(outpoint).await,
                None => true,
            };
            if trusted_metadata && !is_revoked {
                CertificateAuthorizationDecision::Accept
            } else {
                CertificateAuthorizationDecision::Reject(
                    "untrusted certifier or revoked membership".into(),
                )
            }
        }
    });
    let (url, _core, _dispatched) = boot_server_with_core(core).await;

    let wallet = ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key"));
    let client = AuthSocketClient::connect_with_certificates(
        &url,
        &client_identity,
        wallet,
        vec![membership_certificate(CLIENT_KEY, SERVER_KEY, &server_identity).await],
    )
    .await
    .expect("crate client must complete certificate-gated authentication");
    assert!(client.is_connected());
    assert!(authorizer_called.load(Ordering::SeqCst));
    client.disconnect().await.expect("disconnect");
}

/// A client holding no certificate answers the request with `[]` (as the TS
/// client does); whether it is admitted is the server authorizer's decision.
#[tokio::test]
async fn certificate_less_client_is_admitted_when_the_authorizer_accepts_the_empty_batch() {
    let server_identity = identity_of(SERVER_KEY).await;
    let client_identity = identity_of(CLIENT_KEY).await;
    for accept in [true, false] {
        let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
        core.set_certificates_to_request(membership_request(server_identity.clone()));
        let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, usize)>::new()));
        let seen_cb = seen.clone();
        core.set_certificate_authorizer(move |identity, certificates| {
            let seen = seen_cb.clone();
            async move {
                seen.lock().unwrap().push((identity, certificates.len()));
                if accept && certificates.is_empty() {
                    CertificateAuthorizationDecision::Accept
                } else {
                    CertificateAuthorizationDecision::Reject("no delegation record".into())
                }
            }
        });
        let (url, _core, _dispatched) = boot_server_with_core(core).await;
        let wallet = ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key"));
        let provider: CertificateProvider = Arc::new(|_, _| Box::pin(async { Ok(Vec::new()) }));
        let result = AuthSocketClient::connect_with_certificate_provider(
            &url,
            &client_identity,
            wallet,
            provider,
        )
        .await;
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(client_identity.clone(), 0)],
            "the authorizer sees the session identity and an empty batch (accept={accept})"
        );
        match result {
            Ok(client) => {
                assert!(accept, "a rejected empty batch must not connect");
                assert!(client.is_connected());
                client.disconnect().await.expect("disconnect");
            }
            Err(error) => assert!(!accept, "an accepted empty batch must connect: {error}"),
        }
    }
}

#[tokio::test]
async fn authsocket_client_does_not_wedge_on_33rd_certificate_response() {
    let (url, _core, _dispatched) = boot_server().await;
    let client_identity = identity_of(CLIENT_KEY).await;
    let wallet = ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key"));
    let client = AuthSocketClient::connect(&url, &client_identity, wallet)
        .await
        .expect("connect + handshake");
    let (processed_tx, mut processed_rx) = mpsc::unbounded_channel();
    client
        .on(
            "afterCertificateFlood",
            Arc::new(move |data| {
                let _ = processed_tx.send(data);
            }),
        )
        .await;

    client
        .emit("certificateFlood", &json!({}))
        .await
        .expect("request server certificate responses");
    let processed = tokio::time::timeout(std::time::Duration::from_secs(10), processed_rx.recv())
        .await
        .expect("client wedged on or before certificateResponse 33")
        .expect("processed event channel");
    assert_eq!(processed, json!({ "processed": 33 }));

    client.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn panicking_dispatcher_tears_down_connection_and_is_visible_in_logs() {
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_target(false)
        .with_writer(logs.clone())
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);

    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    let (layer, io) = SocketIo::new_layer();
    let (invoked_tx, mut invoked_rx) = mpsc::unbounded_channel();
    attach(
        &io,
        core.clone(),
        || {
            Ok(ProtoWallet::new(
                PrivateKey::from_hex(SERVER_KEY).expect("server key"),
            ))
        },
        Arc::new(PanickingDispatcher {
            invoked: invoked_tx,
        }),
    );
    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let client_identity = identity_of(CLIENT_KEY).await;
    let wallet = ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key"));
    let client = AuthSocketClient::connect(&format!("http://{addr}"), &client_identity, wallet)
        .await
        .expect("connect + handshake");
    client
        .emit("panicDispatcher", &json!({ "trigger": true }))
        .await
        .expect("queue dispatcher-triggering event");
    let sid = tokio::time::timeout(std::time::Duration::from_secs(5), invoked_rx.recv())
        .await
        .expect("dispatcher invocation timeout")
        .expect("dispatcher invocation channel");

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if core.certificate_authorization(&sid).is_none() && !client.is_connected() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("dispatcher panic must tear down both the core connection and live socket");
    assert!(
        logs.contents()
            .contains("authsocket: verified-event dispatcher panicked — closing connection"),
        "dispatcher panic teardown must be visible in tracing output; logs={}",
        logs.contents()
    );
}

#[tokio::test]
async fn client_reports_certificate_requirement_instead_of_generic_timeout() {
    let server_identity = identity_of(SERVER_KEY).await;
    let client_identity = identity_of(CLIENT_KEY).await;
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    core.set_certificates_to_request(membership_request(server_identity));
    core.set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
    let (url, _core, _dispatched) = boot_server_with_core(core).await;

    let wallet = ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key"));
    let error = match AuthSocketClient::connect(&url, &client_identity, wallet).await {
        Ok(client) => {
            let _ = client.disconnect().await;
            panic!("client without certificate provider must fail closed");
        }
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("server requested certificates"),
        "certificate failure must be diagnostic: {error}"
    );
}

#[tokio::test]
async fn full_handshake_room_and_signed_broadcast() {
    let (url, _core, mut seen_rx) = boot_server().await;
    let client_identity = identity_of(CLIENT_KEY).await;
    let server_identity = identity_of(SERVER_KEY).await;

    // Connect + BRC-103 mutual auth (blocks until signed authenticationSuccess).
    let wallet = ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("key"));
    let client = AuthSocketClient::connect(&url, &client_identity, wallet)
        .await
        .expect("connect + handshake");
    assert!(client.is_connected());
    assert_eq!(
        client.server_identity_key(),
        server_identity,
        "server identity captured during handshake"
    );

    // Verified inbound events land on registered handlers.
    let (joined_tx, mut joined_rx) = mpsc::unbounded_channel::<Value>();
    client
        .on(
            "joinedRoom",
            Arc::new(move |data| {
                let _ = joined_tx.send(data);
            }),
        )
        .await;
    let (pong_tx, mut pong_rx) = mpsc::unbounded_channel::<Value>();
    client
        .on(
            "appPong",
            Arc::new(move |data| {
                let _ = pong_tx.send(data);
            }),
        )
        .await;

    // Join OUR OWN room — allowed; server confirms with a signed joinedRoom.
    let room = format!("{client_identity}-test_inbox");
    client.join_room(&room).await.expect("join_room");
    let joined = tokio::time::timeout(std::time::Duration::from_secs(5), joined_rx.recv())
        .await
        .expect("joinedRoom within 5s")
        .expect("joinedRoom data");
    assert_eq!(
        joined.get("roomId").and_then(Value::as_str),
        Some(room.as_str())
    );

    // App verb: reaches the consumer dispatcher with the VERIFIED sender…
    client
        .emit("appPing", &json!({ "room": room, "n": 7 }))
        .await
        .expect("emit appPing");
    let ev = tokio::time::timeout(std::time::Duration::from_secs(5), seen_rx.recv())
        .await
        .expect("dispatched within 5s")
        .expect("event");
    assert_eq!(ev.event_name, "appPing");
    assert_eq!(
        ev.sender, client_identity,
        "dispatcher sees the cryptographically verified sender"
    );

    // …and the dispatcher's signed room broadcast arrives on the client's
    // authenticated primary path.
    let pong = tokio::time::timeout(std::time::Duration::from_secs(5), pong_rx.recv())
        .await
        .expect("appPong within 5s")
        .expect("appPong data");
    assert_eq!(pong.get("n").and_then(Value::as_i64), Some(7));

    client.disconnect().await.expect("disconnect");
}

/// Presence self-heal: the keepalive probe re-asserts the client's room
/// membership, so even if the server loses it (deploy skew, missed join),
/// routability is restored within one keepalive interval — without any
/// reconnect.
#[tokio::test]
async fn keepalive_reasserts_lost_room_membership() {
    let (url, core, _seen_rx) = boot_server().await;
    let client_identity = identity_of(CLIENT_KEY).await;

    let wallet = ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("key"));
    let client = AuthSocketClient::connect(&url, &client_identity, wallet)
        .await
        .expect("connect + handshake");

    let room = format!("{client_identity}-test_inbox");
    client.join_room(&room).await.expect("join_room");

    // Wait for the join to register server-side.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while core.room_members(&room).is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "join never registered"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let sid = core.room_members(&room)[0].clone();

    // Server-side membership loss (the skew a deploy can produce).
    core.leave_room(&sid, &room);
    assert!(
        core.room_members(&room).is_empty(),
        "membership force-dropped"
    );

    // The next keepalive probe must re-assert it. The bound is DERIVED from the
    // cadence (two intervals plus slack for processing), never a magic number:
    // a hardcoded one silently becomes either flaky or vacuous the moment
    // KEEPALIVE_INTERVAL changes, which is exactly what it did.
    let heal_bound = authsocket::KEEPALIVE_INTERVAL * 2 + std::time::Duration::from_secs(5);
    let deadline = std::time::Instant::now() + heal_bound;
    loop {
        if core.room_members(&room).contains(&sid) {
            break; // healed
        }
        assert!(
            std::time::Instant::now() < deadline,
            "keepalive did not re-assert room membership within {heal_bound:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    client.disconnect().await.expect("disconnect");
}

/// The server must reject joining a room the client's verified identity does
/// not own: no membership, no signed broadcast reaches the client.
#[tokio::test]
async fn join_foreign_room_is_rejected() {
    let (url, core, _seen_rx) = boot_server().await;
    let client_identity = identity_of(CLIENT_KEY).await;

    let wallet = ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("key"));
    let client = AuthSocketClient::connect(&url, &client_identity, wallet)
        .await
        .expect("connect + handshake");

    let (joined_tx, mut joined_rx) = mpsc::unbounded_channel::<Value>();
    client
        .on(
            "joinedRoom",
            Arc::new(move |data| {
                let _ = joined_tx.send(data);
            }),
        )
        .await;

    // A room owned by a DIFFERENT identity.
    let foreign_identity = identity_of(SERVER_KEY).await;
    let foreign_room = format!("{foreign_identity}-test_inbox");
    client
        .join_room(&foreign_room)
        .await
        .expect("emit joinRoom");

    // No joinedRoom confirmation…
    let confirmed =
        tokio::time::timeout(std::time::Duration::from_millis(1500), joined_rx.recv()).await;
    assert!(confirmed.is_err(), "foreign joinRoom must not be confirmed");
    // …and no membership was recorded server-side.
    assert!(
        core.room_members(&foreign_room).is_empty(),
        "server must not record membership in a foreign room"
    );

    client.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn generic_mode_connects_and_exchanges_signed_events_without_authentication_success() {
    let server_identity = identity_of(SERVER_KEY).await;
    let client_identity = identity_of(CLIENT_KEY).await;
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    let (layer, io) = SocketIo::new_layer();
    let (seen_tx, mut seen_rx) = mpsc::unbounded_channel();
    authsocket::attach_with_options(
        &io,
        core.clone(),
        || {
            Ok(ProtoWallet::new(
                PrivateKey::from_hex(SERVER_KEY).expect("server key"),
            ))
        },
        Arc::new(TestDispatcher { seen: seen_tx }),
        authsocket::AttachOptions::generic(),
    );
    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let mut opts = authsocket::AuthSocketClientOptions::generic();
    opts.set_expected_server_identity_key(server_identity.clone());
    let client = AuthSocketClient::connect_with_options(
        &format!("http://{addr}"),
        &client_identity,
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key")),
        opts,
    )
    .await
    .expect("generic client must connect without authenticationSuccess");

    assert_eq!(client.server_identity_key(), server_identity);

    let (got_tx, mut got_rx) = mpsc::channel::<authsocket::VerifiedEvent>(1);
    client
        .on_verified(
            "pong",
            Arc::new(move |ev| {
                let _ = got_tx.try_send(ev);
            }),
        )
        .await;

    client
        .emit("ping", &json!({ "seq": 7 }))
        .await
        .expect("emit ping");
    let seen = tokio::time::timeout(std::time::Duration::from_secs(5), seen_rx.recv())
        .await
        .expect("server ping timeout")
        .expect("server ping");
    assert_eq!(seen.sender, client_identity);
    assert_eq!(seen.event_name, "ping");
    assert_eq!(seen.data, json!({ "seq": 7 }));

    let delivered =
        authsocket::emit_signed_to_all(&io, &core, "pong", &json!({ "ok": true })).await;
    assert_eq!(delivered, 1);

    let pong = tokio::time::timeout(std::time::Duration::from_secs(5), got_rx.recv())
        .await
        .expect("pong timeout")
        .expect("pong");
    assert_eq!(pong.sender, server_identity);
    assert_eq!(pong.event_name, "pong");
    assert_eq!(pong.data, json!({ "ok": true }));

    client.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn expected_server_identity_key_mismatch_fails_closed() {
    let (url, _core, mut seen_rx) = boot_server().await;
    let client_identity = identity_of(CLIENT_KEY).await;
    let wrong_expected = identity_of(CERTIFIER_KEY).await;

    let mut opts = authsocket::AuthSocketClientOptions::default();
    opts.set_expected_server_identity_key(wrong_expected);

    let err = match AuthSocketClient::connect_with_options(
        &url,
        &client_identity,
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key")),
        opts,
    )
    .await
    {
        Ok(client) => {
            let _ = client.disconnect().await;
            panic!("connect must fail closed on expected_server_identity_key mismatch");
        }
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("server identity key mismatch"),
        "unexpected error: {err}"
    );
    // No application event may have been sent to the imposter server.
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), seen_rx.recv())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn signed_failure_events_report_join_and_leave_failures_verbatim() {
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    core.set_max_rooms_per_connection(1);
    let (url, _core, _seen_rx) = boot_server_with_core(core).await;
    let client_identity = identity_of(CLIENT_KEY).await;
    let foreign_identity = identity_of(SERVER_KEY).await;

    let client = AuthSocketClient::connect(
        &url,
        &client_identity,
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key")),
    )
    .await
    .expect("connect");

    let (join_fail_tx, mut join_fail_rx) = mpsc::unbounded_channel::<Value>();
    let (joined_tx, mut joined_rx) = mpsc::unbounded_channel::<Value>();
    let (leave_fail_tx, mut leave_fail_rx) = mpsc::unbounded_channel::<Value>();
    client
        .on(
            "joinFailed",
            Arc::new(move |data| {
                let _ = join_fail_tx.send(data);
            }),
        )
        .await;
    client
        .on(
            "joinedRoom",
            Arc::new(move |data| {
                let _ = joined_tx.send(data);
            }),
        )
        .await;
    client
        .on(
            "leaveFailed",
            Arc::new(move |data| {
                let _ = leave_fail_tx.send(data);
            }),
        )
        .await;

    // Foreign room -> exact TS/atlas-relay reason, roomId, and code (R3-P1-1).
    let foreign_room = format!("{foreign_identity}-inbox");
    client
        .join_room(&foreign_room)
        .await
        .expect("emit foreign joinRoom");
    let foreign_err = tokio::time::timeout(std::time::Duration::from_secs(5), join_fail_rx.recv())
        .await
        .expect("joinFailed foreign timeout")
        .expect("joinFailed foreign");
    assert_eq!(
        foreign_err,
        json!({
            "roomId": foreign_room,
            "code": "ERR_WEBSOCKET_ROOM_NOT_OWNED",
            "reason": "You may only join your own room",
        })
    );

    // R3-P1-2 E2E check: calling `join_room(&foreign_room)` a second time must
    // NOT be short-circuited by stale local membership (i.e. `joinFailed`
    // evicted it cleanly even on fast loopback, so a second attempt hits the
    // server and triggers a second `joinFailed`).
    client
        .join_room(&foreign_room)
        .await
        .expect("retry foreign joinRoom");
    let foreign_err_2 =
        tokio::time::timeout(std::time::Duration::from_secs(5), join_fail_rx.recv())
            .await
            .expect("joinFailed foreign retry timeout")
            .expect("joinFailed foreign retry");
    assert_eq!(foreign_err_2, foreign_err);

    // Per-connection room limit exceeded -> ERR_WEBSOCKET_ROOM_LIMIT_EXCEEDED.
    let own_room_1 = format!("{client_identity}-box1");
    let own_room_2 = format!("{client_identity}-box2");
    client
        .join_room(&own_room_1)
        .await
        .expect("join first own room");
    let joined_1 = tokio::time::timeout(std::time::Duration::from_secs(5), joined_rx.recv())
        .await
        .expect("joinedRoom timeout")
        .expect("joinedRoom");
    assert_eq!(joined_1, json!({ "roomId": own_room_1 }));

    client
        .join_room(&own_room_2)
        .await
        .expect("emit second own room over cap");
    let limit_err = tokio::time::timeout(std::time::Duration::from_secs(5), join_fail_rx.recv())
        .await
        .expect("joinFailed limit timeout")
        .expect("joinFailed limit");
    assert_eq!(
        limit_err,
        json!({
            "roomId": own_room_2,
            "code": "ERR_WEBSOCKET_ROOM_LIMIT_EXCEEDED",
            "reason": "Room limit exceeded",
        })
    );

    // Invalid empty room on joinRoom & leaveRoom -> exact reason, roomId, code.
    client
        .emit("joinRoom", &json!(""))
        .await
        .expect("emit invalid joinRoom");
    let invalid_join = tokio::time::timeout(std::time::Duration::from_secs(5), join_fail_rx.recv())
        .await
        .expect("joinFailed invalid timeout")
        .expect("joinFailed invalid");
    assert_eq!(
        invalid_join,
        json!({
            "roomId": "",
            "code": "ERR_WEBSOCKET_INVALID_ROOM",
            "reason": "Invalid room ID",
        })
    );

    client
        .emit("leaveRoom", &json!(""))
        .await
        .expect("emit invalid leaveRoom");
    let invalid_leave =
        tokio::time::timeout(std::time::Duration::from_secs(5), leave_fail_rx.recv())
            .await
            .expect("leaveFailed invalid timeout")
            .expect("leaveFailed invalid");
    assert_eq!(
        invalid_leave,
        json!({
            "roomId": "",
            "code": "ERR_WEBSOCKET_INVALID_ROOM",
            "reason": "Invalid room ID",
        })
    );

    // Oversized room ID (> MAX_ROOM_ID_BYTES) rejected on both joinRoom and
    // leaveRoom with bounded echoed roomId (R3-P1-1, R3-P2-2).
    let oversized_room = format!(
        "{client_identity}-{}",
        "z".repeat(authsocket::MAX_ROOM_ID_BYTES)
    );
    let expected_truncated = &oversized_room[..authsocket::MAX_ROOM_ID_BYTES];

    client
        .join_room(&oversized_room)
        .await
        .expect("emit oversized joinRoom");
    let oversized_join =
        tokio::time::timeout(std::time::Duration::from_secs(5), join_fail_rx.recv())
            .await
            .expect("joinFailed oversized timeout")
            .expect("joinFailed oversized");
    assert_eq!(
        oversized_join,
        json!({
            "roomId": expected_truncated,
            "code": "ERR_WEBSOCKET_INVALID_ROOM",
            "reason": "Invalid room ID",
        })
    );

    client
        .emit("leaveRoom", &json!(oversized_room))
        .await
        .expect("emit oversized leaveRoom");
    let oversized_leave =
        tokio::time::timeout(std::time::Duration::from_secs(5), leave_fail_rx.recv())
            .await
            .expect("leaveFailed oversized timeout")
            .expect("leaveFailed oversized");
    assert_eq!(
        oversized_leave,
        json!({
            "roomId": expected_truncated,
            "code": "ERR_WEBSOCKET_INVALID_ROOM",
            "reason": "Invalid room ID",
        })
    );

    client.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn identity_authorizer_and_connection_limits_enforce_admission_e2e() {
    let client_identity = identity_of(CLIENT_KEY).await;
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    let allowed = client_identity.clone();
    core.set_identity_authorizer(Arc::new(move |id| id == allowed));
    core.set_connection_limits(authsocket::ConnectionLimits {
        max_total: 4,
        max_per_identity: 1,
    });
    let (url, _core, _seen_rx) = boot_server_with_core(core.clone()).await;

    // 1. Disallowed identity (CERTIFIER_KEY) is rejected before authenticationSuccess.
    let mut opts = authsocket::AuthSocketClientOptions::default();
    opts.set_authentication_success_timeout(std::time::Duration::from_secs(2));
    let rejected = AuthSocketClient::connect_with_options(
        &url,
        &identity_of(CERTIFIER_KEY).await,
        ProtoWallet::new(PrivateKey::from_hex(CERTIFIER_KEY).expect("key")),
        opts.clone(),
    )
    .await;
    assert!(rejected.is_err(), "disallowed identity must be rejected");

    // 2. Allowed identity connects cleanly.
    let first = AuthSocketClient::connect(
        &url,
        &client_identity,
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("key")),
    )
    .await
    .expect("first allowed connection succeeds");

    // 3. Second connection for the same identity exceeds max_per_identity=1.
    let second = AuthSocketClient::connect_with_options(
        &url,
        &client_identity,
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("key")),
        opts,
    )
    .await;
    assert!(
        second.is_err(),
        "second connection for same identity must be rejected by max_per_identity=1"
    );

    first.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn client_multi_handler_once_off_disconnect_and_panic_containment() {
    let client_identity = identity_of(CLIENT_KEY).await;
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    let (layer, io) = SocketIo::new_layer();
    let (seen_tx, _seen_rx) = mpsc::unbounded_channel();
    attach(
        &io,
        core.clone(),
        || {
            Ok(ProtoWallet::new(
                PrivateKey::from_hex(SERVER_KEY).expect("server key"),
            ))
        },
        Arc::new(TestDispatcher { seen: seen_tx }),
    );
    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    let url = format!("http://{addr}");

    let client = AuthSocketClient::connect(
        &url,
        &client_identity,
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key")),
    )
    .await
    .expect("connect");

    let count_a = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count_b = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count_once = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (notify_tx, mut notify_rx) = mpsc::unbounded_channel::<()>();

    let ca = count_a.clone();
    let ntx = notify_tx.clone();
    let sub_a = client
        .on_subscription(
            "notice",
            Arc::new(move |_| {
                ca.fetch_add(1, Ordering::SeqCst);
                let _ = ntx.send(());
            }),
        )
        .await;
    let cb = count_b.clone();
    client
        .on(
            "notice",
            Arc::new(move |_| {
                cb.fetch_add(1, Ordering::SeqCst);
            }),
        )
        .await;
    let co = count_once.clone();
    client
        .once(
            "notice",
            Arc::new(move |_| {
                co.fetch_add(1, Ordering::SeqCst);
            }),
        )
        .await;

    let (disc_tx, mut disc_rx) = mpsc::channel::<()>(1);
    client
        .on_disconnect(Arc::new(move || {
            let _ = disc_tx.try_send(());
        }))
        .await;

    // First emit triggers all three (sub_a, b, once).
    assert_eq!(
        authsocket::emit_signed_to_identity(&io, &core, &client_identity, "notice", &json!(1))
            .await,
        1
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), notify_rx.recv())
        .await
        .expect("first notice timeout");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(count_a.load(Ordering::SeqCst), 1);
    assert_eq!(count_b.load(Ordering::SeqCst), 1);
    assert_eq!(count_once.load(Ordering::SeqCst), 1);

    // Unsubscribe sub_a; second emit triggers only b (once already removed itself).
    assert!(client.off_subscription(sub_a).await);
    let (b2_tx, mut b2_rx) = mpsc::channel::<()>(1);
    client
        .once(
            "notice",
            Arc::new(move |_| {
                let _ = b2_tx.try_send(());
            }),
        )
        .await;
    assert_eq!(
        authsocket::emit_signed_to_identity(&io, &core, &client_identity, "notice", &json!(2))
            .await,
        1
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), b2_rx.recv())
        .await
        .expect("second notice timeout");
    assert_eq!(count_a.load(Ordering::SeqCst), 1);
    assert_eq!(count_b.load(Ordering::SeqCst), 2);
    assert_eq!(count_once.load(Ordering::SeqCst), 1);

    // A panicking handler must be contained and cleanly tear down the client
    // (invoking on_disconnect and flipping is_connected() to false).
    client
        .on(
            "explode",
            Arc::new(|_| {
                panic!("simulated client handler panic");
            }),
        )
        .await;
    assert_eq!(
        authsocket::emit_signed_to_identity(&io, &core, &client_identity, "explode", &json!({}))
            .await,
        1
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), disc_rx.recv())
        .await
        .expect("on_disconnect must fire when a handler panics");
    assert!(!client.is_connected());
}

#[tokio::test]
async fn authsocket_client_observes_server_certificates_deterministically() {
    let server_identity = identity_of(SERVER_KEY).await;
    let client_identity = identity_of(CLIENT_KEY).await;
    let certifier_identity = identity_of(CERTIFIER_KEY).await;
    let server_certificate =
        membership_certificate(SERVER_KEY, CERTIFIER_KEY, &client_identity).await;

    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    let (layer, io) = SocketIo::new_layer();
    let cb_core = core.clone();
    let cb_io = io.clone();
    core.listen_for_certificates_requested(Arc::new(move |sid, requester, _| {
        let core = cb_core.clone();
        let io = cb_io.clone();
        let cert = server_certificate.clone();
        tokio::spawn(async move {
            let _ = send_certificate_response(&io, &core, &sid, &requester, vec![cert]).await;
        });
    }));
    let (seen_tx, _seen_rx) = mpsc::unbounded_channel();
    attach(
        &io,
        core,
        || {
            Ok(ProtoWallet::new(
                PrivateKey::from_hex(SERVER_KEY).expect("server key"),
            ))
        },
        Arc::new(TestDispatcher { seen: seen_tx }),
    );
    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let (cert_tx, mut cert_rx) = mpsc::unbounded_channel();
    let mut opts = authsocket::AuthSocketClientOptions::default();
    opts.set_requested_certificates(membership_request(certifier_identity));
    opts.set_on_certificates_received(Arc::new(move |signer, certs| {
        let _ = cert_tx.send((signer, certs));
    }));

    let client = AuthSocketClient::connect_with_options(
        &format!("http://{addr}"),
        &client_identity,
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key")),
        opts,
    )
    .await
    .expect("connect with server certificate request");

    let (signer, certs) = tokio::time::timeout(std::time::Duration::from_secs(5), cert_rx.recv())
        .await
        .expect("server certificate delivery timeout")
        .expect("server certificate channel");
    assert_eq!(signer, server_identity);
    assert_eq!(certs.len(), 1);

    client.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn one_mib_event_round_trips_with_recommended_socket_io_builder() {
    let client_identity = identity_of(CLIENT_KEY).await;
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    // P2-9: `recommended_socket_io_builder()` sets a 5 MiB Socket.IO frame cap
    // so a ~1 MiB BRC-103 payload (~3.5-4 MiB JSON byte array) round-trips
    // cleanly in both directions.
    let (layer, io) = authsocket::recommended_socket_io_builder().build_layer();
    let (seen_tx, mut seen_rx) = mpsc::unbounded_channel();
    attach(
        &io,
        core.clone(),
        || {
            Ok(ProtoWallet::new(
                PrivateKey::from_hex(SERVER_KEY).expect("server key"),
            ))
        },
        Arc::new(TestDispatcher { seen: seen_tx }),
    );
    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let client = AuthSocketClient::connect(
        &format!("http://{addr}"),
        &client_identity,
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key")),
    )
    .await
    .expect("client connect");

    let (reply_tx, mut reply_rx) = mpsc::unbounded_channel();
    client
        .on(
            "largeReply",
            Arc::new(move |data| {
                let _ = reply_tx.send(data);
            }),
        )
        .await;

    // 960 KiB string fits within the 1 MiB application envelope cap while
    // expanding to ~3.4 MiB as a JSON byte array in AuthMessage.payload.
    let large_body = "x".repeat(960 * 1024);
    client
        .emit("largeUpload", &json!({ "blob": large_body }))
        .await
        .expect("emit near-1 MiB event");

    let received = tokio::time::timeout(std::time::Duration::from_secs(10), seen_rx.recv())
        .await
        .expect("server should receive near-1 MiB event")
        .expect("server event channel open");
    assert_eq!(received.event_name, "largeUpload");
    assert_eq!(
        received
            .data
            .get("blob")
            .and_then(Value::as_str)
            .map(str::len),
        Some(960 * 1024)
    );

    // Now send a near-1 MiB signed event back from server to client.
    let sent = authsocket::emit_signed_to_identity(
        &io,
        &core,
        &client_identity,
        "largeReply",
        &json!({ "blob": large_body }),
    )
    .await;
    assert_eq!(sent, 1);

    let reply = tokio::time::timeout(std::time::Duration::from_secs(10), reply_rx.recv())
        .await
        .expect("client should receive near-1 MiB reply")
        .expect("reply channel open");
    assert_eq!(
        reply.get("blob").and_then(Value::as_str).map(str::len),
        Some(960 * 1024)
    );

    client.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn malformed_auth_message_disconnects_socket_fail_closed() {
    let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    let (layer, io) = authsocket::recommended_socket_io_builder().build_layer();
    let (seen_tx, _seen_rx) = mpsc::unbounded_channel();
    attach(
        &io,
        core.clone(),
        || {
            Ok(ProtoWallet::new(
                PrivateKey::from_hex(SERVER_KEY).expect("server key"),
            ))
        },
        Arc::new(TestDispatcher { seen: seen_tx }),
    );
    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let (ready_tx, mut ready_rx) = mpsc::channel::<()>(1);
    let (closed_tx, mut closed_rx) = mpsc::channel::<()>(1);
    let raw_client = rust_socketio::asynchronous::ClientBuilder::new(format!("http://{addr}"))
        .on(Event::Connect, move |_, _| {
            let ready_tx = ready_tx.clone();
            async move {
                let _ = ready_tx.try_send(());
            }
            .boxed()
        })
        .on(Event::Close, move |_, _| {
            let closed_tx = closed_tx.clone();
            async move {
                let _ = closed_tx.try_send(());
            }
            .boxed()
        })
        .transport_type(TransportType::Websocket)
        .reconnect(false)
        .connect()
        .await
        .expect("raw connect");

    tokio::time::timeout(std::time::Duration::from_secs(5), ready_rx.recv())
        .await
        .expect("connect ack")
        .expect("ready channel");

    // Emit a syntactically valid JSON object that fails `AuthMessage` schema
    // deserialization. Server must disconnect fail-closed (P1-2).
    raw_client
        .emit(AUTH_MESSAGE_EVENT, json!({ "notAnAuthMessage": true }))
        .await
        .expect("emit malformed frame");

    tokio::time::timeout(std::time::Duration::from_secs(5), closed_rx.recv())
        .await
        .expect("server must disconnect malformed authMessage promptly")
        .expect("close channel");

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while core.connection_count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(core.connection_count(), 0);
}

#[tokio::test]
async fn client_handshake_fails_fast_when_server_closes_socket() {
    let client_identity = identity_of(CLIENT_KEY).await;
    let (layer, io) = SocketIo::new_layer();
    // Server accepts the Socket.IO connection and then closes it shortly after
    // receiving any authMessage without completing BRC-103.
    io.ns("/", |socket: SocketRef| {
        socket.on(AUTH_MESSAGE_EVENT, |s: SocketRef, _data: Data<Value>| {
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                let _ = s.disconnect();
            });
        });
    });

    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let started = tokio::time::Instant::now();
    let result = AuthSocketClient::connect(
        &format!("http://{addr}"),
        &client_identity,
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key")),
    )
    .await;

    let elapsed = started.elapsed();
    assert!(
        result.is_err(),
        "connect must fail when server closes during BRC-103 handshake"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "handshake must fast-fail on socket close instead of waiting 30s (took {elapsed:?})"
    );
}

#[tokio::test]
async fn e2e_drop_proof_client_and_server_release_peer_provider_handlers_and_dispatcher() {
    struct ProbeDispatcher {
        seen: mpsc::UnboundedSender<VerifiedEvent>,
    }

    #[async_trait::async_trait]
    impl AppDispatcher<Arc<ProtoWallet>> for ProbeDispatcher {
        async fn dispatch(
            &self,
            _io: &SocketIo,
            server: &AuthSocketServer<Arc<ProtoWallet>>,
            socket: &SocketRef,
            event: VerifiedEvent,
        ) {
            let _ = self.seen.send(event.clone());
            if event.event_name == "probePing" {
                let _ = emit_signed_to_socket(socket, server, "probePong", &event.data).await;
            }
        }
    }

    let client_identity = identity_of(CLIENT_KEY).await;
    let certifier_identity = identity_of(CERTIFIER_KEY).await;

    let server: SharedAuthSocketServer<Arc<ProtoWallet>> = Arc::new(AuthSocketServer::new());
    let weak_server = Arc::downgrade(&server);
    // Request certificates so the client CertificateProvider callback actually
    // fires and exercises the M-1 Peer<->provider callback lifecycle.
    server.set_certificates_to_request(membership_request(certifier_identity));
    server.set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });

    let (seen_tx, mut seen_rx) = mpsc::unbounded_channel();
    let dispatcher = Arc::new(ProbeDispatcher { seen: seen_tx });
    let weak_dispatcher = Arc::downgrade(&dispatcher);

    let server_wallet_probes: Arc<parking_lot::Mutex<Vec<std::sync::Weak<ProtoWallet>>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let probes_for_factory = server_wallet_probes.clone();

    let (layer, io) = authsocket::recommended_socket_io_builder().build_layer();
    attach(
        &io,
        Arc::clone(&server),
        move || {
            let w = Arc::new(ProtoWallet::new(
                PrivateKey::from_hex(SERVER_KEY).expect("server key"),
            ));
            probes_for_factory.lock().push(Arc::downgrade(&w));
            Ok(w)
        },
        Arc::clone(&dispatcher),
    );

    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serve_handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("serve");
    });

    // Client wallet wrapped in Arc so Weak::strong_count() == 0 directly proves
    // Peer<Arc<ProtoWallet>> was dropped with zero leaked references.
    let client_wallet = Arc::new(ProtoWallet::new(
        PrivateKey::from_hex(CLIENT_KEY).expect("client key"),
    ));
    let weak_client_wallet = Arc::downgrade(&client_wallet);

    let provider_probe = Arc::new(());
    let weak_provider = Arc::downgrade(&provider_probe);
    let provider: CertificateProvider = Arc::new(move |_, _| {
        let _keep = Arc::clone(&provider_probe);
        Box::pin(async move { Ok(Vec::new()) })
    });

    let client = AuthSocketClient::connect_with_certificate_provider_and_options(
        &format!("http://{addr}"),
        &client_identity,
        client_wallet,
        provider,
        authsocket::AuthSocketClientOptions::default(),
    )
    .await
    .expect("e2e connect with provider");

    let (pong_tx, mut pong_rx) = mpsc::unbounded_channel();
    let handler_probe = Arc::new(());
    let weak_handler = Arc::downgrade(&handler_probe);
    client
        .on(
            "probePong",
            Arc::new(move |data| {
                let _keep = Arc::clone(&handler_probe);
                let _ = pong_tx.send(data);
            }),
        )
        .await;

    let disc_probe = Arc::new(());
    let weak_disc = Arc::downgrade(&disc_probe);
    let disc_fired = Arc::new(AtomicBool::new(false));
    let disc_fired_cb = disc_fired.clone();
    client
        .on_disconnect(Arc::new(move || {
            let _keep = Arc::clone(&disc_probe);
            disc_fired_cb.store(true, Ordering::SeqCst);
        }))
        .await;

    // Verify full signed round-trip works before teardown.
    client
        .emit("probePing", &json!({ "ok": 1 }))
        .await
        .expect("emit probePing");
    let seen = tokio::time::timeout(std::time::Duration::from_secs(5), seen_rx.recv())
        .await
        .expect("server dispatch")
        .expect("seen event");
    assert_eq!(seen.event_name, "probePing");
    let pong = tokio::time::timeout(std::time::Duration::from_secs(5), pong_rx.recv())
        .await
        .expect("client pong")
        .expect("pong payload");
    assert_eq!(pong["ok"], 1);

    // Tear down client and drop it.
    client.disconnect().await.expect("disconnect");
    drop(client);

    // Every client-side object (Peer/wallet, CertificateProvider, handlers) and
    // the server's per-connection Connection/Peer/wallet must drop to 0 while
    // the server is still running.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let server_conns_freed = {
            let probes = server_wallet_probes.lock();
            !probes.is_empty() && probes.iter().all(|w| w.strong_count() == 0)
        };
        if weak_client_wallet.strong_count() == 0
            && weak_provider.strong_count() == 0
            && weak_handler.strong_count() == 0
            && weak_disc.strong_count() == 0
            && server_conns_freed
            && server.connection_count() == 0
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "leaked refs after disconnect: client_wallet={}, provider={}, handler={}, disc={}, server_wallets={:?}, conns={}",
            weak_client_wallet.strong_count(),
            weak_provider.strong_count(),
            weak_handler.strong_count(),
            weak_disc.strong_count(),
            server_wallet_probes
                .lock()
                .iter()
                .map(std::sync::Weak::strong_count)
                .collect::<Vec<_>>(),
            server.connection_count()
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Now shut down the HTTP/Socket.IO server and verify M-4: AuthSocketServer
    // and AppDispatcher drop completely with zero SocketIo/Namespace cycles.
    let _ = shutdown_tx.send(());
    tokio::time::timeout(std::time::Duration::from_secs(3), serve_handle)
        .await
        .expect("axum serve shutdown")
        .expect("axum serve join");
    drop(io);
    drop(server);
    drop(dispatcher);

    let server_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while (weak_server.strong_count() > 0 || weak_dispatcher.strong_count() > 0)
        && tokio::time::Instant::now() < server_deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        weak_server.strong_count(),
        0,
        "AuthSocketServer leaked after server shutdown + drop"
    );
    assert_eq!(
        weak_dispatcher.strong_count(),
        0,
        "AppDispatcher leaked after server shutdown + drop"
    );
}

#[tokio::test]
async fn e2e_session_rotation_sustains_traffic_past_small_seen_nonce_cap() {
    struct EchoDispatcher;

    #[async_trait::async_trait]
    impl AppDispatcher<ProtoWallet> for EchoDispatcher {
        async fn dispatch(
            &self,
            _io: &SocketIo,
            server: &AuthSocketServer<ProtoWallet>,
            socket: &SocketRef,
            event: VerifiedEvent,
        ) {
            if event.event_name == "ping" {
                let _ = emit_signed_to_socket(socket, server, "pong", &event.data).await;
            }
        }
    }

    let client_identity = identity_of(CLIENT_KEY).await;
    let server: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    server.set_seen_nonce_cap(16);
    // Keep max_handshakes low (2) to prove legitimate post-auth rotation earns
    // rotation credit and is not tripped by the handshake-flood cap.
    server.set_max_handshakes_per_connection(2);

    let (layer, io) = authsocket::recommended_socket_io_builder().build_layer();
    attach(
        &io,
        Arc::clone(&server),
        || {
            Ok(ProtoWallet::new(
                PrivateKey::from_hex(SERVER_KEY).expect("server key"),
            ))
        },
        Arc::new(EchoDispatcher),
    );

    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let mut opts = authsocket::AuthSocketClientOptions::default();
    opts.set_seen_nonce_cap(16);
    opts.set_session_rotation_message_threshold(8);

    let client = AuthSocketClient::connect_with_options(
        &format!("http://{addr}"),
        &client_identity,
        ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key")),
        opts,
    )
    .await
    .expect("connect");

    let (pong_tx, mut pong_rx) = mpsc::unbounded_channel();
    client
        .on(
            "pong",
            Arc::new(move |data| {
                let _ = pong_tx.send(data);
            }),
        )
        .await;

    // Send 30 signed round-trips (> 16 seen_nonce_cap, triggering >= 3 rotations).
    for seq in 0..30u64 {
        client
            .emit("ping", &json!({ "seq": seq }))
            .await
            .unwrap_or_else(|e| panic!("emit ping {seq} failed: {e}"));
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), pong_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for pong {seq}"))
            .expect("pong channel open");
        assert_eq!(reply["seq"], seq);
    }

    assert!(
        client.session_rotation_count() >= 3,
        "expected >= 3 proactive BRC-103 session rotations across 30 messages (threshold 8), got {}",
        client.session_rotation_count()
    );
    assert!(client.is_connected());
    client.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn e2e_client_watchdog_expiry_performs_full_teardown_and_drops_peer() {
    struct SilentAfterAuthDispatcher;

    #[async_trait::async_trait]
    impl AppDispatcher<ProtoWallet> for SilentAfterAuthDispatcher {
        async fn dispatch(
            &self,
            _io: &SocketIo,
            _server: &AuthSocketServer<ProtoWallet>,
            _socket: &SocketRef,
            _event: VerifiedEvent,
        ) {
        }
    }

    let client_identity = identity_of(CLIENT_KEY).await;
    let server: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
    let (layer, io) = authsocket::recommended_socket_io_builder().build_layer();
    attach(
        &io,
        Arc::clone(&server),
        || {
            Ok(ProtoWallet::new(
                PrivateKey::from_hex(SERVER_KEY).expect("server key"),
            ))
        },
        Arc::new(SilentAfterAuthDispatcher),
    );

    let app = axum::Router::new().layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let client_wallet = Arc::new(ProtoWallet::new(
        PrivateKey::from_hex(CLIENT_KEY).expect("client key"),
    ));
    let weak_client_wallet = Arc::downgrade(&client_wallet);

    // Long keepalive so no ping wakes the server; short read deadline so the
    // watchdog fires promptly while `client` remains in scope.
    let mut opts = authsocket::AuthSocketClientOptions::default();
    opts.set_keepalive_interval(std::time::Duration::from_secs(60));
    opts.set_read_deadline(std::time::Duration::from_millis(250));

    let client = AuthSocketClient::connect_with_options(
        &format!("http://{addr}"),
        &client_identity,
        client_wallet,
        opts,
    )
    .await
    .expect("connect");

    assert!(client.is_connected());
    assert!(
        weak_client_wallet.strong_count() >= 1,
        "precondition: Peer owns client wallet while connected"
    );

    let (disc_tx, mut disc_rx) = mpsc::unbounded_channel();
    client
        .on_disconnect(Arc::new(move || {
            let _ = disc_tx.send(());
        }))
        .await;

    // Wait for watchdog expiry WITHOUT dropping `client`.
    tokio::time::timeout(std::time::Duration::from_secs(3), disc_rx.recv())
        .await
        .expect("watchdog expiry must trigger on_disconnect")
        .expect("disconnect notification");

    assert!(
        !client.is_connected(),
        "is_connected() must be false after watchdog expiry"
    );

    // While `client` is still alive in scope, its Peer / wallet must already
    // have been dropped by full teardown (M-7).
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while weak_client_wallet.strong_count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        weak_client_wallet.strong_count(),
        0,
        "Peer/wallet must be dropped immediately on watchdog teardown even while AuthSocketClient is still held"
    );

    assert!(
        client.emit("afterWatchdog", &json!({})).await.is_err(),
        "emit must fail after watchdog teardown"
    );
    drop(client);
}
