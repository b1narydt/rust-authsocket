//! Official `bsv-blockchain/ts-stack` AuthSocket conformance test suite.
//!
//! Loads `tests/conformance/authsocket.json` (vendored verbatim from
//! `bsv-blockchain/ts-stack@7adb874651059388195df550611fa05f13d1a674`) and
//! asserts every one of the 12 vectors (`messaging.authsocket.1` through
//! `messaging.authsocket.12`) against this crate's wire, transport, server,
//! and client implementations.

use std::collections::HashSet;

use authsocket::wire::{
    decode_event_checked, encode_event_checked, is_valid_identity_key, AUTH_MESSAGE_EVENT,
    DEFAULT_MAX_EVENT_PAYLOAD_BYTES,
};
use bsv::auth::types::{AuthMessage, MessageType};
use serde_json::{json, Value};

const VECTORS_JSON: &str = include_str!("conformance/authsocket.json");

fn load_suite() -> Value {
    serde_json::from_str(VECTORS_JSON).expect("valid authsocket.json")
}

fn find_vector(id: &str) -> Value {
    let suite = load_suite();
    suite["vectors"]
        .as_array()
        .expect("vectors array")
        .iter()
        .find(|v| v["id"].as_str() == Some(id))
        .cloned()
        .unwrap_or_else(|| panic!("missing conformance vector {id}"))
}

#[test]
fn conformance_manifest_contains_all_12_official_vectors() {
    let suite = load_suite();
    assert_eq!(suite["id"].as_str(), Some("messaging.authsocket"));
    let vectors = suite["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 12, "expected all 12 official vectors");
    let ids: HashSet<&str> = vectors
        .iter()
        .map(|v| v["id"].as_str().expect("vector id"))
        .collect();
    for i in 1..=12 {
        let id = format!("messaging.authsocket.{i}");
        assert!(ids.contains(id.as_str()), "missing {id}");
    }
}

#[test]
fn vector_2_event_envelope_shape() {
    let v = find_vector("messaging.authsocket.2");
    let envelope = &v["input"]["envelope"];
    let event_name = envelope["eventName"].as_str().expect("eventName");
    let data = &envelope["data"];
    let bytes = encode_event_checked(event_name, data, DEFAULT_MAX_EVENT_PAYLOAD_BYTES)
        .expect("encode conformance envelope");
    let raw: Value = serde_json::from_slice(&bytes).expect("valid json");
    for field in v["expected"]["required_fields"]
        .as_array()
        .expect("required_fields")
    {
        let key = field.as_str().expect("field name");
        assert!(raw.get(key).is_some(), "encoded envelope missing {key}");
    }
    let (decoded_name, decoded_data) =
        decode_event_checked(&bytes, DEFAULT_MAX_EVENT_PAYLOAD_BYTES)
            .expect("decode conformance envelope");
    assert_eq!(decoded_name, event_name);
    assert_eq!(decoded_data, *data);
}

#[test]
fn vector_4_auth_message_types_enum() {
    let v = find_vector("messaging.authsocket.4");
    let expected_types = v["expected"]["enum"].as_array().expect("enum array");
    assert_eq!(expected_types.len(), 3);
    for ty in expected_types {
        let parsed: MessageType =
            serde_json::from_value(ty.clone()).expect("deserialize MessageType");
        let serialized = serde_json::to_value(&parsed).expect("serialize MessageType");
        assert_eq!(&serialized, ty);
    }
}

#[test]
fn vector_5_general_message_payload_decodes_inner_event() {
    let v = find_vector("messaging.authsocket.5");
    assert_eq!(
        v["input"]["socketio_event"].as_str(),
        Some(AUTH_MESSAGE_EVENT)
    );
    let msg: AuthMessage =
        serde_json::from_value(v["input"]["payload"].clone()).expect("deserialize general frame");
    assert_eq!(msg.message_type, MessageType::General);
    let payload = msg.payload.as_deref().expect("payload bytes");
    let (event_name, data) =
        decode_event_checked(payload, DEFAULT_MAX_EVENT_PAYLOAD_BYTES).expect("decode inner event");
    assert_eq!(event_name, "test");
    assert_eq!(data, Value::Null);
}

#[test]
fn vector_11_auth_message_required_fields() {
    let v = find_vector("messaging.authsocket.11");
    let required = v["input"]["required_fields"]
        .as_array()
        .expect("required_fields");
    let base = json!({
        "messageType": "initialRequest",
        "version": "0.1",
        "identityKey": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    });
    let parsed: AuthMessage =
        serde_json::from_value(base.clone()).expect("minimal AuthMessage with required fields");
    assert_eq!(parsed.version, "0.1");
    assert_eq!(parsed.message_type, MessageType::InitialRequest);
    assert!(is_valid_identity_key(&parsed.identity_key));

    // Omitting any required field must fail deserialization.
    for field in required {
        let key = field.as_str().expect("field name");
        let mut incomplete = base.as_object().expect("object").clone();
        incomplete.remove(key);
        let res: Result<AuthMessage, _> = serde_json::from_value(Value::Object(incomplete));
        assert!(
            res.is_err(),
            "AuthMessage missing required field '{key}' must fail deserialization"
        );
    }
}

#[test]
fn vector_12_pubkey_hex_format_over_websocket() {
    let v = find_vector("messaging.authsocket.12");
    for example in v["input"]["valid_examples"]
        .as_array()
        .expect("valid_examples")
    {
        let key = example.as_str().expect("key string");
        assert!(
            is_valid_identity_key(key),
            "valid conformance pubkey must pass: {key}"
        );
    }
    // Reject invalid shapes violating ^0[23][0-9a-fA-F]{64}$.
    assert!(!is_valid_identity_key(""));
    assert!(!is_valid_identity_key(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    ));
    assert!(!is_valid_identity_key("02short"));
    assert!(!is_valid_identity_key(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179g"
    ));
}

#[cfg(feature = "client")]
#[test]
fn vector_9_production_url_requires_wss() {
    let v = find_vector("messaging.authsocket.9");
    let prod_url = v["expected"]["production_url"]
        .as_str()
        .expect("production_url");
    assert_eq!(prod_url, "wss://messagebox.babbage.systems");
    authsocket::validate_socket_url(prod_url, false)
        .expect("production wss:// URL must be accepted");

    let insecure_prod = prod_url.replacen("wss://", "ws://", 1);
    assert!(
        authsocket::validate_socket_url(&insecure_prod, false).is_err(),
        "plaintext ws:// to production host must be rejected by default"
    );
}

#[cfg(all(feature = "server", feature = "client"))]
mod full_stack {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use authsocket::{
        attach, emit_signed_to_identity, AppDispatcher, AuthSocketClient, AuthSocketServer,
        CertificateAuthorizationDecision, SharedAuthSocketServer, VerifiedEvent,
    };
    use bsv::auth::types::RequestedCertificateSet;
    use bsv::primitives::private_key::PrivateKey;
    use bsv::wallet::interfaces::{GetPublicKeyArgs, WalletInterface};
    use bsv::wallet::proto_wallet::ProtoWallet;
    use futures_util::FutureExt;
    use rust_socketio::TransportType;
    use socketioxide::extract::SocketRef;
    use socketioxide::SocketIo;
    use tokio::sync::mpsc;

    const SERVER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000011";
    const CLIENT_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000022";

    struct RecordingDispatcher {
        seen: mpsc::UnboundedSender<(String, VerifiedEvent)>,
    }

    #[async_trait::async_trait]
    impl AppDispatcher<ProtoWallet> for RecordingDispatcher {
        async fn dispatch(
            &self,
            _io: &SocketIo,
            _server: &AuthSocketServer<ProtoWallet>,
            socket: &SocketRef,
            event: VerifiedEvent,
        ) {
            let _ = self.seen.send((socket.id.to_string(), event));
        }
    }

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
        .expect("pubkey")
        .public_key
        .to_der_hex()
    }

    async fn boot_server(
        core: SharedAuthSocketServer<ProtoWallet>,
    ) -> (
        String,
        SocketIo,
        mpsc::UnboundedReceiver<(String, VerifiedEvent)>,
    ) {
        let (layer, io) = SocketIo::new_layer();
        let (tx, rx) = mpsc::unbounded_channel();
        attach(
            &io,
            core,
            || {
                Ok(ProtoWallet::new(
                    PrivateKey::from_hex(SERVER_KEY).expect("server key"),
                ))
            },
            Arc::new(RecordingDispatcher { seen: tx }),
        );
        let app = axum::Router::new().layer(layer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        (format!("http://{addr}"), io, rx)
    }

    #[tokio::test]
    async fn vector_1_and_8_initial_request_yields_conformant_initial_response() {
        let v1 = find_vector("messaging.authsocket.1");
        let v8 = find_vector("messaging.authsocket.8");
        assert_eq!(
            v1["expected"]["server_emits_event"].as_str(),
            Some(AUTH_MESSAGE_EVENT)
        );

        let server_identity = identity_of(SERVER_KEY).await;
        let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
        // Vector 8: configure requestedCertificates on the server so
        // initialResponse explicitly carries requestedCertificates.
        let requested: RequestedCertificateSet = serde_json::from_value(json!({
            "certifiers": [server_identity],
            "types": { "dGVzdC10eXBl": ["field1"] }
        }))
        .expect("requested certificate set");
        core.set_certificates_to_request(requested);
        core.set_certificate_authorizer(|_, _| async { CertificateAuthorizationDecision::Accept });
        let (url, _io, _rx) = boot_server(core).await;

        let (resp_tx, mut resp_rx) = mpsc::channel::<Value>(4);
        let (ready_tx, mut ready_rx) = mpsc::channel::<()>(1);
        let socket = rust_socketio::asynchronous::ClientBuilder::new(&url)
            .on(AUTH_MESSAGE_EVENT, move |payload, _| {
                let tx = resp_tx.clone();
                async move {
                    if let rust_socketio::Payload::Text(values) = payload {
                        if let Some(first) = values.into_iter().next() {
                            let _ = tx.send(first).await;
                        }
                    }
                }
                .boxed()
            })
            .on(rust_socketio::Event::Connect, move |_, _| {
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
            .expect("raw connect");

        tokio::time::timeout(Duration::from_secs(5), ready_rx.recv())
            .await
            .expect("connect ack timeout")
            .expect("connect ack");

        // Send exact vector 1 initialRequest payload verbatim.
        let req_payload = v1["input"]["payload"].clone();
        socket
            .emit(AUTH_MESSAGE_EVENT, req_payload)
            .await
            .expect("emit initialRequest");

        let response = tokio::time::timeout(Duration::from_secs(5), resp_rx.recv())
            .await
            .expect("initialResponse timeout")
            .expect("initialResponse");

        // Assert Vector 1 response_shape fields and types.
        let shape = v1["expected"]["response_shape"]
            .as_object()
            .expect("response_shape");
        assert_eq!(
            response["messageType"].as_str(),
            shape["messageType"].as_str()
        );
        assert_eq!(response["version"].as_str(), shape["version"].as_str());
        assert!(response["identityKey"].is_string());
        assert!(response["yourNonce"].is_string());
        assert!(response["signature"].is_array());
        assert!(response["initialNonce"].is_string());
        // Assert Vector 8: requestedCertificates present as an object.
        assert_eq!(
            v8["expected"]["response_shape_includes"]["requestedCertificates"].as_str(),
            Some("present")
        );
        assert!(
            response["requestedCertificates"].is_object(),
            "server configured with certificatesToRequest must include requestedCertificates: {response}"
        );

        let _ = socket.disconnect().await;
    }

    #[tokio::test]
    async fn vector_3_5_7_and_10_signed_message_delivery_identity_and_transparent_envelope() {
        let v3 = find_vector("messaging.authsocket.3");
        let v7 = find_vector("messaging.authsocket.7");
        let v10 = find_vector("messaging.authsocket.10");

        assert_eq!(v7["expected"]["identity_key_known"].as_bool(), Some(true));
        assert_eq!(
            v10["expected"]["application_sees"]["eventName"].as_str(),
            Some("string")
        );

        let client_identity = identity_of(CLIENT_KEY).await;
        let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
        let (url, io, mut server_events) = boot_server(core.clone()).await;

        let client = AuthSocketClient::connect(
            &url,
            &client_identity,
            ProtoWallet::new(PrivateKey::from_hex(CLIENT_KEY).expect("client key")),
        )
        .await
        .expect("connect");

        // Vector 5 & 10: client emits app event -> signed as BRC-103 general
        // message -> server app sees decoded eventName + data.
        client
            .emit("test", &json!({ "hello": "conformance" }))
            .await
            .expect("emit signed general event");
        let (sid, received_on_server) =
            tokio::time::timeout(Duration::from_secs(5), server_events.recv())
                .await
                .expect("server event timeout")
                .expect("server event");
        assert_eq!(received_on_server.sender, client_identity);
        assert_eq!(received_on_server.event_name, "test");
        assert_eq!(received_on_server.data, json!({ "hello": "conformance" }));

        // Vector 7: server stores verified client identityKey for connection lifetime.
        assert_eq!(
            core.identity_key(&sid).as_deref(),
            Some(client_identity.as_str())
        );

        // Vector 3 & 10: server pushes MessageBox 'message' event to connected
        // recipient -> client handler receives transparent payload fields.
        let (msg_tx, mut msg_rx) = mpsc::channel::<Value>(1);
        let event_name = v3["expected"]["event_received"]
            .as_str()
            .expect("event_received");
        client
            .on(
                event_name,
                Arc::new(move |data| {
                    let _ = msg_tx.try_send(data);
                }),
            )
            .await;

        let payload = v3["input"]["payload_example"].clone();
        let delivered =
            emit_signed_to_identity(&io, &core, &client_identity, event_name, &payload).await;
        assert_eq!(delivered, 1);

        let got = tokio::time::timeout(Duration::from_secs(5), msg_rx.recv())
            .await
            .expect("client message timeout")
            .expect("client message");
        for field in v3["expected"]["payload_has_fields"]
            .as_array()
            .expect("payload_has_fields")
        {
            let key = field.as_str().expect("field name");
            assert!(got.get(key).is_some(), "received message missing {key}");
        }
        assert_eq!(got, payload);

        // Identity still persists until disconnect (Vector 7).
        assert_eq!(
            core.identity_key(&sid).as_deref(),
            Some(client_identity.as_str())
        );

        let _ = client.disconnect().await;
    }

    #[tokio::test]
    async fn vector_6_unauthenticated_connection_disconnected_on_handshake_timeout() {
        let v6 = find_vector("messaging.authsocket.6");
        assert_eq!(v6["expected"]["server_disconnects"].as_bool(), Some(true));

        let core: SharedAuthSocketServer<ProtoWallet> = Arc::new(AuthSocketServer::new());
        core.set_handshake_timeout(Some(Duration::from_millis(250)));
        let (url, _io, _rx) = boot_server(core.clone()).await;

        let (closed_tx, mut closed_rx) = mpsc::channel::<()>(1);
        let socket = rust_socketio::asynchronous::ClientBuilder::new(&url)
            .on(rust_socketio::Event::Close, move |_, _| {
                let tx = closed_tx.clone();
                async move {
                    let _ = tx.try_send(());
                }
                .boxed()
            })
            .transport_type(TransportType::Websocket)
            .reconnect(false)
            .connect()
            .await
            .expect("raw connect");

        // Never send authMessage -> server must disconnect after handshake timeout.
        tokio::time::timeout(Duration::from_secs(3), closed_rx.recv())
            .await
            .expect("server must disconnect silent unauthenticated client");
        assert_eq!(core.connection_count(), 0);
        let _ = socket.disconnect().await;
    }
}
