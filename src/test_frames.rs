//! Test fixtures shared by the server and client emit tests: one signed
//! frame of every `AuthMessage` type, with the certificate objects' keys
//! deliberately out of order so a test can tell wire key order apart.

use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::types::AuthMessage;
use bsv::primitives::private_key::PrivateKey;

pub(crate) fn key_hex(n: u8) -> String {
    PrivateKey::from_hex(&format!("{n:064x}"))
        .expect("test key")
        .to_public_key()
        .to_der_hex()
}

/// Two certificate types, deliberately not in key order: a `Value`
/// reorders them, the SDK's `IndexMap` keeps them. Parsed from text,
/// since a `json!` literal is itself a sorted `Value`.
pub(crate) fn requested() -> bsv::auth::types::RequestedCertificateSet {
    serde_json::from_str(&format!(
        r#"{{"certifiers":["{}"],"types":{{
        "zGlvZ3JhcGh5LXR5cGUtYmFzZTY0LXBsYWNlaG9sZGVyPQ==":["name","email"],
        "YWNjb3VudC1kZXRhaWxzLXR5cGUtcGxhY2Vob2xkZXI9":["subject"]}}}}"#,
        key_hex(3)
    ))
    .expect("requested certificate set")
}

/// A verifiable certificate in the SDK's (and TS's) field order, with
/// fields and keyring not in key order.
pub(crate) fn certificates() -> Vec<VerifiableCertificate> {
    serde_json::from_str(&format!(
        r#"[{{"type":"{}","serialNumber":"{}","subject":"{}","certifier":"{}",
        "revocationOutpoint":"{}.0","fields":{{"name":"bmFtZQ==","email":"ZW1haWw="}},
        "signature":"3044022001","keyring":{{"name":"a2V5MQ==","email":"a2V5Mg=="}}}}]"#,
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
        key_hex(4),
        key_hex(3),
        "ab".repeat(32),
    ))
    .expect("verifiable certificates")
}

/// One frame of every message type: the handshake pair, the certificate
/// pair, and general messages with a large binary payload and an empty one.
pub(crate) fn frames() -> Vec<AuthMessage> {
    use bsv::auth::types::MessageType;
    let frame = |message_type| AuthMessage {
        version: "0.1".into(),
        message_type,
        identity_key: key_hex(5),
        nonce: None,
        initial_nonce: None,
        your_nonce: None,
        certificates: None,
        requested_certificates: None,
        payload: None,
        signature: None,
    };
    let large: Vec<u8> = (0..1_048_576u32).map(|i| (i % 256) as u8).collect();
    vec![
        AuthMessage {
            initial_nonce: Some("aW5pdGlhbA==".into()),
            requested_certificates: Some(requested()),
            ..frame(MessageType::InitialRequest)
        },
        AuthMessage {
            initial_nonce: Some("aW5pdGlhbA==".into()),
            your_nonce: Some("eW91cnM=".into()),
            certificates: Some(certificates()),
            requested_certificates: Some(requested()),
            signature: Some(vec![0x30, 0x44, 0x02, 0x20, 0xff]),
            ..frame(MessageType::InitialResponse)
        },
        AuthMessage {
            nonce: Some("bm9uY2U=".into()),
            your_nonce: Some("eW91cnM=".into()),
            requested_certificates: Some(requested()),
            signature: Some(vec![1, 2, 3]),
            ..frame(MessageType::CertificateRequest)
        },
        AuthMessage {
            nonce: Some("bm9uY2U=".into()),
            your_nonce: Some("eW91cnM=".into()),
            certificates: Some(certificates()),
            signature: Some(vec![4, 5, 6]),
            ..frame(MessageType::CertificateResponse)
        },
        AuthMessage {
            nonce: Some("bm9uY2U=".into()),
            your_nonce: Some("eW91cnM=".into()),
            payload: Some(large),
            signature: Some((0..=255).collect()),
            ..frame(MessageType::General)
        },
        AuthMessage {
            nonce: Some("bm9uY2U=".into()),
            your_nonce: Some("eW91cnM=".into()),
            payload: Some(Vec::new()),
            signature: Some(vec![7]),
            ..frame(MessageType::General)
        },
    ]
}
