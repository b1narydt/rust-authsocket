//! Wire contract — shared by server and client, byte-compatible with the TS
//! `@bsv` authsocket stack.
//!
//! Two layers:
//!  1. **Transport frame:** every BRC-103 `AuthMessage` travels over a single
//!     Socket.IO event named [`AUTH_MESSAGE_EVENT`] (`"authMessage"`). The event
//!     argument *is* the `AuthMessage` JSON (camelCase; `payload`/`signature`
//!     serialize as JSON number arrays — this is the bsv-sdk default, do not
//!     base64 them).
//!  2. **Application envelope:** an app event is `{"eventName","data"}` JSON,
//!     encoded to UTF-8 bytes and carried as the `payload` of a signed BRC-103
//!     *general* message. The event name (e.g. `sendMessage-{room}`, `joinRoom`)
//!     is the `eventName` string — there is NO distinct Socket.IO event per app
//!     event or room.

use serde_json::Value;

/// The one Socket.IO event name carrying all BRC-103 frames, both directions.
pub const AUTH_MESSAGE_EVENT: &str = "authMessage";

/// Default maximum encoded byte length of one authenticated application event
/// envelope (`{"eventName": ..., "data": ...}`). Matches TS `@bsv/authsocket`
/// and Go `go-authsocket` (`1 MiB`).
pub const DEFAULT_MAX_EVENT_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Maximum UTF-8 byte length of an application event name (matches TS & Go).
pub const MAX_EVENT_NAME_BYTES: usize = 256;

/// Maximum JSON container nesting depth for an application event envelope
/// (matches TS & Go).
pub const MAX_EVENT_DEPTH: usize = 64;

/// Maximum JSON value node count for an application event envelope (matches TS
/// & Go).
pub const MAX_EVENT_NODES: usize = 100_000;

/// Socket.IO lifecycle / sentinel event names that a signed application event
/// may never carry (matches TS `RESERVED_EVENT_NAMES` & Go `isReservedEventName`).
pub const RESERVED_EVENT_NAMES: &[&str] = &[
    "_unknown",
    "connect",
    "connect_error",
    "disconnect",
    "disconnecting",
    "newListener",
    "removeListener",
];

/// Object property keys rejected anywhere inside an application event payload
/// to prevent JavaScript prototype pollution across TS peers (matches TS
/// `UNSAFE_KEYS` & Go `isUnsafeKey`).
pub const UNSAFE_KEYS: &[&str] = &["__proto__", "constructor", "prototype"];

const ESTIMATE_LITERAL: usize = 4;
const ESTIMATE_NUMBER: usize = 24;
const ESTIMATE_STRING_WRAP: usize = 2;
const ESTIMATE_KEY_WRAP: usize = 3;

/// Errors returned by checked wire-envelope encoding and decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Event name is empty, reserved, over [`MAX_EVENT_NAME_BYTES`], or
    /// contains control/bidirectional formatting characters.
    InvalidEventName(String),
    /// Encoded payload or structural byte estimate exceeds the configured byte
    /// limit.
    PayloadTooLarge(String),
    /// Payload is invalid UTF-8, invalid JSON, not a strict
    /// `{"eventName", "data"?}` object, exceeds depth/node limits, or contains
    /// unsafe keys or `-0`.
    InvalidEnvelope(String),
    /// Underlying JSON serialization failed.
    SerializationError(String),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEventName(msg) => write!(f, "invalid event name: {msg}"),
            Self::PayloadTooLarge(msg) => write!(f, "event payload too large: {msg}"),
            Self::InvalidEnvelope(msg) => write!(f, "invalid event envelope: {msg}"),
            Self::SerializationError(msg) => write!(f, "event serialization error: {msg}"),
        }
    }
}

impl std::error::Error for WireError {}

/// `true` iff `key` has the shape of a compressed secp256k1 public key
/// (66 ASCII hex characters with a `02` or `03` prefix, matching BRC-103 /
/// conformance vector `messaging.authsocket.12`).
pub fn is_valid_identity_key(key: &str) -> bool {
    key.len() == IDENTITY_KEY_HEX_LEN
        && (key.starts_with("02") || key.starts_with("03"))
        && key.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_unsafe_char(c: char) -> bool {
    let code = c as u32;
    code <= 0x1f
        || (0x7f..=0x9f).contains(&code)
        || (0x202a..=0x202e).contains(&code)
        || (0x2066..=0x2069).contains(&code)
}

/// Validate an application event name against the TS & Go `authsocket` rules.
pub fn validate_event_name(event_name: &str) -> Result<(), WireError> {
    if event_name.is_empty() || event_name.len() > MAX_EVENT_NAME_BYTES {
        return Err(WireError::InvalidEventName(format!(
            "event name must be 1..={MAX_EVENT_NAME_BYTES} UTF-8 bytes"
        )));
    }
    if RESERVED_EVENT_NAMES.contains(&event_name) {
        return Err(WireError::InvalidEventName(format!(
            "event name {event_name:?} is reserved"
        )));
    }
    if event_name.chars().any(is_unsafe_char) {
        return Err(WireError::InvalidEventName(
            "event name contains control or bidirectional formatting characters".into(),
        ));
    }
    Ok(())
}

/// Pre-parse structural scan on raw JSON text: enforces `MAX_EVENT_DEPTH` before
/// `serde_json` allocates or recurses, and rejects ambiguous `-0` numeric tokens
/// (`-0`, `-0.0`, `-0e0`, etc.) that `serde_json` may normalize.
fn scan_raw_json_limits(text: &str) -> Result<(), WireError> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => i += 2,
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_EVENT_DEPTH {
                    return Err(WireError::InvalidEnvelope(format!(
                        "JSON nesting depth exceeds {MAX_EVENT_DEPTH}"
                    )));
                }
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'-' => {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && matches!(bytes[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    i += 1;
                }
                let token = &text[start..i];
                if let Ok(f) = token.parse::<f64>() {
                    if !f.is_finite() {
                        return Err(WireError::InvalidEnvelope(format!(
                            "number {token} is not finite"
                        )));
                    }
                    if f == 0.0 && f.is_sign_negative() {
                        return Err(WireError::InvalidEnvelope(
                            "negative zero is ambiguous".into(),
                        ));
                    }
                }
            }
            b'0'..=b'9' => {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && matches!(bytes[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    i += 1;
                }
                let token = &text[start..i];
                if let Ok(f) = token.parse::<f64>() {
                    if !f.is_finite() {
                        return Err(WireError::InvalidEnvelope(format!(
                            "number {token} is not finite"
                        )));
                    }
                }
            }
            _ => i += 1,
        }
    }
    Ok(())
}

/// Validate a parsed JSON value against TS & Go structural limits (depth, node
/// count, unsafe keys, finite/non-negative-zero numbers, and estimated byte size).
fn validate_json_value(root: &Value, max_bytes: usize) -> Result<(), WireError> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0)];
    let mut nodes = 0usize;
    let mut estimated_bytes = 0usize;

    while let Some((val, depth)) = stack.pop() {
        nodes += 1;
        if nodes > MAX_EVENT_NODES || depth > MAX_EVENT_DEPTH {
            return Err(WireError::InvalidEnvelope(
                "event data exceeds structural depth or node limit".into(),
            ));
        }

        match val {
            Value::Null | Value::Bool(_) => {
                estimated_bytes = estimated_bytes.saturating_add(ESTIMATE_LITERAL);
            }
            Value::Number(num) => {
                if let Some(f) = num.as_f64() {
                    if !f.is_finite() {
                        return Err(WireError::InvalidEnvelope(
                            "event data numbers must be finite".into(),
                        ));
                    }
                    if f == 0.0 && f.is_sign_negative() {
                        return Err(WireError::InvalidEnvelope(
                            "negative zero is ambiguous".into(),
                        ));
                    }
                }
                estimated_bytes = estimated_bytes.saturating_add(ESTIMATE_NUMBER);
            }
            Value::String(s) => {
                if s.len() > max_bytes {
                    return Err(WireError::PayloadTooLarge(format!(
                        "string exceeds {max_bytes}-byte limit"
                    )));
                }
                estimated_bytes = estimated_bytes
                    .saturating_add(s.len())
                    .saturating_add(ESTIMATE_STRING_WRAP);
            }
            Value::Array(items) => {
                if items.len() > MAX_EVENT_NODES {
                    return Err(WireError::InvalidEnvelope(
                        "event array exceeds item limit".into(),
                    ));
                }
                for item in items.iter().rev() {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    if UNSAFE_KEYS.contains(&k.as_str()) {
                        return Err(WireError::InvalidEnvelope(format!(
                            "event data contains unsafe property key {k:?}"
                        )));
                    }
                    if k.len() > max_bytes {
                        return Err(WireError::PayloadTooLarge(format!(
                            "object key exceeds {max_bytes}-byte limit"
                        )));
                    }
                    estimated_bytes = estimated_bytes
                        .saturating_add(k.len())
                        .saturating_add(ESTIMATE_KEY_WRAP);
                    if estimated_bytes > max_bytes {
                        return Err(WireError::PayloadTooLarge(format!(
                            "estimated payload size exceeds {max_bytes}-byte limit"
                        )));
                    }
                    stack.push((v, depth + 1));
                }
            }
        }

        if estimated_bytes > max_bytes {
            return Err(WireError::PayloadTooLarge(format!(
                "estimated payload size exceeds {max_bytes}-byte limit"
            )));
        }
    }

    Ok(())
}

/// Checked variant of [`encode_event`] enforcing TS & Go event-name, structural,
/// and payload-size bounds up to `max_bytes`.
pub fn encode_event_checked(
    event_name: &str,
    data: &Value,
    max_bytes: usize,
) -> Result<Vec<u8>, WireError> {
    if max_bytes == 0 {
        return Err(WireError::PayloadTooLarge(
            "max_bytes must be positive".into(),
        ));
    }
    validate_event_name(event_name)?;
    let envelope = serde_json::json!({
        "eventName": event_name,
        "data": data,
    });
    validate_json_value(&envelope, max_bytes)?;
    let encoded =
        serde_json::to_vec(&envelope).map_err(|e| WireError::SerializationError(e.to_string()))?;
    if encoded.len() > max_bytes {
        return Err(WireError::PayloadTooLarge(format!(
            "encoded payload is {} bytes, exceeding {max_bytes}-byte limit",
            encoded.len()
        )));
    }
    Ok(encoded)
}

/// Checked variant of [`encode_event`] using [`DEFAULT_MAX_EVENT_PAYLOAD_BYTES`].
pub fn try_encode_event(event_name: &str, data: &Value) -> Result<Vec<u8>, WireError> {
    encode_event_checked(event_name, data, DEFAULT_MAX_EVENT_PAYLOAD_BYTES)
}

/// Encode an application event as the UTF-8 JSON bytes that become a BRC-103
/// general-message payload. Mirrors TS `encodeEventPayload`.
///
/// For fallible encoding with full TS/Go validation and size checks, prefer
/// [`try_encode_event`] or [`encode_event_checked`].
pub fn encode_event(event_name: &str, data: &Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "eventName": event_name,
        "data": data,
    }))
    .unwrap_or_default()
}

/// Decode and validate a BRC-103 general-message payload into `(eventName, data)`,
/// enforcing the TS & Go `eventPayload` bounds up to `max_bytes`:
/// - `payload.len() <= max_bytes`
/// - valid UTF-8 and valid single JSON object with only `eventName` (and optional `data`)
/// - valid non-reserved `eventName` (`1..=256` UTF-8 bytes, no control/bidi runes)
/// - bounded nesting depth (`<= 64`), node count (`<= 100_000`), estimated bytes (`<= max_bytes`)
/// - no unsafe object keys (`__proto__`, `constructor`, `prototype`) and no `-0`
pub fn decode_event_checked(
    payload: &[u8],
    max_bytes: usize,
) -> Result<(String, Value), WireError> {
    if max_bytes == 0 || payload.len() > max_bytes {
        return Err(WireError::PayloadTooLarge(format!(
            "payload is {} bytes, exceeding {max_bytes}-byte limit",
            payload.len()
        )));
    }
    let text = std::str::from_utf8(payload)
        .map_err(|_| WireError::InvalidEnvelope("payload is not valid UTF-8".into()))?;
    scan_raw_json_limits(text)?;
    let value: Value = serde_json::from_str(text)
        .map_err(|e| WireError::InvalidEnvelope(format!("invalid JSON: {e}")))?;
    validate_json_value(&value, max_bytes)?;

    let Value::Object(mut map) = value else {
        return Err(WireError::InvalidEnvelope(
            "event payload must be a JSON object envelope".into(),
        ));
    };
    if map.keys().any(|k| k != "eventName" && k != "data") {
        return Err(WireError::InvalidEnvelope(
            "event envelope contains unexpected top-level keys".into(),
        ));
    }
    let Some(Value::String(event_name)) = map.remove("eventName") else {
        return Err(WireError::InvalidEnvelope(
            "event envelope requires a string eventName".into(),
        ));
    };
    validate_event_name(&event_name)?;
    let data = map.remove("data").unwrap_or(Value::Null);
    Ok((event_name, data))
}

/// Decode a BRC-103 general-message payload back into `(eventName, data)` using
/// [`DEFAULT_MAX_EVENT_PAYLOAD_BYTES`]. Returns `None` on invalid UTF-8/JSON,
/// missing/invalid `eventName`, extra top-level keys, or structural limit
/// violations (TS yields a `_unknown` sentinel; `None` is the equivalent "no
/// callback will fire").
pub fn decode_event(payload: &[u8]) -> Option<(String, Value)> {
    decode_event_checked(payload, DEFAULT_MAX_EVENT_PAYLOAD_BYTES).ok()
}

/// Room id convention: `{identityKey}-{messageBox}`. A live listener joins under
/// its OWN identity key; a sender targets the RECIPIENT's identity key — that
/// asymmetry is what makes delivery rendezvous.
pub fn room_id(identity_key: &str, message_box: &str) -> String {
    format!("{identity_key}-{message_box}")
}

/// 66-hex-char compressed pubkey length, used to split `{key}-{box}` room ids.
pub const IDENTITY_KEY_HEX_LEN: usize = 66;

/// Split a room id back into `(identity_key, message_box)`. Splits after the
/// 66-char hex key (the message box may itself contain hyphens); falls back to
/// the first hyphen if the prefix isn't a 66-char key.
pub fn split_room_id(room_id: &str) -> Option<(String, String)> {
    if room_id.len() > IDENTITY_KEY_HEX_LEN
        && room_id.as_bytes()[IDENTITY_KEY_HEX_LEN] == b'-'
        && room_id[..IDENTITY_KEY_HEX_LEN]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Some((
            room_id[..IDENTITY_KEY_HEX_LEN].to_string(),
            room_id[IDENTITY_KEY_HEX_LEN + 1..].to_string(),
        ));
    }
    let (k, b) = room_id.split_once('-')?;
    Some((k.to_string(), b.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_round_trips() {
        let data = serde_json::json!({ "roomId": "abc", "n": 7 });
        let bytes = try_encode_event("sendMessage", &data).expect("checked encode");
        // Wire form is exactly {"eventName":...,"data":...} UTF-8 JSON.
        let s = String::from_utf8(bytes.clone()).unwrap();
        assert!(s.contains(r#""eventName":"sendMessage""#));
        let (ev, got) = decode_event(&bytes).unwrap();
        assert_eq!(ev, "sendMessage");
        assert_eq!(got, data);
    }

    #[test]
    fn decode_accepts_omitted_data_as_null() {
        let (ev, data) = decode_event(br#"{"eventName":"test"}"#).expect("valid without data");
        assert_eq!(ev, "test");
        assert_eq!(data, Value::Null);
    }

    #[test]
    fn decode_bad_payload_is_none() {
        assert!(decode_event(b"not json").is_none());
        assert!(decode_event(br#"{"data":1}"#).is_none()); // missing eventName
        assert!(decode_event(br#"{"eventName":"ok","data":1,"extra":true}"#).is_none());
        assert!(decode_event(&[0xff, 0xfe]).is_none()); // invalid UTF-8
    }

    #[test]
    fn rejects_reserved_and_malformed_event_names() {
        for reserved in RESERVED_EVENT_NAMES {
            assert!(matches!(
                try_encode_event(reserved, &Value::Null),
                Err(WireError::InvalidEventName(_))
            ));
            let raw = format!(r#"{{"eventName":"{reserved}","data":null}}"#);
            assert!(matches!(
                decode_event_checked(raw.as_bytes(), DEFAULT_MAX_EVENT_PAYLOAD_BYTES),
                Err(WireError::InvalidEventName(_))
            ));
        }
        assert!(matches!(
            validate_event_name(""),
            Err(WireError::InvalidEventName(_))
        ));
        let too_long = "a".repeat(MAX_EVENT_NAME_BYTES + 1);
        assert!(matches!(
            validate_event_name(&too_long),
            Err(WireError::InvalidEventName(_))
        ));
        assert!(matches!(
            validate_event_name("bad\nname"),
            Err(WireError::InvalidEventName(_))
        ));
        assert!(matches!(
            validate_event_name("bidi\u{202e}spoof"),
            Err(WireError::InvalidEventName(_))
        ));
        assert!(matches!(
            validate_event_name("isolate\u{2066}spoof"),
            Err(WireError::InvalidEventName(_))
        ));
        assert!(matches!(
            validate_event_name("del\u{007f}char"),
            Err(WireError::InvalidEventName(_))
        ));
    }

    #[test]
    fn rejects_unsafe_keys_negative_zero_and_structural_limits() {
        for unsafe_key in UNSAFE_KEYS {
            let raw = format!(r#"{{"eventName":"ok","data":{{"{unsafe_key}":1}}}}"#);
            assert!(matches!(
                decode_event_checked(raw.as_bytes(), DEFAULT_MAX_EVENT_PAYLOAD_BYTES),
                Err(WireError::InvalidEnvelope(_))
            ));
        }

        // Negative zero is rejected on both decode and encode.
        assert!(matches!(
            decode_event_checked(
                br#"{"eventName":"ok","data":-0}"#,
                DEFAULT_MAX_EVENT_PAYLOAD_BYTES
            ),
            Err(WireError::InvalidEnvelope(_))
        ));
        assert!(matches!(
            decode_event_checked(
                br#"{"eventName":"ok","data":-0.0}"#,
                DEFAULT_MAX_EVENT_PAYLOAD_BYTES
            ),
            Err(WireError::InvalidEnvelope(_))
        ));

        // Depth > MAX_EVENT_DEPTH is rejected before serde_json recursion.
        let deep = format!(
            r#"{{"eventName":"ok","data":{}{}}}"#,
            "[".repeat(MAX_EVENT_DEPTH + 1),
            "]".repeat(MAX_EVENT_DEPTH + 1)
        );
        assert!(matches!(
            decode_event_checked(deep.as_bytes(), DEFAULT_MAX_EVENT_PAYLOAD_BYTES),
            Err(WireError::InvalidEnvelope(_))
        ));

        // Payload byte cap is enforced.
        assert!(matches!(
            decode_event_checked(br#"{"eventName":"ok","data":"1234567890"}"#, 16),
            Err(WireError::PayloadTooLarge(_))
        ));
        assert!(matches!(
            encode_event_checked("ok", &serde_json::json!("1234567890"), 16),
            Err(WireError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn room_id_and_split() {
        let key = "02".to_string() + &"a".repeat(64); // 66 hex chars
        let r = room_id(&key, "payment_inbox");
        assert_eq!(r, format!("{key}-payment_inbox"));
        assert_eq!(
            split_room_id(&r),
            Some((key.clone(), "payment_inbox".to_string()))
        );
        // message box containing a hyphen still splits correctly after the key.
        let r2 = room_id(&key, "inbox-2");
        assert_eq!(split_room_id(&r2), Some((key, "inbox-2".to_string())));
    }

    #[test]
    fn identity_key_validation() {
        assert!(is_valid_identity_key(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        ));
        assert!(is_valid_identity_key(
            "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        ));
        assert!(!is_valid_identity_key(""));
        assert!(!is_valid_identity_key("02abc"));
        assert!(!is_valid_identity_key(&format!("04{}", "a".repeat(64))));
        assert!(!is_valid_identity_key(&format!("02{}", "g".repeat(64))));
    }
}
