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

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Serialize;
use serde_json::{Map, Number, Value};

/// The one Socket.IO event name carrying all BRC-103 frames, both directions.
pub const AUTH_MESSAGE_EVENT: &str = "authMessage";

/// Default maximum encoded byte length of one authenticated application event
/// envelope (`{"eventName": ..., "data": ...}`). Matches TS `@bsv/authsocket`
/// and Go `go-authsocket` (`1 MiB`).
pub const DEFAULT_MAX_EVENT_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Maximum UTF-8 byte length of an application event name (matches TS & Go).
pub const MAX_EVENT_NAME_BYTES: usize = 256;

/// Maximum UTF-8 byte length of a single room identifier accepted into server
/// room membership or echoed verbatim in room failure events (P0-3 / R3-P1-1).
pub const MAX_ROOM_ID_BYTES: usize = 256;

/// Maximum JSON container nesting depth for an application event envelope
/// (matches TS & Go; root envelope object is at depth `0`).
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
///
/// Error messages never interpolate untrusted remote payload tokens.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Event name is empty, reserved, over [`MAX_EVENT_NAME_BYTES`], or
    /// contains control/bidirectional formatting characters.
    InvalidEventName(String),
    /// Encoded payload or structural byte estimate exceeds the configured byte
    /// limit.
    PayloadTooLarge(String),
    /// Payload is invalid UTF-8, invalid JSON, not a strict
    /// `{"eventName", "data"?}` object, contains duplicate top-level keys,
    /// exceeds depth/node limits, or contains unsafe keys or `-0`.
    InvalidEnvelope(String),
    /// Underlying JSON serialization failed.
    SerializationError(String),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEventName(msg) => write!(f, "invalid event name: {msg}"),
            Self::PayloadTooLarge(msg) => write!(f, "event payload too large: {msg}"),
            Self::InvalidEnvelope(msg) => write!(f, "invalid event envelope: {msg}"),
            Self::SerializationError(msg) => write!(f, "event serialization error: {msg}"),
        }
    }
}

impl std::error::Error for WireError {}

/// `true` iff `key` has the canonical lowercase shape of a compressed secp256k1
/// public key (66 lowercase ASCII hex characters with a `02` or `03` prefix,
/// matching TS `@bsv/authsocket-client` and `bsv-sdk` canonical hex output).
#[must_use]
pub fn is_valid_identity_key(key: &str) -> bool {
    key.len() == IDENTITY_KEY_HEX_LEN
        && (key.starts_with("02") || key.starts_with("03"))
        && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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

/// Zero-copy borrowed wire envelope serialized directly to JSON without cloning
/// `data`.
#[derive(Serialize)]
struct EventEnvelopeRef<'a> {
    #[serde(rename = "eventName")]
    event_name: &'a str,
    data: &'a Value,
}

/// Fast byte-level detector for literal negative-zero JSON number tokens
/// (`-0`, `-0.0`, `-0e0`, `-0.00e+5`, etc.) outside JSON strings.
///
/// `serde_json` parses integer `-0` as `i64(0)` without sign, so checking the
/// raw bytes catches integer `-0` while `visit_f64` catches floating-point
/// underflow to `-0.0` (e.g., `-1e-1000`). Zero heap allocations, zero
/// `f64::parse` calls, and never interpolates attacker bytes.
fn has_negative_zero_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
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
            b'-' => {
                i += 1;
                if i < bytes.len() && bytes[i] == b'0' {
                    i += 1;
                    let mut saw_nonzero = false;
                    // Inspect fractional mantissa digits before any exponent.
                    if i < bytes.len() && bytes[i] == b'.' {
                        i += 1;
                        while i < bytes.len() && bytes[i].is_ascii_digit() {
                            if bytes[i] != b'0' {
                                saw_nonzero = true;
                            }
                            i += 1;
                        }
                    }
                    // Skip optional exponent without affecting zero-ness.
                    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
                        i += 1;
                        if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
                            i += 1;
                        }
                        while i < bytes.len() && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                    if !saw_nonzero {
                        return true;
                    }
                }
            }
            _ => i += 1,
        }
    }
    false
}

/// Validate `(event_name, data)` purely by reference against the exact same
/// root-at-depth-0 structural limits enforced on decode (no `Value` cloning).
fn validate_envelope_ref(
    event_name: &str,
    data: &Value,
    max_bytes: usize,
) -> Result<(), WireError> {
    // Root envelope object counts as node #1 at depth 0.
    let mut nodes = 1usize;
    let mut estimated_bytes = 0usize;

    // Top-level key `"eventName"` + its string value (node #2 at depth 1).
    estimated_bytes = estimated_bytes
        .saturating_add("eventName".len())
        .saturating_add(ESTIMATE_KEY_WRAP);
    nodes += 1;
    if event_name.len() > max_bytes {
        return Err(WireError::PayloadTooLarge(format!(
            "string exceeds {max_bytes}-byte limit"
        )));
    }
    estimated_bytes = estimated_bytes
        .saturating_add(event_name.len())
        .saturating_add(ESTIMATE_STRING_WRAP);

    // Top-level key `"data"`.
    estimated_bytes = estimated_bytes
        .saturating_add("data".len())
        .saturating_add(ESTIMATE_KEY_WRAP);
    if estimated_bytes > max_bytes {
        return Err(WireError::PayloadTooLarge(format!(
            "estimated payload size exceeds {max_bytes}-byte limit"
        )));
    }

    // Iterative DFS over `data` starting at depth 1 (direct child of root `{}`).
    let mut stack: Vec<(&Value, usize)> = vec![(data, 1)];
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
                        return Err(WireError::InvalidEnvelope(
                            "event data contains unsafe property key".into(),
                        ));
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

/// Shared structural budget tracked during single-pass streaming JSON decode.
struct CheckedBudget {
    max_bytes: usize,
    nodes: usize,
    estimated_bytes: usize,
    error: Option<WireError>,
}

impl CheckedBudget {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            nodes: 0,
            estimated_bytes: 0,
            error: None,
        }
    }

    fn fail<E: de::Error>(&mut self, err: WireError) -> E {
        if self.error.is_none() {
            self.error = Some(err);
        }
        E::custom("wire envelope validation failed")
    }

    fn enter_node<E: de::Error>(&mut self, depth: usize) -> Result<(), E> {
        self.nodes += 1;
        if self.nodes > MAX_EVENT_NODES || depth > MAX_EVENT_DEPTH {
            return Err(self.fail(WireError::InvalidEnvelope(
                "event data exceeds structural depth or node limit".into(),
            )));
        }
        Ok(())
    }

    fn add_bytes<E: de::Error>(&mut self, extra: usize) -> Result<(), E> {
        self.estimated_bytes = self.estimated_bytes.saturating_add(extra);
        if self.estimated_bytes > self.max_bytes {
            return Err(self.fail(WireError::PayloadTooLarge(format!(
                "estimated payload size exceeds {}-byte limit",
                self.max_bytes
            ))));
        }
        Ok(())
    }

    fn account_key<E: de::Error>(&mut self, key: &str, check_unsafe: bool) -> Result<(), E> {
        if check_unsafe && UNSAFE_KEYS.contains(&key) {
            return Err(self.fail(WireError::InvalidEnvelope(
                "event data contains unsafe property key".into(),
            )));
        }
        if key.len() > self.max_bytes {
            return Err(self.fail(WireError::PayloadTooLarge(format!(
                "object key exceeds {}-byte limit",
                self.max_bytes
            ))));
        }
        self.add_bytes(key.len().saturating_add(ESTIMATE_KEY_WRAP))
    }

    fn account_string<E: de::Error>(&mut self, s: &str) -> Result<(), E> {
        if s.len() > self.max_bytes {
            return Err(self.fail(WireError::PayloadTooLarge(format!(
                "string exceeds {}-byte limit",
                self.max_bytes
            ))));
        }
        self.add_bytes(s.len().saturating_add(ESTIMATE_STRING_WRAP))
    }
}

/// Single-pass streaming `DeserializeSeed` for any JSON `Value` inside `"data"`.
///
/// Counts every key/value token against `MAX_EVENT_NODES`, `MAX_EVENT_DEPTH`,
/// and `estimated_bytes` **before** inserting into `serde_json::Map`, preventing
/// duplicate-key DoS bypasses and bounding stack recursion before allocation.
struct CheckedValueSeed<'a> {
    budget: &'a mut CheckedBudget,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for CheckedValueSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.budget.enter_node(self.depth)?;
        deserializer.deserialize_any(CheckedValueVisitor {
            budget: self.budget,
            depth: self.depth,
        })
    }
}

struct CheckedValueVisitor<'a> {
    budget: &'a mut CheckedBudget,
    depth: usize,
}

impl<'de> Visitor<'de> for CheckedValueVisitor<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value within structural limits")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.budget.add_bytes(ESTIMATE_LITERAL)?;
        Ok(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.budget.add_bytes(ESTIMATE_LITERAL)?;
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.budget.add_bytes(ESTIMATE_NUMBER)?;
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.budget.add_bytes(ESTIMATE_NUMBER)?;
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        if !v.is_finite() {
            return Err(self.budget.fail(WireError::InvalidEnvelope(
                "event data numbers must be finite".into(),
            )));
        }
        if v == 0.0 && v.is_sign_negative() {
            return Err(self.budget.fail(WireError::InvalidEnvelope(
                "negative zero is ambiguous".into(),
            )));
        }
        self.budget.add_bytes(ESTIMATE_NUMBER)?;
        Number::from_f64(v).map(Value::Number).ok_or_else(|| {
            self.budget.fail(WireError::InvalidEnvelope(
                "event data numbers must be finite".into(),
            ))
        })
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.budget.account_string(v)?;
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.budget.account_string(&v)?;
        Ok(Value::String(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        let next_depth = self.depth + 1;
        while let Some(elem) = seq.next_element_seed(CheckedValueSeed {
            budget: self.budget,
            depth: next_depth,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut obj = Map::new();
        let next_depth = self.depth + 1;
        while let Some(key) = map.next_key::<String>()? {
            self.budget.account_key(&key, true)?;
            let value = map.next_value_seed(CheckedValueSeed {
                budget: self.budget,
                depth: next_depth,
            })?;
            obj.insert(key, value);
        }
        Ok(Value::Object(obj))
    }
}

/// Single-pass streaming `DeserializeSeed` for the top-level
/// `{"eventName": ..., "data"?: ...}` envelope object (root at `depth = 0`).
struct CheckedEnvelopeSeed<'a> {
    budget: &'a mut CheckedBudget,
}

impl<'de> DeserializeSeed<'de> for CheckedEnvelopeSeed<'_> {
    type Value = (String, Value);

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.budget.enter_node(0)?;
        deserializer.deserialize_any(CheckedEnvelopeVisitor {
            budget: self.budget,
        })
    }
}

struct CheckedEnvelopeVisitor<'a> {
    budget: &'a mut CheckedBudget,
}

impl<'de> Visitor<'de> for CheckedEnvelopeVisitor<'_> {
    type Value = (String, Value);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object envelope with eventName and optional data")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut event_name: Option<String> = None;
        let mut data: Option<Value> = None;

        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "eventName" => {
                    if event_name.is_some() {
                        return Err(self.budget.fail(WireError::InvalidEnvelope(
                            "event envelope contains duplicate eventName key".into(),
                        )));
                    }
                    self.budget.account_key(&key, false)?;
                    let val = map.next_value_seed(CheckedValueSeed {
                        budget: self.budget,
                        depth: 1,
                    })?;
                    let Value::String(name) = val else {
                        return Err(self.budget.fail(WireError::InvalidEnvelope(
                            "event envelope requires a string eventName".into(),
                        )));
                    };
                    if let Err(err) = validate_event_name(&name) {
                        return Err(self.budget.fail(err));
                    }
                    event_name = Some(name);
                }
                "data" => {
                    if data.is_some() {
                        return Err(self.budget.fail(WireError::InvalidEnvelope(
                            "event envelope contains duplicate data key".into(),
                        )));
                    }
                    self.budget.account_key(&key, false)?;
                    let val = map.next_value_seed(CheckedValueSeed {
                        budget: self.budget,
                        depth: 1,
                    })?;
                    data = Some(val);
                }
                _ => {
                    return Err(self.budget.fail(WireError::InvalidEnvelope(
                        "event envelope contains unexpected top-level keys".into(),
                    )));
                }
            }
        }

        let Some(event_name) = event_name else {
            return Err(self.budget.fail(WireError::InvalidEnvelope(
                "event envelope requires a string eventName".into(),
            )));
        };
        Ok((event_name, data.unwrap_or(Value::Null)))
    }
}

/// Checked variant of [`encode_event`] enforcing TS & Go event-name, structural,
/// and payload-size bounds up to `max_bytes`.
///
/// Validates `event_name` and `data` purely by reference and serializes a
/// borrowed envelope directly to UTF-8 JSON bytes without cloning `data`.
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
    validate_envelope_ref(event_name, data, max_bytes)?;
    let encoded = serde_json::to_vec(&EventEnvelopeRef { event_name, data })
        .map_err(|_| WireError::SerializationError("failed to serialize event envelope".into()))?;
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
#[must_use]
pub fn encode_event(event_name: &str, data: &Value) -> Vec<u8> {
    serde_json::to_vec(&EventEnvelopeRef { event_name, data }).unwrap_or_default()
}

/// Decode and validate a BRC-103 general-message payload into `(eventName, data)`,
/// enforcing the TS & Go `eventPayload` bounds up to `max_bytes` in a single
/// streaming pass:
/// - `max_bytes > 0` and `payload.len() <= max_bytes`
/// - valid UTF-8 and valid single JSON object with only `eventName` (and optional `data`)
/// - no duplicate top-level keys; duplicate nested object keys are counted toward
///   both node and byte budgets before map insertion
/// - valid non-reserved `eventName` (`1..=256` UTF-8 bytes, no control/bidi runes)
/// - bounded nesting depth (`<= 64`, root object at depth `0`), node count (`<= 100_000`),
///   estimated bytes (`<= max_bytes`)
/// - no unsafe object keys (`__proto__`, `constructor`, `prototype`), no non-finite
///   numbers, and no `-0`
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
    if has_negative_zero_token(text) {
        return Err(WireError::InvalidEnvelope(
            "negative zero is ambiguous".into(),
        ));
    }

    let mut budget = CheckedBudget::new(max_bytes);
    let mut de = serde_json::Deserializer::from_str(text);
    let parsed = CheckedEnvelopeSeed {
        budget: &mut budget,
    }
    .deserialize(&mut de);
    match parsed {
        Ok(result) => {
            if de.end().is_err() {
                return Err(WireError::InvalidEnvelope(
                    "trailing characters after JSON envelope".into(),
                ));
            }
            Ok(result)
        }
        Err(_) => {
            if let Some(err) = budget.error {
                Err(err)
            } else {
                Err(WireError::InvalidEnvelope(
                    "event payload must be a valid JSON object envelope".into(),
                ))
            }
        }
    }
}

/// Decode a BRC-103 general-message payload back into `(eventName, data)` using
/// [`DEFAULT_MAX_EVENT_PAYLOAD_BYTES`]. Returns `None` on invalid UTF-8/JSON,
/// missing/invalid `eventName`, extra top-level keys, or structural limit
/// violations (TS yields a `_unknown` sentinel; `None` is the equivalent "no
/// callback will fire").
#[must_use]
pub fn decode_event(payload: &[u8]) -> Option<(String, Value)> {
    decode_event_checked(payload, DEFAULT_MAX_EVENT_PAYLOAD_BYTES).ok()
}

/// Room id convention: `{identityKey}-{messageBox}`. A live listener joins under
/// its OWN identity key; a sender targets the RECIPIENT's identity key — that
/// asymmetry is what makes delivery rendezvous.
#[must_use]
pub fn room_id(identity_key: &str, message_box: &str) -> String {
    format!("{identity_key}-{message_box}")
}

/// 66-hex-char compressed pubkey length, used to split `{key}-{box}` room ids.
pub const IDENTITY_KEY_HEX_LEN: usize = 66;

/// Split a room id back into `(identity_key, message_box)`. Splits after the
/// 66-char hex key (the message box may itself contain hyphens); falls back to
/// the first hyphen if the prefix isn't a 66-char key.
#[must_use]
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
        assert!(decode_event(br#"{"eventName":"ok"} trailing"#).is_none());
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
            let mut m = Map::new();
            m.insert((*unsafe_key).to_string(), Value::from(1));
            assert!(matches!(
                encode_event_checked("ok", &Value::Object(m), DEFAULT_MAX_EVENT_PAYLOAD_BYTES),
                Err(WireError::InvalidEnvelope(_))
            ));
        }

        // Negative zero is rejected on decode (integer, decimal, exponent, underflow).
        for neg_zero in [
            br#"{"eventName":"ok","data":-0}"#.as_slice(),
            br#"{"eventName":"ok","data":-0.0}"#,
            br#"{"eventName":"ok","data":-0.00e+10}"#,
            br#"{"eventName":"ok","data":-1e-1000}"#,
        ] {
            assert!(matches!(
                decode_event_checked(neg_zero, DEFAULT_MAX_EVENT_PAYLOAD_BYTES),
                Err(WireError::InvalidEnvelope(_))
            ));
        }
        // Negative non-zero numbers and string "-0" remain valid.
        assert!(decode_event_checked(
            br#"{"eventName":"ok","data":[-1,-0.5,"-0",0]}"#,
            DEFAULT_MAX_EVENT_PAYLOAD_BYTES
        )
        .is_ok());

        // Exact depth symmetry (P1-1): 64 nested empty arrays under `data`
        // reach depth 64 (valid on BOTH encode and decode); 65 reaches depth 65
        // (rejected on BOTH encode and decode).
        let mut depth_64 = Value::Array(vec![]);
        for _ in 1..MAX_EVENT_DEPTH {
            depth_64 = Value::Array(vec![depth_64]);
        }
        let encoded_64 = encode_event_checked("ok", &depth_64, DEFAULT_MAX_EVENT_PAYLOAD_BYTES)
            .expect("depth 64 must encode");
        let (ev_64, decoded_64) =
            decode_event_checked(&encoded_64, DEFAULT_MAX_EVENT_PAYLOAD_BYTES)
                .expect("depth 64 must decode symmetrically");
        assert_eq!(ev_64, "ok");
        assert_eq!(decoded_64, depth_64);

        let depth_65 = Value::Array(vec![depth_64]);
        assert!(matches!(
            encode_event_checked("ok", &depth_65, DEFAULT_MAX_EVENT_PAYLOAD_BYTES),
            Err(WireError::InvalidEnvelope(_))
        ));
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
        assert!(matches!(
            encode_event_checked("ok", &Value::Null, 0),
            Err(WireError::PayloadTooLarge(_))
        ));
        assert!(matches!(
            decode_event_checked(br#"{"eventName":"ok"}"#, 0),
            Err(WireError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn duplicate_keys_cannot_bypass_node_or_byte_budgets_and_top_level_dups_rejected() {
        // Duplicate top-level keys are rejected.
        assert!(matches!(
            decode_event_checked(
                br#"{"eventName":"bad","eventName":"ok","data":1}"#,
                DEFAULT_MAX_EVENT_PAYLOAD_BYTES
            ),
            Err(WireError::InvalidEnvelope(_))
        ));
        assert!(matches!(
            decode_event_checked(
                br#"{"eventName":"ok","data":1,"data":2}"#,
                DEFAULT_MAX_EVENT_PAYLOAD_BYTES
            ),
            Err(WireError::InvalidEnvelope(_))
        ));

        // Duplicate nested keys count against estimated_bytes and MAX_EVENT_NODES
        // BEFORE serde_json::Map collapses them.
        let mut dup_payload = String::from(r#"{"eventName":"ok","data":{"#);
        for i in 0..500 {
            if i > 0 {
                dup_payload.push(',');
            }
            dup_payload.push_str(r#""k":1"#);
        }
        dup_payload.push_str("}}");
        // Each `"k":1` estimates 1+3 (key) + 24 (number) = 28 bytes -> 500 * 28 = 14,000 bytes,
        // even though the raw payload is ~3,030 bytes and a collapsed Map has only 1 entry.
        assert!(matches!(
            decode_event_checked(dup_payload.as_bytes(), 4096),
            Err(WireError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn wire_error_never_echoes_large_attacker_tokens() {
        let huge_num = format!(r#"{{"eventName":"ok","data":1e{}}}"#, "9".repeat(50_000));
        let err = decode_event_checked(huge_num.as_bytes(), DEFAULT_MAX_EVENT_PAYLOAD_BYTES)
            .expect_err("non-finite overflow number must fail");
        assert!(
            err.to_string().len() < 256,
            "WireError must never echo large attacker payload tokens, got {} bytes",
            err.to_string().len()
        );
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
        // Uppercase hex is rejected to prevent case-sensitive pin mismatches (P2-1).
        assert!(!is_valid_identity_key(
            "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"
        ));
        assert!(!is_valid_identity_key(""));
        assert!(!is_valid_identity_key("02abc"));
        assert!(!is_valid_identity_key(&format!("04{}", "a".repeat(64))));
        assert!(!is_valid_identity_key(&format!("02{}", "g".repeat(64))));
    }
}
