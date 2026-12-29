# Official AuthSocket Conformance Vectors

`authsocket.json` is vendored verbatim from the official BSV TypeScript stack
conformance suite:

- **Repository:** `bsv-blockchain/ts-stack`
- **Commit:** `7adb874651059388195df550611fa05f13d1a674`
- **Path:** `conformance/vectors/messaging/authsocket.json`
- **Suite ID:** `messaging.authsocket` (`v1.1.0`, 12 vectors: `messaging.authsocket.1` .. `messaging.authsocket.12`)

Every vector in `authsocket.json` is loaded and asserted against the Rust
implementation in `tests/conformance.rs`.
