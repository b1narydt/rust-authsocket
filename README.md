# authsocket

BRC-103 mutually-authenticated Socket.IO for Rust — wire-compatible with the TypeScript `@bsv/authsocket` / `@bsv/authsocket-client` and Go `authsocket` stacks.

Every application event — including room broadcasts — is signed and verified through a `bsv-sdk` BRC-103 `Peer` and carried over the single `authMessage` Socket.IO event. There are no unsigned application or room-broadcast events.

## Features

| Feature | Default | Pulls in | Provides |
|---------|---------|----------|----------|
| *(none)* | Yes | `bsv-sdk`, `tokio`, `serde_json`, `parking_lot` | Transport-agnostic core: `wire`, `transport`, `peer_session` |
| `server` | No | `socketioxide` | `AuthSocketServer` room & policy core + `server_io` adapter (`attach`, `emit_signed_to_room`, `recommended_socket_io_builder`) |
| `client` | No | `rust_socketio`, `url` | `AuthSocketClient`, `AuthSocketClientOptions`, `validate_socket_url`, `SocketIOTransport` |

Consumers normally enable either `server` or `client`; end-to-end tests enable both (`--all-features`).

## Wire Contract

1. **Single transport event:** Every BRC-103 `AuthMessage` (`initialRequest`, `initialResponse`, `certificateRequest`, `certificateResponse`, `general`) travels on the Socket.IO event `"authMessage"` (`AUTH_MESSAGE_EVENT`).
2. **Signed application envelope:** Application events serialize as UTF-8 JSON `{"eventName": "<name>", "data": <value>}` inside the `payload` of a signed BRC-103 `general` message.
3. **Room naming & ownership:** Rooms follow `{identityKey}-{messageBox}` (`room_id` / `split_room_id`). A client may only join rooms owned by its verified BRC-103 identity key.
4. **Payload sizing:** Default application payload cap is 1 MiB (`DEFAULT_MAX_EVENT_PAYLOAD_BYTES`). Because `AuthMessage.payload` serializes as a JSON byte array (~3.5x–4x expansion), servers should configure Socket.IO via `recommended_socket_io_builder()` (5 MiB, `RECOMMENDED_SOCKET_IO_MAX_PAYLOAD_BYTES`).

## Operating Modes

- **MessageBox mode (default):** After BRC-103 mutual authentication (and optional certificate exchange), the client emits a signed `authenticated` event and waits for `authenticationSuccess`, then runs periodic signed keepalive probes (`KEEPALIVE_INTERVAL`) and a read-deadline watchdog (`READ_DEADLINE`) driven exclusively by cryptographically verified inbound frames.
- **Generic BRC-103 mode (`options.set_require_authentication_success(false)`):** Completes immediately once the BRC-103 handshake (and any requested certificate exchange) finishes, for interoperability with generic TS/Go servers.

## Security & Performance Highlights

- **`#![forbid(unsafe_code)]`** crate-wide.
- **Single-pass bounded JSON decoder:** `decode_event_checked` enforces byte limits, nesting depth (`MAX_EVENT_DEPTH = 32`), total node budget (`MAX_EVENT_NODES = 10_000`), duplicate key rejection, and prototype-pollution key rejection (`UNSAFE_KEYS`) in one streaming pass before allocating a `serde_json::Value`.
- **Fail-closed transport handling:** Malformed `authMessage` payloads, saturated inbound queues, malformed verified general payloads, and rejected certificates disconnect immediately.
- **Strict URL validation:** `validate_socket_url` uses the WHATWG `url` parser and rejects plaintext non-loopback URLs unless explicitly opted in, as well as credentials/userinfo, fragments, control characters, backslashes, and port `0`.
- **Server scalability:** `O(k)` bidirectional room index, `O(m)` identity-to-socket index, lock-free handshake setup, encode-once `Arc<[u8]>` broadcast payloads, and bounded-concurrency streaming per-member signing.

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --no-default-features -- -D warnings
cargo clippy --all-targets --features server -- -D warnings
cargo clippy --all-targets --features client -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
cargo test --no-default-features
cargo test --features server
cargo test --features client
cargo test --all-features
```

## Security

See [SECURITY.md](SECURITY.md) for the security model and vulnerability disclosure policy.

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
