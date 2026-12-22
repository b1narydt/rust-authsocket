# Security Policy

## Security Model

`authsocket` enforces BRC-103 mutual authentication over Socket.IO with defense-in-depth invariants:

1. **Zero `unsafe` code:** The crate enforces `#![forbid(unsafe_code)]`.
2. **Cryptographic identity & session binding:**
   - Every application event is signed and verified via a `bsv-sdk` BRC-103 `Peer`.
   - Clients pin the server's verified identity key from `PeerSession` and reject unsolicited server `initialRequest` frames as well as any frame claiming a foreign identity.
   - Consumers can require an exact server identity key via `AuthSocketClientOptions::set_expected_server_identity_key`.
   - Servers verify room ownership against the connection's verified identity key (`{identityKey}-{messageBox}`).
3. **Bounded single-pass wire parsing:**
   - `decode_event_checked` validates payload byte length, nesting depth (`MAX_EVENT_DEPTH = 32`), total JSON node count (`MAX_EVENT_NODES = 10_000`), duplicate keys, and prototype-pollution keys (`__proto__`, `constructor`, `prototype`) in a single streaming pass before allocating `serde_json::Value`.
   - `WireError` never echoes untrusted input back into error strings or logs.
4. **Fail-closed transport & handshake enforcement:**
   - Malformed `authMessage` payloads, sustained inbound queue saturation, and malformed verified general payloads trigger immediate fail-closed disconnection on both server and client.
   - Server handshake deadlines remain armed until either a verified general message is received or certificate authorization accepts the peer; an `InitialResponse` frame alone cannot disarm the deadline.
   - Client liveness (`last_inbound_ms`) is only refreshed after cryptographic verification (`get_authenticated_session`, verified server certificates, or verified server-pinned general messages).
5. **Transport URL hygiene:**
   - `validate_socket_url` parses URLs with the WHATWG `url` crate (matching `rust_socketio`), rejects non-loopback plaintext (`http://`/`ws://`) by default, and rejects userinfo, fragments, backslashes, port `0`, and control/whitespace characters.
6. **Panic isolation:**
   - Consumer callbacks (`IdentityAuthorizer`, `CertificateAuthorizer`, `OnCertificatesRequested`, `AppDispatcher`, `CertificateProvider`, `EventHandler`, `DisconnectHandler`, `on_error`) are isolated against unwinding panics so a misbehaving callback cannot poison locks or crash peer connections.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories on the repository (`b1narydt/rust-authsocket`) with:

- A clear description of the issue and affected component (`wire`, `server`, `server_io`, `client`).
- Reproduction steps or a minimal proof-of-concept test.
- Expected vs. actual security behavior and assessed impact.

We aim to acknowledge reports within 48 hours and coordinate a fix and disclosure timeline with the reporter.
