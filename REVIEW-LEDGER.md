# Review Ledger

Deferred findings from the verified-event pump review. Line references describe
the post-fix source in this branch.

## Open

None. All previously deferred review items have been resolved.

## Closed in Pass 2 (Wave-3 Ultra-Hardening)

- **C-4 — Sev-3 — empty-batch guard is narrower than authorizer mode**
  (`src/server.rs`): resolved by design and documented explicitly. When a
  server configures a `CertificateAuthorizer` *without*
  `set_certificates_to_request`, the authorizer intentionally receives the
  empty verified certificate batch so consumers can implement certificate-less
  admission policies (e.g., admitting uncertified peers with reduced privileges
  or logging/rejecting them with a custom reason; see ATLAS #12 and
  `certificate_authorizer_without_requested_certificates_can_admit_or_reject_empty_batch`).
  When `set_certificates_to_request` *is* configured (`sdk_certificate_gate`),
  empty batches are rejected unconditionally before invoking the authorizer.
- **C-6 — Sev-4 — post-frame rejection re-check removed** (`src/server_io.rs`):
  closed by restoring the immediate post-frame `is_rejected_for(&socket_id,
  connection_id)` check right after `on_auth_message_for` returns, disconnecting
  the socket immediately without waiting for the authorization timeout or
  another inbound frame. Additionally, malformed `TryData<AuthMessage>` frames
  now fail closed and disconnect immediately (P1-2).
- **E-4 — Sev-4 — feed-only tests overstate what they prove**
  (`src/server.rs`): closed by strengthening
  `default_server_drains_unsolicited_verified_certificate_batches` and
  `late_certificate_listener_does_not_wedge_response_processing` to run full
  two-peer handshakes with real signed `CertificateResponse` frames and assert
  actual drain completion, verified post-batch general-event delivery, and
  explicit listener observation.

## Closed in Wave 3 Round 1

- **C-2 — Sev-3 — deferred-event ordering** (`src/server.rs`,
  `src/peer_session.rs`): closed by routing released certificate-authorization
  batches through a per-connection `released_events` channel populated under
  the `deferred_events` mutex and drained exclusively by `run_connection_pump`
  with `biased;` priority ahead of `receivers.general` (plus synchronous
  `try_recv` prepending on live events). The certificate task never invokes the
  verified-event sink directly, eliminating concurrent-sink races and preserving
  strict FIFO ordering.
- **C-3 — Sev-3 — deferred-batch truncation** (`src/server.rs`): closed
  as a consequence of FIX 1. The SDK listener now only spawns the authorization
  task and returns. Authorization and the full released-batch sink future run
  outside the SDK's 30-second listener deadline, so that deadline can no longer
  cancel the loop partway through the batch.
- **C-5 — Sev-4 — SDK-error fast-fail opt-in** (`src/server.rs`,
  `src/peer_session.rs`): added opt-in
  `AuthSocketServer::set_fast_fail_on_certificate_error(true)` wired to the
  SDK `Peer`'s background error observer (`MessageType::CertificateResponse`
  and certificate/certifier errors) while preserving `false` as the default so
  retry/deadline semantics remain unchanged unless opted in.
- **B-4 — Sev-4 — closed-channel exit drops buffered frames**
  (`src/server.rs`): removed the premature `is_closed()` exit guard in
  `run_connection_pump`; the pump now drains both `receivers.outgoing` and
  `receivers.general` until `recv()` yields `None`.
- **B-6 — Sev-4 — asymmetric receiver take** (`src/peer_session.rs`):
  `PeerHandle::take_pump_receivers` now locks both `outgoing_rx` and
  `general_rx`, verifies both are `Some`, and only then takes both atomically.
