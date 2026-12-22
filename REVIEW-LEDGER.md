# Review Ledger

Deferred findings from the verified-event pump review. Line references describe
the post-fix source in this branch.

## Open

- **C-4 — Sev-3 — empty-batch guard is narrower than authorizer mode**
  (`src/server.rs`): the empty-certificate rejection is conditional on
  `sdk_certificate_gate`, so an authorizer configured without
  `set_certificates_to_request` still receives an empty verified batch.
- **C-6 — Sev-4 — post-frame rejection re-check removed**
  (`src/server_io.rs`): the adapter feeds an inbound frame without the parent
  implementation's immediate post-frame certificate-rejection re-check. The
  authorization deadline and opt-in fast-fail still bound the pending state.
- **E-4 — Sev-4 — feed-only tests overstate what they prove**
  (`src/server.rs`):
  `default_server_drains_unsolicited_verified_certificate_batches` and
  `late_certificate_listener_does_not_wedge_response_processing` only establish
  that feed-only `on_auth_message` calls remain bounded; neither test observes a
  drain or completed response processing.

## Closed in this round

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
