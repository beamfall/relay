## Why

CORE-2258 item 3 and the operator guide call for both abuse controls on shared relays.
Hosted operators also need startup to refuse disabled log redaction, development switches
and plaintext remote Redis connections.

## What Changes

- Enforce the hosted profile before binding listeners. Explain all invalid settings without
  printing supplied values. Keep the existing exact token mode names.
- Require a positive rate, enabled fair use with a positive hard limit, and redacted logs.
- Refuse development and insecure Redis opt-ins. Require TLS for remote nonce and fair-use
  Redis while preserving local sockets and loopback.
- Document the required settings before upgrading. Keep self-hosted defaults.

## Impact

Only hosted relay startup becomes stricter. No changes to the carrier protocol, storage
format or limits chosen by operators.
