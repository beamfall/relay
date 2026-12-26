# relay-runtime Specification

## Purpose

Runtime limits and signals `relayd` keeps while serving carriers: when visitor streams may start, how
much unfinished handshake work it holds, and what it reports about listeners, refusals and certificates.

## Requirements

### Requirement: Acknowledgement before relayed streams

The relay SHALL NOT open a visitor stream on a carrier before that carrier's acknowledgement has been
written.

#### Scenario: Visitor arrives while a home connects

- **WHEN** a visitor connects for a hostname while its carrier is still completing the handshake
- **THEN** the home reads the acknowledgement first and the visitor's stream follows

### Requirement: Bounded QUIC handshakes

The relay SHALL limit unfinished QUIC carrier handshakes per source and in total, and SHALL release each
one when it finishes, fails or times out.

#### Scenario: One source opens many handshakes

- **WHEN** one source holds its limit of unfinished QUIC handshakes
- **THEN** the relay refuses its next one and still accepts carriers from other sources

### Requirement: QUIC carrier listener readiness

When a QUIC carrier listener is configured, `/readyz` SHALL fail after that listener stops serving, and
the relay SHALL log an error.

#### Scenario: QUIC socket fails

- **WHEN** the QUIC listener stops while the relay keeps running
- **THEN** `/readyz` answers 503 and names the stopped listener as the reason

### Requirement: Bounded refusal logs

The relay SHALL log repeated carrier refusals at most once a minute for each reason, and SHALL count
every refusal in its metrics.

#### Scenario: Scan of the carrier port

- **WHEN** many connections to the carrier port fail for the same reason within a minute
- **THEN** the log gains one line for that reason and the counters include every failure

### Requirement: Carrier certificate visibility

The relay SHALL log the carrier certificate's expiry at startup and on reload, export it as a metric, and
warn when it is within 14 days of expiry or when other users can read the key file.

#### Scenario: Certificate close to expiry

- **WHEN** the carrier certificate expires within 14 days
- **THEN** the relay logs a warning and keeps serving

### Requirement: Hosted startup safeguards

Before binding, relayd SHALL reject unknown modes and report invalid settings without values.
Hosted mode SHALL require a positive per-carrier byte rate, enabled fair use, a positive
hard limit and redacted connection logs. It SHALL reject development and insecure Redis opt-ins. It SHALL require TLS for remote nonce Redis and any active
remote fair-use Redis, validating each endpoint before connecting.

#### Scenario: Incomplete controls

- **WHEN** hosted mode lacks either abuse control or disables redaction
- **THEN** startup fails and names the invalid settings without echoing their values

#### Scenario: Insecure settings

- **WHEN** hosted mode enables a development or plaintext override or selects a remote plaintext Redis endpoint
- **THEN** startup fails without connecting to that endpoint

#### Scenario: Operator-selected limits

- **WHEN** hosted mode supplies the required controls and uses TLS, loopback or Unix sockets for Redis
- **THEN** startup accepts the profile and preserves the selected positive limits

#### Scenario: Self-hosted defaults

- **WHEN** a single-tenant HMAC deployment omits both abuse controls
- **THEN** startup preserves the existing warning without requiring the hosted profile

### Requirement: Shared fair-use operations

The relay SHALL admit shared-store streams without synchronously flushing pending bytes.
It SHALL bound uncommitted bytes, durably stage outbox records before publication, and
retain the existing fail-closed admission and lease deadlines.

#### Scenario: Concurrent accounting and admission

- **WHEN** several tunnels have accounting work due while a stream requests admission
- **THEN** concurrent outbox updates share a durable commit and overlapping Redis accounting and admission operations can share a round trip
- **AND** admission does not force pending bytes to disk

#### Scenario: Several streams on a tunnel

- **WHEN** several active stream leases on one tunnel need refreshing or releasing
- **THEN** refresh and release work is batched per tunnel and a missing or unconfirmed lease is fenced by its own deadline
- **AND** shutdown joins outstanding work before closing Redis
