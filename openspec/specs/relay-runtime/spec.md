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
