# carrier-lifecycle Specification

## Purpose
How long a relay carrier session and its spliced streams live across token expiry and same-identity
rotation: new streams follow the identity's live carrier, existing streams on a superseded carrier
finish within a bounded time, and no session outlives the identity's live authority.

## Requirements

### Requirement: Superseded carriers keep streams while the identity holds a live carrier

When a carrier is superseded by a same-identity replacement and its token expires, the relay SHALL
keep the superseded carrier's existing streams open while a live carrier of the same identity holds
at least one of the superseded carrier's hostnames, for at most `SupersededStreamMaxAge` after the
superseded carrier's token expiry. A live carrier is open, not itself superseded, and holds an
unexpired token. A `SupersededStreamMaxAge` of zero SHALL disable this extension.

#### Scenario: Long stream outlives its carrier's token

- **WHEN** a stream on a superseded carrier is still open after that carrier's token expiry plus
  `ExpiredSessionDrain`, and a live same-identity replacement holds its hostname
- **THEN** the stream stays open and keeps relaying bytes

#### Scenario: Maximum age reached

- **WHEN** a superseded carrier's streams are still open `SupersededStreamMaxAge` after its token
  expiry
- **THEN** the relay closes the carrier and its streams

#### Scenario: Replacement lost just before the maximum age

- **WHEN** the live replacement ends shortly before `SupersededStreamMaxAge` after the superseded
  carrier's token expiry, or had already ended at that expiry
- **THEN** the relay still closes the superseded carrier by that maximum age

#### Scenario: Superseded carriers do not extend each other

- **WHEN** an expired superseded carrier shares a hostname only with another superseded carrier
- **THEN** that other carrier does not count as live and the expired carrier closes within
  `ExpiredSessionDrain`

#### Scenario: Extension disabled

- **WHEN** `SupersededStreamMaxAge` is zero
- **THEN** a superseded carrier closes `ExpiredSessionDrain` after its token expiry, or sooner when
  its last stream ends

### Requirement: Superseded carriers take no new streams

The relay SHALL NOT route new streams to a superseded carrier, and SHALL close a superseded carrier
once its last stream ends.

#### Scenario: Last stream ends

- **WHEN** the last stream on a superseded carrier ends
- **THEN** the relay closes that carrier

### Requirement: Superseded carriers close when the identity loses its live carrier

When no live same-identity carrier holds any of an expired superseded carrier's hostnames, the
relay SHALL allow that carrier's streams at most `ExpiredSessionDrain` more and SHALL then close
it. A carrier that is not superseded SHALL still close at its token expiry.

#### Scenario: Identity stops rotating

- **WHEN** the identity's current carrier closes at its own token expiry and no replacement
  connects
- **THEN** each expired superseded carrier of that identity closes within `ExpiredSessionDrain`
  plus the relay's successor check interval

### Requirement: Superseded carriers do not block renewal and stay bounded

The per-identity carrier cap (`MaxCarriersPerID`, default 4) SHALL count only carriers that are not
superseded, so a renewal is not refused because older carriers are still draining. The relay SHALL
separately keep at most the same number of superseded carriers with open streams per identity, and
on exceeding it SHALL close the oldest of them and its streams.

#### Scenario: Renewal while earlier generations drain

- **WHEN** an identity has superseded carriers with open streams at the carrier cap and connects a
  replacement carrier
- **THEN** the replacement is admitted and takes new streams

#### Scenario: Draining bound exceeded

- **WHEN** a replacement leaves more superseded carriers with open streams than the cap
- **THEN** the relay closes the oldest superseded carrier and keeps the others

### Requirement: Detect silent QUIC carrier loss

tunnel-client SHALL configure outbound QUIC carriers with an eight-second maximum idle
timeout and two-second keepalive period. An idle application SHALL NOT by itself
cause a healthy connection to be closed.

#### Scenario: Silent relay restart

- **WHEN** the relay disappears without delivering a connection close
- **THEN** the connector uses QUIC idle detection to trigger the existing jittered reconnect path

#### Scenario: Healthy idle carrier

- **WHEN** no application data is sent but the peer continues to acknowledge probes
- **THEN** the carrier remains usable across idle timeout intervals subject to normal credential expiry
