## ADDED Requirements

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
