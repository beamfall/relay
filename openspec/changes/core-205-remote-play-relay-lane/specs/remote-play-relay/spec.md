## ADDED Requirements

### Requirement: Remote-play control and media use isolated byte-blind streams

Controller traffic and media SHALL use separate end-to-end encrypted public connections. Relay
SHALL map each connection to an independent carrier stream without decrypting, classifying, or
prioritizing its payload. The QUIC carrier SHALL isolate loss recovery between those streams.

#### Scenario: Media saturates its stream

- **WHEN** bidirectional media saturates one public connection and controller traffic uses another
- **THEN** Relay forwards them on independent carrier streams and does not inspect either payload

#### Scenario: Media stream is reset

- **WHEN** the media carrier stream is reset while the controller stream remains healthy
- **THEN** the controller stream continues without waiting for media recovery

### Requirement: The QUIC relay lane meets a remote-play controller budget

On the CORE-205 reference WAN/relay profile, controller echo RTT SHALL be at most 90 ms p95 and
150 ms p99 over QUIC while media saturates a separate stream in both directions. The gate SHALL
measure at least 5,000 post-warmup messages with 1% packet loss and report p50, p95, p99, and max.

#### Scenario: Saturated QUIC carrier with loss

- **WHEN** controller echoes and saturating media share a QUIC carrier on the 1% loss profile
- **THEN** controller RTT meets both ceilings and every acknowledged button edge is returned

#### Scenario: Higher impairment

- **WHEN** loss, reorder, duplication, or queue growth exceeds the release profile
- **THEN** the harness reports the miss instead of increasing buffers or claiming responsive play

### Requirement: TLS/TCP fallback is an explicit degraded capability

The tunnel client SHALL report the selected carrier transport accurately. A higher layer SHALL NOT
advertise responsive relay play over TLS/TCP unless a live probe meets the remote-play budget. Relay
SHALL NOT hide a miss by increasing queues or delaying controller delivery.

#### Scenario: UDP is blocked and TCP misses the budget

- **WHEN** the carrier falls back to TLS/TCP and its live controller probe exceeds a ceiling
- **THEN** the transport and miss remain observable to Core so launch is blocked or play is paused

### Requirement: Remote play receives no admission or accounting bypass

Every controller and media connection SHALL consume the existing global, per-source, per-carrier,
carrier-identity, stream-memory, rate, and fair-use limits. Opening additional controller
connections SHALL NOT reserve capacity or evade those limits.

#### Scenario: One source opens controller connections to capacity

- **WHEN** a source reaches an applicable public or per-carrier stream limit
- **THEN** Relay refuses additional connections exactly as it does for ordinary passthrough traffic

### Requirement: Session and input authority stays end to end

Carrier authentication SHALL authorize only the home-server carrier. Relay SHALL NOT interpret a
carrier credential as user, emulator, game, controller, or session authorization. Controller
freshness, replay rejection, state snapshots, and release-all safety SHALL stay inside the encrypted
Core/client/home protocol.

#### Scenario: A remote-play session grant expires

- **WHEN** the end-to-end session authority rejects or expires a controller grant
- **THEN** Relay gains no new authority and forwards no grant metadata outside encrypted payloads

### Requirement: Remote-play observability remains aggregate and unlinkable

Metrics and logs SHALL NOT add per-session, account, hostname, controller, game, media, or
traffic-role labels. Remote-play benchmarks MAY report bounded aggregate transport and latency
statistics without persisting a per-connection record.

#### Scenario: Benchmark statistics are exported

- **WHEN** the remote-play relay benchmark records latency
- **THEN** its output cannot be joined to a person, account, server route, game, or controller
