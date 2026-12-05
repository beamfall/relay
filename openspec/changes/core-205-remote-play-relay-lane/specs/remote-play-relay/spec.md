## ADDED Requirements

### Requirement: Direct WebRTC is the first remote-play transport proof

The first native proof SHALL use WebRTC/ICE and prefer a direct client-to-home route. Beamfall SHALL
NOT advertise the existing passthrough Relay as TURN or as a responsive interactive media relay.
Reliable QUIC carrier-stream measurements MAY be feasibility evidence only.

#### Scenario: Direct route succeeds

- **WHEN** ICE establishes an authorized direct route that meets the live latency probe
- **THEN** the session uses that route without sending media through Beamfall Relay

#### Scenario: Direct route fails

- **WHEN** ICE cannot establish an acceptable direct route and no approved relay candidate exists
- **THEN** the host reports relay play unavailable instead of treating passthrough as TURN

### Requirement: An interactive relay fallback requires an approved allocation contract

Before implementation, an ADR SHALL select the allocation protocol and define UDP/TCP/TLS exposure,
credentials, server/session scope, replay and revocation, permission lifetime, consent freshness,
amplification defenses, quotas, routing, failover, and retention. Carrier credentials SHALL NOT be
valid allocation credentials.

#### Scenario: Client requests an allocation with a carrier token

- **WHEN** a client presents a home-server carrier credential to an interactive allocation endpoint
- **THEN** the endpoint rejects it without creating allocation, permission, or routing state

#### Scenario: Allocation loses consent

- **WHEN** consent freshness expires or the scoped session authority revokes the allocation
- **THEN** forwarding stops and bounded allocation state is removed

### Requirement: A candidate relay path meets the remote-play controller budget

On the CORE-205 reference WAN/relay profile, controller echo RTT SHALL be at most 90 ms p95 and 150
ms p99 while media saturates the candidate path. The gate SHALL measure at least 5,000 post-warmup
messages with 1% packet loss and report p50, p95, p99, max, route type, and transport.

#### Scenario: Saturated candidate path with loss

- **WHEN** controller echoes and saturating media share the candidate on the 1% loss profile
- **THEN** controller RTT meets both ceilings and every acknowledged controller edge is returned

#### Scenario: Higher impairment

- **WHEN** loss, reorder, duplication, or queue growth exceeds the release profile
- **THEN** the harness reports the miss instead of increasing buffers or claiming responsive play

### Requirement: Every relay fallback is an explicit measured capability

Core SHALL report the selected direct or relay route and transport accurately. It SHALL NOT
advertise responsive relay play unless a live probe meets the remote-play budget. A fallback SHALL
NOT hide a miss by increasing queues or delaying controller delivery.

#### Scenario: Selected fallback misses the budget

- **WHEN** the live controller probe exceeds a ceiling before or during play
- **THEN** the route and miss remain visible so launch is blocked or play is paused

### Requirement: Remote play receives no admission or accounting bypass

Every interactive allocation SHALL consume bounded global, per-source, per-server, packet-rate,
bandwidth, memory, and lifetime capacity. A co-located passthrough experiment SHALL also consume its
existing carrier, stream-memory, rate, and fair-use limits. Interactive traffic receives no bypass.

#### Scenario: One source opens controller connections to capacity

- **WHEN** a source reaches an allocation, connection, packet-rate, or bandwidth limit
- **THEN** the service refuses additional work without disturbing unrelated authorized allocations

### Requirement: Session and input authority stays end to end

Relay or allocation authentication SHALL NOT replace user, server, profile, emulator, controller, or
session authorization. Controller freshness, replay rejection, state snapshots, and release-all
safety SHALL remain end-to-end Core/client/home protocol obligations.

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
