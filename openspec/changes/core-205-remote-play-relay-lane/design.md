# CORE-205 remote-play relay lane design

## Existing constraints

Relay reads a bounded TLS ClientHello for SNI and then forwards untouched encrypted bytes. A public
connection becomes one carrier stream. QUIC isolates loss recovery between carrier streams, but
`protocol.Session` exposes only `Open` and `Accept`; the public side has no QUIC/WebTransport ingress,
and Relay has no safe way to distinguish controller bytes from video bytes.

The existing reference benchmark measures a 64-byte echo every 5 ms beside saturating media. QUIC
has measured roughly 66–71 ms p99 under real 1% loss in representative default-carrier runs. The
TLS/TCP fallback measured roughly 330–366 ms p99 under that loss because all yamux streams share TCP
loss recovery. The current 250 ms contract is a playback-control regression ceiling, not remote-play
evidence.

## Connection model

The controller and media planes use separate end-to-end TLS connections to the same authorized home
server route. Each public connection maps to a distinct QUIC carrier stream. Media congestion and a
lost QUIC stream packet therefore do not head-of-line block the controller stream at the carrier.
Relay neither marks nor prioritizes either stream; doing so would require inspecting application
traffic or adding linkable routing metadata.

Button-edge reliability, latest-wins analog/motion coalescing, sequence numbers, timestamps, replay
windows, periodic full snapshots, and release-all watchdogs are end-to-end Core/client/home protocol
obligations. They remain inside the encrypted stream. Relay forwards close/reset promptly but is not
the controller state authority.

## Acceptance budget

The relay-specific benchmark uses the CORE-205 WAN/relay profile: 50 ms base RTT, 20 Mbit/s in each
direction, 25 ms queue, and 1% packet loss. It measures the controller echo stream while bidirectional
media saturates a separate public connection/carrier stream. After warmup it records at least 5,000
messages and reports p50, p95, p99, max, loss, and carrier transport.

For QUIC, controller RTT is at most 90 ms p95 and 150 ms p99. This is one component of the broader
150/220 ms p95/p99 input-to-photon relay tier; it is not itself an end-user promise. At 3% and 5%
loss the harness records degradation and verifies bounded completion, but the 1% ceilings are the
release gate.

The tunnel client already reports whether the carrier is QUIC or TLS/TCP. A higher layer probes the
session before launch and during play. TCP is an explicit degraded capability: if it exceeds the
budget, launch is blocked or the session pauses with an honest diagnostic. Increasing application or
network buffering to conceal the miss is forbidden.

## Resource and abuse boundaries

Controller and media connections consume ordinary public, per-source, per-carrier, carrier-identity,
stream-memory, rate, and fair-use capacity. No interactive flag skips these controls. Multiple
controllers multiplex inside the authorized controller connection unless Core explicitly opens and
accounts for additional connections.

Carrier tokens authorize a home-server carrier only. They never authorize a person, controller,
emulator, game, or remote-play session. Short-lived session grants and input authorization remain
end-to-end and are not sent to Relay outside encrypted payloads. Aggregate metrics may add a bounded
pass/fail counter for the benchmark or transport, but never a per-session, account, hostname,
controller, game, or media label.

## Deferred transport evolution

End-to-end QUIC/WebTransport could later carry unreliable latest-state datagrams while reliable
button edges use ordered streams. That requires client-to-home transport, NAT/relay routing, browser
and native capability negotiation, congestion interaction, and privacy review across Core, Cloud,
Relay, and clients. Adding QUIC datagrams only between Relay and the home would not be end-to-end and
is deliberately excluded.

A dedicated interactive carrier or hostname could isolate congestion from all ordinary traffic, but
it also reveals the traffic class and changes issuer/token/routing semantics. A cross-repository ADR
must compare that cost with the byte-blind same-route design before such a surface is added.
