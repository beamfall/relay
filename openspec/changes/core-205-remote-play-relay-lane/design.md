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

## First proof: direct WebRTC

The native first proof uses WebRTC with ICE and prefers a direct peer-to-home path. Media uses SRTP;
controller edges and snapshots use an authenticated data channel with the CORE-205 sequencing,
freshness, and release-all rules. This establishes the emulator/session contract without pretending
the existing Relay implements TURN.

Direct connectivity will fail for some NAT, firewall, and enterprise networks. Supporting those
networks may require TURN-style UDP allocations with TCP/TLS fallback, or another end-to-end
encrypted interactive allocation protocol. The ADR must compare standards compatibility, native and
browser support, allocation abuse, metadata exposure, congestion behavior, operations, and license
cost before a path is selected.

## Why current carrier streams are not the decision

Two separate TLS connections through today's passthrough Relay would map to distinct QUIC carrier
streams and provide useful loss-recovery isolation on the home-facing hop. That can be benchmarked as
an experiment, but the public hop remains TCP and the design provides none of WebRTC's UDP allocation,
ICE, TURN permission/channel binding, consent freshness, or media datagram semantics. Reliable QUIC
streams are therefore feasibility evidence, not the chosen interactive media path.

Button-edge reliability, latest-wins analog/motion coalescing, sequence numbers, timestamps, replay
windows, periodic full snapshots, and release-all watchdogs are end-to-end Core/client/home protocol
obligations. They remain end to end. Any relay forwards packets or opaque ciphertext but is not the
controller state authority.

## Acceptance budget

Every candidate fallback uses the CORE-205 WAN/relay profile: 50 ms base RTT, 20 Mbit/s in each
direction, 25 ms queue, and 1% packet loss. The benchmark measures controller echo while
bidirectional media saturates the candidate path. After warmup it records at least 5,000 messages and
reports p50, p95, p99, max, loss, route type, and transport.

The candidate relay controller RTT is at most 90 ms p95 and 150 ms p99. This is one component of the
broader 150/220 ms p95/p99 input-to-photon relay tier; it is not itself an end-user promise. At 3%
and 5% loss the harness records degradation and verifies bounded completion, but the 1% ceilings are
the release gate. Direct WebRTC and every fallback are reported separately.

Core probes the selected route before launch and during play. A TCP/TLS fallback is an explicit
degraded capability: if it exceeds the budget, launch is blocked or the session pauses with an honest
diagnostic. Increasing application or network buffering to conceal the miss is forbidden.

## Resource and abuse boundaries

Any future interactive allocation consumes bounded global, per-source, per-server, per-account,
bandwidth, packet-rate, memory, and lifetime capacity. No interactive flag skips these controls.
Existing passthrough experiments also consume their ordinary public, per-source, per-carrier,
carrier-identity, stream-memory, rate, and fair-use limits.

Carrier tokens authorize a home-server carrier only and SHALL NOT authorize an interactive
allocation. A future allocation uses a short-lived, audience-bound, single-purpose credential with
replay protection, revocation, consent freshness, and server/profile/session scope while avoiding a
durable account join at Relay. The ADR must assign mint, verify, and revocation authority explicitly.

Controller input authorization remains end to end. Aggregate metrics may add a bounded pass/fail
counter for route type or transport, but never a per-session, account, hostname, controller, game, or
media label.

## ADR decision required before implementation

The ADR decides between standards-based TURN, a dedicated WebRTC-compatible service, or another
end-to-end interactive allocation. It specifies public UDP/TCP/TLS exposure, authentication,
allocation and permission lifetimes, consent freshness, amplification defenses, quotas, regional
routing, failover, privacy retention, and client capability negotiation.

It also decides whether the existing Relay process may host that service. Co-location cannot silently
broaden the current Relay's byte-blind threat model or make carrier credentials valid allocation
credentials. Adding QUIC datagrams only between Relay and the home is not end to end and remains
excluded.
