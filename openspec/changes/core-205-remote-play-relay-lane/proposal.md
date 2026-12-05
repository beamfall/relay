# Bound the relay lane for interactive remote play

Ticket: CORE-205 (`queue:core:main`).

## Why

The existing relay latency contract protects ordinary playback-control traffic with a 250 ms p99
ceiling. Emulator remote play needs a tighter, separately measured lane, while preserving Relay's
byte-blind design and its existing abuse controls. The current public listener is TLS/TCP and the
QUIC carrier exposes ordered streams, not an end-to-end datagram path.

Calling the existing carrier “near zero latency” would therefore be inaccurate. The design needs an
explicit control/media split, measurable QUIC budgets, and an honest degraded result when the TCP
fallback cannot meet them.

## What changes

- Remote-play clients and Core use separate end-to-end encrypted public connections for controller
  traffic and media. Relay maps them to independent carrier streams without learning their role.
- The QUIC relay path gets a remote-play control benchmark with 90 ms p95 and 150 ms p99 ceilings on
  the reference WAN/relay profile. These are relay round-trip acceptance ceilings, not an
  input-to-photon promise.
- TLS/TCP remains a connectivity fallback but cannot be advertised as responsive remote play unless
  the live probe meets the same budget.
- Every connection remains subject to the existing public, source, carrier, identity, memory, rate,
  and fair-use limits. Interactive traffic receives no admission bypass.
- Core/client/home retain session authorization and controller replay, freshness, release-all, and
  disconnect safety. Relay remains unable to parse or forge controller events.

## Not in this change

- No ROM acquisition, firmware distribution, emulator runtime, codec, or client UI.
- No QUIC datagram API. It would not provide end-to-end datagrams while public ingress remains
  TLS/TCP and would invite Relay to terminate application semantics.
- No new carrier surface or dedicated remote-play hostname. Either would expose a traffic class to
  Relay and requires a cross-repository privacy/issuer ADR before implementation.
- No claim that every network can provide responsive play.
