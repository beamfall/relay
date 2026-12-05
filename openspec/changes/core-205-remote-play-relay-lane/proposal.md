# Gate an interactive relay fallback for remote play

Ticket: CORE-205 (`queue:core:main`).

## Why

The existing relay latency contract protects ordinary playback-control traffic with a 250 ms p99
ceiling. Emulator remote play needs a tighter, separately measured lane, while preserving Relay's
byte-blind design and its existing abuse controls. The current public listener is TLS/TCP and the
QUIC carrier exposes ordered streams, not an end-to-end datagram path.

Calling the existing carrier “near zero latency,” TURN, or a WebRTC relay would therefore be
inaccurate. The first proof uses direct WebRTC/ICE. A relay fallback needs a cross-repository decision
on TURN-style allocation, authentication, routing, and privacy before implementation.

## What changes

- Record direct WebRTC/ICE as the first proof and explicitly refuse to advertise today's passthrough
  Relay as an interactive media relay.
- Define the security, privacy, allocation, isolation, and measurable latency gates that any future
  TURN-style or equivalent relay fallback must meet.
- Keep the existing QUIC stream harness as feasibility evidence only. Its 90 ms p95 and 150 ms p99
  controller targets are not proof that reliable carrier streams satisfy WebRTC media semantics.
- Require an honest unavailable/degraded result whenever a selected fallback misses its live probe.
- Preserve the existing admission, rate, fair-use, byte-blindness, and aggregate-observability
  boundaries in any future allocation design.

## Not in this change

- No ROM acquisition, firmware distribution, emulator runtime, codec, or client UI.
- No claim that reliable QUIC carrier streams are the selected media path. They do not supply public
  UDP allocation, ICE, TURN permissions, consent freshness, or end-to-end datagrams.
- No new public allocation protocol, carrier surface, or dedicated remote-play hostname. Those
  choices require the cross-repository ADR and threat-model review recorded here.
- No claim that every network can provide responsive play.
