# Relay horizontal scaling and failover

Status: scoping doc (RELAY-REVOKE-1). The hosted, multi-instance relay is future-roadmap per
ADR-0025; this document scopes the approach so the single-instance code shipping today does not
foreclose it. It does not describe a built multi-instance deployment.

## What one `relayd` instance is

A relay instance is stateless with respect to *routing*: it maps an incoming public TLS connection
to a live carrier purely by SNI hostname against its in-memory carrier registry (`internal/relay`
`registry`), then splices bytes without terminating client TLS (ADR-0018 §6, DMCA §512(a) blind
relay). Nothing about a spliced stream is persisted. That makes the byte path trivially replicable:
any instance that holds a carrier's live session can serve that carrier's public traffic.

These state boundaries determine what a future multi-instance deployment must configure:

1. **Carrier registry** — which carriers are connected, and which hostnames each claims. A carrier
   dials exactly one relay instance and its session lives on that instance only. A public
   connection can only be served by the instance holding that carrier's session.
2. **Fair-use accounting** — the default memory backend keeps per-tunnel rolling byte counters
   per process and resets them on restart. Sharing those counters requires the Redis backend,
   with the same accounting configuration across instances.
3. **Replay protection** — the hosted verifier requires a durable nonce authority. Its
   process-local cache supplies metrics only. Self-hosted HMAC v2 uses a persistent replay-state
   file, which survives restart. Relays accepting the same token must share one nonce authority
   across instances. A file-backed authority requires shared storage with working advisory locks
   and atomic rename. Separate local files are independent, even when every replica uses the same
   path inside its own filesystem.

## Token expiry and session lifetime (RELAY-REVOKE-1)

Carrier sessions are now torn down when their tunnel token's `expires-at` claim passes, not merely
refused on the next dial (`awaitCarrierEnd` in `internal/relay/relay.go`). This is a local timer over
the token's own already-verified, self-contained signed claim — **not** a fetched revocation list and
**not** a playback-time phone-home (those are prohibited for Entitlement Tokens by ADR-0024/0031;
carrier tunnel tokens are a distinct, revocable token class under ADR-0018 §5). Because tokens carry
a short TTL, the tunnel client proactively establishes a freshly authenticated carrier halfway
through the validity window. The same-identity registration immediately receives all new public
streams. The superseded session keeps only its existing streams until they finish. Past its own
`expires-at` it keeps them while a live same-identity carrier holds its hostnames, for up to
`--superseded-stream-max-age` (4 hours by default), then for `--expired-session-drain` (30 seconds by
default) once no live replacement remains; a carrier that never establishes a replacement is still
closed exactly at expiry. This bounds stale routing to the identity's live authority while avoiding
a forced cut for long streams already in flight.

## Horizontal-scaling approach (scoped, not built)

Two layers, taken in order of blast radius:

- **Stateless byte-path replication is already the easy part.** Multiple `relayd` instances can run;
  the constraint is that a public connection must land on the instance holding the target carrier's
  session. That is a routing problem, not a byte-path problem.

- **Carrier-to-instance routing** is the first thing a hosted deployment must add. Options, cheapest
  first:
  - *Sticky ingress by SNI hostname.* The public load balancer routes each customer subdomain to a
    fixed relay instance (one stable subdomain per customer already holds, ADR-0018 §6). Carriers
    dial the same instance. No shared routing state; the load balancer's host map is the source of
    truth. This is the recommended first step and scales to "many customers, each pinned to one of N
    instances."
  - *Shared carrier registry* (e.g. a small membership store keyed by hostname → instance) only if
    carriers must be able to dial any instance and have public traffic follow. Higher blast radius;
    defer until sticky ingress is proven insufficient.

- **Shared fair-use accounting and nonce authority** must be configured and verified before one
  carrier is fanned across instances. Use the Redis fair-use backend and a common durable replay
  authority. Keep one carrier pinned to one instance when either state backend is local.

## Failover approach (scoped, not built)

- **Carrier reconnect is the failover primitive.** If an instance dies, its carriers' sessions drop;
  the tunnel client redials (initial connect or after any carrier drop, ADR-0018 §5) and re-reads a
  fresh token. Sticky ingress must fail the dead instance over to a healthy one (standard health-check
  + drain), after which carriers re-establish and public routing follows. No relay-side session state
  needs to migrate because none is durable.
- **In-flight streams are not migrated.** A blind splice cannot be handed off mid-stream without
  terminating TLS, which the relay must never do. Failover therefore drops live streams on the dead
  instance; clients re-request. This is acceptable given the connection-path fallback ordering already
  specified (LAN → direct HTTPS → overlay → self-hosted relay → hosted relay, ADR-0018 verification
  implications).
- **A shared Redis outage is not an instance failure.** With `RELAYD_FAIR_USE_STORE=redis`, every
  relay refuses new stream opens during the outage, and live streams continue for up to the lease
  budget (70s at the defaults) before the fence closes them. The per-duration table and its
  tuning flags are in `docs/hosted-relay-launch-runbook.md` (Redis Fair-Use Outage Policy).
- **Token TTL bounds stale-session risk during failover.** Because a session cannot outlive its token
  (RELAY-REVOKE-1), a partition that briefly leaves a carrier attached to a soon-to-be-drained
  instance self-heals at the token deadline even if health-checking is slow.

## Open items (tracked elsewhere)

- Verify shared accounting and replay admission on the intended production storage before
  enabling multi-instance routing or failover (ADR-0025, RV-RELAY-007).
- Keep the nonce authority durable even with one Relay instance. Sticky ingress avoids the need
  for shared accounting when a carrier stays on one instance.
