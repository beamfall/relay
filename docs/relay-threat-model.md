# Relay Threat Model

In passthrough mode, Beamfall Relay forwards encrypted client traffic between a public client
and a home-server tunnel. The home server terminates the client’s TLS session.

## What the Passthrough Relay Can Observe

- Carrier authentication success or failure.
- Tunnel connection times, disconnects, and accepted hostnames.
- Public client source address, TLS SNI, connection timing, duration, and byte counts.
- Aggregate relay metrics: active tunnels, active streams, total relayed bytes, handshake failures,
  capacity refusals, and fair-use counters.
- Short-lived operational logs needed to debug abuse, capacity, and reliability incidents.

## What Passthrough TLS Protects

- Relayed HTTP paths, headers, Stream Tokens, Profile ids, media ids, search terms, or playback state.
- Media payload bytes, subtitles, images, or library metadata inside the end-to-end TLS session.
- Watch history unless a client or server deliberately exposes it outside the relay protocol.

## Optional Media Cache

The Media Cache is disabled by default. When enabled, its separate HTTPS listener terminates
cache requests. It sees the segment name and checks a bearer token for the permitted segment set
and expiration on every request. The cache stores ciphertext and metadata for lookup and expiry.
A cache miss can trigger a pull from the home server over a dedicated carrier. Keep authorization
headers and segment identifiers out of access logs, including those of any proxy in front of the
cache. See the [cache protocol](../PROTOCOL.md#cache-push-and-reconciliation-frames).

## Fair-Use and Telemetry Retention

Memory-mode fair-use buckets reset on `relayd` restart. Redis mode durably stages only bounded
aggregate records shaped as `{opaque tunnel digest, bytes, random batch id, created, expires}` in
a private local outbox. It never persists raw tunnel, server, account, hostname, stream, media,
request, or payload identifiers. Confirmed and expired records are durably removed; corrupt,
oversized, symlinked, non-private, locked, or unwritable state fails startup/admission closed.
Fair-use log lines use process-local tunnel pseudonyms rather than raw server or client identifiers.

Relay metrics use bounded labels for dial outcome, forwarding direction, refusal reason and
histogram buckets. They carry no viewer, tunnel or media identifiers. Operators keep transient
logs within the published retention window for the deployment.

## Hosted Relay Custody

Beamfall Cloud owns the account-to-carrier mapping and checks hosted-relay entitlement before
minting a short-lived tunnel token. The relay receives only the opaque carrier id, hostnames, token
timing, nonce, and issuer/audience metadata; hosted token claims do not carry a Beamfall account id.
Relay-side fair-use and quota counters stay within the relay layer. Redis mode shares aggregate
counters among relay instances without reporting them to account systems.

### Token Expiry and Stream Lifetime

Hosted tokens last at most five minutes. Stopping issuance prevents renewal. A carrier without
a replacement closes at expiry. When a carrier rotates, the replacement takes new streams and
the old carrier closes as soon as its last stream ends.

By default, those existing streams can continue for up to four hours past the old token’s expiry
while a live carrier of the same identity holds at least one of its hostnames. If no such carrier
remains at expiry or the relay later detects its loss, the old carrier gets up to 30 seconds
to drain without exceeding the four-hour deadline. The deadline never resets on another rotation.
These are the `relayd` defaults for `--superseded-stream-max-age` and `--expired-session-drain`.
The four-hour limit applies to continuity during renewal. Account changes have a separate timeline.

## Passthrough Byte-Blindness

The relay copies encrypted bytes and counts byte volume at the copy loop. It does not decrypt,
parse, sample, or classify relayed payloads. SNI is used only to route a public connection to the
matching carrier tunnel.

## Apple-Pinning Dependency

The byte-blind claim depends on Beamfall clients pinning and validating the home-server TLS identity
before sending playback requests through a relay. If a platform weakens that pinning, the relay can
still forward bytes, but Beamfall can no longer claim end-to-end byte-blindness for that client path.

## Residuals

- NGAUDIT-X-P18RELAY: Public connection logs redact remote addresses, SNI hostnames, and carrier ids
  by default, but the relay still observes the routable public SNI in memory to choose a carrier.
- NGAUDIT-X-P18RELAY: ECH does not remove that relay-routing dependency until clients and home
  servers support ECH with issuer-minted per-server relay public names. Hostname rotation belongs in
  the hosted hostname/token issuer, not in the relay router.
