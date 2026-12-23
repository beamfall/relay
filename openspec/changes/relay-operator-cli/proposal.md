## Why

CORE-1390 asks for one clear path from nothing to a working relayed home server. Today an operator
creates the carrier certificate, key and secret by hand, sets file owners and modes, learns about
missing settings one at a time, and cannot tell a wrong secret from a wrong hostname in the logs.
One shared secret covers every home, so any connected home can claim another home's hostname.

## What Changes

- Add `beamfall-relay`, an operator command that prepares a relay on a VPS (systemd or Docker
  Compose), adds and removes home servers, writes one protected connection file per home, renews the
  carrier certificate and checks an installation.
- Add an optional servers file to `relayd`. Each home has its own hostname and secret, and changes
  apply without a restart. The existing token file and hostname list keep working.
- Report every missing or invalid `relayd` startup setting together, by flag and variable name.
- Record why a carrier was refused in the relay's own logs and metrics. The peer still receives only
  `unauthorized`.
- Let every top-level `relayd` limit be set from the environment as well as by flag.
- Fix defects found in the production audit: visitor streams could reach a home before its
  acknowledgement, unfinished QUIC handshakes were not limited, a dead QUIC listener left the relay
  ready, carrier certificate expiry was not reported, and Compose stopped the relay during its drain.

## Impact

No change to the carrier protocol, token format, default ports or existing deployments. Accounts and
the external registration agent (`relay-install`) stay optional and separate. See ADR-0018.
