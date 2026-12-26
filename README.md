<p align="center">
  <img src=".github/brand/beamfall-logo.png" alt="Beamfall" width="96" height="96">
</p>

<h1 align="center">Beamfall Relay</h1>

<p align="center">
  Secure remote access to a Beamfall server without terminating user traffic in the relay.
</p>

<p align="center">
  <a href="https://github.com/beamfall/relay/actions/workflows/gate.yml"><img alt="Gate" src="https://github.com/beamfall/relay/actions/workflows/gate.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg"></a>
</p>

Beamfall Relay is a byte-blind, SNI-peek relay written in Go. It gives public clients a route to a
Beamfall server while keeping TLS end to end between the client and the home server. The relay
reads the hostname from the TLS ClientHello, selects an authenticated carrier, and splices the
encrypted bytes without terminating the client connection.

```text
Public client                 Relay host                         Home network

┌──────────────┐     TLS      ┌──────────────┐   authenticated   ┌───────────────┐
│ Beamfall app │ ───────────▶ │    relayd    │ ═══ carrier ═══▶ │ tunnel-client │
└──────────────┘              │ SNI peek only│                  └───────┬───────┘
                              └──────────────┘                          │ raw TLS
                                                                        ▼
                                                               ┌────────────────┐
                                                               │ Beamfall server│
                                                               └────────────────┘
```

## Why Relay

| Property | What it means |
| --- | --- |
| End-to-end TLS | Client TLS terminates on the home server, not on the relay. |
| Byte-blind forwarding | In passthrough mode, HTTP paths, credentials and media stay encrypted between client and home server. |
| Outbound home connection | `tunnel-client` opens the carrier from the home network, so the server does not need a direct inbound carrier port. |
| Short-lived authentication | Self-hosted HMAC mode mints expiring, replay-resistant tokens for each carrier dial. |
| Fail-closed routing | Unknown hostnames, invalid tokens, replays, malformed handshakes, and exhausted limits are rejected. |
| Bounded operation | Connection, stream, memory, handshake, and fair-use controls protect the public service. |
| Privacy-aware telemetry | Relay metrics use bounded labels such as direction and refusal reason. Tokens and relayed payload bytes are never logged. |

The relay can still observe the requested SNI hostname, network endpoints, timing, connection
metadata, and traffic volume.

The optional Media Cache is disabled by default. Its separate HTTPS listener checks a cache
access token on each segment request and stores encrypted segments. See the
[threat model](docs/relay-threat-model.md) and
[wire protocol](PROTOCOL.md) before operating an internet-facing instance.

## Start here

| Goal | Documentation |
| --- | --- |
| Set up a self-hosted relay | [Quickstart](docs/quickstart.md) |
| Run and tune a relay | [Self-hosted operator guide](docs/operator-self-hosted-relay.md) |
| Understand ports, scaling, and failover | [Scaling and failover](docs/relay-scaling-and-failover.md) |
| Run behind CGNAT | [CGNAT bootstrap](docs/relay-cgnat-bootstrap.md) |
| Review the security model | [Threat model](docs/relay-threat-model.md) |
| Report a security vulnerability | [Security policy](SECURITY.md) |
| Inspect implemented behavior and tests | [Feature inventory](docs/FEATURES.md) |
| Contribute code | [Contributing guide](CONTRIBUTING.md) and [agent conventions](AGENTS.md) |

### Build from source

Prerequisites are the Go version declared by `go.mod` and `make`. Docker is needed only for the
container image and Compose deployment.

```sh
git clone https://github.com/beamfall/relay.git
cd relay
make build
```

To set up a relay on a server, follow the [quickstart](docs/quickstart.md). The
[operator guide](docs/operator-self-hosted-relay.md) covers certificates, replay-resistant tokens, firewall rules, Docker Compose, systemd, secret
permissions, health checks, upgrades, and release-signature verification.

## What ships

| Binary | Role |
| --- | --- |
| `relayd` | Public relay daemon with public, carrier, and local admin listeners. |
| `tunnel-client` | Home-side client that maintains the outbound carrier and forwards streams to the local server. |
| `relay-loadgen` | In-process load and soak harness for development and release testing. |

The reusable implementation lives under `internal/`; `cmd/` contains the process wiring.

## Deployment shape

`relayd` has three separate surfaces:

| Surface | Default | Purpose |
| --- | --- | --- |
| Public | `:8443` TCP | Client TLS passthrough. Normally published as external TCP `443`. |
| Carrier | `:9443` TCP and UDP | TLS 1.3 and QUIC carriers from `tunnel-client`. |
| Admin | `127.0.0.1:9080` | `/healthz`, `/readyz`, and Prometheus `/metrics`. |

The public and carrier listeners cannot map directly to the same external `IP:443`. Use separate
addresses, ports, or an appropriate TCP/ALPN demultiplexer. The admin listener is loopback-only by
default; a non-loopback metrics bind refuses to start without a bearer credential.

### Minimal `relayd` invocation

```sh
relayd \
  --carrier-cert /etc/beamfall-relay/carrier.crt \
  --carrier-key  /etc/beamfall-relay/carrier.key \
  --token-file   /etc/beamfall-relay/token \
  --hostnames    home.relay.example
```

The carrier certificate secures the relay-to-home carrier listener. The certificate for
`home.relay.example` remains on the home server.

### Minimal `tunnel-client` invocation

```sh
tunnel-client \
  --relay-addr   relay-carrier.example:443 \
  --backend-addr 127.0.0.1:8443 \
  --hostnames    home.relay.example \
  --token-file   /etc/beamfall-relay/token \
  --relay-ca     /etc/beamfall-relay/carrier-ca.pem
```

`--relay-ca` pins the carrier CA. `--insecure-skip-verify` is restricted to explicit development
mode and must never be used for a deployed relay. The tunnel client reconnects automatically and
mints a fresh short-lived token on each carrier dial when both sides use the default HMAC mode.

Every connection flag has an environment-variable equivalent. The annotated [`.env.example`](.env.example)
lists them all. Prefer `0600` secret files or a secrets manager over inline token and key values.

## Security boundaries

- `relayd` does not hold certificates or private keys for public Beamfall hostnames.
- Self-hosted deployments use `HMACTokenVerifier` by default. Replayable static tokens require
  `BEAMFALL_RELAY_DEV=1` and are for development only.
- The production hosted token mint and entitlement checks are outside this AGPL repository. Relay
  receives only opaque credentials through its `TokenVerifier` boundary.
- Routing uses the visible ClientHello SNI. ECH deployments must use a routable outer
  `public_name`; an unknown outer name fails closed.
- Operational logs may contain hostnames, network addresses, carrier identifiers, byte counts,
  errors, and durations. They must never contain token values or relayed payload bytes.

See the [operator hardening guide](docs/operator-self-hosted-relay.md),
[hosted launch controls](docs/hosted-relay-launch-runbook.md), and
[ECH evaluation](docs/ech-hostname-evaluation.md) for the detailed contracts.

## Hosted Relay status

`relayd --token-mode hosted` verifies short-lived Cloud tokens with reloadable Ed25519 public
keys and [shared Redis replay protection](docs/operator-self-hosted-relay.md#hosted-replay-protection).
Before upgrading, [configure hosted limits, log redaction and Redis transport](docs/operator-self-hosted-relay.md#upgrading-hosted-instances).
Any future Beamfall-hosted offering must satisfy the independent controls in the
[hosted launch runbook](docs/hosted-relay-launch-runbook.md).

## Development

The Makefile keeps Go caches under the gitignored `.cache/` directory.

```sh
make build                         # compile every package and binary
make test                          # run the test suite
make gate                          # full release gate
make soak STREAMS=8 MBPS=32        # bounded performance soak
```

`make gate` checks formatting, builds both Go modules, runs vet and the pinned linter, scans known
vulnerabilities, runs the full race-enabled suite with its coverage floor, verifies protocol
vectors, proves the dependency build is credential-free and hermetic, and builds the release
container image. Pull requests also run protocol and ClientHello fuzz smoke tests.

Release images are distroless, run as nonroot, and are signed with keyless cosign. Verify the image
digest and signature using the command in the [operator guide](docs/operator-self-hosted-relay.md)
before deployment.

## License

Beamfall Relay is available under the [GNU Affero General Public License v3.0](LICENSE).
