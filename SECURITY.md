# Security Policy

## Report a vulnerability privately

Email **security@beamfall.com** with the affected Relay component and version or commit,
reproduction steps or a proof of concept, the expected impact, and any suggested mitigation. This
is the primary reporting route.

GitHub's private **[Report a vulnerability](https://github.com/beamfall/relay/security/advisories/new)**
form is also available. Do not open a public issue, discussion, or pull request for a suspected
vulnerability.

Use these routes for security defects in Beamfall Relay, its tunnel client, or Beamfall-operated
Relay services. Do not use them for support, feature requests, ordinary defects with no security
impact, or vulnerabilities solely in third-party infrastructure.

When investigating, avoid disrupting services or accessing, changing, retaining, or sharing data
that is not yours. Stop testing if you encounter another person's data, credentials, or private
traffic, and include only the minimum evidence needed for us to reproduce the issue. Do not use
social engineering, denial of service, or destructive testing.

## Supported versions

Before the first stable release, reports should identify the current `main` revision or a tagged
pre-release. Published release notes identify any additional supported versions.

## Security model

Relay's security boundaries, observable metadata, and byte-blind forwarding design are documented
in the [threat model](docs/relay-threat-model.md) and [wire protocol](PROTOCOL.md). Operational
hardening for self-hosted deployments is documented in the
[operator guide](docs/operator-self-hosted-relay.md).
