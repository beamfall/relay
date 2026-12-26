## ADDED Requirements

### Requirement: Hosted startup safeguards

Before binding, relayd SHALL reject unknown modes and report invalid settings without values.
Hosted mode SHALL require a positive per-carrier byte rate, enabled fair use, a positive
hard limit and redacted connection logs. It SHALL reject development and insecure Redis opt-ins. It SHALL require TLS for remote nonce Redis and any active
remote fair-use Redis, validating each endpoint before connecting.

#### Scenario: Incomplete controls

- **WHEN** hosted mode lacks either abuse control or disables redaction
- **THEN** startup fails and names the invalid settings without echoing their values

#### Scenario: Insecure settings

- **WHEN** hosted mode enables a development or plaintext override or selects a remote plaintext Redis endpoint
- **THEN** startup fails without connecting to that endpoint

#### Scenario: Operator-selected limits

- **WHEN** hosted mode supplies the required controls and uses TLS, loopback or Unix sockets for Redis
- **THEN** startup accepts the profile and preserves the selected positive limits

#### Scenario: Self-hosted defaults

- **WHEN** a single-tenant HMAC deployment omits both abuse controls
- **THEN** startup preserves the existing warning without requiring the hosted profile
