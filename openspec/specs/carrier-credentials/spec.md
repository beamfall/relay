# carrier-credentials Specification

## Purpose

How `relayd` decides which home server may hold a carrier for a hostname when each home has its own
secret: credential scope, reload and revocation without a restart, and diagnosis that helps the
operator without telling the peer why it was refused.

## Requirements

### Requirement: Per-home carrier credentials

When a servers file is configured, `relayd` SHALL authorize a carrier for a hostname only with that
hostname's own secret. It SHALL refuse a carrier that requests hostnames of more than one entry. A
servers file SHALL NOT be combined with the shared token, the hostname list or static token mode.

#### Scenario: One home claims another

- **WHEN** a home presents a token minted with its own secret for another home's hostname
- **THEN** the relay refuses the carrier

### Requirement: Servers file reload

`relayd` SHALL apply a changed servers file without a restart. When the changed file is missing, not
private, or invalid, it SHALL keep the last good set and log a warning without the file's contents.
When a home's secret is replaced or removed, it SHALL close that home's open carriers and their
streams, and SHALL leave other homes connected.

#### Scenario: Leaked secret replaced

- **WHEN** a home's secret is replaced while a carrier that used the old one is open
- **THEN** that carrier is closed, and a carrier of another home stays open

#### Scenario: Broken edit

- **WHEN** the servers file is replaced with invalid content
- **THEN** homes in the last good set can still connect

### Requirement: Complete startup diagnosis

`relayd` SHALL report every missing or invalid required setting in one failure, naming the flag and
environment variable of each and never its secret value.

#### Scenario: Nothing configured

- **WHEN** `relayd` starts without configuration
- **THEN** one failure names the certificate, key and credential settings

### Requirement: Operator-side refusal reasons

`relayd` SHALL record a bounded reason for each refused carrier credential in its log and metrics. The
peer SHALL receive the same `unauthorized` answer for every reason.

#### Scenario: Wrong secret and unknown hostname

- **WHEN** one carrier uses a wrong secret and another an unknown hostname
- **THEN** the relay records different reasons and both peers receive the same answer
