## ADDED Requirements

### Requirement: Shared fair-use operations

The relay SHALL admit shared-store streams without synchronously flushing pending bytes.
It SHALL bound uncommitted bytes, durably stage outbox records before publication, and
retain the existing fail-closed admission and lease deadlines.

#### Scenario: Concurrent accounting and admission

- **WHEN** several tunnels have accounting work due while a stream requests admission
- **THEN** concurrent outbox updates share a durable commit and overlapping Redis accounting and admission operations can share a round trip
- **AND** admission does not force pending bytes to disk

#### Scenario: Several streams on a tunnel

- **WHEN** several active stream leases on one tunnel need refreshing or releasing
- **THEN** refresh and release work is batched per tunnel and a missing or unconfirmed lease is fenced by its own deadline
- **AND** shutdown joins outstanding work before closing Redis
