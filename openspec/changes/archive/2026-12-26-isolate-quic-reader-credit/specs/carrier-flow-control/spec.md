## ADDED Requirements

### Requirement: Paused QUIC readers leave credit for sibling streams

The passthrough-only QUIC listener SHALL advertise sufficient initial and
maximum connection receive credit for every simultaneously admitted stream
on a carrier, including room for batched credit updates. The relay SHALL
continue to enforce the per-stream memory reservation and limit concurrent
peer-initiated bidirectional streams to one for the dedicated handshake.

#### Scenario: Two viewers pause a three-stream carrier

- **WHEN** two readers stop reading until their response windows fill
- **THEN** a third reader can open a page and transfer 4 MiB without either paused reader resuming
- **AND** readers resuming before the configured stall timeout receive the rest of their responses

#### Scenario: A carrier has fewer slots than the relay

- **WHEN** the per-identity cap is smaller than the relay-wide memory slot count
- **THEN** connection credit uses the smaller cap and does not increase admission

#### Scenario: A deployment accepts cache carriers

- **WHEN** a listener also accepts cache carriers with peer-initiated streams
- **THEN** it retains the shared connection window and stream directions, with the same bounded relay receive window per stream
