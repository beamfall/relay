## MODIFIED Requirements

### Requirement: Relayed streams stay inside a stream memory budget

The relay SHALL refuse public connections beyond the stream memory budget divided by
the larger of twice the yamux window and, when enabled, the QUIC reservation including
frame metadata. This limit spans all carriers. Initial and maximum QUIC stream credit
SHALL fit the reservation even for one-byte frames. The default budget plus documented
headroom SHALL fit the shipped memory limit.

#### Scenario: Stalled readers at the stream limit

- **WHEN** as many public clients as the stream limit allows each stop reading while their home keeps sending
- **THEN** the heap those streams hold in the relay stays at or under the stream memory budget

#### Scenario: Connection beyond the budget

- **WHEN** a public connection arrives while the relay already carries its stream limit
- **THEN** the relay closes that connection and counts a stream memory budget refusal

#### Scenario: Stream cut short while the home keeps sending

- **WHEN** the relay closes a stream before its home has closed its end
- **THEN** the stream still counts against the stream limit until the carrier has released it

#### Scenario: Default budget fits the shipped limit

- **WHEN** the relay runs with its default stream memory budget
- **THEN** the budget plus the documented headroom is at most 512 MiB

#### Scenario: Small QUIC frames

- **WHEN** a home fills a stalled relay stream with one-byte or 128-byte QUIC frames
- **THEN** the retained heap per stream multiplied by the default stream limit stays within the default stream memory budget
