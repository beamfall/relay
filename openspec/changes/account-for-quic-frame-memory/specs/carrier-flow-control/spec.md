## MODIFIED Requirements

### Requirement: Relayed streams stay inside a stream memory budget

The relay SHALL carry at most as many streams at once as its stream memory budget divided by one
stream's worst-case buffer, across all carriers, and SHALL refuse a public connection that would
exceed that number. The worst-case buffer of a stream SHALL be twice the yamux stream window, or
16 times the relay QUIC stream receive window (512 KiB) when QUIC is enabled and that cost is larger. The
default budget plus the relay's documented headroom SHALL fit the shipped memory limit.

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

- **WHEN** a home fills a stalled relay stream with 128-byte QUIC frames
- **THEN** the retained heap per stream multiplied by the default stream limit stays within the default stream memory budget
