# carrier-flow-control Specification

## Purpose
The flow-control settings of v1 (TLS/TCP) carrier yamux sessions: the default per-stream window
and how it bounds single-stream throughput at a given round-trip time, and the requirement that
the relay and the tunnel client agree on it.

## Requirements

### Requirement: The default v1 carrier stream window sustains 40 MB/s at 50 ms

The v1 carrier's default per-stream yamux window SHALL be large enough that one stream sustains at
least 40 MB/s over a 50 ms round trip, counting the yamux refill at half the window. An operator
override of `YamuxStreamWindowBytes` above zero SHALL replace the default.

#### Scenario: Default window

- **WHEN** the relay or tunnel client builds its yamux config with no window override
- **THEN** the stream window is at least twice the bandwidth-delay product of 40 MB/s at 50 ms

#### Scenario: Operator override

- **WHEN** `--yamux-stream-window-bytes` is set to a positive value
- **THEN** the carrier uses that value as its stream window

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

### Requirement: A public client that accepts no bytes is closed

The relay SHALL close a stream when its public client accepts no bytes for the client write stall
timeout while the relay holds data for it. A client that accepts any bytes within the timeout
SHALL keep its stream, and a stream with nothing to send to the client SHALL NOT be closed for
that reason.

#### Scenario: Reader that never reads

- **WHEN** a public client accepts no bytes for the client write stall timeout while its home keeps sending
- **THEN** the relay closes the stream and counts a stalled close

#### Scenario: Paused reader that resumes

- **WHEN** a public client stops reading for less than the client write stall timeout and then reads again, repeatedly, for longer than the timeout in total
- **THEN** the stream stays open and no stalled close is counted

### Requirement: Superseded carriers share their identity's stream cap

Streams on a superseded carrier SHALL count against the same per-identity stream cap as streams on
the live carrier of that identity.

#### Scenario: Rotation while the cap is full

- **WHEN** an identity's superseded carrier holds as many streams as the stream cap and a public connection arrives for its live carrier
- **THEN** the relay refuses that connection

#### Scenario: Superseded stream ends

- **WHEN** a stream on the superseded carrier closes
- **THEN** the identity's live carrier can open one more stream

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
