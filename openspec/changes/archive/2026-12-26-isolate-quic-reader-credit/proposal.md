# Isolate QUIC response credit for paused readers

## Why

CORE-5142. Two paused public readers can exhaust the initial QUIC connection
credit and hold up a third reader on the same carrier. The connection should
have room for every admitted response even before automatic window growth.

## What Changes

- Size the passthrough listener's receive credit from the smaller of the
  identity cap and relay stream budget, with room for connection credit updates.
- Limit peer-opened streams on that listener to the dedicated handshake slot.
- Apply the same stream memory limit on mixed cache listeners. Preserve cache stream directions, tunnel clients, authentication, stall
  timeout and TCP fallback. No new operator option or wire format is needed.

## Impact

The memory reservation for each admitted stream covers its receive window.
Connection credit is a limit on byte offsets and allocates no buffer by itself.
