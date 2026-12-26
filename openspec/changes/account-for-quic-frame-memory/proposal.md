# Account for QUIC receive frame memory (CORE-2277)

## Why

A stalled stream filled with 128-byte frames retained 13.25 times its payload in a
Linux loopback measurement. The receive window alone understates the memory cost.

## What Changes

- Limit each relay-side QUIC receive window to 512 KiB. Keep the tunnel setting.
- Reserve 16 times that window for queued frames, preserving 40 default slots.
- Measure retained heap and check the reference link under media load.
