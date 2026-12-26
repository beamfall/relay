# Reserve for QUIC frame metadata (CORE-2277)

## Why

Each queued frame also retains metadata. A payload-only estimate based on 128-byte
frames misses the higher metadata cost per byte of small unpooled frames.

## What Changes

- Reduce both initial and maximum relay receive credit per QUIC stream.
- Reserve for the one-byte case whenever QUIC is enabled. Preserve TCP-only admission.
- Verify retained heap for unpooled and pooled frames and check the reference link.
