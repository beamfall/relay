## 1. Implementation

- [x] 1.1 Decouple byte persistence from admission and combine overlapping Redis operations.
- [x] 1.2 Coalesce durable writes without changing replay or the crash-loss limit.
- [x] 1.3 Batch tunnel refresh and release with bounded cleanup.
- [x] 1.4 Verify admission, accounting, outage, fencing, and shutdown under the race detector.
- [x] 1.5 Archive the change and validate OpenSpec.
