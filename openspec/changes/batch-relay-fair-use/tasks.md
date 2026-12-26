## 1. Implementation

- [ ] 1.1 Decouple byte persistence from admission and combine overlapping Redis operations.
- [ ] 1.2 Coalesce durable writes without changing replay or the crash-loss limit.
- [ ] 1.3 Batch tunnel refresh and release with bounded cleanup.
- [ ] 1.4 Verify admission, accounting, outage, fencing, and shutdown under the race detector.
- [ ] 1.5 Archive the change and validate OpenSpec.
