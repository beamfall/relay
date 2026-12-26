## Why

CORE-1387 tracks repeated disk syncs on stream admission and redundant lease refreshes
for streams on the same tunnel. Shared accounting must still limit admitted traffic when
the store slows down.

## What Changes

- Move byte publication off stream admission and coalesce concurrent durable writes.
- Share Redis round trips for accounting and reservations when work overlaps.
- Refresh leases per tunnel and combine pending releases without delaying shutdown cleanup.

## Impact

No new operator settings or record format. Preserve the existing crash-loss bound, lease
fence, replay semantics, and memory-mode behavior.
