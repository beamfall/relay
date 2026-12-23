## Why

CORE-5066: superseded carriers held per-identity admission slots, so with short tokens and long
streams the fifth carrier generation was refused.

## What Changes

- Count only carriers that are not superseded against `MaxCarriersPerID`.
- Bound superseded carriers with open streams separately and retire the oldest first.
