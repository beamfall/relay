## Why

CORE-5066 requires fleet-wide replay prevention and removes the Cloud-to-Relay trace join.

## What Changes

- Require `RELAYD_HOSTED_REDIS_URL` in hosted mode. Keep the self-hosted file store.
- Remove the optional trace claim. Roll out trace-free minting before upgrading verifiers.
