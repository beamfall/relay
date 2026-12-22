## Why

CORE-4992, part of CORE-4989, needs a safe optional handoff from self-hosted relay installation to an operator-selected registration agent. The daemon must remain account-independent.

## What Changes

Provide a separate installer command that verifies the externally supplied executable and invokes interactive registration and binding. Stage a relay hostname only after the agent's route agrees with the independently approved hostname.

## Impact

No change to the transport, required dependencies, default systemd unit, Compose file or deployed service. See ADR-0018 and ADR-0025.
