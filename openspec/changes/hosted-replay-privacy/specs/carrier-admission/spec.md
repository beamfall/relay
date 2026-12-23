## ADDED Requirements

### Requirement: Hosted replay prevention
Hosted relayd SHALL require reachable Redis at startup and atomically admit each token nonce only once across instances until expiry, failing closed on storage errors.

#### Scenario: Replay on another instance
- **WHEN** a previously admitted token is presented to another instance sharing Redis
- **THEN** that instance rejects the token

### Requirement: Hosted handshake privacy
Hosted token claims and handshake spans SHALL exclude Cloud trace correlation identifiers.

#### Scenario: Legacy signed trace field
- **WHEN** a token includes the retired trace field
- **THEN** canonical claim verification rejects the token
