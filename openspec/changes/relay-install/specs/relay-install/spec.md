## ADDED Requirements

### Requirement: Verified external pairing

The optional installer SHALL pin the exact release digest and verify the signature over the bytes it executes before invoking an external registration agent. It SHALL use an HTTPS gateway origin and require private local state.

#### Scenario: Unverified agent
- **WHEN** signature or expected release digest validation fails
- **THEN** the installer refuses to execute the program

#### Scenario: Operator pairing
- **WHEN** a verified operator invokes register or confirm
- **THEN** the installer connects the agent to the operator terminal without receiving a secret on the command line

### Requirement: Bound host staging

The installer SHALL stage only the hostname matching an independently approved DNS name and the agent's route label.

#### Scenario: Unapproved label
- **WHEN** the agent returns a different label or more than one hostname
- **THEN** the installer leaves the relay configuration untouched
