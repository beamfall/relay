## ADDED Requirements

### Requirement: Superseded carriers do not block renewal and stay bounded

The per-identity carrier cap (`MaxCarriersPerID`, default 4) SHALL count only carriers that are not
superseded, so a renewal is not refused because older carriers are still draining. The relay SHALL
separately keep at most the same number of superseded carriers with open streams per identity, and
on exceeding it SHALL close the oldest of them and its streams.

#### Scenario: Renewal while earlier generations drain

- **WHEN** an identity has superseded carriers with open streams at the carrier cap and connects a
  replacement carrier
- **THEN** the replacement is admitted and takes new streams

#### Scenario: Draining bound exceeded

- **WHEN** a replacement leaves more superseded carriers with open streams than the cap
- **THEN** the relay closes the oldest superseded carrier and keeps the others
