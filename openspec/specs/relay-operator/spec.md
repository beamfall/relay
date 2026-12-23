# relay-operator Specification

## Purpose

What the `beamfall-relay` command guarantees an operator: a private, working relay installation, one
connection file per home server, and a check that names each problem and its fix.

## Requirements

### Requirement: Guided relay setup

`beamfall-relay setup` SHALL create the carrier CA, carrier certificate, servers file, environment file
and service definition for the systemd or Compose layout, with the owners and modes `relayd` requires.
It SHALL refuse to replace an existing installation. The carrier CA key SHALL stay outside every path
the relay process can read.

#### Scenario: New installation

- **WHEN** an operator runs setup with a relay address on a host without an installation
- **THEN** `relayd` starts from the generated files without further edits

#### Scenario: Existing installation

- **WHEN** the target already holds a relay installation
- **THEN** setup exits with an error that names every file in the way and changes nothing

#### Scenario: relayd does not start

- **WHEN** the files are installed but `relayd` does not answer on its admin listener
- **THEN** setup exits with an error that says how to find the cause, and keeps the installation

### Requirement: Connection files

`beamfall-relay add-server <hostname>` SHALL register the hostname with a fresh random secret and write
a connection file holding the carrier endpoint, hostname, carrier CA certificate and secret. The file
SHALL be created private to its owner. The command SHALL NOT accept a secret as an argument, and SHALL
print the connection code only when asked to.

#### Scenario: Add a home server

- **WHEN** an operator adds a hostname
- **THEN** a home that uses the connection file connects without a relay restart

#### Scenario: Remove a home server

- **WHEN** an operator removes a hostname
- **THEN** new carriers for that hostname are refused and the open carrier for it is closed without a
  restart

### Requirement: Installation check

`beamfall-relay check` SHALL report each problem it finds with the action that fixes it, and SHALL exit
non-zero when the relay cannot serve its home servers. It SHALL NOT print secrets.

#### Scenario: Waiting for the first home

- **WHEN** the relay is running and no home server has connected
- **THEN** the check says the relay is waiting for a home server rather than reporting a failure

#### Scenario: relayd is down

- **WHEN** `relayd` is not running, in either layout
- **THEN** the check still runs and reports that `relayd` does not answer
