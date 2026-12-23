// Package packaging embeds the service definitions that beamfall-relay setup
// installs, so an installation always matches the files published here.
package packaging

import _ "embed"

// SystemdUnit is the relayd service for a host installation.
//
//go:embed systemd/beamfall-relayd.service
var SystemdUnit []byte

// SystemdLogNamespace gives relayd its own journal, whose retention
// JournalRetention bounds to the published 24-hour log window.
//
//go:embed systemd/log-namespace.conf
var SystemdLogNamespace []byte

// JournalRetention configures the journal that SystemdLogNamespace selects.
//
//go:embed systemd/journal-retention.conf
var JournalRetention []byte

// ComposeFile is the Compose installation written by setup.
//
//go:embed compose/compose.setup.yml
var ComposeFile []byte
