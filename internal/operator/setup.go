package operator

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/beamfall/relay/internal/servers"
	"github.com/beamfall/relay/packaging"
)

// Options are the choices setup needs from the operator.
type Options struct {
	Layout      string
	Dir         string
	Address     string // hostname or IP address home servers dial
	PublicPort  int
	CarrierPort int
	Image       string // Compose layout only
	NoStart     bool   // systemd layout only
}

func (o *Options) validate() error {
	address, err := NormalizeAddress(o.Address)
	if err != nil {
		return err
	}
	o.Address = address
	for name, port := range map[string]int{"--public-port": o.PublicPort, "--carrier-port": o.CarrierPort} {
		if port < 1 || port > 65535 {
			return fmt.Errorf("%s must be from 1 to 65535", name)
		}
	}
	if o.PublicPort == o.CarrierPort {
		return errors.New("--public-port and --carrier-port must differ")
	}
	if !filepath.IsAbs(o.Dir) {
		return errors.New("--dir must be an absolute path")
	}
	switch o.Layout {
	case LayoutSystemd:
		if filepath.Clean(o.Dir) != DefaultDir {
			return fmt.Errorf("the systemd service reads %s, so --dir works only with --layout compose", DefaultDir)
		}
		if o.Image != "" {
			return errors.New("--image works only with --layout compose")
		}
	case LayoutCompose:
		if o.Image == "" || strings.ContainsAny(o.Image, " \t\r\n\"'$#") {
			return errors.New("--image must name the relay image to run, for example ghcr.io/beamfall/relay@sha256:…")
		}
	default:
		return fmt.Errorf("--layout must be %s or %s", LayoutSystemd, LayoutCompose)
	}
	return nil
}

type newFile struct {
	path     string
	contents []byte
	mode     os.FileMode
	uid, gid int
}

// Setup creates an installation with no homes yet. It never replaces anything:
// if any target exists it changes nothing, and if a step fails it removes what
// it created.
func Setup(host Host, options Options) (*Installation, error) {
	if err := options.validate(); err != nil {
		return nil, err
	}
	inst := &Installation{
		host: host,
		dir:  host.path(options.Dir),
		state: state{
			Version: stateVersion, Layout: options.Layout, Address: options.Address,
			PublicPort: options.PublicPort, CarrierPort: options.CarrierPort,
			RelayUID: imageUID, RelayGID: imageUID,
		},
	}
	if err := inst.refuseExisting(); err != nil {
		return nil, err
	}
	if options.Layout == LayoutSystemd {
		if info, err := os.Stat(host.path(relaydPath)); err != nil || info.Mode()&0o111 == 0 {
			return nil, fmt.Errorf("install the relayd program as %s first", relaydPath)
		}
		uid, gid, err := host.ServiceUser()
		if err != nil {
			return nil, err
		}
		inst.state.RelayUID, inst.state.RelayGID = uid, gid
		if err := inst.refuseClosedDirectory(); err != nil {
			return nil, err
		}
	}
	files, err := inst.initialFiles(options)
	if err != nil {
		return nil, err
	}
	if err := inst.create(files); err != nil {
		return nil, err
	}
	if options.Layout == LayoutSystemd && !options.NoStart {
		for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", serviceUnit}} {
			if err := host.Systemctl(args...); err != nil {
				return inst, notStarted(err)
			}
		}
		// systemd reports success as soon as the process exists, before relayd
		// has opened its ports.
		if err := host.Healthy(); err != nil {
			return inst, notStarted(err)
		}
	}
	return inst, nil
}

func notStarted(err error) error {
	return fmt.Errorf("the relay is installed, but relayd is not running: %w\n"+
		"See why with `journalctl --namespace beamfall-relayd`, fix it, then run `systemctl restart %s`. Do not run setup again", err, serviceUnit)
}

func (i *Installation) systemdFiles() []newFile {
	return []newFile{
		{path: i.host.path("/etc/systemd/system/" + serviceUnit), contents: packaging.SystemdUnit, mode: 0o644},
		{path: i.host.path("/etc/systemd/system/" + serviceUnit + ".d/log-namespace.conf"), contents: packaging.SystemdLogNamespace, mode: 0o644},
		{path: i.host.path("/etc/systemd/journald@beamfall-relayd.conf.d/retention.conf"), contents: packaging.JournalRetention, mode: 0o644},
	}
}

func (i *Installation) refuseExisting() error {
	entries, err := os.ReadDir(i.dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var existing []string
	if len(entries) != 0 {
		existing = append(existing, i.dir)
		if i.state.Layout == LayoutCompose {
			// The path may be a container's name for the operator's directory.
			existing[0] = "the installation directory"
		}
	}
	if i.state.Layout == LayoutSystemd {
		for _, file := range i.systemdFiles() {
			if _, err := os.Lstat(file.path); !errors.Is(err, os.ErrNotExist) {
				existing = append(existing, file.path)
			}
		}
	}
	if len(existing) == 0 {
		return nil
	}
	return fmt.Errorf("setup never replaces an installation, and it found files in the way:\n  %s\n"+
		"To add a home to the existing relay, use add-server. To start over, for example after an interrupted setup, move these away first",
		strings.Join(existing, "\n  "))
}

// refuseClosedDirectory reports an existing, empty installation directory that
// relayd's user cannot enter. Setup changes no permissions it did not set.
func (i *Installation) refuseClosedDirectory() error {
	info, err := os.Stat(i.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	enter := os.FileMode(0o001)
	if owner, known := info.Sys().(*syscall.Stat_t); known {
		switch {
		case int(owner.Uid) == i.state.RelayUID:
			enter = 0o100
		case int(owner.Gid) == i.state.RelayGID:
			enter = 0o010
		}
	}
	if info.Mode().Perm()&enter != 0 {
		return nil
	}
	return fmt.Errorf("%s already exists and relayd's user cannot enter it. It is empty, so remove it with `rmdir %s` and run setup again", i.dir, i.dir)
}

func (i *Installation) initialFiles(options Options) ([]newFile, error) {
	now := i.host.Now()
	ca, err := newCA(now)
	if err != nil {
		return nil, err
	}
	carrier, err := newCarrierCertificate(ca, i.state.Address, now)
	if err != nil {
		return nil, err
	}
	noServers, err := servers.List{}.Marshal()
	if err != nil {
		return nil, err
	}
	saved, err := json.MarshalIndent(i.state, "", "  ")
	if err != nil {
		return nil, err
	}
	uid, gid := i.state.RelayUID, i.state.RelayGID
	publicPort, carrierPort, environmentMode := i.state.PublicPort, i.state.CarrierPort, os.FileMode(0o600)
	if options.Layout == LayoutCompose {
		// Fixed inside the container; .env maps the published ports to them.
		// docker compose reads the settings as whoever runs it.
		publicPort, carrierPort, environmentMode = 8443, 9443, 0o644
	}
	files := []newFile{
		{path: i.operatorPath("setup.json"), contents: append(saved, '\n'), mode: 0o600},
		{path: i.operatorPath("ca.key"), contents: ca.key, mode: 0o600},
		{path: i.operatorPath("ca.crt"), contents: ca.certificate, mode: 0o644},
		{path: i.relayPath("carrier.key"), contents: carrier.key, mode: 0o600, uid: uid, gid: gid},
		{path: i.relayPath("carrier.crt"), contents: carrier.certificate, mode: 0o644, uid: uid, gid: gid},
		{path: i.relayPath("servers.json"), contents: noServers, mode: 0o600, uid: uid, gid: gid},
		{path: i.relayPath("relayd.env"), contents: environment(options.Layout, publicPort, carrierPort), mode: environmentMode},
	}
	if options.Layout == LayoutCompose {
		adminToken, err := servers.NewSecret()
		if err != nil {
			return nil, err
		}
		return append(files,
			newFile{path: i.relayPath(adminTokenFile), contents: []byte(adminToken + "\n"), mode: 0o600, uid: uid, gid: gid},
			newFile{path: filepath.Join(i.dir, "compose.yml"), contents: packaging.ComposeFile, mode: 0o644},
			newFile{path: filepath.Join(i.dir, ".env"), contents: fmt.Appendf(nil,
				"BEAMFALL_RELAY_IMAGE=%s\nRELAY_PUBLIC_PORT=%d\nRELAY_CARRIER_PORT=%d\n",
				options.Image, options.PublicPort, options.CarrierPort), mode: 0o644}), nil
	}
	return append(files, i.systemdFiles()...), nil
}

func environment(layout string, publicPort, carrierPort int) []byte {
	admin := "RELAYD_ADMIN_ADDR=" + defaultAdminAddr
	if layout == LayoutCompose {
		admin = `# Only containers in this Compose project reach this port. The counters need the token.
RELAYD_ADMIN_ADDR=` + composeAdminAddr + `
RELAYD_ADMIN_ALLOW_PUBLIC=true
RELAYD_ADMIN_METRICS_TOKEN_FILE=/etc/beamfall-relay/` + adminTokenFile
	}
	return fmt.Appendf(nil, `# Written by beamfall-relay setup. Restart relayd after changing it.
# docs/operator-self-hosted-relay.md lists every setting.
RELAYD_PUBLIC_ADDR=:%d
RELAYD_CARRIER_ADDR=:%d
%s
RELAYD_CARRIER_CERT=/etc/beamfall-relay/carrier.crt
RELAYD_CARRIER_KEY=/etc/beamfall-relay/carrier.key
RELAYD_SERVERS_FILE=/etc/beamfall-relay/servers.json
RELAYD_HMAC_NONCE_STORE=/var/lib/beamfall-relay/hmac-nonces.json
`, publicPort, carrierPort, admin)
}

// create writes files that must not exist yet and undoes its work on failure.
func (i *Installation) create(files []newFile) (err error) {
	var created []string
	defer func() {
		if err == nil {
			return
		}
		for _, path := range slices.Backward(created) {
			err = errors.Join(err, os.Remove(path))
		}
	}()
	mkdir := func(path string, mode os.FileMode) error {
		var missing []string
		for dir := path; ; dir = filepath.Dir(dir) {
			if _, err := os.Stat(dir); err == nil {
				break
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			missing = append(missing, dir)
		}
		for _, dir := range slices.Backward(missing) {
			if err := os.Mkdir(dir, mode); err != nil {
				return err
			}
			created = append(created, dir)
			// Mkdir applies the caller's umask; relayd must be able to enter.
			if err := os.Chmod(dir, mode); err != nil {
				return err
			}
		}
		return nil
	}
	if err := mkdir(i.dir, 0o755); err != nil {
		return err
	}
	if err := mkdir(i.operatorPath("connections"), 0o700); err != nil {
		return err
	}
	for _, file := range files {
		if err := mkdir(filepath.Dir(file.path), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(file.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		created = append(created, file.path)
		_, err = out.Write(file.contents)
		if err = errors.Join(err, out.Chmod(file.mode), out.Sync(), out.Close()); err != nil {
			return fmt.Errorf("write %s: %w", file.path, err)
		}
		if err := i.host.Chown(file.path, file.uid, file.gid); err != nil {
			return fmt.Errorf("set the owner of %s: %w", file.path, err)
		}
	}
	return nil
}
