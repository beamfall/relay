// Package operator sets up and manages a self-hosted relay installation: its
// private carrier CA, the list of home servers and the service definition.
package operator

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/beamfall/relay/internal/servers"
)

const (
	// DefaultDir holds a systemd installation, and is where the Compose admin
	// service mounts one.
	DefaultDir = "/etc/beamfall-relay"

	LayoutSystemd = "systemd"
	LayoutCompose = "compose"

	stateVersion = 1
	serviceUser  = "beamfall-relay"
	serviceUnit  = "beamfall-relayd.service"
	relaydPath   = "/usr/local/bin/relayd"

	// defaultAdminAddr is where a systemd installation's relayd serves its
	// probes and counters.
	defaultAdminAddr = "127.0.0.1:9080"
	// composeAdminAddr is reachable by the admin service only: the port is never
	// published, and the counters need the admin token.
	composeAdminAddr = "0.0.0.0:9080"
	// composeRelaydHost is relayd's name on the Compose network.
	composeRelaydHost = "relayd"
	adminTokenFile    = "admin-token"

	// imageUID is the unprivileged user relayd runs as in the published image.
	imageUID = 65532
)

// Host is the machine being configured. Tests replace its parts to run without
// root and away from the real system directories.
type Host struct {
	Root        string // prefix for absolute system paths; empty in production
	Chown       func(path string, uid, gid int) error
	ServiceUser func() (uid, gid int, err error) // finds or creates the systemd service user
	Systemctl   func(args ...string) error
	Healthy     func() error // waits for a relayd that systemd just started to answer
	Lookup      func(ctx context.Context, name string) []string
	Now         func() time.Time
}

// LocalHost is the machine this process runs on.
func LocalHost() Host {
	return Host{
		Chown:       os.Chown,
		ServiceUser: findOrCreateServiceUser,
		Systemctl:   func(args ...string) error { return run("systemctl", args...) },
		Healthy:     waitHealthy,
		Lookup:      lookup,
		Now:         time.Now,
	}
}

func (h Host) path(absolute string) string { return filepath.Join(h.Root, absolute) }

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func findOrCreateServiceUser() (int, int, error) {
	account, err := user.Lookup(serviceUser)
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		if err := run("useradd", "--system", "--user-group", "--no-create-home",
			"--home-dir", "/var/lib/beamfall-relay", "--shell", "/usr/sbin/nologin", serviceUser); err != nil {
			return 0, 0, fmt.Errorf("create the %s user: %w", serviceUser, err)
		}
		account, err = user.Lookup(serviceUser)
	}
	if err != nil {
		return 0, 0, fmt.Errorf("look up the %s user: %w", serviceUser, err)
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	return uid, gid, errors.Join(uidErr, gidErr)
}

// state is what later commands need to know about an installation. It holds no
// secrets.
type state struct {
	Version     int    `json:"version"`
	Layout      string `json:"layout"`
	Address     string `json:"address"`
	PublicPort  int    `json:"public_port"`
	CarrierPort int    `json:"carrier_port"`
	RelayUID    int    `json:"relay_uid"`
	RelayGID    int    `json:"relay_gid"`
}

// Installation is a relay that setup created.
type Installation struct {
	host  Host
	dir   string
	state state
}

// Open loads the installation in dir.
func Open(host Host, dir string) (*Installation, error) {
	inst := &Installation{host: host, dir: dir}
	raw, err := os.ReadFile(inst.operatorPath("setup.json"))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("no relay installation in %s; run `beamfall-relay setup` first, or name its directory with --dir", dir)
	case errors.Is(err, os.ErrPermission):
		return nil, fmt.Errorf("cannot read the installation in %s; run this command as root (sudo)", dir)
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(raw, &inst.state); err != nil || inst.state.Version != stateVersion {
		return nil, fmt.Errorf("%s was not written by this version of beamfall-relay", inst.operatorPath("setup.json"))
	}
	return inst, nil
}

// Endpoint is the address home servers dial.
func (i *Installation) Endpoint() string {
	return net.JoinHostPort(i.state.Address, strconv.Itoa(i.state.CarrierPort))
}

// Command is how this installation's operator runs a beamfall-relay command.
func (i *Installation) Command(arguments string) string {
	if i.state.Layout == LayoutCompose {
		return "docker compose run --rm admin " + arguments
	}
	return "beamfall-relay " + arguments
}

// Display is the form of an installation path to show the operator. Compose
// commands run in a container that sees the directory under another name, so
// their paths are relative to it.
func (i *Installation) Display(path string) string {
	if relative, err := filepath.Rel(i.dir, path); err == nil && i.state.Layout == LayoutCompose {
		return "./" + relative
	}
	return path
}

// OperatorDir holds what a backup needs besides the servers file.
func (i *Installation) OperatorDir() string { return i.Display(filepath.Join(i.dir, "operator")) }

// relayPath names a file relayd reads. In the Compose layout only this directory
// is mounted into relayd's container.
func (i *Installation) relayPath(name string) string {
	if i.state.Layout == LayoutCompose {
		return filepath.Join(i.dir, "relay", name)
	}
	return filepath.Join(i.dir, name)
}

// operatorPath names a file only root can reach: the CA key, setup's own state
// and the connection files.
func (i *Installation) operatorPath(name string) string {
	return filepath.Join(i.dir, "operator", name)
}

// maxFileName is the longest file name Linux file systems accept.
const maxFileName = 255

func (i *Installation) connectionPath(hostname string) string {
	name := hostname + ".json"
	if len(name) > maxFileName {
		// A hostname may be as long as 253 characters.
		name = fmt.Sprintf("%s-%x.json", hostname[:180], sha256.Sum256([]byte(hostname)))
	}
	return filepath.Join(i.operatorPath("connections"), name)
}

// lock keeps two management commands from overwriting each other's change.
func (i *Installation) lock() (unlock func(), err error) {
	file, err := os.OpenFile(i.operatorPath("lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		return nil, errors.New("another beamfall-relay command is changing this installation; try again when it finishes")
	}
	return func() { _ = file.Close() }, nil
}

// replaceFile swaps in new contents in one step, so relayd never reads a
// half-written file.
func (i *Installation) replaceFile(path string, contents []byte, mode os.FileMode, uid, gid int) error {
	staged, err := i.stageFile(path, contents, mode, uid, gid)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(staged) }() // No-op once renamed.
	return os.Rename(staged, path)
}

// stageFile writes the contents meant for path to a new file beside it, ready to
// be renamed into place. The caller removes the file if it does not rename it.
func (i *Installation) stageFile(path string, contents []byte, mode os.FileMode, uid, gid int) (staged string, err error) {
	temp, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(temp.Name())
		}
	}()
	_, err = temp.Write(contents)
	if err == nil {
		err = temp.Chmod(mode)
	}
	if err == nil {
		err = temp.Sync()
	}
	if err = errors.Join(err, temp.Close()); err != nil {
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	if err := i.host.Chown(temp.Name(), uid, gid); err != nil {
		return "", fmt.Errorf("set the owner of %s: %w", path, err)
	}
	return temp.Name(), nil
}

// NormalizeAddress accepts the relay's own hostname or IP address.
func NormalizeAddress(address string) (string, error) {
	if ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(address), "[]")); err == nil {
		if ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
			return "", fmt.Errorf("%s is not an address home servers can dial", ip)
		}
		return ip.Unmap().String(), nil
	}
	name, err := servers.NormalizeHostname(address)
	if err != nil {
		return "", fmt.Errorf("relay address: %w", err)
	}
	return name, nil
}
