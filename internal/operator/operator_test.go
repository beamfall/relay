package operator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/servers"
)

// testHost configures a temporary directory as if it were a whole machine.
func testHost(t *testing.T) (Host, *[]string) {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, relaydPath), "program", 0o755)
	var calls []string
	return Host{
		Root:        root,
		Chown:       func(string, int, int) error { return nil },
		ServiceUser: func() (int, int, error) { return os.Getuid(), os.Getgid(), nil },
		Systemctl:   func(args ...string) error { calls = append(calls, strings.Join(args, " ")); return nil },
		Healthy:     func() error { return nil },
		Lookup:      func(context.Context, string) []string { return nil },
		Now:         time.Now,
	}, &calls
}

func writeFile(t *testing.T, path, contents string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), mode); err != nil {
		t.Fatal(err)
	}
}

func systemdOptions() Options {
	return Options{Layout: LayoutSystemd, Dir: DefaultDir, Address: "Relay.Example.com", PublicPort: 443, CarrierPort: 9443}
}

func composeOptions(dir string) Options {
	return Options{Layout: LayoutCompose, Dir: dir, Address: "203.0.113.7", PublicPort: 443, CarrierPort: 9443,
		Image: "ghcr.io/beamfall/relay@sha256:" + strings.Repeat("a", 64)}
}

func tree(t *testing.T, root string) map[string]os.FileMode {
	t.Helper()
	found := map[string]os.FileMode{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		name, err := filepath.Rel(root, path)
		found[name] = info.Mode()
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestSetupWritesASystemdInstallationAndStartsIt(t *testing.T) {
	host, calls := testHost(t)
	installation, err := Setup(host, systemdOptions())
	if err != nil {
		t.Fatal(err)
	}
	if installation.Endpoint() != "relay.example.com:9443" {
		t.Fatalf("endpoint = %q", installation.Endpoint())
	}
	files := tree(t, host.Root)
	for name, mode := range map[string]os.FileMode{
		"etc/beamfall-relay":                                              0o755,
		"etc/beamfall-relay/operator":                                     0o700,
		"etc/beamfall-relay/operator/connections":                         0o700,
		"etc/beamfall-relay/operator/ca.key":                              0o600,
		"etc/beamfall-relay/carrier.key":                                  0o600,
		"etc/beamfall-relay/servers.json":                                 0o600,
		"etc/beamfall-relay/relayd.env":                                   0o600,
		"etc/systemd/system/beamfall-relayd.service":                      0o644,
		"etc/systemd/system/beamfall-relayd.service.d/log-namespace.conf": 0o644,
		"etc/systemd/journald@beamfall-relayd.conf.d/retention.conf":      0o644,
	} {
		if files[name].Perm() != mode {
			t.Errorf("%s has mode %v, want %v", name, files[name].Perm(), mode)
		}
	}
	if want := []string{"daemon-reload", "enable --now " + serviceUnit}; !slices.Equal(*calls, want) {
		t.Errorf("systemctl calls = %q, want %q", *calls, want)
	}
}

func TestSetupKeepsTheCAKeyOutOfRelaydsComposeMount(t *testing.T) {
	host, calls := testHost(t)
	if _, err := Setup(host, composeOptions("/srv/relay")); err != nil {
		t.Fatal(err)
	}
	for name := range tree(t, host.path("/srv/relay/relay")) {
		if strings.Contains(name, "ca.") || strings.Contains(name, "operator") {
			t.Errorf("relayd's directory holds %s", name)
		}
	}
	if len(*calls) != 0 {
		t.Errorf("compose setup called systemctl: %q", *calls)
	}
}

func TestSetupRefusesAnExistingInstallationWithoutChangingIt(t *testing.T) {
	for name, existing := range map[string]string{
		"settings":     DefaultDir + "/relayd.env",
		"service unit": "/etc/systemd/system/" + serviceUnit,
	} {
		t.Run(name, func(t *testing.T) {
			host, calls := testHost(t)
			writeFile(t, host.path(existing), "mine", 0o600)
			before := tree(t, host.Root)
			if _, err := Setup(host, systemdOptions()); err == nil || !strings.Contains(err.Error(), "never replaces") {
				t.Fatalf("setup error = %v", err)
			}
			if after := tree(t, host.Root); len(after) != len(before) || len(*calls) != 0 {
				t.Fatalf("setup changed the host: %v, %q", after, *calls)
			}
		})
	}
}

func TestSetupRefusesADirectoryRelaydCannotEnter(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	for _, test := range []struct {
		name     string
		mode     os.FileMode
		uid, gid int
		refused  bool
	}{
		{"root only", 0o700, uid + 1, gid + 1, true},
		{"group only, another group", 0o750, uid + 1, gid + 1, true},
		{"open to everyone", 0o755, uid + 1, gid + 1, false},
		{"relayd's group", 0o750, uid + 1, gid, false},
		{"relayd's own", 0o700, uid, gid, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			host, calls := testHost(t)
			host.ServiceUser = func() (int, int, error) { return test.uid, test.gid, nil }
			dir := host.path(DefaultDir)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			// macOS gives a new directory its parent's group, not the caller's.
			if err := os.Chown(dir, uid, gid); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, test.mode); err != nil {
				t.Fatal(err)
			}
			before := tree(t, host.Root)
			_, err := Setup(host, systemdOptions())
			if !test.refused {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "rmdir "+dir) {
				t.Fatalf("setup error = %v", err)
			}
			if after := tree(t, host.Root); len(after) != len(before) || len(*calls) != 0 {
				t.Fatalf("setup changed the host: %v, %q", after, *calls)
			}
		})
	}
}

func TestSetupRemovesItsFilesWhenAStepFails(t *testing.T) {
	host, _ := testHost(t)
	before := tree(t, host.Root)
	host.Chown = func(path string, _, _ int) error {
		if strings.HasSuffix(path, "retention.conf") {
			return errors.New("not permitted")
		}
		return nil
	}
	if _, err := Setup(host, systemdOptions()); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("setup error = %v", err)
	}
	if after := tree(t, host.Root); len(after) != len(before) {
		t.Fatalf("setup left files behind: %v", after)
	}
}

func TestSetupRefusesBadOptions(t *testing.T) {
	for name, change := range map[string]func(*Options){
		"no address":          func(o *Options) { o.Address = "" },
		"URL as address":      func(o *Options) { o.Address = "https://relay.example.com" },
		"unspecified address": func(o *Options) { o.Address = "0.0.0.0" },
		"same ports":          func(o *Options) { o.CarrierPort = o.PublicPort },
		"port out of range":   func(o *Options) { o.PublicPort = 70000 },
		"other systemd dir":   func(o *Options) { o.Dir = "/srv/relay" },
		"unknown layout":      func(o *Options) { o.Layout = "podman" },
		"compose, no image":   func(o *Options) { o.Layout = LayoutCompose },
		"image with newline":  func(o *Options) { o.Layout, o.Image = LayoutCompose, "relay\nX=1" },
	} {
		t.Run(name, func(t *testing.T) {
			host, _ := testHost(t)
			options := systemdOptions()
			change(&options)
			if _, err := Setup(host, options); err == nil {
				t.Fatal("setup accepted the options")
			}
		})
	}
}

func TestAddServerGivesEachHomeItsOwnConnection(t *testing.T) {
	host, _ := testHost(t)
	installation, err := Setup(host, systemdOptions())
	if err != nil {
		t.Fatal(err)
	}
	first, path, err := installation.AddServer("Home.Example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("connection file: %v, %v", info, err)
	}
	if loaded, err := servers.LoadConnection(path); err != nil || loaded != first {
		t.Fatalf("connection file does not match the registered home: %v", err)
	}
	second, _, err := installation.AddServer("other.example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if first.Secret == second.Secret {
		t.Fatal("two homes share a secret")
	}

	if _, _, err := installation.AddServer("home.example.com", false); err == nil || !strings.Contains(err.Error(), "--replace") {
		t.Fatalf("second add error = %v", err)
	}
	replaced, _, err := installation.AddServer("home.example.com", true)
	if err != nil || replaced.Secret == first.Secret {
		t.Fatalf("replace kept the old secret: %v", err)
	}
	list, err := servers.Load(installation.relayPath("servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if server, _ := list.Find("home.example.com"); server.Secret != replaced.Secret || len(list.Servers) != 2 {
		t.Fatal("servers file does not hold the replaced secret")
	}

	if err := installation.RemoveServer("home.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("connection file remains: %v", err)
	}
	if names, err := installation.Hostnames(); err != nil || !slices.Equal(names, []string{"other.example.com"}) {
		t.Fatalf("hostnames = %q, %v", names, err)
	}
	if err := installation.RemoveServer("home.example.com"); err == nil {
		t.Fatal("removing an unknown home succeeded")
	}
}

func TestFailedReplaceKeepsTheWorkingConnectionFile(t *testing.T) {
	host, _ := testHost(t)
	installation, err := Setup(host, systemdOptions())
	if err != nil {
		t.Fatal(err)
	}
	_, path, err := installation.AddServer("home.example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	before := tree(t, host.Root)
	// The list is the last file written; its owner is set after its contents.
	installation.host.Chown = func(staged string, _, _ int) error {
		if filepath.Dir(staged) == filepath.Dir(installation.relayPath("servers.json")) {
			return errors.New("disk is full")
		}
		return nil
	}
	if _, _, err := installation.AddServer("home.example.com", true); err == nil || !strings.Contains(err.Error(), "disk is full") {
		t.Fatalf("replace error = %v", err)
	}
	connection, err := servers.LoadConnection(path)
	if err != nil {
		t.Fatal(err)
	}
	list, err := servers.Load(installation.relayPath("servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if server, _ := list.Find("home.example.com"); server.Secret != connection.Secret {
		t.Fatal("the connection file no longer holds the secret relayd accepts")
	}
	if after := tree(t, host.Root); len(after) != len(before) {
		t.Fatalf("the failed command left files behind: %v", after)
	}
}

func TestLongestHostnamesCanBeRegistered(t *testing.T) {
	host, _ := testHost(t)
	installation, err := Setup(host, systemdOptions())
	if err != nil {
		t.Fatal(err)
	}
	label := strings.Repeat("a", 62) + "."
	paths := map[string]bool{}
	for _, hostname := range []string{
		strings.Repeat(label, 3) + strings.Repeat("a", 58) + ".b", // 249 characters
		strings.Repeat(label, 3) + strings.Repeat("a", 62) + ".b", // 253 characters
		strings.Repeat(label, 3) + strings.Repeat("a", 62) + ".c",
	} {
		want, path, err := installation.AddServer(hostname, false)
		if err != nil {
			t.Fatalf("%d characters: %v", len(hostname), err)
		}
		if got, err := servers.LoadConnection(path); err != nil || got != want {
			t.Fatalf("%d characters: connection file does not match: %v", len(hostname), err)
		}
		paths[path] = true
	}
	if len(paths) != 3 {
		t.Fatalf("homes share a connection file: %v", paths)
	}
	names, err := installation.Hostnames()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if err := installation.RemoveServer(name); err != nil {
			t.Fatal(err)
		}
	}
	if left, err := os.ReadDir(installation.operatorPath("connections")); err != nil || len(left) != 0 {
		t.Fatalf("connection files remain: %v, %v", left, err)
	}
}

func TestCommandsDoNotRunAtTheSameTime(t *testing.T) {
	host, _ := testHost(t)
	installation, err := Setup(host, systemdOptions())
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := installation.lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := installation.AddServer("home.example.com", false); err == nil || !strings.Contains(err.Error(), "another") {
		t.Fatalf("add while locked = %v", err)
	}
	unlock()
	if _, _, err := installation.AddServer("home.example.com", false); err != nil {
		t.Fatal(err)
	}
}

func TestRenewedCertificateIsAcceptedByExistingHomes(t *testing.T) {
	for _, address := range []string{"relay.example.com", "203.0.113.7", "2001:db8::7"} {
		t.Run(address, func(t *testing.T) {
			host, _ := testHost(t)
			options := systemdOptions()
			options.Address = address
			installation, err := Setup(host, options)
			if err != nil {
				t.Fatal(err)
			}
			home, _, err := installation.AddServer("home.example.com", false)
			if err != nil {
				t.Fatal(err)
			}
			installation.host.Now = func() time.Time { return time.Now().Add(800 * 24 * time.Hour) }
			if finding := installation.checkCertificate(); finding.Level != Warning {
				t.Fatalf("a certificate close to expiry = %+v", finding)
			}
			if _, err := installation.RenewCertificate(); err != nil {
				t.Fatal(err)
			}
			if finding := installation.checkCertificate(); finding.Level != OK {
				t.Fatalf("a renewed certificate = %+v", finding)
			}
			raw, err := os.ReadFile(installation.relayPath("carrier.crt"))
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := parseCertificate(raw)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM([]byte(home.CA))
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: verifyName(address), Roots: roots, CurrentTime: installation.host.Now()}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFailedRenewalKeepsTheOldPair(t *testing.T) {
	host, _ := testHost(t)
	installation, err := Setup(host, systemdOptions())
	if err != nil {
		t.Fatal(err)
	}
	writes := 0
	installation.host.Chown = func(string, int, int) error {
		if writes++; writes == 2 {
			return errors.New("disk is full")
		}
		return nil
	}
	if _, err := installation.RenewCertificate(); err == nil || !strings.Contains(err.Error(), "disk is full") {
		t.Fatalf("renew error = %v", err)
	}
	if _, err := tls.LoadX509KeyPair(installation.relayPath("carrier.crt"), installation.relayPath("carrier.key")); err != nil {
		t.Fatalf("relayd could not restart: %v", err)
	}
	for name := range tree(t, host.Root) {
		if strings.Contains(name, ".new-") {
			t.Errorf("the failed command left %s behind", name)
		}
	}
}

func TestCheckReportsFilesRelaydCannotUse(t *testing.T) {
	for _, test := range []struct {
		name, layout string
		change       func(*testing.T, *Installation, string)
		want         Level
	}{
		{"readable by others", LayoutSystemd, func(t *testing.T, _ *Installation, path string) {
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}, Failure},
		{"wrong owner", LayoutSystemd, func(_ *testing.T, i *Installation, _ string) { i.state.RelayUID++ }, Failure},
		{"wrong owner on Docker", LayoutCompose, func(_ *testing.T, i *Installation, _ string) { i.state.RelayUID = os.Getuid() + 1 }, Warning},
	} {
		t.Run(test.name, func(t *testing.T) {
			host, _ := testHost(t)
			options := systemdOptions()
			if test.layout == LayoutCompose {
				options = composeOptions("/srv/relay")
			}
			installation, err := Setup(host, options)
			if err != nil {
				t.Fatal(err)
			}
			path := installation.relayPath("servers.json")
			test.change(t, installation, path)
			finding := installation.checkFiles()[0]
			if finding.Level != test.want || !strings.Contains(finding.Message, "servers.json") || !strings.Contains(finding.Fix, "chown") {
				t.Fatalf("finding = %+v", finding)
			}
		})
	}
}

func TestOpenExplainsAMissingInstallation(t *testing.T) {
	host, _ := testHost(t)
	if _, err := Open(host, t.TempDir()); err == nil || !strings.Contains(err.Error(), "beamfall-relay setup") {
		t.Fatalf("open error = %v", err)
	}
}

func TestSetupKeepsAnInstallationWhoseRelaydDidNotStart(t *testing.T) {
	host, _ := testHost(t)
	host.Healthy = func() error { return errors.New("port 443 is in use") }
	inst, err := Setup(host, systemdOptions())
	if err == nil || !strings.Contains(err.Error(), "port 443 is in use") || !strings.Contains(err.Error(), "Do not run setup again") {
		t.Fatalf("error = %v", err)
	}
	if inst == nil {
		t.Fatal("setup returned no installation")
	}
	if _, err := Open(host, inst.dir); err != nil {
		t.Fatalf("the installation is gone: %v", err)
	}
}

func TestSetupNamesEverythingInTheWay(t *testing.T) {
	host, _ := testHost(t)
	unit := "/etc/systemd/system/" + serviceUnit
	writeFile(t, host.path(DefaultDir+"/relayd.env"), "x", 0o600)
	writeFile(t, host.path(unit), "x", 0o644)
	_, err := Setup(host, systemdOptions())
	if err == nil || !strings.Contains(err.Error(), DefaultDir) || !strings.Contains(err.Error(), unit) {
		t.Fatalf("error does not name both: %v", err)
	}
}

func TestComposeAdminListenerIsReachableOnlyWithItsToken(t *testing.T) {
	host, _ := testHost(t)
	inst, err := Setup(host, composeOptions(filepath.Join(t.TempDir(), "relay")))
	if err != nil {
		t.Fatal(err)
	}
	settings, err := readEnvironment(inst.relayPath("relayd.env"))
	if err != nil {
		t.Fatal(err)
	}
	if settings["RELAYD_ADMIN_ADDR"] != composeAdminAddr || settings["RELAYD_ADMIN_ALLOW_PUBLIC"] != "true" {
		t.Errorf("admin settings = %v", settings)
	}
	token, err := inst.metricsToken(settings)
	if err != nil || len(token) < 32 {
		t.Errorf("token length = %d, error = %v", len(token), err)
	}
	info, err := os.Stat(inst.relayPath(adminTokenFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("token file = %v, %v", info, err)
	}
}

func TestDialAddress(t *testing.T) {
	for _, test := range []struct {
		layout, listen, want string
	}{
		{LayoutSystemd, ":9443", "127.0.0.1:9443"},
		{LayoutSystemd, "[::]:9443", "127.0.0.1:9443"},
		{LayoutSystemd, "10.0.0.5:9443", "10.0.0.5:9443"},
		{LayoutCompose, "0.0.0.0:9080", "relayd:9080"},
	} {
		inst := &Installation{state: state{Layout: test.layout}}
		if got, err := inst.dialAddress(test.listen); err != nil || got != test.want {
			t.Errorf("%s %s = %q, %v; want %q", test.layout, test.listen, got, err, test.want)
		}
	}
}

func TestCheckOnlyWarnsAboutAReadableCarrierKey(t *testing.T) {
	host, _ := testHost(t)
	inst, err := Setup(host, systemdOptions())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(inst.relayPath("carrier.key"), 0o640); err != nil {
		t.Fatal(err)
	}
	if got := inst.checkFiles()[0]; got.Level != Warning || !strings.Contains(got.Message, "carrier.key") {
		t.Errorf("finding = %+v", got)
	}
}

func TestCheckNames(t *testing.T) {
	host, _ := testHost(t)
	inst, err := Setup(host, systemdOptions())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := inst.AddServer("home.example.com", false); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		relay, home []string
		want        string
	}{
		"this machine only":     {[]string{"127.0.1.1"}, nil, "DNS cannot be checked here"},
		"no record":             {nil, nil, "has no DNS address"},
		"home points elsewhere": {[]string{"127.0.1.1", "203.0.113.7"}, []string{"203.0.113.8"}, "home.example.com does not point to this relay"},
		"right":                 {[]string{"203.0.113.7"}, []string{"203.0.113.7"}, ""},
	} {
		inst.host.Lookup = func(_ context.Context, host string) []string {
			if host == "home.example.com" {
				return test.home
			}
			return test.relay
		}
		findings := inst.checkNames(t.Context())
		if test.want == "" {
			if len(findings) != 0 {
				t.Errorf("%s: %+v", name, findings)
			}
		} else if len(findings) != 1 || findings[0].Level != Warning || !strings.Contains(findings[0].Message, test.want) {
			t.Errorf("%s: %+v, want %q", name, findings, test.want)
		}
	}
}

func TestStageFileRemovesTempFileWhenChownFails(t *testing.T) {
	host, _ := testHost(t)
	var chowned string
	host.Chown = func(path string, _, _ int) error {
		chowned = path
		return errors.New("not permitted")
	}
	dir := t.TempDir()
	inst := &Installation{host: host, dir: dir}
	target := filepath.Join(dir, "servers.json")

	staged, err := inst.stageFile(target, []byte("payload"), 0o600, 1000, 1000)
	if err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("stageFile error = %v, want chown failure", err)
	}
	if staged != "" {
		t.Fatalf("stageFile returned path %q on error, want empty", staged)
	}
	if chowned == "" {
		t.Fatal("Chown was not called on the staged temp file")
	}
	if _, statErr := os.Stat(chowned); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("staged temp file %q still exists after Chown failure: %v", chowned, statErr)
	}
	entries, readErr := os.ReadDir(dir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("directory contains leaked files after Chown failure: %v", entries)
	}
}
