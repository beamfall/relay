package workflowtest

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	relaytokenModule      = "github.com/beamfall/relay/relaytoken"
	relaytokenRequirement = relaytokenModule + " v0.0.0"
	relaytokenReplacement = "replace " + relaytokenModule + " => ./relaytoken"
)

var credentialFreeWorkflows = []string{
	".github/workflows/gate.yml",
	".github/workflows/release.yml",
	".github/workflows/fuzz-nightly.yml",
	".github/workflows/vuln-nightly.yml",
	".github/workflows/soak-scheduled.yml",
	".github/workflows/relay-core-e2e-nightly.yml",
}

func TestRelaytokenModuleResolvesInTree(t *testing.T) {
	rootGoMod := readRepoFile(t, "go.mod")
	nestedGoMod := readRepoFile(t, "relaytoken/go.mod")
	if err := relaytokenModuleError(rootGoMod, nestedGoMod); err != nil {
		t.Fatal(err)
	}
}

func TestRelaytokenModuleRejectsNonHermeticFixtures(t *testing.T) {
	rootGoMod := readRepoFile(t, "go.mod")
	nestedGoMod := readRepoFile(t, "relaytoken/go.mod")
	fixtures := map[string]string{
		"floating sibling": strings.Replace(
			rootGoMod,
			"./relaytoken",
			"../beamfall-cloud/relaytoken",
			1,
		),
		"network resolved": strings.Replace(rootGoMod, relaytokenReplacement+"\n", "", 1),
		"Cloud module": strings.ReplaceAll(
			rootGoMod,
			relaytokenModule,
			"github.com/beamfall/cloud/relaytoken",
		),
		"additional replacement": rootGoMod + "\nreplace example.com/external => ../external\n",
	}
	for name, fixture := range fixtures {
		t.Run(name, func(t *testing.T) {
			if err := relaytokenModuleError(fixture, nestedGoMod); err == nil {
				t.Fatal("non-hermetic module fixture accepted")
			}
		})
	}
}

func TestRelaytokenOfflineResolutionHasNegativeControl(t *testing.T) {
	t.Run("in-tree replacement builds", func(t *testing.T) {
		fixture := newRelaytokenFixture(t, relaytokenReplacement+"\n")
		if output, err := runOfflineGoTest(t, fixture); err != nil {
			t.Fatalf("in-tree relaytoken failed offline: %v: %s", err, output)
		}
	})

	t.Run("network resolution fails", func(t *testing.T) {
		fixture := newRelaytokenFixture(t, "")
		if output, err := runOfflineGoTest(t, fixture); err == nil {
			t.Fatalf("network-resolved relaytoken unexpectedly built offline: %s", output)
		}
	})
}

// Only the built-in token in its reviewed release form may use the secrets context.
// Reject other spellings, indirect lookups and reusable workflow secret forwarding.
var secretContext = regexp.MustCompile(`(?i)\bsecrets\b`)

func usesRepositorySecrets(contents string) bool {
	return secretContext.MatchString(strings.ReplaceAll(contents, "${{ secrets.GITHUB_TOKEN }}", ""))
}

func TestWorkflowSecretPolicy(t *testing.T) {
	for _, fixture := range []string{
		"token: ${{ secrets.PRIVATE_TOKEN }}",
		"token: ${{ Secrets['PRIVATE_TOKEN'] }}",
		"env: ${{ toJSON(secrets) }}",
		"secrets: inherit",
		"token: ${{ secrets.GITHUB_TOKEN }}\nother: ${{ secrets.OTHER }}",
	} {
		if !usesRepositorySecrets(fixture) {
			t.Errorf("accepted a repository secret reference in %q", fixture)
		}
	}
	if usesRepositorySecrets("password: ${{ secrets.GITHUB_TOKEN }}") {
		t.Error("built-in GitHub token refused")
	}
}

func TestBuildWorkflowsNeedNoCloudCredential(t *testing.T) {
	for _, path := range credentialFreeWorkflows {
		t.Run(path, func(t *testing.T) {
			contents := readRepoFile(t, path)
			if usesRepositorySecrets(contents) {
				t.Errorf("%s references repository secrets", path)
			}
			// Every checkout must drop its token, including checkouts of other repositories.
			checkouts := strings.Count(contents, "uses: actions/checkout@")
			if checkouts < strings.Count(contents, "name: Checkout relay") || checkouts == 0 {
				t.Errorf("%s has %d checkouts, fewer than its Relay checkouts", path, checkouts)
			}
			if credentiallessCheckouts := strings.Count(contents, "persist-credentials: false"); credentiallessCheckouts != checkouts {
				t.Errorf("%s has %d credential-free checkouts, want %d", path, credentiallessCheckouts, checkouts)
			}
			for _, forbidden := range []string{
				"_REPO_PAT",
				"repository: Beamfall/cloud",
				"beamfall-cloud",
				"cloud-repo.sha",
				"verify-cloud-checkout",
				"github.com/beamfall/cloud/relaytoken",
				"../beamfall-cloud",
				"GOPRIVATE",
				"GONOSUMDB",
				"GONOSUMCHECK",
			} {
				if strings.Contains(contents, forbidden) {
					t.Errorf("%s retains Cloud dependency %q", path, forbidden)
				}
			}
		})
	}
}

func TestGateAndReleaseExerciseHermeticBuild(t *testing.T) {
	makefile := readRepoFile(t, "Makefile")
	for _, required := range []string{
		"gate: gofmt-check private-pointer-scan receipt-verifier-test build vet relaytoken-check hermetic-check ",
		"GOTOOLCHAIN=local GOPROXY=off GOVCS='*:off' GOENV=off",
		"hermetic-check requires a clean committed tree",
		"module_cache=$$(go env GOMODCACHE)",
		`GOMODCACHE="$$module_cache"`,
		"clean_go off go build ./...",
		"clean_go off go vet ./...",
		"clean_go off go test ./...",
		"set --; \\\n\tif [ -n \"$${BEAMFALL_RELEASE_PROXY_CA:-}\" ]; then",
		"--secret \"id=build_proxy_ca,src=$$BEAMFALL_RELEASE_PROXY_CA\"",
		"--build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg NO_PROXY;",
		"DOCKER_CONFIG=\"$$docker_config\" DOCKER_HOST=\"$$docker_host\" $$buildx build \"$$@\" --pull \\\n\t\t--output \"type=docker,dest=$$release_tar,rewrite-timestamp=true\"",
		"--tag beamfall-relay:gate .",
	} {
		if !strings.Contains(makefile, required) {
			t.Errorf("Makefile omits hermetic gate fragment %q", required)
		}
	}
	for _, forbidden := range []string{"GOPRIVATE", "GONOSUMDB", "GONOSUMCHECK"} {
		if strings.Contains(makefile, forbidden) {
			t.Errorf("Makefile uses checksum/privacy bypass %q", forbidden)
		}
	}

	dockerfile := readRepoFile(t, "Dockerfile")
	download := "RUN --mount=type=secret,id=build_proxy_ca \\\n" +
		"    if [ -f /run/secrets/build_proxy_ca ]; then \\\n" +
		"        export SSL_CERT_FILE=/run/secrets/build_proxy_ca; \\\n" +
		"    fi; \\\n" +
		"    go mod download && go mod verify"
	offline := "RUN GOPROXY=off GOVCS='*:off' GOENV=off"
	for _, required := range []string{
		"ARG GO_VERSION=1.27.5",
		"FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build",
		"ENV GOTOOLCHAIN=local",
		"COPY relaytoken ./relaytoken",
		download,
		offline,
	} {
		requireContainsOnce(t, dockerfile, required)
	}
	copyIndex := strings.Index(dockerfile, "COPY relaytoken ./relaytoken")
	downloadIndex := strings.Index(dockerfile, download)
	if copyIndex < 0 || copyIndex >= downloadIndex || downloadIndex >= strings.Index(dockerfile, offline) {
		t.Fatal("Dockerfile must copy relaytoken, download and verify dependencies, then build offline")
	}
	if strings.Count(dockerfile, "build_proxy_ca") != strings.Count(download, "build_proxy_ca") ||
		strings.Count(dockerfile, "SSL_CERT_FILE") != 1 {
		t.Fatal("Dockerfile must scope the optional CA to dependency verification")
	}
	for _, forbidden := range []string{"beamfall-cloud", "beamfall-relay/", "GOSUMDB=off", "GOINSECURE"} {
		if strings.Contains(dockerfile, forbidden) {
			t.Errorf("Dockerfile retains workspace-context path %q", forbidden)
		}
	}

	release := readRepoFile(t, ".github/workflows/release.yml")
	requireContainsOnce(t, release, "          context: .")
	gate := readRepoFile(t, ".github/workflows/gate.yml")
	requireContainsOnce(t, gate, "uses: docker/setup-buildx-action@")
}

func TestObsoleteCloudCheckoutFilesAbsent(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range []string{
		".github/cloud-repo.sha",
		"script/verify-cloud-checkout.sh",
	} {
		_, err := os.Lstat(filepath.Join(root, rel))
		if err == nil {
			t.Errorf("obsolete Cloud checkout path %s still exists", rel)
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lstat %s: %v", rel, err)
		}
	}
}

func relaytokenModuleError(rootGoMod, nestedGoMod string) error {
	if strings.Contains(rootGoMod, "github.com/beamfall/cloud/relaytoken") {
		return fmt.Errorf("go.mod retains the Cloud relaytoken module")
	}
	if strings.Count(rootGoMod, relaytokenRequirement) != 1 {
		return fmt.Errorf("go.mod must require %q exactly once", relaytokenRequirement)
	}
	if strings.Count(rootGoMod, relaytokenReplacement) != 1 {
		return fmt.Errorf("go.mod must contain %q exactly once", relaytokenReplacement)
	}
	if strings.Count(rootGoMod, "replace ") != 1 {
		return fmt.Errorf("go.mod contains a replacement outside the in-tree relaytoken boundary")
	}
	if strings.Contains(rootGoMod, "../") {
		return fmt.Errorf("go.mod contains a replacement outside the repository")
	}
	if strings.Count(nestedGoMod, "module "+relaytokenModule+"\n") != 1 {
		return fmt.Errorf("relaytoken/go.mod must declare %s", relaytokenModule)
	}
	return nil
}

func newRelaytokenFixture(t *testing.T, replacement string) string {
	t.Helper()
	root := t.TempDir()
	writeFixtureFile(t, filepath.Join(root, "go.mod"), "module example.com/hermetic-fixture\n\ngo 1.26.6\n\nrequire "+relaytokenRequirement+"\n\n"+replacement)
	writeFixtureFile(t, filepath.Join(root, "fixture.go"), "package fixture\n\nimport \""+relaytokenModule+"\"\n\nconst tokenType = relaytoken.TokenType\n")
	writeFixtureFile(t, filepath.Join(root, "relaytoken", "go.mod"), readRepoFile(t, "relaytoken/go.mod"))
	writeFixtureFile(t, filepath.Join(root, "relaytoken", "relaytoken.go"), readRepoFile(t, "relaytoken/relaytoken.go"))
	return root
}

func runOfflineGoTest(t *testing.T, fixture string) (string, error) {
	t.Helper()
	command := exec.Command("go", "test", "-mod=mod", "./...")
	command.Dir = fixture
	command.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + t.TempDir(),
		"TMPDIR=" + t.TempDir(),
		"GOCACHE=" + filepath.Join(t.TempDir(), "go-build"),
		"GOMODCACHE=" + filepath.Join(t.TempDir(), "go-mod"),
		"GOPROXY=off",
		"GOVCS=*:off",
		"GOENV=off",
		"GOWORK=off",
		"GOTOOLCHAIN=local",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"CGO_ENABLED=0",
	}
	output, err := command.CombinedOutput()
	return string(output), err
}

func writeFixtureFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}
