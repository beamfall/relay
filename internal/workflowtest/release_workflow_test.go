package workflowtest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The release workflow publishes a signed image to ghcr.io, so its publish job must not start until
// verify-gate has proved the tag names a commit on protected main with an exact local-gate receipt
// (CORE-0505). Hosted GitHub Actions is not a merge gate, so these tests are the evidence: static
// checks of the job graph, mutations that must turn them red, and the verify-gate step scripts run
// against hostile inputs with stubbed gh, curl and receipt verifier.

const (
	releasePath  = ".github/workflows/release.yml"
	goodCommit   = "1111111111111111111111111111111111111111"
	goodTree     = "2222222222222222222222222222222222222222"
	goodVerifier = "stub-verifier"
)

var pinnedUses = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}( #.*)?$`)

func TestReleasePublishesOnlyAfterExactGateVerification(t *testing.T) {
	if err := releaseGateError(readRepoFile(t, releasePath)); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseGateGuardsRejectUnsafeFixtures(t *testing.T) {
	release := readRepoFile(t, releasePath)
	verify, err := workflowJobBody(release, "verify-gate")
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(from, to string) string {
		if strings.Count(release, from) != 1 {
			t.Fatalf("mutation anchor %q does not occur exactly once", from)
		}
		return strings.Replace(release, from, to, 1)
	}
	fixtures := map[string]string{
		"image no longer waits for verify-gate": mutate("    needs: verify-gate\n", ""),
		"image waits for verify but verify is skippable": mutate(
			"  verify-gate:\n", "  verify-gate:\n    if: github.ref != 'refs/heads/none'\n"),
		"verify-gate may write packages": mutate(
			"    permissions:\n      contents: read\n    outputs:\n      sha:",
			"    permissions:\n      contents: read\n      packages: write\n    outputs:\n      sha:"),
		"verify-gate may mint OIDC tokens": mutate(
			"    permissions:\n      contents: read\n    outputs:\n      sha:",
			"    permissions:\n      contents: read\n      id-token: write\n    outputs:\n      sha:"),
		"verify-gate reads a secret": mutate(
			"    steps:\n      - name: Refuse anything but a tag on protected main",
			"    steps:\n      - name: Refuse anything but a tag on protected main\n        env:\n          TOKEN: ${{ secrets.GITHUB_TOKEN }}"),
		"mutable action ref": mutate("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v5\n        with:\n          ref:",
			"actions/checkout@v5\n        with:\n          ref:"),
		"main-ancestry check removed": strings.Replace(release, "/compare/$HEAD_SHA...main", "/commits/main", 1),
		"protected-branch check removed": strings.Replace(release,
			`[ "$protected" = true ] || fail "main is not a protected branch"`, "true", 1),
		"receipt step removed": strings.Replace(release, "id: receipt", "id: other", 1),
		"trust store provisioned with a placeholder": strings.Replace(release,
			"GATE_ISSUER_ID: UNPROVISIONED", "GATE_ISSUER_ID: ", 1),
		"verifier unpinned": strings.Replace(release, "RECEIPT_VERIFIER_SHA256: ", "RECEIPT_VERIFIER_SHA256_UNUSED: ", 1),
		"verifier floats on main": strings.Replace(release,
			"bffe2de2f9fd93edf56aac872e4cbbd74dcab268", "main", 1),
		"image publishes without the digest-bound verify output": strings.Replace(release,
			"sha: ${{ steps.guard.outputs.sha }}", "sha: ${{ github.sha }}", 1),
	}
	_ = verify
	for name, fixture := range fixtures {
		t.Run(name, func(t *testing.T) {
			if fixture == release {
				t.Fatal("fixture did not change the workflow")
			}
			if releaseGateError(fixture) == nil {
				t.Fatal("unsafe workflow was accepted")
			}
		})
	}
}

func releaseGateError(workflow string) error {
	verify, err := workflowJobBody(workflow, "verify-gate")
	if err != nil {
		return err
	}
	image, err := workflowJobBody(workflow, "image")
	if err != nil {
		return err
	}
	var problems []string
	need := func(ok bool, message string) {
		if !ok {
			problems = append(problems, message)
		}
	}

	need(len(jobScalarValues(image, "needs")) == 1 && jobScalarValues(image, "needs")[0] == "verify-gate",
		"image does not need verify-gate alone")
	need(len(jobScalarValues(verify, "if")) == 0, "verify-gate is conditional")
	need(len(jobScalarValues(verify, "environment")) == 0, "verify-gate requests an environment")
	need(strings.Contains(verify, "    permissions:\n      contents: read\n    outputs:"),
		"verify-gate permissions are not exactly contents: read")
	need(!strings.Contains(verify, "secrets."), "verify-gate reads a secret")
	need(!strings.Contains(verify, "write"), "verify-gate mentions a write scope")
	need(strings.Contains(verify, "sha: ${{ steps.guard.outputs.sha }}"), "verify-gate does not output the guarded sha")
	for _, fragment := range []string{
		`[ "$REF_TYPE" = tag ]`,
		`[ "$protected" = true ] || fail "main is not a protected branch"`,
		`/compare/$HEAD_SHA...main`,
		"identical | ahead)",
		"id: receipt",
		"ref: ${{ steps.guard.outputs.sha }}",
		`"commit": os.environ["HEAD_SHA"]`,
		`"tree": os.environ["HEAD_TREE"]`,
		`"result": "success"`,
		"local-gate-receipt-$HEAD_SHA",
		"RECEIPT_VERIFIER_SHA256: ",
		"commit-pinned",
	} {
		if fragment == "commit-pinned" {
			need(regexp.MustCompile(`RECEIPT_VERIFIER_URL: https://raw\.githubusercontent\.com/beamfall/relay/[0-9a-f]{40}/script/local-gate-receipt-verify\.py`).MatchString(verify),
				"receipt verifier is not pinned to a commit")
			continue
		}
		need(strings.Contains(verify, fragment), "verify-gate lacks "+fragment)
	}
	for _, key := range []string{"ISSUER_ID", "ISSUER_SCOPE", "POLICY_VERSION", "HOST", "TOOLCHAIN"} {
		need(strings.Contains(verify, "GATE_"+key+": UNPROVISIONED"), "GATE_"+key+" is not fail-closed")
	}

	// Only the image job may hold publishing authority.
	for name, body := range map[string]string{"verify-gate": verify} {
		for _, scope := range []string{"packages: write", "id-token: write", "attestations: write"} {
			need(!strings.Contains(body, scope), name+" holds "+scope)
		}
	}
	for _, line := range strings.Split(workflow, "\n") {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, "- uses: "); ok {
			trimmed = "uses: " + after
		}
		if after, ok := strings.CutPrefix(trimmed, "uses: "); ok {
			need(pinnedUses.MatchString(after), "action ref is not a 40-hex commit: "+after)
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// stepRun returns the shell script of the named step in the job, dedented.
func stepRun(t *testing.T, workflow, job, step string) string {
	t.Helper()
	body, err := workflowJobBody(workflow, job)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) != "- name: "+step {
			continue
		}
		var script []string
		inRun := false
		for _, next := range lines[i+1:] {
			indent := len(next) - len(strings.TrimLeft(next, " "))
			trimmed := strings.TrimSpace(next)
			if trimmed != "" && indent <= 6 {
				break
			}
			if inRun {
				if trimmed != "" && indent < 10 {
					break
				}
				script = append(script, strings.TrimPrefix(next, strings.Repeat(" ", 10)))
			} else if trimmed == "run: |" {
				inRun = true
			}
		}
		if len(script) == 0 {
			t.Fatalf("step %q has no run script", step)
		}
		return strings.Join(script, "\n") + "\n"
	}
	t.Fatalf("job %q has no step %q", job, step)
	return ""
}

type stepEnv map[string]string

func jobEnv(t *testing.T, workflow string) stepEnv {
	t.Helper()
	body, err := workflowJobBody(workflow, "verify-gate")
	if err != nil {
		t.Fatal(err)
	}
	env := stepEnv{}
	in := false
	for _, line := range strings.Split(body, "\n") {
		indent := len(line) - len(strings.TrimLeft(line, " "))
		trimmed := strings.TrimSpace(line)
		if indent == 4 {
			in = trimmed == "env:"
			continue
		}
		if in && indent == 6 {
			key, value, _ := strings.Cut(trimmed, ": ")
			env[key] = strings.Trim(value, "'")
		}
	}
	return env
}

type stubs struct {
	dir string
}

func newStubs(t *testing.T) *stubs {
	t.Helper()
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("gh", `#!/bin/bash
set -eu
case "$1 $2" in
  "api repos/"*)
    case "$2" in
      */branches/main) printf '%s\n' "$STUB_PROTECTED" ;;
      */compare/*) printf '%s\n' "$STUB_COMPARE" ;;
      *) exit 1 ;;
    esac ;;
  "release download")
    tag=$3; shift 3
    while [ $# -gt 0 ]; do case "$1" in --dir) dir=$2; shift 2 ;; *) shift ;; esac; done
    [ "$tag" = "local-gate-receipt-$STUB_RECEIPT_COMMIT" ] || exit 1
    mkdir -p "$dir"; cp "$STUB_RECEIPT_FILE" "$dir/$STUB_RECEIPT_NAME" ;;
  *) exit 1 ;;
esac
`)
	write("curl", `#!/bin/bash
set -eu
while [ $# -gt 0 ]; do case "$1" in --output) out=$2; shift 2 ;; *) shift ;; esac; done
cp "$STUB_VERIFIER" "$out"
`)
	write("sha256sum", `#!/usr/bin/env python3
import hashlib, sys
def digest(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()
if "--check" in sys.argv:
    line = sys.stdin.read().rstrip("\n")
    want, path = line.split("  ", 1)
    sys.exit(0 if digest(path) == want else 1)
print(digest(sys.argv[1]) + "  " + sys.argv[1])
`)
	return &stubs{dir: dir}
}

func (s *stubs) run(t *testing.T, script string, env stepEnv, dir string) (string, error) {
	t.Helper()
	command := exec.Command("bash", "-e", "-o", "pipefail", "-c", script)
	command.Dir = dir
	out := filepath.Join(t.TempDir(), "output")
	command.Env = []string{"PATH=" + s.dir + ":" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "GITHUB_OUTPUT=" + out}
	for k, v := range env {
		command.Env = append(command.Env, k+"="+v)
	}
	combined, err := command.CombinedOutput()
	written, _ := os.ReadFile(out)
	return string(combined) + string(written), err
}

func requireRefused(t *testing.T, output string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("hostile input was accepted:\n%s", output)
	}
	if !strings.Contains(output, "release refused") {
		t.Fatalf("failed without a refusal annotation:\n%s", output)
	}
}

func TestReleaseGuardStepRefusesHostileInputs(t *testing.T) {
	release := readRepoFile(t, releasePath)
	script := stepRun(t, release, "verify-gate", "Refuse anything but a tag on protected main")
	good := stepEnv{
		"EVENT_NAME": "push", "REF": "refs/tags/v1.2.3", "REF_TYPE": "tag", "REPOSITORY": "beamfall/relay",
		"HEAD_SHA": goodCommit, "GH_TOKEN": "t", "STUB_PROTECTED": "true", "STUB_COMPARE": "ahead",
	}
	for k, v := range jobEnv(t, release) {
		good[k] = v
	}
	s := newStubs(t)

	out, err := s.run(t, script, good, t.TempDir())
	if err != nil || !strings.Contains(out, "sha="+goodCommit) {
		t.Fatalf("trusted tag on main was refused: %v\n%s", err, out)
	}
	cases := map[string]stepEnv{
		"branch push":        {"REF": "refs/heads/main", "REF_TYPE": "branch"},
		"pull request":       {"EVENT_NAME": "pull_request"},
		"non-version tag":    {"REF": "refs/tags/nightly"},
		"other repository":   {"REPOSITORY": "attacker/relay"},
		"abbreviated sha":    {"HEAD_SHA": "1111111"},
		"unprotected main":   {"STUB_PROTECTED": "false"},
		"tag off main":       {"STUB_COMPARE": "diverged"},
		"tag behind main":    {"STUB_COMPARE": "behind"},
		"compare unreadable": {"STUB_COMPARE": ""},
	}
	for name, override := range cases {
		t.Run(name, func(t *testing.T) {
			env := stepEnv{}
			for k, v := range good {
				env[k] = v
			}
			for k, v := range override {
				env[k] = v
			}
			out, err := s.run(t, script, env, t.TempDir())
			requireRefused(t, out, err)
		})
	}
}

const stubVerifier = `import json, sys
args = sys.argv[1:]
receipt = json.load(open(args[args.index("--receipt") + 1]))
expected = json.load(open(args[args.index("--expected") + 1]))
for key in ("repository", "commit", "tree", "result", "command", "host", "toolchain", "issuerId", "issuerScope", "policyVersion"):
    if receipt.get(key) != expected.get(key):
        sys.exit(1)
print(json.dumps({"authorized": True, "repository": expected["repository"], "commit": expected["commit"], "tree": expected["tree"]}))
`

func TestReleaseReceiptStepAcceptsOnlyTheExactGatedCommit(t *testing.T) {
	release := readRepoFile(t, releasePath)
	script := stepRun(t, release, "verify-gate", "Verify the commit's local gate receipt")
	s := newStubs(t)
	work := t.TempDir()

	verifier := filepath.Join(work, "verifier.py")
	if err := os.WriteFile(verifier, []byte(stubVerifier), 0o644); err != nil {
		t.Fatal(err)
	}
	verifierSum := sha256.Sum256([]byte(stubVerifier))

	receiptFor := func(commit, tree, result string) (string, string) {
		body := fmt.Sprintf(`{"repository":"beamfall/relay","commit":%q,"tree":%q,"result":%q,"command":["/usr/bin/make","gate"],`+
			`"host":{"os":"macOS","architecture":"arm64","hardware":"Mac"},"toolchain":"go1.26","issuerId":"op","issuerScope":"relay-release","policyVersion":"1","outputSHA256":"%s"}`,
			commit, tree, result, strings.Repeat("a", 64))
		sum := sha256.Sum256([]byte(body))
		name := "local-gate-receipt-" + hex.EncodeToString(sum[:]) + ".json"
		path := filepath.Join(work, name)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return path, name
	}

	good := stepEnv{
		"GH_TOKEN": "t", "REPOSITORY": "beamfall/relay", "HEAD_SHA": goodCommit, "HEAD_TREE": goodTree,
		"STUB_RECEIPT_COMMIT": goodCommit, "STUB_VERIFIER": verifier,
	}
	for k, v := range jobEnv(t, release) {
		good[k] = v
	}
	// The disposable fixture: a provisioned trust store and a verifier whose digest the test controls.
	good["GATE_ISSUER_ID"] = "op"
	good["GATE_ISSUER_SCOPE"] = "relay-release"
	good["GATE_POLICY_VERSION"] = "1"
	good["GATE_HOST"] = `{"os":"macOS","architecture":"arm64","hardware":"Mac"}`
	good["GATE_TOOLCHAIN"] = "go1.26"
	good["RECEIPT_VERIFIER_SHA256"] = hex.EncodeToString(verifierSum[:])
	path, name := receiptFor(goodCommit, goodTree, "success")
	good["STUB_RECEIPT_FILE"], good["STUB_RECEIPT_NAME"] = path, name

	with := func(override stepEnv) stepEnv {
		env := stepEnv{}
		for k, v := range good {
			env[k] = v
		}
		for k, v := range override {
			env[k] = v
		}
		return env
	}

	if out, err := s.run(t, script, good, t.TempDir()); err != nil {
		t.Fatalf("trusted exact-commit fixture was refused: %v\n%s", err, out)
	}

	redPath, redName := receiptFor(goodCommit, goodTree, "failure")
	otherTreePath, otherTreeName := receiptFor(goodCommit, strings.Repeat("3", 40), "success")
	otherCommitPath, otherCommitName := receiptFor(strings.Repeat("4", 40), goodTree, "success")
	cases := map[string]stepEnv{
		"trust store unprovisioned":    {"GATE_ISSUER_ID": "UNPROVISIONED"},
		"toolchain unprovisioned":      {"GATE_TOOLCHAIN": "UNPROVISIONED"},
		"absent evidence":              {"STUB_RECEIPT_COMMIT": strings.Repeat("5", 40)},
		"stale evidence for a parent":  {"HEAD_SHA": strings.Repeat("6", 40)},
		"tag on red":                   {"STUB_RECEIPT_FILE": redPath, "STUB_RECEIPT_NAME": redName},
		"rerun on another tree":        {"STUB_RECEIPT_FILE": otherTreePath, "STUB_RECEIPT_NAME": otherTreeName},
		"receipt for another commit":   {"STUB_RECEIPT_FILE": otherCommitPath, "STUB_RECEIPT_NAME": otherCommitName},
		"asset name not digest-bound":  {"STUB_RECEIPT_NAME": "local-gate-receipt-notadigest.json"},
		"asset bytes differ from name": {"STUB_RECEIPT_NAME": "local-gate-receipt-" + strings.Repeat("7", 64) + ".json"},
		"verifier digest mismatch":     {"RECEIPT_VERIFIER_SHA256": strings.Repeat("8", 64)},
	}
	for name, override := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := s.run(t, script, with(override), t.TempDir())
			requireRefused(t, out, err)
		})
	}
}
