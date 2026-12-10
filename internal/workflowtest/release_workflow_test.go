package workflowtest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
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

const promoPackage = "relay"

// Atomic promotion (CORE-0506). The release image is pushed by digest only; the version tag is
// created last, by the promote job, after the digest was signed, attested, verified and
// smoke-run. These tests check the job graph, run the promote step against a disposable in-process
// OCI registry, and run the sign/verify/promote pipeline with forced sign, verify, attestation and
// smoke failures to prove none of them leaves a version tag.

const (
	promoWorkflowPath = "../../.github/workflows/release.yml"
	promoRepository   = "beamfall/" + promoPackage
	promoVersion      = "v1.2.3"
)

func promoWorkflow(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(promoWorkflowPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// promoJobBody returns the lines of a top-level job, from its key to the next job key.
func promoJobBody(workflow, job string) (string, bool) {
	lines := strings.Split(workflow, "\n")
	inJobs := false
	for i, line := range lines {
		if line == "jobs:" {
			inJobs = true
			continue
		}
		if !inJobs || line != "  "+job+":" {
			continue
		}
		end := len(lines)
		for j := i + 1; j < len(lines); j++ {
			next := lines[j]
			if next != "" && !strings.HasPrefix(next, "   ") && !strings.HasPrefix(strings.TrimSpace(next), "#") {
				end = j
				break
			}
		}
		return strings.Join(lines[i:end], "\n"), true
	}
	return "", false
}

// promoStepRun returns the dedented run script of the named step.
func promoStepRun(body, step string) (string, bool) {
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
			return "", false
		}
		return strings.Join(script, "\n") + "\n", true
	}
	return "", false
}

func promoLine(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "    "+key+":") {
			return strings.TrimSpace(strings.TrimPrefix(line, "    "+key+":"))
		}
	}
	return ""
}

func promotionOrderError(workflow string) error {
	var problems []string
	need := func(ok bool, message string) {
		if !ok {
			problems = append(problems, message)
		}
	}
	image, okImage := promoJobBody(workflow, "image")
	verify, okVerify := promoJobBody(workflow, "verify")
	promote, okPromote := promoJobBody(workflow, "promote")
	discard, okDiscard := promoJobBody(workflow, "discard-staging")
	if !okImage || !okVerify || !okPromote || !okDiscard {
		return errors.New("release workflow must define image, verify, promote and discard-staging jobs")
	}

	// The build creates no tag: the digest is its only name.
	need(strings.Contains(image, "push-by-digest=true") && strings.Contains(image, "push=true"),
		"image does not push by digest")
	need(!strings.Contains(image, "tags:") && !strings.Contains(image, "push: true"), "image pushes a tag")
	need(strings.Contains(image, `cosign sign --yes "${IMAGE}@${DIGEST}"`), "image does not sign the pushed digest")

	// The version tag name appears only in promote, so no other job can create or move it.
	for _, name := range []string{"image", "verify", "discard-staging"} {
		body, _ := promoJobBody(workflow, name)
		need(!strings.Contains(body, "github.ref_name") && !strings.Contains(body, "GITHUB_REF_NAME"),
			name+" names the version tag")
	}
	need(strings.Count(workflow, "github.ref_name") == 1, "the version tag is named outside promote")

	// verify signs off on the digest: exact signer identity, attestations, smoke, in that order.
	need(promoLine(verify, "needs") == "image", "verify does not need image")
	identity := strings.Index(verify, `--certificate-identity "https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release.yml@${GITHUB_REF}"`)
	attest := strings.Index(verify, "- name: require SBOM and provenance attestations (by digest)")
	smoke := strings.Index(verify, "- name: smoke-run published image (by digest)")
	need(identity >= 0 && attest > identity && smoke > attest, "verify does not run cosign verify, attestations and smoke in order")
	need(!strings.Contains(verify, "certificate-identity-regexp"), "verify accepts a signer pattern instead of the exact identity")
	need(strings.Contains(verify, `.[$p].SLSA`) && strings.Contains(verify, `.[$p].SPDX`), "verify does not require SLSA and SPDX attestations")
	need(!strings.Contains(verify, "continue-on-error") && !strings.Contains(image, "continue-on-error"),
		"a signing or verification step may fail without failing its job")
	for _, name := range []string{"image", "verify", "promote"} {
		body, _ := promoJobBody(workflow, name)
		need(promoLine(body, "if") == "", name+" is conditional")
	}

	// promote runs only after both, holds the only tag write, and never retargets.
	need(promoLine(promote, "needs") == "[image, verify]", "promote does not need image and verify")
	need(strings.Contains(promote, `fail "${IMAGE}:${VERSION} already names ${existing:-an unknown digest}; a release tag is never retargeted"`),
		"promote may retarget an existing version tag")
	need(strings.Contains(promote, `| cut -d' ' -f1)" = "${DIGEST}" ]`), "promote does not check the manifest bytes against the digest")

	// Failed runs discard their staging digest, but never a version another run promoted.
	need(promoLine(discard, "needs") == "[image, verify, promote]", "discard-staging does not follow the whole pipeline")
	need(promoLine(discard, "if") == "(failure() || cancelled()) && needs.image.outputs.digest != '' && needs.promote.outputs.preexisting != 'true'",
		"discard-staging condition changed")

	need(strings.Contains(workflow, "concurrency:\n  group: release-${{ github.ref }}\n  cancel-in-progress: false\n"),
		"release runs for one tag are not serialized")
	for _, line := range strings.Split(workflow, "\n") {
		trimmed := strings.TrimPrefix(strings.TrimSpace(line), "- ")
		if after, ok := strings.CutPrefix(trimmed, "uses: "); ok {
			need(promoPinned.MatchString(after), "action ref is not a 40-hex commit: "+after)
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

var promoPinned = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}( #.*)?$`)

func TestReleasePromotesVersionTagOnlyAfterDigestVerification(t *testing.T) {
	workflow := promoWorkflow(t)
	if err := promotionOrderError(workflow); err != nil {
		t.Fatal(err)
	}
	mutate := func(from, to string) string {
		if strings.Count(workflow, from) != 1 {
			t.Fatalf("mutation anchor %q does not occur exactly once", from)
		}
		return strings.Replace(workflow, from, to, 1)
	}
	fixtures := map[string]string{
		"build pushes the version tag": mutate("          outputs: type=image,name=${{ env.IMAGE }},push-by-digest=true,name-canonical=true,push=true\n",
			"          push: true\n          tags: ${{ env.IMAGE }}:${{ github.ref_name }}\n"),
		"promote skips verification":   mutate("    needs: [image, verify]\n", "    needs: [image]\n"),
		"promote runs after a failure": mutate("    needs: [image, verify]\n", "    needs: [image, verify]\n    if: always()\n"),
		"verify accepts any tag signer": mutate(`--certificate-identity "https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release.yml@${GITHUB_REF}"`,
			`--certificate-identity-regexp "^https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release.yml@refs/tags/"`),
		"smoke failure tolerated": mutate("      - name: smoke-run published image (by digest)\n",
			"      - name: smoke-run published image (by digest)\n        continue-on-error: true\n"),
		"promote retargets":                 mutate("a release tag is never retargeted\"", "moving\" || true"),
		"discard deletes a rerun's release": mutate(" && needs.promote.outputs.preexisting != 'true'", ""),
		"runs not serialized":               mutate("  cancel-in-progress: false\n", "  cancel-in-progress: true\n"),
		"floating action ref":               mutate("docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069", "docker/setup-buildx-action@v4"),
	}
	for name, mutated := range fixtures {
		t.Run(name, func(t *testing.T) {
			if promotionOrderError(mutated) == nil {
				t.Fatal("ordering check accepted the mutation")
			}
		})
	}
}

// promoRegistry is a disposable OCI distribution registry: token endpoint, manifests by digest
// and by tag, and tag PUT, with failure injection.
type promoRegistry struct {
	mu        sync.Mutex
	manifests map[string][]byte
	types     map[string]string
	tags      map[string]string
	puts      int
	corrupt   bool
	failPut   bool
	server    *httptest.Server
}

const promoIndexType = "application/vnd.oci.image.index.v1+json"

func newPromoRegistry(t *testing.T) *promoRegistry {
	t.Helper()
	r := &promoRegistry{manifests: map[string][]byte{}, types: map[string]string{}, tags: map[string]string{}}
	r.server = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.server.Close)
	return r
}

func promoDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (r *promoRegistry) push(manifest string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	digest := promoDigest([]byte(manifest))
	r.manifests[digest] = []byte(manifest)
	r.types[digest] = promoIndexType
	return digest
}

func (r *promoRegistry) tag(name string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tags[name]
}

// The accessors below take the registry lock: the httptest handler goroutine reads and writes the
// same fields while a script is still running, so the test goroutine must not touch them bare.
func (r *promoRegistry) setTag(name, digest string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tags[name] = digest
}

func (r *promoRegistry) setFault(corrupt, failPut bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.corrupt, r.failPut = corrupt, failPut
}

func (r *promoRegistry) putCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.puts
}

func (r *promoRegistry) mediaType(digest string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.types[digest]
}

func (r *promoRegistry) tagsCopy() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]string, len(r.tags))
	for k, v := range r.tags {
		out[k] = v
	}
	return out
}

func (r *promoRegistry) serve(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if req.URL.Path == "/token" {
		user, pass, ok := req.BasicAuth()
		if !ok || user != "actor" || pass != "github-token" ||
			req.URL.Query().Get("scope") != "repository:"+promoRepository+":pull,push" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"token":"registry-token"}`))
		return
	}
	if req.Header.Get("Authorization") != "Bearer registry-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	ref, ok := strings.CutPrefix(req.URL.Path, "/v2/"+promoRepository+"/manifests/")
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead:
		digest := ref
		if !strings.HasPrefix(ref, "sha256:") {
			digest = r.tags[ref]
		}
		body, found := r.manifests[digest]
		if !found {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.corrupt {
			body = append([]byte(nil), append(body, ' ')...)
		}
		w.Header().Set("Content-Type", r.types[digest])
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusOK)
		if req.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	case http.MethodPut:
		r.puts++
		if r.failPut {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		body, _ := io.ReadAll(req.Body)
		digest := promoDigest(body)
		r.manifests[digest] = body
		r.types[digest] = req.Header.Get("Content-Type")
		r.tags[ref] = digest
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusCreated)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// promoTools writes stub cosign, docker and (where missing) sha256sum; PROMO_FAIL picks the
// forced failure.
func promoTools(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("cosign", `#!/bin/bash
set -eu
case "$1" in
  sign) [ "${PROMO_FAIL:-}" != sign ] || { echo "forced sign failure" >&2; exit 1; } ;;
  verify) [ "${PROMO_FAIL:-}" != verify ] || { echo "forced verify failure" >&2; exit 1; } ;;
  *) exit 2 ;;
esac
`)
	write("docker", `#!/bin/bash
set -eu
case "$1 $2" in
  "buildx imagetools")
    if [ "${PROMO_FAIL:-}" = attest ]; then echo '{"linux/amd64":{}}'; exit 0; fi
    case "$*" in
      *Provenance*) echo '{"linux/amd64":{"SLSA":{"buildType":"x"}},"linux/arm64":{"SLSA":{"buildType":"x"}}}' ;;
      *SBOM*) echo '{"linux/amd64":{"SPDX":{"spdxVersion":"x"}},"linux/arm64":{"SPDX":{"spdxVersion":"x"}}}' ;;
      *) exit 2 ;;
    esac ;;
  "run --rm") [ "${PROMO_FAIL:-}" != smoke ] || { echo "forced smoke failure" >&2; exit 1; } ;;
  *) exit 2 ;;
esac
`)
	if _, err := exec.LookPath("sha256sum"); err != nil {
		write("sha256sum", "#!/bin/bash\nshasum -a 256 \"$@\"\n")
	}
	return dir
}

type promoRun struct {
	output string
	values map[string]string
	err    error
}

func runPromoScript(t *testing.T, tools, script string, env map[string]string) promoRun {
	t.Helper()
	out := filepath.Join(t.TempDir(), "github_output")
	command := exec.Command("bash", "-e", "-o", "pipefail", "-c", script)
	command.Dir = t.TempDir()
	command.Env = []string{"PATH=" + tools + ":" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "GITHUB_OUTPUT=" + out}
	for key, value := range env {
		command.Env = append(command.Env, key+"="+value)
	}
	combined, err := command.CombinedOutput()
	values := map[string]string{}
	written, _ := os.ReadFile(out)
	for _, line := range strings.Split(string(written), "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			values[key] = value
		}
	}
	return promoRun{output: string(combined), values: values, err: err}
}

func promoEnv(r *promoRegistry, digest string) map[string]string {
	host := strings.TrimPrefix(r.server.URL, "http://")
	return map[string]string{
		"IMAGE": host + "/" + promoRepository, "REGISTRY_URL": r.server.URL,
		"REGISTRY_USER": "actor", "REGISTRY_PASSWORD": "github-token",
		"DIGEST": digest, "VERSION": promoVersion,
		"GITHUB_REPOSITORY": promoRepository, "GITHUB_REF": "refs/tags/" + promoVersion,
	}
}

func promoScripts(t *testing.T) (sign, cosignVerify, attest, smoke, promote string) {
	t.Helper()
	workflow := promoWorkflow(t)
	get := func(job, step string) string {
		body, ok := promoJobBody(workflow, job)
		if !ok {
			t.Fatalf("no job %q", job)
		}
		script, ok := promoStepRun(body, step)
		if !ok {
			t.Fatalf("job %q has no run step %q", job, step)
		}
		return script
	}
	return get("image", "cosign sign image (keyless)"),
		get("verify", "cosign verify (keyless, by digest)"),
		get("verify", "require SBOM and provenance attestations (by digest)"),
		get("verify", "smoke-run published image (by digest)"),
		get("promote", "promote the verified digest to the version tag")
}

func requirePromotionRefused(t *testing.T, run promoRun) {
	t.Helper()
	if run.err == nil {
		t.Fatalf("promotion was accepted:\n%s", run.output)
	}
	if !strings.Contains(run.output, "promotion refused") {
		t.Fatalf("promotion failed without a refusal annotation:\n%s", run.output)
	}
}

func TestPromotionAgainstDisposableRegistry(t *testing.T) {
	_, _, _, _, promote := promoScripts(t)
	tools := promoTools(t)
	manifest := `{"schemaVersion":2,"mediaType":"` + promoIndexType + `","manifests":[]}`

	t.Run("promotes exactly the verified digest", func(t *testing.T) {
		r := newPromoRegistry(t)
		digest := r.push(manifest)
		run := runPromoScript(t, tools, promote, promoEnv(r, digest))
		if run.err != nil {
			t.Fatalf("promotion failed:\n%s", run.output)
		}
		if got := r.tag(promoVersion); got != digest {
			t.Fatalf("version tag names %q, want %q", got, digest)
		}
		if run.values["preexisting"] != "false" {
			t.Fatalf("preexisting = %q, want false", run.values["preexisting"])
		}
		if got := r.mediaType(digest); got != promoIndexType {
			t.Fatalf("promoted media type %q, want %q", got, promoIndexType)
		}
	})

	t.Run("rerun of the same digest is a no-op", func(t *testing.T) {
		r := newPromoRegistry(t)
		digest := r.push(manifest)
		r.setTag(promoVersion, digest)
		run := runPromoScript(t, tools, promote, promoEnv(r, digest))
		if run.err != nil || run.values["preexisting"] != "true" || r.putCount() != 0 {
			t.Fatalf("idempotent rerun: err=%v preexisting=%q puts=%d\n%s", run.err, run.values["preexisting"], r.putCount(), run.output)
		}
	})

	t.Run("rerun cannot retarget a published release", func(t *testing.T) {
		r := newPromoRegistry(t)
		published := r.push(manifest)
		r.setTag(promoVersion, published)
		rebuilt := r.push(manifest + " ")
		requirePromotionRefused(t, runPromoScript(t, tools, promote, promoEnv(r, rebuilt)))
		if r.tag(promoVersion) != published || r.putCount() != 0 {
			t.Fatalf("published tag moved: %q (puts %d)", r.tag(promoVersion), r.putCount())
		}
	})

	refusals := map[string]func(r *promoRegistry) map[string]string{
		"digest never staged": func(r *promoRegistry) map[string]string {
			return promoEnv(r, promoDigest([]byte("absent")))
		},
		"registry bytes do not match the digest": func(r *promoRegistry) map[string]string {
			digest := r.push(manifest)
			r.setFault(true, false)
			return promoEnv(r, digest)
		},
		"registry refuses the tag": func(r *promoRegistry) map[string]string {
			digest := r.push(manifest)
			r.setFault(false, true)
			return promoEnv(r, digest)
		},
		"empty digest": func(r *promoRegistry) map[string]string {
			r.push(manifest)
			return promoEnv(r, "")
		},
		"mutable reference instead of digest": func(r *promoRegistry) map[string]string {
			r.push(manifest)
			return promoEnv(r, "latest")
		},
		"version is not a v* tag": func(r *promoRegistry) map[string]string {
			env := promoEnv(r, r.push(manifest))
			env["VERSION"] = "../latest"
			return env
		},
		"bad registry credentials": func(r *promoRegistry) map[string]string {
			env := promoEnv(r, r.push(manifest))
			env["REGISTRY_PASSWORD"] = "wrong"
			return env
		},
	}
	for name, setup := range refusals {
		t.Run(name, func(t *testing.T) {
			r := newPromoRegistry(t)
			env := setup(r)
			requirePromotionRefused(t, runPromoScript(t, tools, promote, env))
			if tags := r.tagsCopy(); len(tags) != 0 {
				t.Fatalf("refused promotion left tags %v", tags)
			}
		})
	}
}

// TestForcedVerificationFailuresLeaveNoVersionTag runs the image job's sign step, the verify job's
// steps and the promote step in workflow order against the disposable registry. A failed step fails
// its job, and promote (unconditional, needs image and verify) only runs when both succeeded, as
// promotionOrderError requires.
func TestForcedVerificationFailuresLeaveNoVersionTag(t *testing.T) {
	sign, cosignVerify, attest, smoke, promote := promoScripts(t)
	tools := promoTools(t)
	manifest := `{"schemaVersion":2,"mediaType":"` + promoIndexType + `","manifests":[{"platform":"linux/amd64"}]}`
	for _, failure := range []string{"", "sign", "verify", "attest", "smoke"} {
		name := failure
		if name == "" {
			name = "none"
		}
		t.Run(name, func(t *testing.T) {
			r := newPromoRegistry(t)
			digest := r.push(manifest)
			env := promoEnv(r, digest)
			env["PROMO_FAIL"] = failure
			runJob := func(scripts ...string) bool {
				for _, script := range scripts {
					if run := runPromoScript(t, tools, script, env); run.err != nil {
						return false
					}
				}
				return true
			}
			imageOK := runJob(sign)
			verifyOK := imageOK && runJob(cosignVerify, attest, smoke)
			if imageOK && verifyOK {
				if run := runPromoScript(t, tools, promote, env); run.err != nil {
					t.Fatalf("promotion failed after a clean pipeline:\n%s", run.output)
				}
			}
			got := r.tag(promoVersion)
			switch {
			case failure == "" && got != digest:
				t.Fatalf("clean pipeline promoted %q, want %q", got, digest)
			case failure != "" && (got != "" || imageOK && verifyOK):
				t.Fatalf("forced %s failure left version tag %q (image ok %v, verify ok %v)", failure, got, imageOK, verifyOK)
			}
		})
	}
}

// TestDiscardStagingSelectsOnlyTheUnpromotedDigest runs the cleanup step with a stub gh that
// applies the step's jq filter to a package version listing.
func TestDiscardStagingSelectsOnlyTheUnpromotedDigest(t *testing.T) {
	workflow := promoWorkflow(t)
	body, _ := promoJobBody(workflow, "discard-staging")
	script, ok := promoStepRun(body, "delete the unpromoted staging digest")
	if !ok {
		t.Fatal("discard-staging has no cleanup step")
	}
	staged := promoDigest([]byte("staged"))
	hexDigest := strings.TrimPrefix(staged, "sha256:")
	listing := `[
	  {"id": 1, "name": "` + staged + `", "metadata": {"container": {"tags": []}}},
	  {"id": 2, "name": "sha256:aa", "metadata": {"container": {"tags": ["sha256-` + hexDigest + `.sig"]}}},
	  {"id": 3, "name": "sha256:bb", "metadata": {"container": {"tags": ["v1.0.0"]}}},
	  {"id": 4, "name": "sha256:cc", "metadata": {"container": {"tags": ["sha256-` + hexDigest + `.sig", "v1.0.1"]}}},
	  {"id": 5, "name": "sha256:dd", "metadata": {"container": {"tags": []}}}
	]`
	tools := t.TempDir()
	deleted := filepath.Join(t.TempDir(), "deleted")
	listingFile := filepath.Join(t.TempDir(), "listing.json")
	if err := os.WriteFile(listingFile, []byte(listing), 0o600); err != nil {
		t.Fatal(err)
	}
	gh := `#!/bin/bash
set -eu
if [ "$2" = --method ]; then echo "$4" >> "$PROMO_DELETED"; exit 0; fi
filter=""
while [ $# -gt 0 ]; do case "$1" in --jq) filter=$2; shift 2 ;; *) shift ;; esac; done
jq -r "$filter" "$PROMO_LISTING"
`
	if err := os.WriteFile(filepath.Join(tools, "gh"), []byte(gh), 0o755); err != nil {
		t.Fatal(err)
	}
	run := runPromoScript(t, tools, script, map[string]string{
		"GH_TOKEN": "t", "DIGEST": staged, "OWNER": "beamfall", "PACKAGE": promoPackage,
		"PROMO_DELETED": deleted, "PROMO_LISTING": listingFile,
	})
	if run.err != nil {
		t.Fatalf("cleanup failed:\n%s", run.output)
	}
	got, _ := os.ReadFile(deleted)
	want := "orgs/beamfall/packages/container/" + promoPackage + "/versions/1\norgs/beamfall/packages/container/" + promoPackage + "/versions/2\n"
	if string(got) != want {
		t.Fatalf("deleted versions:\n%s\nwant:\n%s", got, want)
	}
}
