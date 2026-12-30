package release

import (
	"cmp"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestShippedTofuScript(t *testing.T) {
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "shipped-tofu.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "internal", "tofu", "shipped", "current")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"tailsuite.tf": "module", ".terraform.lock.hcl": "lock"} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runScript := func(args ...string) (string, error) {
		cmd := exec.CommandContext(context.Background(), "sh", append([]string{script}, args...)...) //nolint:gosec // G204: the repository's own test script
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// A snapshot adds none: it embeds current/ and what is committed.
	if out, err := runScript("true", "v1.2.3"); err != nil {
		t.Fatalf("snapshot hook failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "internal", "tofu", "shipped", "v1.2.3")); err == nil {
		t.Error("snapshot hook copied shipped/v1.2.3")
	}

	// A release tag copies both files.
	if out, err := runScript("false", "v1.2.3"); err != nil {
		t.Fatalf("release hook failed: %v\n%s", err, out)
	}
	dst := filepath.Join(dir, "internal", "tofu", "shipped", "v1.2.3")
	for name, want := range map[string]string{"tailsuite.tf": "module", ".terraform.lock.hcl": "lock"} {
		got, err := os.ReadFile(filepath.Join(dst, name))
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}

	// Bad or unsafe tags are refused and write nothing.
	for _, tag := range []string{"1.2.3", "v1.2.3/../../x", "v1.2.3;rm"} {
		if out, err := runScript("false", tag); err == nil {
			t.Errorf("tag %q was accepted: %s", tag, out)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "internal", "tofu", "shipped", "1.2.3")); err == nil {
		t.Error("a bad tag wrote shipped/1.2.3")
	}
}

func TestPushFormulaHandlesExistingFileAndErrors(t *testing.T) {
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "push-formula.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		tag     string
		branch  string
		mode    string
		wantErr bool
		wantSHA string
		wantPut bool
	}{
		{name: "missing file is created without sha", tag: "v1.2.3", branch: "main", mode: "missing", wantPut: true},
		{name: "existing file sends its sha", tag: "v1.2.3", branch: "main", mode: "existing", wantPut: true, wantSHA: "0123456789abcdef0123456789abcdef01234567"},
		{name: "branch with slash is sent safely", tag: "v1.2.3", branch: "release/v1", mode: "existing", wantPut: true, wantSHA: "0123456789abcdef0123456789abcdef01234567"},
		{name: "403 fails without PUT", tag: "v1.2.3", branch: "main", mode: "forbidden", wantErr: true},
		{name: "500 fails without PUT", tag: "v1.2.3", branch: "main", mode: "server", wantErr: true},
		{name: "malformed sha fails without PUT", tag: "v1.2.3", branch: "main", mode: "badsha", wantErr: true},
		{name: "invalid tag fails without PUT", tag: "1.2.3", branch: "main", mode: "missing", wantErr: true},
		{name: "unsafe branch fails without PUT", tag: "v1.2.3", branch: `main"x`, mode: "missing", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			fakebin := filepath.Join(root, "fakebin")
			if err := os.MkdirAll(fakebin, 0o700); err != nil {
				t.Fatal(err)
			}
			logPath := filepath.Join(root, "gh.log")
			if err := os.WriteFile(logPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			putBody := filepath.Join(root, "put.json")
			formula := filepath.Join(root, "tailsuite.rb")
			if err := os.WriteFile(formula, []byte("class Tailsuite < Formula\nend\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			// Plain CI builds do not have jq; push-formula must not call it.
			writeExecutable(t, filepath.Join(fakebin, "jq"), "#!/bin/sh\necho 'jq must not be called' >&2\nexit 1\n")
			writeExecutable(t, filepath.Join(fakebin, "gh"), `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_GH_LOG"
method=GET
url=
prev=
for arg in "$@"; do
  if [ "$prev" = "--method" ]; then method="$arg"; fi
  case "$arg" in
    repos/*) url="$arg" ;;
  esac
  prev="$arg"
done
case "$url" in
  repos/bulkhead-labs/homebrew-tap-tailsuite)
    printf '%s\n' "$FAKE_BRANCH"
    exit 0
    ;;
  repos/bulkhead-labs/homebrew-tap-tailsuite/contents/*)
    if [ "$method" = "PUT" ]; then
      cat > "$FAKE_GH_PUT_BODY"
      printf '{}\n'
      exit 0
    fi
    case "${FAKE_CONTENTS_MODE:-missing}" in
      missing)
        printf '%s' '{"message":"Not Found","documentation_url":"https://docs.github.com/rest/repos/contents#get-repository-content","status":"404"}'
        printf 'gh: Not Found (HTTP 404)\n' >&2
        exit 1
        ;;
      existing)
        printf '%s' '0123456789abcdef0123456789abcdef01234567'
        exit 0
        ;;
      badsha)
        printf '%s' 'not-a-sha'
        exit 0
        ;;
      forbidden)
        printf '%s' '{"message":"Resource not accessible by integration","status":"403"}'
        printf 'gh: Resource not accessible by integration (HTTP 403)\n' >&2
        exit 1
        ;;
      server)
        printf '%s' '{"message":"Internal Server Error","status":"500"}'
        printf 'gh: Internal Server Error (HTTP 500)\n' >&2
        exit 1
        ;;
      *)
        printf 'unexpected mode\n' >&2
        exit 1
        ;;
    esac
    ;;
esac
printf 'unexpected gh call: %s\n' "$*" >&2
exit 1
`)
			cmd := exec.CommandContext(context.Background(), "sh", script, formula, tc.tag) //nolint:gosec // the repository's own test script
			cmd.Env = []string{
				"PATH=" + fakebin + ":" + os.Getenv("PATH"),
				"TMPDIR=" + root,
				"HOMEBREW_TAP_TOKEN=test-token",
				"FAKE_GH_LOG=" + logPath,
				"FAKE_GH_PUT_BODY=" + putBody,
				"FAKE_CONTENTS_MODE=" + tc.mode,
				"FAKE_BRANCH=" + tc.branch,
			}
			out, runErr := cmd.CombinedOutput()
			if tc.wantErr {
				if runErr == nil {
					t.Fatalf("script succeeded, want error:\n%s", out)
				}
			} else if runErr != nil {
				t.Fatalf("script failed: %v\n%s", runErr, out)
			}
			logBytes, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			logText := string(logBytes)
			putCalled := strings.Contains(logText, "--method PUT")
			if putCalled != tc.wantPut {
				t.Errorf("PUT called = %v, want %v\ngh log:\n%s", putCalled, tc.wantPut, logText)
			}
			if !tc.wantPut {
				return
			}
			bodyBytes, err := os.ReadFile(putBody)
			if err != nil {
				t.Fatal(err)
			}
			var body map[string]any
			if err := json.Unmarshal(bodyBytes, &body); err != nil {
				t.Fatalf("PUT body is not JSON: %v\n%s", err, bodyBytes)
			}
			gotSHA, hasSHA := body["sha"]
			if tc.wantSHA == "" {
				if hasSHA {
					t.Errorf("PUT body has sha = %v, want none: %s", gotSHA, bodyBytes)
				}
			} else if !hasSHA || gotSHA != tc.wantSHA {
				t.Errorf("PUT body sha = %v (present %v), want %q: %s", gotSHA, hasSHA, tc.wantSHA, bodyBytes)
			}
		})
	}
}

// The preflight runs before anything is published: the tap's token opens the
// tap alone, and the Action at this commit installs this release.
func TestReleasePreflight(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "scripts", "release-preflight.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const sha = "0123456789abcdef0123456789abcdef01234567"
	const tap = "bulkhead-labs/homebrew-tap-tailsuite"
	for _, tc := range []struct {
		name            string
		repos           string
		failAPI         bool
		token           string
		wantErr         bool
		wantInstallCall bool
		// action is what action/version says, when it isn't the tag.
		action  string
		wantOut string
	}{
		{name: "an Action for another release fails", repos: tap, token: "tap-token", action: "v1.2.2", wantErr: true, wantOut: "action/version says v1.2.2, not v1.2.3"},
		{name: "an Action for no release fails", repos: tap, token: "tap-token", action: "latest", wantErr: true, wantOut: "action/version says latest"},
		{name: "exactly the tap repo passes", repos: tap, token: "tap-token", wantInstallCall: true},
		{name: "an extra repo fails", repos: tap + "\nbulkhead-labs/other", token: "tap-token", wantErr: true, wantInstallCall: true},
		{name: "another repo fails", repos: "bulkhead-labs/other", token: "tap-token", wantErr: true, wantInstallCall: true},
		{name: "installation API error fails", repos: tap, failAPI: true, token: "tap-token", wantErr: true, wantInstallCall: true},
		{name: "missing minted token fails", repos: tap, token: "", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			fakebin := filepath.Join(root, "fakebin")
			script := filepath.Join(root, "scripts", "release-preflight.sh")
			action := cmp.Or(tc.action, "v1.2.3")
			for _, dir := range []string{fakebin, filepath.Dir(script), filepath.Join(root, "action")} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for name, content := range map[string]string{script: string(source), filepath.Join(root, "action", "version"): action + "\n"} {
				if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			logPath := filepath.Join(root, "gh.log")
			writeExecutable(t, filepath.Join(fakebin, "gh"), `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_GH_LOG"
for arg in "$@"; do
  case "$arg" in
    repos/bulkhead-labs/tailsuite/releases*)
      exit 0
      ;;
    installation/repositories)
      if [ "${FAKE_INSTALL_FAIL:-}" = "1" ]; then
        printf 'gh: Server Error (HTTP 500)\n' >&2
        exit 1
      fi
      printf '%s' "$FAKE_INSTALL_REPOS"
      exit 0
      ;;
  esac
done
printf 'unexpected gh call: %s\n' "$*" >&2
exit 1
`)
			writeExecutable(t, filepath.Join(fakebin, "git"), `#!/bin/sh
if [ "$1" = "rev-parse" ]; then
  printf '%s\n' "$FAKE_SHA"
  exit 0
fi
exit 1
`)
			writeExecutable(t, filepath.Join(fakebin, "docker"), `#!/bin/sh
if [ "$1" = "login" ]; then
  cat >/dev/null
  exit 0
fi
if [ "$1" = "buildx" ] && [ "$2" = "version" ]; then
  exit 0
fi
if [ "$1" = "buildx" ] && [ "$2" = "imagetools" ]; then
  exit 1
fi
exit 1
`)
			writeExecutable(t, filepath.Join(fakebin, "goreleaser"), "#!/bin/sh\nexit 0\n")
			cmd := exec.CommandContext(context.Background(), "sh", script) //nolint:gosec // the repository's own test script
			env := []string{
				"PATH=" + fakebin + ":" + os.Getenv("PATH"),
				"TMPDIR=" + root,
				"GITHUB_REF_NAME=v1.2.3",
				"GITHUB_REF=refs/tags/v1.2.3",
				"GITHUB_REPOSITORY=bulkhead-labs/tailsuite",
				"GITHUB_SHA=" + sha,
				"GITHUB_RUN_ID=1",
				"GITHUB_ACTOR=maintainer",
				"GITHUB_TOKEN=job-token",
				"GHCR_TOKEN=ghcr-token",
				"FAKE_SHA=" + sha,
				"FAKE_GH_LOG=" + logPath,
				"FAKE_INSTALL_REPOS=" + tc.repos,
			}
			if tc.failAPI {
				env = append(env, "FAKE_INSTALL_FAIL=1")
			}
			if tc.token != "" {
				env = append(env, "HOMEBREW_TAP_TOKEN="+tc.token)
			}
			cmd.Env = env
			out, runErr := cmd.CombinedOutput()
			if tc.wantErr {
				if runErr == nil {
					t.Fatalf("preflight passed, want error:\n%s", out)
				}
			} else if runErr != nil {
				t.Fatalf("preflight failed: %v\n%s", runErr, out)
			}
			if !strings.Contains(string(out), tc.wantOut) {
				t.Errorf("preflight said %q, want %q", out, tc.wantOut)
			}
			if tc.wantInstallCall {
				logBytes, err := os.ReadFile(logPath)
				if err != nil {
					t.Fatal(err)
				}
				checked := false
				for _, line := range strings.Split(string(logBytes), "\n") {
					if !strings.Contains(line, "installation/repositories") {
						continue
					}
					checked = true
					fields := strings.Fields(line)
					for _, want := range []string{"--paginate", "--jq"} {
						found := false
						for _, field := range fields {
							if field == want {
								found = true
								break
							}
						}
						if !found {
							t.Errorf("installation/repositories call lacks %s: %s", want, line)
						}
					}
				}
				if !checked {
					t.Errorf("no installation/repositories call logged:\n%s", logBytes)
				}
			}
		})
	}
}
