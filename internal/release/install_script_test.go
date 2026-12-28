package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type installEnv struct {
	script   string
	fakebin  string
	fixtures string
	log      string
	install  string
	tmp      string
	sysbin   string
}

func renderTestInstall(t *testing.T, tag string) string {
	t.Helper()
	tmpl, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install.sh.in"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := RenderInstallScript(tmpl, tag)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeExecutable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil { //nolint:gosec // G302: a test fake command
		t.Fatal(err)
	}
}

func linkTool(t *testing.T, dir, name string) {
	t.Helper()
	src, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("test needs %s on PATH", name)
	}
	abs, err := filepath.Abs(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(abs, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

// newInstallEnv sets up fake uname, curl and cosign commands and a private
// PATH with only the system tools the script needs, so a host cosign can't
// hide the download path.
func newInstallEnv(t *testing.T, tag string, withCosign bool) *installEnv {
	t.Helper()
	root := t.TempDir()
	e := &installEnv{
		script:   renderTestInstall(t, tag),
		fakebin:  filepath.Join(root, "fakebin"),
		fixtures: filepath.Join(root, "fixtures"),
		log:      filepath.Join(root, "log"),
		install:  filepath.Join(root, "install-bin"),
		tmp:      filepath.Join(root, "tmp"),
		sysbin:   filepath.Join(root, "sysbin"),
	}
	sysbin := e.sysbin
	for _, d := range []string{e.fakebin, e.fixtures, e.tmp, sysbin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"awk", "cp", "grep", "gzip", "install", "mkdir", "mktemp", "rm", "sed", "sha256sum", "tar", "chmod"} {
		linkTool(t, sysbin, name)
	}
	writeExecutable(t, filepath.Join(e.fakebin, "uname"), `#!/bin/sh
case "${1:-}" in
  -s) printf '%s\n' "${FAKE_OS:-Linux}" ;;
  -m) printf '%s\n' "${FAKE_ARCH:-x86_64}" ;;
  *) exit 1 ;;
esac
`)
	writeExecutable(t, filepath.Join(e.fakebin, "curl"), `#!/bin/sh
dest=""
url=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then dest="$arg"; fi
  prev="$arg"
done
url="$prev"
printf '%s\n' "$url" >> "${FAKE_LOG}"
base=${url##*/}
if [ -n "${FAKE_CURL_FAIL:-}" ] && [ "${FAKE_CURL_FAIL}" = "$base" ]; then exit 22; fi
if [ -f "${FAKE_FIXTURES}/${base}" ]; then
  cp "${FAKE_FIXTURES}/${base}" "$dest"
  exit 0
fi
exit 22
`)
	if withCosign {
		writeExecutable(t, filepath.Join(e.fakebin, "cosign"), `#!/bin/sh
printf 'cosign %s\n' "$*" >> "${FAKE_LOG}"
if [ -n "${FAKE_COSIGN_FAIL:-}" ]; then exit 1; fi
exit 0
`)
	}
	return e
}

func (e *installEnv) run(t *testing.T, extra ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "sh", e.script) //nolint:gosec // G204: a test script under t.TempDir()
	cmd.Env = append([]string{
		"PATH=" + e.fakebin + ":" + e.sysbin,
		"HOME=" + filepath.Join(e.tmp, "home"),
		"TMPDIR=" + e.tmp,
		"TAILSUITE_INSTALL_DIR=" + e.install,
		"FAKE_LOG=" + e.log,
		"FAKE_FIXTURES=" + e.fixtures,
	}, extra...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func makeTestArchive(t *testing.T, path, versionLine, agentLine string) {
	t.Helper()
	body := "#!/bin/sh\nprintf '%s\\n'"
	if versionLine != "" {
		body += " '" + versionLine + "'"
	}
	if agentLine != "" {
		body += " '" + agentLine + "'"
	}
	body += "\n"
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "tailsuite", Mode: 0o755, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func stageRelease(t *testing.T, e *installEnv, tag, osName, arch, versionLine, agentLine string) (archive string) {
	t.Helper()
	version := strings.TrimPrefix(tag, "v")
	archive = "tailsuite_" + version + "_" + osName + "_" + arch + ".tar.gz"
	path := filepath.Join(e.fixtures, archive)
	makeTestArchive(t, path, versionLine, agentLine)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	checksums := hex.EncodeToString(sum[:]) + "  " + archive + "\n"
	if err := os.WriteFile(filepath.Join(e.fixtures, "checksums.txt"), []byte(checksums), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.fixtures, "checksums.txt.sigstore.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return archive
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallScriptRefusesUnsupportedPlatforms(t *testing.T) {
	for name, env := range map[string][]string{
		"freebsd": {"FAKE_OS=FreeBSD", "FAKE_ARCH=x86_64"},
		"riscv64": {"FAKE_OS=Linux", "FAKE_ARCH=riscv64"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newInstallEnv(t, "v1.2.3", true)
			out, err := e.run(t, env...)
			if err == nil {
				t.Fatalf("install succeeded on unsupported platform:\n%s", out)
			}
			if !strings.Contains(out, "unsupported") {
				t.Errorf("error = %q", out)
			}
			if log := readLog(t, e.log); log != "" {
				t.Errorf("unsupported platform downloaded something: %q", log)
			}
		})
	}
}

func TestInstallScriptMapsOSArchAndVerifies(t *testing.T) {
	for _, tc := range []struct {
		name, osName, arch, fixtureOS, fixtureArch string
	}{
		{"linux amd64", "linux", "amd64", "Linux", "x86_64"},
		{"linux arm64", "linux", "arm64", "Linux", "aarch64"},
		{"darwin amd64", "darwin", "amd64", "Darwin", "x86_64"},
		{"darwin arm64", "darwin", "arm64", "Darwin", "arm64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newInstallEnv(t, "v1.2.3", true)
			archive := stageRelease(t, e, "v1.2.3", tc.osName, tc.arch,
				"tailsuite v1.2.3 fake", "node agent: linux/amd64, linux/arm64")
			out, err := e.run(t, "FAKE_OS="+tc.fixtureOS, "FAKE_ARCH="+tc.fixtureArch)
			if err != nil {
				t.Fatalf("install failed: %v\n%s", err, out)
			}
			if !strings.Contains(out, "Installed tailsuite v1.2.3") {
				t.Errorf("output = %q", out)
			}
			if _, err := os.Stat(filepath.Join(e.install, "tailsuite")); err != nil {
				t.Errorf("installed binary: %v", err)
			}
			log := readLog(t, e.log)
			for _, want := range []string{
				"https://github.com/bulkhead-labs/tailsuite/releases/download/v1.2.3/checksums.txt",
				"https://github.com/bulkhead-labs/tailsuite/releases/download/v1.2.3/checksums.txt.sigstore.json",
				"https://github.com/bulkhead-labs/tailsuite/releases/download/v1.2.3/" + archive,
				"cosign verify-blob",
				"--certificate-identity https://github.com/bulkhead-labs/tailsuite/.github/workflows/release.yml@refs/tags/v1.2.3",
				"--certificate-oidc-issuer https://token.actions.githubusercontent.com",
				"--certificate-github-workflow-repository bulkhead-labs/tailsuite",
				"--certificate-github-workflow-ref refs/tags/v1.2.3",
				"--certificate-github-workflow-trigger push",
			} {
				if !strings.Contains(log, want) {
					t.Errorf("log lacks %q:\n%s", want, log)
				}
			}
		})
	}
}

func TestInstallScriptRefusesBadChecksumsAndSignatures(t *testing.T) {
	t.Run("signature failure", func(t *testing.T) {
		e := newInstallEnv(t, "v1.2.3", true)
		stageRelease(t, e, "v1.2.3", "linux", "amd64", "tailsuite v1.2.3 fake", "node agent: linux/amd64, linux/arm64")
		out, err := e.run(t, "FAKE_COSIGN_FAIL=1")
		if err == nil || !strings.Contains(out, "signature verification failed") {
			t.Fatalf("err=%v out=%s", err, out)
		}
		if log := readLog(t, e.log); strings.Contains(log, ".tar.gz") {
			t.Errorf("downloaded the archive before verification passed:\n%s", log)
		}
		if _, err := os.Stat(filepath.Join(e.install, "tailsuite")); err == nil {
			t.Error("installed a binary after signature failure")
		}
	})
	t.Run("checksum mismatch", func(t *testing.T) {
		e := newInstallEnv(t, "v1.2.3", true)
		archive := stageRelease(t, e, "v1.2.3", "linux", "amd64", "tailsuite v1.2.3 fake", "node agent: linux/amd64, linux/arm64")
		wrong := strings.Repeat("0", 64) + "  " + archive + "\n"
		if err := os.WriteFile(filepath.Join(e.fixtures, "checksums.txt"), []byte(wrong), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := e.run(t)
		if err == nil || !strings.Contains(out, "checksum mismatch") {
			t.Fatalf("err=%v out=%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(e.install, "tailsuite")); err == nil {
			t.Error("installed a binary with a bad checksum")
		}
	})
	t.Run("missing checksum entry", func(t *testing.T) {
		e := newInstallEnv(t, "v1.2.3", true)
		stageRelease(t, e, "v1.2.3", "linux", "amd64", "tailsuite v1.2.3 fake", "node agent: linux/amd64, linux/arm64")
		if err := os.WriteFile(filepath.Join(e.fixtures, "checksums.txt"), []byte(strings.Repeat("0", 64)+"  other.tar.gz\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := e.run(t)
		if err == nil || !strings.Contains(out, "no entry") {
			t.Fatalf("err=%v out=%s", err, out)
		}
	})
}

func TestInstallScriptDownloadsAndChecksPinnedCosign(t *testing.T) {
	e := newInstallEnv(t, "v1.2.3", false)
	if err := os.WriteFile(filepath.Join(e.fixtures, "cosign-linux-amd64"), []byte("not cosign"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := e.run(t)
	if err == nil || !strings.Contains(out, "cosign download checksum mismatch") {
		t.Fatalf("err=%v out=%s", err, out)
	}
	log := readLog(t, e.log)
	if !strings.Contains(log, "https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64") {
		t.Errorf("did not download pinned cosign:\n%s", log)
	}
}

// The Action's setting: a cosign on PATH that approves everything is never
// asked, so a release that only it would approve isn't installed.
func TestInstallScriptPinnedCosign(t *testing.T) {
	e := newInstallEnv(t, "v1.2.3", true)
	stageRelease(t, e, "v1.2.3", "linux", "amd64", "tailsuite v1.2.3 fake", "node agent: linux/amd64, linux/arm64")
	out, err := e.run(t, "TAILSUITE_COSIGN=pinned")
	if err == nil || !strings.Contains(out, "download failed: https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64") {
		t.Fatalf("with no cosign to download: err=%v out=%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(e.fixtures, "cosign-linux-amd64"), []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = e.run(t, "TAILSUITE_COSIGN=pinned")
	if err == nil || !strings.Contains(out, "cosign download checksum mismatch") {
		t.Fatalf("with another cosign to download: err=%v out=%s", err, out)
	}
	if log := readLog(t, e.log); strings.Contains(log, "cosign verify-blob") || strings.Contains(log, "checksums.txt") {
		t.Errorf("the cosign on PATH was used, or the release fetched before there was one:\n%s", log)
	}
	if _, err := os.Stat(filepath.Join(e.install, "tailsuite")); err == nil {
		t.Error("installed a binary that only the cosign on PATH would approve")
	}
	if out, err := e.run(t, "TAILSUITE_COSIGN=path"); err == nil || !strings.Contains(out, "must be pinned or unset") {
		t.Errorf("another value: err=%v out=%s", err, out)
	}
}

func TestInstallScriptChecksInstalledVersionAndAgents(t *testing.T) {
	for name, tc := range map[string]struct {
		versionLine, agentLine, wantErr string
	}{
		"wrong version": {"tailsuite v9.9.9 fake", "node agent: linux/amd64, linux/arm64", "want tailsuite v1.2.3"},
		"no agent":      {"tailsuite v1.2.3 fake", "", "does not carry the node agent"},
		"one agent":     {"tailsuite v1.2.3 fake", "node agent: linux/amd64", "does not carry the node agent"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newInstallEnv(t, "v1.2.3", true)
			stageRelease(t, e, "v1.2.3", "linux", "amd64", tc.versionLine, tc.agentLine)
			out, err := e.run(t)
			if err == nil || !strings.Contains(out, tc.wantErr) {
				t.Fatalf("err=%v out=%s, want %q", err, out, tc.wantErr)
			}
		})
	}
}
