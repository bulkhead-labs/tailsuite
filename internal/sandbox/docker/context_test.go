package docker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/moby/moby/client"
)

func cleanDockerEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_API_VERSION", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"} {
		t.Setenv(k, "")
	}
}

func writeTestFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeTestJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, path, string(b))
}

func testContextDigest(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

func contextMetaPath(configDir, name string) string {
	return filepath.Join(configDir, "contexts", "meta", testContextDigest(name), "meta.json")
}

func contextTLSDir(configDir, name string) string {
	return filepath.Join(configDir, "contexts", "tls", testContextDigest(name), dockerEndpointName)
}

func writeTestConfig(t *testing.T, configDir, currentContext string) {
	t.Helper()
	writeTestJSON(t, filepath.Join(configDir, "config.json"), map[string]any{"currentContext": currentContext})
}

func writeTestContext(t *testing.T, configDir, name, host string, skipTLSVerify bool) {
	t.Helper()
	writeTestJSON(t, contextMetaPath(configDir, name), map[string]any{
		"Name": name,
		"Endpoints": map[string]any{
			"docker": map[string]any{
				"Host":          host,
				"SkipTLSVerify": skipTLSVerify,
			},
		},
	})
}

func TestResolveEndpoint(t *testing.T) {
	const (
		colimaHost   = "unix:///Users/alice/.colima/default/docker.sock"
		orbstackHost = "unix:///Users/alice/.orbstack/run/docker.sock"
		tcpHost      = "tcp://192.0.2.10:2375"
	)
	cases := []struct {
		name        string
		env         map[string]string
		setup       func(t *testing.T, dir string)
		wantHost    string
		wantContext string
		wantErr     []string
	}{
		{
			name:        "no config or env uses the default socket",
			wantHost:    client.DefaultDockerHost,
			wantContext: defaultDockerContext,
		},
		{
			name: "an empty config file still uses the default socket",
			setup: func(t *testing.T, dir string) {
				writeTestFile(t, filepath.Join(dir, "config.json"), " \n")
			},
			wantHost:    client.DefaultDockerHost,
			wantContext: defaultDockerContext,
		},
		{
			name: "currentContext picks a named context",
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "colima")
				writeTestContext(t, dir, "colima", colimaHost, false)
			},
			wantHost:    colimaHost,
			wantContext: "colima",
		},
		{
			name: "a tcp context without TLS connects to its host",
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "remote")
				writeTestContext(t, dir, "remote", tcpHost, false)
			},
			wantHost:    tcpHost,
			wantContext: "remote",
		},
		{
			name: "currentContext default uses the default socket",
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, defaultDockerContext)
				writeTestContext(t, dir, "colima", colimaHost, false)
			},
			wantHost:    client.DefaultDockerHost,
			wantContext: defaultDockerContext,
		},
		{
			name: "DOCKER_CONTEXT overrides currentContext",
			env:  map[string]string{"DOCKER_CONTEXT": "orbstack"},
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "colima")
				writeTestContext(t, dir, "colima", colimaHost, false)
				writeTestContext(t, dir, "orbstack", orbstackHost, false)
			},
			wantHost:    orbstackHost,
			wantContext: "orbstack",
		},
		{
			name: "DOCKER_CONTEXT default overrides currentContext",
			env:  map[string]string{"DOCKER_CONTEXT": defaultDockerContext},
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "colima")
				writeTestContext(t, dir, "colima", colimaHost, false)
			},
			wantHost:    client.DefaultDockerHost,
			wantContext: defaultDockerContext,
		},
		{
			name: "DOCKER_HOST overrides DOCKER_CONTEXT and currentContext",
			env: map[string]string{
				"DOCKER_HOST":    "unix:///tmp/tailsuite-issue49.sock",
				"DOCKER_CONTEXT": "colima",
			},
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "orbstack")
				writeTestContext(t, dir, "colima", colimaHost, false)
				writeTestContext(t, dir, "orbstack", orbstackHost, false)
			},
			wantHost:    "unix:///tmp/tailsuite-issue49.sock",
			wantContext: defaultDockerContext,
		},
		{
			name: "lowercase context metadata is read",
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "lower")
				writeTestFile(t, contextMetaPath(dir, "lower"),
					`{"name":"lower","endpoints":{"docker":{"host":"unix:///tmp/tailsuite-lower.sock","skipTLSVerify":false}}}`)
			},
			wantHost:    "unix:///tmp/tailsuite-lower.sock",
			wantContext: "lower",
		},
		{
			name: "malformed config is a clear error",
			setup: func(t *testing.T, dir string) {
				writeTestFile(t, filepath.Join(dir, "config.json"), "{not json")
			},
			wantErr: []string{"parsing Docker config", "config.json"},
		},
		{
			name: "missing context names the context",
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "absent")
			},
			wantErr: []string{`"absent"`, "not found"},
		},
		{
			name: "malformed context metadata names the context",
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "colima")
				writeTestFile(t, contextMetaPath(dir, "colima"), "{not json")
			},
			wantErr: []string{`"colima"`, "parsing Docker context"},
		},
		{
			name: "context without a docker endpoint names the context",
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "colima")
				writeTestJSON(t, contextMetaPath(dir, "colima"), map[string]any{"Name": "colima", "Endpoints": map[string]any{}})
			},
			wantErr: []string{`"colima"`, "no docker endpoint"},
		},
		{
			name: "context with an empty host names the context",
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "colima")
				writeTestContext(t, dir, "colima", "", false)
			},
			wantErr: []string{`"colima"`, "empty"},
		},
		{
			name: "ssh context names the context",
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "remote")
				writeTestContext(t, dir, "remote", "ssh://alice@example.test", false)
			},
			wantErr: []string{`"remote"`, "ssh://"},
		},
		{
			name:    "ssh DOCKER_HOST names the host and context",
			env:     map[string]string{"DOCKER_HOST": "ssh://alice@example.test"},
			wantErr: []string{"DOCKER_HOST", "ssh://alice@example.test", defaultDockerContext},
		},
		{
			name: "context with SkipTLSVerify names the context",
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "remote")
				writeTestContext(t, dir, "remote", tcpHost, true)
			},
			wantErr: []string{`"remote"`, "TLS", "SkipTLSVerify"},
		},
		{
			name: "context with TLS files names the context",
			setup: func(t *testing.T, dir string) {
				writeTestConfig(t, dir, "remote")
				writeTestContext(t, dir, "remote", tcpHost, false)
				writeTestFile(t, filepath.Join(contextTLSDir(dir, "remote"), "ca.pem"), "synthetic ca")
			},
			wantErr: []string{`"remote"`, "TLS material"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.setup != nil {
				tc.setup(t, dir)
			}
			getenv := func(k string) string { return tc.env[k] }
			got, err := resolveEndpointFrom(getenv, dir)
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("resolveEndpointFrom = %+v, want error containing %q", got, tc.wantErr)
				}
				for _, want := range tc.wantErr {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q does not contain %q", err, want)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.host != tc.wantHost || got.context != tc.wantContext {
				t.Errorf("resolveEndpointFrom = {host: %q, context: %q}, want {host: %q, context: %q}",
					got.host, got.context, tc.wantHost, tc.wantContext)
			}
		})
	}
}

func TestContextDigestGolden(t *testing.T) {
	// Docker CLI layout: `docker context create demo --docker host=...`
	// stores the context under this bare hex SHA-256 of "demo".
	const demoDigest = "2a97516c354b68848cdbd8f54a226a0a55b21ed138e207ad6c5cbb9c00aa5aea"
	if got := contextDigest("demo"); got != demoDigest {
		t.Fatalf("contextDigest(%q) = %q, want %q", "demo", got, demoDigest)
	}

	dir := t.TempDir()
	meta := filepath.Join(dir, "contexts", "meta", demoDigest, "meta.json")
	writeTestJSON(t, meta, map[string]any{
		"Name": "demo",
		"Endpoints": map[string]any{
			"docker": map[string]any{"Host": "unix:///tmp/demo.sock", "SkipTLSVerify": false},
		},
	})
	got, err := resolveEndpointFrom(func(k string) string {
		if k == "DOCKER_CONTEXT" {
			return "demo"
		}
		return ""
	}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.host != "unix:///tmp/demo.sock" || got.context != "demo" {
		t.Errorf("resolveEndpointFrom = %+v", got)
	}

	tlsDir := filepath.Join(dir, "contexts", "tls", demoDigest, "docker")
	writeTestFile(t, filepath.Join(tlsDir, "ca.pem"), "synthetic ca")
	_, err = resolveEndpointFrom(func(k string) string {
		if k == "DOCKER_CONTEXT" {
			return "demo"
		}
		return ""
	}, dir)
	if err == nil || !strings.Contains(err.Error(), "TLS material") {
		t.Fatalf("resolveEndpointFrom with literal TLS path = %v, want TLS material error", err)
	}
}

func TestDockerHostKeepsTLSEnv(t *testing.T) {
	cleanDockerEnv(t)
	t.Setenv("DOCKER_HOST", "tcp://192.0.2.10:2376")
	t.Setenv("DOCKER_TLS_VERIFY", "1")
	t.Setenv("DOCKER_CERT_PATH", filepath.Join(t.TempDir(), "missing-certs"))
	_, _, err := connect(context.Background())
	if err == nil {
		t.Fatal("connect succeeded with missing DOCKER_CERT_PATH")
	}
	for _, want := range []string{"connecting to the Docker Engine", "tcp://192.0.2.10:2376", "DOCKER_CERT_PATH"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestDockerConfigDir(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", "/tmp/synthetic-docker-config")
	if got := dockerConfigDir(); got != "/tmp/synthetic-docker-config" {
		t.Errorf("DOCKER_CONFIG dir = %q", got)
	}
	t.Setenv("DOCKER_CONFIG", "")
	t.Setenv("HOME", "/tmp/synthetic-home")
	if runtime.GOOS != "windows" {
		if got, want := dockerConfigDir(), filepath.Join("/tmp/synthetic-home", ".docker"); got != want {
			t.Errorf("default dir = %q, want %q", got, want)
		}
	}
}

func TestConnectErrorNamesHostAndContext(t *testing.T) {
	// A Unix socket path is limited to ~104 bytes; t.TempDir() includes the
	// test name and can exceed that on a long TMPDIR (as on CI).
	shortTempDir := func(t *testing.T) string {
		t.Helper()
		dir, err := os.MkdirTemp("", "dc")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return dir
	}
	t.Run("named context", func(t *testing.T) {
		cleanDockerEnv(t)
		dir := shortTempDir(t)
		t.Setenv("DOCKER_CONFIG", dir)
		host := "unix://" + filepath.Join(dir, "missing.sock")
		writeTestConfig(t, dir, "colima")
		writeTestContext(t, dir, "colima", host, false)

		_, _, err := connect(context.Background())
		if err == nil {
			t.Fatal("connect succeeded with no Docker Engine")
		}
		for _, want := range []string{host, `"colima"`, "can't reach the Docker Engine"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not contain %q", err, want)
			}
		}
	})

	t.Run("default context", func(t *testing.T) {
		cleanDockerEnv(t)
		dir := shortTempDir(t)
		t.Setenv("DOCKER_CONFIG", dir)
		host := "unix://" + filepath.Join(dir, "missing.sock")
		t.Setenv("DOCKER_HOST", host)

		_, _, err := connect(context.Background())
		if err == nil {
			t.Fatal("connect succeeded with no Docker Engine")
		}
		for _, want := range []string{host, `"default"`, "can't reach the Docker Engine"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not contain %q", err, want)
			}
		}
	})
}
