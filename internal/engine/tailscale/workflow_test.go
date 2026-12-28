package tailscale

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestTailscaleWorkflowRequiresCredentials proves the guard added for #126:
// every job in .github/workflows/tailscale.yml fails before running the
// journey, TestBareGrantsCompiledFilter or TestPortForms when either OAuth
// credential is missing, instead of letting the test skip and report a green
// job (0001).
// It also runs the guard script with synthetic values to check that errors
// name only the variables and never print credential values.
func TestTailscaleWorkflowRequiresCredentials(t *testing.T) {
	path := filepath.Join("..", "..", "..", ".github", "workflows", "tailscale.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				ID   string            `yaml:"id"`
				Name string            `yaml:"name"`
				If   string            `yaml:"if"`
				Run  string            `yaml:"run"`
				Env  map[string]string `yaml:"env"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}

	const (
		idName     = "TAILSCALE_OAUTH_CLIENT_ID"
		secretName = "TAILSCALE_OAUTH_CLIENT_SECRET" //nolint:gosec // G101: an environment variable name, not a credential
	)
	wantSecret := map[string]string{
		idName:     "${{ secrets." + idName + " }}",
		secretName: "${{ secrets." + secretName + " }}",
	}
	jobs := []struct {
		name         string
		requiredRuns []string
	}{
		{name: "nightly-journey", requiredRuns: []string{"scripts/journey.sh"}},
		{name: "nightly-bare-grants", requiredRuns: []string{"TestBareGrantsCompiledFilter", "-run TestPortForms -v -timeout 20m"}},
		{name: "branch-run", requiredRuns: []string{"scripts/journey.sh", "TestBareGrantsCompiledFilter", "-command go test -count=1 -tags tailscale ./internal/engine/tailscale -v -timeout 20m"}},
	}

	for _, jobCase := range jobs {
		t.Run(jobCase.name, func(t *testing.T) {
			job, ok := wf.Jobs[jobCase.name]
			if !ok {
				t.Fatalf("workflow has no %s job", jobCase.name)
			}
			guardIndex := -1
			var guardRun string
			for i, step := range job.Steps {
				if step.Env[idName] == wantSecret[idName] && step.Env[secretName] == wantSecret[secretName] &&
					strings.Contains(step.Run, idName) && strings.Contains(step.Run, secretName) {
					if guardIndex != -1 {
						t.Fatalf("more than one credential guard in %s", jobCase.name)
					}
					guardIndex = i
					guardRun = step.Run
					if step.If != "" {
						t.Errorf("credential guard in %s has if: %q; it must run unconditionally", jobCase.name, step.If)
					}
				}
			}
			if guardIndex == -1 {
				t.Fatalf("%s has no credential guard step mapping both secrets", jobCase.name)
			}
			if !strings.Contains(guardRun, "exit 1") {
				t.Errorf("credential guard in %s never exits non-zero", jobCase.name)
			}
			// A check after another runs even when that one failed, and still
			// never without credentials.
			ran := false
			for _, step := range job.Steps[guardIndex+1:] {
				if !strings.Contains(step.Run, "go test") && !strings.Contains(step.Run, "scripts/journey.sh") {
					continue
				}
				if ran && (step.If != "${{ !cancelled() && steps.credentials.outcome == 'success' }}" || job.Steps[guardIndex].ID != "credentials") {
					t.Errorf("%s: %q has if: %q, so a failure before it would lose its answers", jobCase.name, step.Name, step.If)
				}
				ran = true
			}
			for _, want := range jobCase.requiredRuns {
				found := false
				for i, step := range job.Steps {
					if !strings.Contains(step.Run, want) {
						continue
					}
					found = true
					if i < guardIndex {
						t.Errorf("%s runs %s at step %d, before the guard at step %d", jobCase.name, want, i, guardIndex)
					}
				}
				if !found {
					t.Errorf("%s has no step running %s", jobCase.name, want)
				}
			}

			const (
				syntheticID     = "synthetic-id-not-a-secret"
				syntheticSecret = "synthetic-secret-not-a-secret"
			)
			for _, tc := range []struct {
				name       string
				env        []string
				wantErr    bool
				wantOutput []string
				denyOutput []string
			}{
				{
					name:       "both missing",
					wantErr:    true,
					wantOutput: []string{idName, secretName},
				},
				{
					name:       "id missing",
					env:        []string{secretName + "=" + syntheticSecret},
					wantErr:    true,
					wantOutput: []string{idName},
					denyOutput: []string{syntheticSecret},
				},
				{
					name:       "secret missing",
					env:        []string{idName + "=" + syntheticID},
					wantErr:    true,
					wantOutput: []string{secretName},
					denyOutput: []string{syntheticID},
				},
				{
					name:       "both empty",
					env:        []string{idName + "=", secretName + "="},
					wantErr:    true,
					wantOutput: []string{idName, secretName},
				},
				{
					name:       "both set",
					env:        []string{idName + "=" + syntheticID, secretName + "=" + syntheticSecret},
					denyOutput: []string{syntheticID, syntheticSecret},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					// Runs this repository's own workflow guard script with
					// synthetic credentials, never real ones.
					cmd := exec.CommandContext(context.Background(), "sh", "-e", "-c", guardRun) //nolint:gosec // G204: runs the repository's own guard script from the workflow
					cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, tc.env...)
					out, err := cmd.CombinedOutput()
					if tc.wantErr && err == nil {
						t.Fatalf("guard succeeded without credentials: %s", out)
					}
					if !tc.wantErr && err != nil {
						t.Fatalf("guard failed with both credentials: %v\n%s", err, out)
					}
					text := string(out)
					for _, want := range tc.wantOutput {
						if !strings.Contains(text, want) {
							t.Errorf("output %q does not name %s", text, want)
						}
					}
					for _, deny := range tc.denyOutput {
						if strings.Contains(text, deny) {
							t.Errorf("output %q leaked a credential value %q", text, deny)
						}
					}
				})
			}
		})
	}
}

// TestTailscaleBranchRunRunsEngineIntegrationSuite proves the branch-run job
// runs the full tailscale-tagged engine integration suite (#110) with the
// test organization's OAuth credentials, and that cleanup secrets are not
// passed to it (the cleanup test skips there).
func TestTailscaleBranchRunRunsEngineIntegrationSuite(t *testing.T) {
	path := filepath.Join("..", "..", "..", ".github", "workflows", "tailscale.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Run  string            `yaml:"run"`
				Env  map[string]string `yaml:"env"`
				Name string            `yaml:"name"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	job, ok := wf.Jobs["branch-run"]
	if !ok {
		t.Fatal("workflow has no branch-run job")
	}
	const wantRun = "nix develop .#default --command go test -count=1 -tags tailscale ./internal/engine/tailscale -v -timeout 20m"
	found := false
	for _, step := range job.Steps {
		if step.Run != wantRun {
			continue
		}
		found = true
		if step.Env["TAILSCALE_OAUTH_CLIENT_ID"] != "${{ secrets.TAILSCALE_OAUTH_CLIENT_ID }}" ||
			step.Env["TAILSCALE_OAUTH_CLIENT_SECRET"] != "${{ secrets.TAILSCALE_OAUTH_CLIENT_SECRET }}" {
			t.Errorf("integration step env = %v, want both TAILSCALE_OAUTH secrets", step.Env)
		}
		for name := range step.Env {
			if strings.Contains(name, "CLEANUP") {
				t.Errorf("integration step in branch-run has cleanup env %s; cleanup secrets stay in cleanup.yml", name)
			}
		}
	}
	if !found {
		t.Fatalf("branch-run has no step running %q", wantRun)
	}
}

// TestCleanupWorkflowRunsRealDeletion proves cleanup.yml guards all four
// OAuth credentials before running, deletes leaks, and then runs
// TestCleanupDeletesCreatedTailnet against the real test organization with
// both the tailnets-scope and cleanup clients (#110).
func TestCleanupWorkflowRunsRealDeletion(t *testing.T) {
	path := filepath.Join("..", "..", "..", ".github", "workflows", "cleanup.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string            `yaml:"name"`
				If   string            `yaml:"if"`
				Run  string            `yaml:"run"`
				Env  map[string]string `yaml:"env"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	job, ok := wf.Jobs["cleanup"]
	if !ok {
		t.Fatal("workflow has no cleanup job")
	}
	secretNames := []string{
		"TAILSCALE_OAUTH_CLIENT_ID",
		"TAILSCALE_OAUTH_CLIENT_SECRET",
		"TS_CLEANUP_OAUTH_CLIENT_ID",
		"TS_CLEANUP_OAUTH_CLIENT_SECRET",
	}
	guardIndex := -1
	var guardRun string
	for i, step := range job.Steps {
		if strings.Contains(step.Run, "exit 1") && step.Env["TAILSCALE_OAUTH_CLIENT_ID"] == "${{ secrets.TAILSCALE_OAUTH_CLIENT_ID }}" {
			if guardIndex != -1 {
				t.Fatal("more than one credential guard in cleanup job")
			}
			guardIndex = i
			guardRun = step.Run
			if step.If != "" {
				t.Errorf("credential guard has if: %q; it must run unconditionally", step.If)
			}
			for _, name := range secretNames {
				if step.Env[name] != "${{ secrets."+name+" }}" {
					t.Errorf("credential guard does not map %s: env = %v", name, step.Env)
				}
				if !strings.Contains(step.Run, name) {
					t.Errorf("credential guard does not check %s", name)
				}
			}
		}
	}
	if guardIndex == -1 {
		t.Fatal("cleanup job has no credential guard step")
	}
	const wantRun = "nix develop .#ci --command go test -count=1 -tags tailscale -run '^TestCleanupDeletesCreatedTailnet$' -v ./internal/engine/tailscale"
	cleanupIndex, testIndex := -1, -1
	for i, step := range job.Steps {
		if strings.Contains(step.Run, "go run ./cmd/tailsuite-cleanup") {
			cleanupIndex = i
		}
		if strings.Contains(step.Run, wantRun) {
			testIndex = i
			if i < guardIndex {
				t.Errorf("cleanup test at step %d runs before the guard at step %d", i, guardIndex)
			}
			if len(step.Env) != len(secretNames) {
				t.Errorf("cleanup test env = %v, want only the two OAuth client pairs", step.Env)
			}
			for _, name := range secretNames {
				if step.Env[name] != "${{ secrets."+name+" }}" {
					t.Errorf("cleanup test does not map %s: env = %v", name, step.Env)
				}
			}
			for name := range step.Env {
				if strings.Contains(name, "PROTECTED") {
					t.Errorf("cleanup test has protected-tailnet env %s; the test protects all existing tailnets itself", name)
				}
			}
		}
	}
	if testIndex == -1 {
		t.Fatalf("cleanup job has no step running %q", wantRun)
	}
	if cleanupIndex == -1 {
		t.Fatal("cleanup job has no step running cmd/tailsuite-cleanup")
	}
	if testIndex < cleanupIndex {
		t.Errorf("cleanup test at step %d runs before the cleanup command at step %d", testIndex, cleanupIndex)
	}

	const (
		syntheticID     = "synthetic-id-not-a-secret"
		syntheticSecret = "synthetic-secret-not-a-secret"
	)
	for _, tc := range []struct {
		name    string
		env     []string
		wantErr bool
	}{
		{name: "all missing", wantErr: true},
		{
			name: "cleanup id missing",
			env: []string{
				"TAILSCALE_OAUTH_CLIENT_ID=" + syntheticID,
				"TAILSCALE_OAUTH_CLIENT_SECRET=" + syntheticSecret,
				"TS_CLEANUP_OAUTH_CLIENT_SECRET=" + syntheticSecret,
			},
			wantErr: true,
		},
		{
			name: "all set",
			env: []string{
				"TAILSCALE_OAUTH_CLIENT_ID=" + syntheticID,
				"TAILSCALE_OAUTH_CLIENT_SECRET=" + syntheticSecret,
				"TS_CLEANUP_OAUTH_CLIENT_ID=" + syntheticID,
				"TS_CLEANUP_OAUTH_CLIENT_SECRET=" + syntheticSecret,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(context.Background(), "sh", "-e", "-c", guardRun) //nolint:gosec // G204: runs the repository's own guard script from the workflow
			cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, tc.env...)
			out, err := cmd.CombinedOutput()
			if tc.wantErr && err == nil {
				t.Fatalf("guard succeeded without credentials: %s", out)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("guard failed with all credentials: %v\n%s", err, out)
			}
			if strings.Contains(string(out), syntheticSecret) {
				t.Errorf("output %q leaked a credential value", out)
			}
		})
	}
}
