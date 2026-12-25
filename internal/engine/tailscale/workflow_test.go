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
// journey or TestBareGrantsCompiledFilter when either OAuth credential is
// missing, instead of letting the test skip and report a green job (0001).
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
		{name: "nightly-bare-grants", requiredRuns: []string{"TestBareGrantsCompiledFilter"}},
		{name: "branch-run", requiredRuns: []string{"scripts/journey.sh", "TestBareGrantsCompiledFilter"}},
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
