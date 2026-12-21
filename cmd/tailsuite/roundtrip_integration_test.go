//go:build integration && unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agentbin"
)

// TestExportTofuHeadscaleRoundTrip is the real headscale round trip (#10,
// decision 0044): run the template's suite on a source lab, copy the
// project's non-tofu inputs to a fresh folder, export tofu from the source
// model into it, and run the same suite on a lab rebuilt from the export.
// Both runs use real Docker and tear down their own labs; no credentials.
func TestExportTofuHeadscaleRoundTrip(t *testing.T) {
	if len(agentbin.Embedded()) == 0 {
		t.Fatal(agentbin.ErrNotEmbedded)
	}
	source := initProject(t)
	t.Cleanup(func() {
		if st, ok, _ := readState(source); ok {
			runCmd(t, "down", "--run", st.Run)
		}
	})

	code, out, errOut := runCmd(t, "test", "--dir", source, "--json")
	if code != 0 {
		t.Fatalf("baseline test on the source project: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	baseline := roundTripResults(t, out)
	if baseline.Summary.Pass == 0 || baseline.Summary.Fail != 0 {
		t.Fatalf("the template's baseline suite: %+v", baseline.Summary)
	}

	fresh := freshRoundTripCopy(t, source)
	if _, err := os.Stat(filepath.Join(fresh, "tofu")); err == nil {
		t.Fatal("the fresh copy has a tofu/ folder")
	}
	if _, err := os.Stat(filepath.Join(fresh, stateDir)); err == nil {
		t.Fatal("the fresh copy has a .tailsuite/ folder")
	}
	code, out, errOut = runCmd(t, "export", "tofu", "--dir", source, fresh)
	if code != 0 {
		t.Fatalf("export tofu: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if want := "Wrote tofu/tailsuite.tf and tofu/tailnet.auto.tfvars to " + fresh + " (4 devices, 2 tagged).\n"; out != want {
		t.Errorf("export stdout = %q, want %q", out, want)
	}
	if _, err := os.Stat(filepath.Join(fresh, stateDir)); err == nil {
		t.Error("export tofu left .tailsuite/ in the fresh project")
	}

	code, out, errOut = runCmd(t, "test", "--dir", fresh, "--json")
	if code != 0 {
		t.Fatalf("round-trip test on the fresh project: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	got := roundTripResults(t, out)
	checkSameResults(t, &baseline, &got)
	roundTripStructure(t, source, fresh)

	if _, err := os.Stat(filepath.Join(source, "tofu", "tailsuite.tf")); err != nil {
		t.Errorf("source tofu/ after export: %v", err)
	}
	if !strings.Contains(string(mustRead(t, filepath.Join(fresh, "tofu", "tailnet.auto.tfvars"))), "devices = {") {
		t.Error("fresh tfvars doesn't set devices")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
