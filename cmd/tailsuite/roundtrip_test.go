package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
	"github.com/bulkhead-labs/tailsuite/internal/tofu"
)

// runCmdCtx is runCmd with a context, so a tagged integration test can bound
// a whole lab run.
func runCmdCtx(ctx context.Context, t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(ctx, args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// roundTripResults decodes `tailsuite test --json`.
func roundTripResults(t *testing.T, out string) runner.Run {
	t.Helper()
	var r runner.Run
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("results: %v\n%s", err, out)
	}
	return r
}

// freshRoundTripCopy copies a project's non-tofu inputs byte-for-byte into a
// new folder: policy.hujson, lab.yaml, tests/ and .gitignore if present. It
// never copies tofu/ or .tailsuite/ (decision 0044).
func freshRoundTripCopy(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	for _, name := range []string{project.PolicyFile, project.LabFile, ".gitignore"} {
		b, err := os.ReadFile(filepath.Join(src, name))
		if errors.Is(err, fs.ErrNotExist) && name == ".gitignore" {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	srcTests := filepath.Join(src, "tests")
	if _, err := os.Stat(srcTests); err == nil {
		err := filepath.WalkDir(srcTests, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(src, p)
			if err != nil {
				return err
			}
			if d.IsDir() {
				return os.MkdirAll(filepath.Join(dst, rel), 0o755)
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

// roundTripStructure checks two projects have the same non-tofu inputs,
// model, plan, lowered policy and planned suite after the round trip
// (decision 0044).
func roundTripStructure(t *testing.T, src, fresh string) {
	t.Helper()
	if problems := tofu.CheckProject(filepath.Join(fresh, "tofu")); len(problems) > 0 {
		t.Errorf("CheckProject(fresh/tofu): %q", problems)
	}
	for _, rel := range []string{project.PolicyFile, project.LabFile} {
		a, err := os.ReadFile(filepath.Join(src, rel))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(fresh, rel))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs after the fresh copy", rel)
		}
	}
	if a, b := treeFiles(t, filepath.Join(src, "tests")), treeFiles(t, filepath.Join(fresh, "tests")); !reflect.DeepEqual(a, b) {
		t.Errorf("tests/ differs after the fresh copy")
	}
	srcP, err := project.Load(src)
	if err != nil {
		t.Fatalf("loading source project: %v", err)
	}
	freshP, err := project.Load(fresh)
	if err != nil {
		t.Fatalf("loading fresh project: %v", err)
	}
	if len(srcP.Tailnet.Devices) != len(freshP.Tailnet.Devices) || len(freshP.Tailnet.Devices) == 0 {
		t.Fatalf("devices: source %d, fresh %d", len(srcP.Tailnet.Devices), len(freshP.Tailnet.Devices))
	}
	for i := range srcP.Tailnet.Devices {
		a, b := srcP.Tailnet.Devices[i], freshP.Tailnet.Devices[i]
		if a.Name != b.Name || a.User != b.User || !slices.Equal(a.Tags, b.Tags) || a.OS != b.OS || a.ClientVersion != b.ClientVersion || a.IPv4 != b.IPv4 {
			t.Errorf("device %d differs: %+v vs %+v", i, a, b)
		}
	}
	if !reflect.DeepEqual(srcP.Tailnet.Users, freshP.Tailnet.Users) {
		t.Errorf("users differ: %+v vs %+v", srcP.Tailnet.Users, freshP.Tailnet.Users)
	}
	if srcP.Tailnet.Policy == nil || freshP.Tailnet.Policy == nil || !bytes.Equal(srcP.Tailnet.Policy.Raw, freshP.Tailnet.Policy.Raw) {
		t.Error("policy bytes differ")
	}
	if a, b := engine.PlanEveryDevice(srcP.Tailnet), engine.PlanEveryDevice(freshP.Tailnet); !reflect.DeepEqual(a, b) {
		t.Errorf("PlanEveryDevice differs:\n%+v\n%+v", a, b)
	}
	e := headscale.New(headscale.Config{})
	lowSrc, err := e.Lower(srcP.Tailnet)
	if err != nil || lowSrc.Err() != nil {
		t.Fatalf("source headscale Lower: %v %v", err, lowSrc.Err())
	}
	lowFresh, err := e.Lower(freshP.Tailnet)
	if err != nil || lowFresh.Err() != nil {
		t.Fatalf("fresh headscale Lower: %v %v", err, lowFresh.Err())
	}
	if !reflect.DeepEqual(lowSrc, lowFresh) {
		t.Errorf("headscale Lower differs:\n%+v\n%+v", lowSrc, lowFresh)
	}
	planned := func(p *project.Project, low engine.Lowering) []suite.Planned {
		t.Helper()
		tests, err := suite.ReadDir(p.Dir)
		if err != nil {
			t.Fatal(err)
		}
		tests = append(tests, suite.PolicyTests(p.Tailnet.Policy)...)
		got, err := suite.Build(p, tests, e.Capabilities(), low)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	srcPlanned, freshPlanned := planned(srcP, lowSrc), planned(freshP, lowFresh)
	if len(srcPlanned) == 0 || !reflect.DeepEqual(srcPlanned, freshPlanned) {
		t.Errorf("planned suite differs (%d vs %d tests)", len(srcPlanned), len(freshPlanned))
	}
}

// treeFiles reads every file under dir, by relative path.
func treeFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && p == dir {
			return nil
		}
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[rel] = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// checkSameResults compares two CLI runs' structured results and requires
// the suite not to be empty.
func checkSameResults(t *testing.T, baseline, got *runner.Run) {
	t.Helper()
	if len(baseline.Tests) == 0 {
		t.Fatal("the baseline ran no tests; Compare would be vacuous")
	}
	if diffs := runner.Compare(baseline, got); len(diffs) > 0 {
		t.Errorf("round-trip results differ:\n%s", strings.Join(diffs, "\n"))
	}
}
