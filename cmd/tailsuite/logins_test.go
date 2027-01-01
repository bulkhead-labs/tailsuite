package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/runner"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// loginsProject is a copy of internal/suite's testdata/logins. It has no
// tofu/tailsuite.tf, so no lab can stand in for it until `upgrade tofu` puts it there.
func loginsProject(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "net")
	if err := os.CopyFS(dir, os.DirFS("../../internal/suite/testdata/logins")); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A project that no lab can stand in for has its login table all the same, with
// nothing accepted or refused in it, and a narrowed run says that it's left out.
func TestLoginTableWithoutALab(t *testing.T) {
	dir := loginsProject(t)
	noLab := func(context.Context, string, *project.Project, suite.Options, engine.Lowering, []suite.Planned, *suite.Baseline) (*runner.Run, error) {
		return nil, errors.New("a lab was started")
	}
	for want, o := range map[string]suite.Options{
		"SSH logins: none of the 144 could be proven accepted or refused.": {},
		"SSH logins: the table was left out of this run (--run kiosk).":    {Run: "kiosk"},
		"SSH logins: the table was left out of this run (only x).":         {Only: []string{"source:tests"}},
	} {
		if len(o.Only) > 0 {
			want = strings.Replace(want, "only x", "only "+o.Only[0], 1)
		}
		sr, err := runSuite(t.Context(), dir, o, noLab)
		if err != nil {
			t.Fatal(err)
		}
		if got := sr.Run.Headline.Logins; got != want {
			t.Errorf("%+v: %q, want %q", o, got, want)
		}
	}
}

func TestSayLoginsStart(t *testing.T) {
	var b bytes.Buffer
	sayLoginsStart(&b)(12, 5*time.Minute)
	if want := "Trying SSH logins: 12 logins, 5m0s at most.\n"; b.String() != want {
		t.Errorf("%q, want %q", b.String(), want)
	}
}
