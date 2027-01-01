//go:build integration

package runner

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshforms"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// The project is testdata/members (0072). Tests that are wrong about its policy,
// which must fail:
const (
	wrongOwn        = "laptop can't reach the desk (wrongly expected)"
	wrongOther      = "laptop reaches the studio (wrongly expected)"
	wrongKiosk      = "kiosk reaches the desk (wrongly expected)"
	wrongOwnLogin   = "laptop can't log in to the desk (wrongly expected)"
	wrongOtherLogin = "laptop logs in to the studio (wrongly expected)"
	wrongKioskLogin = "kiosk logs in to the desk (wrongly expected)"
)

// A person reaches their own devices, and logs in to them, and not another's. A
// tagged device is nobody's. The steps share one lab, run in order, and each puts the
// project's policy back.
func TestMembers(t *testing.T) {
	wrong := func(name, from, to, as, expect string) suite.Test {
		tst := suite.Test{Name: name, From: from, To: to, Port: 8080, SSH: as, Expect: expect, Source: suite.SourceTests, Where: "test", Protocols: []string{"tcp"}}
		if as != "" {
			tst.Port = 22
		}
		return tst
	}
	f := startProject(t, "../suite/testdata/members",
		wrong(wrongOwn, "laptop", "desk", "", suite.Deny),
		wrong(wrongOther, "laptop", "studio", "", suite.Allow),
		wrong(wrongKiosk, "kiosk", "desk", "", suite.Allow),
		wrong(wrongOwnLogin, "laptop", "desk", "deploy", suite.Deny),
		wrong(wrongOtherLogin, "laptop", "studio", "deploy", suite.Allow),
		wrong(wrongKioskLogin, "kiosk", "desk", "deploy", suite.Allow))
	t.Run("TestTheMembersSuite", f.theMembersSuite)
	t.Run("TestEachMembersDenyCanFail", f.eachMembersDenyCanFail)
	t.Run("TestTailscalesDefaultSSHRule", f.tailscalesDefaultSSHRule)
}

func (f *fixture) theMembersSuite(t *testing.T) {
	cfg := f.config()
	cfg.Matrix, cfg.Holds = f.matrix(), f.lab.(*headscale.Lab).StillHolds
	run := f.run(t, cfg, f.planned())
	expectAll(t, run, map[string]string{
		"laptop reaches the desk":                 "PASS",
		"phone reaches the studio":                "PASS",
		"laptop reaches the server":               "PASS",
		"laptop can't reach the studio":           "PASS by phone",
		"phone can't reach the desk":              "PASS by laptop",
		"kiosk can't reach the desk":              "PASS by laptop",
		"kiosk can't reach the server":            "PASS by " + controlOf(t, run, "kiosk can't reach the server", "laptop", "desk", "phone", "studio"),
		"laptop can't reach the kiosk":            "PASS by kiosk", // nobody may reach it
		wrongOwn:                                  "FAIL",
		wrongOther:                                "FAIL by phone",
		wrongKiosk:                                "FAIL by laptop",
		"laptop logs in to the desk":              "PASS",
		"phone logs in to the studio":             "PASS",
		"laptop logs in to the server":            "PASS",
		"laptop can't log in to the studio":       "PASS ssh by laptop",
		"phone can't log in to the desk":          "PASS ssh by phone",
		"kiosk can't log in to the desk":          "PASS ssh by kiosk",
		"kiosk can't log in to the server":        "PASS network by " + controlOf(t, run, "kiosk can't log in to the server", "laptop", "desk", "phone", "studio"),
		"laptop can't log in to the desk as root": "PASS ssh by laptop",
		wrongOwnLogin:                             "FAIL",
		wrongOtherLogin:                           "FAIL ssh by laptop",
		wrongKioskLogin:                           "FAIL ssh by kiosk",
	})
	if len(run.Warnings) != 0 || run.Exit != 1 {
		t.Errorf("exit %d, warnings %q", run.Exit, run.Warnings)
	}

	const people = "laptop desk phone studio"
	open := map[string]string{
		"desk:8080": "laptop", "studio:8080": "phone", "kiosk:8080": "", "server:8080": people,
		"desk:22": "laptop phone studio kiosk", "studio:22": "laptop desk phone kiosk", "server:22": people,
	}
	for _, c := range run.Matrix.Cells {
		who, known := open[fmt.Sprintf("%s:%d", c.To, c.Port)]
		want := CellClosed
		if slices.Contains(strings.Fields(who), c.From) {
			want = CellOpen
		}
		if !known || c.State != want {
			t.Errorf("%s to %s:%d is %s (%s), want %s", c.From, c.To, c.Port, c.State, c.Reason, want)
		}
		if c.State == CellClosed && (c.Control == nil || !c.Control.Alive) {
			t.Errorf("%s to %s:%d is closed with the control %+v", c.From, c.To, c.Port, c.Control)
		}
	}
	if s := run.Matrix.Summary; s == nil || *s != (MatrixSummary{Open: 18, Closed: 17}) || len(run.Matrix.Cells) != 35 {
		t.Errorf("%d cells, summed as %+v", len(run.Matrix.Cells), s)
	}
	if h := run.Headline; h == nil || len(h.AdminPorts) != 1 || h.AdminPorts[0].Port != 22 || h.AdminPorts[0].Open != 12 || h.AdminPorts[0].Closed != 3 || h.AdminPorts[0].Unproven != 0 || !strings.Contains(h.Title, "18") || !strings.Contains(h.Title, "35") {
		t.Errorf("the headline is %+v", h)
	}
}

// controlOf is a one-pair test's control, when it's one of those that may be it.
func controlOf(t *testing.T, run *Run, name string, of ...string) string {
	t.Helper()
	if hs := test(t, run, name).Pairs[0].Halves; len(hs) > 0 && hs[0].Control != nil && slices.Contains(of, hs[0].Control.From) {
		return hs[0].Control.From
	}
	return "one of " + strings.Join(of, ", ")
}

// Under a policy that's as open as headscale takes, with the plan still the
// project's, no deny passes that a policy could have broken: the traffic gets in, and
// so do the logins, which no ssh rule of the plan's lets in. headscale takes no rule
// that lets a tag in to a person's device, so the kiosk's login there has only
// wrongKioskLogin to show that it's tried.
func (f *fixture) eachMembersDenyCanFail(t *testing.T) {
	f.apply(t, []byte(`{"tagOwners": {"tag:kiosk": [], "tag:prod": []}, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}], "ssh": [
		{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:member"], "users": ["root", "autogroup:nonroot"]},
		{"action": "accept", "src": ["autogroup:member", "autogroup:tagged"], "dst": ["autogroup:tagged"], "users": ["root", "autogroup:nonroot"]}]}`))
	defer f.putBack(t)
	expectAll(t, f.run(t, f.config(), f.planned()), map[string]string{
		"laptop can't reach the studio":           "FAIL",
		"phone can't reach the desk":              "FAIL",
		"kiosk can't reach the desk":              "FAIL",
		"kiosk can't reach the server":            "FAIL",
		"laptop can't reach the kiosk":            "FAIL",
		"laptop can't log in to the studio":       "UNKNOWN ssh-rules-differ",
		"phone can't log in to the desk":          "UNKNOWN ssh-rules-differ",
		"kiosk can't log in to the desk":          "PASS ssh by kiosk",
		"kiosk can't log in to the server":        "UNKNOWN ssh-rules-differ",
		"laptop can't log in to the desk as root": "UNKNOWN ssh-rules-differ",
	})
}

// apply applies a policy to the lab, as headscale is to have it, whatever a plan
// says.
func (f *fixture) apply(t *testing.T, copied []byte) {
	t.Helper()
	if _, err := f.lab.(*headscale.Lab).Apply(context.Background(), copied); err != nil {
		t.Fatal(err)
	}
}

// putBack applies the project's own policy again.
func (f *fixture) putBack(t *testing.T) {
	t.Helper()
	low, err := headscale.Lower(f.project.Tailnet)
	if err != nil || low.Refused() {
		t.Fatal(err, low.Err())
	}
	f.apply(t, low.Policy)
}

// With the ssh rule Tailscale gives a new tailnet, a login to one's own device is asked
// for a check, as any account, root too. One to somebody else's is refused. The control
// is TestTheMembersSuite, on this lab just before: laptop got in to the desk as deploy
// with no check.
func (f *fixture) tailscalesDefaultSSHRule(t *testing.T) {
	p := *f.project
	was := string(f.project.Tailnet.Policy.Raw)
	pol, err := policy.Parse([]byte(was[:strings.Index(was, `"ssh": [`)] + `"ssh": [` + sshforms.Default + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	p.Tailnet.Policy = pol
	low, err := headscale.Lower(p.Tailnet)
	if err != nil || low.Refused() || len(low.Changes) != 0 {
		t.Fatal(err, low.Err(), low.Changes)
	}
	tests, err := suite.ReadDir(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	// Everybody's login to their own other device, for each thing a test may expect.
	for _, way := range [][2]string{{"laptop", "desk"}, {"phone", "studio"}} {
		for _, as := range []string{"deploy", "root"} {
			for _, expect := range []string{suite.Check, suite.Allow, suite.Deny} {
				tests = append(tests, suite.Test{Name: strings.Join([]string{way[0], way[1], as, expect}, " "), From: way[0], To: way[1], Port: 22, SSH: as, Expect: expect, Source: suite.SourceTests, Where: "test", Protocols: []string{"tcp"}})
			}
		}
	}
	planned, err := suite.Build(&p, tests, headscale.New(headscale.Config{}).Capabilities(), low)
	if err != nil {
		t.Fatal(err)
	}
	f.apply(t, low.Policy)
	defer f.putBack(t)
	run := f.run(t, f.config(), planned)
	for _, tr := range run.Tests {
		for _, way := range []string{"laptop desk ", "phone studio "} {
			if !strings.HasPrefix(tr.Name, way) {
				continue
			}
			want := Fail
			if strings.HasSuffix(tr.Name, " "+suite.Check) {
				want = Pass
			}
			if h := tr.Pairs[0].Halves; tr.Result != want || len(h) != 1 || h[0].Saw != sawCheck {
				t.Errorf("%s: %s (%s) %+v, want %s", tr.Name, tr.Result, tr.Reason, h, want)
			}
		}
	}
	expectAll(t, run, map[string]string{
		"laptop desk deploy check":                "PASS",
		"laptop desk root check":                  "PASS",
		"phone studio deploy check":               "PASS",
		"phone studio root check":                 "PASS",
		"laptop logs in to the desk":              "FAIL",
		"laptop can't log in to the desk as root": "FAIL",
		"phone logs in to the studio":             "FAIL",
		"laptop can't log in to the studio":       "PASS ssh by laptop",
		"phone can't log in to the desk":          "PASS ssh by phone",
		"kiosk can't log in to the desk":          "PASS ssh by kiosk",
		"laptop logs in to the server":            "FAIL ssh by laptop", // that rule is gone
		"laptop reaches the desk":                 "PASS",
		"laptop can't reach the studio":           "PASS by phone",
	})
}
