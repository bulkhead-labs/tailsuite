//go:build integration

package headscale

import (
	"errors"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agent"
	"github.com/bulkhead-labs/tailsuite/internal/engine"
)

// autogroup:member and autogroup:self as headscale compiles them, on the lab of
// testdata/members (0072). The steps share it, and each leaves another policy
// behind.
func TestMembersCompile(t *testing.T) {
	src, err := os.ReadFile("../../suite/testdata/members/policy.hujson")
	if err != nil {
		t.Fatal(err)
	}
	l := start(t, string(src), engine.LabPlan{Devices: []engine.PlanDevice{
		{Name: "laptop", User: "alice@example.com"},
		{Name: "desk", User: "alice@example.com", SSH: true},
		{Name: "phone", User: "bob@example.com"},
		{Name: "studio", User: "bob@example.com", SSH: true},
		{Name: "kiosk", Tags: []string{"tag:kiosk"}},
		{Name: "server", Tags: []string{"tag:prod"}, SSH: true},
	}})
	t.Run("TestWhoEachDeviceLetsIn", func(t *testing.T) { whoEachDeviceLetsIn(t, l) })
	t.Run("TestHeadscaleRejectsWhatTheRunRefuses", func(t *testing.T) { rejectsWhatTheRunRefuses(t, l) })
	t.Run("TestNoOldPolicyAnswers", func(t *testing.T) { noOldPolicyAnswers(t, l) })
}

// Every pair of devices, in each server's compiled filter and SSH policy: a user's
// own devices and no others, and no tagged device among them.
func whoEachDeviceLetsIn(t *testing.T, l *testLab) {
	const people = "laptop desk phone studio"
	// Who gets in, by the device they get in to.
	port8080 := map[string]string{"desk": "laptop", "laptop": "desk", "studio": "phone", "phone": "studio", "server": people}
	port22 := map[string]string{"server": people}
	for _, to := range strings.Fields(people) {
		port22[to] = people + " kiosk"
	}
	logins := map[string]map[string]string{
		"deploy": {"desk": "laptop", "studio": "phone", "server": people},
		"other":  {"desk": "laptop", "studio": "phone"}, // autogroup:nonroot
		"root":   {},
	}
	for to, target := range l.nodes {
		f := l.filter(to)
		for from, source := range l.nodes {
			if from == to {
				continue
			}
			for port, who := range map[uint16]map[string]string{8080: port8080, 22: port22, 9: {}} {
				want := slices.Contains(strings.Fields(who[to]), from)
				for _, ends := range [][2]netip.Addr{{source.IPv4, target.IPv4}, {source.IPv6, target.IPv6}} {
					if got := f.Admits(ends[0], 6, port, ends[1]); got != want {
						t.Errorf("%s's filter lets %s (%s) in on %d: %v, want %v", to, from, ends[0], port, got, want)
					}
				}
			}
		}
		if !target.SSH {
			continue
		}
		s, err := l.SSHServer(t.Context(), target)
		if err != nil || !s.On || !s.Current {
			t.Fatalf("%s's SSH server: %+v %v", to, s, err)
		}
		for from, source := range l.nodes {
			if from == to {
				continue
			}
			for as, who := range logins {
				want := slices.Contains(strings.Fields(who[to]), from)
				if got := s.Policy.MayAccept([]netip.Addr{source.IPv4, source.IPv6}, as); got != want {
					t.Errorf("%s lets %s log in as %s: %v, want %v", to, from, as, got, want)
				}
			}
		}
	}
}

// headscale rejects each policy that Lower refuses for an autogroup, and the tag owner
// that Lower rewrites, and takes the same rule from people.
func rejectsWhatTheRunRefuses(t *testing.T, l *testLab) {
	check := func(policy string) string {
		t.Helper()
		_, err := l.headscale(t.Context(), []byte(policy), "policy", "check", "-f", "/dev/stdin")
		var ee *execError
		if err != nil && !errors.As(err, &ee) {
			t.Fatal(err)
		}
		if ee == nil {
			return ""
		}
		return ee.stderr
	}
	for _, section := range []string{"grants", "acls"} {
		for _, src := range []string{"alice@example.com", "group:eng", "autogroup:member"} {
			if said := check(selfRule(section, src)); said != "" {
				t.Errorf("the control: headscale rejects %s to autogroup:self in %s: %s", src, section, said)
			}
		}
		for src := range notPeople {
			said := check(selfRule(section, src))
			if src == "*" && section == "acls" {
				if said != "" {
					t.Errorf("headscale rejects * to autogroup:self in an ACL: %s", said)
				}
				continue
			}
			// It says the source, or that it can't be beside autogroup:self.
			if !strings.Contains(said, "autogroup:self") && !strings.Contains(said, strconv.Quote(src)) {
				t.Errorf("%q to autogroup:self in %s: headscale says %q, want it rejected for that", src, section, said)
			}
		}
		if low := lower(t, selfRule(section, "autogroup:admin"), admins...); low.Refused() || check(string(low.Policy)) != "" {
			t.Errorf("headscale rejects its copy of a role to autogroup:self in %s: %v\n%s", section, low.Err(), low.Policy)
		}
		for field, names := range misplacedNames {
			for name := range names {
				policy := misplacedRule(section, field, name)
				if policy == "" {
					continue
				}
				if said := check(policy); !strings.Contains(said, "autogroup") && !strings.Contains(said, "via can only be a tag") {
					t.Errorf("%q as %s in %s: headscale says %q, want it rejected for that", name, field, section, said)
				}
			}
		}
		for field, name := range map[string]string{"src": "autogroup:member", "dst": "autogroup:internet"} {
			if said := check(misplacedRule(section, field, name)); said != "" {
				t.Errorf("the control: headscale rejects %s as %s in %s: %s", name, field, section, said)
			}
		}
	}
	if said := check(ownedByMembers); said == "" {
		t.Error("headscale takes autogroup:member as a tag's owner")
	}
	low := lower(t, ownedByMembers)
	if said := check(string(low.Policy)); said != "" {
		t.Errorf("headscale rejects its copy, with the tag's owner rewritten: %s\n%s", said, low.Policy)
	}
}

// A probe right after an apply is answered by the new policy, and never by the one
// before it: that would be a deny, or an open path, of a policy that's gone.
func noOldPolicyAnswers(t *testing.T, l *testLab) {
	for _, name := range []string{"desk", "studio"} {
		l.listen(name, 8080)
	}
	const tags = `{"tagOwners": {"tag:prod": [], "tag:kiosk": []}, `
	for _, step := range []struct {
		name, policy string
		desk, studio bool // laptop, alice's, gets in to her desk, and to bob's studio
	}{
		{"everything is open", tags + `"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, true, true},
		{"one's own devices", tags + `"grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["tcp:8080"]}]}`, true, false},
		{"alice to bob's", tags + `"grants": [{"src": ["alice@example.com"], "dst": ["bob@example.com"], "ip": ["tcp:8080"]}]}`, false, true},
		{"one's own devices again", tags + `"grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["tcp:8080"]}]}`, true, false},
	} {
		if _, err := l.Apply(t.Context(), lower(t, step.policy).Policy); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		for to, open := range map[string]bool{"desk": step.desk, "studio": step.studio} {
			r := l.probe("laptop", to, 8080)
			got := r.Outcome == agent.Success && r.Peer == to
			closed := r.NoRoute || r.Outcome == agent.Timeout && !r.Connected
			if got != open || !open && !closed {
				t.Errorf("%s: laptop to %s: %+v, want it open: %v", step.name, to, r, open)
			}
		}
	}
}
