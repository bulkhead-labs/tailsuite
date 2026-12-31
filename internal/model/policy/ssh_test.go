package policy_test

import (
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine/sshforms"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Every ssh form in 0065's table of refusals is listed with its place and what's
// wrong, and no other is.
func TestUnreadableSSHForms(t *testing.T) {
	for _, c := range sshforms.Forms() {
		t.Run(c.Name, func(t *testing.T) {
			f, err := policy.Parse(sshforms.Policy(sshforms.Default, c.Rule))
			if err != nil {
				t.Fatalf("%v\n%s", err, c.Rule)
			}
			if c.Refused() && c.Saved {
				t.Fatal("Tailscale saves it")
			}
			got := f.UnreadableForms()
			if !c.Refused() {
				if len(got) != 0 {
					t.Fatalf("%s is refused: %+v", c.Rule, got)
				}
				return
			}
			at := "/ssh/1" + strings.TrimSuffix(c.At, "/")
			if len(got) == 0 || got[0].Pointer != at || !got[0].SSH || !strings.Contains(got[0].Reason, c.Why) || !strings.HasPrefix(got[0].Reason, "the ssh rule") {
				t.Errorf("%s: %+v, want %s at %s", c.Rule, got, c.Why, at)
			}
		})
	}
}

// A login that starts as tailsuite's own marker does is refused with them, in a
// rule that Tailscale would save (#221).
func TestAMarkersLoginIsUnreadable(t *testing.T) {
	for _, name := range []string{"tailsuite-marker-41234", " tailsuite-marker-"} {
		f, err := policy.Parse(sshforms.Policy(`{"action": "accept", "src": ["tag:a"], "dst": ["tag:b"], "users": ["root", "` + name + `"]}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := f.UnreadableForms(); len(got) != 1 || got[0].Pointer != "/ssh/0/users/1" || !got[0].SSH || !strings.Contains(got[0].Reason, "tailsuite keeps the names that start with tailsuite-marker- for itself") {
			t.Errorf("%q: %+v", name, got)
		}
	}
}

// A rule with nobody on one side says which side, and what to write there: Tailscale's
// API refuses it, however it's spelled (0065).
func TestAnSSHRuleNeedsBothSides(t *testing.T) {
	for field, write := range map[string]string{
		"src": "write whose devices may log in, such as a user, a group or a tag",
		"dst": "write a tag, autogroup:self, or one user who is also the rule's only source",
	} {
		for is, want := range map[string]struct{ at, why string }{
			``:                        {"/ssh/0", "has no " + field},
			`, "` + field + `": []`:   {"/ssh/0/" + field, "has an empty " + field + " list"},
			`, "` + field + `": null`: {"/ssh/0/" + field, "has null for its " + field},
		} {
			other := map[string]string{"src": "dst", "dst": "src"}[field]
			f, err := policy.Parse([]byte(`{"ssh": [{"action": "accept", "users": ["root"], "` + other + `": ["tag:a"]` + is + `}]}`))
			if err != nil {
				t.Fatal(err)
			}
			got := f.UnreadableForms()
			if len(got) != 1 || got[0].Pointer != want.at || got[0].Reason != "the ssh rule "+want.why+", and Tailscale needs at least one: "+write {
				t.Errorf("%s%s: %+v, want %s at %s", field, is, got, want.why, want.at)
			}
		}
	}
}

// Only a check's tags are refused, and each is named: a tag may be the source of an
// accept rule, and a check may be from a user, a group or an autogroup.
func TestACheckFromATagIsRefused(t *testing.T) {
	for rule, want := range map[string]string{
		`"action": "check", "src": ["tag:a"]`:                                  "/ssh/0/src/0",
		`"action": " check ", "src": ["alice@example.com", "tag:a ", "tag:b"]`: "/ssh/0/src/1 /ssh/0/src/2",
		`"action": "accept", "src": ["tag:a"]`:                                 "",
		`"action": "check", "src": ["alice@example.com", "group:a"]`:           "",
		`"action": "check", "src": ["autogroup:member"], "checkPeriod": "20h"`: "",
	} {
		f, err := policy.Parse([]byte(`{"ssh": [{` + rule + `, "dst": ["tag:b"], "users": ["root"]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, u := range f.UnreadableForms() {
			got = append(got, u.Pointer)
			if !strings.HasSuffix(u.Reason, "and Tailscale takes no tag as the source of a check: write users or groups, or make the action accept") {
				t.Errorf("%s: %s", rule, u.Reason)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %q, want %q", rule, got, want)
		}
	}
}

// One rule can have several, and each is named in the file's own spelling.
func TestUnreadableSSHFormsNameEachPlace(t *testing.T) {
	// The empty rule lacks four things.
	f, err := policy.Parse([]byte(`{"grants": [{"src": ["*"], "dst": ["*"]}], "SSH": [{}, {"Action": "deny", "src": ["tag:a"], "dst": ["*", "tag:b", "web"], "Users": ["*", "root", ""]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, u := range f.UnreadableForms() {
		if u.SSH != strings.HasPrefix(u.Pointer, "/SSH/") {
			t.Errorf("%+v", u)
		}
		got = append(got, u.Pointer)
	}
	if want := "/grants/0 /SSH/0 /SSH/0 /SSH/0 /SSH/0 /SSH/1/Action /SSH/1/Users/0 /SSH/1/Users/2 /SSH/1/dst/0 /SSH/1/dst/2"; strings.Join(got, " ") != want {
		t.Errorf("%q, want %q", got, want)
	}
}
