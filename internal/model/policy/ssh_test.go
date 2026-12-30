package policy_test

import (
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine/sshforms"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Every ssh form that Tailscale's API or docs rule out is listed with its place
// and what's wrong, and no other is.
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

// One rule can have several, and each is named in the file's own spelling.
func TestUnreadableSSHFormsNameEachPlace(t *testing.T) {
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
	if want := "/grants/0 /SSH/0 /SSH/0 /SSH/1/Action /SSH/1/Users/0 /SSH/1/Users/2 /SSH/1/dst/0 /SSH/1/dst/2"; strings.Join(got, " ") != want {
		t.Errorf("%q, want %q", got, want)
	}
}
