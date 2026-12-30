package tailscale

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshforms"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// sshCopy is the engine's copy of a policy for a lab that runs sshlogins.Plan.
func sshCopy(src string) (engine.Lowering, error) {
	f, err := policy.Parse([]byte(src))
	if err != nil {
		return engine.Lowering{}, err
	}
	m := model.Tailnet{Policy: f, Users: sshforms.Users()}
	for _, d := range sshlogins.Plan().Devices {
		m.Devices = append(m.Devices, model.Device{Name: d.Name, User: d.User, Tags: d.Tags, SSH: d.SSH})
	}
	low, err := Lower(m)
	return low, errors.Join(err, low.Err())
}

// namedCopy is the engine's copy of a policy.
type namedCopy struct {
	name   string
	policy []byte
}

// sshCopies are its copies of policies that each have one ssh rule it keeps, and of
// those that the logins are tried under. They have the markers of port 41000.
func sshCopies(t *testing.T) []namedCopy {
	t.Helper()
	var out []namedCopy
	add := func(name, src string) {
		low, err := sshCopy(src)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		marked, err := withMarkers(low.Policy, 41000, sshlogins.Plan().Devices)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out = append(out, namedCopy{name, marked})
	}
	for _, f := range sshforms.Forms() {
		if !f.Refused() && f.Tailscale == "" {
			add(f.Name, string(sshforms.Policy(f.Rule)))
		}
	}
	for i, p := range sshlogins.Policies() {
		add(fmt.Sprintf("the logins' policy %d", i+1), p)
	}
	add("the suite's policy", string(loginsProject(t).Tailnet.Policy.Raw))
	return out
}

// unaskedForms are policies that each have one ssh rule that no copy holds and that
// Tailscale's API isn't known to have been asked about, by the rule. The rest of each
// is the engine's copy, which has alice and bob as tags.
func unaskedForms(t *testing.T) map[string][]byte {
	t.Helper()
	low, err := sshCopy(string(sshforms.Policy()))
	if err != nil {
		t.Fatal(err)
	}
	users := strings.NewReplacer("alice@example.com", TagForUser("alice@example.com"), "bob@example.com", TagForUser("bob@example.com"))
	out := map[string][]byte{}
	for _, f := range sshforms.Forms() {
		if f.Saved || !f.Refused() && f.Tailscale == "" {
			continue
		}
		rule := users.Replace(f.Rule)
		pol, err := engine.ApplyPatch(low.Policy, []engine.PatchOp{
			{Op: "add", Path: "/ssh", Value: json.RawMessage("[" + rule + "]")},
			{Op: "add", Path: "/tagOwners/" + TagForUser("bob@example.com"), Value: json.RawMessage("[]")},
		})
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		out[f.Name+" "+rule] = pol
	}
	return out
}

func TestUnaskedForms(t *testing.T) {
	forms := unaskedForms(t)
	if len(forms) == 0 {
		t.Fatal("no forms")
	}
	for name, pol := range forms {
		f, err := policy.Parse(pol)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, has := f.Policy.TagOwners[TagForUser("alice@example.com")]; !has || len(f.Policy.SSH) != 1 || f.Policy.Tests != nil {
			t.Errorf("%s: %s", name, pol)
		}
	}
}

var (
	// ordinary is an account's name with nothing odd in it, a marker's too.
	ordinary = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	// envName is any name in an acceptEnv pattern.
	envName = regexp.MustCompile(`[A-Za-z0-9_]+`)
)

// sshParts are the kinds of thing an ssh rule says. Tailscale's API judges a rule by
// them, and never by which tag or account it names.
func sshParts(r policy.SSHRule) []string {
	parts := []string{"the action " + strconv.Quote(r.Action)}
	for name, list := range map[string][]string{"src": r.Src, "dst": r.Dst, "users": r.Users} {
		switch len(list) {
		case 0:
			parts = append(parts, "an empty "+name)
		case 1:
		default:
			parts = append(parts, "several names in "+name)
		}
	}
	kind := func(v string) string { return string(policy.KindOf(v, nil)) }
	for _, src := range r.Src {
		for _, dst := range r.Dst {
			to := "another"
			if src == dst {
				to = "the same"
			}
			parts = append(parts, fmt.Sprintf("%s to %s %s", kind(src), to, kind(dst)))
		}
	}
	for _, u := range r.Users {
		if u != "root" && ordinary.MatchString(u) {
			u = "(by its name)"
		}
		parts = append(parts, "the account "+strconv.Quote(u))
	}
	for _, env := range r.AcceptEnv {
		parts = append(parts, "acceptEnv "+envName.ReplaceAllString(env, "X"))
	}
	r.Action, r.Src, r.Dst, r.Users, r.AcceptEnv = "", nil, nil, nil, nil
	if !reflect.ValueOf(r).IsZero() {
		parts = append(parts, fmt.Sprintf("another field: %+v", r))
	}
	slices.Sort(parts)
	return slices.Compact(parts)
}

// Every ssh rule that a copy can hold, a marker's too, says only what Tailscale's API
// is known to save (0065). A part it's never been seen to save would cost a run its
// policy.
func TestTailscaleSSHCopy(t *testing.T) {
	known := map[string]bool{}
	for _, f := range sshforms.Forms() {
		if !f.Saved {
			continue
		}
		for _, r := range typed(t, sshforms.Policy(f.Rule)).SSH {
			for _, part := range sshParts(r) {
				known[part] = true
			}
		}
	}
	// The one part that nobody has seen it answer. A marker's rule is from a tag to
	// itself, and so is a user's to their own device once users are tags. Tailscale's
	// docs allow a rule "From a tagged device to another tagged device, for any tags"
	// (its Tailscale SSH page, checked 2026-12-30). TestSSHForms asks the API.
	const unseen = "tag to the same tag"
	if known[unseen] {
		t.Errorf("the API is known to save %s: it's no exception any more", unseen)
	}
	seen := false
	for _, c := range sshCopies(t) {
		rules := typed(t, c.policy).SSH
		if len(rules) == 0 {
			t.Errorf("%s: no ssh rule, not even a marker's", c.name)
		}
		for _, r := range rules {
			for _, part := range sshParts(r) {
				if part == unseen {
					seen = true
				} else if !known[part] {
					t.Errorf("%s: %+v has %s, which the API isn't known to save", c.name, r, part)
				}
			}
		}
	}
	if !seen {
		t.Errorf("no copy has %s: drop the exception", unseen)
	}
}

func TestSSHParts(t *testing.T) {
	root := policy.SSHRule{Action: "accept", Src: []string{"tag:a"}, Dst: []string{"tag:b"}, Users: []string{"root"}}
	for name, c := range map[string]struct {
		change func(r *policy.SSHRule)
		adds   string
	}{
		"itself":     {func(r *policy.SSHRule) { r.Dst = r.Src }, "tag to the same tag"},
		"no source":  {func(r *policy.SSHRule) { r.Src = nil }, "an empty src"},
		"two":        {func(r *policy.SSHRule) { r.Dst = append(r.Dst, "tag:c") }, "several names in dst"},
		"an address": {func(r *policy.SSHRule) { r.Src = []string{"192.0.2.1"} }, "address to another tag"},
		"an account": {func(r *policy.SSHRule) { r.Users = []string{"tailsuite-marker-41000"} }, `the account "(by its name)"`},
		"a tab":      {func(r *policy.SSHRule) { r.Users = []string{"\troot"} }, `the account "\troot"`},
		"acceptEnv":  {func(r *policy.SSHRule) { r.AcceptEnv = []string{"GIT_*"} }, "acceptEnv X*"},
		"a field":    {func(r *policy.SSHRule) { r.CheckPeriod = "1h" }, "another field: {Action: Src:[] Dst:[] Users:[] CheckPeriod:1h AcceptEnv:[] SrcPosture:[] Recorder:[] EnforceRecorder:false}"},
	} {
		r := root
		c.change(&r)
		if parts := sshParts(r); !slices.Contains(parts, c.adds) || slices.Contains(sshParts(root), c.adds) {
			t.Errorf("%s: %q, want %q only there", name, parts, c.adds)
		}
	}
}
