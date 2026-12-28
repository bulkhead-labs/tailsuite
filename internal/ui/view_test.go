package ui

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

func TestTheViewDrawsThePolicysPaths(t *testing.T) {
	p, err := project.Load("../suite/testdata/startup")
	if err != nil {
		t.Fatal(err)
	}
	v := NewView(p)
	if v.PolicyFile != "policy.hujson" {
		t.Errorf("policyFile = %q", v.PolicyFile)
	}
	if len(v.Devices) != 4 {
		t.Errorf("devices: %+v", v.Devices)
	}
	want := []Path{
		{From: "bobs-laptop", To: "server", Ports: []string{"tcp:80"}, Rules: []string{"grant 1"}},
		{From: "laptop", To: "server", Ports: []string{"tcp:80"}, Rules: []string{"grant 1"}},
		{From: "server", To: "db", Ports: []string{"tcp:5432"}, Rules: []string{"grant 2"}},
	}
	if !slices.EqualFunc(v.Paths, want, func(a, b Path) bool {
		return a.From == b.From && a.To == b.To && slices.Equal(a.Ports, b.Ports) && slices.Equal(a.Rules, b.Rules)
	}) {
		t.Errorf("paths = %+v, want %+v", v.Paths, want)
	}
	if len(v.Rules) != 3 {
		t.Fatalf("rules = %+v, want the startup policy's three grants", v.Rules)
	}
	// Each rule carries the comment its author wrote above it.
	if g := v.Rules[0]; g.ID != "grant 1" || g.Pointer != "/grants/0" || g.Comment != "Engineers reach the web tier over HTTP." {
		t.Errorf("grant 1 = %+v", g)
	}
	if g := v.Rules[2]; len(g.Missing) != 1 || !strings.Contains(g.Missing[0], "ipset:office") {
		t.Errorf("grant 3's missing = %q, want the IP set the map can't draw", g.Missing)
	}
}

func TestWithSuitePlansTestsOrRecordsProblems(t *testing.T) {
	p, err := project.Load("../suite/testdata/startup")
	if err != nil {
		t.Fatal(err)
	}
	e := headscale.New(headscale.Config{})
	low, err := e.Lower(p.Tailnet)
	if err != nil || low.Err() != nil {
		t.Fatalf("%v %v", err, low.Err())
	}
	tests, err := suite.ReadDir(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	tests = append(tests, suite.PolicyTests(p.Tailnet.Policy)...)
	planned, err := suite.Build(p, tests, e.Capabilities(), low)
	if err != nil {
		t.Fatal(err)
	}
	planned[0].Comment = "The author's note."
	planned[0].Side = "to"
	v := NewView(p)
	if got := v.WithSuite(planned, nil); len(got.Tests) != len(planned) || len(got.Problems) != 0 {
		t.Fatalf("tests %d problems %v", len(got.Tests), got.Problems)
	}
	// The planned suite serialises with its fields and planned pairs, and
	// without the planner's needs.
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		PolicyFile string           `json:"policyFile"`
		Tests      []map[string]any `json:"tests"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if raw.PolicyFile != "policy.hujson" || len(raw.Tests) != len(planned) {
		t.Fatalf("view JSON: %s", b)
	}
	first := raw.Tests[0]
	for _, k := range []string{"name", "from", "to", "port", "protocols", "expect", "where", "labels", "comment", "side", "pairs"} {
		if _, ok := first[k]; !ok {
			t.Errorf("planned test JSON lacks %q: %v", k, first)
		}
	}
	if first["side"] != "to" {
		t.Errorf("planned side = %v, want to", first["side"])
	}
	if p, ok := first["pairs"].([]any); !ok || len(p) == 0 {
		t.Errorf("planned pairs = %v", first["pairs"])
	} else if pair, ok := p[0].(map[string]any); !ok || pair["needs"] != nil {
		t.Errorf("a planned pair serialised its needs: %v", p[0])
	}
	// Problems fill Problems instead, and LoadError's list isn't flattened
	// into one line.
	v = NewView(p)
	got := v.WithSuite(nil, &suite.LoadError{Problems: []error{errors.New("bad test"), errors.New("another")}})
	if len(got.Tests) != 0 || !slices.Equal(got.Problems, []string{"bad test", "another"}) {
		t.Errorf("problems = %v tests = %d", got.Problems, len(got.Tests))
	}
	v = NewView(p)
	got = v.WithSuite(nil, errors.New("could not lower"))
	if len(got.Problems) != 1 || got.Problems[0] != "could not lower" {
		t.Errorf("plain problem = %v", got.Problems)
	}
}

// An ACL's protocol is carried into its view rule and its path ports,
// read as the planner reads it: none means TCP and UDP both, "6" is TCP,
// and an unreadable value is kept as written so the page claims nothing.
func TestTheViewCarriesAnACLsProtocol(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("policy.hujson", `{
		"acls": [
			{"action": "accept", "proto": "udp", "src": ["laptop"], "dst": ["db:5432"]},
			{"action": "accept", "src": ["laptop"], "dst": ["db:22"]},
			{"action": "accept", "proto": "6", "src": ["db"], "dst": ["laptop:80"]},
			{"action": "accept", "proto": "quic", "src": ["db"], "dst": ["laptop:443"]}
		]
	}`)
	write("lab.yaml", `version: 1
devices:
  laptop: { user: alice@example.com }
  db: { user: bob@example.com }
`)
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	v := NewView(p)
	if len(v.Rules) != 4 {
		t.Fatalf("rules = %+v, want the policy's four ACLs", v.Rules)
	}
	for i, want := range []string{"udp", "", "6", "quic"} {
		if got := v.Rules[i].Proto; got != want {
			t.Errorf("%s proto = %q, want %q", v.Rules[i].ID, got, want)
		}
	}
	want := []Path{
		{From: "db", To: "laptop", Ports: []string{"quic:443", "tcp:80"}, Rules: []string{"acl 3", "acl 4"}},
		{From: "laptop", To: "db", Ports: []string{"22", "udp:5432"}, Rules: []string{"acl 1", "acl 2"}},
	}
	if !slices.EqualFunc(v.Paths, want, func(a, b Path) bool {
		return a.From == b.From && a.To == b.To && slices.Equal(a.Ports, b.Ports) && slices.Equal(a.Rules, b.Rules)
	}) {
		t.Errorf("paths = %+v, want %+v", v.Paths, want)
	}
}

func TestCutPort(t *testing.T) {
	for in, want := range map[string][2]string{"tag:db:5432": {"tag:db", "5432"}, "*:*": {"*", "*"}, "fd7a::1:22": {"fd7a::1", "22"}} {
		h, p, ok := cutPort(in)
		if !ok || h != want[0] || p != want[1] {
			t.Errorf("cutPort(%q) = %q %q %v", in, h, p, ok)
		}
	}
	if _, _, ok := cutPort("db:"); ok {
		t.Error("cutPort accepted an empty port")
	}
}
