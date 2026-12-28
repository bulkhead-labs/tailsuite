// Package suite is a project's test suite (decision 0015): tailsuite's own
// tests from tests/*.yaml, and the policy's own tests and sshTests, mapped
// onto the same shape. It resolves each test's identities to lab devices,
// computes what each device pair needs (0016), labels the tests, and
// selects them by profile and flags.
package suite

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// FileVersion is the tests/*.yaml version this tailsuite reads.
const FileVersion = 1

// Expectations.
const (
	Allow = "allow"
	Deny  = "deny"
	Check = "check" // an SSH test only: the server demands a fresh login
)

// Sources, as the source: labels say.
const (
	SourceTests  = "tests"
	SourcePolicy = "policy"
)

// Test is one test, from a file in tests/ or from the policy.
type Test struct {
	Name   string   `json:"name"`
	Labels []string `json:"labels,omitempty"` // the user's own
	From   string   `json:"from"`
	To     string   `json:"to"`
	// Port is 0 for a ping, which has none.
	Port int `json:"port,omitempty"`
	// Probe forces a protocol; empty means whatever listens on the port.
	Probe string `json:"probe,omitempty"`
	// SSH is the login an SSH test tries.
	SSH    string `json:"ssh,omitempty"`
	Expect string `json:"expect"`
	// When pins a condition the source device meets, such as
	// {"os": "windows"}.
	When map[string]string `json:"when,omitempty"`

	// Source is SourceTests or SourcePolicy.
	Source string `json:"source"`
	// Where is the file and line, or the policy pointer, it came from.
	Where string `json:"where"`
	// Comment is the author's own words, written above the test.
	Comment string `json:"comment,omitempty"`
	// Protocols are what the test asserts: "tcp", "udp" or "icmp", or
	// another the policy's own test names, which can't be probed. A policy
	// test that names none asserts two, TCP and UDP. A test from tests/
	// has one: its probe's, or if it has no probe, what listens on the port,
	// which Build fills in.
	Protocols []string `json:"protocols,omitempty"`
}

type fileDoc struct {
	Version int        `yaml:"version"`
	Tests   []fileTest `yaml:"tests"`
}

type fileTest struct {
	Name    string            `yaml:"name"`
	Labels  []string          `yaml:"labels"`
	From    string            `yaml:"from"`
	To      string            `yaml:"to"`
	Port    int               `yaml:"port"`
	Probe   string            `yaml:"probe"`
	SSH     string            `yaml:"ssh"`
	Expect  string            `yaml:"expect"`
	When    map[string]string `yaml:"when"`
	comment string
	line    int
}

// testKeys are a test's keys. A node's Decode doesn't inherit the
// decoder's KnownFields, so UnmarshalYAML checks them itself.
var testKeys = []string{"name", "labels", "from", "to", "port", "probe", "ssh", "expect", "when"}

// UnmarshalYAML keeps the test's line, for errors and results, and
// refuses a key it doesn't know: a typo would otherwise be ignored.
func (t *fileTest) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: a test is a mapping of name, from, to, port and expect", n.Line)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k := n.Content[i].Value; !slices.Contains(testKeys, k) {
			return fmt.Errorf("line %d: field %s not found in a test; want %s", n.Content[i].Line, k, strings.Join(testKeys, ", "))
		}
	}
	type plain fileTest
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*t = fileTest(p)
	t.line = n.Line
	// yaml.v3 hangs a comment above a sequence entry on the mapping node,
	// or, for the first entry under tests:, on its first key.
	head := n.HeadComment
	if head == "" && len(n.Content) > 0 {
		head = n.Content[0].HeadComment
	}
	t.comment = commentBlock(head)
	return nil
}

// commentBlock reads the last block of # comments, without its markers. A
// blank line cuts off what came before, as in policy.File.Comment.
func commentBlock(s string) string {
	var block []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			block = nil
			continue
		}
		line = strings.TrimSpace(strings.TrimLeft(line, "#"))
		if line != "" {
			block = append(block, line)
		}
	}
	return strings.Join(block, " ")
}

// Probes a test may force, and those that come later (#145).
var (
	probes      = []string{"tcp", "http", "udp", "icmp"}
	laterProbes = []string{"https", "postgres"}
)

// whenKeys are the conditions a test may pin. The lab can build an OS;
// the rest come with posture (M4).
var whenKeys = []string{"os"}

// ReadDir reads every tests/*.yaml file in a project, sorted by name. A
// missing tests/ folder is an empty suite.
func ReadDir(dir string) ([]Test, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "tests", "*.yaml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	var all []Test
	var errs []error
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // G304: the user's own project
		if err != nil {
			return nil, fmt.Errorf("tests: %w", err)
		}
		rel, _ := filepath.Rel(dir, p)
		ts, err := ReadFile(b, filepath.ToSlash(rel))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		all = append(all, ts...)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return all, nil
}

// ReadFile reads one test file strictly: an unknown key, a second YAML
// document, or a test that doesn't make sense is an error naming the file
// and line.
func ReadFile(b []byte, name string) ([]Test, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var doc fileDoc
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: empty; want version: 1 and tests", name)
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var more yaml.Node
	if err := dec.Decode(&more); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: more than one YAML document; want one", name)
	}
	if doc.Version != FileVersion {
		return nil, fmt.Errorf("%s: version %d; this tailsuite reads version %d", name, doc.Version, FileVersion)
	}
	var out []Test
	var errs []error
	for _, ft := range doc.Tests {
		where := fmt.Sprintf("%s:%d", name, ft.line)
		bad := func(format string, args ...any) {
			errs = append(errs, fmt.Errorf("%s: test %q: "+format, append([]any{where, ft.Name}, args...)...))
		}
		switch {
		case strings.TrimSpace(ft.Name) == "":
			errs = append(errs, fmt.Errorf("%s: a test needs a name", where))
			continue
		case ft.From == "" || ft.To == "":
			bad("needs from and to")
		case ft.Probe == "icmp" && ft.SSH == "":
			if ft.Port != 0 {
				bad("port %d with probe: icmp; a ping has no port", ft.Port)
			}
		case ft.SSH != "" && ft.Port == 0:
			ft.Port = 22 // an SSH test's port, unless it says otherwise
		case ft.Port < 1 || ft.Port > 65535:
			bad("port %d; want 1 to 65535", ft.Port)
		}
		switch {
		case ft.SSH != "":
			if ft.Expect != Allow && ft.Expect != Deny && ft.Expect != Check {
				bad("expect %q; an SSH test expects allow, deny or check", ft.Expect)
			}
			if ft.Probe != "" {
				bad("an SSH test has no probe: its probe is SSH")
			}
		case ft.Expect != Allow && ft.Expect != Deny:
			bad("expect %q; want allow or deny (check is for SSH tests)", ft.Expect)
		}
		switch {
		case ft.Probe == "" || slices.Contains(probes, ft.Probe):
		case slices.Contains(laterProbes, ft.Probe):
			bad("probe %q isn't supported yet (#145); want one of %s", ft.Probe, strings.Join(probes, ", "))
		default:
			bad("probe %q; want one of %s", ft.Probe, strings.Join(probes, ", "))
		}
		var protocols []string // without a probe, only lab.yaml says: see Build
		switch {
		case ft.SSH != "":
			protocols = []string{"tcp"}
		case ft.Probe != "":
			protocols = []string{transport(ft.Probe)}
		}
		for k := range ft.When {
			if !slices.Contains(whenKeys, k) {
				bad("when: %q; want %s (posture attributes come in M4)", k, strings.Join(whenKeys, ", "))
			}
		}
		for _, l := range ft.Labels {
			if strings.Contains(l, ":") {
				bad("label %q: a label with \":\" is tailsuite's own (source:, probe:, needs:)", l)
			}
		}
		out = append(out, Test{
			Name: ft.Name, Labels: ft.Labels, From: ft.From, To: ft.To, Port: ft.Port,
			Probe: ft.Probe, SSH: ft.SSH, Expect: ft.Expect, When: ft.When,
			Source: SourceTests, Where: where, Comment: ft.comment, Protocols: protocols,
		})
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return out, nil
}
