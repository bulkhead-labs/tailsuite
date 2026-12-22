package journey

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"
)

// QuarantineEntry is one quarantined journey step. It always names an
// open issue URL and a known test/step name; it is reported SKIPPED with
// the issue, never silently retried.
type QuarantineEntry struct {
	Test  string `yaml:"test" json:"test"`
	Issue string `yaml:"issue" json:"issue"`
	Added string `yaml:"added" json:"added"`
}

// Quarantine is tests/quarantine.yaml's content.
type Quarantine struct {
	Version     int               `yaml:"version" json:"version"`
	Quarantined []QuarantineEntry `yaml:"quarantined" json:"quarantined"`
}

var issueURLRE = regexp.MustCompile(`^https://github\.com/bulkhead-labs/tailsuite/issues/[1-9][0-9]*$`)

// LoadQuarantine reads and validates a quarantine YAML file's shape. An
// empty or absent quarantined list is allowed.
func LoadQuarantine(path string) (*Quarantine, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: path is the caller's quarantine file (tests/quarantine.yaml or test temp dir)
	if err != nil {
		return nil, err
	}
	return ParseQuarantine(b)
}

// ParseQuarantine parses tests/quarantine.yaml. Unknown fields are
// refused so a typo can't silently drop a quarantine entry.
func ParseQuarantine(b []byte) (*Quarantine, error) {
	var q Quarantine
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&q); err != nil {
		return nil, fmt.Errorf("quarantine: %w", err)
	}
	if q.Version != 1 {
		return nil, fmt.Errorf("quarantine: version is %d, want 1", q.Version)
	}
	for i, e := range q.Quarantined {
		if e.Test == "" {
			return nil, fmt.Errorf("quarantine entry %d: test is empty", i)
		}
		if !issueURLRE.MatchString(e.Issue) {
			return nil, fmt.Errorf("quarantine entry %d (%s): issue %q is not an open-issue URL https://github.com/bulkhead-labs/tailsuite/issues/<n>", i, e.Test, e.Issue)
		}
		if _, err := time.Parse("2006-01-02", e.Added); err != nil {
			return nil, fmt.Errorf("quarantine entry %d (%s): added %q is not YYYY-MM-DD", i, e.Test, e.Added)
		}
	}
	return &q, nil
}

// Validate checks every entry names a known required step and has no
// duplicate test, plus an issue URL and date. Callers that need "open"
// check the issue state; this offline validation proves the URL is an
// issue URL on tailsuite, never a pull request or another repository.
func (q *Quarantine) Validate(known []string) error {
	if q == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, e := range q.Quarantined {
		if !slices.Contains(known, e.Test) {
			return fmt.Errorf("quarantine: unknown test %q (known: %v)", e.Test, known)
		}
		if seen[e.Test] {
			return fmt.Errorf("quarantine: %s is listed more than once", e.Test)
		}
		seen[e.Test] = true
	}
	return nil
}

// Entry returns the quarantine entry for test, if any.
func (q *Quarantine) Entry(test string) (QuarantineEntry, bool) {
	if q == nil {
		return QuarantineEntry{}, false
	}
	for _, e := range q.Quarantined {
		if e.Test == test {
			return e, true
		}
	}
	return QuarantineEntry{}, false
}

// ErrIssueNotOpen is reserved for callers that check the issue online; the
// offline parser only proves the URL's shape.
var ErrIssueNotOpen = errors.New("quarantined issue is not open")
