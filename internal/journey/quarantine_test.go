package journey

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQuarantineParsing(t *testing.T) {
	q, err := ParseQuarantine([]byte(`version: 1
quarantined:
  - test: test_json
    issue: https://github.com/bulkhead-labs/tailsuite/issues/13
    added: 2026-12-22
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Validate(RequiredStepNames()); err != nil {
		t.Fatal(err)
	}
	if e, ok := q.Entry("test_json"); !ok || e.Issue != issueURL(13) {
		t.Errorf("entry = %+v, %v", e, ok)
	}
	if _, ok := q.Entry("init_template"); ok {
		t.Error("found absent entry")
	}

	for name, body := range map[string]string{
		"bad version":      "version: 2\nquarantined: []\n",
		"pull request URL": "version: 1\nquarantined:\n  - {test: test_json, issue: 'https://github.com/bulkhead-labs/tailsuite/pull/13', added: 2026-12-22}\n",
		"other repo URL":   "version: 1\nquarantined:\n  - {test: test_json, issue: 'https://github.com/other/repo/issues/13', added: 2026-12-22}\n",
		"bad date":         "version: 1\nquarantined:\n  - {test: test_json, issue: 'https://github.com/bulkhead-labs/tailsuite/issues/13', added: '22/12/2026'}\n",
		"empty test":       "version: 1\nquarantined:\n  - {test: '', issue: 'https://github.com/bulkhead-labs/tailsuite/issues/13', added: 2026-12-22}\n",
		"unknown field":    "version: 1\nquarantined: []\nextra: 1\n",
	} {
		if _, err := ParseQuarantine([]byte(body)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	unknown, err := ParseQuarantine([]byte(`version: 1
quarantined:
  - test: not_a_step
    issue: https://github.com/bulkhead-labs/tailsuite/issues/13
    added: 2026-12-22
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := unknown.Validate(RequiredStepNames()); err == nil || !strings.Contains(err.Error(), "unknown test") {
		t.Errorf("unknown test validation = %v", err)
	}
}

// The committed quarantine file parses, names known steps, and uses an
// issue URL. Its entry list is intentionally empty today; when an entry is
// added, this test keeps it honest.
func TestRepoQuarantineFile(t *testing.T) {
	path := filepath.Join("..", "..", "tests", "quarantine.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	q, err := LoadQuarantine(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Validate(RequiredStepNames()); err != nil {
		t.Fatal(err)
	}
	for _, e := range q.Quarantined {
		if !strings.HasPrefix(e.Issue, "https://github.com/bulkhead-labs/tailsuite/issues/") {
			t.Errorf("entry %s issue = %q", e.Test, e.Issue)
		}
	}
}
