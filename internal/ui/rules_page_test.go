//go:build ui

package ui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// What the page says of a rule is what the planner reads, for every form of
// rule in ruleCases and every place the page names one. It needs Docker on
// Linux:
//
//	go test -tags ui -run TestRuleWordsOnThePage ./internal/ui/
func TestRuleWordsOnThePage(t *testing.T) {
	type pageCase struct {
		ruleCase
		View View `json:"view"`
	}
	var cases []pageCase
	for _, c := range ruleCases() {
		cases = append(cases, pageCase{c, c.view(t)})
	}
	b, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // G302: the browser container reads it as another user
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cases.json"), b, 0o644); err != nil { //nolint:gosec // G306: as above
		t.Fatal(err)
	}
	s, err := Start(Options{View: cases[0].View, Results: filepath.Join(dir, "results.json")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	link, _, err := s.NewLink()
	if err != nil {
		t.Fatal(err)
	}
	inBrowser(t, "rules.py", dir, link)
}
