package scripts

import (
	"os"
	"regexp"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/headscale"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
)

// milestoneRow is a row of the table in docs/plan.md: its milestone and status.
var milestoneRow = regexp.MustCompile(`(?m)^\| \*\*(M\d+)\*\* \| [^|]+ \| (Not started|In progress|Done) \|`)

// `tailsuite capabilities` says which milestone brings what an engine refuses.
// Once that milestone is Done, the row has to say something else (#216). It's
// here, and not beside the engines, because the Nix build tests those without
// the docs.
func TestNothingIsPromisedByADoneMilestone(t *testing.T) {
	plan, err := os.ReadFile("../docs/plan.md")
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, row := range milestoneRow.FindAllStringSubmatch(string(plan), -1) {
		status[row[1]] = row[2]
	}
	if len(status) < 7 || status["M1"] != "Done" {
		t.Fatalf("read these from the table of milestones in docs/plan.md: %v", status)
	}
	promises := 0
	for _, e := range []engine.Engine{headscale.New(headscale.Config{}), tailscale.New(tailscale.Config{})} {
		for _, row := range e.Capabilities() {
			if row.Milestone == "" {
				continue
			}
			promises++
			if s := status[row.Milestone]; s != "Not started" && s != "In progress" {
				t.Errorf("%s: %s is %s, and becomes %s in %s, which docs/plan.md calls %q", e.Name(), row.Capability, row.Support, row.Target, row.Milestone, s)
			}
		}
	}
	if promises == 0 {
		t.Error("no row names a milestone, so this checks nothing")
	}
}
