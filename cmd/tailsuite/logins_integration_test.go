//go:build integration

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/agentbin"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshlogins"
)

// The table of SSH logins through the command, on a lab of its own: what's said while
// it runs, the JSON, and the page a CI job shows.
func TestSSHLoginsFromTheCommand(t *testing.T) {
	if len(agentbin.Embedded()) == 0 {
		t.Fatal(agentbin.ErrNotEmbedded)
	}
	dir := loginsProject(t)
	if code, _, errOut := runCmd(t, "upgrade", "tofu", "--dir", dir); code != 0 {
		t.Fatalf("upgrade tofu: %d %s", code, errOut)
	}
	page := filepath.Join(t.TempDir(), "page.md")
	code, out, errOut := runCmd(t, "test", "--dir", dir, "--json", "--markdown", page)
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, errOut, out)
	}
	if n := strings.Count(errOut, "Trying SSH logins: 144 in all, 5m0s at most.\n"); n != 1 {
		t.Errorf("says %d times that the logins start:\n%s", n, errOut)
	}
	r := results(t, out)
	table := map[string]string{}
	for _, l := range r.Logins.Cells {
		table[l.From+">"+l.To+" "+l.Login] = strings.TrimSpace(string(l.State) + " " + l.StoppedAt)
	}
	for _, problem := range sshlogins.TableProblems(table, true) {
		t.Error(problem)
	}
	b, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nSSH logins: 11 accepted, 2 asked for a check, 131 refused by the policy (23 at the SSH rule, 108 at the network), 0 not proven.\n",
		"\n" + strings.ReplaceAll(r.Headline.Logins, "'", "&#39;") + "\n",
		"\nLogins over Tailscale SSH: 11 accepted, 2 check demanded, 23 refused at the SSH rule, 108 refused at the network, 0 not proven\n",
		"\n  server as root            accepted from desk, laptop; refused at the SSH rule from kiosk, phone; refused at the network from db, vault (control: ",
		"\n  server as ops             accepted from phone; check demanded from desk, laptop; refused at the SSH rule from kiosk; refused at the network from db, vault (control: ",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the page lacks %q:\n%s", want, b)
		}
	}
}
