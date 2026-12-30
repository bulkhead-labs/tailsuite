// Package sshlogins holds the SSH logins that both engines are held to, and the
// check that tries them on real servers (#221). Only tests use it, those of both
// engines, so the two are held to the same table.
package sshlogins

import (
	"fmt"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
)

// Policy is the policy the logins are tried under. It's synthetic, and written as
// a user would: an engine applies its own copy of it.
const Policy = `// Synthetic.
{
	"tagOwners": {"tag:prod": [], "tag:db": [], "tag:kiosk": []},
	"grants": [
		{"src": ["alice@example.com", "bob@example.com", "tag:kiosk"], "dst": ["tag:prod"], "ip": ["tcp:22"]},
		{"src": ["tag:prod"], "dst": ["tag:db"], "ip": ["tcp:22"]},
		{"src": ["alice@example.com"], "dst": ["tag:db"], "ip": ["tcp:5432"]},
		{"src": ["alice@example.com"], "dst": ["alice@example.com"], "ip": ["tcp:22"]},
	],
	"ssh": [
		{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod", "tag:db"], "users": ["root"], "acceptEnv": ["GIT_*"]},
		{"action": "accept", "src": ["bob@example.com"], "dst": ["tag:prod"], "users": ["autogroup:nonroot"]},
		{"action": "accept", "src": ["bob@example.com"], "dst": ["tag:db"], "users": ["root"]},
		{"action": "accept", "src": ["tag:prod"], "dst": ["tag:db"], "users": ["root"]},
		{"action": "accept", "src": ["alice@example.com"], "dst": ["alice@example.com"], "users": ["alice"]},
		{"action": "check", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["ops"]},
	],
}`

// Plan is the lab's devices. vault is a server that nobody may reach, with a tag
// that the policy never defines: tags come from tofu/, so a project can have one.
func Plan() engine.LabPlan {
	return engine.LabPlan{Devices: []engine.PlanDevice{
		{Name: "laptop", User: "alice@example.com"},
		{Name: "desk", User: "alice@example.com", SSH: true},
		{Name: "phone", User: "bob@example.com"},
		{Name: "kiosk", Tags: []string{"tag:kiosk"}},
		{Name: "server", Tags: []string{"tag:prod"}, SSH: true},
		{Name: "db", Tags: []string{"tag:db"}, SSH: true},
		{Name: "vault", Tags: []string{"tag:vault"}, SSH: true},
	}}
}

// Row is one login. Whether it's let in takes two answers from the policy, and
// each has a field of its own.
type Row struct {
	From, To, As string
	// Open says the network rules open TCP 22 on To to From.
	Open bool
	// Named says an ssh rule lets From log in as As.
	Named bool
	// Check says that rule demands an SSH check. Tailscale takes no such rule for
	// a tagged source, so only headscale runs these.
	Check bool
	// Says is how the server refuses the login, when it does.
	Says string
}

// Rows lists them.
func Rows() []Row {
	return []Row{
		{From: "laptop", To: "server", As: "root", Open: true, Named: true},
		{From: "phone", To: "server", As: "deploy", Open: true, Named: true}, // by autogroup:nonroot
		{From: "phone", To: "server", As: "root", Open: true, Says: `does not permit you to SSH as user "root"`},
		{From: "kiosk", To: "server", As: "root", Open: true, Says: "does not permit you to SSH to this node"},
		{From: "server", To: "db", As: "root", Open: true, Named: true},
		{From: "laptop", To: "db", As: "root", Named: true}, // another port of it is open
		{From: "phone", To: "db", As: "root", Named: true},  // no port of it is
		{From: "laptop", To: "desk", As: "alice", Open: true, Named: true},
		{From: "laptop", To: "server", As: "ops", Open: true, Named: true, Check: true},
	}
}

// Accepted says whether the login must get in.
func (r Row) Accepted() bool { return r.Open && r.Named && !r.Check }

// Name is the row on one line, with what must become of it.
func (r Row) Name() string {
	must := "accepted"
	switch {
	case !r.Open:
		must = "refused at the network"
	case r.Check:
		must = "check demanded"
	case !r.Named:
		must = "refused at the SSH rule"
	}
	return fmt.Sprintf("%s to %s as %s: %s", r.From, r.To, r.As, must)
}
