package spellings

import "github.com/bulkhead-labs/tailsuite/internal/engine"

const (
	// exitApart is why no path depends on an exit node's approvers.
	exitApart = "an exit node is on when tofu/ lists 0.0.0.0/0 for it, whoever may approve it (0071)"
	// aliceOut opens the internet to alice, with a test of the policy's own.
	aliceOut = `"grants": [{"src": ["alice@example.com"], "dst": ["autogroup:internet"], "ip": ["tcp:22"]}],
		"tests": [{"src": "alice@example.com", "proto": "tcp", "accept": ["autogroup:internet:22"]}]`
)

// someAddresses name some of the internet's addresses, or all those of one family.
// The lab has one address in place of them all, so nobody can tell.
var someAddresses = []string{"0.0.0.0/0", "::/0", "198.51.100.0/24", "203.0.113.2", "127.0.0.0/8", "2001:db8::/32", "0.0.0.0/1", "198.51.100.1-198.51.100.9", "internet", "ipset:x", "svc:web"}

// toInternet are the two forms that open a path to the internet.
var toInternet = []value{
	{kind: autogroup, plain: "autogroup:internet", gone: "tag:db", needs: engine.ExitNodes, to: internet},
	{kind: wildcard, plain: "*", gone: "10.0.0.0/8", to: internet},
}

var exitNodeParts = []part{
	{at: "autoApprovers.exitNode", apart: exitApart, values: []value{
		{kind: login, plain: "alice@example.com", gone: "bob@example.com", to: internet},
		{kind: group, plain: "group:eng", gone: "group:ops", to: internet},
		{kind: tag, plain: "tag:db", gone: "tag:prod", to: internet},
		{kind: autogroup, plain: "autogroup:member", gone: "tag:prod", to: internet, mayRefuse: true}},
		odd:    []string{"*", "autogroup:danger-all", "autogroup:self", "autogroup:internet", "group:nobody", "ipset:x", "web", "100.64.0.10"},
		policy: `{"autoApprovers": {"exitNode": ["§"]}, ` + aliceOut + `}`},
	{at: "grants.dst", required: true, values: toInternet, odd: someAddresses,
		policy: `{"grants": [{"src": ["alice@example.com"], "dst": ["§"], "ip": ["tcp:22"]}]}`},
	{at: "acls.dst", required: true, values: toInternet, odd: someAddresses,
		policy: `{"acls": [{"action": "accept", "src": ["alice@example.com"], "dst": ["§:22"]}]}`},
	{at: "acls.dst", required: true, values: toInternet, odd: someAddresses,
		policy: `{"acls": [{"action": "accept", "src": ["alice@example.com"], "dst": ["§:*"]}]}`},
	// The internet is no source.
	{at: "grants.src", required: true, values: []value{{kind: login, plain: "alice@example.com", gone: "bob@example.com", to: internet}},
		odd:    []string{"autogroup:internet", "autogroup:Internet", "internet"},
		policy: `{"grants": [{"src": ["§"], "dst": ["autogroup:internet"], "ip": ["tcp:22"]}]}`},
	{at: "acls.src", required: true, values: []value{{kind: login, plain: "alice@example.com", gone: "bob@example.com", to: internet}},
		odd:    []string{"autogroup:internet", "autogroup:Internet", "internet"},
		policy: `{"acls": [{"action": "accept", "src": ["§"], "dst": ["autogroup:internet:22"]}]}`},
}
