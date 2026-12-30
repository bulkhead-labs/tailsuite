package spellings

import "github.com/bulkhead-labs/tailsuite/internal/engine"

// aliceReaches is a grant that opens the usual path, and everyoneReaches one
// that opens it whoever asks: a part goes beside one when the odd text is
// elsewhere.
const (
	aliceReaches    = `"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:22"]}]`
	everyoneReaches = `"grants": [{"src": ["*"], "dst": ["*"], "ip": ["tcp:22"]}]`
)

// allowAll is what a rule from a name to every device would be, if the name
// were every device too.
const allowAll = `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`

// Every kind of source and destination in 0056's closed list.
var (
	srcLogin     = value{kind: login, plain: "alice@example.com", gone: "bob@example.com"}
	srcGroup     = value{kind: group, plain: "group:eng", gone: "group:ops"}
	srcEveryone  = value{kind: wildcard, plain: "*", gone: "bob@example.com"}
	srcDangerAll = value{kind: dangerAll, plain: "autogroup:danger-all", gone: "bob@example.com", needs: "autogroup autogroup:danger-all"}
	srcAdmin     = value{kind: autogroup, plain: "autogroup:admin", gone: "tag:db", needs: engine.RoleAutogroups}
	sources      = []value{
		srcLogin,
		srcGroup,
		{kind: tag, plain: "tag:db", gone: "tag:prod", from: "db"},
		srcEveryone,
		srcDangerAll,
		{kind: host, plain: "lap", gone: "far", needs: engine.PinnedIPv4},
		{kind: address, plain: "100.64.0.1", gone: "100.64.0.2", needs: engine.PinnedIPv4},
		{kind: addresses, plain: "100.64.0.0/10", gone: "192.0.2.0/24", unpinned: true},
		{kind: autogroup, plain: "autogroup:member", gone: "tag:db", needs: engine.AutogroupMember},
		{kind: autogroup, plain: "autogroup:tagged", gone: "bob@example.com", needs: engine.AutogroupTagged, from: "db"},
		srcAdmin,
	}

	dstTag       = value{kind: tag, plain: "tag:prod", gone: "tag:db"}
	dstEveryone  = value{kind: wildcard, plain: "*", gone: "tag:db"}
	dstHost      = value{kind: host, plain: "web", gone: "far", needs: engine.PinnedIPv4}
	dstAddress   = value{kind: address, plain: "100.64.0.10", gone: "100.64.0.2", needs: engine.PinnedIPv4}
	dstAddresses = value{kind: addresses, plain: "100.64.0.0/10", gone: "192.0.2.0/24", unpinned: true}
	destinations = []value{
		dstTag,
		dstEveryone,
		dstHost,
		dstAddress,
		dstAddresses,
		{kind: autogroup, plain: "autogroup:self", gone: "tag:db", needs: engine.AutogroupMember, to: "tablet"},
	}

	onPort22 = value{kind: aclPorts, plain: "22", gone: "9"}
	overTCP  = value{kind: proto, plain: "tcp", gone: "udp"}
)

var ruleParts = []part{
	{at: "grants.src", required: true, values: sources,
		policy: `{"grants": [{"src": ["§"], "dst": ["tag:prod"], "ip": ["tcp:22"]}]}`},
	{at: "grants.dst", required: true, values: destinations,
		policy: `{"grants": [{"src": ["alice@example.com"], "dst": ["§"], "ip": ["tcp:22"]}]}`},
	{at: "grants.ip", required: true, values: []value{
		{kind: grantPorts, plain: "tcp:22", gone: "tcp:9"},
		{kind: grantPorts, plain: "22", gone: "9"},
		{kind: grantPorts, plain: "*", gone: "9"},
	}, policy: `{"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["§"]}]}`},

	// The three parts of an allow-all grant, which is all the headline looks for.
	{at: "grants.src", required: true, values: []value{srcEveryone, srcDangerAll},
		policy: `{"grants": [{"src": ["§"], "dst": ["*"], "ip": ["*"]}]}`},
	{at: "grants.dst", required: true, values: []value{dstEveryone},
		policy: `{"grants": [{"src": ["*"], "dst": ["§"], "ip": ["*"]}]}`},
	{at: "grants.ip", required: true, values: []value{{kind: grantPorts, plain: "*", gone: "9"}},
		policy: `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["§"]}]}`},

	// The docs give an ACL one action, so nothing valid is its opposite.
	{at: "acls.action", required: true, values: []value{{kind: word, plain: "accept"}}, odd: []string{"drop", "deny", "check"},
		policy: `{"acls": [{"action": "§", "src": ["*"], "dst": ["*:*"]}]}`},
	{at: "acls.proto", values: []value{overTCP},
		policy: `{"acls": [{"action": "accept", "proto": "§", "src": ["alice@example.com"], "dst": ["tag:prod:22"]}]}`},
	{at: "acls.src", required: true, values: sources,
		policy: `{"acls": [{"action": "accept", "src": ["§"], "dst": ["tag:prod:22"]}]}`},
	{at: "acls.users", required: true, values: sources,
		policy: `{"acls": [{"action": "accept", "users": ["§"], "ports": ["tag:prod:22"]}]}`},
	{at: "acls.dst", required: true, values: destinations,
		policy: `{"acls": [{"action": "accept", "src": ["alice@example.com"], "dst": ["§:22"]}]}`},
	{at: "acls.ports", required: true, values: destinations,
		policy: `{"acls": [{"action": "accept", "users": ["alice@example.com"], "ports": ["§:22"]}]}`},
	{at: "acls.dst", values: []value{onPort22},
		policy: `{"acls": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod:§"]}]}`},
	{at: "acls.ports", values: []value{onPort22},
		policy: `{"acls": [{"action": "accept", "users": ["alice@example.com"], "ports": ["tag:prod:§"]}]}`},

	// The parts of an allow-all ACL. With a protocol it isn't one, unless nobody
	// can read which.
	{at: "acls.src", required: true, values: []value{srcEveryone, srcDangerAll},
		policy: `{"acls": [{"action": "accept", "src": ["§"], "dst": ["*:*"]}]}`},
	{at: "acls.dst", required: true, values: []value{dstEveryone},
		policy: `{"acls": [{"action": "accept", "src": ["*"], "dst": ["§:*"]}]}`},
	{at: "acls.dst", values: []value{{kind: aclPorts, plain: "*", gone: "9"}},
		policy: `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:§"]}]}`},
	{at: "acls.proto", values: []value{overTCP}, could: allowAll,
		policy: `{"acls": [{"action": "accept", "proto": "§", "src": ["*"], "dst": ["*:*"]}]}`},
}
