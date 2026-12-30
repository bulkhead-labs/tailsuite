package spellings

import "github.com/bulkhead-labs/tailsuite/internal/engine"

const (
	// approversApart is why no path depends on the route approvers.
	approversApart = "a route is on when tofu/ lists it, whoever may approve it (0066)"
	// aliceTested is aliceReaches, with a test of the policy's own that opens it.
	aliceTested = aliceReaches + `, "tests": [{"src": "alice@example.com", "accept": ["tag:prod:22"]}]`
)

var routeParts = []part{
	{at: "autoApprovers.routes", apart: approversApart, values: []value{
		srcLogin, srcGroup, {kind: tag, plain: "tag:prod", gone: "tag:db"}},
		// Nobody has said that an approver can be every device.
		odd:    []string{"*", "autogroup:danger-all", "autogroup:self", "ipset:x", "web", "100.64.0.10"},
		policy: `{"autoApprovers": {"routes": {"192.0.2.0/24": ["§"]}}, ` + aliceTested + `}`},
	{at: "autoApprovers.routes key", apart: approversApart, values: []value{{kind: subnet, plain: "192.0.2.0/24", gone: "198.51.100.0/24"}},
		policy: `{"autoApprovers": {"routes": {"§": ["tag:prod"]}}, ` + aliceTested + `}`},
	{at: "grants.dst", required: true, values: behindARouter,
		policy: `{"grants": [{"src": ["alice@example.com"], "dst": ["§"], "ip": ["tcp:22"]}]}`},
	{at: "acls.dst", required: true, values: behindARouter,
		policy: `{"acls": [{"action": "accept", "src": ["alice@example.com"], "dst": ["§:22"]}]}`},
	{at: "hosts", required: true, values: behindARouter,
		policy: `{"hosts": {"office": "§"}, "grants": [{"src": ["alice@example.com"], "dst": ["office"], "ip": ["tcp:22"]}]}`},
}

// behindARouter are the forms that name a machine on a LAN: its range, a wider one,
// and its address. The range's neighbour names nobody.
var behindARouter = []value{
	{kind: lanAddress, plain: "10.20.0.0/24", gone: "10.21.0.0/24", needs: engine.SubnetRoutes, to: machine},
	{kind: lanAddress, plain: "10.0.0.0/8", gone: "10.20.0.0/29", needs: engine.SubnetRoutes, to: machine},
	{kind: lanAddress, plain: "10.20.0.15", gone: "10.20.0.16", needs: engine.SubnetRoutes, to: machine},
}
