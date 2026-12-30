package spellings

import "github.com/bulkhead-labs/tailsuite/internal/engine"

// unreadParts are what no engine does yet and no milestone's file above is
// for, and what changes no path.
var unreadParts = []part{
	{at: "grants.via", needs: engine.Routing, without: `{` + aliceReaches + `}`,
		policy: `{"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:22"], "via": ["tag:db"]}]}`},
	{at: "grants.app", needs: engine.AppGrants, without: `{` + aliceReaches + `}`,
		policy: `{"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:22"], "app": {"example.com/cap/x": [{}]}}]}`},
	{at: "grants.srcPosture", needs: engine.Posture, without: `{` + aliceReaches + `}`,
		policy: `{"grants": [{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:22"], "srcPosture": ["posture:up"]}]}`},
	{at: "acls.srcPosture", needs: engine.Posture, without: `{"acls": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod:22"]}]}`,
		policy: `{"acls": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod:22"], "srcPosture": ["posture:up"]}]}`},
	{at: "postures", needs: engine.Posture,
		policy: `{"postures": {"posture:up": ["node:os == 'linux'"]}}`},
	{at: "defaultSrcPosture", needs: engine.Posture,
		policy: `{"defaultSrcPosture": ["posture:up"]}`},
	{at: "ipsets", needs: engine.IPSets,
		policy: `{"ipsets": {"ipset:x": ["add 192.0.2.0/24"]}}`},
	{at: "grants.dst", needs: engine.IPSets,
		policy: `{"grants": [{"src": ["alice@example.com"], "dst": ["ipset:x"], "ip": ["tcp:22"]}]}`},
	{at: "grants.src", needs: engine.AutogroupShared,
		policy: `{"grants": [{"src": ["autogroup:shared"], "dst": ["tag:prod"], "ip": ["tcp:22"]}]}`},
	{at: "grants.dst", needs: engine.PinnedIPv6,
		policy: `{"grants": [{"src": ["alice@example.com"], "dst": ["fd7a:115c:a1e0::a"], "ip": ["tcp:22"]}]}`},
	{at: "autoApprovers.services", needs: engine.Services,
		policy: `{"autoApprovers": {"services": {"svc:web": ["tag:prod"]}}}`},
	{at: "attrConfig", needs: engine.AttrConfig,
		policy: `{"attrConfig": {"custom:tier": {"type": "string"}}}`},
	{at: "externalTailnets", needs: engine.ExternalTailnets,
		policy: `{"externalTailnets": {"example.org": {"externalID": "x", "allowIncomingConnections": true}}}`},
	{at: "disableIPv4", needs: engine.IPv4Disabled,
		policy: `{"disableIPv4": true}`},
	{at: "derpMap", apart: "a lab has relays of its own, and a relay passes on only what the policy allows",
		policy: `{"derpMap": {"OmitDefaultRegions": true}}`},
	{at: "oneCGNATRoute", apart: "it picks the routes a client gives its own computer, not who reaches what",
		policy: `{"oneCGNATRoute": "mac-always"}`},
	{at: "randomizeClientPort", apart: "it picks the port WireGuard listens on, not who reaches what",
		policy: `{"randomizeClientPort": true}`},
}
