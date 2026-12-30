package spellings

import "github.com/bulkhead-labs/tailsuite/internal/engine"

var exitNodeParts = []part{
	{at: "autoApprovers.exitNode", needs: engine.Routing,
		policy: `{"autoApprovers": {"exitNode": ["tag:prod"]}}`},
	{at: "grants.dst", needs: engine.Routing,
		policy: `{"grants": [{"src": ["alice@example.com"], "dst": ["autogroup:internet"], "ip": ["*"]}]}`},
}
