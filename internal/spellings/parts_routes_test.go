package spellings

import "github.com/bulkhead-labs/tailsuite/internal/engine"

var routeParts = []part{
	{at: "autoApprovers.routes", needs: engine.Routing,
		policy: `{"autoApprovers": {"routes": {"192.0.2.0/24": ["tag:prod"]}}}`},
	{at: "grants.dst", needs: engine.Routing, // a subnet no device in the lab is on
		policy: `{"grants": [{"src": ["alice@example.com"], "dst": ["192.0.2.0/24"], "ip": ["*"]}]}`},
}
