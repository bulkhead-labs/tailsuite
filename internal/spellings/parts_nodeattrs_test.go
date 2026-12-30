package spellings

import "github.com/bulkhead-labs/tailsuite/internal/engine"

var nodeAttrParts = []part{
	{at: "nodeAttrs.attr", values: []value{{kind: word, plain: "funnel", gone: "nextdns:abc123", needs: engine.Funnel}}, odd: []string{"funnel:443", "funnel-ports"},
		policy: `{"nodeAttrs": [{"target": ["tag:prod"], "attr": ["§"]}], ` + aliceReaches + `}`},
	{at: "nodeAttrs.target", required: true, values: []value{
		{kind: tag, plain: "tag:prod", gone: "tag:db", needs: engine.Funnel},
		{kind: wildcard, plain: "*", gone: "tag:db", needs: engine.Funnel},
	}, policy: `{"nodeAttrs": [{"target": ["§"], "attr": ["funnel"]}], ` + aliceReaches + `}`},
	// The Funnel check says who may turn it on for nobody but an empty list.
	{at: "nodeAttrs.target", required: true, values: []value{{kind: everybody, plain: "tag:prod", nobody: true, needs: engine.Funnel}},
		policy: `{"nodeAttrs": [{"target": ["§"], "attr": ["funnel"]}], ` + aliceReaches + `}`},
	{at: "nodeAttrs.app", needs: engine.NodeAttrs,
		policy: `{"nodeAttrs": [{"target": ["*"], "app": {"example.com/cap/x": [{}]}}]}`},
	{at: "nodeAttrs.ipPool", needs: engine.NodeAttrs,
		policy: `{"nodeAttrs": [{"target": ["*"], "ipPool": ["100.81.0.0/16"]}]}`},
}
