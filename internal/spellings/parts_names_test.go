package spellings

// ownersApart is why no path depends on tagOwners.
const ownersApart = "a device's tags come from the tailnet's description, whoever may give them"

var nameParts = []part{
	{at: "groups", required: true, values: []value{srcLogin},
		policy: `{"groups": {"group:eng": ["§"]}, "grants": [{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:22"]}]}`},
	{at: "groups key", values: []value{srcGroup},
		policy: `{"groups": {"§": ["alice@example.com"]}, "grants": [{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:22"]}]}`},
	{at: "hosts", required: true, values: []value{dstAddress, dstAddresses},
		policy: `{"hosts": {"web": "§"}, "grants": [{"src": ["alice@example.com"], "dst": ["web"], "ip": ["tcp:22"]}]}`},
	{at: "hosts key", values: []value{dstHost},
		policy: `{"hosts": {"§": "100.64.0.10"}, "grants": [{"src": ["alice@example.com"], "dst": ["web"], "ip": ["tcp:22"]}]}`},
	{at: "tagOwners", apart: ownersApart, unseen: true, values: []value{srcLogin, srcGroup, {kind: autogroup, plain: "autogroup:admin", gone: "autogroup:owner"}},
		policy: `{"tagOwners": {"tag:prod": ["§"], "tag:db": []}, ` + aliceReaches + `}`},
	{at: "tagOwners key", apart: ownersApart, unseen: true, values: []value{{kind: tag, plain: "tag:prod", gone: "tag:other"}},
		policy: `{"tagOwners": {"§": ["alice@example.com"], "tag:db": []}, ` + aliceReaches + `}`},
}
