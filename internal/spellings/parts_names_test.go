package spellings

import "github.com/bulkhead-labs/tailsuite/internal/engine"

// ownersApart is why no path depends on tagOwners.
const ownersApart = "a device's tags come from the tailnet's description, whoever may give them"

// ownedTags is why a login depends on which tags have owners, where a path
// doesn't.
const ownedTags = "an ssh rule can only name a tag that's defined here (0065)"

var nameParts = []part{
	{at: "groups", required: true, values: []value{srcLogin},
		policy: `{"groups": {"group:eng": ["§"]}, "grants": [{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:22"]}]}`},
	{at: "groups key", values: []value{srcGroup},
		policy: `{"groups": {"§": ["alice@example.com"]}, "grants": [{"src": ["group:eng"], "dst": ["tag:prod"], "ip": ["tcp:22"]}]}`},
	{at: "hosts", required: true, values: []value{dstAddress, dstAddresses},
		policy: `{"hosts": {"web": "§"}, "grants": [{"src": ["alice@example.com"], "dst": ["web"], "ip": ["tcp:22"]}]}`},
	{at: "hosts key", values: []value{dstHost},
		policy: `{"hosts": {"§": "100.64.0.10"}, "grants": [{"src": ["alice@example.com"], "dst": ["web"], "ip": ["tcp:22"]}]}`},

	// What a rule's name stands for, in a rule that would be allow-all if it were
	// every device.
	{at: "groups", required: true, odd: []string{"*", "autogroup:member"}, could: allowAll,
		values: []value{{kind: everybody, plain: "alice@example.com", gone: "bob@example.com"}},
		policy: `{"groups": {"group:eng": ["§"]}, "grants": [{"src": ["group:eng"], "dst": ["*"], "ip": ["*"]}]}`},
	{at: "hosts", required: true, odd: []string{"*", "autogroup:member"}, could: allowAll,
		values: []value{{kind: everybody, plain: "100.64.0.1", gone: "192.0.2.1", needs: engine.PinnedIPv4}},
		policy: `{"hosts": {"lap": "§"}, "grants": [{"src": ["lap"], "dst": ["*"], "ip": ["*"]}]}`},
	{at: "ipsets", required: true, odd: []string{"*", "add *", "autogroup:member"}, could: allowAll,
		values: []value{{kind: everybody, plain: "add 100.64.0.1", gone: "add 192.0.2.1", needs: engine.IPSets}},
		policy: `{"ipsets": {"ipset:x": ["§"]}, "grants": [{"src": ["ipset:x"], "dst": ["*"], "ip": ["*"]}]}`},
	{at: "ipsets key", could: allowAll,
		values: []value{{kind: everybody, plain: "ipset:x", gone: "ipset:y", needs: engine.IPSets}},
		policy: `{"ipsets": {"§": ["add 100.64.0.1"]}, "grants": [{"src": ["ipset:x"], "dst": ["*"], "ip": ["*"]}]}`},

	{at: "tagOwners", apart: ownersApart, unseen: true, values: []value{srcLogin, srcGroup, {kind: autogroup, plain: "autogroup:admin", gone: "autogroup:owner"}},
		policy: `{"tagOwners": {"tag:prod": ["§"], "tag:db": []}, ` + aliceReaches + `}`},
	{at: "tagOwners key", loginsOnly: ownedTags, values: []value{{kind: tag, plain: "tag:prod", gone: "tag:other"}},
		policy: `{"tagOwners": {"§": ["alice@example.com"], "tag:db": []}, ` + aliceReaches + `}`},
}
