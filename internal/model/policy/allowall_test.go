package policy

import "testing"

// Every form in decision 0050's table, and what tailsuite says of it.
func TestAllowAll(t *testing.T) {
	found := func(rule string) AllowAll { return AllowAll{State: AllowAllFound, Rule: rule} }
	noSection := AllowAll{State: AllowAllFound, Cause: CauseNoSection}
	unclear := func(rule, cause string) AllowAll {
		return AllowAll{State: AllowAllUnclear, Rule: rule, Cause: cause}
	}
	notFound := AllowAll{State: AllowAllNotFound}
	grant := func(ip string) string { return `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ` + ip + `}]}` }
	acl := func(rest string) string { return `{"acls": [{"action": "accept", "src": ["*"], ` + rest + `}]}` }

	for _, c := range []struct {
		name, policy string
		want         AllowAll
	}{
		// Found: forms the docs call allow-all.
		{"a grant", grant(`["*"]`), found("/grants/0")},
		{"an ACL", acl(`"dst": ["*:*"]`), found("/acls/0")},
		{"an ACL in the older spelling", `{"acls": [{"action": "accept", "users": ["*"], "ports": ["*:*"]}]}`, found("/acls/0")},
		{"capitalised, as older files are", `{"ACLs": [{"Action": "accept", "Src": ["*"], "Dst": ["*:*"]}]}`, found("/ACLs/0")},
		{"a capitalised grant", `{"Grants": [{"Src": ["*"], "Dst": ["*"], "IP": ["*"]}]}`, found("/Grants/0")},
		{"neither section", `{}`, noSection},
		{"neither section, beside others", `{"groups": {"group:eng": ["alice@example.com"]}, "tests": []}`, noSection},
		{"a grant beside an empty acls", `{"acls": [], "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, found("/grants/0")},
		{"every port, as a range", grant(`["1-65535"]`), found("/grants/0")},
		{"every port, in two ranges of one rule", grant(`["1000-65535", "1-1023"]`), found("/grants/0")},
		{"every port of each protocol", grant(`["tcp:*", "udp:*"]`), found("/grants/0")},
		{"the protocols by number", grant(`["6:*", "17:1-65535"]`), found("/grants/0")},
		{"beside another protocol", grant(`["*", "icmp:*", "132:*"]`), found("/grants/0")},
		{"an ACL's list of ranges", acl(`"dst": ["*:1-79,80-65535"]`), found("/acls/0")},
		{"every port of *, over two entries", acl(`"dst": ["*:1-79", "*:80-65535"]`), found("/acls/0")},
		{"every port of *, beside a name nobody can read", acl(`"dst": ["*@example.com:22", "*:*"]`), found("/acls/0")},
		{"every port of *, beside a name and a port nobody can read", acl(`"dst": ["*@example.com:http", "*:*"]`), found("/acls/0")},
		{"among other sources and destinations", `{"grants": [{"src": ["group:eng", "*"], "dst": ["tag:db", "*"], "ip": ["*"]}], "groups": {"group:eng": []}}`, found("/grants/0")},
		{"an empty via", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "via": []}]}`, found("/grants/0")},
		{"a null via, which the docs say is the same", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "via": null}]}`, found("/grants/0")},
		{"an empty srcPosture", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "srcPosture": []}]}`, found("/grants/0")},
		{"an empty srcPosture turns the default off", `{"defaultSrcPosture": ["posture:p"], "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "srcPosture": []}]}`, found("/grants/0")},
		{"an empty defaultSrcPosture", `{"defaultSrcPosture": [], "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, found("/grants/0")},
		{"with an app too", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "app": {"example.com/cap/x": [{}]}}]}`, found("/grants/0")},
		{"from autogroup:danger-all", `{"grants": [{"src": ["autogroup:danger-all"], "dst": ["*"], "ip": ["*"]}]}`, found("/grants/0")},
		{"the second rule", `{"grants": [{"src": ["tag:a"], "dst": ["*"], "ip": ["*"]}, {"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, found("/grants/1")},
		{"the first of two", `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}], "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, found("/grants/0")},
		{"a rule with no condition, after one with", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "via": ["tag:r"]}, {"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, found("/grants/1")},

		// Can't tell: a condition, or something that can't be read.
		{"a srcPosture", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "srcPosture": ["posture:p"]}]}`, unclear("/grants/0", CausePosture)},
		{"an ACL's srcPosture", acl(`"dst": ["*:*"], "srcPosture": ["posture:p"]`), unclear("/acls/0", CausePosture)},
		{"a capitalised ACL's srcPosture", `{"ACLs": [{"Action": "accept", "Src": ["*"], "Dst": ["*:*"], "SrcPosture": ["posture:p"]}]}`, unclear("/ACLs/0", CausePosture)},
		{"a defaultSrcPosture", `{"defaultSrcPosture": ["posture:p"], "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, unclear("/grants/0", CauseDefaultPosture)},
		{"a defaultSrcPosture with neither section", `{"defaultSrcPosture": ["posture:p"]}`, unclear("", CauseDefaultPosture)},
		{"a via", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "via": ["tag:router"]}]}`, unclear("/grants/0", CauseVia)},
		{"the first of two conditions", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "via": ["tag:r"]}, {"src": ["*"], "dst": ["*"], "ip": ["*"], "srcPosture": ["posture:p"]}]}`, unclear("/grants/0", CauseVia)},
		{"a null srcPosture", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "srcPosture": null}]}`, unclear("/grants/0", CauseNull)},
		{"a null defaultSrcPosture", `{"defaultSrcPosture": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, unclear("/grants/0", CauseNull)},
		{"a null grants", `{"grants": null}`, unclear("", CauseNull)},
		{"a null acls, beside an allow-all grant", `{"acls": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, unclear("", CauseNull)},
		{"a key we don't know in the rule", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "futureField": 1}]}`, unclear("", CauseUnknownKey)},
		{"a section we don't know", `{"futureSection": {}}`, unclear("", CauseUnknownKey)},
		{"an ACL's via, which ACLs don't have", acl(`"dst": ["*:*"], "via": ["tag:r"]`), unclear("", CauseUnknownKey)},
		{"a section written twice", `{"grants": [], "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, unclear("", CauseDuplicateKey)},
		{"a port we can't read", grant(`["http"]`), unclear("/grants/0", CausePorts)},
		{"a port we can't read, beside every port", grant(`["*", "tcp:http"]`), unclear("/grants/0", CausePorts)},
		{"a protocol we don't know", grant(`["quic:*"]`), unclear("/grants/0", CausePorts)},
		{"no protocol before the colon", grant(`[":*"]`), unclear("/grants/0", CausePorts)},
		{"a list of ports, which grants don't have", grant(`["1-79,80-65535"]`), unclear("/grants/0", CausePorts)},
		{"every port, from 0, which the docs don't write", grant(`["0-65535"]`), unclear("/grants/0", CausePorts)},
		{"a range the wrong way round", grant(`["65535-1"]`), unclear("/grants/0", CausePorts)},
		{"a port past the last", grant(`["1-65536"]`), unclear("/grants/0", CausePorts)},
		{"an ACL's protocol we don't know", acl(`"proto": "quic", "dst": ["*:*"]`), unclear("/acls/0", CausePorts)},
		{"an ACL's destination with no port", acl(`"dst": ["*"]`), unclear("/acls/0", CausePorts)},

		// Can't tell: a part that's missing, or in no form the docs give, in a
		// rule that could be allow-all without it (0063).
		{"a source with a space, which headscale trims", `{"grants": [{"src": [" *"], "dst": ["*"], "ip": ["*"]}]}`, unclear("/grants/0", CauseForm)},
		{"a destination with a space", `{"grants": [{"src": ["*"], "dst": ["* "], "ip": ["*"]}]}`, unclear("/grants/0", CauseForm)},
		{"an ACL's destination in brackets", acl(`"dst": ["[*]:*"]`), unclear("/acls/0", CauseForm)},
		{"to autogroup:danger-all, which the docs give as a source only", `{"grants": [{"src": ["*"], "dst": ["autogroup:danger-all"], "ip": ["*"]}]}`, unclear("/grants/0", CauseForm)},
		{"no source", `{"grants": [{"dst": ["*"], "ip": ["*"]}]}`, unclear("/grants/0", CauseForm)},
		{"no destination", `{"grants": [{"src": ["*"], "ip": ["*"]}]}`, unclear("/grants/0", CauseForm)},
		{"an ACL with no destination", `{"acls": [{"action": "accept", "src": ["*"]}]}`, unclear("/acls/0", CauseForm)},
		{"neither ip nor app", `{"grants": [{"src": ["*"], "dst": ["*"]}]}`, unclear("/grants/0", CauseForm)},
		{"an ACL that drops", `{"acls": [{"action": "drop", "src": ["*"], "dst": ["*:*"]}]}`, unclear("/acls/0", CauseForm)},
		{"an ACL that accepts with a capital", `{"acls": [{"action": "Accept", "src": ["*"], "dst": ["*:*"]}]}`, unclear("/acls/0", CauseForm)},
		{"an ACL with no action", `{"acls": [{"src": ["*"], "dst": ["*:*"]}]}`, unclear("/acls/0", CauseForm)},
		{"an ACL's empty proto", acl(`"proto": "", "dst": ["*:*"]`), unclear("/acls/0", CausePorts)},
		{"a null source", `{"grants": [{"src": null, "dst": ["*"], "ip": ["*"]}]}`, unclear("/grants/0", CauseNull)},
		{"a null in the destination", `{"grants": [{"src": ["*"], "dst": ["tag:a", null], "ip": ["*"]}]}`, unclear("/grants/0", CauseNull)},
		{"a null ip", grant(`null`), unclear("/grants/0", CauseNull)},
		{"a null proto", acl(`"proto": null, "dst": ["*:*"]`), unclear("/acls/0", CauseNull)},
		{"a null for an ACL", `{"acls": [null]}`, unclear("/acls/0", CauseNull)},
		// Each destination of an ACL has ports of its own. It takes the odd one's
		// to open every port, and nobody knows that it's every device.
		{"* on one port, and every port of a name nobody can read", acl(`"dst": ["*:22", "*@example.com:*"]`), unclear("/acls/0", CauseForm)},
		{"the same, the other way round", acl(`"dst": ["*@example.com:*", "*:22"]`), unclear("/acls/0", CauseForm)},
		{"* on one port, and every port of a host nobody defined", acl(`"dst": ["*:22", "web:*"]`), unclear("/acls/0", CauseForm)},
		{"* on one port, and every port of an autogroup nobody knows", acl(`"dst": ["*:22", "autogroup:new-thing:*"]`), unclear("/acls/0", CauseForm)},
		{"* on some ports, and an odd name on the rest", acl(`"dst": ["*:1-1000", "web:1001-65535"]`), unclear("/acls/0", CauseForm)},
		{"* on one port, and a port of an odd name nobody can read", acl(`"dst": ["*:22", "web:http"]`), unclear("/acls/0", CausePorts)},
		{"src and users, and only one of them is *", `{"acls": [{"action": "accept", "src": ["tag:db"], "users": ["*"], "dst": ["*:*"]}]}`, unclear("/acls/0", CauseForm)},
		{"dst and ports, and only one of them is *", `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"], "ports": ["tag:db:*"]}]}`, unclear("/acls/0", CauseForm)},
		// What a name stands for is read too.
		{"a host that's *", `{"hosts": {"lap": "*"}, "grants": [{"src": ["lap"], "dst": ["*"], "ip": ["*"]}]}`, unclear("/grants/0", CauseForm)},
		{"a host that's null, as a destination", `{"hosts": {"lap": null}, "acls": [{"action": "accept", "src": ["*"], "dst": ["lap:*"]}]}`, unclear("/acls/0", CauseForm)},
		{"a group with * in it", `{"groups": {"group:eng": ["*"]}, "grants": [{"src": ["group:eng"], "dst": ["*"], "ip": ["*"]}]}`, unclear("/grants/0", CauseForm)},
		{"a group nothing defines", `{"grants": [{"src": ["group:eng"], "dst": ["*"], "ip": ["*"]}]}`, unclear("/grants/0", CauseForm)},
		{"an IP set with * in it", `{"ipsets": {"ipset:x": ["add *"]}, "grants": [{"src": ["ipset:x"], "dst": ["*"], "ip": ["*"]}]}`, unclear("/grants/0", CauseForm)},
		{"a host named *", `{"hosts": {"*": "100.64.0.1"}, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, unclear("/grants/0", CauseForm)},
		{"an allow-all rule after one in no form", `{"grants": [{"src": [" *"], "dst": ["*"], "ip": ["*"]}, {"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`, found("/grants/1")},

		// Not found: the rest of the rule settles it, whatever that part means.
		{"an odd source, to one tag", `{"grants": [{"src": [" *"], "dst": ["tag:db"], "ip": ["*"]}]}`, notFound},
		{"an odd source, on one port", `{"grants": [{"src": [" *"], "dst": ["*"], "ip": ["22"]}]}`, notFound},
		{"an odd destination, on one port", acl(`"dst": ["[*]:22", "tag:db:*"]`), notFound},
		{"a host with an address", `{"hosts": {"lap": "100.64.0.1"}, "grants": [{"src": ["lap"], "dst": ["*"], "ip": ["*"]}]}`, notFound},
		{"a group an identity provider has", `{"grants": [{"src": ["group:security-team@example.com"], "dst": ["*"], "ip": ["*"]}]}`, notFound},
		{"to such a group", `{"acls": [{"action": "accept", "src": ["*"], "dst": ["group:all employees@example.com:*"]}]}`, notFound},
		{"a group of people", `{"groups": {"group:eng": ["alice@example.com"]}, "grants": [{"src": ["group:eng"], "dst": ["*"], "ip": ["*"]}]}`, notFound},
		{"an IP set of addresses", `{"ipsets": {"ipset:x": ["add 192.0.2.0/24"]}, "grants": [{"src": ["ipset:x"], "dst": ["*"], "ip": ["*"]}]}`, notFound},
		{"* and a name nobody can read, on one port each", acl(`"dst": ["*:22", "web:80"]`), notFound},
		{"src and users, and neither is *", `{"acls": [{"action": "accept", "src": ["tag:db"], "users": ["tag:web"], "dst": ["*:*"]}]}`, notFound},
		{"an ACL that drops, from one tag", `{"acls": [{"action": "drop", "src": ["tag:a"], "dst": ["*:*"]}]}`, notFound},
		{"an empty source, which is nobody", `{"grants": [{"src": [], "dst": ["*"], "ip": ["*"]}]}`, notFound},
		{"an ACL with an empty source in the older spelling", `{"acls": [{"action": "accept", "users": [], "ports": ["*:*"]}]}`, notFound},

		// Not found: anything else, a policy that's open all the same included.
		{"an empty grants", `{"grants": []}`, notFound},
		{"an empty acls", `{"acls": []}`, notFound},
		{"both empty", `{"acls": [], "grants": []}`, notFound},
		{"TCP only", grant(`["tcp:*"]`), notFound},
		{"UDP only", grant(`["udp:*"]`), notFound},
		{"an ACL for TCP only", acl(`"proto": "tcp", "dst": ["*:*"]`), notFound},
		{"an ACL for TCP only, by number", acl(`"proto": "6", "dst": ["*:*"]`), notFound},
		{"ICMP only", grant(`["icmp:*"]`), notFound},
		{"every port but the last", grant(`["1-65534"]`), notFound},
		{"every port but one", grant(`["1-79", "81-65535"]`), notFound},
		{"every port but a few of UDP's", grant(`["tcp:*", "udp:1-1023"]`), notFound},
		{"no port", grant(`[]`), notFound},
		{"only an app", `{"grants": [{"src": ["*"], "dst": ["*"], "app": {"example.com/cap/x": [{}]}}]}`, notFound},
		{"two rules that add up", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["1-1023"]}, {"src": ["*"], "dst": ["*"], "ip": ["1024-65535"]}]}`, notFound},
		{"a rule for each protocol", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["tcp:*"]}, {"src": ["*"], "dst": ["*"], "ip": ["udp:*"]}]}`, notFound},
		{"every member and every tagged device", `{"grants": [{"src": ["autogroup:member", "autogroup:tagged"], "dst": ["*"], "ip": ["*"]}]}`, notFound},
		{"to one tag", `{"grants": [{"src": ["*"], "dst": ["tag:db"], "ip": ["*"]}]}`, notFound},
		{"an ACL to every port of one tag", acl(`"dst": ["*:22", "tag:db:*"]`), notFound},
		{"a condition on a rule that isn't allow-all", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["tcp:22"], "via": ["tag:r"]}]}`, notFound},
		{"an SSH rule", `{"grants": [], "ssh": [{"action": "accept", "src": ["*"], "dst": ["*"], "users": ["root"]}]}`, notFound},
	} {
		f, err := Parse([]byte(c.policy))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := f.AllowAll(); got != c.want {
			t.Errorf("%s: %+v, want %+v\n%s", c.name, got, c.want, c.policy)
		} else if got.Rule != "" && f.tree.Find(got.Rule) == nil {
			t.Errorf("%s: %s names nothing in the file\n%s", c.name, got.Rule, c.policy)
		}
	}

	if got := (*File)(nil).AllowAll(); got != unclear("", CauseNoPolicy) {
		t.Errorf("no policy: %+v", got)
	}
	// The three synthetic policies of research 0005.
	for name, want := range map[string]AllowAll{"default": found("/grants/0"), "segmented": notFound, "everything": notFound} {
		if got := load(t, name).AllowAll(); got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
}
