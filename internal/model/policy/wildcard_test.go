package policy

import (
	"reflect"
	"slices"
	"testing"
)

// Which rules have every device as their source, and what each opens. Every
// form 0050's table calls allow-all is here, and narrower ones.
func TestWildcardRules(t *testing.T) {
	every := func(dst, protocol string) Opening { return Opening{Dst: dst, Protocol: protocol, Last: maxPort} }
	port := func(dst, protocol string, p int) Opening { return Opening{dst, protocol, p, p} }
	one := func(rule string, opens ...Opening) []WildcardRule { return []WildcardRule{{Rule: rule, Opens: opens}} }
	grant := func(ip string) string { return `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ` + ip + `}]}` }
	for _, c := range []struct {
		name, policy string
		want         []WildcardRule
		cause        string
	}{
		{"a grant", grant(`["*"]`), one("/grants/0", every("*", "")), ""},
		{"an ACL", `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`, one("/acls/0", every("*", "")), ""},
		{"an ACL in the older spelling", `{"acls": [{"action": "accept", "users": ["*"], "ports": ["*:*"]}]}`, one("/acls/0", every("*", "")), ""},
		{"capitalised", `{"ACLs": [{"Action": "accept", "Src": ["*"], "Dst": ["*:*"]}]}`, one("/ACLs/0", every("*", "")), ""},
		{"neither section", `{}`, one("", every("*", "")), ""},
		{"from autogroup:danger-all", `{"grants": [{"src": ["autogroup:danger-all"], "dst": ["*"], "ip": ["*"]}]}`, one("/grants/0", every("*", "")), ""},
		{"TCP only", grant(`["tcp:*"]`), one("/grants/0", every("*", "tcp")), ""},
		{"protocols by number", grant(`["6:22", "17:53"]`), one("/grants/0", port("*", "tcp", 22), port("*", "udp", 53)), ""},
		{"beside other sources, to one tag on one port", `{"grants": [{"src": ["tag:a", "*"], "dst": ["tag:db"], "ip": ["tcp:5432"]}]}`, one("/grants/0", port("tag:db", "tcp", 5432)), ""},
		{"each destination and range", `{"grants": [{"src": ["*"], "dst": ["tag:a", "tag:b"], "ip": ["80-90"]}]}`, one("/grants/0", Opening{"tag:a", "", 80, 90}, Opening{"tag:b", "", 80, 90}), ""},
		{"an ACL's ports, each destination its own", `{"acls": [{"action": "accept", "proto": "tcp", "src": ["*"], "dst": ["tag:a:22,80-90", "[fd7a:115c:a1e0::1]:443"]}]}`,
			one("/acls/0", port("tag:a", "tcp", 22), Opening{"tag:a", "tcp", 80, 90}, port("fd7a:115c:a1e0::1", "tcp", 443)), ""},
		{"with a posture, which traffic settles", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"], "srcPosture": ["posture:p"]}]}`, one("/grants/0", every("*", "")), ""},
		{"only an app, which opens no port", `{"grants": [{"src": ["*"], "dst": ["*"], "app": {"example.com/cap/x": [{}]}}]}`, one("/grants/0"), ""},
		{"the second and third of three", `{"grants": [{"src": ["tag:a"], "dst": ["*"], "ip": ["*"]}, {"src": ["*"], "dst": ["tag:a"], "ip": ["80"]}], "acls": [{"action": "accept", "src": ["*"], "dst": ["tag:b:22"]}]}`,
			[]WildcardRule{{Rule: "/grants/1", Opens: []Opening{port("tag:a", "", 80)}}, {Rule: "/acls/0", Opens: []Opening{port("tag:b", "", 22)}}}, ""},

		{"every member and every tagged device", `{"grants": [{"src": ["autogroup:member", "autogroup:tagged"], "dst": ["*"], "ip": ["*"]}]}`, nil, ""},
		{"an SSH rule", `{"grants": [], "ssh": [{"action": "accept", "src": ["*"], "dst": ["*"], "users": ["root"]}]}`, nil, ""},
		{"empty sections", `{"grants": [], "acls": []}`, nil, ""},

		// Part of the rule can't be read: the rest still stands.
		{"a port we can't read, beside one we can", grant(`["http", "22"]`), []WildcardRule{{Rule: "/grants/0", Opens: []Opening{port("*", "", 22)}, Cause: CausePorts}}, ""},
		{"a protocol we don't know", `{"acls": [{"action": "accept", "proto": "quic", "src": ["*"], "dst": ["*:*"]}]}`, []WildcardRule{{Rule: "/acls/0", Cause: CausePorts}}, ""},
		{"an ACL's destination with no port", `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*"]}]}`, []WildcardRule{{Rule: "/acls/0", Cause: CausePorts}}, ""},
		{"a null source", `{"grants": [{"src": null, "dst": ["*"], "ip": ["22"]}]}`, []WildcardRule{{Rule: "/grants/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseNull}}, ""},
		{"a null in the source", `{"grants": [{"src": ["tag:a", null], "dst": ["*"], "ip": ["22"]}]}`, []WildcardRule{{Rule: "/grants/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseNull}}, ""},
		{"a null action", `{"acls": [{"action": null, "src": ["*"], "dst": ["*:22"]}]}`, []WildcardRule{{Rule: "/acls/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseNull}}, ""},
		{"a null app", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["22"], "app": null}]}`, []WildcardRule{{Rule: "/grants/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseNull}}, ""},
		{"a null inside an app capability", `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["22"], "app": {"example.com/cap/x": null}}]}`, []WildcardRule{{Rule: "/grants/0", Opens: []Opening{port("*", "", 22)}}}, ""},
		{"a null for an ACL", `{"acls": [null]}`, []WildcardRule{{Rule: "/acls/0", Cause: CauseNull}}, ""},
		{"a list with a port we can't read, beside one we can", `{"acls": [{"action": "accept", "src": ["*"], "dst": ["tag:a:22,http"]}]}`, []WildcardRule{{Rule: "/acls/0", Opens: []Opening{port("tag:a", "", 22)}, Cause: CausePorts}}, ""},
		{"* in a list, which goes alone", `{"acls": [{"action": "accept", "src": ["*"], "dst": ["tag:a:*,22"]}]}`, []WildcardRule{{Rule: "/acls/0", Opens: []Opening{every("tag:a", ""), port("tag:a", "", 22)}, Cause: CausePorts}}, ""},
		{"a port on a protocol that has none", grant(`["gre:80"]`), []WildcardRule{{Rule: "/grants/0", Cause: CausePorts}}, ""},
		{"a protocol in capitals", `{"acls": [{"action": "accept", "proto": "TCP", "src": ["*"], "dst": ["*:22"]}]}`, []WildcardRule{{Rule: "/acls/0", Cause: CausePorts}}, ""},

		// Nobody can say the rule isn't one: a part is missing, or in no form the
		// docs give (0063).
		{"a source with a space", `{"grants": [{"src": [" *"], "dst": ["*"], "ip": ["22"]}]}`, []WildcardRule{{Rule: "/grants/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseForm}}, ""},
		{"a source in brackets, beside a tag", `{"grants": [{"src": ["tag:a", "[*]"], "dst": ["*"], "ip": ["22"]}]}`, []WildcardRule{{Rule: "/grants/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseForm}}, ""},
		{"no source", `{"grants": [{"dst": ["*"], "ip": ["22"]}]}`, []WildcardRule{{Rule: "/grants/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseForm}}, ""},
		{"no destination", `{"grants": [{"src": ["*"], "ip": ["22"]}]}`, []WildcardRule{{Rule: "/grants/0", Cause: CauseForm}}, ""},
		{"neither ip nor app", `{"grants": [{"src": ["*"], "dst": ["*"]}]}`, []WildcardRule{{Rule: "/grants/0", Cause: CauseForm}}, ""},
		{"an ACL that drops", `{"acls": [{"action": "drop", "src": ["*"], "dst": ["*:22"]}]}`, []WildcardRule{{Rule: "/acls/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseForm}}, ""},
		{"an ACL with no action", `{"acls": [{"src": ["*"], "dst": ["*:22"]}]}`, []WildcardRule{{Rule: "/acls/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseForm}}, ""},
		{"an ACL's empty proto", `{"acls": [{"action": "accept", "proto": "", "src": ["*"], "dst": ["*:22"]}]}`, []WildcardRule{{Rule: "/acls/0", Cause: CausePorts}}, ""},
		{"* beside a name nobody knows", `{"grants": [{"src": ["any", "*"], "dst": ["*"], "ip": ["22"]}]}`, one("/grants/0", port("*", "", 22)), ""},
		{"src and users, and only one of them is *", `{"acls": [{"action": "accept", "src": ["tag:a"], "users": ["*"], "dst": ["*:22"]}]}`, []WildcardRule{{Rule: "/acls/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseForm}}, ""},
		{"dst and ports", `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:22"], "ports": ["tag:a:22"]}]}`, []WildcardRule{{Rule: "/acls/0", Opens: []Opening{port("*", "", 22), port("tag:a", "", 22)}, Cause: CauseForm}}, ""},
		{"a host that's *", `{"hosts": {"lap": "*"}, "grants": [{"src": ["lap"], "dst": ["*"], "ip": ["22"]}]}`, []WildcardRule{{Rule: "/grants/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseForm}}, ""},
		{"a group with a null in it", `{"groups": {"group:eng": [null]}, "grants": [{"src": ["group:eng"], "dst": ["*"], "ip": ["22"]}]}`, []WildcardRule{{Rule: "/grants/0", Opens: []Opening{port("*", "", 22)}, Cause: CauseForm}}, ""},
		{"a host with an address, and a group of people", `{"hosts": {"lap": "0.0.0.0/0"}, "groups": {"group:eng": ["alice@example.com"]}, "grants": [{"src": ["lap", "group:eng"], "dst": ["*"], "ip": ["22"]}]}`, nil, ""},
		{"an ACL that drops, from one tag", `{"acls": [{"action": "drop", "src": ["tag:a"], "dst": ["*:22"]}]}`, nil, ""},
		{"an empty source, which is nobody", `{"grants": [{"src": [], "dst": ["*"], "ip": ["22"]}]}`, nil, ""},

		// Nothing in the file can be vouched for.
		{"a key we don't know", `{"grants": [], "futureSection": {}}`, nil, CauseUnknownKey},
		{"a section written twice", `{"grants": [], "grants": []}`, nil, CauseDuplicateKey},
		{"a null section", `{"grants": null}`, nil, CauseNull},
	} {
		f, err := Parse([]byte(c.policy))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got, cause := f.WildcardRules()
		if !reflect.DeepEqual(got, c.want) || cause != c.cause {
			t.Errorf("%s: %+v %q, want %+v %q", c.name, got, cause, c.want, c.cause)
		}
		// Whatever one rule makes allow-all is one of these rules too.
		if a := f.AllowAll(); a.State == AllowAllFound && !slices.ContainsFunc(got, func(r WildcardRule) bool { return r.Rule == a.Rule }) {
			t.Errorf("%s: allow-all by %q, which isn't listed", c.name, a.Rule)
		}
	}
	if _, cause := (*File)(nil).WildcardRules(); cause != CauseNoPolicy {
		t.Errorf("no policy: %q", cause)
	}
}

func TestFunnelEntries(t *testing.T) {
	for _, c := range []struct {
		name, policy string
		want         []string
		cause        string
	}{
		{"no nodeAttrs", `{}`, nil, ""},
		{"another attribute", `{"nodeAttrs": [{"target": ["*"], "attr": ["nextdns:abc"]}]}`, nil, ""},
		{"funnel, second, among others", `{"nodeAttrs": [{"target": ["*"], "attr": ["x"]}, {"target": ["autogroup:member"], "attr": ["x", "funnel"]}]}`, []string{"/nodeAttrs/1"}, ""},
		{"capitalised", `{"NodeAttrs": [{"Target": ["tag:db"], "Attr": ["funnel"]}]}`, []string{"/NodeAttrs/0"}, ""},
		{"funnel with a capital", `{"nodeAttrs": [{"target": ["*"], "attr": ["Funnel"]}]}`, nil, CauseForm},
		{"funnel with a space", `{"nodeAttrs": [{"target": ["*"], "attr": ["x", " funnel"]}]}`, nil, CauseForm},
		{"an empty attribute", `{"nodeAttrs": [{"target": ["*"], "attr": [""]}]}`, nil, CauseForm},
		{"funnel with something after it", `{"nodeAttrs": [{"target": ["*"], "attr": ["funnel:443"]}]}`, nil, CauseForm},
		{"funnel, beside a capital one", `{"nodeAttrs": [{"target": ["*"], "attr": ["Funnel"]}, {"target": ["*"], "attr": ["funnel"]}]}`, []string{"/nodeAttrs/1"}, ""},
		{"funnel, for text that names nobody we know", `{"nodeAttrs": [{"target": ["any"], "attr": ["funnel"]}]}`, nil, CauseForm},
		{"funnel, for an autogroup that's no target", `{"nodeAttrs": [{"target": ["autogroup:danger-all"], "attr": ["funnel"]}]}`, nil, CauseForm},
		{"funnel, for a group with * in it", `{"groups": {"group:eng": ["*"]}, "nodeAttrs": [{"target": ["group:eng"], "attr": ["funnel"]}]}`, nil, CauseForm},
		{"funnel, for an IP set, which can't be a target", `{"ipsets": {"ipset:x": ["192.0.2.0/24"]}, "nodeAttrs": [{"target": ["ipset:x"], "attr": ["funnel"]}]}`, nil, CauseForm},
		{"funnel, for every login in a domain, the same", `{"nodeAttrs": [{"target": ["user:*@example.com"], "attr": ["funnel"]}]}`, nil, CauseForm},
		{"funnel, for a service, the same", `{"nodeAttrs": [{"target": ["svc:web"], "attr": ["funnel"]}]}`, nil, CauseForm},
		{"funnel, for another tailnet's group, the same", `{"externalTailnets": {"partner": {"externalID": "x"}}, "nodeAttrs": [{"target": ["group://partner/eng"], "attr": ["funnel"]}]}`, nil, CauseForm},
		{"funnel, for an IP set beside a tag", `{"ipsets": {"ipset:x": ["192.0.2.0/24"]}, "nodeAttrs": [{"target": ["ipset:x", "tag:db"], "attr": ["funnel"]}]}`, []string{"/nodeAttrs/0"}, ""},
		// Every kind of target the docs give, each in an entry of its own.
		{"funnel, for each kind of target", `{"hosts": {"my-prod-app": "100.64.0.1"}, "groups": {"group:dev": ["alice@example.com"]}, "nodeAttrs": [
			{"target": ["*"], "attr": ["funnel"]}, {"target": ["tag:db"], "attr": ["funnel"]}, {"target": ["group:dev"], "attr": ["funnel"]}, {"target": ["group:security-team@example.com"], "attr": ["funnel"]},
			{"target": ["alice@example.com"], "attr": ["funnel"]}, {"target": ["autogroup:member"], "attr": ["funnel"]}, {"target": ["autogroup:tagged"], "attr": ["funnel"]}, {"target": ["autogroup:admin"], "attr": ["funnel"]},
			{"target": ["100.64.0.1"], "attr": ["funnel"]}, {"target": ["host:my-prod-app"], "attr": ["funnel"]}, {"target": ["my-prod-app"], "attr": ["funnel"]}]}`,
			[]string{"/nodeAttrs/0", "/nodeAttrs/1", "/nodeAttrs/2", "/nodeAttrs/3", "/nodeAttrs/4", "/nodeAttrs/5", "/nodeAttrs/6", "/nodeAttrs/7", "/nodeAttrs/8", "/nodeAttrs/9", "/nodeAttrs/10"}, ""},
		{"funnel, with no target", `{"nodeAttrs": [{"attr": ["funnel"]}]}`, nil, CauseForm},
		{"funnel, for a tag beside text nobody can read", `{"nodeAttrs": [{"target": ["any", "tag:db"], "attr": ["funnel"]}]}`, []string{"/nodeAttrs/0"}, ""},
		{"funnel, for nobody", `{"nodeAttrs": [{"target": [], "attr": ["funnel"]}]}`, nil, ""},
		{"funnel with a capital, for nobody", `{"nodeAttrs": [{"target": [], "attr": ["Funnel"]}]}`, nil, ""},
		{"another attribute, for text that names nobody we know", `{"nodeAttrs": [{"target": ["any"], "attr": ["mullvad"]}]}`, nil, ""},
		{"only an app", `{"nodeAttrs": [{"target": ["*"], "app": {"example.com/cap/x": [{}]}}]}`, nil, ""},
		// Every kind of attribute Tailscale's docs show (checked 2026-12-29).
		{"the docs' other attributes", `{"nodeAttrs": [{"target": ["*"], "attr": ["nextdns:abc123", "nextdns:no-device-info", "controld:abc123?priority=1", "drive:share", "drive:access", "mullvad",
			"randomize-client-port", "disable-ipv4", "disable-web-client", "disable-captive-portal-detection", "disable-linux-cgnat-drop-rule", "cache-network-maps", "disable-cache-network-maps", "custom:createdByAI"]}]}`, nil, ""},
		{"a null section", `{"nodeAttrs": null}`, nil, CauseNull},
		{"a null attr", `{"nodeAttrs": [{"target": ["*"], "attr": null}]}`, nil, CauseNull},
		{"a null entry", `{"nodeAttrs": [null]}`, nil, CauseNull},
		{"a key we don't know", `{"nodeAttrs": [{"target": ["*"], "attr": ["funnel"], "futureField": 1}]}`, nil, CauseUnknownKey},
		{"written twice", `{"nodeAttrs": [{"target": ["*"], "attr": ["funnel"]}], "nodeAttrs": []}`, nil, CauseDuplicateKey},
	} {
		f, err := Parse([]byte(c.policy))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got, cause := f.FunnelEntries(); !slices.Equal(got, c.want) || cause != c.cause {
			t.Errorf("%s: %v %q, want %v %q", c.name, got, cause, c.want, c.cause)
		}
	}
	if _, cause := (*File)(nil).FunnelEntries(); cause != CauseNoPolicy {
		t.Errorf("no policy: %q", cause)
	}
}
