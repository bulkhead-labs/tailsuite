package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
	"github.com/bulkhead-labs/tailsuite/internal/project"
	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// ruleCase is one policy, and everything the page may say of its rules.
// TestTheViewReadsRules checks what the view reads, and TestRuleWordsOnThePage
// what the page says from it, everywhere it names a rule. The lab is laptop,
// a user's, with server (tag:prod) and db (tag:db), and what the case adds.
type ruleCase struct {
	Name   string `json:"name"`
	Policy string `json:"policy"`
	// Pins are the lab devices' fixed addresses, by name.
	Pins map[string]string `json:"-"`
	// Lab is more of lab.yaml: devices first, then other sections.
	Lab string `json:"-"`
	// Reads are the view's, one a line: "laptop>server acl 1 tcp 80-80",
	// then why it's unsure, if it is.
	Reads []string `json:"-"`
	// Allows are the rules for a path from laptop, such as "server:80/tcp".
	// "acl 1?" might allow it; "acl 1 if" does on a condition. For every
	// other path the page says that no rule does. "server:0/icmp" is a ping,
	// which any rule that opens anything on the server lets through (0049).
	Allows map[string]string `json:"allows"`
	// Only are the lines of "In the policy, with no test": what it says, the
	// rules it names and the map's chip.
	Only []string `json:"only"`
	// Says is each rule in words.
	Says []string `json:"says"`
}

func grants(rules ...string) string {
	return `{"grants": [` + strings.Join(rules, ", ") + `]}`
}

func acls(rules ...string) string {
	return `{"acls": [` + strings.Join(rules, ", ") + `]}`
}

// grantIP is a grant from the laptop's user to the server.
func grantIP(ip string) string {
	return `{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ` + ip + `}`
}

// aclTo is an accept rule from the laptop's user, with a proto when given.
func aclTo(proto, dst string) string {
	if proto != "" {
		proto = `"proto": "` + proto + `", `
	}
	return `{"action": "accept", ` + proto + `"src": ["alice@example.com"], "dst": ` + dst + `}`
}

const (
	fromAlice = "alice@example.com can reach "
	onServer  = "laptop can connect to server on "
	onDB      = "laptop can connect to db on "
)

// everywhere is every port the page test asks of one device, over some
// protocols, and a ping, all allowed by one rule.
func everywhere(to, rule string, protocols ...string) map[string]string {
	out := map[string]string{to + ":0/icmp": rule}
	for _, port := range []string{"22", "80", "443", "5432"} {
		for _, p := range protocols {
			out[to+":"+port+"/"+p] = rule
		}
	}
	return out
}

// aliceTo is a grant of TCP 80 from the laptop's user, and toServer one to the
// server.
func aliceTo(dst string) string {
	return `{"src": ["alice@example.com"], "dst": ["` + dst + `"], "ip": ["tcp:80"]}`
}

func toServer(src string) string {
	return `{"src": ["` + src + `"], "dst": ["tag:prod"], "ip": ["tcp:80"]}`
}

func ruleCases() []ruleCase {
	// Every device's address is in the tailnet's range, pinned or not.
	serverAndDB := []string{"laptop>db grant 1 tcp 80-80", "laptop>server grant 1 tcp 80-80"}
	serverAndDBSure := map[string]string{"server:80/tcp": "grant 1", "server:0/icmp": "grant 1", "db:80/tcp": "grant 1", "db:0/icmp": "grant 1"}
	serverPinned := map[string]string{"server": "100.64.0.10"}
	serverMaybeDB := []string{"laptop>db grant 1 tcp 80-80 names", "laptop>server grant 1 tcp 80-80"}
	serverSureDBMaybe := map[string]string{
		"server:80/tcp": "grant 1", "server:0/icmp": "grant 1", "db:80/tcp": "grant 1?", "db:0/icmp": "grant 1?",
	}
	eitherMaybe := map[string]string{
		"server:80/tcp": "grant 1?", "server:0/icmp": "grant 1?", "db:80/tcp": "grant 1?", "db:0/icmp": "grant 1?",
	}
	anyoneMaybe := []string{"db>server grant 1 tcp 80-80 names", "laptop>server grant 1 tcp 80-80 names"}
	serverMaybe := map[string]string{"server:80/tcp": "grant 1?", "server:0/icmp": "grant 1?"}
	return []ruleCase{
		// Grants.
		{
			Name: "grant *", Policy: grants(grantIP(`["*"]`)),
			Reads: []string{"laptop>server grant 1 tcp+udp 0-65535"},
			// * is TCP, UDP and ICMP in Tailscale's docs, never SCTP.
			Allows: everywhere("server", "grant 1", "tcp", "udp"),
			Only:   []string{onServer + "every port · grant 1 · all"},
			Says:   []string{fromAlice + "tag:prod on every port."},
		},
		{
			Name: "grant with a bare port", Policy: grants(grantIP(`["80"]`)),
			Reads:  []string{"laptop>server grant 1 tcp+udp 80-80"},
			Allows: map[string]string{"server:80/tcp": "grant 1", "server:80/udp": "grant 1", "server:0/icmp": "grant 1"},
			Only:   []string{onServer + "port 80 (TCP and UDP) · grant 1 · 80"},
			Says:   []string{fromAlice + "tag:prod on port 80 (TCP and UDP)."},
		},
		{
			Name: "grant with a bare range", Policy: grants(grantIP(`["80-443"]`)),
			Reads: []string{"laptop>server grant 1 tcp+udp 80-443"},
			Allows: map[string]string{
				"server:80/tcp": "grant 1", "server:80/udp": "grant 1",
				"server:443/tcp": "grant 1", "server:443/udp": "grant 1", "server:0/icmp": "grant 1",
			},
			Only: []string{onServer + "port 80-443 (TCP and UDP) · grant 1 · 80-443"},
			Says: []string{fromAlice + "tag:prod on port 80-443 (TCP and UDP)."},
		},
		{
			Name: "grant with protocols", Policy: grants(grantIP(`["tcp:80", "udp:443", "tcp:5000-6000"]`)),
			Reads: []string{
				"laptop>server grant 1 tcp 80-80", "laptop>server grant 1 udp 443-443", "laptop>server grant 1 tcp 5000-6000",
			},
			Allows: map[string]string{"server:80/tcp": "grant 1", "server:443/udp": "grant 1", "server:5432/tcp": "grant 1", "server:0/icmp": "grant 1"},
			Only: []string{
				onServer + "TCP 5000-6000 · grant 1 · TCP 5000-6000", onServer + "TCP 80 · grant 1 · TCP 80",
				onServer + "UDP 443 · grant 1 · UDP 443",
			},
			Says: []string{fromAlice + "tag:prod on TCP 80, UDP 443, TCP 5000-6000."},
		},
		{
			Name: "grant for every port of one protocol", Policy: grants(grantIP(`["tcp:*"]`)),
			Reads:  []string{"laptop>server grant 1 tcp 0-65535"},
			Allows: everywhere("server", "grant 1", "tcp"),
			Only:   []string{onServer + "TCP every port · grant 1 · TCP all"},
			Says:   []string{fromAlice + "tag:prod on TCP every port."},
		},
		{
			Name: "grant with protocols by number", Policy: grants(grantIP(`["6:80", "17:443", "132:22", "253:*"]`)),
			Reads: []string{
				"laptop>server grant 1 tcp 80-80", "laptop>server grant 1 udp 443-443",
				"laptop>server grant 1 sctp 22-22", "laptop>server grant 1 253 0-65535",
			},
			Allows: map[string]string{"server:80/tcp": "grant 1", "server:443/udp": "grant 1", "server:22/sctp": "grant 1", "server:0/icmp": "grant 1"},
			Only: []string{
				onServer + "253 every port · grant 1 · 253 all", onServer + "SCTP 22 · grant 1 · SCTP 22",
				onServer + "TCP 80 · grant 1 · TCP 80", onServer + "UDP 443 · grant 1 · UDP 443",
			},
			Says: []string{fromAlice + "tag:prod on TCP 80, UDP 443, SCTP 22, 253 every port."},
		},
		{
			Name: "grant for SCTP and ICMP", Policy: grants(grantIP(`["sctp:80", "icmp:*"]`)),
			Reads:  []string{"laptop>server grant 1 sctp 80-80", "laptop>server grant 1 icmp 0-65535"},
			Allows: map[string]string{"server:80/sctp": "grant 1", "server:0/icmp": "grant 1"},
			Only:   []string{"laptop can ping server · grant 1 · ping", onServer + "SCTP 80 · grant 1 · SCTP 80"},
			Says:   []string{fromAlice + "tag:prod on SCTP 80, ICMP."},
		},
		{
			Name: "grant with an uppercase protocol", Policy: grants(grantIP(`["udp:443", "TCP:80"]`)),
			Reads:  []string{"laptop>server grant 1 any 0-65535 unread"},
			Allows: anyPath("server", "grant 1?"),
			Says:   []string{`From alice@example.com to tag:prod: tailsuite can't read "TCP:80", so it can't say what this allows.`},
		},
		{
			Name: "grant with a list in one entry", Policy: grants(grantIP(`["tcp:80,443"]`)),
			Reads:  []string{"laptop>server grant 1 any 0-65535 unread"},
			Allows: anyPath("server", "grant 1?"),
			Says:   []string{`From alice@example.com to tag:prod: tailsuite can't read "tcp:80,443", so it can't say what this allows.`},
		},
		{
			Name:   "grant of an app capability alone",
			Policy: grants(`{"src": ["alice@example.com"], "dst": ["tag:prod"], "app": {"example.com/cap/x": [{}]}}`),
			Only:   []string{"laptop has an app capability on server · grant 1 · app"},
			Says:   []string{fromAlice + "tag:prod on an app capability."},
		},
		{
			Name:   "grant with a condition",
			Policy: `{"postures": {"posture:up": ["node:os == 'linux'"]}, ` + grants(`{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:80"], "srcPosture": ["posture:up"]}`)[1:],
			Reads:  []string{"laptop>server grant 1 tcp 80-80 condition"},
			Allows: map[string]string{"server:80/tcp": "grant 1 if", "server:0/icmp": "grant 1 if"},
			Only:   []string{"laptop may be able to connect to server on TCP 80 · grant 1 · TCP 80"},
			Says:   []string{fromAlice + "tag:prod on TCP 80, if its srcPosture condition is met."},
		},
		{
			Name:   "grant with a condition beside one without",
			Policy: grants(`{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:80"], "via": ["tag:db"]}`, grantIP(`["80"]`)),
			Reads:  []string{"laptop>server grant 1 tcp 80-80 condition", "laptop>server grant 2 tcp+udp 80-80"},
			Allows: map[string]string{"server:80/tcp": "grant 2", "server:80/udp": "grant 2", "server:0/icmp": "grant 2"},
			Only: []string{
				onServer + "port 80 (TCP and UDP) · grant 2 · 80", onServer + "TCP 80 · grant 1, grant 2 · TCP 80",
			},
			Says: []string{
				fromAlice + "tag:prod on TCP 80, if its via condition is met.", fromAlice + "tag:prod on port 80 (TCP and UDP).",
			},
		},
		{
			Name:   "grant to an IP set",
			Policy: `{"ipsets": {"ipset:x": ["add 192.0.2.0/24"]}, ` + grants(`{"src": ["alice@example.com"], "dst": ["ipset:x"], "ip": ["tcp:80"]}`)[1:],
			Reads:  []string{"laptop>db grant 1 tcp 80-80 names", "laptop>server grant 1 tcp 80-80 names"},
			Allows: map[string]string{"server:80/tcp": "grant 1?", "db:80/tcp": "grant 1?", "server:0/icmp": "grant 1?", "db:0/icmp": "grant 1?"},
			Says:   []string{fromAlice + "ipset:x on TCP 80."},
		},
		{
			Name:   "grant with a key tailsuite doesn't know",
			Policy: grants(`{"src": ["alice@example.com"], "dst": ["tag:prod"], "ip": ["tcp:80"], "onlyOn": "monday"}`),
			Reads:  []string{"laptop>server grant 1 any 0-65535 unread"},
			Allows: anyPath("server", "grant 1?"),
			Says:   []string{`From alice@example.com to tag:prod: tailsuite can't read its key "onlyOn", so it can't say what this allows.`},
		},
		{
			// The baseline and the headline read it as every device (0053).
			Name:   "grant from autogroup:danger-all",
			Policy: grants(`{"src": ["autogroup:danger-all"], "dst": ["tag:prod"], "ip": ["tcp:80"]}`),
			Reads:  []string{"db>server grant 1 tcp 80-80", "laptop>server grant 1 tcp 80-80"},
			Allows: map[string]string{"server:80/tcp": "grant 1", "server:0/icmp": "grant 1"},
			Only:   []string{"db can connect to server on TCP 80 · grant 1 · TCP 80", onServer + "TCP 80 · grant 1 · TCP 80"},
			Says:   []string{"autogroup:danger-all can reach tag:prod on TCP 80."},
		},
		// A null: the baseline can't say what the rule opens, so neither can
		// the page (0053).
		{
			Name:   "grant with a null source",
			Policy: grants(`{"src": null, "dst": ["tag:prod"], "ip": ["tcp:80"]}`),
			Reads:  []string{"db>server grant 1 any 0-65535 unread", "laptop>server grant 1 any 0-65535 unread"},
			Allows: anyPath("server", "grant 1?"),
			Says:   []string{"From null to tag:prod: tailsuite can't read a null in it, so it can't say what this allows."},
		},
		{
			Name:   "grant with a null beside a source",
			Policy: grants(`{"src": ["tag:db", null], "dst": ["tag:prod"], "ip": ["tcp:80"]}`),
			Reads:  []string{"db>server grant 1 any 0-65535 unread", "laptop>server grant 1 any 0-65535 unread"},
			Allows: anyPath("server", "grant 1?"),
			Says:   []string{"From tag:db, null to tag:prod: tailsuite can't read a null in it, so it can't say what this allows."},
		},
		{
			Name:   "grant with a null destination",
			Policy: grants(`{"src": ["alice@example.com"], "dst": null, "ip": ["tcp:80"]}`),
			Reads:  []string{"laptop>db grant 1 any 0-65535 unread", "laptop>server grant 1 any 0-65535 unread"},
			Allows: merge(anyPath("server", "grant 1?"), anyPath("db", "grant 1?")),
			Says:   []string{"From alice@example.com to null: tailsuite can't read a null in it, so it can't say what this allows."},
		},
		{
			Name: "grant with null ports", Policy: grants(grantIP(`null`)),
			Reads:  []string{"laptop>server grant 1 any 0-65535 unread"},
			Allows: anyPath("server", "grant 1?"),
			Says:   []string{"From alice@example.com to tag:prod: tailsuite can't read a null in it, so it can't say what this allows."},
		},
		{
			Name: "a null for a grant", Policy: grants("null"),
			Reads: []string{
				"db>laptop grant 1 any 0-65535 unread", "db>server grant 1 any 0-65535 unread",
				"laptop>db grant 1 any 0-65535 unread", "laptop>server grant 1 any 0-65535 unread",
				"server>db grant 1 any 0-65535 unread", "server>laptop grant 1 any 0-65535 unread",
			},
			Allows: merge(anyPath("server", "grant 1?"), anyPath("db", "grant 1?")),
			Says:   []string{"From null to null: tailsuite can't read a null in it, so it can't say what this allows."},
		},
		{
			Name:   "acl with a null action",
			Policy: acls(`{"action": null, "src": ["alice@example.com"], "dst": ["tag:prod:80"]}`),
			Reads:  []string{"laptop>server acl 1 any 0-65535 unread"},
			Allows: anyPath("server", "acl 1?"),
			Says:   []string{"From alice@example.com to tag:prod:80: tailsuite can't read a null in it, so it can't say what this allows."},
		},
		{
			Name:   "acl that drops",
			Policy: acls(`{"action": "drop", "src": ["alice@example.com"], "dst": ["tag:prod:80"]}`),
			Reads:  []string{"laptop>server acl 1 any 0-65535 unread"},
			Allows: anyPath("server", "acl 1?"),
			Says:   []string{"From alice@example.com to tag:prod:80: tailsuite can't read its action \"drop\", so it can't say what this allows."},
		},
		{
			Name:   "acl with no action",
			Policy: acls(`{"src": ["alice@example.com"], "dst": ["tag:prod:80"]}`),
			Reads:  []string{"laptop>server acl 1 any 0-65535 unread"},
			Allows: anyPath("server", "acl 1?"),
			Says:   []string{"From alice@example.com to tag:prod:80: tailsuite can't read its action, which is missing, so it can't say what this allows."},
		},
		{
			Name:   "acl with an empty protocol",
			Policy: acls(`{"action": "accept", "proto": "", "src": ["alice@example.com"], "dst": ["tag:prod:80"]}`),
			Reads:  []string{"laptop>server acl 1 any 0-65535 unread"},
			Allows: anyPath("server", "acl 1?"),
			Says:   []string{"From alice@example.com to tag:prod:80: tailsuite can't read its proto \"\", so it can't say what this allows."},
		},
		{
			// The planner refuses these pairs too (0056).
			Name:   "grant with no destination",
			Policy: grants(`{"src": ["alice@example.com"], "ip": ["80"]}`),
			Reads:  []string{"laptop>db grant 1 any 0-65535 unread", "laptop>server grant 1 any 0-65535 unread"},
			Allows: merge(anyPath("server", "grant 1?"), anyPath("db", "grant 1?")),
			Says:   []string{"From alice@example.com to (none given): tailsuite can't read its dst, which is missing, so it can't say what this allows."},
		},
		{
			Name:   "grant with no ports and no app",
			Policy: grants(`{"src": ["alice@example.com"], "dst": ["tag:prod"]}`),
			Reads:  []string{"laptop>server grant 1 any 0-65535 unread"},
			Allows: anyPath("server", "grant 1?"),
			Says:   []string{"From alice@example.com to tag:prod: tailsuite can't read its ip, which is missing, so it can't say what this allows."},
		},
		{
			Name:   "acl with no source",
			Policy: acls(`{"action": "accept", "dst": ["tag:prod:80"]}`),
			Reads:  []string{"db>server acl 1 any 0-65535 unread", "laptop>server acl 1 any 0-65535 unread"},
			Allows: anyPath("server", "acl 1?"),
			Says:   []string{"From (none given) to tag:prod:80: tailsuite can't read its src, which is missing, so it can't say what this allows."},
		},
		{
			// Both engines refuse it, and nobody says which list counts.
			Name:   "acl with src and users",
			Policy: acls(`{"action": "accept", "src": ["tag:db"], "users": ["alice@example.com"], "dst": ["tag:prod:80"]}`),
			Reads:  []string{"db>server acl 1 any 0-65535 unread", "laptop>server acl 1 any 0-65535 unread"},
			Allows: anyPath("server", "acl 1?"),
			Says:   []string{"From tag:db, alice@example.com to tag:prod:80: tailsuite can't read its src and its users, two spellings of the same list, so it can't say what this allows."},
		},
		{
			Name:   "grant from nobody",
			Policy: grants(`{"src": [], "dst": ["tag:prod"], "ip": ["80"]}`),
			Says:   []string{"From nobody to tag:prod on port 80 (TCP and UDP): its list of sources is empty, so this allows nothing."},
		},
		{
			Name:   "grant to nothing",
			Policy: grants(`{"src": ["alice@example.com"], "dst": [], "ip": ["80"]}`),
			Says:   []string{"From alice@example.com to nothing on port 80 (TCP and UDP): its list of destinations is empty, so this allows nothing."},
		},
		{
			Name: "grant of no ports", Policy: grants(grantIP(`[]`)),
			Says: []string{"From alice@example.com to tag:prod: its list of ports is empty, so this allows nothing."},
		},
		{
			// "*" is anyone only where a rule lets anyone in.
			Name:   "grant from everyone to nothing, on no ports",
			Policy: grants(`{"src": ["*"], "dst": [], "ip": []}`),
			Says:   []string{"From * to nothing: its lists of destinations and ports are empty, so this allows nothing."},
		},
		{
			Name:   "grant of an app capability to nothing",
			Policy: grants(`{"src": ["alice@example.com"], "dst": [], "app": {"example.com/cap/x": [{}]}}`),
			Says:   []string{"From alice@example.com to nothing on an app capability: its list of destinations is empty, so this allows nothing."},
		},
		{
			// Nobody gets in, whatever the condition.
			Name:   "grant from nobody, with a condition",
			Policy: grants(`{"src": [], "dst": ["tag:prod"], "ip": ["tcp:80"], "via": ["tag:db"]}`),
			Says:   []string{"From nobody to tag:prod on TCP 80: its list of sources is empty, so this allows nothing."},
		},
		{
			Name:   "acl from nobody",
			Policy: acls(`{"action": "accept", "src": [], "dst": ["tag:prod:80"]}`),
			Says:   []string{"From nobody to tag:prod:80: its list of sources is empty, so this allows nothing."},
		},
		{
			Name: "acl to nothing", Policy: acls(aclTo("tcp", `[]`)),
			Says: []string{"From alice@example.com to nothing over TCP: its list of destinations is empty, so this allows nothing."},
		},
		{
			Name:   "acl from nobody to nothing, in the older names",
			Policy: acls(`{"action": "accept", "users": [], "ports": []}`),
			Says:   []string{"From nobody to nothing: its lists of sources and destinations are empty, so this allows nothing."},
		},
		// Both an empty list and a part that can't be read.
		{
			Name:   "grant from nobody with no destination",
			Policy: grants(`{"src": [], "ip": ["80"]}`),
			Says:   []string{"From nobody to (none given): tailsuite can't read its dst, which is missing, so it can't say what this allows."},
		},
		{
			Name:   "acl from nobody with an unknown protocol",
			Policy: acls(`{"action": "accept", "proto": "quic", "src": [], "dst": ["tag:prod:80"]}`),
			Says:   []string{`From nobody to tag:prod:80: tailsuite can't read its proto "quic", so it can't say what this allows.`},
		},
		{
			// An ACL's * has no ports, so it isn't read as anything.
			Name: "acl to * with no port", Policy: acls(aclTo("", `["*"]`)),
			Reads:  []string{"laptop>db acl 1 any 0-65535 unread", "laptop>server acl 1 any 0-65535 unread"},
			Allows: merge(anyPath("server", "acl 1?"), anyPath("db", "acl 1?")),
			Says:   []string{`From alice@example.com to *: tailsuite can't read the port in "*", so it can't say what this allows.`},
		},
		// A blank name is somebody nobody can tell, and is shown as written.
		{
			Name: "grant from a blank name", Policy: grants(toServer("")),
			Reads: anyoneMaybe, Allows: serverMaybe, Says: []string{`"" can reach tag:prod on TCP 80.`},
		},
		{
			Name: "grant to a blank name", Policy: grants(aliceTo(" ")),
			Reads:  []string{"laptop>db grant 1 tcp 80-80 names", "laptop>server grant 1 tcp 80-80 names"},
			Allows: eitherMaybe, Says: []string{fromAlice + `" " on TCP 80.`},
		},
		{
			Name:   "acl with a null protocol",
			Policy: acls(`{"action": "accept", "proto": null, "src": ["alice@example.com"], "dst": ["tag:prod:80"]}`),
			Reads:  []string{"laptop>server acl 1 any 0-65535 unread"},
			Allows: anyPath("server", "acl 1?"),
			Says:   []string{"From alice@example.com to tag:prod:80: tailsuite can't read a null in it, so it can't say what this allows."},
		},
		// An entry that isn't read exactly may name any device. One that is, for
		// some devices, says nothing of the others: round 3's "No rule".
		{
			Name: "grant to the tailnet's range, one device pinned", Policy: grants(aliceTo("100.64.0.0/10")), Pins: serverPinned,
			Reads: serverAndDB, Allows: serverAndDBSure,
			Only: []string{"laptop can connect to db on TCP 80 · grant 1 · TCP 80", onServer + "TCP 80 · grant 1 · TCP 80"}, Says: []string{fromAlice + "100.64.0.0/10 on TCP 80."},
		},
		{
			Name: "grant to every address, one device pinned", Policy: grants(aliceTo("0.0.0.0/0")), Pins: serverPinned,
			Reads: serverAndDB, Allows: serverAndDBSure,
			Only: []string{"laptop can connect to db on TCP 80 · grant 1 · TCP 80", onServer + "TCP 80 · grant 1 · TCP 80"}, Says: []string{fromAlice + "0.0.0.0/0 on TCP 80."},
		},
		{
			Name: "grant to a shorter range, one device pinned", Policy: grants(aliceTo("100.64.0.0/24")), Pins: serverPinned,
			Reads: serverMaybeDB, Allows: serverSureDBMaybe,
			Only: []string{onServer + "TCP 80 · grant 1 · TCP 80"}, Says: []string{fromAlice + "100.64.0.0/24 on TCP 80."},
		},
		{
			Name: "grant to a host for the range, one device pinned", Pins: serverPinned,
			Policy: `{"hosts": {"net": "100.64.0.0/10"}, ` + grants(aliceTo("net"))[1:],
			Reads:  serverAndDB, Allows: serverAndDBSure,
			Only: []string{"laptop can connect to db on TCP 80 · grant 1 · TCP 80", onServer + "TCP 80 · grant 1 · TCP 80"}, Says: []string{fromAlice + "net on TCP 80."},
		},
		{
			Name: "grant to a host's address, both devices pinned", Pins: map[string]string{"server": "100.64.0.10", "db": "100.64.0.11"},
			Policy: `{"hosts": {"nas": "100.64.0.10"}, ` + grants(aliceTo("nas"))[1:],
			Reads:  []string{"laptop>server grant 1 tcp 80-80"},
			Allows: map[string]string{"server:80/tcp": "grant 1", "server:0/icmp": "grant 1"},
			Only:   []string{onServer + "TCP 80 · grant 1 · TCP 80"}, Says: []string{fromAlice + "nas on TCP 80."},
		},
		{
			Name: "grant to a host with another device's name", Pins: serverPinned,
			Policy: `{"hosts": {"db": "100.64.0.10"}, ` + grants(aliceTo("db"))[1:],
			Reads:  []string{"laptop>db grant 1 tcp 80-80 names", "laptop>server grant 1 tcp 80-80 names"},
			Allows: eitherMaybe, Says: []string{fromAlice + "db on TCP 80."},
		},
		{
			Name: "acl to the tailnet's range, one device pinned", Policy: acls(aclTo("tcp", `["100.64.0.0/10:80"]`)), Pins: serverPinned,
			Reads:  []string{"laptop>db acl 1 tcp 80-80", "laptop>server acl 1 tcp 80-80"},
			Allows: map[string]string{"server:80/tcp": "acl 1", "server:0/icmp": "acl 1", "db:80/tcp": "acl 1", "db:0/icmp": "acl 1"},
			Only:   []string{"laptop can connect to db on TCP 80 · acl 1 · TCP 80", onServer + "TCP 80 · acl 1 · TCP 80"}, Says: []string{fromAlice + "100.64.0.0/10:80 over TCP."},
		},
		{
			Name: "grant from the tailnet's range, another source pinned", Pins: map[string]string{"db": "100.64.0.11"},
			Policy: grants(toServer("100.64.0.0/10")),
			Reads:  []string{"db>server grant 1 tcp 80-80", "laptop>server grant 1 tcp 80-80"},
			Allows: map[string]string{"server:80/tcp": "grant 1", "server:0/icmp": "grant 1"},
			Only:   []string{"db can connect to server on TCP 80 · grant 1 · TCP 80", "laptop can connect to server on TCP 80 · grant 1 · TCP 80"},
			Says:   []string{"100.64.0.0/10 can reach tag:prod on TCP 80."},
		},
		{
			Name: "grant to a first-last range, one device pinned", Policy: grants(aliceTo("100.64.0.10-100.64.0.20")), Pins: serverPinned,
			Reads:  []string{"laptop>db grant 1 tcp 80-80 names", "laptop>server grant 1 tcp 80-80 names"},
			Allows: eitherMaybe, Says: []string{fromAlice + "100.64.0.10-100.64.0.20 on TCP 80."},
		},
		{
			Name: "grant to the tailnet's IPv6 range, one device pinned", Policy: grants(aliceTo("fd7a:115c:a1e0::/48")), Pins: serverPinned,
			Reads:  []string{"laptop>db grant 1 tcp 80-80 names", "laptop>server grant 1 tcp 80-80 names"},
			Allows: eitherMaybe, Says: []string{fromAlice + "fd7a:115c:a1e0::/48 on TCP 80."},
		},
		{
			// Exact, and no lab device's: this one is "No rule".
			Name: "grant to addresses outside the tailnet", Policy: grants(aliceTo("192.0.2.0/24")), Pins: serverPinned,
			Says: []string{fromAlice + "192.0.2.0/24 on TCP 80."},
		},
		{
			Name: "grant from everyone in a domain", Policy: grants(toServer("user:*@example.com")), Pins: serverPinned,
			Reads: anyoneMaybe, Allows: serverMaybe, Says: []string{"user:*@example.com can reach tag:prod on TCP 80."},
		},
		{
			Name:   "acl from everyone in a domain",
			Policy: acls(`{"action": "accept", "proto": "tcp", "src": ["user:*@example.com"], "dst": ["tag:prod:80"]}`),
			Reads:  []string{"db>server acl 1 tcp 80-80 names", "laptop>server acl 1 tcp 80-80 names"},
			Allows: map[string]string{"server:80/tcp": "acl 1?", "server:0/icmp": "acl 1?"},
			Says:   []string{"user:*@example.com can reach tag:prod:80 over TCP."},
		},
		{
			Name:   "grant from a group with everyone in a domain",
			Policy: `{"groups": {"group:all": ["user:*@example.com"]}, ` + grants(toServer("group:all"))[1:],
			Reads:  anyoneMaybe, Allows: serverMaybe, Says: []string{"group:all can reach tag:prod on TCP 80."},
		},
		{
			Name: "grant from a localpart form", Policy: grants(toServer("localpart:*@example.com")),
			Reads: anyoneMaybe, Allows: serverMaybe, Says: []string{"localpart:*@example.com can reach tag:prod on TCP 80."},
		},
		{
			Name: "grant from a login in another case", Policy: grants(toServer("Alice@example.com")),
			Reads:  []string{"laptop>server grant 1 tcp 80-80 names"},
			Allows: serverMaybe, Says: []string{"Alice@example.com can reach tag:prod on TCP 80."},
		},
		{
			// alice's roles aren't listed, and bob's are.
			Name: "grant from a role, listed for some users", Policy: grants(toServer("autogroup:admin")),
			Lab:    "  phone: { user: bob@example.com }\nusers:\n  bob@example.com: { roles: [admin] }\n",
			Reads:  []string{"laptop>server grant 1 tcp 80-80 names", "phone>server grant 1 tcp 80-80"},
			Allows: serverMaybe,
			Only:   []string{"phone can connect to server on TCP 80 · grant 1 · TCP 80"},
			Says:   []string{"autogroup:admin can reach tag:prod on TCP 80."},
		},
		{
			Name: "grant from an autogroup tailsuite doesn't know", Policy: grants(toServer("autogroup:new")),
			Reads: anyoneMaybe, Allows: serverMaybe, Says: []string{"autogroup:new can reach tag:prod on TCP 80."},
		},
		{
			// Strict: another user's phone is never "can't say".
			Name: "grant to autogroup:self", Policy: grants(`{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["tcp:80"]}`),
			Lab:   "  phone: { user: bob@example.com }\n  tablet: { user: alice@example.com }\n",
			Reads: []string{"laptop>tablet grant 1 tcp 80-80", "tablet>laptop grant 1 tcp 80-80"},
			Only: []string{
				"laptop can connect to tablet on TCP 80 · grant 1 · TCP 80", "tablet can connect to laptop on TCP 80 · grant 1 · TCP 80",
			},
			Says: []string{"autogroup:member can reach autogroup:self on TCP 80."},
		},
		{
			Name: "grant to a service", Policy: grants(aliceTo("svc:web")), Pins: serverPinned,
			Reads:  []string{"laptop>db grant 1 tcp 80-80 names", "laptop>server grant 1 tcp 80-80 names"},
			Allows: eitherMaybe, Says: []string{fromAlice + "svc:web on TCP 80."},
		},
		{
			Name: "grant to a name hosts doesn't define", Policy: grants(aliceTo("nas")),
			Reads:  []string{"laptop>db grant 1 tcp 80-80 names", "laptop>server grant 1 tcp 80-80 names"},
			Allows: eitherMaybe, Says: []string{fromAlice + "nas on TCP 80."},
		},
		{
			// Main called it that. "IPV4" read as IP version 4.
			Name: "grant for IP-in-IP", Policy: grants(grantIP(`["ip-in-ip:*"]`)),
			Reads:  []string{"laptop>server grant 1 ip-in-ip 0-65535"},
			Allows: map[string]string{"server:0/icmp": "grant 1"},
			Only:   []string{onServer + "IP-in-IP every port · grant 1 · IP-in-IP all"},
			Says:   []string{fromAlice + "tag:prod on IP-in-IP every port."},
		},
		{
			Name: "acls for IP-in-IP by its other names", Policy: acls(aclTo("ipv4", `["tag:prod:*"]`), aclTo("4", `["tag:db:*"]`)),
			Reads:  []string{"laptop>db acl 2 ip-in-ip 0-65535", "laptop>server acl 1 ip-in-ip 0-65535"},
			Allows: map[string]string{"server:0/icmp": "acl 1", "db:0/icmp": "acl 2"},
			Only: []string{
				onDB + "IP-in-IP every port · acl 2 · IP-in-IP all", onServer + "IP-in-IP every port · acl 1 · IP-in-IP all",
			},
			Says: []string{fromAlice + "tag:prod:* over IP-in-IP.", fromAlice + "tag:db:* over IP-in-IP."},
		},
		{
			// The null isn't in the rule, so the rule isn't blamed for it.
			Name:   "a null defaultSrcPosture",
			Policy: `{"defaultSrcPosture": null, ` + grants(grantIP(`["tcp:80"]`))[1:],
			Reads:  []string{"laptop>server grant 1 any 0-65535 unread"},
			Allows: anyPath("server", "grant 1?"),
			Says: []string{"From alice@example.com to tag:prod: tailsuite can't read the policy's defaultSrcPosture, which is null, " +
				"so it can't say what this allows."},
		},
		{
			Name:   "grant with a null app",
			Policy: grants(`{"src": ["alice@example.com"], "dst": ["tag:prod"], "app": null}`),
			Reads:  []string{"laptop>server grant 1 any 0-65535 unread"},
			Allows: anyPath("server", "grant 1?"),
			Says:   []string{"From alice@example.com to tag:prod: tailsuite can't read a null in it, so it can't say what this allows."},
		},
		// ACLs.
		{
			Name: "acl *:*", Policy: acls(aclTo("", `["*:*"]`)),
			Reads:  []string{"laptop>db acl 1 tcp+udp 0-65535", "laptop>server acl 1 tcp+udp 0-65535"},
			Allows: merge(everywhere("server", "acl 1", "tcp", "udp"), everywhere("db", "acl 1", "tcp", "udp")),
			Only:   []string{onDB + "every port · acl 1 · all", onServer + "every port · acl 1 · all"},
			Says:   []string{fromAlice + "*:*."},
		},
		{
			// Round 2: this was named for TCP 443.
			Name: "udp acl for every port beside a tcp grant",
			Policy: `{"grants": [` + grantIP(`["tcp:443"]`) + `], "acls": [` +
				aclTo("udp", `["tag:prod:*"]`) + `]}`,
			Reads:  []string{"laptop>server grant 1 tcp 443-443", "laptop>server acl 1 udp 0-65535"},
			Allows: merge(everywhere("server", "acl 1", "udp"), map[string]string{"server:443/tcp": "grant 1", "server:0/icmp": "grant 1, acl 1"}),
			Only:   []string{onServer + "TCP 443 · grant 1 · TCP 443", onServer + "UDP every port · acl 1 · UDP all"},
			Says:   []string{fromAlice + "tag:prod on TCP 443.", fromAlice + "tag:prod:* over UDP."},
		},
		{
			// Round 2: this was named for SCTP, and for every port.
			Name: "icmp acl for every port beside sctp and *",
			Policy: `{"grants": [` + grantIP(`["sctp:5432"]`) + `, ` + grantIP(`["*"]`) + `], "acls": [` +
				aclTo("icmp", `["*:*"]`) + `]}`,
			Reads: []string{
				"laptop>db acl 1 icmp 0-65535", "laptop>server grant 1 sctp 5432-5432",
				"laptop>server grant 2 tcp+udp 0-65535", "laptop>server acl 1 icmp 0-65535",
			},
			Allows: merge(everywhere("server", "grant 2", "tcp", "udp"), map[string]string{
				"server:5432/sctp": "grant 1", "server:0/icmp": "grant 1, grant 2, acl 1", "db:0/icmp": "acl 1",
			}),
			Only: []string{
				"laptop can ping db · acl 1 · ping",
				onServer + "every port · grant 2 · all", "laptop can ping server · grant 1, grant 2, acl 1 · ping",
				onServer + "SCTP 5432 · grant 1 · SCTP 5432",
			},
			Says: []string{
				fromAlice + "tag:prod on SCTP 5432.", fromAlice + "tag:prod on every port.", fromAlice + "*:* over ICMP.",
			},
		},
		{
			// Round 2: "No rule on the page explains it."
			Name: "acl with a list of ports", Policy: acls(aclTo("", `["tag:prod:80,443"]`)),
			Reads: []string{"laptop>server acl 1 tcp+udp 80-80", "laptop>server acl 1 tcp+udp 443-443"},
			Allows: map[string]string{
				"server:80/tcp": "acl 1", "server:80/udp": "acl 1", "server:443/tcp": "acl 1", "server:443/udp": "acl 1",
				"server:0/icmp": "acl 1",
			},
			Only: []string{onServer + "port 443 (TCP and UDP) · acl 1 · 443", onServer + "port 80 (TCP and UDP) · acl 1 · 80"},
			Says: []string{fromAlice + "tag:prod:80,443."},
		},
		{
			Name: "tcp acl with a list and a range", Policy: acls(aclTo("tcp", `["tag:db:22,5000-6000"]`)),
			Reads:  []string{"laptop>db acl 1 tcp 22-22", "laptop>db acl 1 tcp 5000-6000"},
			Allows: map[string]string{"db:22/tcp": "acl 1", "db:5432/tcp": "acl 1", "db:0/icmp": "acl 1"},
			Only:   []string{onDB + "TCP 22 · acl 1 · TCP 22", onDB + "TCP 5000-6000 · acl 1 · TCP 5000-6000"},
			Says:   []string{fromAlice + "tag:db:22,5000-6000 over TCP."},
		},
		{
			// An ACL's ports are each destination's own.
			Name: "acl with a port for each destination", Policy: acls(aclTo("6", `["tag:prod:80", "tag:db:5432"]`)),
			Reads:  []string{"laptop>db acl 1 tcp 5432-5432", "laptop>server acl 1 tcp 80-80"},
			Allows: map[string]string{"server:80/tcp": "acl 1", "db:5432/tcp": "acl 1", "server:0/icmp": "acl 1", "db:0/icmp": "acl 1"},
			Only:   []string{onDB + "TCP 5432 · acl 1 · TCP 5432", onServer + "TCP 80 · acl 1 · TCP 80"},
			Says:   []string{fromAlice + "tag:prod:80, tag:db:5432 over TCP."},
		},
		{
			// Both protocols can get through a deny now, by different rules.
			Name: "a rule for each protocol of one port", Policy: grants(grantIP(`["tcp:80"]`), grantIP(`["udp:80"]`), grantIP(`["udp:443"]`)),
			Reads: []string{
				"laptop>server grant 1 tcp 80-80", "laptop>server grant 2 udp 80-80", "laptop>server grant 3 udp 443-443",
			},
			Allows: map[string]string{
				"server:80/tcp": "grant 1", "server:80/udp": "grant 2", "server:443/udp": "grant 3",
				"server:0/icmp": "grant 1, grant 2, grant 3",
			},
			Only: []string{
				onServer + "TCP 80 · grant 1 · TCP 80", onServer + "UDP 443 · grant 3 · UDP 443", onServer + "UDP 80 · grant 2 · UDP 80",
			},
			Says: []string{
				fromAlice + "tag:prod on TCP 80.", fromAlice + "tag:prod on UDP 80.", fromAlice + "tag:prod on UDP 443.",
			},
		},
		{
			Name: "icmp acl by number, on a condition", Policy: `{"postures": {"posture:up": ["node:os == 'linux'"]}, "acls": [` +
				`{"action": "accept", "proto": "1", "src": ["alice@example.com"], "dst": ["tag:db:*"], "srcPosture": ["posture:up"]}]}`,
			Reads:  []string{"laptop>db acl 1 icmp 0-65535 condition"},
			Allows: map[string]string{"db:0/icmp": "acl 1 if"},
			Only:   []string{"laptop may be able to ping db · acl 1 · ping"},
			Says:   []string{fromAlice + "tag:db:* over ICMP, if its srcPosture condition is met."},
		},
		{
			// Only TCP, UDP and SCTP take ports (0055).
			Name: "icmp acl with ports", Policy: acls(aclTo("1", `["tag:prod:80,443"]`)),
			Reads:  []string{"laptop>server acl 1 any 0-65535 unread"},
			Allows: anyPath("server", "acl 1?"),
			Says:   []string{`From alice@example.com to tag:prod:80,443: tailsuite can't read the port in "tag:prod:80,443", so it can't say what this allows.`},
		},
		{
			Name: "udp acl by number", Policy: acls(aclTo("17", `["tag:db:5432"]`)),
			Reads:  []string{"laptop>db acl 1 udp 5432-5432"},
			Allows: map[string]string{"db:5432/udp": "acl 1", "db:0/icmp": "acl 1"},
			Only:   []string{onDB + "UDP 5432 · acl 1 · UDP 5432"},
			Says:   []string{fromAlice + "tag:db:5432 over UDP."},
		},
		{
			// Round 2: its closed TCP cell said "on other ports".
			Name: "sctp acl by number", Policy: acls(aclTo("132", `["tag:db:5432"]`)),
			Reads:  []string{"laptop>db acl 1 sctp 5432-5432"},
			Allows: map[string]string{"db:5432/sctp": "acl 1", "db:0/icmp": "acl 1"},
			Only:   []string{onDB + "SCTP 5432 · acl 1 · SCTP 5432"},
			Says:   []string{fromAlice + "tag:db:5432 over SCTP."},
		},
		{
			// Round 2: the page read this as tcp, and the planner can't.
			Name: "acl with an uppercase protocol", Policy: acls(aclTo("TCP", `["tag:prod:80"]`)),
			Reads:  []string{"laptop>server acl 1 any 0-65535 unread"},
			Allows: anyPath("server", "acl 1?"),
			Says:   []string{`From alice@example.com to tag:prod:80: tailsuite can't read its proto "TCP", so it can't say what this allows.`},
		},
		{
			Name: "acl with an unknown protocol beside one that reads", Policy: acls(aclTo("quic", `["tag:prod:443"]`), aclTo("tcp", `["tag:prod:443"]`)),
			Reads:  []string{"laptop>server acl 1 any 0-65535 unread", "laptop>server acl 2 tcp 443-443"},
			Allows: merge(anyPath("server", "acl 1?"), map[string]string{"server:443/tcp": "acl 2", "server:0/icmp": "acl 2"}),
			Only:   []string{onServer + "TCP 443 · acl 2 · TCP 443"},
			Says: []string{
				`From alice@example.com to tag:prod:443: tailsuite can't read its proto "quic", so it can't say what this allows.`,
				fromAlice + "tag:prod:443 over TCP.",
			},
		},
		{
			Name: "acl with a port that can't be read", Policy: acls(aclTo("", `["tag:prod:80", "tag:db:http"]`)),
			Reads:  []string{"laptop>db acl 1 any 0-65535 unread", "laptop>server acl 1 any 0-65535 unread"},
			Allows: merge(anyPath("server", "acl 1?"), anyPath("db", "acl 1?")),
			Says:   []string{`From alice@example.com to tag:prod:80, tag:db:http: tailsuite can't read the port in "tag:db:http", so it can't say what this allows.`},
		},
	}
}

// anyPath is every path the page test asks of one device, ICMP and SCTP too.
func anyPath(to, rule string) map[string]string {
	return everywhere(to, rule, "tcp", "udp", "sctp")
}

func merge(ms ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

// view loads the case's policy as a project and draws it.
func (c ruleCase) view(t *testing.T) View {
	t.Helper()
	return NewView(c.project(t))
}

func (c ruleCase) project(t *testing.T) *project.Project {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "tofu"), 0o700); err != nil {
		t.Fatal(err)
	}
	pin := func(device string) string {
		if ip := c.Pins[device]; ip != "" {
			return ", ip: " + ip
		}
		return ""
	}
	for name, body := range map[string]string{
		"policy.hujson": c.Policy,
		"lab.yaml": `version: 1
devices:
  laptop: { user: alice@example.com` + pin("laptop") + ` }
  server: { os: linux` + pin("server") + ` }
  db: { os: linux` + pin("db") + ` }
` + c.Lab,
		"tofu/tailnet.auto.tfvars": `devices = {
  server = { tags = ["tag:prod"] }
  db     = { tags = ["tag:db"] }
}
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := project.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The view says what each rule opens, as the planner reads it, so the page
// has nothing to read.
func TestTheViewReadsRules(t *testing.T) {
	for _, c := range ruleCases() {
		t.Run(c.Name, func(t *testing.T) {
			v := c.view(t)
			var got []string
			for _, r := range v.Reads {
				for _, o := range r.Opens {
					protocols := strings.Join(o.Protocols, "+")
					if protocols == "" {
						protocols = "any"
					}
					got = append(got, strings.TrimSpace(fmt.Sprintf("%s>%s %s %s %d-%d %s", r.From, r.To, o.Rule, protocols, o.First, o.Last, o.Unsure)))
				}
			}
			if !slices.Equal(got, c.Reads) {
				t.Errorf("reads:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(c.Reads, "\n"))
			}
		})
	}
}

// The baseline's wildcard check (0053) and the page read one rule the same
// way: each case, from every device instead of the laptop's user, opens the
// same protocols and ports on the same devices, or can't be read by either.
func TestTheBaselineAndTheViewReadAlike(t *testing.T) {
	compared := 0
	for _, c := range ruleCases() {
		c.Policy = strings.ReplaceAll(c.Policy, "alice@example.com", "*")
		t.Run(c.Name, func(t *testing.T) {
			p := c.project(t)
			rules, cause := p.Tailnet.Policy.WildcardRules()
			if cause != "" {
				return // the whole file can't be vouched for, so no rule is read
			}
			v, r := NewView(p), suite.NewResolver(p.Tailnet)
			for _, w := range rules {
				i := slices.IndexFunc(v.Rules, func(x Rule) bool { return x.Pointer == w.Rule })
				if i < 0 {
					t.Fatalf("the baseline reads %s, and the page doesn't list it", w.Rule)
				}
				rule := v.Rules[i]
				if w.Cause == "" && p.Tailnet.Policy.Condition(w.Rule) == policy.CauseNull {
					continue // the baseline leaves conditions to traffic (0053)
				}
				// A source that may be * is one the page can't match to devices.
				if w.Cause == policy.CauseForm && rule.Unread == "" && len(rule.Unclear) > 0 {
					continue
				}
				if (w.Cause != "") != (rule.Unread != "") {
					t.Errorf("%s: the baseline's cause is %q, and the page can't read %q", w.Rule, w.Cause, rule.Unread)
				}
				if w.Cause != "" {
					continue
				}
				var want, got []string
				for _, o := range w.Opens {
					m, err := r.Resolve(o.Dst, suite.AsDestination)
					if err != nil {
						continue
					}
					protocols := o.Protocol
					if protocols == "" {
						protocols = "tcp+udp"
					}
					for _, d := range m.Devices {
						if d != "laptop" {
							want = append(want, fmt.Sprintf("%s %s %d-%d", d, protocols, o.First, o.Last))
						}
					}
				}
				for _, read := range v.Reads {
					for _, o := range read.Opens {
						if read.From == "laptop" && o.Rule == rule.ID && o.Unsure != UnsureNames {
							got = append(got, fmt.Sprintf("%s %s %d-%d", read.To, strings.Join(o.Protocols, "+"), o.First, o.Last))
						}
					}
				}
				slices.Sort(want)
				slices.Sort(got)
				if !slices.Equal(got, want) {
					t.Errorf("%s: the page reads %q, the baseline %q", w.Rule, got, want)
				}
				compared += len(want)
			}
		})
	}
	if compared == 0 {
		t.Error("nothing was compared")
	}
}

// An IPv6 destination loses its brackets for both: it's an address, which a
// lab device could have, and never a name nobody knows.
func TestCutPortsOnThePage(t *testing.T) {
	c := ruleCase{Policy: acls(aclTo("tcp", `["[2001:db8::1]:443"]`))}
	v := c.view(t)
	if len(v.Reads) != 0 {
		t.Errorf("an address outside the tailnet could be a device: %+v", v.Reads)
	}
	if host, ports := policy.CutPorts("[*]:*"); host != "[*]" || ports != "*" {
		t.Errorf("[*]:* was read as %s and %s", host, ports)
	}
}

// A rule's note says "names no lab device" only of an entry read exactly.
func TestTheViewNotesWhatItCantMatch(t *testing.T) {
	for _, c := range []struct {
		id, missing, unclear string
		pins                 map[string]string
	}{
		{id: "192.0.2.0/24", missing: "192.0.2.0/24 names no lab device"},
		{id: "tag:none", missing: "tag:none names no lab device"},
		{id: "autogroup:internet", missing: "autogroup:internet names no lab device"},
		{id: "100.64.0.0/10"},
		{id: "100.64.0.0/24", unclear: "which lab devices 100.64.0.0/24 names"},
		{id: "100.64.0.0/24", unclear: "which lab devices 100.64.0.0/24 names", pins: map[string]string{"server": "100.64.0.10"}},
		{id: "ipset:x", unclear: "which lab devices ipset:x names"},
		{id: "", unclear: `which lab devices "" names`},
		{id: " ", unclear: `which lab devices " " names`},
		{id: "tag:prod"},
	} {
		v := ruleCase{Policy: grants(aliceTo(c.id)), Pins: c.pins}.view(t)
		if m, u := strings.Join(v.Rules[0].Missing, "; "), strings.Join(v.Rules[0].Unclear, "; "); m != c.missing || u != c.unclear {
			t.Errorf("%s: missing %q, unclear %q; want %q and %q", c.id, m, u, c.missing, c.unclear)
		}
	}
}

// A null defaultSrcPosture is named as the policy's, and only for a rule that
// falls back to it. A null of the rule's own is the rule's.
func TestTheViewNamesTheNull(t *testing.T) {
	rule := func(more string) string {
		return `{"defaultSrcPosture": null, "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]` + more + `}]}`
	}
	for more, want := range map[string]string{
		``:                     "the policy's defaultSrcPosture, which is null",
		`, "srcPosture": []`:   "",
		`, "srcPosture": null`: "a null in it",
		// The docs give a null via a meaning: none.
		`, "srcPosture": [], "via": null`: "",
		`, "app": null`:                   "a null in it",
	} {
		if got := (ruleCase{Policy: rule(more)}).view(t).Rules[0].Unread; got != want {
			t.Errorf("%q: unread %q, want %q", more, got, want)
		}
	}
}
