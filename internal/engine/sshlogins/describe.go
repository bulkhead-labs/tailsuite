package sshlogins

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/publiclog"
)

// Held is a line for a test's log on what a node's own client says of its SSH server.
// When it couldn't be read, ok is false and the line says only why: an empty answer
// isn't a server that's off, with no rules.
func Held(ctx context.Context, lab engine.Lab, n engine.Node) (line string, ok bool) {
	s, err := lab.SSHServer(ctx, n)
	if err != nil {
		return n.Name + "'s SSH server couldn't be read: " + Clean(err.Error(), lab.Nodes()), false
	}
	return n.Name + "'s SSH server: " + Describe(s, lab.Nodes()), true
}

// Describe is what a server's client says of it, for a test's log: which rules it
// decides logins by, and how they name their sources. An address reads as its
// device's name. A link isn't shown, since a check's would let its reader complete
// the check, nor is a value that nobody expects.
func Describe(s engine.SSHServer, nodes []engine.Node) string {
	state := "off"
	if s.On {
		state = "on"
	}
	marked := "without the last apply's marker"
	if s.Current {
		marked = "with the last apply's marker"
	}
	out := []string{fmt.Sprintf("%s, with a policy of %d rules, %s", state, len(s.Policy.Rules), marked)}
	if s.Policy.Unreadable != nil {
		out = append(out, "it can't be read: "+Clean(s.Policy.Unreadable.Error(), nodes))
	}
	for i, r := range s.Policy.Rules {
		var who, users []string
		for _, p := range r.Principals {
			for _, key := range slices.Sorted(maps.Keys(p)) {
				who = append(who, key+" "+source(p[key], nodes))
			}
			if len(p) != 1 {
				who = append(who, fmt.Sprintf("(%d fields in one)", len(p)))
			}
		}
		for _, name := range slices.Sorted(maps.Keys(r.Users)) {
			users = append(users, fmt.Sprintf("%q: %q", name, r.Users[name]))
		}
		out = append(out, fmt.Sprintf("  %d. %s from [%s] as {%s}", i+1, action(r.Action), strings.Join(who, ", "), strings.Join(users, ", ")))
	}
	return strings.Join(out, "\n")
}

func action(a *engine.SSHAction) string {
	if a == nil {
		return "no action"
	}
	var does []string
	for _, d := range []struct {
		what string
		is   bool
	}{{"accept", a.Accept}, {"reject", a.Reject}, {"hold and delegate", a.HoldAndDelegate != ""}} {
		if d.is {
			does = append(does, d.what)
		}
	}
	if len(does) == 0 {
		return "an action that does nothing"
	}
	return strings.Join(does, " and ")
}

func source(v any, nodes []engine.Node) string {
	text, ok := v.(string)
	if !ok {
		return fmt.Sprintf("(%T)", v)
	}
	a, err := netip.ParseAddr(text)
	if err != nil {
		return "(no address)"
	}
	for _, n := range nodes {
		switch a {
		case n.IPv4:
			return n.Name + "'s IPv4"
		case n.IPv6:
			return n.Name + "'s IPv6"
		}
	}
	return "(no device's address)"
}

var link = regexp.MustCompile(`[a-z]+://\S+`)

// Clean is text for a log that anybody can read: with each device's name for its
// addresses, no link, and nothing else that publiclog leaves out.
func Clean(text string, nodes []engine.Node) string {
	text = link.ReplaceAllString(text, "(a link)")
	for _, n := range nodes {
		for _, a := range []netip.Addr{n.IPv4, n.IPv6} {
			if a.IsValid() {
				text = regexp.MustCompile(regexp.QuoteMeta(a.String())+`\b`).ReplaceAllString(text, n.Name)
			}
		}
	}
	return publiclog.Clean(text)
}
