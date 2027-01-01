package sshlogins

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Table is what must become of every login on testdata/logins' lab, written by hand
// from its policy: each of its four servers, from each other device, as each account.
// The keys are "laptop>server root". What's denied says where. checks says whether the
// engine whose copy of the policy runs can show an SSH check: headscale's can, and the
// Tailscale engine's can't.
func Table(checks bool) map[string]string {
	devices := []string{"laptop", "desk", "phone", "kiosk", "server", "db", "vault"}
	accounts := []string{"root", "tailsuite-user", "admin", "alice", "deploy", "ops"}
	out := map[string]string{}
	set := func(from, to, state string, as ...string) {
		for _, a := range as {
			out[from+">"+to+" "+a] = state
		}
	}
	// Whoever no network rule lets reach port 22 is stopped there.
	for _, to := range []string{"desk", "server", "db", "vault"} {
		for _, from := range devices {
			if from != to {
				set(from, to, "denied network", accounts...)
			}
		}
	}
	// Whoever gets there needs an ssh rule for the account too.
	for _, way := range [][2]string{{"laptop", "server"}, {"desk", "server"}, {"phone", "server"}, {"kiosk", "server"}, {"server", "db"}, {"laptop", "desk"}} {
		set(way[0], way[1], "denied ssh", accounts...)
	}
	for _, alices := range []string{"laptop", "desk"} {
		set(alices, "server", "accepted", "root", "admin")
		set(alices, "server", map[bool]string{true: "check", false: "REFUSED"}[checks], "ops")
	}
	set("phone", "server", "accepted", "tailsuite-user", "admin", "alice", "deploy", "ops")
	set("server", "db", "accepted", "root")
	set("laptop", "desk", "accepted", "alice")
	return out
}

// TableProblems is where a finished table isn't as Table has it.
func TableProblems(got map[string]string, checks bool) []string {
	want := Table(checks)
	both := maps.Clone(want)
	maps.Copy(both, got)
	var out []string
	for _, at := range slices.Sorted(maps.Keys(both)) {
		if got[at] != want[at] {
			out = append(out, fmt.Sprintf("%s: %q, want %q", strings.Replace(at, ">", " → ", 1), got[at], want[at]))
		}
	}
	return out
}
