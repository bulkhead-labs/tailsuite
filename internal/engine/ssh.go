package engine

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
)

// SSHPolicy is a node's compiled SSH policy, as tailscaled holds it (`tailscale
// debug netmap`'s SSHPolicy). Only a node that runs Tailscale's SSH server reads
// its own. An empty one refuses everybody.
type SSHPolicy struct {
	Rules []SSHRule
	// Unreadable is why the policy couldn't be read. It may then accept anyone.
	Unreadable error
}

// SSHRule is one compiled SSH rule.
type SSHRule struct {
	// Principals are the sources it's about, as they came. Only a nodeIP says
	// here whom it means.
	Principals []map[string]any `json:"principals"`
	// Users maps a login to the account it becomes: "=" is the one with the same
	// name, and "" is none. "*" stands for every login with no entry of its own.
	Users  map[string]string `json:"sshUsers"`
	Action *SSHAction        `json:"action"`
}

// SSHAction is what a rule does with a login it matches.
type SSHAction struct {
	Accept bool `json:"accept"`
	Reject bool `json:"reject"`
	// HoldAndDelegate is where the server asks what to do, as for a check.
	HoldAndDelegate string `json:"holdAndDelegate"`
}

func parseSSHPolicy(raw json.RawMessage) SSHPolicy {
	var p struct {
		Rules []SSHRule `json:"rules"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return SSHPolicy{Unreadable: fmt.Errorf("reading the SSH policy: %w", err)}
		}
	}
	return SSHPolicy{Rules: p.Rules}
}

// MayAccept says whether the policy may let a device with these addresses log in
// as login. Whatever it can't tell counts as yes, so that a refusal is the
// policy's only when this says no.
func (p SSHPolicy) MayAccept(from []netip.Addr, login string) bool {
	if p.Unreadable != nil || !slices.ContainsFunc(from, netip.Addr.IsValid) {
		return true
	}
	return slices.ContainsFunc(p.Rules, func(r SSHRule) bool {
		account, named := r.Users[login]
		if !named {
			account = r.Users["*"]
		}
		if account == "" || r.Action != nil && *r.Action == (SSHAction{Reject: true}) {
			return false
		}
		return slices.ContainsFunc(r.Principals, func(who map[string]any) bool {
			ip, _ := who["nodeIP"].(string)
			a, err := netip.ParseAddr(ip)
			return err != nil || len(who) != 1 || slices.Contains(from, a)
		})
	})
}
