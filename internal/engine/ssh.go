package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/tailsuite/internal/login"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// SSHPolicy is a node's compiled SSH policy, as tailscaled holds it (`tailscale
// debug netmap`'s SSHPolicy). Only a node that runs Tailscale's SSH server reads
// its own. An empty one refuses everybody.
type SSHPolicy struct {
	Rules []SSHRule
	// Unreadable is why the policy couldn't be read. It then holds no marker,
	// and may accept anyone.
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

// SSHMarkerLogin is the login that marks the SSH policy of the apply whose filter
// marker is on port. No node has that account, and the agent never makes one, so
// nobody can log in with it.
func SSHMarkerLogin(port uint16) string { return login.MarkerPrefix + strconv.Itoa(int(port)) }

// HasMarker says whether the policy holds the SSH marker of the apply whose filter
// marker is on port.
func (p SSHPolicy) HasMarker(port uint16) bool {
	return slices.ContainsFunc(p.Rules, func(r SSHRule) bool { return r.Users[SSHMarkerLogin(port)] != "" })
}

// markerPorts are the ports of every apply whose SSH marker the policy holds.
func (p SSHPolicy) markerPorts() []uint16 {
	var out []uint16
	for _, r := range p.Rules {
		for name := range r.Users {
			if s, ok := strings.CutPrefix(name, login.MarkerPrefix); ok {
				if port, err := strconv.ParseUint(s, 10, 16); err == nil {
					out = append(out, uint16(port))
				}
			}
		}
	}
	return out
}

// SSHMarkerNote labels the SSH marker in the patch the user is shown.
const SSHMarkerNote = "tailsuite's readiness marker for SSH: a login that no device has an account for, so it lets nobody in"

// WithSSHMarker adds the SSH marker to an engine's copy of the policy, beside
// WithMarker's, and returns the new copy and the operations it took. servers are
// the identities of the lab's SSH servers, a tag or a login each. An SSH rule's
// source can't be an address, so each identity gets a rule from itself to itself.
// With no server, nothing changes.
//
// The filter's marker isn't enough: headscale 0.29.6 sends an empty SSH policy
// when it can't compile the rules, and every login would then be refused. The
// marker also keeps the section from being empty: a node that's sent no SSH policy
// keeps the last one it had.
func WithSSHMarker(src []byte, port uint16, servers []string) ([]byte, []PatchOp, error) {
	if len(servers) == 0 {
		return slices.Clone(src), nil, nil
	}
	f, err := policy.Parse(src)
	if err != nil {
		return nil, nil, err
	}
	rules, hasRules := f.FilePointer("/ssh")
	owners, hasOwners := f.FilePointer("/tagOwners")
	// Lower refuses a null section.
	if hasRules && f.Policy.SSH == nil || hasOwners && f.Policy.TagOwners == nil {
		return nil, nil, errors.New("the policy has an ssh section that isn't a list, or a tagOwners section that isn't an object")
	}
	// Lower refuses these too, before a lab starts.
	for i, r := range f.Policy.SSH {
		for _, name := range r.Users {
			if strings.HasPrefix(strings.TrimSpace(name), login.MarkerPrefix) {
				return nil, nil, fmt.Errorf("the policy's ssh rule %d names the login %q, and tailsuite marks a policy with those: the lab couldn't tell the rule from the marker", i+1, name)
			}
		}
	}

	var ops []PatchOp
	add := func(path string, value any) error {
		b, err := json.Marshal(value)
		ops = append(ops, PatchOp{Op: "add", Path: path, Value: b, Note: SSHMarkerNote})
		return err
	}
	var errs []error
	if !hasRules {
		rules = "/ssh"
		errs = append(errs, add(rules, []string{}))
	}
	ids := slices.Compact(slices.Sorted(slices.Values(servers)))
	// A device can have a tag that the policy never defines, and no rule can name
	// one. An owner only says who may give a device the tag, so none is needed.
	for _, id := range ids {
		if _, defined := f.Policy.TagOwners[id]; defined || !strings.HasPrefix(id, "tag:") {
			continue
		}
		if !hasOwners {
			owners, hasOwners = "/tagOwners", true
			errs = append(errs, add(owners, struct{}{}))
		}
		errs = append(errs, add(owners+"/"+strings.NewReplacer("~", "~0", "/", "~1").Replace(id), []string{}))
	}
	for _, id := range ids {
		errs = append(errs, add(rules+"/-", struct {
			Action string   `json:"action"`
			Src    []string `json:"src"`
			Dst    []string `json:"dst"`
			Users  []string `json:"users"`
		}{"accept", []string{id}, []string{id}, []string{SSHMarkerLogin(port)}}))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, nil, err
	}
	out, err := ApplyPatch(src, ops)
	if err != nil {
		return nil, nil, err
	}
	return out, ops, nil
}

// SSHServer is what a node's own Tailscale client says of its SSH server.
type SSHServer struct {
	// On says the client runs the server. It doesn't show that the server
	// answers anybody.
	On bool
	// Policy is what the server decides logins by.
	Policy SSHPolicy
	// Current says that Policy is from the lab's last apply, by its marker.
	Current bool
}

// ReadSSHServer reads a node's SSH server from its `tailscale debug prefs` and its
// netmap. port is the marker of the lab's last apply. What can't be read is an
// error, never a server that's off or a policy that lets nobody in.
func ReadSSHServer(prefs []byte, nm Netmap, port uint16) (SSHServer, error) {
	var p struct{ RunSSH *bool }
	if err := json.Unmarshal(prefs, &p); err != nil {
		return SSHServer{}, fmt.Errorf("reading the client's preferences: %w", err)
	}
	if p.RunSSH == nil {
		return SSHServer{}, errors.New("the client doesn't say whether it runs an SSH server")
	}
	if nm.SSH.Unreadable != nil {
		return SSHServer{}, nm.SSH.Unreadable
	}
	return SSHServer{On: *p.RunSSH, Policy: nm.SSH, Current: nm.SSH.HasMarker(port)}, nil
}
