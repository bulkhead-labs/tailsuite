package tailscale

import (
	"slices"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
)

// spikeRulesHeld says whether a filter holds both rules of
// TestBareGrantsCompiledFilter's positive policy: TCP 8080 and UDP 8082.
// That test needs real credentials, so what it waits for is checked here,
// where every PR runs it.
func spikeRulesHeld(f engine.Filter) bool {
	return slices.ContainsFunc(f.Rules, func(r engine.FilterRule) bool { return r.HasPort(8080) }) &&
		slices.ContainsFunc(f.Rules, func(r engine.FilterRule) bool { return r.HasUDPPort(8082) })
}

// Tailscale compiles a grant for tcp:8080 and udp:8082 to a rule for each
// protocol. The addresses are synthetic.
func TestSpikeRulesHeld(t *testing.T) {
	const (
		tcp8080 = `{"SrcIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"], "DstPorts": [{"IP": "100.64.0.2", "Ports": {"First": 8080, "Last": 8080}}, {"IP": "fd7a:115c:a1e0::2", "Ports": {"First": 8080, "Last": 8080}}], "IPProto": [6]}`
		udp8082 = `{"SrcIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"], "DstPorts": [{"IP": "100.64.0.2", "Ports": {"First": 8082, "Last": 8082}}, {"IP": "fd7a:115c:a1e0::2", "Ports": {"First": 8082, "Last": 8082}}], "IPProto": [17]}`
		tcp8082 = `{"SrcIPs": ["100.64.0.1"], "DstPorts": [{"IP": "100.64.0.2", "Ports": {"First": 8082, "Last": 8082}}], "IPProto": [6]}`
	)
	for name, tc := range map[string]struct {
		rules string
		want  bool
	}{
		"both rules":              {tcp8080 + "," + udp8082, true},
		"both, the other way":     {udp8082 + "," + tcp8080, true},
		"TCP only":                {tcp8080, false},
		"UDP only":                {udp8082, false},
		"8082 over TCP, not UDP":  {tcp8080 + "," + tcp8082, false},
		"empty, as after a reset": {"", false},
	} {
		nm, err := engine.ParseNetmap([]byte(`{"PacketFilterRules": [` + tc.rules + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := spikeRulesHeld(nm.Filter); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
