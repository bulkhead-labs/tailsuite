package suite

import (
	"slices"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// An identity Resolve can't settle could be a device, unless what the lab
// pins says it isn't.
func TestCouldName(t *testing.T) {
	f, err := policy.Parse([]byte(`{"hosts": {"nas": "100.64.0.9"}, "grants": []}`))
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver(model.Tailnet{Policy: f, Devices: []model.Device{
		{Name: "pinned", User: "alice@example.com", IPv4: "100.64.0.10"},
		{Name: "loose", User: "alice@example.com"},
	}})
	for _, c := range []struct {
		id, device string
		want       bool
	}{
		{"nas", "pinned", false},
		{"nas", "loose", true},
		{"100.64.0.10", "pinned", true},
		{"192.0.2.1", "loose", false},
		{"ipset:x", "pinned", true},
		{"tag:none", "loose", false},
		{"autogroup:internet", "loose", false},
	} {
		if got := r.CouldName(c.id, c.device); got != c.want {
			t.Errorf("CouldName(%s, %s) = %v, want %v", c.id, c.device, got, c.want)
		}
	}
}

// A policy test's proto is read by name, as a rule's is.
func TestPolicyTestProtocols(t *testing.T) {
	for in, want := range map[string][]string{
		"": {"tcp", "udp"}, "TCP": {"tcp"}, "6": {"tcp"}, "17": {"udp"}, "132": {"sctp"}, "sctp": {"sctp"}, "253": {"253"}, "quic": {"quic"},
	} {
		if got := protocols(in); !slices.Equal(got, want) {
			t.Errorf("protocols(%q) = %v, want %v", in, got, want)
		}
	}
}
