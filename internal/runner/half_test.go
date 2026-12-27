package runner

import (
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/suite"
)

// The runner reads TCP only so far, so nothing about UDP or ICMP is ever a
// PASS or a proven block. Nor does a UDP listener's probe stand in for the
// TCP half of a test when nothing listens for TCP.
func TestUDPAndPingsAreNeverProvenYet(t *testing.T) {
	r := &runner{}
	for name, c := range map[string]struct {
		protocols  []string
		probe      string
		noListener []string
		causes     []string
	}{
		"udp":                      {[]string{"udp"}, "udp", nil, []string{"no-probe"}},
		"a ping":                   {[]string{"icmp"}, "icmp", nil, []string{"no-probe"}},
		"tcp and udp, only udp":    {[]string{"tcp", "udp"}, "udp", []string{"tcp"}, []string{"no-listener", "no-probe"}},
		"a protocol with no probe": {[]string{"sctp"}, "", nil, []string{"no-probe"}},
	} {
		for _, expect := range []string{suite.Allow, suite.Deny} {
			pt := suite.Planned{Test: suite.Test{Name: "x", Port: 53, Expect: expect, Protocols: c.protocols}}
			pr := r.pair(t.Context(), pt, suite.PlannedPair{Pair: suite.Pair{From: "a", To: "b"}, Probe: c.probe, NoListener: c.noListener})
			if pr.Result != Unknown || len(pr.Halves) != len(c.causes) {
				t.Errorf("%s, %s: %+v, want UNKNOWN", name, expect, pr)
				continue
			}
			for i, h := range pr.Halves {
				if h.Saw != sawUnknown || h.Cause != c.causes[i] || h.Outcome != nil {
					t.Errorf("%s, %s: the %s half is %+v, want unknown for %s, with nothing sent", name, expect, h.Protocol, h, c.causes[i])
				}
			}
		}
	}
}
