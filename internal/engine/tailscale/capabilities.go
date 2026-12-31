package tailscale

import "github.com/bulkhead-labs/tailsuite/internal/engine"

// capabilities is 0016's matrix for the Tailscale throwaway-tailnet
// engine, as built in M1 (decision 0043). A capability is refused until
// the milestone that builds it ships; Target and Milestone say where it's
// going. A capability with no row is refused.
var capabilities = engine.Capabilities{
	{Capability: engine.GrantsACLs, Support: engine.Native, Note: "between tags, hosts, users (lowered to tags) and groups, and *, in every port and protocol form Tailscale's docs give; any other spelling refuses the run. Traffic is TCP, UDP and pings: what only another protocol could show is UNKNOWN (decision 0055)"},
	{Capability: engine.UsersGroups, Support: engine.Lowered, Note: "one user becomes one tag, recorded in the patch; rules whose meaning depends on the source's login are refused until #21 (decision 0043)"},
	{Capability: engine.AutogroupMember, Support: engine.Refused, Note: "API-only tailnets have no human users; #21 (M4) decides autogroup:member and autogroup:self"},
	{Capability: engine.AutogroupTagged, Support: engine.Refused, Note: "while users are lowered to tags every lab device is tagged; #21 (M4) decides"},
	{Capability: engine.AutogroupShared, Support: engine.Refused, Note: "API-only tailnets have no sharing, and no groups synced from an identity provider"},
	{Capability: engine.RoleAutogroups, Support: engine.Refused, Note: "API-only tailnets have no human users (Tailscale says users are coming)"},
	{Capability: engine.Posture, Support: engine.Refused, Target: engine.Native, Milestone: "M4", Note: "native; #57 checks attrConfig in API-only tailnets (research 0006)"},
	{Capability: engine.IPSets, Support: engine.Refused, Target: engine.Native, Milestone: "M4", Note: "#144"},
	{Capability: engine.SubnetRoutes, Support: engine.Native, Note: "IPv4: the routes that tofu/ lists, and the machines on lab.yaml's lans (decisions 0066, 0068, 0069 and 0070)"},
	{Capability: engine.ExitNodes, Support: engine.Refused, Target: engine.Native, Milestone: "M3", Note: "#249, if a test shows that they reach only the lab's stand-in internet (decision 0059)"},
	{Capability: engine.Via, Support: engine.Refused, Target: engine.Native, Milestone: "M4", Note: "#178"},
	{Capability: engine.IPv6Routes, Support: engine.Refused, Note: "the lab's probes are IPv4"},
	{Capability: engine.OverlappingRoutes, Support: engine.Refused, Note: "which router carries the traffic can change, and with it whose filter decides (decision 0066)"},

	{Capability: engine.SSH, Support: engine.Native, Note: "logins into the devices that have ssh: true in lab.yaml, let in or refused; a rule that Tailscale might not take refuses the logins it could be about (decisions 0065 and 0067)"},
	{Capability: engine.SSHLocalpart, Support: engine.Refused, Note: "a tagged device has no login; #21 (M4) decides"},
	{Capability: engine.SSHCheck, Support: engine.Refused, Note: "a tagged device has no login, and Tailscale refuses check mode from a tagged source"},
	{Capability: engine.SSHRecording, Support: engine.Refused, Note: "not planned: Tailscale has deprecated it (decision 0059)"},
	{Capability: engine.Funnel, Support: engine.Refused, Note: "the baseline check reads it from the policy file (0053); #57 settles nodeAttrs in API-only tailnets"},
	{Capability: engine.NodeAttrs, Support: engine.Refused, Note: "no milestone builds them; #57 settles nodeAttrs in API-only tailnets"},
	{Capability: engine.AttrConfig, Support: engine.Refused, Target: engine.Native, Milestone: "M4", Note: "research 0006: this test organization's API-only tailnets are not permitted to use attrConfig; #57 settles it"},
	{Capability: engine.Services, Support: engine.Refused, Note: "no milestone adds services yet"},
	{Capability: engine.ExternalTailnets, Support: engine.Refused, Note: "API-only tailnets have no human users to share from"},
	{Capability: engine.AppGrants, Support: engine.Refused, Target: engine.Native, Milestone: "M4", Note: "#144"},
	{Capability: engine.PinnedIPv4, Support: engine.Native, Note: "POST /api/v2/device/{id}/ip (research 0006)"},
	{Capability: engine.PinnedIPv6, Support: engine.Refused},
	{Capability: engine.CompiledFilter, Support: engine.Native},
	{Capability: engine.IPv4Disabled, Support: engine.Refused, Note: "the lab's probes are IPv4"},
	{Capability: engine.PolicyTests, Support: engine.Refused, Note: "the policy's own tests are removed from the copy and run with real traffic (0015)"},
}
