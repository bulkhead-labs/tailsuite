package headscale

import "github.com/bulkhead-labs/tailsuite/internal/engine"

// capabilities is 0016's matrix for headscale 0.29.6, as built so far. A
// capability is refused until the milestone that builds it ships; Target
// and Milestone say where it's going.
var capabilities = engine.Capabilities{
	{Capability: engine.GrantsACLs, Support: engine.Native, Note: "between tags, hosts, users and groups, and *, in every port and protocol form Tailscale's docs give; any other spelling refuses the run. Traffic is TCP, UDP and pings: what only another protocol could show is UNKNOWN (decision 0055)"},
	{Capability: engine.UsersGroups, Support: engine.Native, Note: "matched by login, as the user's email"},
	{Capability: engine.AutogroupMember, Support: engine.Native, Note: "in grants, ACLs and ssh rules. A source of autogroup:self that isn't a user, a group, a role, autogroup:member or, in an ACL, * refuses the run, as headscale rejects the policy; an ssh rule into autogroup:member refuses its logins (decision 0072)"},
	{Capability: engine.AutogroupTagged, Support: engine.Refused, Target: engine.Native, Milestone: "M4"},
	{Capability: engine.AutogroupShared, Support: engine.Refused, Note: "headscale has no sharing, and no groups from an identity provider"},
	{Capability: engine.RoleAutogroups, Support: engine.Lowered, Note: "as tag owners, to the lab's admin, which can't change who reaches what; elsewhere, to the users lab.yaml gives that role, when every user has their roles listed (decision 0025)"},
	{Capability: engine.Posture, Support: engine.Refused, Note: "declined upstream (headscale#2458)"},
	{Capability: engine.IPSets, Support: engine.Refused, Target: engine.Lowered, Milestone: "M4", Note: "to be expanded to addresses (#144)"},
	{Capability: engine.SubnetRoutes, Support: engine.Native, Note: "IPv4: the routes that tofu/ lists, and the machines on lab.yaml's lans (decisions 0066, 0068 and 0069)"},
	{Capability: engine.ExitNodes, Support: engine.Native, Note: "IPv4: the one that tofu/ turns on. The internet behind it is a stand-in inside the lab, and nothing reaches the real one (decision 0071)"},
	{Capability: engine.Via, Support: engine.Refused, Target: engine.Native, Milestone: "M4", Note: "#178"},
	{Capability: engine.IPv6Routes, Support: engine.Refused, Note: "the lab's probes are IPv4"},
	{Capability: engine.OverlappingRoutes, Support: engine.Refused, Note: "which router carries the traffic can change, and with it whose filter decides (decision 0066)"},

	{Capability: engine.SSH, Support: engine.Native, Note: "logins into the devices that have ssh: true in lab.yaml, let in or refused; a rule that headscale can't take refuses the logins it could be about (decisions 0065 and 0067)"},
	{Capability: engine.SSHLocalpart, Support: engine.Refused, Note: "headscale 0.29.6 lets these rules in to the source's own devices too, and nobody has shown whether Tailscale does (decision 0067)"},
	{Capability: engine.SSHCheck, Support: engine.Refused, Target: engine.Native, Milestone: "M3", Note: "#170: the demand is proven; completing it is UNKNOWN"},
	{Capability: engine.SSHRecording, Support: engine.Refused, Note: "not planned: headscale has none, and Tailscale has deprecated its own (decision 0059)"},
	{Capability: engine.Funnel, Support: engine.Refused, Note: "the baseline check reads it from the policy file (0053)"},
	{Capability: engine.NodeAttrs, Support: engine.Refused},
	{Capability: engine.AttrConfig, Support: engine.Refused},
	{Capability: engine.Services, Support: engine.Refused},
	{Capability: engine.ExternalTailnets, Support: engine.Refused},
	{Capability: engine.AppGrants, Support: engine.Refused},
	{Capability: engine.PinnedIPv4, Support: engine.Refused, Target: engine.Native, Milestone: "M4", Note: "headscale 0.29.6 can't set a node's address: no API does, and its database can't be edited without a restart (decision 0025, #67)"},
	{Capability: engine.PinnedIPv6, Support: engine.Refused},
	{Capability: engine.CompiledFilter, Support: engine.Native},
	{Capability: engine.IPv4Disabled, Support: engine.Refused},
}
