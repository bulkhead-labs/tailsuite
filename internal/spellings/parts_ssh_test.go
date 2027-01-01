package spellings

import (
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
)

// sshPaths is why no network path depends on an ssh rule, where a login does.
const sshPaths = "an ssh rule says who may log in, and opens no network path (0065)"

// spaced is why an action with a space around it is the action.
const spaced = "Tailscale's API saves an action with a space, and headscale 0.29.6 reads it without (0065)"

var (
	asRoot     = value{kind: account, plain: "root", gone: "deploy"}
	anyButRoot = value{kind: account, plain: "autogroup:nonroot", gone: "root", login: "deploy"}
	// ownDevice is the one user a rule can have as a destination: its source.
	ownDevice = value{kind: login, plain: "alice@example.com", gone: "tag:db", to: "tablet"}
	// sshSources and sshDestinations are the kinds an ssh rule can have.
	sshSources      = ofKinds(sources, login, group, tag, autogroup)
	sshDestinations = append(ofKinds(destinations, tag, autogroup), ownDevice)
)

// ofKinds are the values of some kinds.
func ofKinds(values []value, kinds ...kind) []value {
	return slices.DeleteFunc(slices.Clone(values), func(v value) bool { return !slices.Contains(kinds, v.kind) })
}

var sshParts = []part{
	{at: "ssh.action", required: true, loginsOnly: sshPaths, values: []value{{kind: word, plain: "accept", gone: "check"}}, odd: []string{"deny", "drop"},
		same:   map[string]string{`" accept"`: spaced, `"accept "`: spaced},
		policy: `{"ssh": [{"action": "§", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}], ` + everyoneReaches + `}`},
	// Tailscale's docs rule out an address, a host and every device on both sides (0065).
	{at: "ssh.src", required: true, loginsOnly: sshPaths, values: sshSources, odd: []string{"*", "autogroup:danger-all", "lap", "100.64.0.1"},
		policy: `{"ssh": [{"action": "accept", "src": ["§"], "dst": ["tag:prod"], "users": ["root"]}], ` + everyoneReaches + `}`},
	{at: "ssh.dst", required: true, loginsOnly: sshPaths, values: sshDestinations, odd: []string{"*", "web", "100.64.0.10"},
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["§"], "users": ["root"]}], ` + everyoneReaches + `}`},
	{at: "ssh.users", required: true, loginsOnly: sshPaths, values: []value{asRoot, anyButRoot},
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["§"]}], ` + everyoneReaches + `}`},
	{at: "ssh.users", needs: engine.SSHLocalpart,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["localpart:*@example.com"]}]}`},
	// How long a sign-in counts changes nothing in a lab, where nobody signs in (0075).
	{at: "ssh.checkPeriod", loginsOnly: sshPaths, unseen: true, values: []value{{kind: word, plain: "always", gone: "20h", needs: engine.SSHCheck}},
		same:   map[string]string{"null": "Tailscale's API saves a null checkPeriod, and headscale 0.29.6 takes it for none (0065)"},
		policy: `{"ssh": [{"action": "check", "checkPeriod": "§", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}], ` + everyoneReaches + `}`},
	{at: "ssh.recorder", needs: engine.SSHRecording,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"], "recorder": ["tag:db"]}]}`},
	{at: "ssh.enforceRecorder", needs: engine.SSHRecording,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"], "recorder": ["tag:db"], "enforceRecorder": true}]}`},
	{at: "ssh.srcPosture", needs: engine.Posture,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"], "srcPosture": ["posture:linux"]}], "postures": {"posture:linux": ["node:os == 'linux'"]}}`},
	{at: "ssh.acceptEnv", apart: "it picks which variables a session gets, not who gets one",
		policy:  `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"], "acceptEnv": ["GIT_*"]}], ` + everyoneReaches + `}`,
		without: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}], ` + everyoneReaches + `}`},

	{at: "sshTests.src", required: true, needs: engine.SSH, apart: testsApart, values: ofKinds(sources, login, group, tag),
		policy: `{"sshTests": [{"src": "§", "dst": ["tag:prod"], "accept": ["root"]}], ` + everyoneReaches + `}`},
	{at: "sshTests.dst", required: true, needs: engine.SSH, apart: testsApart, values: []value{dstTag, ownDevice},
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["§"], "accept": ["root"]}], ` + everyoneReaches + `}`},
	// A test names one account, never a form that stands for many.
	{at: "sshTests.accept", required: true, needs: engine.SSH, apart: testsApart, values: []value{asRoot}, odd: []string{anyButRoot.plain},
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "accept": ["§"]}], ` + everyoneReaches + `}`},
	{at: "sshTests.check", required: true, needs: engine.SSHCheck, apart: testsApart, values: []value{asRoot}, odd: []string{anyButRoot.plain},
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "check": ["§"]}], ` + everyoneReaches + `}`},
	{at: "sshTests.deny", required: true, needs: engine.SSH, apart: testsApart, values: []value{asRoot}, odd: []string{anyButRoot.plain},
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "deny": ["§"]}], ` + everyoneReaches + `}`},
	{at: "sshTests.srcPostureAttrs", needs: engine.Posture,
		policy:  `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "accept": ["root"], "srcPostureAttrs": {"node:os": "linux"}}], ` + everyoneReaches + `}`,
		without: `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "accept": ["root"]}], ` + everyoneReaches + `}`},
}
