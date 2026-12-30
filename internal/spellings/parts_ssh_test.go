package spellings

import "github.com/bulkhead-labs/tailsuite/internal/engine"

// sshApart is why no path depends on an ssh rule. A login does, and while both
// engines refuse every login, no reader can tell one valid spelling from another
// (unseen). Once an engine runs them, this file has to say what each part does to
// a login.
const sshApart = "an ssh rule says who may log in, and opens no network path (0065)"

var (
	account    = value{kind: word, plain: "root", gone: "deploy"}
	anyButRoot = value{kind: autogroup, plain: "autogroup:nonroot", gone: "root"}
	// ownDevice is the one user a rule can have as a destination: its source.
	ownDevice = value{kind: login, plain: "alice@example.com", gone: "tag:db", to: "tablet"}
)

var sshParts = []part{
	{at: "ssh", needs: engine.SSH,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}]}`},
	{at: "ssh.action", required: true, apart: sshApart, unseen: true, values: []value{{kind: word, plain: "accept", gone: "check"}},
		policy: `{"ssh": [{"action": "§", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}], ` + everyoneReaches + `}`},
	{at: "ssh.src", required: true, apart: sshApart, unseen: true, values: []value{srcLogin, srcGroup, {kind: tag, plain: "tag:db", gone: "tag:prod", from: "db"}},
		policy: `{"ssh": [{"action": "accept", "src": ["§"], "dst": ["tag:prod"], "users": ["root"]}], ` + everyoneReaches + `}`},
	{at: "ssh.dst", required: true, apart: sshApart, unseen: true, values: []value{dstTag, ownDevice},
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["§"], "users": ["root"]}], ` + everyoneReaches + `}`},
	{at: "ssh.users", required: true, apart: sshApart, unseen: true, values: []value{account, anyButRoot},
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["§"]}], ` + everyoneReaches + `}`},
	{at: "ssh.users", needs: engine.SSHLocalpart,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["localpart:*@example.com"]}]}`},
	{at: "ssh.checkPeriod", needs: engine.SSHCheck,
		policy: `{"ssh": [{"action": "check", "checkPeriod": "20h", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}]}`},
	{at: "ssh.recorder", needs: engine.SSHRecording,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"], "recorder": ["tag:db"]}]}`},
	{at: "ssh.enforceRecorder", needs: engine.SSHRecording,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"], "recorder": ["tag:db"], "enforceRecorder": true}]}`},
	{at: "ssh.srcPosture", needs: engine.Posture,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"], "srcPosture": ["posture:linux"]}], "postures": {"posture:linux": ["node:os == 'linux'"]}}`},
	{at: "ssh.acceptEnv", apart: "it picks which variables a session gets, not who gets one",
		policy:  `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"], "acceptEnv": ["GIT_*"]}], ` + everyoneReaches + `}`,
		without: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}], ` + everyoneReaches + `}`},

	{at: "sshTests", needs: engine.SSH,
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "deny": ["root"]}]}`},
	// Refused or not, a test that expects a login excuses the open path to it.
	{at: "sshTests.src", required: true, needs: engine.SSH, apart: testsApart, values: []value{srcLogin, srcGroup},
		policy: `{"sshTests": [{"src": "§", "dst": ["tag:prod"], "accept": ["root"]}], ` + everyoneReaches + `}`},
	{at: "sshTests.dst", required: true, needs: engine.SSH, apart: testsApart, values: []value{dstTag},
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["§"], "accept": ["root"]}], ` + everyoneReaches + `}`},
	// Whoever the login is, the path to it is the same. With no login it would be a
	// test of the port alone.
	{at: "sshTests.accept", required: true, apart: testsApart, unseen: true, values: []value{account},
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "accept": ["§"]}], ` + everyoneReaches + `}`},
	{at: "sshTests.check", required: true, apart: testsApart, unseen: true, values: []value{account},
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "check": ["§"]}], ` + everyoneReaches + `}`},
	{at: "sshTests.deny", required: true, apart: testsApart, unseen: true, values: []value{account},
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "deny": ["§"]}], ` + everyoneReaches + `}`},
	{at: "sshTests.srcPostureAttrs", needs: engine.Posture,
		policy:  `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "accept": ["root"], "srcPostureAttrs": {"node:os": "linux"}}], ` + everyoneReaches + `}`,
		without: `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "accept": ["root"]}], ` + everyoneReaches + `}`},
}
