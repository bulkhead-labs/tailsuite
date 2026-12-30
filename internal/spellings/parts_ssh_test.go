package spellings

import "github.com/bulkhead-labs/tailsuite/internal/engine"

var sshParts = []part{
	{at: "ssh", needs: engine.SSH,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}]}`},
	{at: "ssh", needs: engine.SSHCheck,
		policy: `{"ssh": [{"action": "check", "checkPeriod": "20h", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"]}]}`},
	{at: "ssh.users", needs: engine.SSHLocalpart,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["localpart:*@example.com"]}]}`},
	{at: "ssh.recorder", needs: engine.SSHRecording,
		policy: `{"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:prod"], "users": ["root"], "recorder": ["tag:db"], "enforceRecorder": true}]}`},
	{at: "sshTests", needs: engine.SSH,
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "deny": ["root"]}]}`},
	// Refused or not, a test that expects a login excuses the open path to it.
	{at: "sshTests.src", required: true, needs: engine.SSH, apart: testsApart, values: []value{srcLogin, srcGroup},
		policy: `{"sshTests": [{"src": "§", "dst": ["tag:prod"], "accept": ["root"]}], ` + everyoneReaches + `}`},
	{at: "sshTests.dst", required: true, needs: engine.SSH, apart: testsApart, values: []value{dstTag},
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["§"], "accept": ["root"]}], ` + everyoneReaches + `}`},
}
