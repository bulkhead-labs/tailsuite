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
		policy: `{"sshTests": [{"src": "alice@example.com", "dst": ["tag:prod"], "accept": ["root"]}]}`},
}
