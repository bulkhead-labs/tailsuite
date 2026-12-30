// Package login says which names an SSH login in the lab can have. The planner
// and the node agent share it, so neither tries a login that the other can't
// make an account for (#221). It imports nothing, to keep the agent small.
package login

// MarkerPrefix starts the logins of tailsuite's own SSH markers. A marker shows
// that a node holds a policy, and nobody can ever log in as one, because no node
// has such an account.
const MarkerPrefix = "tailsuite-marker-"

// maxLen is the longest name an account can have.
const maxLen = 32

// CanBeAccount says whether the lab can have an account with this name: a
// lower-case letter or "_", then up to 31 of a-z, 0-9, ".", "_" and "-", and not
// a marker's. Anything else either can't be made or can't be told:
//
//   - adduser takes "Root" and "123", but Tailscale's SSH server also looks a
//     number up as a user ID, so "123" can log in as somebody else;
//   - "autogroup:nonroot", "localpart:*@example.com" or "tag:x" isn't the name of
//     one account.
func CanBeAccount(name string) bool {
	if name == "" || len(name) > maxLen {
		return false
	}
	if len(name) >= len(MarkerPrefix) && name[:len(MarkerPrefix)] == MarkerPrefix {
		return false
	}
	for i := range len(name) {
		c := name[i]
		switch {
		case 'a' <= c && c <= 'z', c == '_':
		case i > 0 && ('0' <= c && c <= '9' || c == '.' || c == '-'):
		default:
			return false
		}
	}
	return true
}
