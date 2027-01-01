package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// What Tailscale's SSH server says, as in ssh/tailssh/tailssh.go of the pinned
// client, 1.102.5. A login is judged by these words alone, because the server
// then just closes the connection. A client that changes them turns every login
// they decide into an Error, never into a refusal.
const (
	// sshFirstLine is what it sends first, unprompted.
	sshFirstLine = "SSH-2.0-Tailscale\r\n"
	// sshDeniedLogin: the source is in a rule for this server, but not for the
	// login (%q).
	sshDeniedLogin = "tailscale: tailnet policy does not permit you to SSH as user %q\n"
	// sshDeniedNode: the source is in no rule for this server, or the server has
	// no policy yet.
	sshDeniedNode = "tailscale: tailnet policy does not permit you to SSH to this node\n"
	// sshNoAccount has a space before its line's end.
	sshNoAccount = "tailscale: failed to look up local user %q \n"
	// sshCheck is the first line of the text that asks for an SSH check, as headscale
	// 0.29.6 writes it. The rest has a link that would complete the check, and is
	// never kept. Only this line is a Check: the control plane writes the text, and a
	// demanded check can pass a test (0075).
	sshCheck = "# Headscale SSH requires an additional check.\n"
	// sshLikeACheck is in any text that may ask for one. The probe hangs up on it,
	// since the server would wait for 30 minutes.
	sshLikeACheck = "requires an additional check"
)

// maxDetail bounds what a result or an account quotes. A response has to fit in
// one line of maxLine.
const maxDetail = 512

// probeSSH tries one login as Tailscale SSH takes them, with no credential, and
// opens no session. With no user it sends nothing, and reads only the server's
// first line.
func probeSSH(ctx context.Context, spec ProbeSpec) ProbeResult {
	start := time.Now()
	conn, err := dialer(spec.Via).DialContext(ctx, "tcp", target(spec))
	if err != nil {
		return failed(err)
	}
	defer func() { _ = conn.Close() }()
	// Whatever ends the probe's time also ends its reads and writes.
	defer context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })()

	res := ProbeResult{Connected: true, Connect: Duration(time.Since(start))}
	end := func(o Outcome, detail string) ProbeResult {
		res.Outcome, res.Detail = o, clean(detail)
		return res
	}
	broke := func(err error, silent string) ProbeResult {
		if errors.Is(err, os.ErrDeadlineExceeded) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return end(Timeout, "connected, but "+silent)
		}
		return end(Error, "the SSH connection ended: "+err.Error())
	}

	r := bufio.NewReaderSize(conn, maxDetail)
	first, err := r.ReadSlice('\n')
	switch {
	case string(first) == sshFirstLine:
	case len(first) > 0:
		return end(Error, fmt.Sprintf("not Tailscale's SSH server: it says %q", first))
	default:
		return broke(err, "the SSH server said nothing")
	}
	if spec.User == "" {
		return end(Success, "")
	}

	var said string // before the login was decided
	var held bool   // by what may be an SSH check
	c, chans, reqs, err := ssh.NewClientConn(replayed{conn, io.MultiReader(strings.NewReader(sshFirstLine), r)}, target(spec), &ssh.ClientConfig{
		User: spec.User, // and no Auth: the client then offers no credential
		// The address says who answers, and WireGuard ties it to the peer.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // G106: see above
		BannerCallback: func(text string) error {
			held = strings.Contains(said+text, sshLikeACheck)
			if len(said) <= maxDetail { // longer than any text above already
				said += text
			}
			if held {
				return errors.New("an SSH check") // hang up
			}
			return nil
		},
	})
	switch {
	case err == nil:
		_ = ssh.NewClient(c, chans, reqs).Close()
		return end(Success, "")
	case held && strings.HasPrefix(said, sshCheck):
		return end(Check, "the server asks for an SSH check")
	case held: // its text may have a link, so it isn't quoted
		return end(Error, "the SSH server asks for something like an SSH check, in words that tailsuite doesn't know")
	case said == fmt.Sprintf(sshDeniedLogin, spec.User), said == sshDeniedNode:
		return end(Denied, said)
	case said == fmt.Sprintf(sshNoAccount, spec.User):
		return end(NoAccount, said)
	case said != "":
		return end(Error, "the SSH server said something unexpected: "+said)
	}
	return broke(err, "the SSH server said nothing after its first line")
}

// replayed is a connection whose first line was read already.
type replayed struct {
	net.Conn
	r io.Reader
}

func (c replayed) Read(b []byte) (int, error) { return c.r.Read(b) }

// clean makes text from a server or a command fit for a result: one line of
// printable text, cut at maxDetail, with every link taken out.
func clean(text string) string {
	words := strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) || unicode.IsSpace(r) {
			return r
		}
		return -1
	}, text))
	for i, w := range words {
		if isLink(w) {
			words[i] = "(link)"
		}
	}
	text = strings.Join(words, " ")
	if len(text) > maxDetail {
		text = strings.ToValidUTF8(text[:maxDetail], "") + "..."
	}
	return text
}

// isLink says whether a word is or has a link, with a scheme or without one, such
// as login.example.com/a/1.
func isLink(word string) bool {
	host, _, path := strings.Cut(word, "/")
	return strings.Contains(word, "//") || path && strings.Contains(host, ".")
}
