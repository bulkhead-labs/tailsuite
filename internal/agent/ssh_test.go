package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The words, spelled out here once more: a test that used the probe's own
// constants couldn't tell that one had changed. They're what 1.102.5 sends, and headscaleCheck what headscale 0.29.6 has it
// send.
const (
	deniedRoot     = "tailscale: tailnet policy does not permit you to SSH as user \"root\"\n"
	deniedNode     = "tailscale: tailnet policy does not permit you to SSH to this node\n"
	noDeploy       = "tailscale: failed to look up local user \"deploy\" \n"
	checkText      = "# Tailscale SSH requires an additional check.\n# To authenticate, visit: %s\n"
	headscaleCheck = "# Headscale SSH requires an additional check.\n# To authenticate, visit: %s\n# Authentication checked with Headscale SSH.\n"
	tailscaleSSH   = "SSH-2.0-Tailscale\r\n"
)

// serve accepts connections on loopback until the test ends, and returns the
// port. Each one is closed when handle returns.
func serve(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := listenLocal()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				handle(conn)
			}()
		}
	}()
	return port(t, ln.Addr().String())
}

// raw is a server that sends text, then waits for the client to hang up.
func raw(t *testing.T, text string) int {
	return serve(t, func(conn net.Conn) {
		_, _ = io.WriteString(conn, text)
		_, _ = io.Copy(io.Discard, conn)
	})
}

// sshServer is an SSH server built as Tailscale's is: the "none" method runs
// login, which may send texts, and an error other than nil ends the connection.
type sshServer struct {
	version string // what follows "SSH-2.0-"; Tailscale without one
	login   func(user string, say func(string)) error

	mu      sync.Mutex
	methods []string // every method a client tried
	opened  int      // channels and requests after the login
	gone    chan struct{}
}

// refuse is what Tailscale's server returns after its text: no method is left.
var refuse = &ssh.PartialSuccessError{}

func (s *sshServer) start(t *testing.T) int {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if s.version == "" {
		s.version = "Tailscale"
	}
	s.gone = make(chan struct{})
	var once sync.Once
	return serve(t, func(conn net.Conn) {
		var pre ssh.ServerPreAuthConn
		cfg := &ssh.ServerConfig{
			ServerVersion:       "SSH-2.0-" + s.version,
			PreAuthConnCallback: func(c ssh.ServerPreAuthConn) { pre = c },
			NoClientAuth:        true,
			NoClientAuthCallback: func(m ssh.ConnMetadata) (*ssh.Permissions, error) {
				return nil, s.login(m.User(), func(text string) { _ = pre.SendAuthBanner(text) })
			},
			// Never to be tried: the probe has no credential.
			PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil },
			AuthLogCallback: func(_ ssh.ConnMetadata, method string, _ error) {
				s.mu.Lock()
				defer s.mu.Unlock()
				s.methods = append(s.methods, method)
			},
		}
		cfg.AddHostKey(signer)
		_, chans, reqs, err := ssh.NewServerConn(hungUp{conn, func() { once.Do(func() { close(s.gone) }) }}, cfg)
		if err != nil {
			return
		}
		count := func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.opened++
		}
		go func() {
			for range reqs {
				count()
			}
		}()
		for ch := range chans {
			count()
			_ = ch.Reject(ssh.Prohibited, "")
		}
	})
}

// hungUp calls gone when the client hangs up.
type hungUp struct {
	net.Conn
	gone func()
}

func (c hungUp) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.gone()
	}
	return n, err
}

// says is a login that gets these texts, then a refusal.
func says(texts ...string) *sshServer {
	return &sshServer{login: func(_ string, say func(string)) error {
		for _, text := range texts {
			say(text)
		}
		return refuse
	}}
}

func TestProbeSSHOutcomes(t *testing.T) {
	const quick = 300 * time.Millisecond // for a server that says nothing more
	silent := func(t *testing.T) func(string, func(string)) error {
		return func(string, func(string)) error { <-t.Context().Done(); return refuse }
	}
	for name, tc := range map[string]struct {
		user    string // deploy without one
		port    func(t *testing.T) int
		timeout time.Duration
		want    Outcome
		detail  string // what the detail has in it, or is, for a refusal
		closed  bool   // the connection never opened
	}{
		"accepted": {
			port: (&sshServer{login: func(string, func(string)) error { return nil }}).start,
			want: Success,
		},
		"accepted with a welcome": {
			port: (&sshServer{login: func(_ string, say func(string)) error { say("welcome\n"); return nil }}).start,
			want: Success,
		},

		"refused as this login":    {user: "root", port: says(deniedRoot).start, want: Denied, detail: `tailscale: tailnet policy does not permit you to SSH as user "root"`},
		"refused on this node":     {port: says(deniedNode).start, want: Denied, detail: "tailscale: tailnet policy does not permit you to SSH to this node"},
		"no such account":          {port: says(noDeploy).start, want: NoAccount, detail: `tailscale: failed to look up local user "deploy"`},
		"a check":                  {port: says(fmt.Sprintf(headscaleCheck, "https://login.example.com/a/1")).start, want: Check, detail: "the server asks for an SSH check"},
		"a check in several texts": {port: says("# Headscale SSH requires an", " additional check.\n").start, want: Check, detail: "the server asks for an SSH check"},

		// Nor is nearly the words of a check one, and the probe hangs up all the same.
		"Tailscale's own check":     {port: says(fmt.Sprintf(checkText, "https://login.example.com/a/1")).start, want: Error, detail: "something like an SSH check"},
		"a check after other text":  {port: says("welcome\n", fmt.Sprintf(headscaleCheck, "https://login.example.com/a/1")).start, want: Error, detail: "something like an SSH check"},
		"a check after a long text": {port: says(strings.Repeat("welcome ", 200), "# Headscale SSH requires an additional check.\n").start, want: Error, detail: "something like an SSH check"},
		"a check without its end":   {port: says("# Headscale SSH requires an additional check.").start, want: Error, detail: "something like an SSH check"},
		"a check with a space":      {port: says(" # Headscale SSH requires an additional check.\n").start, want: Error, detail: "something like an SSH check"},
		"a check in other words":    {port: says("# This login requires an additional check.\n").start, want: Error, detail: "something like an SSH check"},
		"a check in capitals":       {port: says("# HEADSCALE SSH REQUIRES AN ADDITIONAL CHECK.\n").start, want: Error, detail: "unexpected"},

		// Nearly the words of a refusal is no refusal.
		"refused as another login":      {port: says(deniedRoot).start, want: Error, detail: "unexpected"},
		"another account is missing":    {user: "root", port: says(noDeploy).start, want: Error, detail: "unexpected"},
		"a refusal without its end":     {port: says(strings.TrimSpace(deniedNode)).start, want: Error, detail: "unexpected"},
		"a refusal with more":           {port: says(deniedNode + "try again\n").start, want: Error, detail: "unexpected"},
		"a refusal after other text":    {port: says("hello\n", deniedNode).start, want: Error, detail: "unexpected"},
		"both refusals":                 {user: "root", port: says(deniedRoot, deniedNode).start, want: Error, detail: "unexpected"},
		"a refusal in other words":      {port: says("tailscale: the tailnet policy does not permit you to SSH to this node\n").start, want: Error, detail: "unexpected"},
		"a missing account, reworded":   {port: says("tailscale: failed to look up local user \"deploy\"\n").start, want: Error, detail: "unexpected"},
		"the policy can't be evaluated": {port: says("tailscale: failed to evaluate tailnet policy\n").start, want: Error, detail: "unexpected"},
		"a reject action":               {port: says("tailscale: access denied").start, want: Error, detail: "unexpected"},
		"refused without a word":        {port: says().start, want: Error, detail: "the SSH connection ended"},
		"text, then silence": {
			port:    (&sshServer{login: func(_ string, say func(string)) error { say("hold on\n"); <-t.Context().Done(); return refuse }}).start,
			timeout: quick, want: Error, detail: "hold on",
		},

		"another SSH server that lets anyone in": {
			port: (&sshServer{version: "OpenSSH_10.2", login: func(string, func(string)) error { return nil }}).start,
			want: Error, detail: "not Tailscale's SSH server",
		},
		"a version that only starts like it": {port: func(t *testing.T) int { return raw(t, "SSH-2.0-Tailscale_2\r\n") }, want: Error, detail: "not Tailscale's SSH server"},
		"a line's end that isn't its own":    {port: func(t *testing.T) int { return raw(t, "SSH-2.0-Tailscale\n") }, want: Error, detail: "not Tailscale's SSH server"},
		"tailsuite's own TCP listener":       {port: func(t *testing.T) int { return raw(t, bannerPrefix+"server\n") }, want: Error, detail: "not Tailscale's SSH server"},
		"a line with no end":                 {port: func(t *testing.T) int { return raw(t, strings.Repeat("x", 5000)) }, want: Error, detail: "not Tailscale's SSH server"},
		"half a line, then silence":          {port: func(t *testing.T) int { return raw(t, "SSH-2.0-Tail") }, timeout: quick, want: Error, detail: "not Tailscale's SSH server"},
		"a broken handshake":                 {port: func(t *testing.T) int { return raw(t, tailscaleSSH+strings.Repeat("\xff", 64)) }, want: Error, detail: "the SSH connection ended"},
		"closed at once":                     {port: func(t *testing.T) int { return serve(t, func(net.Conn) {}) }, want: Error, detail: "the SSH connection ended"},
		"closed after its first line": {
			port: func(t *testing.T) int {
				return serve(t, func(c net.Conn) { _, _ = io.WriteString(c, tailscaleSSH) })
			},
			want: Error, detail: "the SSH connection ended",
		},

		"silence":                      {port: func(t *testing.T) int { return raw(t, "") }, timeout: quick, want: Timeout, detail: "connected, but the SSH server said nothing"},
		"silence after its first line": {port: func(t *testing.T) int { return raw(t, tailscaleSSH) }, timeout: quick, want: Timeout, detail: "nothing after its first line"},
		"silence about the login": {
			port:    (&sshServer{login: silent(t)}).start,
			timeout: quick, want: Timeout, detail: "nothing after its first line",
		},
		"no time to connect": {port: func(t *testing.T) int { return raw(t, tailscaleSSH) }, timeout: 1, want: Timeout, closed: true},
		"nothing listens":    {port: freePort, want: Refused, closed: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			user := tc.user
			if user == "" {
				user = "deploy"
			}
			spec := probeLocal(ProtoSSH, tc.port(t))
			spec.User, spec.Timeout = user, Duration(tc.timeout)
			res, err := session(t, newAgent(t, "laptop")).Probe(context.Background(), spec)
			if err != nil {
				t.Fatal(err)
			}
			if res.Outcome != tc.want || res.Connected == tc.closed || res.Peer != "" {
				t.Errorf("got %+v, want %s, connected %t", res, tc.want, !tc.closed)
			}
			switch tc.want {
			case Success, Denied, Check, NoAccount:
				if res.Detail != tc.detail {
					t.Errorf("detail = %q, want %q", res.Detail, tc.detail)
				}
			default:
				if res.Detail == "" || !strings.Contains(res.Detail, tc.detail) || len(res.Detail) > maxDetail+len("...") {
					t.Errorf("detail = %q (%d bytes), want %q in it, and it's bounded", res.Detail, len(res.Detail), tc.detail)
				}
			}
		})
	}
}

// The probe offers no credential, even to a server that asks for one, and does
// nothing with a login it got.
func TestProbeSSHOnlyKnocks(t *testing.T) {
	for name, tc := range map[string]struct {
		answer error
		want   Outcome
	}{
		"let in":               {nil, Success},
		"asked for a password": {errors.New("not without one"), Error},
	} {
		t.Run(name, func(t *testing.T) {
			var user atomic.Value
			s := &sshServer{login: func(u string, _ func(string)) error { user.Store(u); return tc.answer }}
			spec := probeLocal(ProtoSSH, s.start(t))
			spec.User = "deploy"
			if res := newAgent(t, "laptop").Probe(t.Context(), spec); res.Outcome != tc.want {
				t.Errorf("got %+v, want %s", res, tc.want)
			}
			<-s.gone
			s.mu.Lock()
			defer s.mu.Unlock()
			if got := fmt.Sprintf("%v %v %d", user.Load(), s.methods, s.opened); got != "deploy [none] 0" {
				t.Errorf("login, methods, channels and requests = %s, want deploy [none] 0", got)
			}
		})
	}
}

// Without a user the probe shows that the server speaks, and nothing else. It
// says nothing itself.
func TestProbeSSHWithoutALogin(t *testing.T) {
	for name, tc := range map[string]struct {
		sends string
		want  Outcome
	}{
		"Tailscale's server":           {tailscaleSSH, Success},
		"another SSH server":           {"SSH-2.0-OpenSSH_10.2\r\n", Error},
		"tailsuite's own TCP listener": {bannerPrefix + "server\n", Error},
		"a server with no host keys":   {"", Timeout},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			heard := make(chan string, 1)
			spec := probeLocal(ProtoSSH, serve(t, func(conn net.Conn) {
				_, _ = io.WriteString(conn, tc.sends)
				b, _ := io.ReadAll(conn)
				heard <- string(b)
			}))
			spec.Timeout = Duration(300 * time.Millisecond)
			res, err := session(t, newAgent(t, "laptop")).Probe(context.Background(), spec)
			if err != nil {
				t.Fatal(err)
			}
			if res.Outcome != tc.want || !res.Connected {
				t.Errorf("got %+v, want %s, connected", res, tc.want)
			}
			if got := <-heard; got != "" {
				t.Errorf("the probe sent %q, want nothing", got)
			}
		})
	}
	res := newAgent(t, "laptop").Probe(t.Context(), probeLocal(ProtoSSH, freePort(t)))
	if res.Outcome != Refused || res.Connected {
		t.Errorf("a closed port: %+v, want refused", res)
	}
}

// A check holds the connection for up to 30 minutes, for somebody to follow its
// link. The probe hangs up at once, and the link goes nowhere: whoever has it
// could complete the check.
func TestProbeSSHNeverWaitsForACheck(t *testing.T) {
	var visits atomic.Int32
	web := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { visits.Add(1) }))
	defer web.Close()
	link := web.URL + "/a/secret123"

	for name, c := range map[string]struct {
		text string
		want Outcome
	}{
		"headscale's":                   {headscaleCheck, Check},
		"Tailscale's":                   {checkText, Error}, // no lab has shown it
		"a link that isn't told as one": {"Visit login/a/secret123: this " + sshLikeACheck + ". %s\n", Error},
	} {
		t.Run(name, func(t *testing.T) {
			var s *sshServer
			s = &sshServer{login: func(_ string, say func(string)) error {
				say(fmt.Sprintf(c.text, link))
				<-s.gone // as Tailscale's does, unless somebody completes the check
				return refuse
			}}
			spec := probeLocal(ProtoSSH, s.start(t))
			// Far longer than the test may take, so only hanging up ends it.
			spec.User, spec.Timeout = "deploy", Duration(time.Hour)
			res, err := session(t, newAgent(t, "laptop")).Probe(t.Context(), spec)
			if err != nil {
				t.Fatal(err)
			}
			<-s.gone
			if res.Outcome != c.want || !res.Connected {
				t.Errorf("got %+v, want %s, connected", res, c.want)
			}
			noLink(t, res)
		})
	}

	// The same link in words the probe doesn't know.
	for _, text := range []string{
		"Approve this login: " + link + "\n",
		"Approve this login:\n\t<" + link + ">",
		"Approve this login at " + strings.TrimPrefix(link, "http://"),
		"Approve this login at login.example.com/a/secret123, please",
		"Approve this login at login.example.com:443/a/secret123",
		"Approve this login: http://\x1b[1mlogin.example.com/a/\x1b[0msecret123",
		strings.Repeat("x", 490) + " https://login.example.com/a/secret123",
	} {
		spec := probeLocal(ProtoSSH, says(text).start(t))
		spec.User = "deploy"
		res := newAgent(t, "laptop").Probe(t.Context(), spec)
		if res.Outcome != Error || !strings.Contains(res.Detail, "unexpected") {
			t.Errorf("%q: got %+v, want an error", text, res)
		}
		noLink(t, res)
	}
	if n := visits.Load(); n != 0 {
		t.Errorf("the link was opened %d times", n)
	}
}

func noLink(t *testing.T, res ProbeResult) {
	t.Helper()
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"secret", "http", "/a/", "127.0.0.1", "example.com"} {
		if strings.Contains(string(b), part) {
			t.Errorf("the result has %q of the link: %s", part, b)
		}
	}
}

func TestClean(t *testing.T) {
	for text, want := range map[string]string{
		"":                                   "",
		"dial tcp 192.0.2.1:22: i/o timeout": "dial tcp 192.0.2.1:22: i/o timeout",
		"it says \"HTTP/1.1 400\"\r\n":       `it says "HTTP/1.1 400"`,
		"open /etc/group: no such file\n":    "open /etc/group: no such file",
		"a\x1b[31m\x00b\u200bc\td\n\ne":      "a[31mbc d e",
		"visit:https://a.example/x.":         "(link)",
		"visit a.example/x now":              "visit (link) now",
		"visit //a now":                      "visit (link) now",
	} {
		if got := clean(text); got != want {
			t.Errorf("clean(%q) = %q, want %q", text, got, want)
		}
	}
	if got := clean(strings.Repeat("é", maxDetail)); len(got) > maxDetail+3 || !strings.HasSuffix(got, "é...") {
		t.Errorf("a long text is %d bytes, and ends in %q", len(got), got[len(got)-6:])
	}
}
