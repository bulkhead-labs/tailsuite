// Package publiclog keeps what identifies a throwaway tailnet, and what could let a
// reader into one, out of the logs of tests on real Tailscale. Those logs are public.
// Only tests use it.
package publiclog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Main runs a package's tests, for its TestMain, and returns their exit code. With
// credentials for real Tailscale in the environment, everything that the tests print
// is cleaned on its way out, whichever test or helper printed it. It also leaves out
// each value that Tailscale's API gave for a tailnet, whatever it looks like.
//
// What the Go runtime itself prints when a test crashes doesn't pass through here. A
// crash can also cut off the last lines that the tests printed before it. It never hides
// the crash or changes the exit code.
func Main(tests func() int) int {
	var secrets []string
	for _, name := range []string{
		"TAILSCALE_OAUTH_CLIENT_ID", "TAILSCALE_OAUTH_CLIENT_SECRET",
		"TS_CLEANUP_OAUTH_CLIENT_ID", "TS_CLEANUP_OAUTH_CLIENT_SECRET",
	} {
		if v := os.Getenv(name); v != "" {
			secrets = append(secrets, v)
		}
	}
	if len(secrets) == 0 {
		return tests()
	}
	r, w, err := os.Pipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, "the tests didn't run, since their log couldn't be cleaned:", err)
		return 1
	}
	c := &cleaner{}
	c.hide(secrets...)
	stdout, stderr, transport := os.Stdout, os.Stderr, http.DefaultTransport
	os.Stdout, os.Stderr, http.DefaultTransport = w, w, learning{transport, c}
	defer func() { os.Stdout, os.Stderr, http.DefaultTransport = stdout, stderr, transport }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.copy(stdout, r)
	}()
	code := tests()
	_ = w.Close()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_, _ = fmt.Fprintln(stdout, "the log may lack its end: something that the tests started still holds it open")
	}
	return code
}

// cleaner cleans text, and knows values to leave out.
type cleaner struct {
	mu     sync.Mutex
	values []string
}

// hide has the cleaner leave these out from now on. One of a few characters could be
// any word, so it's left alone.
func (c *cleaner) hide(values ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, v := range values {
		if len(v) >= 6 && !slices.Contains(c.values, v) {
			c.values = append(c.values, v)
		}
	}
	// The longest first, since one may hold another.
	slices.SortFunc(c.values, func(a, b string) int { return len(b) - len(a) })
}

func (c *cleaner) clean(text string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, v := range c.values {
		text = strings.ReplaceAll(text, v, hidden)
	}
	return Clean(text)
}

// copy cleans each line as it comes, until in ends.
func (c *cleaner) copy(out io.Writer, in io.Reader) {
	lines := bufio.NewReader(in)
	for {
		line, err := lines.ReadString('\n')
		_, _ = io.WriteString(out, c.clean(line))
		if err != nil {
			return
		}
	}
}

// What stands in a log for what's left out.
const (
	hidden  = "(hidden)"
	address = "(a tailnet address)"
)

var (
	key  = regexp.MustCompile(`tskey-[A-Za-z0-9_-]+`)
	link = regexp.MustCompile(`([a-z][a-z0-9+.-]*://)(?:[^\s/?#"'<>@]*@)?([^\s/?#"'<>]*)(?:([/?#])[^\s"'<>]+)?`)
	// stableID is an ID of Tailscale's: a tailnet's, a device's, a key's or a client's.
	stableID  = regexp.MustCompile(`\b[A-Za-z0-9]{4,}CNTRL\b`)
	inPath    = regexp.MustCompile(`(/tailnet/)[^/\s"']+`)
	tailnet   = regexp.MustCompile(`\b[a-z0-9-]+\.ts\.net\b`)
	ipv4      = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	ipv6      = regexp.MustCompile(`(?i)\bfd7a:115c:a1e0:[0-9a-f:]*`)
	tailscale = netip.MustParsePrefix("100.64.0.0/10")
)

// Clean is text without what's known by its look: a key, a tailnet's address, name or
// ID, and all of a link but its host, since a link can be what lets somebody in.
func Clean(text string) string {
	text = key.ReplaceAllString(text, "tskey-"+hidden)
	text = link.ReplaceAllStringFunc(text, func(s string) string {
		part := link.FindStringSubmatch(s)
		if part[3] == "" {
			return part[1] + part[2]
		}
		return part[1] + part[2] + part[3] + hidden
	})
	text = inPath.ReplaceAllString(text, "$1"+hidden)
	text = stableID.ReplaceAllString(text, hidden)
	text = tailnet.ReplaceAllString(text, hidden+".ts.net")
	text = ipv6.ReplaceAllString(text, address)
	return ipv4.ReplaceAllStringFunc(text, func(s string) string {
		if a, err := netip.ParseAddr(s); err != nil || !tailscale.Contains(a) {
			return s
		}
		return address
	})
}

// learning is a transport that has the cleaner leave out what Tailscale's API says
// identifies a tailnet or lets somebody into one. It changes no request or answer.
type learning struct {
	next http.RoundTripper
	c    *cleaner
}

func (l learning) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.next.RoundTrip(r)
	if err != nil || !strings.HasPrefix(r.URL.Path, "/api/v2/") {
		return resp, err
	}
	body, err := io.ReadAll(resp.Body)
	rest := io.Reader(bytes.NewReader(body))
	if err != nil {
		rest = io.MultiReader(rest, failing{err})
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{rest, resp.Body}
	var said any
	if json.Unmarshal(body, &said) == nil {
		l.c.hide(telling(said)...)
	}
	return resp, nil
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

// telling are the values of an answer's fields that identify a tailnet or a device,
// or are secrets.
func telling(v any) (out []string) {
	switch v := v.(type) {
	case []any:
		for _, one := range v {
			out = append(out, telling(one)...)
		}
	case map[string]any:
		for name, field := range v {
			out = append(out, telling(field)...)
			switch name {
			case "id", "nodeId", "orgId", "dnsName", "secret", "key", "access_token":
				if s, ok := field.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	return out
}
