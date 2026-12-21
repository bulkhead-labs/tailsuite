// Package ui is the local UI (decision 0017): a map of the lab, drawn from
// the policy at once and filled in by real results, served from the
// binary on localhost only, behind a one-time link.
package ui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed assets
var assets embed.FS

// Headers the page sends.
const (
	headerLink    = "X-Tailsuite-Link"
	headerSession = "X-Tailsuite-Session"
)

// csp is the Content-Security-Policy on every response (0017).
const csp = "default-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// pollEvery is how often the results file is checked for a new run.
const pollEvery = 500 * time.Millisecond

// mtimeLag bounds how far a results file's mtime can trail the wall clock
// that recorded a UI's start. Linux stamps mtime from a coarse clock, a few
// ms behind time.Now() (about 5.6 ms was seen on tmpfs), so a run written
// just after Start can have an mtime just before it. Only files this close or
// newer can be this UI's run; older ones are another lab's.
const mtimeLag = 100 * time.Millisecond

// Options configure the server.
type Options struct {
	// View is the map drawn before any traffic.
	View View
	// Results is the file `tailsuite test` writes the last run's JSON to
	// (the same JSON as --json). The page shows each new run.
	Results string
	// Run starts and stops runs of the project's suite on the lab up holds
	// (decision 0038). Nil hides the Run button and /api/run.
	Run RunFunc
	// RefreshView rebuilds the view from the project on disk for a new
	// results file, before its results are sent (decision 0039). Nil keeps
	// View as it is.
	RefreshView func() (View, error)
	// now is the clock, for tests.
	now func() time.Time
	// runTimeout and closeWait are bounds for tests; zero means runLimit
	// and closeWait.
	runTimeout time.Duration
	closeWait  time.Duration
}

// Server is a running UI.
type Server struct {
	opts  Options
	auth  *auth
	port  int
	hosts map[string]bool // Host headers accepted
	orig  map[string]bool // Origin headers accepted
	srv   *http.Server
	lns   []net.Listener
	wg    sync.WaitGroup
	files http.Handler
	// started is when the UI started; results older than it aren't shown.
	started time.Time
	// stop ends open streams and cancels a run, so Close doesn't leave one
	// going under a lab teardown.
	stop  context.CancelFunc
	base  context.Context
	limit time.Duration

	mu        sync.Mutex
	view      View
	viewGen   uint64 // changes whenever the view is replaced
	viewFor   string // the results file version the view was built for
	run       RunState
	cancelRun context.CancelFunc
	runDone   chan struct{}
	closed    bool

	refreshMu sync.Mutex // serialises RefreshView calls

	wakeMu sync.Mutex
	wake   chan struct{}
}

// Start serves the UI on 127.0.0.1 and ::1, on one random free port. ::1
// is skipped where the host has no IPv6.
func Start(opts Options) (*Server, error) {
	if opts.now == nil {
		opts.now = time.Now
	}
	root, err := fs.Sub(assets, "assets")
	if err != nil {
		return nil, err
	}
	opts.View.CanRun = opts.Run != nil
	limit := runLimit
	if opts.runTimeout > 0 {
		limit = opts.runTimeout
	}
	s := &Server{opts: opts, auth: newAuth(opts.now), files: http.FileServerFS(root), started: opts.now(),
		view: opts.View, run: RunState{Status: runIdle}, limit: limit, wake: make(chan struct{})}
	if err := s.listen(); err != nil {
		return nil, err
	}
	s.hosts, s.orig = map[string]bool{}, map[string]bool{}
	for _, h := range []string{"127.0.0.1", "[::1]", "localhost"} {
		hp := h + ":" + strconv.Itoa(s.port)
		s.hosts[hp] = true
		s.orig["http://"+hp] = true
	}
	base, stop := context.WithCancel(context.Background())
	s.base, s.stop = base, stop
	s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return base }}
	for _, ln := range s.lns {
		s.wg.Go(func() { _ = s.srv.Serve(ln) })
	}
	return s, nil
}

func (s *Server) listen() error {
	var lastErr error
	var lc net.ListenConfig
	ctx := context.Background()
	for range 5 {
		v4, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			return fmt.Errorf("ui: %w", err)
		}
		port := v4.Addr().(*net.TCPAddr).Port
		v6, err := lc.Listen(ctx, "tcp", net.JoinHostPort("::1", strconv.Itoa(port)))
		if err == nil {
			s.port, s.lns = port, []net.Listener{v4, v6}
			return nil
		}
		if noIPv6(err) {
			s.port, s.lns = port, []net.Listener{v4}
			return nil
		}
		_ = v4.Close()
		lastErr = err // the port is taken on ::1: try another
	}
	return fmt.Errorf("ui: no free port on both 127.0.0.1 and ::1: %w", lastErr)
}

// noIPv6 says a listen failed because the host can't do IPv6 loopback.
func noIPv6(err error) bool {
	var se *os.SyscallError
	if errors.As(err, &se) {
		return se.Syscall == "socket" || errors.Is(se.Err, errAddrNotAvail)
	}
	return false
}

// Close stops serving. Open streams end, a run is cancelled, and Close
// waits up to 10 s for it to end before up tears down its lab.
func (s *Server) Close() error {
	wait := closeWait
	if s.opts.closeWait > 0 {
		wait = s.opts.closeWait
	}
	deadline := time.Now().Add(wait)
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := s.srv.Shutdown(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		err = s.srv.Close()
	}
	s.wg.Wait()
	s.mu.Lock()
	done := s.runDone
	s.mu.Unlock()
	if done != nil {
		left := time.Until(deadline)
		if left < 0 {
			left = 0
		}
		t := time.NewTimer(left)
		defer t.Stop()
		select {
		case <-done:
		case <-t.C:
		}
	}
	return err
}

// Port is the port the UI serves on.
func (s *Server) Port() int { return s.port }

// NewLink makes a fresh one-time link, and returns it with a channel
// that's closed once a page trades it.
func (s *Server) NewLink() (string, <-chan struct{}, error) {
	secret, traded, err := s.auth.newLink()
	if err != nil {
		return "", nil, err
	}
	return "http://127.0.0.1:" + strconv.Itoa(s.port) + "/#" + secret, traded, nil
}

// ServeHTTP checks every request's Host, then routes it.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	// Against DNS rebinding: only the localhost names, on our port.
	if !s.hosts[r.Host] {
		http.Error(w, "tailsuite serves only 127.0.0.1, [::1] and localhost", http.StatusMisdirectedRequest)
		return
	}
	switch r.URL.Path {
	case "/api/session":
		s.session(w, r)
	case "/api/events":
		s.events(w, r)
	case "/api/run":
		s.apiRun(w, r)
	default:
		if len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// No directory listings.
		if r.URL.Path != "/" && strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		// The shell, scripts and styles hold no tailnet data (0017).
		h.Set("Cache-Control", "no-cache")
		s.files.ServeHTTP(w, r)
	}
}

// sameOrigin is 0017's Origin check, for every API request.
func (s *Server) sameOrigin(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		return s.orig[o]
	}
	return r.Header.Get("Sec-Fetch-Site") == "same-origin"
}

func apiError(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

// session trades a link's secret for a session secret: the one request
// without a session, and it still needs the Origin check.
func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		apiError(w, http.StatusMethodNotAllowed, errors.New("POST only"))
		return
	}
	if !s.sameOrigin(r) {
		apiError(w, http.StatusForbidden, errors.New("cross-origin request refused"))
		return
	}
	sess, err := s.auth.trade(r.Header.Get(headerLink))
	if err != nil {
		apiError(w, http.StatusUnauthorized, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"session": sess})
}

// authorized checks an API request's Origin and session.
func (s *Server) authorized(w http.ResponseWriter, r *http.Request) bool {
	if !s.sameOrigin(r) {
		apiError(w, http.StatusForbidden, errors.New("cross-origin request refused"))
		return false
	}
	if !s.auth.valid(r.Header.Get(headerSession)) {
		apiError(w, http.StatusUnauthorized, errNoSession)
		return false
	}
	return true
}

// events streams Server-Sent Events: on connect view, run, then results if
// there are any; later view changes, new results and run state changes. A
// pass copies the state first, then reads the results file, and sends
// view, results, run, so done never arrives before its results. A new
// results file rebuilds the view first (#99), so results never arrive
// under old rules. The session is checked again before each event, so a
// session ended by a reused link stops streaming.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return
	}
	if !s.authorized(w, r) {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		apiError(w, http.StatusInternalServerError, errors.New("streaming unsupported"))
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	session := r.Header.Get(headerSession)
	send := func(event string, b []byte) bool {
		if !s.auth.valid(session) {
			_, _ = fmt.Fprintf(w, "event: ended\ndata: %q\n\n", errReused.Error())
			flusher.Flush()
			return false
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	sendValue := func(event string, v any) ([]byte, bool) {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, false
		}
		return b, send(event, b)
	}
	// On connect: view, run, then results if there are any. Any newer
	// results rebuild the view before either event is sent.
	view, run, rf, hasResults := s.resultsView()
	lastView, okV := sendValue("view", view)
	if !okV {
		return
	}
	lastRun, okR := sendValue("run", run)
	if !okR {
		return
	}
	var lastResults []byte
	// Only runs since the UI started: an older file is another lab's.
	if hasResults {
		lastResults = rf.data
		if !send("results", rf.data) {
			return
		}
	}
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		wake := s.wakeChan()
		// Copy the state first, then read the file, so done never arrives
		// before its results. Rebuild the view for new results before
		// sending them, or hold the results back until a rebuild works.
		view, run, rf, sendResults := s.resultsView()
		viewJSON, err := json.Marshal(view)
		if err != nil {
			return
		}
		runJSON, err := json.Marshal(run)
		if err != nil {
			return
		}
		if !bytes.Equal(viewJSON, lastView) {
			lastView = viewJSON
			if !send("view", viewJSON) {
				return
			}
		}
		if sendResults && !bytes.Equal(rf.data, lastResults) {
			lastResults = rf.data
			if !send("results", rf.data) {
				return
			}
		}
		if !bytes.Equal(runJSON, lastRun) {
			lastRun = runJSON
			if !send("run", runJSON) {
				return
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			if !s.auth.valid(session) {
				_, _ = fmt.Fprintf(w, "event: ended\ndata: %q\n\n", errReused.Error())
				flusher.Flush()
				return
			}
		case <-wake:
		}
	}
}

// resultsFile is one whole results file read for the page: the compact
// JSON for the stream, and a version naming that write so the view is
// rebuilt once per new run (#99).
type resultsFile struct {
	data    []byte
	version string
}

// ResultsVersion names one write of a results file by its mtime, size and
// SHA-256. The stream and saveResults use the same name so a page run's
// saved view stays associated with the write it produced (#99).
func ResultsVersion(mod time.Time, data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%d:%d:%x", mod.UnixNano(), len(data), sum)
}

// readResults reads the results file, if it's whole and was written at or
// after since (within mtimeLag), compacted onto one line for an SSE data
// field.
func (s *Server) readResults(since time.Time) (resultsFile, bool) {
	f, err := os.Open(s.opts.Results)
	if err != nil {
		return resultsFile{}, false
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || fi.ModTime().Before(since.Add(-mtimeLag)) {
		return resultsFile{}, false
	}
	b, err := io.ReadAll(f)
	if err != nil || !json.Valid(b) {
		return resultsFile{}, false
	}
	var out bytes.Buffer
	if err := json.Compact(&out, b); err != nil {
		return resultsFile{}, false
	}
	return resultsFile{
		data:    out.Bytes(),
		version: ResultsVersion(fi.ModTime(), b),
	}, true
}

// resultsView copies the run state, reads the current results file and
// makes sure the view describes the project behind that exact write (#99).
// If a newer write overtook the one it read while it waited or rebuilt, it
// re-reads instead of labelling the newer project with the older version.
// If the project can't be loaded for the current write, has is false so
// the caller holds the results back until a later pass.
func (s *Server) resultsView() (View, RunState, resultsFile, bool) {
	for {
		view, run := s.snapshot()
		rf, has := s.readResults(s.started)
		if !has {
			return view, run, resultsFile{}, false
		}
		if v, ok := s.ensureViewFor(rf); ok {
			return v, run, rf, true
		}
		// A broken project leaves the same write unexplained: hold the
		// results. If a newer write replaced it, re-read and try again.
		cur, still := s.readResults(s.started)
		if still && cur.version == rf.version {
			return view, run, rf, false
		}
	}
}

// ensureViewFor makes sure the view describes the project behind rf
// before results are sent (decision 0039). Without a RefreshView hook it
// leaves the view alone. A hook that can't load the project keeps the
// last good view and returns ok false, so the new results wait for a
// later pass rather than being explained by old rules. If another write
// overtook rf while this caller waited or rebuilt, it returns ok false
// without associating the view with rf; the caller re-reads the current
// results and retries, so old results never pair with a newer view.
func (s *Server) ensureViewFor(rf resultsFile) (View, bool) {
	if s.opts.RefreshView == nil {
		v, _ := s.snapshot()
		return v, true
	}
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	s.mu.Lock()
	if s.viewFor == rf.version {
		v := s.view
		s.mu.Unlock()
		return v, true
	}
	gen := s.viewGen
	s.mu.Unlock()
	// Re-check the results file now that this caller holds refreshMu:
	// while it waited, another write may have replaced rf and advanced
	// the project on disk. Rebuilding now would load that newer project
	// and wrongly stamp it with rf's older version.
	if cur, ok := s.readResults(s.started); !ok || cur.version != rf.version {
		return View{}, false
	}
	v, err := s.opts.RefreshView()
	// Re-check after the rebuild too: a write that landed during it means
	// the view may not describe rf's project, so don't associate it.
	if cur, ok := s.readResults(s.started); !ok || cur.version != rf.version {
		return View{}, false
	}
	s.mu.Lock()
	if s.viewGen == gen {
		if err == nil {
			v.CanRun = s.opts.Run != nil
			s.view = v
			s.viewGen++
			s.viewFor = rf.version
			cur := s.view
			s.mu.Unlock()
			return cur, true
		}
		s.mu.Unlock()
		return View{}, false
	}
	// Another goroutine updated the view while this one rebuilt it.
	cur := s.view
	ok := s.viewFor == rf.version
	s.mu.Unlock()
	return cur, ok
}
