package ui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeRunner struct {
	mu   sync.Mutex
	n    int
	reqs []RunRequest
	fn   func(ctx context.Context, req RunRequest, progress func(done, total int)) (*RunResult, error)
}

func (f *fakeRunner) run(ctx context.Context, req RunRequest, progress func(done, total int)) (*RunResult, error) {
	f.mu.Lock()
	f.n++
	f.reqs = append(f.reqs, req)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req, progress)
	}
	return nil, nil
}

func (f *fakeRunner) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

func (f *fakeRunner) last() RunRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs[len(f.reqs)-1]
}

// writeResults writes a results file and returns the version naming that
// write, matching what saveResults and readResults use.
func writeResults(path string, data []byte) (string, error) {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	return ResultsVersion(fi.ModTime(), data), nil
}

func startWithRun(t *testing.T, f *fakeRunner, tweak ...func(*Options)) (*Server, *clock, string) {
	t.Helper()
	if f == nil {
		f = &fakeRunner{}
	}
	c := &clock{t: time.Now()}
	results := filepath.Join(t.TempDir(), "results.json")
	o := Options{View: View{Project: "synthetic"}, Results: results, Run: f.run, now: c.now}
	for _, tw := range tweak {
		tw(&o)
	}
	s, err := Start(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, c, results
}

func apiHeaders(t *testing.T, s *Server) map[string]string {
	t.Helper()
	link, _, err := s.NewLink()
	if err != nil {
		t.Fatal(err)
	}
	_, sess := trade(t, s, secretOf(t, link))
	return map[string]string{
		"Origin":       s.origin(),
		headerSession:  sess,
		"Content-Type": "application/json",
	}
}

func requestBody(t *testing.T, s *Server, method, path, body string, hdr map[string]string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, s.origin()+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func decodeRunState(t *testing.T, b []byte) RunState {
	t.Helper()
	var st RunState
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatalf("run state %q: %v", b, err)
	}
	return st
}

func waitRunStatus(t *testing.T, s *Server, want string) RunState {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, st := s.snapshot()
		if st.Status == want {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("run status %q, want %q", st.Status, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRunAPIRequiresOriginAndSession(t *testing.T) {
	f := &fakeRunner{}
	s, _, _ := startWithRun(t, f)
	link, _, err := s.NewLink()
	if err != nil {
		t.Fatal(err)
	}
	_, sess := trade(t, s, secretOf(t, link))
	other := "http://127.0.0.1:" + strconv.Itoa(s.port+1)
	bad := []struct {
		name string
		hdr  map[string]string
		want int
	}{
		{"no session", map[string]string{"Origin": s.origin(), "Content-Type": "application/json"}, 401},
		{"a wrong session", map[string]string{"Origin": s.origin(), headerSession: "x", "Content-Type": "application/json"}, 401},
		{"another port's origin", map[string]string{"Origin": other, headerSession: sess, "Content-Type": "application/json"}, 403},
		{"cross-site, no origin", map[string]string{"Sec-Fetch-Site": "cross-site", headerSession: sess, "Content-Type": "application/json"}, 403},
		{"neither origin nor fetch metadata", map[string]string{headerSession: sess, "Content-Type": "application/json"}, 403},
		{"the link's secret as a session", map[string]string{"Origin": s.origin(), headerSession: secretOf(t, link), "Content-Type": "application/json"}, 401},
		{"wrong content type without a session", map[string]string{"Origin": s.origin(), "Content-Type": "text/plain"}, 401},
		{"wrong content type cross-site", map[string]string{"Origin": other, "Content-Type": "text/plain"}, 403},
		{"bad body without a session", map[string]string{"Origin": s.origin(), "Content-Type": "application/json"}, 401},
	}
	for _, req := range []struct{ m, p, b string }{
		{http.MethodPost, "/api/run", `{"after":0}`},
		{http.MethodDelete, "/api/run", `{"id":1}`},
	} {
		for _, tc := range bad {
			code, _ := requestBody(t, s, req.m, req.p, req.b, tc.hdr)
			if code != tc.want {
				t.Errorf("%s %s: %s: %d, want %d", req.m, req.p, tc.name, code, tc.want)
			}
		}
	}
	if f.calls() != 0 {
		t.Errorf("the fake ran %d times on unauthorized requests", f.calls())
	}
}

func TestRunBodyValidation(t *testing.T) {
	f := &fakeRunner{}
	s, _, _ := startWithRun(t, f)
	hdr := apiHeaders(t, s)
	over := `{"after":0,"profile":"` + strings.Repeat("x", maxRunBody) + `"}`
	cases := []struct {
		name, method, path, body, ctype string
		want                            int
	}{
		{"wrong method", http.MethodGet, "/api/run", "", "application/json", 405},
		{"put", http.MethodPut, "/api/run", `{"after":0}`, "application/json", 405},
		{"not json content type", http.MethodPost, "/api/run", `{"after":0}`, "text/plain", 415},
		{"no content type", http.MethodPost, "/api/run", `{"after":0}`, "", 415},
		{"empty body", http.MethodPost, "/api/run", "", "application/json", 400},
		{"bad json", http.MethodPost, "/api/run", "{", "application/json", 400},
		{"unknown field", http.MethodPost, "/api/run", `{"after":0,"engine":"headscale"}`, "application/json", 400},
		{"missing after", http.MethodPost, "/api/run", `{}`, "application/json", 400},
		{"negative after", http.MethodPost, "/api/run", `{"after":-1}`, "application/json", 400},
		{"after wrong type", http.MethodPost, "/api/run", `{"after":"0"}`, "application/json", 400},
		{"profile wrong type", http.MethodPost, "/api/run", `{"after":0,"profile":1}`, "application/json", 400},
		{"two objects", http.MethodPost, "/api/run", `{"after":0}{"after":0}`, "application/json", 400},
		{"over 4 KiB", http.MethodPost, "/api/run", over, "application/json", 400},
		{"delete missing id", http.MethodDelete, "/api/run", `{}`, "application/json", 400},
		{"delete unknown field", http.MethodDelete, "/api/run", `{"id":1,"after":0}`, "application/json", 400},
		{"delete bad id", http.MethodDelete, "/api/run", `{"id":"1"}`, "application/json", 400},
		{"delete negative id", http.MethodDelete, "/api/run", `{"id":-1}`, "application/json", 400},
		{"delete not json", http.MethodDelete, "/api/run", `{"id":1}`, "text/plain", 415},
	}
	for _, tc := range cases {
		h := map[string]string{"Origin": hdr["Origin"], headerSession: hdr[headerSession]}
		if tc.ctype != "" {
			h["Content-Type"] = tc.ctype
		}
		code, b := requestBody(t, s, tc.method, tc.path, tc.body, h)
		if code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, code, b, tc.want)
		}
	}
	if f.calls() != 0 {
		t.Errorf("the fake ran %d times on invalid requests", f.calls())
	}
}

func TestRunWithoutRunFuncIsUnavailable(t *testing.T) {
	s, _, _ := startWithRun(t, nil, func(o *Options) { o.Run = nil })
	hdr := apiHeaders(t, s)
	code, _ := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr)
	if code != http.StatusNotFound {
		t.Errorf("POST with no Run func: %d, want 404", code)
	}
	if _, st := s.snapshot(); st.Status != runIdle || st.ID != 0 {
		t.Errorf("state = %+v", st)
	}
	if v, _ := s.snapshot(); v.CanRun {
		t.Error("CanRun is true with no Run func")
	}
}

func TestRunStartsOneAtATimeAndAfterIsCompareAndSet(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		started <- struct{}{}
		select {
		case <-release:
			return nil, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	s, _, _ := startWithRun(t, f)
	hdr := apiHeaders(t, s)

	code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0,"profile":"pr"}`, hdr)
	if code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, b)
	}
	st := decodeRunState(t, b)
	if st.ID != 1 || st.Status != runRunning || st.Profile != "pr" {
		t.Errorf("started state = %+v", st)
	}
	<-started
	if f.calls() != 1 || f.last() != (RunRequest{Profile: "pr"}) {
		t.Errorf("fake calls %d, last %+v", f.calls(), f.last())
	}

	// A second run while one is on is a 409 carrying the current state.
	code, b = requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr)
	if code != http.StatusConflict {
		t.Errorf("second run: %d %s", code, b)
	}
	if st := decodeRunState(t, b); st.ID != 1 || st.Status != runRunning {
		t.Errorf("second run state = %+v", st)
	}
	// Stopping with the wrong ID while active is a 409 too.
	code, b = requestBody(t, s, http.MethodDelete, "/api/run", `{"id":99}`, hdr)
	if code != http.StatusConflict {
		t.Errorf("stop wrong id: %d %s", code, b)
	}
	if st := decodeRunState(t, b); st.ID != 1 || st.Status != runRunning {
		t.Errorf("stop wrong id state = %+v", st)
	}
	if f.calls() != 1 {
		t.Errorf("refused requests called the fake: %d", f.calls())
	}

	close(release)
	waitRunStatus(t, s, runDone)
	if st := decodeRunState(t, mustPost(t, s, hdr, `/api/run`, `{"after":0}`, http.StatusConflict)); st.ID != 1 || st.Status != runDone {
		t.Errorf("stale after state = %+v", st)
	}
	if f.calls() != 1 {
		t.Errorf("a stale after started a run: %d", f.calls())
	}
	code, b = requestBody(t, s, http.MethodPost, "/api/run", `{"after":1}`, hdr)
	if code != http.StatusAccepted {
		t.Fatalf("next run after 1: %d %s", code, b)
	}
	if st := decodeRunState(t, b); st.ID != 2 {
		t.Errorf("next run id = %d, want 2", st.ID)
	}
	waitRunStatus(t, s, runDone)
	if f.calls() != 2 {
		t.Errorf("calls = %d, want 2", f.calls())
	}
}

func mustPost(t *testing.T, s *Server, hdr map[string]string, path, body string, want int) []byte {
	t.Helper()
	code, b := requestBody(t, s, http.MethodPost, path, body, hdr)
	if code != want {
		t.Fatalf("POST %s: %d %s, want %d", body, code, b, want)
	}
	return b
}

func TestRunAfterCompareAndSetWithConcurrentPosts(t *testing.T) {
	release := make(chan struct{})
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		select {
		case <-release:
			return nil, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	s, _, _ := startWithRun(t, f)
	hdr := apiHeaders(t, s)
	ctx := t.Context()
	const n = 20
	codes := make(chan int, n)
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.origin()+"/api/run", strings.NewReader(`{"after":0}`))
			if err != nil {
				errs <- err
				return
			}
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				errs <- err
				return
			}
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			codes <- res.StatusCode
		})
	}
	wg.Wait()
	close(codes)
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	counts := map[int]int{}
	for c := range codes {
		counts[c]++
	}
	if counts[http.StatusAccepted] != 1 || counts[http.StatusConflict] != n-1 {
		t.Errorf("status counts %v, want one 202 and %d 409s", counts, n-1)
	}
	if f.calls() != 1 {
		t.Errorf("the fake ran %d times, want 1", f.calls())
	}
	close(release)
	waitRunStatus(t, s, runDone)
}

func TestRunStop(t *testing.T) {
	started := make(chan struct{}, 1)
	stopped := make(chan struct{}, 1)
	var calls atomic.Int32
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		if calls.Add(1) == 1 {
			started <- struct{}{}
			<-ctx.Done()
			stopped <- struct{}{}
			return nil, ctx.Err()
		}
		return nil, nil
	}}
	s, _, _ := startWithRun(t, f)
	hdr := apiHeaders(t, s)
	if code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr); code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, b)
	}
	<-started
	code, b := requestBody(t, s, http.MethodDelete, "/api/run", `{"id":1}`, hdr)
	if code != http.StatusAccepted {
		t.Fatalf("stop: %d %s", code, b)
	}
	if st := decodeRunState(t, b); st.ID != 1 || st.Status != runStopping {
		t.Errorf("stop state = %+v", st)
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("Stop didn't cancel the run")
	}
	st := waitRunStatus(t, s, runStopped)
	if st.Error != "" || st.Ended.IsZero() {
		t.Errorf("stopped state = %+v", st)
	}
	// A late Stop can't hit anything now.
	code, b = requestBody(t, s, http.MethodDelete, "/api/run", `{"id":1}`, hdr)
	if code != http.StatusConflict {
		t.Errorf("late stop: %d %s", code, b)
	}
	if st := decodeRunState(t, b); st.Status != runStopped {
		t.Errorf("late stop state = %+v", st)
	}
	// The server can run again, with the next ID.
	code, b = requestBody(t, s, http.MethodPost, "/api/run", `{"after":1}`, hdr)
	if code != http.StatusAccepted {
		t.Fatalf("run after stop: %d %s", code, b)
	}
	if st := decodeRunState(t, b); st.ID != 2 {
		t.Errorf("next id = %d", st.ID)
	}
	waitRunStatus(t, s, runDone)
}

func TestRunStopWhenIdleConflicts(t *testing.T) {
	f := &fakeRunner{}
	s, _, _ := startWithRun(t, f)
	hdr := apiHeaders(t, s)
	for _, id := range []string{`{"id":0}`, `{"id":1}`} {
		code, b := requestBody(t, s, http.MethodDelete, "/api/run", id, hdr)
		if code != http.StatusConflict {
			t.Errorf("stop %s with no run: %d %s, want 409", id, code, b)
		}
		if st := decodeRunState(t, b); st.ID != 0 || st.Status != runIdle {
			t.Errorf("stop %s state = %+v", id, st)
		}
	}
	if f.calls() != 0 {
		t.Errorf("idle Stop called the fake %d times", f.calls())
	}
}

func TestRunStopWrongIDLeavesTheRunAlone(t *testing.T) {
	release := make(chan struct{})
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		<-release
		return nil, ctx.Err()
	}}
	s, _, _ := startWithRun(t, f)
	hdr := apiHeaders(t, s)
	if code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr); code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, b)
	}
	for _, id := range []string{`{"id":0}`, `{"id":2}`} {
		code, b := requestBody(t, s, http.MethodDelete, "/api/run", id, hdr)
		if code != http.StatusConflict {
			t.Errorf("stop %s: %d %s", id, code, b)
		}
		if st := decodeRunState(t, b); st.ID != 1 || st.Status != runRunning {
			t.Errorf("stop %s state = %+v", id, st)
		}
	}
	// Two stops of the running run: the first asks it to stop, the second
	// while stopping is accepted with the same state.
	code, b := requestBody(t, s, http.MethodDelete, "/api/run", `{"id":1}`, hdr)
	if code != http.StatusAccepted || decodeRunState(t, b).Status != runStopping {
		t.Errorf("first stop: %d %s", code, b)
	}
	code, b = requestBody(t, s, http.MethodDelete, "/api/run", `{"id":1}`, hdr)
	if code != http.StatusAccepted || decodeRunState(t, b).Status != runStopping {
		t.Errorf("second stop: %d %s", code, b)
	}
	close(release)
	waitRunStatus(t, s, runStopped)
}

func TestRunFailurePanicAndTimeLimitLeaveTheServerUsable(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		switch calls.Add(1) {
		case 1:
			return nil, errors.New("the suite didn't load")
		case 2:
			panic("kaboom")
		case 3:
			<-ctx.Done()
			return nil, ctx.Err()
		default:
			return &RunResult{View: &View{Project: "after"}}, nil
		}
	}}
	s, _, _ := startWithRun(t, f, func(o *Options) {
		o.runTimeout = 40 * time.Millisecond
	})
	hdr := apiHeaders(t, s)
	// 1: an error.
	code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr)
	if code != http.StatusAccepted {
		t.Fatalf("start 1: %d %s", code, b)
	}
	st := waitRunStatus(t, s, runFailed)
	if st.Error != "the suite didn't load" || st.ID != 1 || st.Ended.IsZero() {
		t.Errorf("error state = %+v", st)
	}
	// 2: a panic.
	code, b = requestBody(t, s, http.MethodPost, "/api/run", `{"after":1}`, hdr)
	if code != http.StatusAccepted {
		t.Fatalf("start 2: %d %s", code, b)
	}
	st = waitRunStatus(t, s, runFailed)
	if !strings.Contains(st.Error, "panicked") || st.ID != 2 {
		t.Errorf("panic state = %+v", st)
	}
	// 3: the time limit.
	code, b = requestBody(t, s, http.MethodPost, "/api/run", `{"after":2}`, hdr)
	if code != http.StatusAccepted {
		t.Fatalf("start 3: %d %s", code, b)
	}
	st = waitRunStatus(t, s, runFailed)
	if !strings.Contains(st.Error, "didn't finish within") || st.ID != 3 {
		t.Errorf("timeout state = %+v", st)
	}
	// 4: a clean run afterwards, with a rebuilt view.
	close(release)
	code, b = requestBody(t, s, http.MethodPost, "/api/run", `{"after":3}`, hdr)
	if code != http.StatusAccepted {
		t.Fatalf("start 4: %d %s", code, b)
	}
	st = waitRunStatus(t, s, runDone)
	if st.ID != 4 || st.Error != "" {
		t.Errorf("success state = %+v", st)
	}
	if v, _ := s.snapshot(); v.Project != "after" || !v.CanRun {
		t.Errorf("view after run = %+v", v)
	}
}

func TestCloseCancelsAndWaitsForTheRun(t *testing.T) {
	returned := make(chan struct{})
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		<-ctx.Done()
		time.Sleep(120 * time.Millisecond)
		close(returned)
		return nil, ctx.Err()
	}}
	s, _, _ := startWithRun(t, f)
	hdr := apiHeaders(t, s)
	if code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr); code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, b)
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	select {
	case <-returned:
	default:
		t.Error("Close returned before the run ended")
	}
}

func TestCloseGivesUpAfterItsWait(t *testing.T) {
	release := make(chan struct{})
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		<-release
		return nil, ctx.Err()
	}}
	s, _, _ := startWithRun(t, f, func(o *Options) { o.closeWait = 40 * time.Millisecond })
	hdr := apiHeaders(t, s)
	if code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr); code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, b)
	}
	began := time.Now()
	_ = s.Close()
	if d := time.Since(began); d > 2*time.Second {
		t.Errorf("Close took %v with a stuck run", d)
	}
	close(release)
}

func TestRunStopAfterSaveIsRecordedDone(t *testing.T) {
	dir := t.TempDir()
	results := filepath.Join(dir, "results.json")
	wrote := make(chan struct{})
	release := make(chan struct{})
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		version, err := writeResults(results, []byte(`{"version":"saved","exit":0}`))
		if err != nil {
			return nil, err
		}
		close(wrote)
		<-release
		return &RunResult{View: &View{Project: "saved", CanRun: true}, SavedVersion: version}, nil
	}}
	c := &clock{t: time.Now()}
	s, err := Start(Options{View: View{Project: "synthetic"}, Results: results, Run: f.run, now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	hdr := apiHeaders(t, s)
	if code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr); code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, b)
	}
	<-wrote
	code, b := requestBody(t, s, http.MethodDelete, "/api/run", `{"id":1}`, hdr)
	if code != http.StatusAccepted || decodeRunState(t, b).Status != runStopping {
		t.Fatalf("stop after save: %d %s", code, b)
	}
	close(release)
	st := waitRunStatus(t, s, runDone)
	if st.Status != runDone || st.Error != "" || st.Ended.IsZero() {
		t.Errorf("state after a saved run's late Stop = %+v, want done", st)
	}
	if v, _ := s.snapshot(); v.Project != "saved" {
		t.Errorf("view = %+v, want the saved run's rebuilt view", v)
	}
	if got, err := os.ReadFile(results); err != nil || string(got) != `{"version":"saved","exit":0}` {
		t.Errorf("results = %q (%v)", got, err)
	}
}

func TestRunTimeLimitAfterSaveIsRecordedDone(t *testing.T) {
	dir := t.TempDir()
	results := filepath.Join(dir, "results.json")
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		version, err := writeResults(results, []byte(`{"version":"saved","exit":0}`))
		if err != nil {
			return nil, err
		}
		<-ctx.Done()
		return &RunResult{View: &View{Project: "saved", CanRun: true}, SavedVersion: version}, nil
	}}
	c := &clock{t: time.Now()}
	s, err := Start(Options{View: View{Project: "synthetic"}, Results: results, Run: f.run, now: c.now, runTimeout: 40 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	hdr := apiHeaders(t, s)
	if code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr); code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, b)
	}
	st := waitRunStatus(t, s, runDone)
	if st.Status != runDone || st.Error != "" {
		t.Errorf("state after a saved run hit the time limit = %+v, want done", st)
	}
}

func TestRunPostWhileClosingIsUnavailable(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		close(started)
		<-release
		return nil, ctx.Err()
	}}
	s, _, _ := startWithRun(t, f, func(o *Options) { o.closeWait = 2 * time.Second })
	hdr := apiHeaders(t, s)
	if code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr); code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, b)
	}
	<-started
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		isClosed := s.closed
		s.mu.Unlock()
		if isClosed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Close didn't begin within a second")
		}
		time.Sleep(time.Millisecond)
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, s.origin()+"/api/run", strings.NewReader(`{"after":1}`))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("POST while closing: %d %s, want 503", rec.Code, rec.Body.Bytes())
	}
	if f.calls() != 1 {
		t.Errorf("a POST while closing called the fake: %d calls", f.calls())
	}
	close(release)
	if err := <-closed; err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestRunProgressSeparatesStartingFromZeroPairs(t *testing.T) {
	started := make(chan struct{})
	goAhead := make(chan struct{})
	progressed := make(chan struct{})
	release := make(chan struct{})
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		close(started)
		<-goAhead
		progress(0, 0)
		close(progressed)
		<-release
		return nil, nil
	}}
	s, _, _ := startWithRun(t, f)
	hdr := apiHeaders(t, s)
	code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr)
	if code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, b)
	}
	if st := decodeRunState(t, b); st.Status != runRunning || st.Total != -1 {
		t.Errorf("started state = %+v, want running with total -1 before listeners are declared", st)
	}
	<-started
	if _, st := s.snapshot(); st.Total != -1 {
		t.Errorf("before progress: state = %+v, want total -1", st)
	}
	close(goAhead)
	<-progressed
	deadline := time.Now().Add(time.Second)
	for {
		_, st := s.snapshot()
		if st.Total == 0 && st.Done == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after zero-pair progress: state = %+v, want total 0 done 0", st)
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	waitRunStatus(t, s, runDone)
}

func TestEventsMidRunShowRunningResultsBeforeDoneAndResendView(t *testing.T) {
	dir := t.TempDir()
	results := filepath.Join(dir, "results.json")
	release := make(chan struct{})
	started := make(chan struct{})
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		progress(1, 2)
		close(started)
		<-release
		version, err := writeResults(results, []byte(`{"version":"new","exit":0}`))
		if err != nil {
			return nil, err
		}
		return &RunResult{View: &View{Project: "rebuilt", CanRun: true}, SavedVersion: version}, nil
	}}
	c := &clock{t: time.Now()}
	// As `tailsuite up` does: the stream rebuilds the view for a results
	// write before sending them, so the order doesn't rest on a tick
	// landing between the save and the run returning.
	s, err := Start(Options{
		View:        View{Project: "synthetic"},
		Results:     results,
		Run:         f.run,
		RefreshView: func() (View, error) { return View{Project: "rebuilt"}, nil },
		now:         c.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	hdr := apiHeaders(t, s)
	if code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr); code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, b)
	}
	<-started
	res := do(t, s, "GET", "/api/events", map[string]string{"Sec-Fetch-Site": "same-origin", headerSession: hdr[headerSession]})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("events: %d", res.StatusCode)
	}
	// A stream opened mid-run gets view, then the running state with progress.
	if ev, data := readEvent(t, res.Body); ev != "view" || !strings.Contains(data, `"project":"synthetic"`) {
		t.Fatalf("connect view %s %s", ev, data)
	}
	ev, data := readEvent(t, res.Body)
	if ev != "run" || !strings.Contains(data, `"status":"running"`) || !strings.Contains(data, `"done":1`) || !strings.Contains(data, `"total":2`) {
		t.Fatalf("connect run %s %s", ev, data)
	}
	close(release)
	// The rebuilt view, the results, then done; never done before results.
	var order []string
	var viewAfter string
	for {
		ev, data := readEvent(t, res.Body)
		order = append(order, ev)
		if ev == "view" && strings.Contains(data, `"project":"rebuilt"`) {
			viewAfter = data
			if !strings.Contains(data, `"canRun":true`) {
				t.Errorf("rebuilt view lacks canRun: %s", data)
			}
		}
		if ev == "run" && strings.Contains(data, `"status":"done"`) {
			break
		}
		if len(order) > 10 {
			t.Fatalf("too many events: %v", order)
		}
	}
	if viewAfter == "" {
		t.Errorf("the rebuilt view wasn't re-sent: %v", order)
	}
	want := []string{"view", "results", "run"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("event order %v, want %v", order, want)
	}
}

func TestRunViewUsesItsSavedVersionWhenATerminalRunOverwrites(t *testing.T) {
	dir := t.TempDir()
	results := filepath.Join(dir, "results.json")
	pageData := []byte(`{"version":"page","exit":0}`)
	terminalData := []byte(`{"version":"terminal","exit":0}`)
	pageVersions := make(chan string, 1)
	f := &fakeRunner{fn: func(ctx context.Context, req RunRequest, progress func(int, int)) (*RunResult, error) {
		pageVersion, err := writeResults(results, pageData)
		if err != nil {
			return nil, err
		}
		pageVersions <- pageVersion
		// An overlapping terminal `tailsuite test` replaces results.json
		// between this run's save and executeRun finishing (#99).
		if _, err := writeResults(results, terminalData); err != nil {
			return nil, err
		}
		return &RunResult{View: &View{Project: "page"}, SavedVersion: pageVersion}, nil
	}}
	c := &clock{t: time.Now()}
	var refreshed atomic.Int32
	s, err := Start(Options{
		View:    View{Project: "old"},
		Results: results,
		Run:     f.run,
		RefreshView: func() (View, error) {
			refreshed.Add(1)
			return View{Project: "terminal"}, nil
		},
		now: c.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	hdr := apiHeaders(t, s)
	code, b := requestBody(t, s, http.MethodPost, "/api/run", `{"after":0}`, hdr)
	if code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, b)
	}
	waitRunStatus(t, s, runDone)
	pageVersion := <-pageVersions
	fi, err := os.Stat(results)
	if err != nil {
		t.Fatal(err)
	}
	terminalVersion := ResultsVersion(fi.ModTime(), terminalData)
	if pageVersion == terminalVersion {
		t.Fatal("the page and terminal writes have the same version")
	}
	s.mu.Lock()
	viewFor, view := s.viewFor, s.view
	s.mu.Unlock()
	if view.Project != "page" {
		t.Fatalf("view after page run = %+v, want the page run's view", view)
	}
	if viewFor != pageVersion {
		t.Fatalf("viewFor = %q, want the page run's saved version %q (terminal is %q)", viewFor, pageVersion, terminalVersion)
	}
	// The stream sees the terminal write is not the version the page view
	// was built for, so it refreshes before sending the terminal results.
	hdr = map[string]string{"Sec-Fetch-Site": "same-origin", headerSession: hdr[headerSession]}
	res := do(t, s, "GET", "/api/events", hdr)
	if ev, data := readEvent(t, res.Body); ev != "view" || !strings.Contains(data, `"project":"terminal"`) {
		t.Fatalf("connect view %s %s, want the refreshed terminal view", ev, data)
	}
	if ev, _ := readEvent(t, res.Body); ev != "run" {
		t.Fatalf("connect event = %s, want run", ev)
	}
	if ev, data := readEvent(t, res.Body); ev != "results" || !strings.Contains(data, `"terminal"`) {
		t.Fatalf("connect results %s %s, want the terminal results", ev, data)
	}
	if got := refreshed.Load(); got != 1 {
		t.Errorf("RefreshView called %d times, want 1", got)
	}
}
