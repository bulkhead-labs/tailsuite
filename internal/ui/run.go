package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"time"
)

// Bounds for a run the page starts (decision 0038).
const (
	runLimit   = 15 * time.Minute
	closeWait  = 10 * time.Second
	maxRunBody = 4 << 10
)

// Run states in the run event.
const (
	runIdle     = "idle"
	runRunning  = "running"
	runStopping = "stopping"
	runDone     = "done"
	runStopped  = "stopped"
	runFailed   = "failed"
)

// RunRequest is what the page asks to run: the suite (both empty), a
// profile, or one test by exact name. Nothing else is accepted.
type RunRequest struct {
	Profile string `json:"profile,omitempty"`
	Test    string `json:"test,omitempty"`
}

// RunState is the page's view of the last or current run.
type RunState struct {
	ID      int    `json:"id"` // 0: none yet
	Status  string `json:"status"`
	Profile string `json:"profile,omitempty"`
	Test    string `json:"test,omitempty"`
	Done    int    `json:"done"`
	Total   int    `json:"total"` // -1: the lab is being made ready; 0: ready, no pairs
	Error   string `json:"error,omitempty"`

	Started time.Time `json:"started,omitzero"`
	Ended   time.Time `json:"ended,omitzero"`
}

// RunResult is what a page run returns to the server: the view rebuilt
// from the project it loaded, if any, and the version of the results file
// write it saved before returning (decision 0039). Carrying the version
// from the save keeps the association exact even if a terminal run
// overwrites results.json before the server records the outcome (#99).
type RunResult struct {
	View         *View
	SavedVersion string
}

// RunFunc runs the project's suite on the lab up holds, through the CLI's
// own path. It saves the results before it returns, and returns the
// version of that write with any view. The returned view, if any,
// replaces the page's (decision 0038).
type RunFunc func(ctx context.Context, r RunRequest, progress func(done, total int)) (*RunResult, error)

func (s *Server) active() bool {
	return s.run.Status == runRunning || s.run.Status == runStopping
}

// snapshot copies the view and run state together.
func (s *Server) snapshot() (View, RunState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view, s.run
}

// notify wakes every open stream so a state change is sent at once.
func (s *Server) notify() {
	s.wakeMu.Lock()
	if s.wake != nil {
		close(s.wake)
		s.wake = make(chan struct{})
	}
	s.wakeMu.Unlock()
}

func (s *Server) wakeChan() <-chan struct{} {
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	return s.wake
}

func writeRunState(w http.ResponseWriter, code int, st RunState) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(st)
}

// apiRun serves POST /api/run (start) and DELETE /api/run (stop).
func (s *Server) apiRun(w http.ResponseWriter, r *http.Request) {
	if s.opts.Run == nil {
		apiError(w, http.StatusNotFound, errors.New("running the tests from the page isn't available"))
		return
	}
	switch r.Method {
	case http.MethodPost:
		s.startRun(w, r)
	case http.MethodDelete:
		s.stopRun(w, r)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		apiError(w, http.StatusMethodNotAllowed, errors.New("POST or DELETE only"))
	}
}

// readRunBody checks the content type, reads at most 4 KiB, refuses
// unknown fields and requires exactly one JSON object.
func (s *Server) readRunBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		apiError(w, http.StatusUnsupportedMediaType, errors.New("Content-Type must be application/json"))
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRunBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var tooBig *http.MaxBytesError
		switch {
		case errors.As(err, &tooBig):
			apiError(w, http.StatusBadRequest, errors.New("the request body is larger than 4 KiB"))
		case errors.Is(err, io.EOF):
			apiError(w, http.StatusBadRequest, errors.New("the request body is empty; want a JSON object"))
		default:
			apiError(w, http.StatusBadRequest, fmt.Errorf("the request body isn't valid: %w", err))
		}
		return false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		apiError(w, http.StatusBadRequest, errors.New("the request body must hold one JSON object"))
		return false
	}
	return true
}

// startRun starts one run if none is on and after matches the last ID.
// Origin and session are checked before the body is read.
func (s *Server) startRun(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	var req struct {
		After   *int   `json:"after"`
		Profile string `json:"profile"`
		Test    string `json:"test"`
	}
	if !s.readRunBody(w, r, &req) {
		return
	}
	if req.After == nil {
		apiError(w, http.StatusBadRequest, errors.New("after is required: the last run ID this page has seen, 0 for none"))
		return
	}
	if *req.After < 0 {
		apiError(w, http.StatusBadRequest, errors.New("after must be 0 or a run ID"))
		return
	}
	now := s.opts.now()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		apiError(w, http.StatusServiceUnavailable, errors.New("the UI is closing"))
		return
	}
	if s.active() || *req.After != s.run.ID {
		st := s.run
		s.mu.Unlock()
		writeRunState(w, http.StatusConflict, st)
		return
	}
	id := s.run.ID + 1
	ctx, cancel := context.WithTimeout(s.base, s.limit)
	done := make(chan struct{})
	s.run = RunState{ID: id, Status: runRunning, Profile: req.Profile, Test: req.Test, Total: -1, Started: now}
	s.cancelRun = cancel
	s.runDone = done
	started := s.run
	s.mu.Unlock()
	s.notify()
	go s.executeRun(ctx, cancel, id, RunRequest{Profile: req.Profile, Test: req.Test}, done)
	writeRunState(w, http.StatusAccepted, started)
}

// stopRun stops the run with the given ID while it's the current run. Any
// other ID is a 409, so a late Stop can't hit another tab's run.
func (s *Server) stopRun(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	var req struct {
		ID *int `json:"id"`
	}
	if !s.readRunBody(w, r, &req) {
		return
	}
	if req.ID == nil {
		apiError(w, http.StatusBadRequest, errors.New("id is required: the run to stop"))
		return
	}
	if *req.ID < 0 {
		apiError(w, http.StatusBadRequest, errors.New("id must be a run ID"))
		return
	}
	s.mu.Lock()
	st := s.run
	if !s.active() || st.ID != *req.ID {
		s.mu.Unlock()
		writeRunState(w, http.StatusConflict, st)
		return
	}
	var cancel context.CancelFunc
	if st.Status == runRunning {
		s.run.Status = runStopping
		st = s.run
		cancel = s.cancelRun
	}
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		s.notify()
	}
	writeRunState(w, http.StatusAccepted, st)
}

// executeRun calls the RunFunc, records its outcome and wakes the stream.
// A panic in the RunFunc becomes a failed run so the server can run again.
func (s *Server) executeRun(ctx context.Context, cancel context.CancelFunc, id int, req RunRequest, done chan struct{}) {
	defer close(done)
	defer cancel()
	progress := func(doneN, total int) {
		s.mu.Lock()
		if s.run.ID != id || !s.active() {
			s.mu.Unlock()
			return
		}
		s.run.Done, s.run.Total = doneN, total
		s.mu.Unlock()
		s.notify()
	}
	var res *RunResult
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("the run panicked: %v", p)
			}
		}()
		res, err = s.opts.Run(ctx, req, progress)
	}()
	// A nil return means RunFunc saved the results before it returned. If a
	// Stop or timeout arrived after that save, the run is still done: its
	// outcome and results.json must never disagree.
	now := s.opts.now()
	s.mu.Lock()
	if s.run.ID != id {
		s.mu.Unlock()
		return
	}
	status, errText := runDone, ""
	if err != nil {
		switch {
		case s.run.Status == runStopping || errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
			status = runStopped
		case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
			status = runFailed
			errText = fmt.Sprintf("the run didn't finish within %s and was stopped", s.limit)
		default:
			status = runFailed
			errText = err.Error()
		}
	} else if res != nil && res.View != nil {
		v := *res.View
		v.CanRun = s.opts.Run != nil
		s.view = v
		s.viewGen++
		// The view is from the project the run loaded and was saved as
		// res.SavedVersion, so its results need no second rebuild (#99).
		// Use the version the run carried back, not whatever results.json
		// holds now: a terminal run can overwrite it in this window.
		s.viewFor = res.SavedVersion
	}
	s.run.Status = status
	s.run.Error = errText
	s.run.Ended = now
	s.cancelRun = nil
	s.mu.Unlock()
	s.notify()
}
