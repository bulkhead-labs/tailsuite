package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

// These run in fake time: a call that waits for good fails at once, and so
// does a goroutine left behind.

// An agent that stopped reading holds nobody past their own context: neither
// the call whose request is stuck, nor the one waiting to send. Closing the
// session frees the write (0061).
func TestNobodyReadsTheRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fromAgent, toHost := io.Pipe()
		_, fromHost := io.Pipe()
		c := NewClient(fromAgent, fromHost)
		type ended struct {
			err  error
			took time.Duration
		}
		start := time.Now()
		results := make(chan ended, 2)
		for _, limit := range []time.Duration{time.Second, 2 * time.Second} {
			go func() {
				ctx, cancel := context.WithTimeout(t.Context(), limit)
				defer cancel()
				_, _, err := c.Listeners(ctx)
				results <- ended{err, time.Since(start)}
			}()
		}
		for _, want := range []time.Duration{time.Second, 2 * time.Second} {
			if got := <-results; !errors.Is(got.err, context.DeadlineExceeded) || got.took != want {
				t.Errorf("%v after %s, want its own deadline after %s", got.err, got.took, want)
			}
		}
		if err := c.Err(); err != nil {
			t.Errorf("the session ended: %v", err)
		}
		// The write is still stuck, and only Close can end it.
		if err := c.Close(); err != nil {
			t.Error(err)
		}
		synctest.Wait()
		if len(c.turn) != 0 {
			t.Error("a request is still being written after Close")
		}
		_ = toHost.Close()
		<-c.Done()
		if n := len(c.pending); n != 0 {
			t.Errorf("%d requests still waited for", n)
		}
	})
}

// A request whose caller gave up halfway through its line is still written
// whole, so the next one's line is its own.
func TestAnAbandonedRequestIsWrittenWhole(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fromAgent, toHost := io.Pipe()
		toAgent, fromHost := io.Pipe()
		c := NewClient(fromAgent, fromHost)
		half := make(chan []byte, 1)
		go func() {
			b := make([]byte, 5)
			_, _ = io.ReadFull(toAgent, b)
			half <- b
		}()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := c.Hello(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		go func() {
			lines := bufio.NewReader(io.MultiReader(bytes.NewReader(<-half), toAgent))
			for _, op := range []string{OpHello, OpListeners} {
				var req Request
				line, _ := lines.ReadBytes('\n')
				if err := json.Unmarshal(line, &req); err != nil || req.Op != op {
					t.Errorf("read %q (%v), want a whole %s", line, err, op)
				}
				// The first answer is one nobody waits for any more.
				_ = json.NewEncoder(toHost).Encode(Response{ID: req.ID, Generation: 7})
			}
		}()
		if _, gen, err := c.Listeners(t.Context()); err != nil || gen != 7 {
			t.Errorf("generation %d, %v", gen, err)
		}
		_ = c.Close()
		_ = toHost.Close()
	})
}

// answering is a client of an agent that gives every request the same answer.
func answering(t *testing.T, resp Response) *Client {
	t.Helper()
	fromAgent, toHost := io.Pipe()
	toAgent, fromHost := io.Pipe()
	go func() {
		defer func() { _ = toHost.Close() }()
		for lines := bufio.NewScanner(toAgent); lines.Scan(); {
			var req Request
			_ = json.Unmarshal(lines.Bytes(), &req)
			resp.ID = req.ID
			_ = json.NewEncoder(toHost).Encode(resp)
		}
	}()
	c := NewClient(fromAgent, fromHost)
	t.Cleanup(func() { _ = c.Close(); <-c.Done() })
	return c
}
