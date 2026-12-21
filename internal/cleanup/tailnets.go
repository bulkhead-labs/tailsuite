// Package cleanup finds and deletes leaked throwaway tailnets (decision
// 0043). Only names matching tailsuite-<8 hex run ID> that are older than
// the configured minimum age are candidates; the organization's original
// tailnet is never touched, list lag is tolerated, and every candidate is
// re-listed immediately before it's deleted.
package cleanup

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"time"
)

// Environment variables read by tailsuite-cleanup. The OAuth client
// lives only in the nightly GitHub environment (decisions 0013, 0043).
const (
	EnvClientID             = "TS_CLEANUP_OAUTH_CLIENT_ID"
	EnvClientSecret         = "TS_CLEANUP_OAUTH_CLIENT_SECRET" //nolint:gosec // G101: an environment variable name, not a credential
	EnvProtectedTailnetID   = "TS_CLEANUP_PROTECTED_TAILNET_ID"
	EnvProtectedTailnetName = "TS_CLEANUP_PROTECTED_TAILNET_NAME"
	EnvMinAge               = "TS_CLEANUP_MIN_AGE"
)

// DefaultMinAge is the default minimum age of a matching tailnet before
// cleanup deletes it (6 hours). It is not a bound on how long `up` may
// hold a lab: `up` can run indefinitely, so cleanup can delete a live
// lab's tailnet older than this unless its tailnet is protected or
// TS_CLEANUP_MIN_AGE is raised (decision 0043).
const DefaultMinAge = 6 * time.Hour

// Tailnet is one tailnet from the organization's list.
type Tailnet struct {
	ID          string
	DisplayName string
	CreatedAt   time.Time
}

// API is what Cleaner needs: list the organization's tailnets, and delete
// one using a token obtained for it from the organization's all-scope
// client. ListTailnets may lag behind creates and deletes.
type API interface {
	ListTailnets(ctx context.Context) ([]Tailnet, error)
	DeleteTailnet(ctx context.Context, tailnetID string) error
}

// Cleaner removes leaked throwaway tailnets.
type Cleaner struct {
	API API
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// MinAge is the minimum age before a candidate is deleted; zero
	// means DefaultMinAge.
	MinAge time.Duration
	// ProtectedIDs and ProtectedNames are never deleted: the
	// organization's original tailnet is skipped explicitly by ID or name.
	ProtectedIDs   map[string]bool
	ProtectedNames map[string]bool
	// Logf, if set, receives counts and IDs only, never secrets.
	Logf func(format string, args ...any)
}

// Result counts what a cleanup run did.
type Result struct {
	Candidates  int
	Deleted     int
	AlreadyGone int
	Skipped     int
	Failed      int
	Errors      []error
}

var runName = regexp.MustCompile(`^tailsuite-[0-9a-f]{8}$`)

// EligibleName says whether a tailnet name carries tailsuite's strict
// run-ID prefix: tailsuite-<8 lowercase hex digits>.
func EligibleName(name string) bool { return runName.MatchString(name) }

func (c *Cleaner) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Cleaner) minAge() time.Duration {
	if c.MinAge > 0 {
		return c.MinAge
	}
	return DefaultMinAge
}

func (c *Cleaner) protected(t Tailnet) bool {
	return c.ProtectedIDs[t.ID] || c.ProtectedNames[t.DisplayName]
}

func (c *Cleaner) eligible(t Tailnet, now time.Time) bool {
	if !EligibleName(t.DisplayName) || t.CreatedAt.IsZero() || c.protected(t) {
		return false
	}
	return now.Sub(t.CreatedAt) > c.minAge()
}

func (c *Cleaner) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// Run lists the organization's tailnets, then for each eligible candidate
// re-lists and deletes it only if it's still present and unchanged. A 404
// on delete means it's already gone. Per-tailnet errors are recorded and
// cleanup continues; an initial list failure is returned as an error.
func (c *Cleaner) Run(ctx context.Context) (Result, error) {
	if c.API == nil {
		return Result{}, errors.New("cleanup: no API")
	}
	now := c.now()
	list, err := c.API.ListTailnets(ctx)
	if err != nil {
		return Result{}, err
	}
	var candidates []Tailnet
	seen := map[string]bool{}
	for _, t := range list {
		if seen[t.ID] || !c.eligible(t, now) {
			continue
		}
		seen[t.ID] = true
		candidates = append(candidates, t)
	}
	slices.SortFunc(candidates, func(a, b Tailnet) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		default:
			return 0
		}
	})
	var res Result
	res.Candidates = len(candidates)
	c.logf("cleanup: %d candidate(s)", len(candidates))
	for _, cand := range candidates {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		// Re-list immediately before each delete: the list can lag, and
		// the tailnet may be gone or changed since the first list.
		currentList, err := c.API.ListTailnets(ctx)
		if err != nil {
			res.Failed++
			res.Errors = append(res.Errors, errors.New("re-listing before delete: "+err.Error()))
			continue
		}
		current, ok := find(currentList, cand.ID)
		if !ok || current.DisplayName != cand.DisplayName || !current.CreatedAt.Equal(cand.CreatedAt) || !c.eligible(current, c.now()) {
			res.Skipped++
			continue
		}
		c.logf("cleanup: deleting tailnet %s (%s)", cand.ID, cand.DisplayName)
		if err := c.API.DeleteTailnet(ctx, cand.ID); err != nil {
			if IsNotFound(err) {
				res.AlreadyGone++
				c.logf("cleanup: tailnet %s is already gone", cand.ID)
				continue
			}
			res.Failed++
			res.Errors = append(res.Errors, &deleteError{id: cand.ID, err: err})
			continue
		}
		res.Deleted++
		c.logf("cleanup: deleted tailnet %s", cand.ID)
	}
	return res, nil
}

func find(list []Tailnet, id string) (Tailnet, bool) {
	for _, t := range list {
		if t.ID == id {
			return t, true
		}
	}
	return Tailnet{}, false
}

// IsNotFound reports an already-gone tailnet (HTTP 404), from either the
// cleanup package's fake or the Tailscale API error type.
func IsNotFound(err error) bool {
	type notFound interface{ NotFound() bool }
	var nf notFound
	if errors.As(err, &nf) {
		return nf.NotFound()
	}
	var apiErr interface{ StatusCode() int }
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode() == 404
	}
	return false
}

type deleteError struct {
	id  string
	err error
}

func (e *deleteError) Error() string { return "tailnet " + e.id + ": " + e.err.Error() }
func (e *deleteError) Unwrap() error { return e.err }
