// Command tailsuite-cleanup deletes leaked throwaway tailnets (decision
// 0043). It runs in the nightly workflow on main with the second OAuth
// client (all scope), held only in the nightly environment.
//
// It reads TS_CLEANUP_OAUTH_CLIENT_ID and TS_CLEANUP_OAUTH_CLIENT_SECRET for
// the OAuth client, and requires the original tailnet's ID and/or name in
// TS_CLEANUP_PROTECTED_TAILNET_ID / TS_CLEANUP_PROTECTED_TAILNET_NAME (one
// or both, comma-separated lists allowed) so it can never delete it. It
// deletes only tailnets named tailsuite-<8 hex run ID> older than the
// minimum age (TS_CLEANUP_MIN_AGE, default six hours), re-lists before each
// delete, tolerates list lag, logs counts and IDs only, and exits nonzero
// if any candidate couldn't be deleted.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/cleanup"
	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Getenv, tailscale.DefaultBaseURL, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

const (
	exitOK          = 0
	exitFailed      = 1
	exitCouldNotRun = 3
)

// run is main with its environment, base URL and streams supplied, for
// tests. baseURL lets a test point at a fake API server.
func run(ctx context.Context, getenv func(string) string, baseURL string, stdout, stderr io.Writer) int {
	id := getenv(cleanup.EnvClientID)
	secret := getenv(cleanup.EnvClientSecret)
	if id == "" || secret == "" {
		_, _ = fmt.Fprintf(stderr, "tailsuite-cleanup: %s and %s are required (nightly environment only)\n", cleanup.EnvClientID, cleanup.EnvClientSecret)
		return exitCouldNotRun
	}
	protectedIDs, protectedNames, err := protectedTailnets(getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "tailsuite-cleanup: %v\n", err)
		return exitCouldNotRun
	}
	minAge, err := minAgeFromEnv(getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "tailsuite-cleanup: %v\n", err)
		return exitCouldNotRun
	}
	org, err := tailscale.NewOrgAPI(baseURL, nil, tailscale.OAuthClient{ID: id, Secret: secret})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "tailsuite-cleanup: %v\n", err)
		return exitCouldNotRun
	}
	c := &cleanup.Cleaner{
		API:            orgAPI{org: org},
		Now:            time.Now,
		MinAge:         minAge,
		ProtectedIDs:   protectedIDs,
		ProtectedNames: protectedNames,
		Logf:           func(format string, args ...any) { _, _ = fmt.Fprintf(stdout, format+"\n", args...) },
	}
	res, err := c.Run(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "tailsuite-cleanup: %v\n", err)
		return exitCouldNotRun
	}
	for _, e := range res.Errors {
		_, _ = fmt.Fprintf(stderr, "tailsuite-cleanup: %v\n", e)
	}
	_, _ = fmt.Fprintf(stdout, "cleanup: candidates %d, deleted %d, already gone %d, skipped %d, failed %d\n",
		res.Candidates, res.Deleted, res.AlreadyGone, res.Skipped, res.Failed)
	if res.Failed > 0 {
		return exitFailed
	}
	return exitOK
}

// protectedTailnets parses the explicit protection of the organization's
// original tailnet. At least one ID or name is required so a cleanup run
// can never rely on the name prefix alone. Entries may be comma-separated.
func protectedTailnets(getenv func(string) string) (map[string]bool, map[string]bool, error) {
	parse := func(key string) map[string]bool {
		out := map[string]bool{}
		for _, v := range strings.Split(getenv(key), ",") {
			if v = strings.TrimSpace(v); v != "" {
				out[v] = true
			}
		}
		return out
	}
	ids := parse(cleanup.EnvProtectedTailnetID)
	names := parse(cleanup.EnvProtectedTailnetName)
	if len(ids) == 0 && len(names) == 0 {
		return nil, nil, fmt.Errorf("%s or %s is required: name the organization's original tailnet so cleanup never deletes it", cleanup.EnvProtectedTailnetID, cleanup.EnvProtectedTailnetName)
	}
	return ids, names, nil
}

// minAgeFromEnv reads the minimum age before deletion, defaulting to
// DefaultMinAge. It is not a lab-lifetime bound: `up` can run longer.
func minAgeFromEnv(getenv func(string) string) (time.Duration, error) {
	raw := strings.TrimSpace(getenv(cleanup.EnvMinAge))
	if raw == "" {
		return cleanup.DefaultMinAge, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration such as 6h or 24h", cleanup.EnvMinAge)
	}
	return d, nil
}

// orgAPI adapts the Tailscale organization API client to cleanup.API.
type orgAPI struct{ org *tailscale.OrgAPI }

func (a orgAPI) ListTailnets(ctx context.Context) ([]cleanup.Tailnet, error) {
	ts, err := a.org.ListTailnets(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]cleanup.Tailnet, 0, len(ts))
	for _, t := range ts {
		out = append(out, cleanup.Tailnet{ID: t.ID, DisplayName: t.DisplayName, CreatedAt: t.CreatedAt})
	}
	return out, nil
}

func (a orgAPI) DeleteTailnet(ctx context.Context, tailnetID string) error {
	return a.org.DeleteTailnet(ctx, tailnetID)
}
