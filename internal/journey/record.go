package journey

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine/tailscale"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

// FixtureMeta is the organization/tailnet metadata a recording source
// supplies for real-value rejection and replacement.
type FixtureMeta struct {
	OrgID              string
	OrgName            string
	TailnetID          string
	TailnetDNSName     string
	TailnetDisplayName string
	Secrets            []string
}

// FixtureSource is the API surface the recorder reads. In production it is
// the Tailscale engine's API client against a throwaway tailnet.
type FixtureSource interface {
	Meta() FixtureMeta
	Policy(ctx context.Context) ([]byte, error)
	Devices(ctx context.Context) ([]RawDevice, error)
	Users(ctx context.Context) ([]RawUser, error)
	Settings(ctx context.Context) (map[string]any, error)
}

// RecordFromSource sanitizes a recording, writes only the sanitized
// candidate fixture and normalized diff into reportDir, and compares it
// with the committed fixture. A seed fixture fails with "first recording
// needed"; an unrecorded/changed fixture fails naming the diff. It never
// writes raw API responses and never commits.
func RecordFromSource(ctx context.Context, src FixtureSource, committedDir, reportDir string) (Fixture, error) {
	meta := src.Meta()
	pol, err := src.Policy(ctx)
	if err != nil {
		return Fixture{}, fmt.Errorf("reading policy for fixture: %w", err)
	}
	devices, err := src.Devices(ctx)
	if err != nil {
		return Fixture{}, fmt.Errorf("reading devices for fixture: %w", err)
	}
	users, err := src.Users(ctx)
	if err != nil {
		return Fixture{}, fmt.Errorf("reading users for fixture: %w", err)
	}
	settings, err := src.Settings(ctx)
	if err != nil {
		return Fixture{}, fmt.Errorf("reading settings for fixture: %w", err)
	}
	raw := RawFixture{
		OrgID: meta.OrgID, OrgName: meta.OrgName,
		TailnetID: meta.TailnetID, TailnetDNSName: meta.TailnetDNSName,
		TailnetDisplayName: meta.TailnetDisplayName,
		Policy:             pol, Devices: devices, Users: users, Settings: settings,
	}
	candidate, err := Sanitize(raw, SanitizeOptions{
		Recorded:        true,
		Source:          FixtureAPISource,
		Sanitizer:       FixtureSanitizer,
		Note:            "Sanitized recording from a throwaway API-only tailnet; synthetic IDs, names, domains, IPs and users.",
		Secrets:         meta.Secrets,
		ExtraRealValues: []string{meta.OrgName, meta.OrgID, meta.TailnetDNSName, meta.TailnetDisplayName},
	})
	if err != nil {
		return Fixture{}, err
	}
	if err := os.MkdirAll(reportDir, 0o750); err != nil {
		return Fixture{}, err
	}
	cb, err := NormalizedJSON(candidate)
	if err != nil {
		return Fixture{}, err
	}
	if err := os.WriteFile(filepath.Join(reportDir, FixtureCandidate), cb, 0o600); err != nil {
		return Fixture{}, err
	}
	committed, err := LoadFixture(committedDir)
	if err != nil {
		return Fixture{}, fmt.Errorf("loading committed fixture: %w", err)
	}
	diff, err := DiffFixtures(committed, candidate)
	if err != nil {
		return Fixture{}, err
	}
	if diff != "" {
		if err := os.WriteFile(filepath.Join(reportDir, FixtureDiffFile), []byte(diff), 0o600); err != nil {
			return Fixture{}, err
		}
	}
	if !committed.Provenance.Recorded {
		return candidate, errors.New("first recording needed — commit fixture-candidate.json in a PR (the committed fixture is still the unrecorded seed)")
	}
	if diff != "" {
		lines := strings.SplitN(diff, "\n", 14)
		if len(lines) > 12 {
			lines = append(lines[:12], "... (full diff in fixture-diff.txt)")
		}
		return candidate, fmt.Errorf("sanitized fixture differs from the committed fixture:\n%s", strings.Join(lines, "\n"))
	}
	return candidate, nil
}

// tailnetFixtureSource adapts the engine's TailnetAPI to FixtureSource.
type tailnetFixtureSource struct {
	meta   FixtureMeta
	client *tailscale.TailnetAPI
}

func (s tailnetFixtureSource) Meta() FixtureMeta { return s.meta }
func (s tailnetFixtureSource) Policy(ctx context.Context) ([]byte, error) {
	return s.client.GetPolicy(ctx)
}
func (s tailnetFixtureSource) Devices(ctx context.Context) ([]RawDevice, error) {
	devs, err := s.client.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]RawDevice, 0, len(devs))
	for _, d := range devs {
		out = append(out, RawDevice{
			ID: d.ID, NodeID: d.NodeID, Name: d.Name, Hostname: d.Hostname,
			Addresses: d.Addresses, Tags: d.Tags, User: d.User,
			Authorized: d.Authorized, Created: d.Created,
		})
	}
	return out, nil
}
func (s tailnetFixtureSource) Users(ctx context.Context) ([]RawUser, error) {
	users, err := s.client.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]RawUser, 0, len(users))
	for _, u := range users {
		out = append(out, RawUser{ID: u.ID, LoginName: u.LoginName, DisplayName: u.DisplayName, Role: u.Role})
	}
	return out, nil
}
func (s tailnetFixtureSource) Settings(ctx context.Context) (map[string]any, error) {
	return s.client.GetSettings(ctx)
}

// syntheticRecordPolicy is the only policy the fixture recorder sets on its
// throwaway tailnet. It is synthetic and has no real-org data.
const syntheticRecordPolicy = `// Synthetic fixture recording policy; sanitized before it is written.
{
	"tagOwners": {"tag:fixture-app": [], "tag:fixture-db": []},
	"grants": [
		{"src": ["tag:fixture-app"], "dst": ["tag:fixture-db"], "ip": ["tcp:5432"]},
	],
}`

// RecordAPI creates one throwaway tailnet with the test organization's
// OAuth client, sets a synthetic policy, reads the API responses with the
// engine's client, sanitizes them, deletes the tailnet always, and compares
// the sanitized candidate with the committed fixture. Credentials never
// appear in errors or artifacts.
func RecordAPI(ctx context.Context, creds tailscale.OAuthClient, baseURL, committedDir, reportDir string) (_ Fixture, err error) {
	org, err := tailscale.NewOrgAPI(baseURL, nil, creds)
	if err != nil {
		return Fixture{}, err
	}
	runID, err := sandbox.NewRunID()
	if err != nil {
		return Fixture{}, err
	}
	tn, err := org.CreateTailnet(ctx, "tailsuite-"+runID)
	if err != nil {
		return Fixture{}, err
	}
	client, err := org.TailnetClient(*tn.OAuthClient, tn.ID)
	if err != nil {
		return Fixture{}, err
	}
	defer func() {
		tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		// A 404 means it is already gone; any other delete failure is
		// reported so a leaked tailnet is visible, and tailsuite-cleanup
		// remains the backstop.
		if derr := client.DeleteTailnet(tctx); derr != nil && !tailscale.IsNotFound(derr) {
			err = errors.Join(err, fmt.Errorf("deleting throwaway recording tailnet: %w", derr))
		}
	}()
	if err := client.SetPolicy(ctx, []byte(syntheticRecordPolicy)); err != nil {
		return Fixture{}, fmt.Errorf("setting synthetic recording policy: %w", err)
	}
	src := tailnetFixtureSource{
		meta: FixtureMeta{
			// The tailnet create response carries the organization ID but
			// not its display name. Leave OrgName empty and fail closed on
			// settings/org strings rather than treating the throwaway
			// tailnet display name as the organization's identity.
			OrgID:              tn.OrgID,
			TailnetID:          tn.ID,
			TailnetDNSName:     tn.DNSName,
			TailnetDisplayName: tn.DisplayName,
			Secrets:            []string{creds.Secret, tn.OAuthClient.Secret},
		},
		client: client,
	}
	return RecordFromSource(ctx, src, committedDir, reportDir)
}
