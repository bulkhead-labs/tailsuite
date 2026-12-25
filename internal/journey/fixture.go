package journey

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Fixture schema constants. tests/journey/fixtures/prod/fixture.json holds
// the committed fixture: first a synthetic seed, now the sanitized API
// recording from a credentialed branch-run (run 51814853151; decision 0046).
const (
	FixtureSchema     = "tailsuite.journey.fixture"
	FixtureVersion    = 1
	FixtureSanitizer  = "synthetic-v1"
	FixtureSeedSource = "synthetic-seed"
	FixtureAPISource  = "tailscale-throwaway-api"
	FixtureFileName   = "fixture.json"
	FixtureCandidate  = "fixture-candidate.json"
	FixtureDiffFile   = "fixture-diff.txt"
	FixtureRelDir     = "tests/journey/fixtures/prod"
)

// Provenance says how a fixture was produced. A seed is never used to claim
// real proof; only Provenance.Recorded=true comes from a throwaway API run.
type Provenance struct {
	Recorded  bool   `json:"recorded"`
	Source    string `json:"source"`
	Sanitizer string `json:"sanitizer"`
	Note      string `json:"note,omitempty"`
}

// Fixture is the sanitized prod API fixture the journey imports once #36
// lands. All values in a committed fixture are synthetic.
type Fixture struct {
	Schema     string          `json:"schema"`
	Version    int             `json:"version"`
	Provenance Provenance      `json:"provenance"`
	Policy     string          `json:"policy"`
	Devices    []FixtureDevice `json:"devices"`
	Users      []FixtureUser   `json:"users"`
	Settings   map[string]any  `json:"settings"`
}

// FixtureDevice is one sanitized device API response.
type FixtureDevice struct {
	ID         string   `json:"id"`
	NodeID     string   `json:"nodeId"`
	Name       string   `json:"name"`
	Hostname   string   `json:"hostname"`
	Addresses  []string `json:"addresses"`
	Tags       []string `json:"tags"`
	User       string   `json:"user"`
	Authorized bool     `json:"authorized"`
	Created    string   `json:"created"`
}

// FixtureUser is one sanitized user API response.
type FixtureUser struct {
	ID          string `json:"id"`
	LoginName   string `json:"loginName"`
	DisplayName string `json:"displayName"`
	Role        string `json:"role,omitempty"`
}

// RawFixture is the un-sanitized shape a recorder collects. It is never
// marshaled to disk.
type RawFixture struct {
	OrgID              string
	OrgName            string
	TailnetID          string
	TailnetDNSName     string
	TailnetDisplayName string
	Policy             []byte
	Devices            []RawDevice
	Users              []RawUser
	Settings           map[string]any
}

// RawDevice is one device from the API before sanitization.
type RawDevice struct {
	ID         string
	NodeID     string
	Name       string
	Hostname   string
	Addresses  []string
	Tags       []string
	User       string
	Authorized bool
	Created    string
}

// RawUser is one user from the API before sanitization.
type RawUser struct {
	ID          string
	LoginName   string
	DisplayName string
	Role        string
}

// ValidateFixture checks a fixture's schema/version/provenance and that it
// carries no obvious secrets. Real-org-value checks happen in Sanitize.
func ValidateFixture(f Fixture) error {
	if f.Schema != FixtureSchema {
		return fmt.Errorf("fixture: schema %q, want %q", f.Schema, FixtureSchema)
	}
	if f.Version != FixtureVersion {
		return fmt.Errorf("fixture: version %d, want %d", f.Version, FixtureVersion)
	}
	if f.Provenance.Source == "" || f.Provenance.Sanitizer == "" {
		return errors.New("fixture: provenance needs source and sanitizer")
	}
	if f.Provenance.Recorded && f.Provenance.Source == FixtureSeedSource {
		return errors.New("fixture: provenance says recorded but source is synthetic-seed")
	}
	if strings.TrimSpace(f.Policy) == "" {
		return errors.New("fixture: policy is empty")
	}
	if f.Devices == nil {
		f.Devices = []FixtureDevice{}
	}
	if f.Users == nil {
		f.Users = []FixtureUser{}
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := rejectSecrets(string(b), nil); err != nil {
		return fmt.Errorf("fixture: %w", err)
	}
	if err := checkSyntheticEmails(string(b)); err != nil {
		return fmt.Errorf("fixture: %w", err)
	}
	return nil
}

// LoadFixture reads fixture.json from dir.
func LoadFixture(dir string) (Fixture, error) {
	path := filepath.Join(dir, FixtureFileName)
	b, err := os.ReadFile(path) //nolint:gosec // G304: path is the caller's fixture directory (repo fixture or test temp dir)
	if err != nil {
		return Fixture{}, err
	}
	var f Fixture
	if err := json.Unmarshal(b, &f); err != nil {
		return Fixture{}, fmt.Errorf("%s: %w", path, err)
	}
	if f.Devices == nil {
		f.Devices = []FixtureDevice{}
	}
	if f.Users == nil {
		f.Users = []FixtureUser{}
	}
	if f.Settings == nil {
		f.Settings = map[string]any{}
	}
	if err := ValidateFixture(f); err != nil {
		return Fixture{}, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// NormalizedJSON is the canonical one-value representation used by the
// fixture comparison. encoding/json sorts map keys, so settings normalize.
func NormalizedJSON(f Fixture) ([]byte, error) {
	if f.Devices == nil {
		f.Devices = []FixtureDevice{}
	}
	if f.Users == nil {
		f.Users = []FixtureUser{}
	}
	if f.Settings == nil {
		f.Settings = map[string]any{}
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// DiffFixtures returns a normalized line diff between two fixtures. It
// compares the sanitized canonical JSON, never raw API responses.
func DiffFixtures(a, b Fixture) (string, error) {
	aj, err := NormalizedJSON(a)
	if err != nil {
		return "", err
	}
	bj, err := NormalizedJSON(b)
	if err != nil {
		return "", err
	}
	if string(aj) == string(bj) {
		return "", nil
	}
	return lineDiff(splitLines(string(aj)), splitLines(string(bj))), nil
}

func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// lineDiff is a small LCS line diff with unified-style markers. It's for
// the sanitized candidate artifact, not for patch application.
func lineDiff(a, b []string) string {
	n, m := len(a), len(b)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && a[i] == b[j]:
			out = append(out, " "+a[i])
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] >= lcs[i+1][j]):
			out = append(out, "+"+b[j])
			j++
		default:
			out = append(out, "-"+a[i])
			i++
		}
	}
	if len(out) > 400 {
		out = append(out[:400], fmt.Sprintf("... (%d more diff lines)", len(out)-400))
	}
	return strings.Join(out, "\n") + "\n"
}
