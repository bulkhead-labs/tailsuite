package cleanup

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type fakeCleanupAPI struct {
	lists    [][]Tailnet
	listErr  error
	deletes  []string
	deleteFn func(id string) error
	now      int
}

func (f *fakeCleanupAPI) ListTailnets(context.Context) ([]Tailnet, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	if f.now >= len(f.lists) {
		return f.lists[len(f.lists)-1], nil
	}
	out := f.lists[f.now]
	f.now++
	return out, nil
}

func (f *fakeCleanupAPI) DeleteTailnet(_ context.Context, id string) error {
	f.deletes = append(f.deletes, id)
	if f.deleteFn != nil {
		return f.deleteFn(id)
	}
	return nil
}

type notFoundErr struct{}

func (notFoundErr) Error() string   { return "404" }
func (notFoundErr) StatusCode() int { return 404 }

func TestEligibleNameIsStrict(t *testing.T) {
	for name, want := range map[string]bool{
		"tailsuite-0123abcd":  true,
		"tailsuite-ffffffff":  true,
		"tailsuite-0123ABCd":  false, // upper-case hex
		"tailsuite-0123abc":   false, // 7 digits
		"tailsuite-0123abcde": false, // 9 digits
		"tailsuite-0123abcd-": false,
		"Tailsuite-0123abcd":  false,
		"company-0123abcd":    false,
		"tailsuite-0123abcd ": false,
		"":                    false,
	} {
		if got := EligibleName(name); got != want {
			t.Errorf("EligibleName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestCleanerFiltersAgePrefixAndOriginal(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	old := now.Add(-6*time.Hour - time.Second)
	young := now.Add(-5 * time.Hour)
	orig := Tailnet{ID: "T-orig", DisplayName: "company.example", CreatedAt: now.Add(-1000 * time.Hour)}
	origNamedLikeOurs := Tailnet{ID: "T-orig2", DisplayName: "tailsuite-deadbeef", CreatedAt: now.Add(-1000 * time.Hour)}
	candidates := []Tailnet{
		orig,
		origNamedLikeOurs,
		{ID: "T-old", DisplayName: "tailsuite-0123abcd", CreatedAt: old},
		{ID: "T-young", DisplayName: "tailsuite-11112222", CreatedAt: young},
		{ID: "T-bad", DisplayName: "tailsuite-nothex!", CreatedAt: old},
		{ID: "T-zero", DisplayName: "tailsuite-33334444", CreatedAt: time.Time{}},
	}
	api := &fakeCleanupAPI{lists: [][]Tailnet{candidates}}
	c := &Cleaner{API: api, Now: func() time.Time { return now }, MaxRunAge: 6 * time.Hour,
		ProtectedIDs: map[string]bool{"T-orig2": true}, ProtectedNames: map[string]bool{"company.example": true}}
	res, err := c.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Candidates != 1 || res.Deleted != 1 || res.Failed != 0 {
		t.Errorf("result = %+v", res)
	}
	if len(api.deletes) != 1 || api.deletes[0] != "T-old" {
		t.Errorf("deletes = %v, want only T-old (never the original)", api.deletes)
	}
}

func TestCleanerReListsBeforeEachDeleteAndToleratesLag(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	old := now.Add(-8 * time.Hour)
	a := Tailnet{ID: "T-a", DisplayName: "tailsuite-aaaaaaaa", CreatedAt: old}
	b := Tailnet{ID: "T-b", DisplayName: "tailsuite-bbbbbbbb", CreatedAt: old}
	c := Tailnet{ID: "T-c", DisplayName: "tailsuite-cccccccc", CreatedAt: old}
	// Initial list has all three. Re-list before T-a: the API's lagging
	// list no longer has T-a. Before T-b: T-b changed created time.
	// Before T-c: still present and unchanged.
	lists := [][]Tailnet{
		{a, b, c},
		{b, c}, // T-a absent: skip
		{{ID: "T-b", DisplayName: b.DisplayName, CreatedAt: old.Add(time.Minute)}, c}, // changed: skip
		{c},
	}
	api := &fakeCleanupAPI{lists: lists}
	res, err := (&Cleaner{API: api, Now: func() time.Time { return now }}).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(api.deletes) != 1 || api.deletes[0] != "T-c" {
		t.Errorf("deletes = %v, want only T-c", api.deletes)
	}
	if res.Candidates != 3 || res.Deleted != 1 || res.Skipped != 2 || res.Failed != 0 {
		t.Errorf("result = %+v", res)
	}
	if api.now != 4 {
		t.Errorf("ListTailnets calls = %d, want initial + one re-list per candidate (4)", api.now)
	}
}

func TestCleanerContinuesOnErrorsAndTreats404AsGone(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	old := now.Add(-7 * time.Hour)
	a := Tailnet{ID: "T-a", DisplayName: "tailsuite-aaaaaaaa", CreatedAt: old}
	b := Tailnet{ID: "T-b", DisplayName: "tailsuite-bbbbbbbb", CreatedAt: old}
	c := Tailnet{ID: "T-c", DisplayName: "tailsuite-cccccccc", CreatedAt: old}
	api := &fakeCleanupAPI{lists: [][]Tailnet{{a, b, c}}, deleteFn: func(id string) error {
		switch id {
		case "T-a":
			return fmt.Errorf("boom")
		case "T-b":
			return notFoundErr{}
		default:
			return nil
		}
	}}
	var logs []string
	cleaner := &Cleaner{API: api, Now: func() time.Time { return now }, Logf: func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}}
	res, err := cleaner.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Failed != 1 || res.AlreadyGone != 1 || res.Deleted != 1 || len(res.Errors) != 1 {
		t.Errorf("result = %+v", res)
	}
	if len(api.deletes) != 3 {
		t.Errorf("deletes = %v, want it to continue past T-a's error", api.deletes)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "T-a") || !strings.Contains(joined, "T-c") {
		t.Errorf("logs lack IDs: %q", joined)
	}
}

func TestCleanerInitialListError(t *testing.T) {
	api := &fakeCleanupAPI{listErr: errors.New("network down")}
	if _, err := (&Cleaner{API: api}).Run(context.Background()); err == nil {
		t.Error("initial list error was swallowed")
	}
}
