// Package journey is the user-journey suite (issue #13, decision 0046).
//
// The framework, the pending-step stubs, the report and JUnit writers,
// the quarantine parser, and the synthetic fixture sanitizer are unit
// tested without Docker or a built binary. The real journey harness that
// drives the GoReleaser snapshot binary lives behind the `journey` build
// tag in harness_test.go.
package journey

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ReportSchema and ReportVersion name the structured report written for
// CI. They are fixed so an artifact reader can tell what it has.
const (
	ReportSchema  = "tailsuite.journey.report"
	ReportVersion = 1
)

// Step statuses reported in JSON and JUnit.
const (
	StatusPass    = "PASS"
	StatusFail    = "FAIL"
	StatusSkipped = "SKIPPED"
)

// Step kinds.
const (
	KindRequired  = "required"
	KindPending   = "pending"
	KindRecording = "recording"
)

// StepResult is one step's structured result.
type StepResult struct {
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	Status      string          `json:"status"`
	Detail      string          `json:"detail,omitempty"`
	Issue       string          `json:"issue,omitempty"`
	IssueNumber int             `json:"issueNumber,omitempty"`
	Milestone   string          `json:"milestone,omitempty"`
	Unproven    bool            `json:"unproven,omitempty"`
	Error       string          `json:"error,omitempty"`
	Evidence    json.RawMessage `json:"evidence,omitempty"`
}

// RequiredStep describes a required journey step implemented today.
type RequiredStep struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// RequiredSteps is the implemented required-step list, in execution order.
// A pending step that starts existing must be promoted here (decision 0046).
var RequiredSteps = []RequiredStep{
	{Name: "init_template", Description: "init --template startup writes policy.hujson, lab.yaml, tests/startup.yaml and tofu/"},
	{Name: "up_detach", Description: "up --detach --no-browser --no-redirect-file starts a lab with a run ID and a local UI link"},
	{Name: "test_json", Description: "test --json on the lab up passes with no FAIL and records the template's UNKNOWN/REFUSED"},
	{Name: "ui_link_serves_page", Description: "the built binary's local UI link serves the page and trades its one-time link"},
	{Name: "export_tofu_roundtrip", Description: "export tofu to a fresh project, test it, and runner.Compare agrees with the baseline"},
	{Name: "scripted_change_detected", Description: "a scripted laptop->db TCP 5432 grant makes the deny test FAIL with exit 1"},
	{Name: "wide_open_template", Description: "init --template wide-open, then test --json --strict on its own lab proves all nine declared paths open"},
	{Name: "teardown", Description: "down exits 0, removes .tailsuite/lab.json and leaves no labelled Docker resources"},
}

// PendingStep is an explicitly unproven step tied to an open issue. It is
// reported as SKIPPED, never as PASS. If its command starts existing, the
// journey fails until the step is promoted to required.
type PendingStep struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	IssueNumber   int    `json:"issueNumber"`
	RelatedIssues []int  `json:"relatedIssues,omitempty"`
	Issue         string `json:"issue"`
	Milestone     string `json:"milestone"`
	Command       string `json:"command"`
}

func issueURL(n int) string {
	return fmt.Sprintf("https://github.com/bulkhead-labs/tailsuite/issues/%d", n)
}

// PendingSteps is the explicit stub registry. The issue URLs and milestone
// names are part of the report: an unproven step is never silently PASS.
var PendingSteps = []PendingStep{
	{
		Name:        "import",
		Description: "import a recorded prod tailnet into a project",
		IssueNumber: 36,
		Issue:       issueURL(36),
		Milestone:   "M5",
		Command:     "import",
	},
	{
		Name:          "tofu_plan_zero_changes",
		Description:   "tofu plan shows zero changes after import",
		IssueNumber:   36,
		RelatedIssues: []int{20},
		Issue:         issueURL(36),
		Milestone:     "M5",
		Command:       "import",
	},
	{
		Name:        "blast_radius_diff",
		Description: "show the blast-radius diff for the scripted change",
		IssueNumber: 140,
		Issue:       issueURL(140),
		Milestone:   "M2",
		Command:     "diff",
	},
	{
		Name:        "deploy_second_headscale",
		Description: "deploy the change to a second headscale",
		IssueNumber: 34,
		Issue:       issueURL(34),
		Milestone:   "M6",
		Command:     "deploy",
	},
	{
		Name:          "reimport",
		Description:   "re-import after deploy and confirm zero changes",
		IssueNumber:   36,
		RelatedIssues: []int{34},
		Issue:         issueURL(36),
		Milestone:     "M5",
		Command:       "import",
	},
}

// KnownStepNames returns every required and pending step name, for the
// quarantine linter.
func KnownStepNames() []string {
	out := make([]string, 0, len(RequiredSteps)+len(PendingSteps))
	for _, s := range RequiredSteps {
		out = append(out, s.Name)
	}
	for _, s := range PendingSteps {
		out = append(out, s.Name)
	}
	return out
}

// RequiredStepNames returns the required step names only.
func RequiredStepNames() []string {
	out := make([]string, len(RequiredSteps))
	for i, s := range RequiredSteps {
		out[i] = s.Name
	}
	return out
}

// Summary counts the report's steps.
type Summary struct {
	Implemented   int `json:"implemented"`
	Passed        int `json:"passed"`
	Failed        int `json:"failed"`
	Quarantined   int `json:"quarantined"`
	Pending       int `json:"pending"`
	PendingListed int `json:"pendingListed"`
}

// Report is the structured user-journey result.
type Report struct {
	Schema      string       `json:"schema"`
	Version     int          `json:"version"`
	Engine      string       `json:"engine"`
	Steps       []StepResult `json:"steps"`
	Summary     Summary      `json:"summary"`
	SummaryLine string       `json:"summaryLine"`
	OK          bool         `json:"ok"`
	Error       string       `json:"error,omitempty"`
}

// StepFunc runs one required step. detail and evidence are recorded when
// it succeeds or fails.
type StepFunc func(ctx context.Context) (detail string, evidence json.RawMessage, err error)

// RequiredRun is a required step's metadata and implementation.
type RequiredRun struct {
	Name string
	Run  StepFunc
}

// ProbeFunc checks whether a pending command has started existing. It
// returns implemented=true with a short reason when the binary recognises
// the command, implemented=false when it is still an unknown command, and
// err only when the probe itself couldn't run.
type ProbeFunc func(ctx context.Context, command string) (implemented bool, detail string, err error)

// ExecuteOptions configures one journey run.
type ExecuteOptions struct {
	Engine     string
	Steps      []RequiredRun
	Quarantine *Quarantine
	Probe      ProbeFunc
}

// Execute runs the required steps in registry order, then reports every
// pending stub or fails one whose command appears implemented, and builds
// the structured report. It never upgrades a pending or quarantined step
// to PASS.
func Execute(ctx context.Context, opts ExecuteOptions) Report {
	steps := make(map[string]StepFunc, len(opts.Steps))
	for _, s := range opts.Steps {
		steps[s.Name] = s.Run
	}
	var q *Quarantine
	if opts.Quarantine != nil {
		q = opts.Quarantine
	}

	rep := Report{Schema: ReportSchema, Version: ReportVersion, Engine: opts.Engine}
	for _, meta := range RequiredSteps {
		res := StepResult{Name: meta.Name, Kind: KindRequired}
		if entry, ok := q.Entry(meta.Name); ok {
			res.Status = StatusSkipped
			res.Issue = entry.Issue
			res.IssueNumber = issueNumber(entry.Issue)
			res.Detail = fmt.Sprintf("quarantined: %s (added %s)", entry.Issue, entry.Added)
			rep.Steps = append(rep.Steps, res)
			continue
		}
		run, ok := steps[meta.Name]
		if !ok || run == nil {
			res.Status = StatusFail
			res.Error = "required step is not implemented by the harness"
			rep.Steps = append(rep.Steps, res)
			continue
		}
		if err := ctx.Err(); err != nil {
			res.Status = StatusFail
			res.Error = "not run: " + err.Error()
			rep.Steps = append(rep.Steps, res)
			continue
		}
		detail, evidence, err := runStep(ctx, run)
		res.Detail = detail
		res.Evidence = evidence
		if err != nil {
			res.Status = StatusFail
			res.Error = err.Error()
		} else {
			res.Status = StatusPass
		}
		rep.Steps = append(rep.Steps, res)
	}

	// Pending steps are always reported explicitly from the registry.
	probed := map[string]probeResult{}
	for _, p := range PendingSteps {
		res := StepResult{
			Name:        p.Name,
			Kind:        KindPending,
			Issue:       p.Issue,
			IssueNumber: p.IssueNumber,
			Milestone:   p.Milestone,
			Unproven:    true,
		}
		if opts.Probe == nil {
			res.Status = StatusFail
			res.Unproven = false
			res.Error = "no pending-command probe was provided"
			rep.Steps = append(rep.Steps, res)
			continue
		}
		pr, ok := probed[p.Command]
		if !ok {
			impl, detail, err := opts.Probe(ctx, p.Command)
			pr = probeResult{implemented: impl, detail: detail, err: err}
			probed[p.Command] = pr
		}
		switch {
		case pr.err != nil:
			res.Status = StatusFail
			res.Unproven = false
			res.Error = fmt.Sprintf("probing pending command %q: %v", p.Command, pr.err)
		case pr.implemented:
			res.Status = StatusFail
			res.Unproven = false
			res.Error = fmt.Sprintf("pending step %s appears implemented: tailsuite %s %s; promote it to required in internal/journey", p.Name, p.Command, pr.detail)
		default:
			res.Status = StatusSkipped
			res.Detail = fmt.Sprintf("unproven: pending #%d (%s): %s", p.IssueNumber, p.Milestone, p.Description)
		}
		rep.Steps = append(rep.Steps, res)
	}

	rep.finish()
	return rep
}

type probeResult struct {
	implemented bool
	detail      string
	err         error
}

func runStep(ctx context.Context, run StepFunc) (detail string, evidence json.RawMessage, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return run(ctx)
}

func (r *Report) finish() {
	sum := Summary{Implemented: len(RequiredSteps), Pending: len(PendingSteps)}
	for _, s := range r.Steps {
		switch s.Kind {
		case KindRequired:
			switch {
			case s.Status == StatusPass:
				sum.Passed++
			case s.Status == StatusSkipped && s.Issue != "":
				sum.Quarantined++
			case s.Status == StatusFail:
				sum.Failed++
			}
		case KindPending:
			if s.Status == StatusSkipped && s.Unproven {
				sum.PendingListed++
			} else if s.Status == StatusFail {
				sum.Failed++
			}
		default:
			if s.Status == StatusFail {
				sum.Failed++
			}
		}
	}
	r.Summary = sum
	line := fmt.Sprintf("implemented %d/%d PASS; pending %d SKIPPED (not proven)", sum.Passed, sum.Implemented, sum.PendingListed)
	if sum.PendingListed != sum.Pending {
		line = fmt.Sprintf("implemented %d/%d PASS; pending %d/%d SKIPPED (not proven)", sum.Passed, sum.Implemented, sum.PendingListed, sum.Pending)
	}
	if sum.Quarantined > 0 {
		line += fmt.Sprintf("; %d quarantined SKIPPED (issue recorded)", sum.Quarantined)
	}
	r.SummaryLine = line
	r.OK = sum.Failed == 0 && sum.PendingListed == sum.Pending && sum.Passed+sum.Quarantined == sum.Implemented
	if !r.OK && r.Error == "" {
		var errs []string
		for _, s := range r.Steps {
			if s.Status == StatusFail {
				if s.Error != "" {
					errs = append(errs, s.Name+": "+s.Error)
				} else {
					errs = append(errs, s.Name+": failed")
				}
			}
		}
		if len(errs) > 0 {
			r.Error = strings.Join(errs, "; ")
		} else {
			r.Error = "journey did not pass"
		}
	}
}

// AddRecordingResult records a post-journey recording check (only when
// --record-fixtures is used). It does not change the required/pending
// counts, but a failure makes the report not OK.
func (r *Report) AddRecordingResult(status, detail string, err error) {
	res := StepResult{Name: "record_fixtures", Kind: KindRecording, Status: status, Detail: detail}
	if err != nil {
		res.Status = StatusFail
		res.Error = err.Error()
		if r.Error == "" {
			r.Error = "record_fixtures: " + err.Error()
		} else {
			r.Error += "; record_fixtures: " + err.Error()
		}
		r.OK = false
	}
	r.Steps = append(r.Steps, res)
}

// WriteArtifacts writes report.json, junit.xml and summary.txt into dir.
// Only structured results and the summary are written; no raw logs.
func WriteArtifacts(dir string, rep Report) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.WriteFile(filepath.Join(dir, "report.json"), b, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "summary.txt"), []byte(rep.SummaryLine+"\n"), 0o600); err != nil {
		return err
	}
	var jb strings.Builder
	if err := WriteJUnit(&jb, rep); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "junit.xml"), []byte(jb.String()), 0o600)
}

// WriteJUnit writes the journey report as JUnit XML. A failed step is a
// <failure>; pending and quarantined steps are <skipped> with their issue
// or "unproven", never dropped.
func WriteJUnit(w io.Writer, rep Report) error {
	suite := junitSuite{Name: "tailsuite user journey", Tests: len(rep.Steps)}
	for _, s := range rep.Steps {
		c := junitCase{Name: s.Name, Classname: "tailsuite.journey." + s.Kind}
		msg := s.Detail
		if s.Error != "" {
			if msg != "" {
				msg += ": "
			}
			msg += s.Error
		}
		if msg == "" {
			msg = s.Status
		}
		switch s.Status {
		case StatusFail:
			c.Failure = &junitMessage{Message: msg}
			suite.Failures++
		case StatusSkipped:
			c.Skipped = &junitMessage{Message: msg}
			suite.Skipped++
		}
		suite.Cases = append(suite.Cases, c)
	}
	suite.Properties = []junitProperty{
		{Name: "summary", Value: rep.SummaryLine},
		{Name: "engine", Value: rep.Engine},
	}
	root := junitSuites{Suites: []junitSuite{suite}}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(root); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

type junitSuites struct {
	XMLName xml.Name     `xml:"testsuites"`
	Suites  []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name       string          `xml:"name,attr"`
	Tests      int             `xml:"tests,attr"`
	Failures   int             `xml:"failures,attr"`
	Skipped    int             `xml:"skipped,attr"`
	Properties []junitProperty `xml:"properties>property,omitempty"`
	Cases      []junitCase     `xml:"testcase"`
}

type junitProperty struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	Failure   *junitMessage `xml:"failure,omitempty"`
	Skipped   *junitMessage `xml:"skipped,omitempty"`
}

type junitMessage struct {
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

// ErrReportFailed is returned by callers when a report is not OK.
var ErrReportFailed = errors.New("journey failed")

// IssueNumber extracts the issue number from a validated quarantine or
// pending issue URL, or 0 if it has none.
func issueNumber(issueURL string) int {
	const prefix = "https://github.com/bulkhead-labs/tailsuite/issues/"
	n := 0
	if !strings.HasPrefix(issueURL, prefix) {
		return 0
	}
	for _, r := range issueURL[len(prefix):] {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}
