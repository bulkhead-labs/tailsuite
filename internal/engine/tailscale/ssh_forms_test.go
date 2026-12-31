package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/engine/sshforms"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// What TestSSHForms asks Tailscale's API, and how, without the tailscale tag so that
// every pull request tests it. It's asked in a run that takes an approval, so one
// answer must never hide another.
//
// The API holds saves back: it answers five at once, and then one every 5 s, whether it
// saves or refuses. In the run of 2026-12-31 nearly all of those answers kept to one 5 s
// grid, while the test waited 0.25 s at most between two. A second burst, of four, came
// a minute in. It holds no checks back
// (/acl/validate): the same run made 77 in 3 s. So the rules that no copy holds are only
// checked, and the engine's copies, which a run has to save, are saved together.

const (
	formsBound = 5 * time.Minute // the most that TestSSHForms may take
	// checksBound is what the checks may take of it. There are some 220 at the most, when
	// every question needs its control, and those take a minute. The rest is enough for 45
	// saves.
	checksBound = 90 * time.Second
	// asksApart is the least time between two requests. Tailscale gives no limit for
	// its API's (its API's reference, read 2026-12-30).
	asksApart = 250 * time.Millisecond
)

// answer is what the API made of a policy.
type answer struct {
	// took says how it took it, when it did.
	took string
	// refused is its reason for a refusal.
	refused string
	// none is why there's no answer, when there isn't one.
	none string
}

func (a answer) String() string {
	switch {
	case a.took != "":
		return a.took
	case a.none != "":
		return "no answer: " + a.none
	}
	return "refused: " + a.refused
}

// kind is the answer without its reason.
func (a answer) kind() string {
	kind, _, _ := strings.Cut(a.String(), ":")
	return kind
}

// asker asks about policies one after another, each once if it's answered.
type asker struct {
	// request is nil when the API takes the policy, and an APIError when it refuses it.
	request func(ctx context.Context, pol []byte) error
	took    string
	answers map[string]answer
	asked   int
	last    time.Time
}

// newSaver asks by saving a policy, which is what a run does.
func newSaver(client *TailnetAPI) *asker {
	return &asker{request: client.SetPolicy, took: "saved", answers: map[string]answer{}}
}

// newChecker asks by /acl/validate, which saves nothing. headscale's authors took the
// words of Tailscale's refusals of ssh rules from there (its commit e93046aa,
// 2026-11-05). judges holds it to that.
func newChecker(client *TailnetAPI) *asker {
	check := func(ctx context.Context, pol []byte) error {
		v, err := client.ValidatePolicy(ctx, pol)
		switch {
		case err != nil || v.Valid:
			return err
		case strings.HasPrefix(v.Message, "unrecognized response"):
			return errors.New("a response that can't be read")
		}
		return &APIError{Status: v.Status, Message: v.Message}
	}
	return &asker{request: check, took: "taken by /acl/validate", answers: map[string]answer{}}
}

// ask asks about a policy. It tries again only when the API says that it's asked too
// often. A policy that gets no answer for another reason can be asked about after the
// others, so that it doesn't use up their time.
func (a *asker) ask(ctx context.Context, pol []byte) answer {
	if got, ok := a.answers[string(pol)]; ok {
		return got
	}
	for wait := 5 * time.Second; ; wait *= 2 {
		if !sleep(ctx, time.Until(a.last.Add(asksApart))) {
			return answer{none: "no time was left to ask"}
		}
		a.last = time.Now()
		a.asked++
		actx, cancel := context.WithTimeout(ctx, attemptBound)
		err := a.request(actx, pol)
		cancel()
		var ae *APIError
		switch {
		case err == nil:
			a.answers[string(pol)] = answer{took: a.took}
		case errors.As(err, &ae) && ae.Status == http.StatusTooManyRequests && wait <= 40*time.Second && sleep(ctx, wait):
			continue
		case ae != nil && slices.Contains([]int{http.StatusOK, http.StatusBadRequest, http.StatusUnprocessableEntity}, ae.Status):
			a.answers[string(pol)] = answer{refused: said(ae)}
		default: // nothing about the policy
			return answer{none: said(err)}
		}
		return a.answers[string(pol)]
	}
}

// sleep says whether the context outlived the wait.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(max(d, 0)):
		return ctx.Err() == nil
	}
}

// askSSHForms asks about each question, and about each of the engine's copies that has a
// rule the API hasn't saved for tailsuite yet, and logs every answer. What got no answer
// is asked about once more, after the rest. It returns what's wrong: each copy that the
// API refuses or says nothing about. A question is about a rule that no copy holds, so
// whatever its answer, nothing is wrong.
func askSSHForms(ctx context.Context, t *testing.T, client *TailnetAPI, saved map[string]bool, logf func(format string, args ...any)) (problems []string) {
	t.Helper()
	base := plainCopy(t)
	count := map[string]int{}
	saver, checker := newSaver(client), newChecker(client)

	cctx, cancel := context.WithTimeout(ctx, checksBound)
	defer cancel()
	qs := questions()
	if why := checker.judges(cctx, t, base); why != "" {
		logf("/acl/validate can't be asked about ssh rules: %s. So %d questions have no answer", why, len(qs))
		count["questions no answer"], qs = len(qs), nil
	} else {
		logf("/acl/validate judges ssh rules as the API did when it was asked to save them")
	}
	somebody := standIns[0]
	if len(qs) > 0 {
		var line string
		somebody, line = checker.somebody(cctx, t, base)
		logf("%s", line)
	}
	for _, last := range []bool{false, true} {
		var again []question
		for _, q := range qs {
			got, line := checker.about(cctx, t, base, q, somebody)
			if got.none != "" && !last {
				again = append(again, q)
				continue
			}
			count["questions "+got.kind()]++
			logf("%s", line)
		}
		qs = again
	}
	for _, name := range slices.Sorted(maps.Keys(notAsked)) {
		logf("%s: not asked, since %s", name, notAsked[name])
	}

	// The API can change its mind, as it did of what headscale's authors had recorded. So
	// it checks the rules that it has saved before, all at once.
	open, before := copies(t, saved)
	if got := checker.ask(ctx, together(t, base, before)); got.refused != "" {
		logf("the API has saved every rule in %d copies before, and now /acl/validate says %s. So it's asked to save them again", len(before), got)
		open = append(open, before...)
	} else {
		logf("%d copies aren't asked about, since the API has saved every rule in them before. Now all of these rules are %s", len(before), got)
	}
	for _, last := range []bool{false, true} {
		var again []copied
		saver.settle(ctx, t, base, open, last, func(c copied, got answer, line string) {
			line += "; its rules: " + strings.Join(c.rules, ", ")
			switch {
			case got.none != "" && !last:
				logf("%s: %s. It's asked about once more, after the rest", c.name, line)
				again = append(again, c)
				return
			case got.none != "":
				problems = append(problems, "no answer about "+c.name+": "+line)
			case got.refused != "":
				problems = append(problems, "the API refuses "+c.name+": "+line)
			}
			count["copies "+got.kind()]++
			logf("%s: %s", c.name, line)
		})
		open = again
	}
	logf("%d saves and %d checks gave these answers: %v", saver.asked, checker.asked, count)
	return problems
}

// copied is what a copy asks of the API: its own ssh rules, and the tags that they name.
type copied struct {
	name  string
	rules []string
	tags  []string
}

// copies are the engine's copies with a rule that the API isn't known to have saved, a
// marker's included, and those with none. The markers are the same in every copy, so they
// stand by themselves.
func copies(t *testing.T, saved map[string]bool) (open, before []copied) {
	t.Helper()
	add := func(name string, pol []byte, rules [][]byte) {
		f, err := policy.Parse(pol)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c, isNew := copied{name: name, tags: slices.Sorted(maps.Keys(f.Policy.TagOwners))}, false
		for _, r := range rules {
			c.rules, isNew = append(c.rules, string(r)), isNew || !saved[string(r)]
		}
		if isNew {
			open = append(open, c)
		} else {
			before = append(before, c)
		}
	}
	all := sshCopies(t)
	// A copy's markers come after its own rules.
	add("the SSH markers", all[0].policy, sshRules(t, all[0].policy)[len(all[0].rules):])
	for _, c := range all {
		add("the copy for "+c.name, c.policy, c.rules)
	}
	return open, before
}

// settle asks about all of these copies' rules in one policy, since the API holds saves
// back. If it refuses that policy, each half is asked about by itself, down to the copies
// it refuses, so that a refusal never stands for the others. When this is the last time
// that they're asked about, no answer is taken apart like that too.
func (a *asker) settle(ctx context.Context, t *testing.T, base []byte, group []copied, last bool, report func(c copied, got answer, line string)) {
	t.Helper()
	if len(group) == 0 {
		return
	}
	got := a.ask(ctx, together(t, base, group))
	if len(group) > 1 && (got.refused != "" || got.none != "" && last) {
		half := (len(group) + 1) / 2
		a.settle(ctx, t, base, group[:half], last, report)
		a.settle(ctx, t, base, group[half:], last, report)
		return
	}
	for _, c := range group {
		line := got.String()
		if others := len(group) - 1; got.took != "" && others > 0 {
			line += fmt.Sprintf(" in one policy with the rules of %d others", others)
		}
		if got.refused != "" {
			// With each name that its rule lists alone too, to say which one it's about.
			line += "; with no ssh rule: " + a.ask(ctx, base).String()
			for _, one := range c.alone(t) {
				line += "; with " + one.name + ": " + a.ask(ctx, together(t, base, []copied{one})).String()
			}
		}
		report(c, got, line)
	}
}

// together is the base with the ssh rules of some copies, and with their tags.
func together(t *testing.T, base []byte, group []copied) []byte {
	t.Helper()
	f, err := policy.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	var ops []engine.PatchOp
	var rules []string
	made := map[string]bool{}
	for _, c := range group {
		for _, r := range c.rules {
			if !slices.Contains(rules, r) {
				rules = append(rules, r)
			}
		}
		for _, tag := range c.tags {
			if _, has := f.Policy.TagOwners[tag]; !has && !made[tag] {
				ops = append(ops, engine.PatchOp{Op: "add", Path: "/tagOwners/" + tag, Value: json.RawMessage("[]")})
				made[tag] = true
			}
		}
	}
	pol, err := engine.ApplyPatch(base, append(ops, engine.PatchOp{Op: "add", Path: "/ssh", Value: json.RawMessage("[" + strings.Join(rules, ", ") + "]")}))
	if err != nil {
		t.Fatal(err)
	}
	return pol
}

// alone are, for a copy with one ssh rule of its own, copies in which the rule has only
// one of the names that it lists.
func (c copied) alone(t *testing.T) (out []copied) {
	t.Helper()
	if len(c.rules) != 1 {
		return nil
	}
	var r policy.SSHRule
	if err := json.Unmarshal([]byte(c.rules[0]), &r); err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	for _, f := range []struct {
		name string
		list []string
	}{{"src", r.Src}, {"dst", r.Dst}, {"users", r.Users}, {"acceptEnv", r.AcceptEnv}} {
		if len(f.list) < 2 {
			continue
		}
		for _, v := range f.list {
			one, err := json.Marshal([]string{v})
			if err != nil {
				t.Fatal(err)
			}
			rule, err := engine.ApplyPatch([]byte(c.rules[0]), []engine.PatchOp{{Op: "replace", Path: "/" + f.name, Value: one}})
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			out = append(out, copied{name: fmt.Sprintf("only %q in %s", v, f.name), rules: []string{string(rule)}, tags: c.tags})
		}
	}
	return out
}

// judges says why /acl/validate's answers tell nothing of ssh rules, or "": it has to
// take a plain rule, and to refuse each rule that the API refused to save when tailsuite
// asked it. Otherwise it may take a rule without looking at it.
func (a *asker) judges(ctx context.Context, t *testing.T, base []byte) string {
	t.Helper()
	plain := asTag(nearest("SOMEBODY"), "SOMEBODY")
	if got := a.ask(ctx, withRules(t, base, plain, plain)); got.took == "" {
		return "of " + plain + ", which the API saves, it says " + got.String()
	}
	for _, f := range sshforms.Forms() {
		if !f.Rejected || !f.Asked {
			continue
		}
		rule := asTag(f.Rule, "alice@example.com")
		if got := a.ask(ctx, withRules(t, base, rule, rule)); got.refused == "" {
			return "of " + rule + ", which the API refuses to save, it says " + got.String()
		}
	}
	return ""
}

// asTag is a rule with the tag that stands for alice in place of a name, as in the
// engine's copy.
func asTag(rule, name string) string {
	return strings.ReplaceAll(rule, name, TagForUser("alice@example.com"))
}

// question is an ssh rule that no copy holds, for the API to judge as it's written
// here. SOMEBODY is a source that stands for a user.
type question struct {
	name, rules string
	// recorded is what headscale's recordings say of it, or "".
	recorded string
}

// about asks a question. A refusal is about its rules only if the API takes the
// nearest rule that it's known to save, in the same policy.
func (a *asker) about(ctx context.Context, t *testing.T, base []byte, q question, somebody string) (answer, string) {
	t.Helper()
	as := func(rules string) string { return strings.ReplaceAll(rules, "SOMEBODY", somebody) }
	rules := as(q.rules)
	got := a.ask(ctx, withRules(t, base, rules, rules))
	line := got.String()
	if got.refused != "" {
		plain := as(nearest(q.rules))
		switch control := a.ask(ctx, withRules(t, base, rules, plain)); {
		case control.took != "":
			if why := unlessFor[q.name]; why != "" {
				line += ". Or that's because " + why
			}
		case control.none != "":
			line += ". That may not be about the rule: its control, " + plain + ", got no answer: " + control.none
		default:
			line = "no answer: the API refuses it (" + got.refused + "), and in the same policy " + plain + " too: " + control.refused
			got = answer{none: "its control is refused"}
		}
	}
	if q.recorded != "" {
		line += "; headscale's recordings have it " + q.recorded
	}
	return got, q.name + ": " + line + "; asked: " + rules
}

// nearest is the rule that a question's control has: from the same source where
// that stands for a user, like it in what the docs tie to a user, and otherwise plain.
// The API is known to save each (0065).
func nearest(rules string) string {
	action, dst := "accept", "tag:prod"
	switch {
	case !strings.Contains(rules, "SOMEBODY"):
		return `{"action": "accept", "src": ["tag:prod"], "dst": ["tag:db"], "users": ["root"]}`
	case strings.Contains(rules, `"check"`):
		action = "check"
	case strings.Contains(rules, "autogroup:self"):
		dst = "autogroup:self"
	}
	return `{"action": "` + action + `", "src": ["SOMEBODY"], "dst": ["` + dst + `"], "users": ["root"]}`
}

// standIns can stand for a user, who can't be named in a tailnet without users. The
// API is known to save the first as a source, with a check too, and the second when
// the group is empty. The third is what the engine's copy has.
var standIns = []string{"autogroup:member", "group:eng", TagForUser("alice@example.com")}

// somebody is the first stand-in that the API takes as a source.
func (a *asker) somebody(ctx context.Context, t *testing.T, base []byte) (who, line string) {
	t.Helper()
	line = "stands for a user:"
	for _, who := range standIns {
		rule := strings.ReplaceAll(nearest("SOMEBODY"), "SOMEBODY", who)
		got := a.ask(ctx, withRules(t, base, rule, rule))
		line += " " + who + " is " + got.String() + "."
		if got.took != "" {
			return who, line
		}
	}
	return standIns[0], line
}

// notAsked are the forms without an answer of tailsuite's own that a tailnet without
// users, and so without a domain, can't answer.
var notAsked = map[string]string{
	"another user as a destination":        "the tailnet has no users, and two tags would be another question",
	"one of two users as a destination":    "the tailnet has no users, and two tags would be another question",
	"a login tied to the source's":         "the tailnet doesn't have the domain that it names",
	"a localpart of one user":              "the tailnet doesn't have the domain that it names",
	"a login tied to a domain in capitals": "the tailnet doesn't have the domain that it names",
}

// unlessFor is what else a refusal could be for.
var unlessFor = map[string]string{
	"a group in an identity provider":   "the tailnet has no identity provider",
	"a name with a prefix nobody knows": "the tailnet has no Service with that name",
	"a Service as a destination":        "the tailnet has no Service with that name",
}

// questions are the forms that tailsuite has no answer of its own about, as they're
// written: those that nobody is known to have asked, and those in headscale's
// recordings. A copy can hold one without what makes it that form, such as its posture,
// and a form that it holds as it's written is no question.
func questions() []question {
	var out []question
	for _, f := range sshforms.Forms() {
		if f.Asked || notAsked[f.Name] != "" || f.Saved && !f.Refused() && f.Tailscale == "" {
			continue
		}
		q := question{name: f.Name, rules: strings.ReplaceAll(f.Rule, "alice@example.com", "SOMEBODY")}
		switch {
		case f.Saved:
			q.recorded = "saved"
		case f.Rejected:
			q.recorded = "refused"
		}
		out = append(out, q)
	}
	return out
}

// plainCopy is the engine's copy of the forms' policy, with no ssh rule.
func plainCopy(t *testing.T) []byte {
	t.Helper()
	low, err := sshCopy(string(sshforms.Policy()))
	if err != nil {
		t.Fatal(err)
	}
	return low.Policy
}

// definitions are what a policy says of the names that the questions use. The engine's
// copy defines none of them. An empty group is enough, and it's all that a tailnet
// without users can have: the API is known to save one.
var definitions = []struct{ section, name, value string }{
	{"groups", "group:eng", `[]`},
	{"groups", "group:22", `[]`},
	{"ipsets", "ipset:office", `["add 192.0.2.0/24"]`},
	{"ipsets", "ipset:22", `["add 192.0.2.0/24"]`},
	{"postures", "posture:mac", `["node:os == 'macos'"]`},
	{"tagOwners", "tag:22", `[]`},
}

// withRules is the base with some ssh rules, and with a definition for each name in
// names, which are rules too.
func withRules(t *testing.T, base []byte, names, rules string) []byte {
	t.Helper()
	f, err := policy.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	var ops []engine.PatchOp
	made := map[string]bool{}
	for _, d := range definitions {
		// With a space after it or a port, it's still the name to define.
		if !strings.Contains(names, `"`+d.name+`"`) && !strings.Contains(names, `"`+d.name+` "`) && !strings.Contains(names, `"`+d.name+`:`) {
			continue
		}
		if _, has := f.FilePointer("/" + d.section); !has && !made[d.section] {
			ops = append(ops, engine.PatchOp{Op: "add", Path: "/" + d.section, Value: json.RawMessage("{}")})
			made[d.section] = true
		}
		ops = append(ops, engine.PatchOp{Op: "add", Path: "/" + d.section + "/" + d.name, Value: json.RawMessage(d.value)})
	}
	pol, err := engine.ApplyPatch(base, append(ops, engine.PatchOp{Op: "add", Path: "/ssh", Value: json.RawMessage("[" + rules + "]")}))
	if err != nil {
		t.Fatalf("%s: %v", rules, err)
	}
	return pol
}

// asked is a run of askSSHForms against a scripted API.
type asked struct {
	lines, problems []string
	saves, checks   int
	took            time.Duration
}

// line is what the log says of a copy or a question.
func (a asked) line(t *testing.T, name string) string {
	t.Helper()
	for _, l := range a.lines {
		if line, ok := strings.CutPrefix(l, name+": "); ok && !strings.Contains(l, "once more") {
			return line
		}
	}
	t.Fatalf("no line for %s", name)
	return ""
}

// asking runs askSSHForms with an API that answers as decide says, at the pace that
// Tailscale's kept on 2026-12-31: five saves at once and then one every 5 s, and each
// check at once.
func asking(t *testing.T, saved map[string]bool, decide func(save bool, p policy.Policy, raw string) string) (out asked) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), formsBound)
		defer cancel()
		var turn time.Time // the last save's
		client := serving(t, func(path string, raw []byte) string {
			save := !strings.HasSuffix(path, "/validate")
			if save {
				out.saves++
				if idle := time.Now().Add(-25 * time.Second); turn.Before(idle) {
					turn = idle
				}
				turn = turn.Add(5 * time.Second)
				time.Sleep(time.Until(turn))
			} else {
				out.checks++
			}
			time.Sleep(50 * time.Millisecond)
			f, err := policy.Parse(raw)
			if err != nil {
				t.Errorf("a policy that can't be read: %v", err)
				return "500 "
			}
			return decide(save, f.Policy, string(raw))
		})
		began := time.Now()
		out.problems = askSSHForms(ctx, t, client, saved, func(format string, args ...any) {
			out.lines = append(out.lines, fmt.Sprintf(format, args...))
		})
		out.took = time.Since(began)
	})
	if out.took > formsBound+5*time.Second { // this API doesn't notice that nobody waits any more
		t.Errorf("it took %s, more than its %s", out.took, formsBound)
	}
	return out
}

// today answers as Tailscale's API did on 2026-12-31.
func today(_ bool, p policy.Policy, _ string) string {
	for _, r := range p.SSH {
		switch {
		case len(r.Src) == 0:
			return `400 {"message": "src must be specified"}`
		case len(r.Dst) == 0:
			return `400 {"message": "dst must be specified"}`
		case r.Action == "check" && slices.ContainsFunc(r.Src, func(src string) bool { return strings.HasPrefix(src, "tag:") }):
			return `400 {"message": "[ssh] \"check\" action does not support tags in src"}`
		}
	}
	return "200 {}"
}

// refusing answers as today, but refuses each policy that has one of these in it.
func refusing(texts ...string) func(bool, policy.Policy, string) string {
	return func(save bool, p policy.Policy, raw string) string {
		if slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(raw, text) }) {
			return `400 {"message": "no"}`
		}
		return today(save, p, raw)
	}
}

// What the API has answered isn't asked again, but for one check of all the rules it has
// saved. The test that asks is short then.
func TestOnlyWhatIsOpenIsAsked(t *testing.T) {
	got := asking(t, savedRules(t), today)
	t.Logf("%d saves and %d checks in %s", got.saves, got.checks, got.took)
	if len(got.problems) > 0 || got.took > time.Minute || got.saves > 5 {
		t.Errorf("%d saves in %s, and these problems: %q", got.saves, got.took, got.problems)
	}
	open, before := copies(t, savedRules(t))
	for _, c := range open {
		if line := got.line(t, c.name); !strings.HasPrefix(line, "saved") {
			t.Errorf("%s: %s", c.name, line)
		}
	}
	if len(open) > len(unseen) || len(before) < 50 {
		t.Errorf("%d copies are open, and %d aren't", len(open), len(before))
	}
	for _, q := range questions() {
		if line := got.line(t, q.name); strings.HasPrefix(line, "no answer") {
			t.Errorf("%s: %s", q.name, line)
		}
	}
	// A rule that no copy had before is asked about.
	fewer := savedRules(t)
	maps.DeleteFunc(fewer, func(r string, _ bool) bool { return strings.Contains(r, "db_admin") })
	if line := asking(t, fewer, today).line(t, "the copy for an account with an underscore"); !strings.HasPrefix(line, "saved") {
		t.Errorf("a new rule: %s", line)
	}
}

// Whatever the API refuses, every other copy still gets its own answer, at the API's
// pace, even when all the copies have changed.
func TestARefusalHidesNoOtherCopy(t *testing.T) {
	marker := engine.SSHMarkerLogin(copyPort)
	for name, c := range map[string]struct {
		texts []string
		wants map[string]string // what the log says of some copies
	}{
		"nothing": {},
		"one": {[]string{"db_admin"}, map[string]string{
			"the copy for an account with an underscore": "refused: status 400: no; with no ssh rule: saved"}},
		"five, far apart": {[]string{"db_admin", "ubuntu", "CUSTOM_VAR_?", "autogroup:admin", "X?Y"}, nil},
		"the markers":     {[]string{marker}, map[string]string{"the SSH markers": "refused: status 400: no"}},
		"one name of several": {[]string{`"a;"`}, map[string]string{
			"the copy for accounts with all other punctuation": `; with only "a;" in users: refused: status 400: no`}},
	} {
		t.Run(name, func(t *testing.T) {
			got := asking(t, nil, refusing(c.texts...))
			t.Logf("%d saves and %d checks in %s", got.saves, got.checks, got.took)
			open, _ := copies(t, nil)
			refused := 0
			for _, one := range open {
				want := "saved"
				if refusing(c.texts...)(true, policy.Policy{}, strings.Join(one.rules, ",")) != "200 {}" {
					refused++
					want = "refused: status 400: no; "
				}
				if line := got.line(t, one.name); !strings.HasPrefix(line, want) {
					t.Errorf("%s: %s\nwant %s", one.name, line, want)
				}
			}
			if len(got.problems) != refused || refused < len(c.texts) {
				t.Errorf("%d copies are refused, and these are the problems: %q", refused, got.problems)
			}
			for name, want := range c.wants {
				if line := got.line(t, name); !strings.Contains(line, want) {
					t.Errorf("%s: %s\nwant %s", name, line, want)
				}
			}
		})
	}
}

// No answer is neither saved nor refused. It's asked for again, and a copy that never
// gets one is a problem that says so.
func TestNoAnswerIsNoRefusal(t *testing.T) {
	const copyName, question = "the copy for an account with an underscore", "a posture"
	for _, bad := range []string{"500 ", "drop", "hang", "403 ", "404 "} {
		t.Run(bad, func(t *testing.T) {
			about := func(raw string) bool {
				return strings.Contains(raw, "db_admin") || strings.Contains(raw, "posture:mac")
			}
			first := map[string]bool{}
			once := asking(t, nil, func(save bool, p policy.Policy, raw string) string {
				if about(raw) && !first[raw] {
					first[raw] = true
					return bad
				}
				return today(save, p, raw)
			})
			if len(once.problems) > 0 || !strings.HasPrefix(once.line(t, copyName), "saved") || !strings.HasPrefix(once.line(t, question), "taken") {
				t.Errorf("after one such answer: %s\n%s\n%q", once.line(t, copyName), once.line(t, question), once.problems)
			}
			always := asking(t, nil, func(save bool, p policy.Policy, raw string) string {
				if about(raw) {
					return bad
				}
				return today(save, p, raw)
			})
			if len(always.problems) != 1 || !strings.HasPrefix(always.problems[0], "no answer about "+copyName) {
				t.Errorf("the problems: %q", always.problems)
			}
			for _, name := range []string{copyName, question} {
				if line := always.line(t, name); !strings.HasPrefix(line, "no answer: ") {
					t.Errorf("%s: %s", name, line)
				}
			}
		})
	}
}

// The questions are about rules that no copy holds. So when /acl/validate can't answer
// them the log says why, nothing is wrong, and the copies are asked about all the same.
func TestQuestionsWithoutAnAnswer(t *testing.T) {
	for name, c := range map[string]struct{ check, why string }{
		"it takes everything":   {"200 {}", "which the API refuses to save, it says taken"},
		"it refuses everything": {`200 {"message": "no"}`, "which the API saves, it says refused: status 200: no"},
		"it can't be read":      {"200 <html>", "it says no answer: a response that can't be read"},
		"it isn't there":        {"404 ", "it says no answer: "},
		"it hangs":              {"hang", "it says no answer: "},
	} {
		t.Run(name, func(t *testing.T) {
			got := asking(t, savedRules(t), func(save bool, p policy.Policy, raw string) string {
				if !save {
					return c.check
				}
				return today(save, p, raw)
			})
			if len(got.problems) > 0 || !strings.HasPrefix(got.line(t, "the copy for an action with a space"), "saved") {
				t.Errorf("the problems: %q", got.problems)
			}
			log := strings.Join(got.lines, "\n")
			if want := fmt.Sprintf("So %d questions have no answer", len(questions())); !strings.Contains(log, want) || !strings.Contains(got.lines[0], c.why) {
				t.Errorf("the log lacks %q, or %q: %s", want, c.why, got.lines[0])
			}
		})
	}
}

// Checks that hang leave the copies the time that they need.
func TestChecksLeaveTimeForTheCopies(t *testing.T) {
	n := 0
	got := asking(t, nil, func(save bool, p policy.Policy, raw string) string {
		if !save {
			if n++; n > 20 {
				return "hang"
			}
		}
		return refusing("db_admin")(save, p, raw)
	})
	if len(got.problems) != 1 || !strings.HasPrefix(got.problems[0], "the API refuses the copy for an account with an underscore") {
		t.Errorf("the problems after %s: %q", got.took, got.problems)
	}
}

// The API may come to refuse what it has saved before.
func TestTheRecordCanGetOld(t *testing.T) {
	const name = "the copy for an account with an underscore"
	got := asking(t, savedRules(t), refusing("db_admin"))
	if len(got.problems) != 1 || !strings.HasPrefix(got.problems[0], "the API refuses "+name) {
		t.Errorf("the problems: %q", got.problems)
	}
	// Only a save says so.
	got = asking(t, savedRules(t), func(save bool, p policy.Policy, raw string) string {
		if save {
			return today(save, p, raw)
		}
		return refusing("db_admin")(save, p, raw)
	})
	if len(got.problems) > 0 || !strings.HasPrefix(got.line(t, name), "saved") {
		t.Errorf("the problems: %q", got.problems)
	}
}

// An answer changes only the lines that are about it. A refusal is a question's answer
// only if the API takes the rule that's its control in the same policy.
func TestAnAnswerIsAboutItsQuestion(t *testing.T) {
	all := asking(t, savedRules(t), today)
	uses := func(names ...string) func(string) bool {
		return func(line string) bool {
			return slices.ContainsFunc(names, func(n string) bool { return strings.Contains(line, n) })
		}
	}
	for name, c := range map[string]struct {
		texts []string // what a policy that's refused has in it
		// changes says which lines may differ from those of an API as it is today.
		changes func(line string) bool
		wants   []string
	}{
		"no posture may be defined":     {[]string{`"postures"`}, uses("posture:mac"), []string{"a posture: no answer: the API refuses it"}},
		"no IP set may be defined":      {[]string{`"ipsets"`}, uses("ipset:"), []string{"an IP set: no answer: the API refuses it"}},
		"no group may be defined":       {[]string{`"groups"`}, uses("group:eng", "group:22"), []string{"a group as a destination: no answer: the API refuses it"}},
		"autogroup:member is no source": {[]string{`"src":["autogroup:member"]`}, uses("group:eng", "autogroup:member"), []string{"stands for a user: autogroup:member is refused: status 400: no. group:eng is taken by /acl/validate."}},
		"nor is an empty group":         {[]string{`"src":["autogroup:member"]`, `"src":["group:eng"]`}, uses("group:eng", "autogroup:member", standIns[2]), []string{"group:eng is refused: status 400: no. " + standIns[2] + " is taken by /acl/validate."}},
		"one rule is refused":           {[]string{`"svc:web"`}, uses("svc:web"), []string{"a Service as a destination: refused: status 400: no. Or that's because the tailnet has no Service with that name; asked: "}},
		"a recorded one is":             {[]string{`"168h"`}, uses(`"168h"`), []string{"the longest checkPeriod: refused: status 400: no; headscale's recordings have it saved; asked: "}},
	} {
		t.Run(name, func(t *testing.T) {
			got := asking(t, savedRules(t), refusing(c.texts...))
			log := strings.Join(got.lines, "\n")
			for _, want := range c.wants {
				if !strings.Contains(log, want) {
					t.Errorf("the log lacks %q", want)
				}
			}
			for _, line := range all.lines[:len(all.lines)-1] { // but for the counts
				if !c.changes(line) && !slices.Contains(got.lines, line) {
					t.Errorf("lost: %s", line)
				}
			}
			if len(got.lines) != len(all.lines) || len(got.problems) > 0 {
				t.Errorf("%d lines, want %d; problems: %q", len(got.lines), len(all.lines), got.problems)
			}
		})
	}
}

// When the API says that it's asked too often, the run waits, and the answers are the
// same. When it says nothing else, the run ends in time and says what it lacks.
func TestAskedTooOften(t *testing.T) {
	all := asking(t, savedRules(t), today)
	n := 0
	got := asking(t, savedRules(t), func(save bool, p policy.Policy, raw string) string {
		if n++; n%50 < 2 {
			return "429 "
		}
		return today(save, p, raw)
	})
	if last := len(all.lines) - 1; !slices.Equal(got.lines[:last], all.lines[:last]) || len(got.problems) != 0 {
		t.Errorf("the answers changed; problems: %q", got.problems)
	}
	never := asking(t, savedRules(t), func(bool, policy.Policy, string) string { return "429 " })
	if open, _ := copies(t, savedRules(t)); len(never.problems) != len(open) || !strings.HasPrefix(never.problems[0], "no answer about "+open[0].name) {
		t.Errorf("the problems: %q", never.problems)
	}
}

// The API's messages are its own text, so what identifies the tailnet, or lets
// somebody into it, is cut from them.
func TestTheFormsLogIsClean(t *testing.T) {
	const message = "T1234CNTRL's 100.64.0.7 and laptop.tail1234.ts.net: use tskey-auth-SECRET at https://login.example.com/a/SECRET"
	got := asking(t, nil, func(_ bool, p policy.Policy, _ string) string {
		if len(p.SSH) > 0 {
			return `400 {"message": "` + message + `", "more": "SECRET"}`
		}
		return "200 {}"
	})
	log := strings.Join(append(got.lines, got.problems...), "\n")
	for _, secret := range []string{"CNTRL", "100.64.0.7", "tail1234", "SECRET", "/api/v2/", "synthetic"} {
		if strings.Contains(log, secret) {
			t.Errorf("the log has %s", secret)
		}
	}
	want := "refused: status 400: (hidden)'s (a tailnet address) and laptop.(hidden).ts.net: use tskey-[REDACTED] at https://login.example.com/(hidden)"
	for _, line := range []string{got.lines[0], got.problems[0]} { // a check's and a save's
		if !strings.Contains(line, want) {
			t.Errorf("%s\nlacks %q", line, want)
		}
	}
}

// A question is about its rule only if the policy defines what the rule names.
func TestAQuestionsPolicyDefinesItsNames(t *testing.T) {
	const invalid, isPort = "no such name can be defined, which is the question", "the name before the port is defined, and the port is the question"
	undefined, why := map[string]bool{}, map[string]string{
		"":                           invalid,
		"tag:1 a":                    invalid,
		"group:eng:22":               isPort,
		"tag:prod:22":                isPort,
		"group:undefined":            "that it's undefined is the question",
		"tag:undefined":              "that it's undefined is the question",
		"alice":                      "a name that's nothing in the policy is the question",
		"server":                     "a device's name is the question",
		"svc:web":                    "a policy defines no Service, so the log says what else a refusal could mean",
		"group:security@example.com": "an identity provider defines it, so the log says what else a refusal could mean",
	}
	base := plainCopy(t)
	for _, q := range questions() {
		rules := strings.ReplaceAll(q.rules, "SOMEBODY", standIns[0])
		for _, pol := range [][]byte{withRules(t, base, rules, rules), withRules(t, base, rules, strings.ReplaceAll(nearest(q.rules), "SOMEBODY", standIns[0]))} {
			f, err := policy.Parse(pol)
			if err != nil {
				t.Fatalf("%s: %v", q.name, err)
			}
			for _, r := range f.Policy.SSH {
				for _, name := range slices.Concat(r.Src, r.Dst, r.SrcPosture, r.Recorder) {
					if policy.PlainLogin(name) {
						t.Errorf("%s names a user, and the tailnet has none: %s", q.name, name)
					}
					kind, _, _ := strings.Cut(name, ":")
					section := map[string]string{"group": "groups", "tag": "tagOwners", "ipset": "ipsets", "posture": "postures", "svc": "services"}[kind]
					if section == "" && policy.KindOf(name, nil) == policy.Other && !strings.Contains(name, ":") {
						section = "hosts"
					}
					if section == "" {
						continue
					}
					if _, ok := f.FilePointer("/" + section + "/" + strings.TrimSpace(name)); !ok {
						undefined[name] = true
					}
				}
			}
		}
	}
	if got, want := slices.Sorted(maps.Keys(undefined)), slices.Sorted(maps.Keys(why)); !slices.Equal(got, want) {
		t.Errorf("the questions' policies don't define %q, want %q", got, want)
	}
}
