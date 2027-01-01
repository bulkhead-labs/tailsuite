package runner

import (
	"fmt"
	"strings"
)

// What a run says of its table of SSH logins (0074). Results can be read long after
// the run, so it's all in the past tense. A login that wasn't proven has a number of
// its own, and with even one of them no sentence says "all" or "none". Nor does any
// sentence count a demanded check as accepted or as refused (0075).

// sentence is the headline's line about logins, or "" when there's nothing to say,
// which is so for a run saved before the table existed. Its numbers are Summary's.
func (l *Logins) sentence() string {
	switch {
	case l == nil:
		return ""
	case l.NoServer:
		return "SSH logins: none was tried. The policy has ssh rules, and no device in lab.yaml has ssh: true."
	case l.Skipped != "":
		return "SSH logins: the table was left out of this run (" + l.Skipped + ")."
	case l.Summary == nil:
		return ""
	}
	in, check, denied, unproven := l.Summary.Accepted, l.Summary.Check, l.Summary.denied(), l.Summary.unproven()
	n := in + check + denied + unproven
	checked := "" // said after the rest, or in it
	if check > 0 {
		checked = fmt.Sprintf("%d %s asked for a check.", check, were(check))
	}
	s := "SSH logins: "
	switch {
	case unproven == n && n == 2:
		return s + "neither of the 2 could be proven accepted or refused."
	case unproven == n:
		return s + fmt.Sprintf("none of the %d could be proven accepted or refused.", n)
	case unproven == 0 && in == n && n == 2:
		s += "both of the 2 tried were accepted."
	case unproven == 0 && in == n:
		s += fmt.Sprintf("all %d tried were accepted.", n)
	case unproven == 0 && in == 0 && n == 2:
		s += "neither of the 2 tried was accepted."
	case unproven == 0 && in == 0:
		s += fmt.Sprintf("none of the %d tried was accepted.", n)
	case unproven == 0:
		s += fmt.Sprintf("%d of the %d tried %s accepted.", in, n, were(in))
	case in == 0 && check > 0 && denied > 0:
		s += fmt.Sprintf("%d of %d couldn't be proven, %d %s refused, and %s", unproven, n, denied, were(denied), checked)
		checked = ""
	case in == 0 && check > 0:
		s += fmt.Sprintf("%d of %d couldn't be proven, and %s", unproven, n, checked)
		checked = ""
	case in == 0:
		// It starts with what isn't known, so it can't be read as locked down.
		s += fmt.Sprintf("%d of %d couldn't be proven. %s", unproven, n, othersRefused("The", denied))
	case denied == 0:
		s += fmt.Sprintf("%d of %d %s accepted, and %d couldn't be proven.", in, n, were(in), unproven)
	default:
		s += fmt.Sprintf("%d of %d %s accepted, %d %s refused, and %d couldn't be proven.", in, n, were(in), denied, were(denied), unproven)
	}
	if checked != "" {
		s += " " + checked
	}
	if root := l.asRoot(in > 0); root != "" {
		s += " As root: " + root
	}
	return s
}

// asRoot is what came of the logins as root. It's "" when what's said of all of them
// says that already: any says whether one was accepted at all. A check is always said.
func (l *Logins) asRoot(any bool) string {
	in, check, denied, unproven, path, checked := 0, 0, 0, 0, "", ""
	for _, c := range l.Cells {
		switch {
		case c.Login != "root":
		case c.came() == loginIn:
			in++
			path = c.From + " → " + c.To
		case c.came() == loginCheck:
			check++
			checked = c.From + " → " + c.To
		case c.came() == loginUnproven:
			unproven++
		default:
			denied++
		}
	}
	if check == 1 {
		checked = "1 asked for a check (" + checked + ")"
	} else {
		checked = fmt.Sprintf("%d asked for a check", check)
	}
	switch {
	case in > 0:
		s := fmt.Sprintf("%d accepted", in)
		if in == 1 {
			s += " (" + path + ")"
		}
		if check > 0 {
			s += ", " + checked
		}
		if unproven > 0 {
			s += fmt.Sprintf(", %d not proven", unproven)
		}
		return s + "."
	case check > 0:
		s := checked
		if unproven > 0 {
			s += fmt.Sprintf(", %d not proven", unproven)
		}
		if denied > 0 {
			s += fmt.Sprintf(", %d refused", denied)
		}
		return s + "."
	case unproven > 0 && denied > 0:
		return fmt.Sprintf("%d not proven, and %s", unproven, othersRefused("the", denied))
	case unproven > 0:
		return fmt.Sprintf("%d not proven.", unproven)
	case any && denied > 0:
		return "none accepted."
	}
	return ""
}

func othersRefused(the string, n int) string {
	if n == 1 {
		return the + " other one was refused."
	}
	return fmt.Sprintf("%s other %d were refused.", the, n)
}

func were(n int) string { return plural(n, "was", "were") }

// loginGroups are what a server's row says came of its logins, in this order.
var loginGroups = []struct{ came, words string }{
	{loginIn, "accepted"},
	{loginCheck, "check demanded"},
	{stoppedAtSSH, "refused at the SSH rule"},
	{stoppedAtNetwork, "refused at the network"},
	{loginUnproven, "not proven"},
}

// writeLogins writes a line for each account on each SSH server, with what came of
// its logins, then those that weren't proven, by reason. With none planned it
// writes nothing: the headline has said why.
func writeLogins(b *strings.Builder, l *Logins) {
	if len(l.Cells) == 0 || l.Summary == nil {
		return
	}
	s := l.Summary
	checks, proven := "", "accepted and refused"
	if s.Check > 0 {
		checks, proven = fmt.Sprintf(" %d check demanded,", s.Check), "accepted, check demanded and refused"
	}
	fmt.Fprintf(b, "\nLogins over Tailscale SSH: %d accepted,%s %d refused at the SSH rule, %d refused at the network, %d not proven\n",
		s.Accepted, checks, s.DeniedAtSSH, s.DeniedAtNetwork, s.unproven())

	var rows []string
	byRow := map[string][]LoginResult{}
	width := 0
	for _, c := range l.Cells {
		row := OneLine(c.target())
		if _, ok := byRow[row]; !ok {
			rows = append(rows, row)
			width = max(width, len(row))
		}
		byRow[row] = append(byRow[row], c)
	}
	for _, row := range rows {
		var parts []string
		for _, g := range loginGroups {
			var from []string
			control := ""
			for _, c := range byRow[row] {
				if c.came() != g.came {
					continue
				}
				from = append(from, c.From)
				// At the SSH rule, the login is its own control.
				if g.came == stoppedAtNetwork && c.Control != nil {
					control = controlWords(c.To, *c.Control)
				}
			}
			if len(from) > 0 {
				parts = append(parts, g.words+" from "+listed(from)+control)
			}
		}
		fmt.Fprintf(b, "  %-*s  %s\n", width, row, strings.Join(parts, "; "))
	}
	if l.Ordinary != "" {
		fmt.Fprintf(b, "%s is the name tailsuite gives to an ordinary account.\n", OneLine(l.Ordinary))
	}
	if s.Accepted+s.Check+s.denied() > 0 {
		b.WriteString("The accounts are the lab's own, so " + proven + " say what the policy did, not that your server has the account.\n")
	}
	if s.Check > 0 {
		b.WriteString("A check asks whoever logs in to sign in again. Nobody does that in the lab, so this shows that the server asks, not what comes after.\n")
	}

	var unproven []unprovenLine
	for _, c := range l.Cells {
		if c.came() == loginUnproven {
			state := LoginUnknown
			if c.State == LoginRefused {
				state = LoginRefused
			}
			unproven = append(unproven, unprovenLine{string(state), c.Reason, c.From, OneLine(c.target())})
		}
	}
	if len(unproven) > 0 {
		b.WriteString("\nSSH logins not proven in this lab (not counted as accepted or refused):\n")
		writeUnprovenLines(b, "  ", unproven)
	}
}

// target names a login's server and account.
func (l LoginResult) target() string { return l.To + " as " + l.Login }

// markdownLine is the job page's count of the logins.
func (s LoginSummary) markdownLine() string {
	where := ""
	if s.denied() > 0 {
		where = fmt.Sprintf(" (%d at the SSH rule, %d at the network)", s.DeniedAtSSH, s.DeniedAtNetwork)
	}
	checks := ""
	if s.Check > 0 {
		checks = fmt.Sprintf(" %d asked for a check,", s.Check)
	}
	return fmt.Sprintf("SSH logins: %d accepted,%s %d refused by the policy%s, %d not proven.\n", s.Accepted, checks, s.denied(), where, s.unproven())
}
