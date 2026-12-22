package journey

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// SanitizeOptions controls provenance and the raw values a sanitizer must
// reject if they survive into the output.
type SanitizeOptions struct {
	Recorded        bool
	Source          string
	Sanitizer       string
	Note            string
	Secrets         []string // known credentials that must never appear
	ExtraRealValues []string // extra organization names/domains to reject
}

var (
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`tskey-[A-Za-z0-9_-]+`),
		regexp.MustCompile(`(?i)bearer[[:space:]]+[A-Za-z0-9._~+/=-]+`),
		regexp.MustCompile(`(?i)client[_-]?secret`),
		regexp.MustCompile(`(?i)access[_-]?token`),
		regexp.MustCompile(`(?i)auth[_-]?key`),
		regexp.MustCompile(`(?i)oauth[_-]?client`),
		regexp.MustCompile(`(?i)private[_-]?key`),
		regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
		regexp.MustCompile(`"(?i)(secret|token|password|auth_?key|client_?secret|access_?token)"[[:space:]]*:`),
	}
	emailRE    = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	tagRE      = regexp.MustCompile(`tag:[A-Za-z0-9][A-Za-z0-9._-]*`)
	groupRE    = regexp.MustCompile(`group:[A-Za-z0-9][A-Za-z0-9._-]*`)
	ipv4RE     = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?\b`)
	ipv6TailRE = regexp.MustCompile(`fd7a:[0-9a-fA-F:]+(?:/[0-9]{1,3})?`)
)

func sensitiveKey(k string) bool {
	k = strings.ToLower(k)
	k = strings.NewReplacer("_", "", "-", "", " ", "").Replace(k)
	switch k {
	case "secret", "clientsecret", "accesstoken", "refreshtoken", "authkey",
		"oauthclient", "privatekey", "token", "password", "bearer", "apikey",
		"sessionkey":
		return true
	}
	return false
}

func rejectSecrets(text string, secrets []string) error {
	for _, s := range secrets {
		if s != "" && strings.Contains(text, s) {
			return errors.New("secret or credential value present")
		}
	}
	for _, re := range secretPatterns {
		if re.MatchString(text) {
			return errors.New("secret or credential pattern present")
		}
	}
	return nil
}

func walkStrings(v any, fn func(string) error) error {
	switch x := v.(type) {
	case string:
		return fn(x)
	case map[string]any:
		for k, val := range x {
			if sensitiveKey(k) {
				return fmt.Errorf("secret or credential key %q present", k)
			}
			if err := fn(k); err != nil {
				return err
			}
			if err := walkStrings(val, fn); err != nil {
				return err
			}
		}
	case []any:
		for _, val := range x {
			if err := walkStrings(val, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

// Sanitize replaces every real identity in raw with deterministic synthetic
// IDs, names, domains, IPs, tags, groups and users. It fails closed on any
// secret/credential pattern, sensitive key, known secret, or any real-org
// value that remains in the output. Two calls with the same raw shape give
// identical bytes.
func Sanitize(raw RawFixture, opts SanitizeOptions) (Fixture, error) {
	if strings.TrimSpace(opts.Source) == "" {
		opts.Source = FixtureAPISource
	}
	if strings.TrimSpace(opts.Sanitizer) == "" {
		opts.Sanitizer = FixtureSanitizer
	}
	rawDevicesJSON, err := json.Marshal(raw.Devices)
	if err != nil {
		return Fixture{}, err
	}
	rawUsersJSON, err := json.Marshal(raw.Users)
	if err != nil {
		return Fixture{}, err
	}
	settingsJSON, err := json.Marshal(raw.Settings)
	if err != nil {
		return Fixture{}, err
	}
	allText := strings.Join([]string{
		raw.OrgID, raw.OrgName, raw.TailnetID, raw.TailnetDNSName,
		string(raw.Policy), string(rawDevicesJSON), string(rawUsersJSON), string(settingsJSON),
	}, "\n")
	if err := rejectSecrets(allText, opts.Secrets); err != nil {
		return Fixture{}, fmt.Errorf("sanitize: raw fixture rejected: %w", err)
	}
	for name, val := range map[string]any{"settings": map[string]any(raw.Settings)} {
		if err := walkStrings(val, func(string) error { return nil }); err != nil {
			return Fixture{}, fmt.Errorf("sanitize: %s: %w", name, err)
		}
	}

	// Collect all real values and build the replacement map.
	repl := map[string]string{}
	add := func(old, new string) {
		if old != "" && old != new {
			if _, ok := repl[old]; !ok {
				repl[old] = new
			}
		}
	}
	if raw.OrgID != "" {
		add(raw.OrgID, "org-0000000000000001")
	}
	if raw.OrgName != "" {
		add(raw.OrgName, "Example Org")
	}
	if raw.TailnetID != "" {
		add(raw.TailnetID, "tailnet-0000000000000001")
	}
	if raw.TailnetDNSName != "" {
		add(raw.TailnetDNSName, "fixture.tailnet.example")
	}

	taken := map[string]bool{}
	note := func(v string) {
		if v != "" {
			taken[v] = true
		}
	}
	for _, v := range []string{raw.OrgID, raw.OrgName, raw.TailnetID, raw.TailnetDNSName} {
		note(v)
	}
	for _, d := range raw.Devices {
		for _, v := range append([]string{d.ID, d.NodeID, d.Name, d.Hostname, d.User, d.Created}, append(d.Addresses, d.Tags...)...) {
			note(v)
		}
	}
	for _, u := range raw.Users {
		note(u.ID)
		note(u.LoginName)
		note(u.DisplayName)
	}

	// Users: emails from fields and the policy, plus explicit logins.
	userSet := map[string]bool{}
	internalUsers := map[string]bool{"tagged-devices": true, "shared": true, "service": true}
	for _, u := range raw.Users {
		if u.LoginName != "" && !internalUsers[u.LoginName] {
			userSet[u.LoginName] = true
		}
	}
	for _, d := range raw.Devices {
		if d.User != "" && !internalUsers[d.User] {
			userSet[d.User] = true
		}
	}
	for _, m := range emailRE.FindAllString(string(raw.Policy), -1) {
		userSet[m] = true
	}
	users := sortedKeys(userSet)
	userN := 0
	for _, u := range users {
		var cand string
		for {
			userN++
			cand = fmt.Sprintf("user%02d@example.com", userN)
			if !taken[cand] {
				break
			}
		}
		taken[cand] = true
		add(u, cand)
	}

	// Tags and groups in the policy and on devices.
	tagSet := map[string]bool{}
	for _, m := range tagRE.FindAllString(string(raw.Policy), -1) {
		tagSet[m] = true
	}
	for _, d := range raw.Devices {
		for _, t := range d.Tags {
			tagSet[t] = true
		}
	}
	tags := sortedKeys(tagSet)
	tagN := 0
	for _, t := range tags {
		var cand string
		for {
			tagN++
			cand = fmt.Sprintf("tag:group-%02d", tagN)
			if !taken[cand] {
				break
			}
		}
		taken[cand] = true
		add(t, cand)
	}
	groupSet := map[string]bool{}
	for _, m := range groupRE.FindAllString(string(raw.Policy), -1) {
		groupSet[m] = true
	}
	groups := sortedKeys(groupSet)
	groupN := 0
	for _, g := range groups {
		var cand string
		for {
			groupN++
			cand = fmt.Sprintf("group:group-%02d", groupN)
			if !taken[cand] {
				break
			}
		}
		taken[cand] = true
		add(g, cand)
	}

	// IP addresses: explicit device addresses plus any in policy/settings.
	ipSet := map[string]bool{}
	for _, d := range raw.Devices {
		for _, a := range d.Addresses {
			if a != "" {
				ipSet[a] = true
			}
		}
	}
	for _, m := range ipv4RE.FindAllString(string(raw.Policy)+"\n"+string(settingsJSON), -1) {
		ipSet[m] = true
	}
	for _, m := range ipv6TailRE.FindAllString(string(raw.Policy)+"\n"+string(settingsJSON), -1) {
		ipSet[m] = true
	}
	ips := sortedKeys(ipSet)
	v4n, v6n := 0, 0
	for _, ip := range ips {
		addr, prefix, hasPrefix := strings.Cut(ip, "/")
		base, err := netip.ParseAddr(addr)
		if err != nil {
			// Not an IP literal (for example a malformed token); still map
			// it deterministically as an opaque synthetic address.
			add(ip, fmt.Sprintf("100.64.0.%d", 11+len(repl)%200))
			continue
		}
		var synth string
		if base.Is4() {
			v4n++
			synth = fmt.Sprintf("100.64.0.%d", 11+(v4n-1)%200)
		} else {
			v6n++
			synth = fmt.Sprintf("fd7a:115c:a1e0::%x", 0x101+v6n-1)
		}
		if hasPrefix {
			synth += "/" + prefix
		}
		add(ip, synth)
	}

	// Devices: deterministic order by original name/hostname/id.
	devOrder := slices.Clone(raw.Devices)
	slices.SortFunc(devOrder, func(a, b RawDevice) int {
		return strings.Compare(a.Name+"\x00"+a.Hostname+"\x00"+a.ID, b.Name+"\x00"+b.Hostname+"\x00"+b.ID)
	})
	deviceN := 0
	for _, d := range devOrder {
		deviceN++
		n := deviceN
		synthName := fmt.Sprintf("node-%02d", n)
		for taken[synthName] {
			deviceN++
			n = deviceN
			synthName = fmt.Sprintf("node-%02d", n)
		}
		taken[synthName] = true
		if d.Name != "" {
			add(d.Name, synthName)
		}
		if d.Hostname != "" {
			add(d.Hostname, synthName)
		}
		if d.ID != "" {
			cand := fmt.Sprintf("device-%04d", n)
			for taken[cand] {
				n++
				cand = fmt.Sprintf("device-%04d", n)
			}
			taken[cand] = true
			add(d.ID, cand)
		}
		if d.NodeID != "" {
			cand := fmt.Sprintf("node-%08d", n)
			for taken[cand] {
				n++
				cand = fmt.Sprintf("node-%08d", n)
			}
			taken[cand] = true
			add(d.NodeID, cand)
		}
		if d.Created != "" {
			add(d.Created, "2026-01-01T00:00:00Z")
		}
	}
	// Users: deterministic IDs and display names.
	userOrder := slices.Clone(raw.Users)
	slices.SortFunc(userOrder, func(a, b RawUser) int {
		return strings.Compare(a.LoginName+"\x00"+a.ID, b.LoginName+"\x00"+b.ID)
	})
	for i, u := range userOrder {
		n := i + 1
		if u.ID != "" {
			add(u.ID, fmt.Sprintf("user-%04d", n))
		}
		if u.DisplayName != "" {
			add(u.DisplayName, fmt.Sprintf("User %d", n))
		}
	}

	replace := func(s string) string {
		// Longest values first so a tag or ID prefix never corrupts a
		// longer identifier.
		keys := make([]string, 0, len(repl))
		for k := range repl {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b string) int {
			if len(a) != len(b) {
				return len(b) - len(a)
			}
			return strings.Compare(a, b)
		})
		for _, k := range keys {
			s = strings.ReplaceAll(s, k, repl[k])
		}
		return s
	}

	// Build sanitized devices.
	sortDevices := slices.Clone(raw.Devices)
	slices.SortFunc(sortDevices, func(a, b RawDevice) int {
		return strings.Compare(a.Name+"\x00"+a.Hostname+"\x00"+a.ID, b.Name+"\x00"+b.Hostname+"\x00"+b.ID)
	})
	settings := map[string]any{}
	if raw.Settings != nil {
		if v, ok := sanitizeValue(raw.Settings, replace).(map[string]any); ok {
			settings = v
		}
	}
	out := Fixture{
		Schema:  FixtureSchema,
		Version: FixtureVersion,
		Provenance: Provenance{
			Recorded:  opts.Recorded,
			Source:    opts.Source,
			Sanitizer: opts.Sanitizer,
			Note:      opts.Note,
		},
		Policy:   replace(string(raw.Policy)),
		Devices:  []FixtureDevice{},
		Users:    []FixtureUser{},
		Settings: settings,
	}
	for i, d := range sortDevices {
		n := i + 1
		fd := FixtureDevice{
			ID:         fmt.Sprintf("device-%04d", n),
			NodeID:     fmt.Sprintf("node-%08d", n),
			Name:       fmt.Sprintf("node-%02d", n),
			Hostname:   fmt.Sprintf("node-%02d", n),
			Addresses:  make([]string, 0, len(d.Addresses)),
			Tags:       make([]string, 0, len(d.Tags)),
			User:       sanitizeUser(d.User, replace, internalUsers),
			Authorized: d.Authorized,
			Created:    "2026-01-01T00:00:00Z",
		}
		for _, a := range d.Addresses {
			fd.Addresses = append(fd.Addresses, replace(a))
		}
		for _, t := range d.Tags {
			fd.Tags = append(fd.Tags, replace(t))
		}
		out.Devices = append(out.Devices, fd)
	}
	usersSorted := slices.Clone(raw.Users)
	slices.SortFunc(usersSorted, func(a, b RawUser) int {
		return strings.Compare(a.LoginName+"\x00"+a.ID, b.LoginName+"\x00"+b.ID)
	})
	for i, u := range usersSorted {
		n := i + 1
		login := replace(u.LoginName)
		if u.LoginName == "" {
			login = ""
		}
		if internalUsers[u.LoginName] {
			login = u.LoginName
		}
		out.Users = append(out.Users, FixtureUser{
			ID:          fmt.Sprintf("user-%04d", n),
			LoginName:   login,
			DisplayName: fmt.Sprintf("User %d", n),
			Role:        u.Role,
		})
	}

	// Fail closed if any raw secret pattern survived in the output.
	outJSON, err := json.Marshal(out)
	if err != nil {
		return Fixture{}, err
	}
	if err := rejectSecrets(string(outJSON), opts.Secrets); err != nil {
		return Fixture{}, fmt.Errorf("sanitize: output rejected: %w", err)
	}
	// Check no real-org value survives. Sensitive identifiers are checked
	// as substrings; short names are checked only as whole JSON strings.
	realValues := map[string]bool{}
	for _, v := range []string{
		raw.OrgID, raw.OrgName, raw.TailnetID, raw.TailnetDNSName,
		raw.OrgName + ".example", raw.OrgID + ".example",
	} {
		if len(v) >= 4 {
			realValues[v] = true
		}
	}
	for _, v := range opts.ExtraRealValues {
		if len(v) >= 4 {
			realValues[v] = true
		}
	}
	for _, u := range raw.Users {
		if len(u.LoginName) >= 4 {
			realValues[u.LoginName] = true
		}
		if len(u.ID) >= 4 {
			realValues[u.ID] = true
		}
	}
	for _, d := range raw.Devices {
		for _, v := range append([]string{d.ID, d.NodeID}, d.Addresses...) {
			if len(v) >= 4 {
				realValues[v] = true
			}
		}
	}
	// Also check the original emails found in the policy.
	for u := range userSet {
		if len(u) >= 4 {
			realValues[u] = true
		}
	}
	outStr := string(outJSON)
	for v := range realValues {
		if strings.Contains(outStr, v) {
			return Fixture{}, errors.New("sanitize: output still contains a real-org value; refusing")
		}
	}
	// Short device names/hostnames must not survive as exact JSON strings.
	for _, d := range raw.Devices {
		for _, v := range []string{d.Name, d.Hostname} {
			if len(v) >= 2 && v != "node-01" && strings.Contains(outStr, `"`+v+`"`) {
				return Fixture{}, errors.New("sanitize: output still contains a raw device name; refusing")
			}
		}
	}
	if err := ValidateFixture(out); err != nil {
		return Fixture{}, err
	}
	return out, nil
}

func sanitizeUser(u string, replace func(string) string, internal map[string]bool) string {
	if u == "" {
		return ""
	}
	if internal[u] {
		return u
	}
	return replace(u)
}

func sanitizeValue(v any, replace func(string) string) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			out[replace(k)] = sanitizeValue(val, replace)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = sanitizeValue(val, replace)
		}
		return out
	case string:
		return replace(x)
	default:
		return x
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
