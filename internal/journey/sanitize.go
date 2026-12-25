package journey

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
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
	emailRE            = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	syntheticEmailRE   = regexp.MustCompile(`^user[0-9]+@example\.com$`)
	safeSettingsKeyRE  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)
	tagRE              = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(tag:[A-Za-z0-9][A-Za-z0-9._-]*)`)
	groupRE            = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(group:[A-Za-z0-9][A-Za-z0-9._-]*)`)
	autogroupRE        = regexp.MustCompile(`^autogroup:[A-Za-z0-9][A-Za-z0-9._-]*`)
	ipv4RE             = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?\b`)
	ipv6TailRE         = regexp.MustCompile(`fd7a:[0-9a-fA-F:]+(?:/[0-9]{1,3})?`)
	settingsSeparators = " \t\r\n,;:()[]{}<>\"'/-"

	// tailnetSettingsKeys are the documented Tailscale API TailnetSettings
	// schema keys. Only these exact top-level keys are exempt from the
	// settings-value substring check; every other key is checked against
	// both identities and settings values.
	tailnetSettingsKeys = map[string]bool{
		"aclsExternallyManagedOn":                true,
		"aclsExternalLink":                       true,
		"devicesApprovalOn":                      true,
		"devicesAutoUpdatesOn":                   true,
		"devicesKeyDurationDays":                 true,
		"usersApprovalOn":                        true,
		"usersRoleAllowedToJoinExternalTailnets": true,
		"networkFlowLoggingOn":                   true,
		"regionalRoutingOn":                      true,
		"postureIdentityCollectionOn":            true,
		"httpsEnabled":                           true,
		"routeSelection":                         true,
		"adminConsoleSessionTimeoutMinutes":      true,
	}

	// settingsOutputSafeValues are documented Tailscale settings enum values
	// that legitimately appear in policy autogroups and user roles.
	settingsOutputSafeValues = map[string]bool{
		"none":                      true,
		"admin":                     true,
		"member":                    true,
		"active-passive-failover":   true,
		"regional-routing":          true,
		"regional-routing-failover": true,
		"magicroute":                true,
	}

	// tailscaleUserRoles are the documented Tailscale user roles.
	tailscaleUserRoles = map[string]bool{
		"owner":         true,
		"admin":         true,
		"member":        true,
		"it-admin":      true,
		"network-admin": true,
		"billing-admin": true,
		"auditor":       true,
	}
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

// checkSyntheticEmails fails closed if any email in text is not one of the
// deterministic synthetic @example.com addresses. It is run on the final
// sanitized output and on committed fixtures.
func checkSyntheticEmails(text string) error {
	for _, m := range emailRE.FindAllString(text, -1) {
		if !syntheticEmailRE.MatchString(m) {
			return errors.New("sanitize: output contains a non-synthetic email address; refusing")
		}
	}
	return nil
}

func walkSettingsKeys(v any, fn func(string) error) error {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if err := fn(k); err != nil {
				return err
			}
			if err := walkSettingsKeys(val, fn); err != nil {
				return err
			}
		}
	case []any:
		for _, val := range x {
			if err := walkSettingsKeys(val, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

func collectSettingStrings(v any, out map[string]bool) {
	switch x := v.(type) {
	case string:
		if x != "" {
			out[x] = true
		}
	case map[string]any:
		for _, val := range x {
			collectSettingStrings(val, out)
		}
	case []any:
		for _, val := range x {
			collectSettingStrings(val, out)
		}
	}
}

func onlyEmailsAndPunctuation(s string) bool {
	if !emailRE.MatchString(s) {
		return false
	}
	rest := emailRE.ReplaceAllString(s, "")
	return strings.Trim(rest, settingsSeparators) == ""
}

// findPrefixedTokens returns capture group 1 from every match of re, dropping
// the preceding token-boundary character.
func findPrefixedTokens(re *regexp.Regexp, text string) []string {
	matches := re.FindAllStringSubmatch(text, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if len(m) > 1 {
			out = append(out, m[1])
		}
	}
	return out
}

func sanitizeSettings(v any, identityReplace, fullReplace func(string) string, placeholders map[string]string, topLevel bool) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			if sensitiveKey(k) {
				return nil, fmt.Errorf("secret or credential key %q present", k)
			}
			keyReplace := fullReplace
			if topLevel && tailnetSettingsKeys[k] {
				keyReplace = identityReplace
			}
			if !safeSettingsKeyRE.MatchString(k) || emailRE.MatchString(k) || keyReplace(k) != k {
				return nil, errors.New("sanitize: settings contains an unsafe or identifying key; refusing")
			}
			cv, err := sanitizeSettings(val, identityReplace, fullReplace, placeholders, false)
			if err != nil {
				return nil, err
			}
			out[k] = cv
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			cv, err := sanitizeSettings(val, identityReplace, fullReplace, placeholders, false)
			if err != nil {
				return nil, err
			}
			out[i] = cv
		}
		return out, nil
	case string:
		if x == "" {
			return "", nil
		}
		if p, ok := placeholders[x]; ok {
			return p, nil
		}
		mapped := fullReplace(x)
		if mapped == x {
			return nil, errors.New("sanitize: settings contains an unrecognized string; refusing")
		}
		return mapped, nil
	default:
		return x, nil
	}
}

// Sanitize replaces every real identity in raw with deterministic synthetic
// IDs, names, domains, IPs, tags, groups and users. It fails closed on any
// secret/credential pattern, sensitive key, known secret, any email outside
// the synthetic @example.com addresses, or any real-org value that remains
// in the output. Every arbitrary settings string is replaced with a
// deterministic synthetic placeholder (or a mapped email) inside settings;
// policy, devices and users use identity replacements only and fail closed
// if any raw settings string of length >= 4 survives there, except the
// documented enum values, so an unavailable organization display name
// cannot leak outside settings either. Autogroups are preserved and
// documented user roles are copied verbatim; unknown roles are refused. Two
// calls with the same raw shape give identical bytes.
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
	var settingsRaw any
	if err := json.Unmarshal(settingsJSON, &settingsRaw); err != nil {
		return Fixture{}, err
	}
	extras := slices.Clone(opts.ExtraRealValues)
	slices.Sort(extras)
	extras = slices.Compact(extras)
	allText := strings.Join([]string{
		raw.OrgID, raw.OrgName, raw.TailnetID, raw.TailnetDNSName, raw.TailnetDisplayName,
		string(raw.Policy), string(rawDevicesJSON), string(rawUsersJSON), string(settingsJSON),
		strings.Join(extras, "\n"),
	}, "\n")
	if err := rejectSecrets(allText, opts.Secrets); err != nil {
		return Fixture{}, fmt.Errorf("sanitize: raw fixture rejected: %w", err)
	}
	if err := walkSettingsKeys(settingsRaw, func(k string) error {
		if sensitiveKey(k) {
			return fmt.Errorf("secret or credential key %q present", k)
		}
		return nil
	}); err != nil {
		return Fixture{}, fmt.Errorf("sanitize: settings: %w", err)
	}

	// Collect every raw identity. Emails are collected recursively from
	// policy, settings, users, devices, metadata and extra values.
	taken := map[string]bool{}
	note := func(v string) {
		if v != "" {
			taken[v] = true
		}
	}
	for _, v := range []string{raw.OrgID, raw.OrgName, raw.TailnetID, raw.TailnetDNSName, raw.TailnetDisplayName} {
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
	allEmails := map[string]bool{}
	for _, m := range emailRE.FindAllString(allText, -1) {
		allEmails[m] = true
		note(m)
	}
	settingsStrings := map[string]bool{}
	collectSettingStrings(settingsRaw, settingsStrings)
	for s := range settingsStrings {
		note(s)
	}
	for _, v := range extras {
		note(v)
	}

	repl := map[string]string{}
	add := func(old, new string) {
		if old != "" && old != new {
			if _, ok := repl[old]; !ok {
				repl[old] = new
			}
		}
	}
	addUnique := func(old string, next func(n int) string, n *int) {
		for {
			*n++
			cand := next(*n)
			if taken[cand] {
				continue
			}
			taken[cand] = true
			add(old, cand)
			return
		}
	}

	// Metadata identities. OrgName is optional: the tailnet create response
	// carries OrgID but not the organization display name. Settings strings
	// are still fail-closed below, and OrgName is replaced/rejected when
	// supplied by a caller or API.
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
	if raw.TailnetDisplayName != "" {
		add(raw.TailnetDisplayName, "fixture-tailnet")
	}
	extraN := 0
	for _, v := range extras {
		if v == "" || emailRE.MatchString(v) {
			// Emails in extras are mapped only by the users loop below, so
			// they get userNN@example.com and don't consume an identity/user
			// index here.
			continue
		}
		addUnique(v, func(n int) string { return fmt.Sprintf("synthetic-identity-%02d", n) }, &extraN)
	}

	// Users: every email/login found anywhere, plus explicit raw users.
	userSet := map[string]bool{}
	internalUsers := map[string]bool{"tagged-devices": true, "shared": true, "service": true}
	for e := range allEmails {
		userSet[e] = true
	}
	for _, u := range raw.Users {
		if u.LoginName != "" && !internalUsers[u.LoginName] && !emailRE.MatchString(u.LoginName) {
			userSet[u.LoginName] = true
		}
	}
	for _, d := range raw.Devices {
		if d.User != "" && !internalUsers[d.User] && !emailRE.MatchString(d.User) {
			userSet[d.User] = true
		}
	}
	users := sortedKeys(userSet)
	userN := 0
	for _, u := range users {
		addUnique(u, func(n int) string { return fmt.Sprintf("user%02d@example.com", n) }, &userN)
	}

	// Tags and groups from the policy, devices and settings.
	tagSet := map[string]bool{}
	for _, m := range findPrefixedTokens(tagRE, allText) {
		tagSet[m] = true
	}
	for _, d := range raw.Devices {
		for _, t := range d.Tags {
			if t != "" {
				tagSet[t] = true
			}
		}
	}
	tags := sortedKeys(tagSet)
	tagN := 0
	for _, t := range tags {
		addUnique(t, func(n int) string { return fmt.Sprintf("tag:group-%02d", n) }, &tagN)
	}
	groupSet := map[string]bool{}
	for _, m := range findPrefixedTokens(groupRE, allText) {
		groupSet[m] = true
	}
	groups := sortedKeys(groupSet)
	groupN := 0
	for _, g := range groups {
		addUnique(g, func(n int) string { return fmt.Sprintf("group:group-%02d", n) }, &groupN)
	}

	// IP addresses: device addresses plus any in policy/settings.
	ipSet := map[string]bool{}
	for _, d := range raw.Devices {
		for _, a := range d.Addresses {
			if a != "" {
				ipSet[a] = true
			}
		}
	}
	for _, m := range ipv4RE.FindAllString(allText, -1) {
		ipSet[m] = true
	}
	for _, m := range ipv6TailRE.FindAllString(allText, -1) {
		ipSet[m] = true
	}
	ips := sortedKeys(ipSet)
	nextV4, nextV6 := 11, 0x101
	for _, ip := range ips {
		addr, prefix, hasPrefix := strings.Cut(ip, "/")
		base, err := netip.ParseAddr(addr)
		if err != nil {
			for {
				cand := fmt.Sprintf("100.64.0.%d", nextV4)
				nextV4++
				if !taken[cand] {
					taken[cand] = true
					add(ip, cand)
					break
				}
			}
			continue
		}
		var synth string
		if base.Is4() {
			for {
				synth = fmt.Sprintf("100.64.0.%d", nextV4)
				nextV4++
				if !taken[synth] {
					break
				}
			}
		} else {
			for {
				synth = fmt.Sprintf("fd7a:115c:a1e0::%x", nextV6)
				nextV6++
				if !taken[synth] {
					break
				}
			}
		}
		taken[synth] = true
		if hasPrefix {
			synth += "/" + prefix
		}
		add(ip, synth)
	}

	// Devices: deterministic order by original name/hostname/id. Build the
	// output device records here so collisions stay consistent.
	type devSynth struct {
		raw    RawDevice
		name   string
		id     string
		nodeID string
	}
	devOrder := slices.Clone(raw.Devices)
	slices.SortFunc(devOrder, func(a, b RawDevice) int {
		return strings.Compare(a.Name+"\x00"+a.Hostname+"\x00"+a.ID, b.Name+"\x00"+b.Hostname+"\x00"+b.ID)
	})
	devs := make([]devSynth, 0, len(devOrder))
	devN := 0
	for _, d := range devOrder {
		devN++
		name := fmt.Sprintf("node-%02d", devN)
		for taken[name] {
			devN++
			name = fmt.Sprintf("node-%02d", devN)
		}
		taken[name] = true
		id := fmt.Sprintf("device-%04d", devN)
		for taken[id] {
			devN++
			id = fmt.Sprintf("device-%04d", devN)
		}
		taken[id] = true
		nodeID := fmt.Sprintf("node-%08d", devN)
		for taken[nodeID] {
			devN++
			nodeID = fmt.Sprintf("node-%08d", devN)
		}
		taken[nodeID] = true
		if d.Name != "" {
			add(d.Name, name)
		}
		if d.Hostname != "" {
			add(d.Hostname, name)
		}
		if d.ID != "" {
			add(d.ID, id)
		}
		if d.NodeID != "" {
			add(d.NodeID, nodeID)
		}
		if d.Created != "" {
			add(d.Created, "2026-01-01T00:00:00Z")
		}
		devs = append(devs, devSynth{raw: d, name: name, id: id, nodeID: nodeID})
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

	// Every arbitrary settings string becomes a deterministic placeholder
	// only in settings values and non-schema settings keys, unless it is only
	// email addresses (mapped to synthetic @example.com) or a known identity
	// already in the identity replacement map. Policy, devices and user
	// fields use identity replacements only, so settings enum values like
	// "admin" cannot corrupt autogroups or roles.
	settingPlaceholders := map[string]string{}
	settingN := 0
	for _, s := range sortedKeys(settingsStrings) {
		if onlyEmailsAndPunctuation(s) {
			continue
		}
		if _, already := repl[s]; already {
			continue
		}
		settingN++
		placeholder := fmt.Sprintf("synthetic-setting-%02d", settingN)
		for taken[placeholder] {
			settingN++
			placeholder = fmt.Sprintf("synthetic-setting-%02d", settingN)
		}
		taken[placeholder] = true
		settingPlaceholders[s] = placeholder
	}

	identityReplace := replacementFunc(repl)
	settingsRepl := make(map[string]string, len(repl)+len(settingPlaceholders))
	for k, v := range repl {
		settingsRepl[k] = v
	}
	for s, p := range settingPlaceholders {
		settingsRepl[s] = p
	}
	fullReplace := replacementFunc(settingsRepl)

	settingsAny, err := sanitizeSettings(settingsRaw, identityReplace, fullReplace, settingPlaceholders, true)
	if err != nil {
		return Fixture{}, err
	}
	settings := map[string]any{}
	if settingsAny != nil {
		if v, ok := settingsAny.(map[string]any); ok {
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
		Policy:   identityReplace(string(raw.Policy)),
		Devices:  []FixtureDevice{},
		Users:    []FixtureUser{},
		Settings: settings,
	}
	for _, ds := range devs {
		d := ds.raw
		fd := FixtureDevice{
			ID:         ds.id,
			NodeID:     ds.nodeID,
			Name:       ds.name,
			Hostname:   ds.name,
			Addresses:  make([]string, 0, len(d.Addresses)),
			Tags:       make([]string, 0, len(d.Tags)),
			User:       sanitizeUser(d.User, identityReplace, internalUsers),
			Authorized: d.Authorized,
			Created:    "2026-01-01T00:00:00Z",
		}
		for _, a := range d.Addresses {
			fd.Addresses = append(fd.Addresses, identityReplace(a))
		}
		for _, t := range d.Tags {
			fd.Tags = append(fd.Tags, identityReplace(t))
		}
		out.Devices = append(out.Devices, fd)
	}
	for i, u := range userOrder {
		n := i + 1
		login := ""
		if u.LoginName != "" {
			if internalUsers[u.LoginName] {
				login = u.LoginName
			} else {
				login = identityReplace(u.LoginName)
			}
		}
		role := u.Role
		if role != "" && !tailscaleUserRoles[role] {
			return Fixture{}, errors.New("sanitize: user role is not a documented Tailscale role; refusing")
		}
		out.Users = append(out.Users, FixtureUser{
			ID:          fmt.Sprintf("user-%04d", n),
			LoginName:   login,
			DisplayName: fmt.Sprintf("User %d", n),
			Role:        role,
		})
	}

	// Fail closed if any raw secret pattern, non-synthetic email, or
	// real-org value survived in the output.
	outJSON, err := json.Marshal(out)
	if err != nil {
		return Fixture{}, err
	}
	outStr := string(outJSON)
	if err := rejectSecrets(outStr, opts.Secrets); err != nil {
		return Fixture{}, fmt.Errorf("sanitize: output rejected: %w", err)
	}
	if err := checkSyntheticEmails(outStr); err != nil {
		return Fixture{}, err
	}
	if err := ValidateFixture(out); err != nil {
		return Fixture{}, err
	}
	// Settings-value placeholders are applied only inside settings. Fail
	// closed, without echoing the value, if any raw settings string of
	// length >= 4 survives in policy, devices or users, except documented
	// enum values that legitimately appear in autogroups and roles.
	var policyDevicesUsers strings.Builder
	policyDevicesUsers.WriteString(out.Policy)
	policyDevicesUsers.WriteByte(0)
	for _, d := range out.Devices {
		for _, v := range append([]string{d.ID, d.NodeID, d.Name, d.Hostname, d.User, d.Created}, append(d.Addresses, d.Tags...)...) {
			policyDevicesUsers.WriteString(v)
			policyDevicesUsers.WriteByte(0)
		}
	}
	for _, u := range out.Users {
		for _, v := range []string{u.ID, u.LoginName, u.DisplayName, u.Role} {
			policyDevicesUsers.WriteString(v)
			policyDevicesUsers.WriteByte(0)
		}
	}
	subject := policyDevicesUsers.String()
	for _, v := range sortedKeys(settingsStrings) {
		if len(v) < 4 || settingsOutputSafeValues[v] {
			continue
		}
		if strings.Contains(subject, v) {
			return Fixture{}, errors.New("sanitize: policy, devices or users still contains a raw settings value; refusing")
		}
	}
	// Check sensitive identities that must not survive. Raw settings
	// strings are covered by the check above, and a short raw setting
	// could be a substring of a synthetic @example.com address.
	realValues := map[string]bool{}
	addReal := func(v string) {
		if len(v) >= 4 {
			realValues[v] = true
		}
	}
	for _, v := range []string{raw.OrgID, raw.OrgName, raw.TailnetID, raw.TailnetDNSName, raw.TailnetDisplayName} {
		if v != "" && v != "Example Org" && v != "fixture.tailnet.example" && v != "fixture-tailnet" && v != "org-0000000000000001" && v != "tailnet-0000000000000001" {
			addReal(v)
		}
	}
	for _, v := range extras {
		addReal(v)
	}
	for _, e := range sortedKeys(allEmails) {
		addReal(e)
	}
	for _, u := range raw.Users {
		addReal(u.ID)
		addReal(u.LoginName)
		addReal(u.DisplayName)
	}
	for _, d := range raw.Devices {
		addReal(d.ID)
		addReal(d.NodeID)
		for _, a := range d.Addresses {
			// An address can be a prefix of another synthetic address, so
			// check it as a whole JSON string rather than a substring.
			if len(a) >= 4 && strings.Contains(outStr, `"`+a+`"`) {
				return Fixture{}, errors.New("sanitize: output still contains a raw address; refusing")
			}
		}
	}
	syntheticTargets := map[string]bool{}
	for _, v := range repl {
		syntheticTargets[v] = true
	}
	for v := range realValues {
		if syntheticTargets[v] {
			continue
		}
		if strings.Contains(outStr, v) {
			return Fixture{}, errors.New("sanitize: output still contains a real-org value; refusing")
		}
	}
	// Short device names/hostnames must not survive as exact JSON strings
	// in device records. Check devices only, so a documented user role that
	// equals a device name (for example "admin") is not a false positive.
	devicesJSON, err := json.Marshal(out.Devices)
	if err != nil {
		return Fixture{}, err
	}
	for _, d := range raw.Devices {
		for _, v := range []string{d.Name, d.Hostname} {
			if len(v) >= 2 && v != "node-01" && strings.Contains(string(devicesJSON), `"`+v+`"`) {
				return Fixture{}, errors.New("sanitize: output still contains a raw device name; refusing")
			}
		}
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

func isIdentifierRune(r rune) bool {
	return r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func identifierBefore(s string, i int) bool {
	if i <= 0 {
		return false
	}
	r, _ := utf8.DecodeLastRuneInString(s[:i])
	return isIdentifierRune(r)
}

// replacementFunc builds a single-pass replacer, longest raw value first, so
// a replacement's own text is never re-matched by a shorter raw token.
// autogroup:<name> tokens are copied verbatim, and tag:/group: raw tokens are
// replaced only when not preceded by an identifier character.
func replacementFunc(repl map[string]string) func(string) string {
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
	return func(s string) string {
		var b strings.Builder
		for i := 0; i < len(s); {
			if strings.HasPrefix(s[i:], "autogroup:") && !identifierBefore(s, i) {
				if loc := autogroupRE.FindStringIndex(s[i:]); loc != nil {
					b.WriteString(s[i : i+loc[1]])
					i += loc[1]
					continue
				}
			}
			matched := false
			for _, k := range keys {
				if !strings.HasPrefix(s[i:], k) {
					continue
				}
				if (strings.HasPrefix(k, "tag:") || strings.HasPrefix(k, "group:")) && identifierBefore(s, i) {
					continue
				}
				b.WriteString(repl[k])
				i += len(k)
				matched = true
				break
			}
			if matched {
				continue
			}
			r, size := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && size == 1 {
				b.WriteByte(s[i])
				i++
				continue
			}
			b.WriteString(s[i : i+size])
			i += size
		}
		return b.String()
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
