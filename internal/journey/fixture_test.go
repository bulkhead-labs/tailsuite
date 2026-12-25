package journey

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleRaw() RawFixture {
	return RawFixture{
		OrgID:          "org-real-1234567890",
		OrgName:        "Acme Example Networks",
		TailnetID:      "tailnet-real-999999",
		TailnetDNSName: "acme-example.ts.net",
		Policy: []byte(`// Synthetic test policy for sanitizer.
{
  "groups": {"group:engineering": ["alice@acme-example.com", "bob@acme-example.com"]},
  "tagOwners": {"tag:prod": [], "tag:db": []},
  "grants": [
    {"src": ["group:engineering"], "dst": ["tag:prod"], "ip": ["tcp:80"]},
    {"src": ["tag:prod"], "dst": ["tag:db"], "ip": ["tcp:5432"]},
    {"src": ["alice@acme-example.com"], "dst": ["100.77.0.5"], "ip": ["*"]}
  ]
}
`),
		Devices: []RawDevice{
			{
				ID: "dev-real-0001", NodeID: "n-real-0001", Name: "real-laptop", Hostname: "real-laptop",
				Addresses: []string{"100.77.0.5", "fd7a:115c:a1e0::99"},
				Tags:      []string{"tag:prod"}, User: "alice@acme-example.com", Authorized: true,
				Created: "2026-12-20T10:11:12Z",
			},
			{
				ID: "dev-real-0002", NodeID: "n-real-0002", Name: "real-db", Hostname: "real-db",
				Addresses: []string{"100.77.0.9"},
				Tags:      []string{"tag:db"}, User: "tagged-devices", Authorized: true,
				Created: "2026-12-20T10:12:12Z",
			},
		},
		Users: []RawUser{
			{ID: "usr-real-1", LoginName: "alice@acme-example.com", DisplayName: "Alice Realname", Role: "admin"},
			{ID: "usr-real-2", LoginName: "bob@acme-example.com", DisplayName: "Bob Realname", Role: "member"},
		},
		Settings: map[string]any{
			"dnsName":  "acme-example.ts.net",
			"owner":    "alice@acme-example.com",
			"outsider": "outside-only@acme-example.com",
			"org":      "Acme Example Networks",
			"note":     "Reach outsidereview@acme-example.com for access",
			"nested":   map[string]any{"address": "100.77.0.5", "count": 2},
		},
	}
}

func TestSanitizeReplacesEverythingDeterministically(t *testing.T) {
	opts := SanitizeOptions{
		Recorded: true,
		Source:   FixtureAPISource,
		Secrets:  []string{"super-secret-oauth-value"},
	}
	a, err := Sanitize(sampleRaw(), opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Sanitize(sampleRaw(), opts)
	if err != nil {
		t.Fatal(err)
	}
	aj, _ := json.Marshal(a)
	bj, _ := json.Marshal(b)
	if string(aj) != string(bj) {
		t.Errorf("sanitize isn't deterministic:\n%s\n%s", aj, bj)
	}
	out := string(aj)
	for _, real := range []string{
		"org-real-1234567890", "Acme Example", "tailnet-real-999999", "acme-example.ts.net",
		"alice@acme-example.com", "bob@acme-example.com", "outside-only@acme-example.com",
		"outsidereview@acme-example.com", "real-laptop", "real-db",
		"dev-real-0001", "n-real-0001", "100.77.0.5", "100.77.0.9", "fd7a:115c:a1e0::99",
		"Alice Realname", "2026-12-20T10:11:12Z",
	} {
		if strings.Contains(out, real) {
			t.Errorf("sanitized output still contains %q:\n%s", real, out)
		}
	}
	for _, want := range []string{
		"tag:group-01", "group:group-01", "user01@example.com", "100.64.0.11",
		"node-01", "device-0001", "fixture.tailnet.example",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("sanitized output lacks %q:\n%s", want, out)
		}
	}
	emails := emailRE.FindAllString(out, -1)
	if len(emails) == 0 {
		t.Errorf("sanitized output has no synthetic emails: %s", out)
	}
	for _, e := range emails {
		if !syntheticEmailRE.MatchString(e) {
			t.Errorf("sanitized output contains non-synthetic email %q", e)
		}
	}
	if a.Devices[0].User != "tagged-devices" && a.Devices[0].User == "" {
		t.Errorf("device user = %q", a.Devices[0].User)
	}
}

func TestSanitizeRejectsSecretsAndRealValues(t *testing.T) {
	cases := map[string]func(*RawFixture, *SanitizeOptions){
		"auth key in policy": func(r *RawFixture, _ *SanitizeOptions) {
			r.Policy = []byte(`{"grants": [], "note": "tskey-auth-k1234567890"}`)
		},
		"secret field": func(r *RawFixture, _ *SanitizeOptions) {
			r.Settings["client_secret"] = "abc"
		},
		"known secret": func(r *RawFixture, o *SanitizeOptions) {
			o.Secrets = []string{"oauth-secret-xyz"}
			r.Policy = []byte(`{"grants": [], "note": "oauth-secret-xyz"}`)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			raw := sampleRaw()
			opts := SanitizeOptions{Recorded: true, Source: FixtureAPISource}
			mutate(&raw, &opts)
			if _, err := Sanitize(raw, opts); err == nil {
				t.Fatal("sanitize accepted forbidden input")
			} else {
				for _, real := range []string{"tskey-auth-k1234567890", "oauth-secret-xyz"} {
					if strings.Contains(err.Error(), real) {
						t.Errorf("error leaks raw value: %v", err)
					}
				}
			}
		})
	}
}

func TestSanitizeSettingsOnlyEmailAndOrgName(t *testing.T) {
	raw := RawFixture{
		OrgID:   "org-hidden-real-999",
		OrgName: "Hidden Real Org Name 42",
		Policy:  []byte(`{"tagOwners": {}, "grants": []}`),
		Settings: map[string]any{
			"owner":   "outsider@acme-example.com",
			"contact": "Reach outsider@acme-example.com or Hidden Real Org Name 42",
			"org":     "Hidden Real Org Name 42",
			"nested": map[string]any{
				"email": "second.Outsider@Acme-Example.com",
				"note":  "arbitrary real organization text",
			},
			"items":         []any{"third@acme-example.com", "Hidden Real Org Name 42"},
			"stringSlice":   []string{"fourth@acme-example.com", "plain text"},
			"stringMapping": map[string]string{"org": "Hidden Real Org Name 42"},
		},
	}
	out, err := Sanitize(raw, SanitizeOptions{Recorded: true, Source: FixtureAPISource})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	text := string(b)
	for _, forbidden := range []string{
		"acme-example.com", "outsider", "Hidden Real Org Name 42", "org-hidden-real-999",
		"arbitrary real organization text", "second.Outsider", "third@", "fourth@",
	} {
		if strings.Contains(text, forbidden) {
			t.Errorf("sanitized output still contains %q:\n%s", forbidden, text)
		}
	}
	emails := emailRE.FindAllString(text, -1)
	if len(emails) == 0 {
		t.Fatalf("settings-only emails produced no synthetic emails: %s", text)
	}
	for _, e := range emails {
		if !syntheticEmailRE.MatchString(e) {
			t.Errorf("non-synthetic email in output: %q", e)
		}
	}
	if !strings.Contains(text, "synthetic-setting-") {
		t.Errorf("arbitrary settings strings weren't replaced: %s", text)
	}
}

func TestSanitizeSettingsSchemaEnumValues(t *testing.T) {
	roles := []string{"admin", "member", "none"}
	routes := []string{"active-passive-failover", "regional-routing", "regional-routing-failover", "magicroute"}
	for _, role := range roles {
		for _, route := range routes {
			t.Run(role+"/"+route, func(t *testing.T) {
				raw := RawFixture{
					Policy: []byte(`{"tagOwners": {}, "grants": []}`),
					Settings: map[string]any{
						"aclsExternallyManagedOn":                false,
						"aclsExternalLink":                       "https://example.invalid/acls/AcmeExampleNetworksACL",
						"devicesApprovalOn":                      true,
						"devicesAutoUpdatesOn":                   false,
						"devicesKeyDurationDays":                 180,
						"usersApprovalOn":                        false,
						"usersRoleAllowedToJoinExternalTailnets": role,
						"networkFlowLoggingOn":                   false,
						"regionalRoutingOn":                      false,
						"postureIdentityCollectionOn":            false,
						"httpsEnabled":                           false,
						"routeSelection":                         route,
						"adminConsoleSessionTimeoutMinutes":      0,
					},
				}
				opts := SanitizeOptions{Recorded: true, Source: FixtureAPISource}
				a, err := Sanitize(raw, opts)
				if err != nil {
					t.Fatalf("Sanitize refused documented settings schema (%s/%s): %v", role, route, err)
				}
				b, err := Sanitize(raw, opts)
				if err != nil {
					t.Fatal(err)
				}
				aj, _ := json.Marshal(a)
				bj, _ := json.Marshal(b)
				if string(aj) != string(bj) {
					t.Fatalf("sanitize settings schema not deterministic:\n%s\n%s", aj, bj)
				}
				for key := range tailnetSettingsKeys {
					if _, ok := a.Settings[key]; !ok {
						t.Errorf("schema key %s was lost: %s", key, aj)
					}
				}
				if got := a.Settings["devicesKeyDurationDays"]; got != float64(180) {
					t.Errorf("settings[devicesKeyDurationDays] = %v, want 180", got)
				}
				if got := a.Settings["adminConsoleSessionTimeoutMinutes"]; got != float64(0) {
					t.Errorf("settings[adminConsoleSessionTimeoutMinutes] = %v, want 0", got)
				}
				if got := a.Settings["usersApprovalOn"]; got != false {
					t.Errorf("settings[usersApprovalOn] = %v, want false", got)
				}
				if got := a.Settings["devicesApprovalOn"]; got != true {
					t.Errorf("settings[devicesApprovalOn] = %v, want true", got)
				}
				for _, key := range []string{"usersRoleAllowedToJoinExternalTailnets", "routeSelection", "aclsExternalLink"} {
					value, _ := a.Settings[key].(string)
					if !strings.HasPrefix(value, "synthetic-setting-") {
						t.Errorf("settings[%s] = %q, want synthetic placeholder", key, value)
					}
				}
				out := string(aj)
				for _, rawValue := range []string{`"` + role + `"`, `"` + route + `"`, "AcmeExampleNetworksACL"} {
					if strings.Contains(out, rawValue) {
						t.Errorf("sanitized output still contains raw settings value %s: %s", rawValue, out)
					}
				}
			})
		}
	}
}

func TestSanitizeRejectsSettingsKeyContainingSettingsValue(t *testing.T) {
	cases := map[string]map[string]any{
		"top-level unknown key": {
			"HiddenCorp-policy": true,
			"org":               "HiddenCorp",
		},
		"nested unknown key": {
			"nested": map[string]any{
				"HiddenCorp-policy": true,
				"org":               "HiddenCorp",
			},
		},
	}
	for name, settings := range cases {
		t.Run(name, func(t *testing.T) {
			raw := RawFixture{
				OrgID:    "org-hidden-real-1",
				Policy:   []byte(`{"tagOwners": {}, "grants": []}`),
				Settings: settings,
			}
			_, err := Sanitize(raw, SanitizeOptions{Recorded: true, Source: FixtureAPISource})
			if err == nil {
				t.Fatal("sanitize accepted a settings key containing a settings value")
			}
			if !strings.Contains(err.Error(), "unsafe or identifying key") {
				t.Errorf("error = %v, want unsafe or identifying key rejection", err)
			}
			if strings.Contains(err.Error(), "HiddenCorp") {
				t.Errorf("error leaks raw settings value: %v", err)
			}
		})
	}
}

func TestSanitizeRejectsIdentifyingSettingsKeys(t *testing.T) {
	cases := map[string]struct {
		mutate func(*RawFixture, *SanitizeOptions)
		want   string
	}{
		"sensitive key": {
			mutate: func(r *RawFixture, _ *SanitizeOptions) { r.Settings["api_key"] = "abc" },
			want:   "secret or credential key",
		},
		"email key": {
			mutate: func(r *RawFixture, _ *SanitizeOptions) { r.Settings["owner@acme-example.com"] = "x" },
			want:   "unsafe or identifying key",
		},
		"unsafe key": {
			mutate: func(r *RawFixture, _ *SanitizeOptions) { r.Settings["bad key"] = "x" },
			want:   "unsafe or identifying key",
		},
		"device identity in key": {
			mutate: func(r *RawFixture, _ *SanitizeOptions) { r.Settings["dev-real-0001-owner"] = "x" },
			want:   "unsafe or identifying key",
		},
		"user identity in key": {
			mutate: func(r *RawFixture, _ *SanitizeOptions) { r.Settings["usr-real-1-owner"] = "x" },
			want:   "unsafe or identifying key",
		},
		"org identity in key": {
			mutate: func(r *RawFixture, _ *SanitizeOptions) { r.Settings["org-real-1234567890-owner"] = "x" },
			want:   "unsafe or identifying key",
		},
		"tailnet identity in key": {
			mutate: func(r *RawFixture, _ *SanitizeOptions) { r.Settings["tailnet-real-999999-owner"] = "x" },
			want:   "unsafe or identifying key",
		},
		"dns identity in key": {
			mutate: func(r *RawFixture, _ *SanitizeOptions) { r.Settings["acme-example.ts.net-owner"] = "x" },
			want:   "unsafe or identifying key",
		},
		"display name identity in key": {
			mutate: func(r *RawFixture, _ *SanitizeOptions) {
				r.TailnetDisplayName = "real-tailnet-name"
				r.Settings["real-tailnet-name-owner"] = "x"
			},
			want: "unsafe or identifying key",
		},
		"hostname identity in key": {
			mutate: func(r *RawFixture, _ *SanitizeOptions) { r.Settings["real-laptop-owner"] = "x" },
			want:   "unsafe or identifying key",
		},
		"extra real value in key": {
			mutate: func(r *RawFixture, o *SanitizeOptions) {
				o.ExtraRealValues = []string{"SecretCorp"}
				r.Settings["SecretCorp-owner"] = "x"
			},
			want: "unsafe or identifying key",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			raw := sampleRaw()
			opts := SanitizeOptions{Recorded: true, Source: FixtureAPISource}
			tc.mutate(&raw, &opts)
			_, err := Sanitize(raw, opts)
			if err == nil {
				t.Fatal("sanitize accepted an identifying settings key")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
			for _, rawValue := range []string{
				"dev-real-0001", "usr-real-1", "org-real-1234567890", "SecretCorp",
				"owner@acme-example.com", "bad key", "tailnet-real-999999",
				"acme-example.ts.net", "real-tailnet-name", "real-laptop",
			} {
				if strings.Contains(err.Error(), rawValue) {
					t.Errorf("error leaks raw value %q: %v", rawValue, err)
				}
			}
		})
	}
}

func TestSanitizePreservesAutogroupsAndRoles(t *testing.T) {
	raw := RawFixture{
		OrgID:              "org-real-1234",
		OrgName:            "Hidden Corp",
		TailnetID:          "tailnet-real-9999",
		TailnetDNSName:     "hidden-corp.ts.net",
		TailnetDisplayName: "hidden-corp",
		Policy: []byte(`// org-real-1234 Hidden Corp policy; mytag:foo notag:bar
{
  "groups": {"group:engineering": ["alice@acme-example.com"]},
  "tagOwners": {
    "tag:app": ["autogroup:admin"],
    "tag:db": ["autogroup:admin"]
  },
  "grants": [
    {
      "src": [
        "autogroup:admin", "autogroup:member", "autogroup:self",
        "autogroup:tagged-devices", "autogroup:shared",
        "group:engineering", "tag:app"
      ],
      "dst": ["tag:db"],
      "ip": ["*"]
    },
    {"src": ["tag:app"], "dst": ["tag:db"], "ip": ["tcp:5432"]}
  ],
  "tests": [
    {"src": "autogroup:member", "dst": "tag:db", "ip": ["tcp:5432"], "allow": true}
  ]
}
`),
		Devices: []RawDevice{
			{
				ID: "dev-real-0001", NodeID: "n-real-0001", Name: "real-laptop", Hostname: "real-laptop",
				Addresses: []string{"100.77.0.5"}, Tags: []string{"tag:app"},
				User: "alice@acme-example.com", Authorized: true, Created: "2026-12-20T10:11:12Z",
			},
		},
		Users: []RawUser{
			{ID: "usr-real-1", LoginName: "alice@acme-example.com", DisplayName: "Alice Realname", Role: "admin"},
			{ID: "usr-real-2", LoginName: "bob@acme-example.com", DisplayName: "Bob Realname", Role: "member"},
		},
		Settings: map[string]any{
			"adminConsoleSessionTimeoutMinutes":      0,
			"usersRoleAllowedToJoinExternalTailnets": "admin",
			"routeSelection":                         "regional-routing",
			"aclsExternalLink":                       "https://example.invalid/acls/HiddenCorpACL",
			"note":                                   "member",
		},
	}
	opts := SanitizeOptions{Recorded: true, Source: FixtureAPISource}
	a, err := Sanitize(raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Sanitize(raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	aj, _ := json.Marshal(a)
	bj, _ := json.Marshal(b)
	if string(aj) != string(bj) {
		t.Fatalf("sanitize not deterministic:\n%s\n%s", aj, bj)
	}
	out := string(aj)
	for _, autogroup := range []string{
		"autogroup:admin", "autogroup:member", "autogroup:self",
		"autogroup:tagged-devices", "autogroup:shared",
	} {
		if !strings.Contains(a.Policy, autogroup) {
			t.Errorf("policy lost %s:\n%s", autogroup, a.Policy)
		}
	}
	for _, want := range []string{"mytag:foo", "notag:bar", "Example Org", "group:group-01", "tag:group-01", "tag:group-02"} {
		if !strings.Contains(a.Policy, want) {
			t.Errorf("policy lacks %q:\n%s", want, a.Policy)
		}
	}
	if strings.Contains(a.Policy, "synthetic-setting") {
		t.Errorf("settings placeholder leaked into policy:\n%s", a.Policy)
	}
	if strings.Contains(a.Policy, "autogroup:group-") {
		t.Errorf("autogroup corrupted in policy:\n%s", a.Policy)
	}
	if strings.Contains(out, "tag:group-03") {
		t.Errorf("custom mytag/notag token was sanitized as a tag: %s", out)
	}
	for _, forbidden := range []string{
		"org-real-1234", "Hidden Corp", "tailnet-real-9999", "hidden-corp.ts.net",
		"hidden-corp", "alice@acme-example.com", "bob@acme-example.com",
		"Alice Realname", "Bob Realname", "real-laptop", "dev-real-0001",
		"n-real-0001", "100.77.0.5", "HiddenCorpACL", "group:engineering",
		"tag:app", "tag:db",
	} {
		if strings.Contains(out, forbidden) {
			t.Errorf("sanitized output still contains %q:\n%s", forbidden, out)
		}
	}
	if len(a.Users) != 2 {
		t.Fatalf("users = %+v", a.Users)
	}
	if a.Users[0].Role != "admin" || a.Users[1].Role != "member" {
		t.Errorf("user roles = %q, %q; want admin, member", a.Users[0].Role, a.Users[1].Role)
	}
	for _, key := range []string{
		"usersRoleAllowedToJoinExternalTailnets", "routeSelection", "aclsExternalLink", "note",
	} {
		value, _ := a.Settings[key].(string)
		if !strings.HasPrefix(value, "synthetic-setting-") {
			t.Errorf("settings[%s] = %q, want synthetic placeholder", key, value)
		}
	}
}

func TestTailnetSettingsKeysAllowlist(t *testing.T) {
	documented := []string{
		"aclsExternallyManagedOn",
		"aclsExternalLink",
		"devicesApprovalOn",
		"devicesAutoUpdatesOn",
		"devicesKeyDurationDays",
		"usersApprovalOn",
		"usersRoleAllowedToJoinExternalTailnets",
		"networkFlowLoggingOn",
		"regionalRoutingOn",
		"postureIdentityCollectionOn",
		"httpsEnabled",
		"routeSelection",
		"adminConsoleSessionTimeoutMinutes",
	}
	if len(tailnetSettingsKeys) != len(documented) {
		t.Errorf("tailnetSettingsKeys has %d keys, want %d documented keys", len(tailnetSettingsKeys), len(documented))
	}
	for _, key := range documented {
		if !tailnetSettingsKeys[key] {
			t.Errorf("tailnetSettingsKeys is missing documented key %q", key)
		}
	}
}

func TestSanitizeRejectsNestedSchemaKeyWithSettingsValue(t *testing.T) {
	raw := RawFixture{
		Policy: []byte(`{"tagOwners": {}, "grants": []}`),
		Settings: map[string]any{
			"nested": map[string]any{
				"adminConsoleSessionTimeoutMinutes": "admin",
			},
		},
	}
	_, err := Sanitize(raw, SanitizeOptions{Recorded: true, Source: FixtureAPISource})
	if err == nil {
		t.Fatal("sanitize accepted a nested schema key containing a settings value")
	}
	if !strings.Contains(err.Error(), "unsafe or identifying key") {
		t.Errorf("error = %v, want unsafe or identifying key rejection", err)
	}
	if strings.Contains(err.Error(), "admin") {
		t.Errorf("error leaks raw value: %v", err)
	}
}

func TestSanitizeRejectsSchemaKeyContainingIdentity(t *testing.T) {
	raw := sampleRaw()
	raw.Devices[0].Hostname = "admin"
	raw.Settings["adminConsoleSessionTimeoutMinutes"] = 0
	_, err := Sanitize(raw, SanitizeOptions{Recorded: true, Source: FixtureAPISource})
	if err == nil {
		t.Fatal("sanitize accepted a schema key containing a device identity")
	}
	if !strings.Contains(err.Error(), "unsafe or identifying key") {
		t.Errorf("error = %v, want unsafe or identifying key rejection", err)
	}
	if strings.Contains(err.Error(), "admin") {
		t.Errorf("error leaks raw identity: %v", err)
	}
}

func TestSanitizeRejectsSettingsValueSurvivingOutsideSettings(t *testing.T) {
	cases := map[string]struct {
		raw       RawFixture
		forbidden []string
	}{
		"org in policy": {
			raw: RawFixture{
				OrgID:    "org-hidden-1",
				Policy:   []byte("{\"tagOwners\": {}, \"grants\": []}\n// HiddenCorp production policy\n"),
				Settings: map[string]any{"org": "HiddenCorp"},
			},
			forbidden: []string{"HiddenCorp"},
		},
		"aclsExternalLink in policy": {
			raw: RawFixture{
				OrgID:    "org-hidden-1",
				Policy:   []byte("{\"tagOwners\": {}, \"grants\": []}\n// https://acls.example.invalid/HiddenCorp\n"),
				Settings: map[string]any{"aclsExternalLink": "https://acls.example.invalid/HiddenCorp"},
			},
			forbidden: []string{"https://acls.example.invalid/HiddenCorp", "HiddenCorp", "acls.example.invalid"},
		},
		"unknown role": {
			raw: RawFixture{
				Policy: []byte(`{"tagOwners": {}, "grants": []}`),
				Users: []RawUser{{
					ID: "usr-hidden-1", LoginName: "alice@acme-example.com",
					DisplayName: "Alice Hidden", Role: "HiddenCorp-admin",
				}},
				Settings: map[string]any{},
			},
			forbidden: []string{"HiddenCorp", "HiddenCorp-admin"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Sanitize(tc.raw, SanitizeOptions{Recorded: true, Source: FixtureAPISource})
			if err == nil {
				t.Fatal("sanitize accepted a raw settings value outside settings")
			}
			for _, bad := range tc.forbidden {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("error leaks raw value %q: %v", bad, err)
				}
			}
		})
	}
}

func TestSanitizeAutogroupsSurviveGroupCollisions(t *testing.T) {
	raw := RawFixture{
		Policy: []byte(`{
  "groups": {
    "group:admin": ["alice@acme-example.com"],
    "group:member": ["alice@acme-example.com"]
  },
  "grants": [
    {
      "src": ["autogroup:admin", "autogroup:member", "group:admin", "group:member"],
      "dst": ["autogroup:self"],
      "ip": ["*"]
    }
  ]
}`),
		Settings: map[string]any{"routeSelection": "magicroute"},
	}
	out, err := Sanitize(raw, SanitizeOptions{Recorded: true, Source: FixtureAPISource})
	if err != nil {
		t.Fatal(err)
	}
	for _, autogroup := range []string{"autogroup:admin", "autogroup:member", "autogroup:self"} {
		if !strings.Contains(out.Policy, autogroup) {
			t.Errorf("policy lost %s: %s", autogroup, out.Policy)
		}
	}
	if strings.Contains(out.Policy, "autogroup:group-") {
		t.Errorf("autogroup corrupted by group replacement: %s", out.Policy)
	}
	gotGroups := map[string]bool{}
	for _, token := range findPrefixedTokens(groupRE, out.Policy) {
		gotGroups[token] = true
	}
	for _, want := range []string{"group:group-01", "group:group-02"} {
		if !gotGroups[want] {
			t.Errorf("groups lack %q: %v (policy: %s)", want, gotGroups, out.Policy)
		}
	}
	if len(gotGroups) != 2 {
		t.Errorf("groups = %v, want group:group-01 and group:group-02 (policy: %s)", gotGroups, out.Policy)
	}
}

func TestSanitizeAutogroupsAndRolesSurviveIdentityCollisions(t *testing.T) {
	raw := RawFixture{
		Policy: []byte(`{
  "tagOwners": {"tag:app": []},
  "grants": [
    {"src": ["autogroup:admin", "autogroup:member"], "dst": ["tag:app"], "ip": ["*"]}
  ]
}`),
		Devices: []RawDevice{{
			ID: "dev-real-1", NodeID: "n-real-1", Name: "admin", Hostname: "admin",
			Addresses: []string{"100.77.0.5"}, Tags: []string{"tag:app"},
			User: "alice@acme-example.com", Authorized: true, Created: "2026-12-20T10:11:12Z",
		}},
		Users: []RawUser{{
			ID: "usr-real-1", LoginName: "alice@acme-example.com",
			DisplayName: "Alice Realname", Role: "admin",
		}},
		Settings: map[string]any{"routeSelection": "magicroute"},
	}
	out, err := Sanitize(raw, SanitizeOptions{Recorded: true, Source: FixtureAPISource})
	if err != nil {
		t.Fatal(err)
	}
	for _, autogroup := range []string{"autogroup:admin", "autogroup:member"} {
		if !strings.Contains(out.Policy, autogroup) {
			t.Errorf("policy lost %s: %s", autogroup, out.Policy)
		}
	}
	if strings.Contains(out.Policy, "autogroup:node-") {
		t.Errorf("autogroup corrupted by hostname identity: %s", out.Policy)
	}
	if len(out.Devices) != 1 || out.Devices[0].Name != "node-01" || out.Devices[0].Hostname != "node-01" {
		t.Errorf("devices = %+v, want sanitized node-01", out.Devices)
	}
	if len(out.Users) != 1 || out.Users[0].Role != "admin" {
		t.Errorf("users = %+v, want role admin preserved", out.Users)
	}
}

func TestSanitizeTagBoundaries(t *testing.T) {
	raw := RawFixture{
		Policy: []byte(`{
  "tagOwners": {"tag:foo": []},
  "grants": [
    {"src": ["tag:foo"], "dst": ["tag:foo"], "ip": ["*"]}
  ]
}
// mytag:foo notag:foo owner:tag:colon -tag:dash
`),
		Settings: map[string]any{"routeSelection": "magicroute"},
	}
	out, err := Sanitize(raw, SanitizeOptions{Recorded: true, Source: FixtureAPISource})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mytag:foo", "notag:foo", "owner:tag:group-01", "-tag:group-02"} {
		if !strings.Contains(out.Policy, want) {
			t.Errorf("policy lacks %q: %s", want, out.Policy)
		}
	}
	gotTags := map[string]bool{}
	for _, token := range findPrefixedTokens(tagRE, out.Policy) {
		gotTags[token] = true
	}
	for _, want := range []string{"tag:group-01", "tag:group-02", "tag:group-03"} {
		if !gotTags[want] {
			t.Errorf("tags lack %q: %v (policy: %s)", want, gotTags, out.Policy)
		}
	}
	if len(gotTags) != 3 {
		t.Errorf("tags = %v, want tag:group-01..03 (policy: %s)", gotTags, out.Policy)
	}
}

func TestSanitizeUserRoles(t *testing.T) {
	roles := []string{"owner", "admin", "member", "it-admin", "network-admin", "billing-admin", "auditor"}
	logins := []string{
		"r1@acme-example.com", "r2@acme-example.com", "r3@acme-example.com",
		"r4@acme-example.com", "r5@acme-example.com", "r6@acme-example.com",
		"r7@acme-example.com",
	}
	users := make([]RawUser, 0, len(roles))
	for i, role := range roles {
		users = append(users, RawUser{
			ID: "usr-real-" + string(rune('1'+i)), LoginName: logins[i],
			DisplayName: "User " + string(rune('A'+i)), Role: role,
		})
	}
	raw := RawFixture{
		Policy:   []byte(`{"tagOwners": {}, "grants": []}`),
		Users:    users,
		Settings: map[string]any{},
	}
	out, err := Sanitize(raw, SanitizeOptions{Recorded: true, Source: FixtureAPISource})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Users) != len(roles) {
		t.Fatalf("users = %+v, want %d", out.Users, len(roles))
	}
	for i, role := range roles {
		if out.Users[i].Role != role {
			t.Errorf("users[%d].Role = %q, want %q", i, out.Users[i].Role, role)
		}
	}
	for _, role := range []string{"HiddenCorp-admin", "root", "Admin"} {
		raw := RawFixture{
			Policy: []byte(`{"tagOwners": {}, "grants": []}`),
			Users: []RawUser{{
				ID: "usr-real-1", LoginName: "alice@acme-example.com",
				DisplayName: "Alice Realname", Role: role,
			}},
			Settings: map[string]any{},
		}
		_, err := Sanitize(raw, SanitizeOptions{Recorded: true, Source: FixtureAPISource})
		if err == nil {
			t.Errorf("sanitize accepted unknown role %q", role)
			continue
		}
		if strings.Contains(err.Error(), role) || strings.Contains(err.Error(), "HiddenCorp") {
			t.Errorf("error leaks unknown role %q: %v", role, err)
		}
	}
}

func TestSanitizeExtraEmailUsesUserMapping(t *testing.T) {
	raw := RawFixture{
		Policy: []byte(`{"tagOwners": {}, "grants": []}`),
		Settings: map[string]any{
			"alpha":   "alpha@acme-example.com",
			"middle":  "extra@acme-example.com",
			"zeta":    "zeta@acme-example.com",
			"spaces":  "   ",
			"slash":   "/",
			"dash":    "-",
			"punct":   " ,;: - ",
			"nothing": "",
		},
	}
	opts := SanitizeOptions{Recorded: true, Source: FixtureAPISource, ExtraRealValues: []string{"extra@acme-example.com"}}
	a, err := Sanitize(raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Sanitize(raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	aj, _ := json.Marshal(a)
	bj, _ := json.Marshal(b)
	if string(aj) != string(bj) {
		t.Fatalf("sanitize extra email not deterministic:\n%s\n%s", aj, bj)
	}
	settings := a.Settings
	for key, want := range map[string]string{
		"alpha":  "user01@example.com",
		"middle": "user02@example.com",
		"zeta":   "user03@example.com",
	} {
		if got, _ := settings[key].(string); got != want {
			t.Errorf("settings[%s] = %q, want %q (no userNN index may be consumed by identities)", key, got, want)
		}
	}
	for key, got := range settings {
		if key == "alpha" || key == "middle" || key == "zeta" {
			continue
		}
		switch key {
		case "nothing":
			if got != "" {
				t.Errorf("settings[%s] = %q, want empty string kept", key, got)
			}
		default:
			text, _ := got.(string)
			if !strings.HasPrefix(text, "synthetic-setting-") {
				t.Errorf("settings[%s] = %q, want a synthetic placeholder", key, got)
			}
		}
	}
	out := string(aj)
	if strings.Contains(out, "synthetic-identity-") {
		t.Errorf("extra email was mapped as an identity instead of a user: %s", out)
	}
	for _, email := range emailRE.FindAllString(out, -1) {
		if !syntheticEmailRE.MatchString(email) {
			t.Errorf("non-synthetic email in output: %q", email)
		}
	}
}

func TestSanitizeFailsClosedOnSurvivingRealValue(t *testing.T) {
	raw := RawFixture{
		OrgID:    "org-real-synthetic-check",
		OrgName:  "Example Corp",
		Policy:   []byte(`{"tagOwners": {}, "grants": []}`),
		Settings: map[string]any{"owner": "outsider@acme-example.com"},
	}
	// The literal "user01" is an extra real value that is a substring of the
	// synthetic output email user01@example.com; the final fail-closed check
	// must reject it rather than emit output.
	_, err := Sanitize(raw, SanitizeOptions{
		Recorded:        true,
		Source:          FixtureAPISource,
		ExtraRealValues: []string{"user01"},
	})
	if err == nil {
		t.Fatal("Sanitize accepted output containing a surviving real-org value")
	}
	if !strings.Contains(err.Error(), "real-org value") {
		t.Errorf("error = %v, want fail-closed real-org value rejection", err)
	}
	if strings.Contains(err.Error(), "user01") {
		t.Errorf("error leaks the raw real value: %v", err)
	}
}

func TestValidateFixtureRejectsNonSyntheticEmail(t *testing.T) {
	f := Fixture{
		Schema:     FixtureSchema,
		Version:    FixtureVersion,
		Provenance: Provenance{Recorded: true, Source: FixtureAPISource, Sanitizer: FixtureSanitizer},
		Policy:     `{"grants": []}`,
		Devices:    []FixtureDevice{},
		Users:      []FixtureUser{},
		Settings:   map[string]any{"owner": "outsider@acme-example.com"},
	}
	if err := ValidateFixture(f); err == nil {
		t.Fatal("ValidateFixture accepted a non-synthetic email")
	}
	if err := checkSyntheticEmails("user01@example.com"); err != nil {
		t.Errorf("synthetic email rejected: %v", err)
	}
	if err := checkSyntheticEmails("outsider@acme-example.com"); err == nil {
		t.Error("non-synthetic email accepted")
	}
}

func TestCommittedRecordedFixture(t *testing.T) {
	dir := filepath.Join("..", "..", "tests", "journey", "fixtures", "prod")
	f, err := LoadFixture(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !f.Provenance.Recorded || f.Provenance.Source != FixtureAPISource {
		t.Errorf("committed fixture provenance = %+v, want sanitized API recording", f.Provenance)
	}
	if !strings.Contains(f.Provenance.Note, "Sanitized recording") {
		t.Errorf("recorded note = %q", f.Provenance.Note)
	}
	if f.Policy == "" || len(f.Settings) == 0 {
		t.Errorf("recorded fixture is missing sections: %+v", f)
	}
	if _, err := NormalizedJSON(f); err != nil {
		t.Fatal(err)
	}
}

type fakeSource struct {
	meta     FixtureMeta
	policy   []byte
	devices  []RawDevice
	users    []RawUser
	settings map[string]any
}

func (f fakeSource) Meta() FixtureMeta                                { return f.meta }
func (f fakeSource) Policy(context.Context) ([]byte, error)           { return f.policy, nil }
func (f fakeSource) Devices(context.Context) ([]RawDevice, error)     { return f.devices, nil }
func (f fakeSource) Users(context.Context) ([]RawUser, error)         { return f.users, nil }
func (f fakeSource) Settings(context.Context) (map[string]any, error) { return f.settings, nil }

func newFakeSource() fakeSource {
	raw := sampleRaw()
	return fakeSource{
		meta: FixtureMeta{
			OrgID: raw.OrgID, OrgName: raw.OrgName,
			TailnetID: raw.TailnetID, TailnetDNSName: raw.TailnetDNSName,
			Secrets: []string{"super-secret-oauth-value"},
		},
		policy: raw.Policy, devices: raw.Devices, users: raw.Users, settings: raw.Settings,
	}
}

func writeFixtureDir(t *testing.T, f Fixture) string {
	t.Helper()
	dir := t.TempDir()
	b, err := NormalizedJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, FixtureFileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRecordFromSourceSeedCandidateAndCompare(t *testing.T) {
	// Build an unrecorded seed fixture from the committed fixture's shape;
	// the committed fixture itself is the recorded recording now.
	seedDir := t.TempDir()
	seed, err := LoadFixture(filepath.Join("..", "..", "tests", "journey", "fixtures", "prod"))
	if err != nil {
		t.Fatal(err)
	}
	seed.Provenance = Provenance{Recorded: false, Source: FixtureSeedSource, Sanitizer: FixtureSanitizer,
		Note: "Unrecorded synthetic seed (decision 0046)."}
	sb, err := NormalizedJSON(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, FixtureFileName), sb, 0o600); err != nil {
		t.Fatal(err)
	}
	reportDir := t.TempDir()
	src := newFakeSource()
	candidate, err := RecordFromSource(context.Background(), src, seedDir, reportDir)
	if err == nil || !strings.Contains(err.Error(), "first recording needed") {
		t.Fatalf("recording against seed = %v", err)
	}
	if !candidate.Provenance.Recorded {
		t.Error("candidate is not marked recorded")
	}
	cb, err := os.ReadFile(filepath.Join(reportDir, FixtureCandidate))
	if err != nil {
		t.Fatal(err)
	}
	for _, real := range []string{
		"Acme Example", "alice@acme-example.com", "outside-only@acme-example.com",
		"outsidereview@acme-example.com", "super-secret-oauth-value",
	} {
		if strings.Contains(string(cb), real) {
			t.Errorf("candidate artifact contains %q", real)
		}
	}
	emails := emailRE.FindAllString(string(cb), -1)
	if len(emails) == 0 {
		t.Errorf("candidate artifact has no synthetic emails")
	}
	for _, e := range emails {
		if !syntheticEmailRE.MatchString(e) {
			t.Errorf("candidate artifact contains non-synthetic email %q", e)
		}
	}
	if _, err := os.Stat(filepath.Join(reportDir, FixtureDiffFile)); err != nil {
		t.Errorf("seed recording wrote no diff: %v", err)
	}
	// Only the sanitized candidate is in the report dir, never raw data.
	entries, _ := os.ReadDir(reportDir)
	for _, e := range entries {
		if strings.Contains(e.Name(), "raw") {
			t.Errorf("raw artifact %q written", e.Name())
		}
	}

	// Commit the candidate as a recorded fixture; the same recording passes.
	committedDir := writeFixtureDir(t, candidate)
	reportDir2 := t.TempDir()
	if _, err := RecordFromSource(context.Background(), src, committedDir, reportDir2); err != nil {
		t.Fatalf("identical recording = %v", err)
	}

	// A changed raw shape fails naming the diff and writes only the sanitized candidate.
	changed := newFakeSource()
	changed.devices = append(changed.devices, RawDevice{
		ID: "dev-real-0003", NodeID: "n-real-0003", Name: "real-cache", Hostname: "real-cache",
		Addresses: []string{"100.77.0.14"}, Tags: []string{"tag:prod"}, User: "tagged-devices",
		Authorized: true, Created: "2026-12-20T10:13:12Z",
	})
	reportDir3 := t.TempDir()
	if _, err := RecordFromSource(context.Background(), changed, committedDir, reportDir3); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("changed recording = %v", err)
	}
	diff, err := os.ReadFile(filepath.Join(reportDir3, FixtureDiffFile))
	if err != nil || !strings.Contains(string(diff), "+") {
		t.Errorf("diff file = %q, %v", diff, err)
	}
	cand, err := os.ReadFile(filepath.Join(reportDir3, FixtureCandidate))
	if err != nil || strings.Contains(string(cand), "real-cache") || strings.Contains(string(cand), "Acme Example") {
		t.Errorf("changed candidate = %q, %v", cand, err)
	}
}
