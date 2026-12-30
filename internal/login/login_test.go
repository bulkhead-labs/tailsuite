package login

import (
	"strings"
	"testing"
)

func TestCanBeAccount(t *testing.T) {
	for _, name := range []string{
		"root", "deploy", "web-1", "_svc", "a", "_", "a.b", "x-", "www-data",
		"tailsuite", "tailsuite-marker", "a" + strings.Repeat("0", 31),
	} {
		if !CanBeAccount(name) {
			t.Errorf("CanBeAccount(%q) = false, want true", name)
		}
	}
	for what, name := range map[string]string{
		"nothing":                 "",
		"an upper-case letter":    "Root",
		"one further on":          "rooT",
		"a number":                "123",
		"a digit first":           "1a",
		"a dash first, an option": "-D",
		"a dot first":             ".ssh",
		"33 characters":           "a" + strings.Repeat("0", 32),
		"a space":                 "web 1",
		"a space at the end":      "deploy ",
		"a line's end":            "deploy\n",
		"a zero byte":             "deploy\x00",
		"a colon":                 "deploy:x:0:0",
		"a path":                  "../root",
		"every login":             "*",
		"itself":                  "=",
		"an email address":        "alice@example.com",
		"a tag":                   "tag:x",
		"an autogroup":            "autogroup:nonroot",
		"a localpart":             "localpart:*@example.com",
		"a letter outside ASCII":  "josé",
		"Tailscale's own suffix":  "deploy+password",
		"a marker's login":        MarkerPrefix + "41234",
		"a marker's prefix":       MarkerPrefix,
	} {
		if CanBeAccount(name) {
			t.Errorf("%s: CanBeAccount(%q) = true, want false", what, name)
		}
	}
}
