package spellings

import (
	"slices"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
)

// testsApart is why no path depends on the policy's own tests.
const testsApart = "the engines' copies leave the policy's tests out"

const (
	ianaName = "it's IANA's own name for protocol 6, which the docs' tcp is, and no other name the docs give differs from it only by case"
	noProto  = "it's read as no proto, which is a test of TCP and UDP both, so it asks for more than tcp does and never less"
)

// testSources are the sources a test can have: the docs give
// autogroup:danger-all for a rule only.
var testSources = slices.DeleteFunc(slices.Clone(sources), func(v value) bool { return v.kind == dangerAll })

var testParts = []part{
	{at: "tests.src", required: true, apart: testsApart, values: testSources, odd: []string{srcDangerAll.plain},
		policy: `{"tests": [{"src": "§", "accept": ["tag:prod:22"]}], ` + everyoneReaches + `}`},
	{at: "tests.user", required: true, apart: testsApart, values: []value{srcLogin},
		policy: `{"tests": [{"user": "§", "allow": ["tag:prod:22"]}], ` + everyoneReaches + `}`},
	{at: "tests.accept", required: true, apart: testsApart, values: destinations,
		policy: `{"tests": [{"src": "alice@example.com", "accept": ["§:22"]}], ` + everyoneReaches + `}`},
	{at: "tests.accept", required: true, apart: testsApart, values: []value{onPort22},
		policy: `{"tests": [{"src": "alice@example.com", "accept": ["tag:prod:§"]}], ` + everyoneReaches + `}`},
	{at: "tests.allow", required: true, apart: testsApart, values: []value{dstTag},
		policy: `{"tests": [{"src": "alice@example.com", "allow": ["§:22"]}], ` + everyoneReaches + `}`},
	{at: "tests.deny", required: true, apart: testsApart, values: destinations,
		policy: `{"tests": [{"src": "alice@example.com", "deny": ["§:22"]}], ` + everyoneReaches + `}`},
	{at: "tests.proto", apart: testsApart, values: []value{overTCP},
		same:   map[string]string{`"TCP"`: ianaName, `"Tcp"`: ianaName, `""`: noProto, "null": noProto},
		policy: `{"tests": [{"src": "alice@example.com", "proto": "§", "accept": ["tag:prod:22"]}], ` + everyoneReaches + `}`},
	{at: "tests.srcPostureAttrs", needs: engine.Posture,
		policy:  `{"tests": [{"src": "alice@example.com", "accept": ["tag:prod:22"], "srcPostureAttrs": {"node:os": "linux"}}], ` + everyoneReaches + `}`,
		without: `{"tests": [{"src": "alice@example.com", "accept": ["tag:prod:22"]}], ` + everyoneReaches + `}`},
}
