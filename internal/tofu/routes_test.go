package tofu

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	proj "github.com/bulkhead-labs/tailsuite/internal/project"
)

// releasedModules are the SHA-256 of each tailsuite.tf that a release shipped
// and that a later one replaced: git show v0.2.1:internal/tofu/shipped/current/tailsuite.tf.
// Projects have these files. v0.1.0 and v0.2.0 shipped v0.2.1's.
var releasedModules = map[string]string{
	"v0.2.1": "083027cb526cd123be802951c0f203b2e39360e18374f112f71f30cfa6b413b1",
}

// A project made with any release still loads: its module stays one tailsuite
// shipped, whatever current/ becomes (0032).
func TestReleasedModulesStayShipped(t *testing.T) {
	for version, hash := range releasedModules {
		r, ok := release(version)
		if !ok || Hash(r.Module) != hash {
			t.Fatalf("shipped/%s isn't the module that release shipped, with SHA-256 %s", version, hash)
		}
		if !strings.Contains(string(r.Lock), `version     = "0.29.2"`) {
			t.Errorf("shipped/%s's lock file doesn't pin its provider", version)
		}
		if got, ok := Shipped(r.Module); !ok || got.Name != version {
			t.Errorf("Shipped(%s's) = %q, %v", version, got.Name, ok)
		}
		if problems := CheckProject(filepath.Join(project(t, map[string]string{ModuleFile: string(r.Module)}), "tofu")); len(problems) > 0 {
			t.Errorf("a project with %s's module is refused: %q", version, problems)
		}
	}
}

// OpenTofu says nothing about a value the module doesn't take, so an old module
// would leave production without the routes that the lab has.
func TestAnOldModuleCantHoldRoutes(t *testing.T) {
	old, ok := release("v0.2.1")
	if !ok {
		t.Fatal("no shipped/v0.2.1")
	}
	routes := "devices = {\n  office-router = { tags = [\"tag:router\"], routes = [\"10.20.0.0/24\"] }\n}\n"
	const want = "tofu/tailsuite.tf is v0.2.1's, and it would ignore the routes in tailnet.auto.tfvars: tailsuite upgrade tofu replaces it and .terraform.lock.hcl with this release's. OpenTofu's next apply in production then turns on the routes that tailnet.auto.tfvars lists, and turns off every other route of those devices"
	for name, c := range map[string]struct {
		module []byte
		values string
		want   []string
	}{
		"routes beside the old module":     {old.Module, routes, []string{want}},
		"routes beside this one":           {Current().Module, routes, nil},
		"an empty list beside the old one": {old.Module, strings.Replace(routes, `"10.20.0.0/24"`, "", 1), nil},
	} {
		dir := project(t, map[string]string{ModuleFile: string(c.module), ValuesFile: c.values})
		if got := CheckProject(filepath.Join(dir, "tofu")); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// Exporting a project keeps its routes, those of a device with no tags
// included, and no LAN.
func TestExportKeepsRoutes(t *testing.T) {
	source := filepath.Join("..", "suite", "testdata", "office")
	p, err := proj.Load(source)
	if err != nil {
		t.Fatal(err)
	}
	values, _, _, err := proj.ExportTFVars(p.Tailnet)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(values), "printer") || strings.Contains(string(values), "lans") {
		t.Errorf("the export has a LAN in it:\n%s", values)
	}
	fresh := freshProject(t, source)
	if err := Export(fresh, values, false); err != nil {
		t.Fatal(err)
	}
	back, err := proj.Load(fresh)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[bool]int{} // by whether the device has tags
	for i, d := range p.Tailnet.Devices {
		got := back.Tailnet.Devices[i]
		if !slices.Equal(got.Routes.Enabled, d.Routes.Enabled) || !slices.Equal(got.Tags, d.Tags) {
			t.Errorf("%s: exported as %v %v, want %v %v", d.Name, got.Tags, got.Routes.Enabled, d.Tags, d.Routes.Enabled)
		}
		if len(d.Routes.Enabled) > 0 {
			seen[len(d.Tags) > 0]++
		}
	}
	if seen[true] == 0 || seen[false] == 0 {
		t.Errorf("the project needs a router with tags and one with none: %v", seen)
	}
}
