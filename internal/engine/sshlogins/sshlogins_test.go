package sshlogins

import (
	"slices"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine"
	"github.com/bulkhead-labs/tailsuite/internal/login"
	"github.com/bulkhead-labs/tailsuite/internal/model/policy"
)

// Each refused login has a twin that's accepted: the same account from another
// device, or the same device as another login. So it isn't refused because the
// server is down, or has no such account.
func TestEveryRefusedLoginHasATwin(t *testing.T) {
	rows := Rows()
	for _, r := range rows {
		if r.Accepted() || r.Check {
			continue
		}
		if !slices.ContainsFunc(rows, func(o Row) bool {
			return o.Accepted() && o.To == r.To && (o.As == r.As || o.From == r.From)
		}) {
			t.Errorf("%s: no accepted twin", r.Name())
		}
	}
}

func TestTheTableFitsTheLab(t *testing.T) {
	f, err := policy.Parse([]byte(Policy))
	if err != nil || len(f.Unknown) != 0 {
		t.Fatalf("%v, %+v", err, f.Unknown)
	}
	device := func(name string) (engine.PlanDevice, bool) {
		ds := Plan().Devices
		i := slices.IndexFunc(ds, func(d engine.PlanDevice) bool { return d.Name == name })
		if i < 0 {
			return engine.PlanDevice{}, false
		}
		return ds[i], true
	}
	for _, r := range Rows() {
		_, from := device(r.From)
		to, ok := device(r.To)
		if !from || !ok || !to.SSH || r.From == r.To {
			t.Errorf("%s: want two devices, and a server", r.Name())
		}
		if !login.CanBeAccount(r.As) {
			t.Errorf("%s: the lab can't make that account", r.Name())
		}
		if refused := r.Open && !r.Named; refused != (r.Says != "") {
			t.Errorf("%s: refused by the server: %t, and it says %q", r.Name(), refused, r.Says)
		}
	}
	if vault, _ := device("vault"); f.Policy.TagOwners[vault.Tags[0]] != nil {
		t.Error("the policy defines vault's tag, so no server's marker needs it defined")
	}
}
