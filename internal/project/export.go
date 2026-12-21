package project

import (
	"errors"
	"fmt"
	"slices"

	"github.com/hashicorp/hcl/v2/hclwrite"

	"github.com/bulkhead-labs/tailsuite/internal/model"
)

// exportHeader is the first line of tailnet.auto.tfvars written by
// `tailsuite export tofu` (decision 0044).
const exportHeader = "# Written by tailsuite export from the tailnet model. The files are yours now.\n"

// ExportTFVars returns the tailnet.auto.tfvars bytes `tailsuite export tofu`
// writes for a model, and how many devices the model has and how many are
// tagged. Only tagged devices are written, in name order and with their
// tags sorted, as literal HCL in the same style SetDevices uses: untagged
// devices have no variable of their own in M1, and their identity is their
// user in lab.yaml (0014). Tags are checked here too, in case a model came
// from somewhere other than project.Load.
func ExportTFVars(t model.Tailnet) ([]byte, int, int, error) {
	devices := map[string]TFDevice{}
	seenNames := map[string]bool{}
	tagged := 0
	var errs []error
	for _, d := range t.Devices {
		if seenNames[d.Name] {
			errs = append(errs, fmt.Errorf("device %s is written twice", d.Name))
		}
		seenNames[d.Name] = true
		seenTags := map[string]bool{}
		for _, tag := range d.Tags {
			if !tagName.MatchString(tag) {
				errs = append(errs, fmt.Errorf("device %s: %q isn't a tag, such as tag:prod", d.Name, tag))
			}
			if seenTags[tag] {
				errs = append(errs, fmt.Errorf("device %s: %s twice", d.Name, tag))
			}
			seenTags[tag] = true
		}
		if len(d.Tags) == 0 {
			continue
		}
		tags := slices.Clone(d.Tags)
		slices.Sort(tags)
		devices[d.Name] = TFDevice{Tags: tags}
		tagged++
	}
	if len(errs) > 0 {
		return nil, 0, 0, errors.Join(errs...)
	}
	f := hclwrite.NewEmptyFile()
	f.Body().SetAttributeRaw("devices", devicesTokens(devices))
	out := append([]byte(exportHeader), hclwrite.Format(f.Bytes())...)
	return out, len(t.Devices), tagged, nil
}
