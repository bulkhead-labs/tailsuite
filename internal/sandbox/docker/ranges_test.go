package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/bulkhead-labs/tailsuite/internal/model"
	"github.com/bulkhead-labs/tailsuite/internal/sandbox"
)

func net4(name, driver, subnet string, labels map[string]string) network.Summary {
	return network.Summary{Network: network.Network{
		Name: name, Driver: driver, Scope: "local", Labels: labels,
		IPAM: network.IPAM{Driver: "default", Config: []network.IPAMConfig{{Subnet: netip.MustParsePrefix(subnet)}}},
	}}
}

func officeLAN() model.LAN {
	return model.LAN{Name: "office", Range: netip.MustParsePrefix("10.20.0.0/24"), Router: "office-router", Machines: []model.Machine{
		{Name: "camera", IP: netip.MustParseAddr("10.20.0.14")}, {Name: "printer", IP: netip.MustParseAddr("10.20.0.15")},
	}}
}

func TestRangeClashes(t *testing.T) {
	office := officeLAN()
	labels := map[string]string{sandbox.LabelRun: "1a2b3c4d"}
	swarm := net4("mesh", "overlay", "10.20.0.0/16", nil)
	swarm.Scope = "swarm"
	template := net4("template", "bridge", "10.20.0.0/16", nil)
	template.ConfigOnly = true
	dhcp := net4("dhcp", "macvlan", "10.20.0.0/16", nil)
	dhcp.IPAM.Driver = "some-plugin"
	two := net4("two", "bridge", "10.99.0.0/24", nil)
	two.IPAM.Config = append(two.IPAM.Config, network.IPAMConfig{Subnet: netip.MustParsePrefix("10.20.0.128/25")})
	six := net4("six", "bridge", "fd00::/64", nil)

	taken := func(name, subnet string) string {
		return `lan office: Docker's network "` + name + `" already has ` + subnet + ", and Docker can't hold 10.20.0.0/24 beside it. Remove that network, or give it another range, and run this again."
	}
	for name, tc := range map[string]struct {
		networks []network.Summary
		want     []string
	}{
		"nothing": {},
		"networks that hold no address of it": {networks: []network.Summary{
			net4("beside", "bridge", "10.20.1.0/24", nil), six, {Network: network.Network{Name: "host", Driver: "host", Scope: "local"}},
		}},
		"equal":                  {networks: []network.Summary{net4("shop_default", "bridge", "10.20.0.0/24", nil)}, want: []string{taken("shop_default", "10.20.0.0/24")}},
		"wider":                  {networks: []network.Summary{net4("shop_default", "bridge", "10.20.0.0/16", nil)}, want: []string{taken("shop_default", "10.20.0.0/16")}},
		"inside, another driver": {networks: []network.Summary{net4("vlan", "macvlan", "10.20.0.64/26", nil)}, want: []string{taken("vlan", "10.20.0.64/26")}},
		"a network's second one": {networks: []network.Summary{two}, want: []string{taken("two", "10.20.0.128/25")}},
		"Docker's own": {networks: []network.Summary{net4("bridge", "bridge", "10.20.0.0/16", nil)}, want: []string{
			`lan office: Docker's network "bridge" already has 10.20.0.0/16, and Docker can't hold 10.20.0.0/24 beside it. That one is Docker's own and can't be removed. Give it another range ("bip" in Docker's settings), or run tailsuite on another computer, such as in CI.`,
		}},
		"another lab": {networks: []network.Summary{net4("tailsuite-1a2b3c4d-lan-office", "bridge", "10.20.0.0/24", labels)}, want: []string{
			"lan office: another tailsuite lab (run 1a2b3c4d) has 10.20.0.0/24. Take it down first, with tailsuite down --run 1a2b3c4d, and run this again.",
		}},
		// Docker checks none of these against a local network's range.
		"ranges Docker keeps apart": {networks: []network.Summary{swarm, template, dhcp}},
		"all of them": {networks: []network.Summary{net4("a", "bridge", "10.20.0.0/25", nil), net4("b", "bridge", "10.20.0.128/25", nil)}, want: []string{
			taken("a", "10.20.0.0/25"), taken("b", "10.20.0.128/25"),
		}},
	} {
		var got []string
		for _, c := range Clashes(tc.networks, []model.LAN{office}) {
			got = append(got, c.String())
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, tc.want)
		}
	}

	// A lab builds no IPv6 LAN, so nothing can clash with one.
	v6 := model.LAN{Name: "lab6", Range: netip.MustParsePrefix("fd00::/64"), Machines: []model.Machine{{Name: "m", IP: netip.MustParseAddr("fd00::1")}}}
	if got := Clashes([]network.Summary{six}, []model.LAN{v6}); len(got) != 0 {
		t.Errorf("an IPv6 LAN: %v", got)
	}
}

// engineAnswers is a Docker Engine that gives these answers, and 500 to the
// rest.
func engineAnswers(t *testing.T, answers map[string]string) *client.Client {
	t.Helper()
	cli, _ := engineRecords(t, answers)
	return cli
}

// engineRecords is engineAnswers, and gives what the engine was asked to change
// since it last did: a line for each, with its JSON.
func engineRecords(t *testing.T, answers map[string]string) (*client.Client, func() string) {
	t.Helper()
	var mu sync.Mutex
	var asked strings.Builder
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			fmt.Fprintf(&asked, "%s %s %s\n", r.Method, r.URL, strings.TrimSpace(string(body)))
			mu.Unlock()
		}
		for path, body := range answers {
			if strings.HasSuffix(r.URL.Path, path) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
				return
			}
		}
		http.Error(w, `{"message": "the engine is unwell"}`, http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithAPIVersion("1.45"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli, func() string {
		mu.Lock()
		defer mu.Unlock()
		defer asked.Reset()
		return asked.String()
	}
}

func TestCheckRanges(t *testing.T) {
	const (
		version = `{"Version": "28.5.2", "ApiVersion": "1.51"}`
		none    = `[]`
		shop    = `[{"Name": "shop_default", "Scope": "local", "Driver": "bridge", "IPAM": {"Driver": "default", "Config": [{"Subnet": "10.20.0.0/16"}]}}]`
		podman  = `{"Version": "5.2.0", "Components": [{"Name": "Podman Engine", "Version": "5.2.0"}]}`
	)
	lans := []model.LAN{officeLAN()}
	for name, tc := range map[string]struct {
		answers map[string]string
		lans    []model.LAN
		want    string // in the error, or "" for none
		clash   bool
	}{
		"free":                   {answers: map[string]string{"/version": version, "/networks": none}, lans: lans},
		"no LANs, nothing asked": {},
		"taken": {answers: map[string]string{"/version": version, "/networks": shop}, lans: lans, clash: true,
			want: "Remove that network, or give it another range, and run this again. Nothing was created."},
		"Podman":                     {answers: map[string]string{"/version": podman, "/networks": none}, lans: lans, want: "need Docker"},
		"the version can't be read":  {answers: map[string]string{"/networks": none}, lans: lans, want: "the engine is unwell"},
		"the networks can't be read": {answers: map[string]string{"/version": version}, lans: lans, want: "listing Docker's networks"},
	} {
		err := CheckRanges(context.Background(), engineAnswers(t, tc.answers), tc.lans)
		var clash *RangeError
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v; want %q in it", name, err, tc.want)
		case errors.As(err, &clash) != tc.clash:
			t.Errorf("%s: %v is a clash: %v", name, err, !tc.clash)
		}
	}
}

func TestRanges(t *testing.T) {
	const networks = `[
		{"Name": "shop_default", "Scope": "local", "Driver": "bridge", "IPAM": {"Driver": "default", "Config": [{"Subnet": "10.20.0.0/16"}, {"Subnet": "fd00::/64"}]}},
		{"Name": "host", "Scope": "local", "Driver": "host", "IPAM": {"Driver": "default"}},
		{"Name": "ingress", "Scope": "swarm", "Driver": "overlay", "IPAM": {"Driver": "default", "Config": [{"Subnet": "10.0.0.0/24"}]}},
		{"Name": "another-lab", "Scope": "local", "Driver": "macvlan", "IPAM": {"Driver": "default", "Config": [{"Subnet": "198.51.100.0/28"}]}}]`
	got, err := Ranges(context.Background(), engineAnswers(t, map[string]string{"/networks": networks}))
	if err != nil || fmt.Sprint(got) != "[10.20.0.0/16 fd00::/64 198.51.100.0/28]" {
		t.Errorf("%v, %v", got, err)
	}
	// Not being able to tell never means that none is taken.
	if got, err := Ranges(context.Background(), engineAnswers(t, nil)); err == nil {
		t.Errorf("an engine that doesn't answer has %v", got)
	}
}

// What Docker says when a network took the range after the check.
func TestDockersOwnRefusal(t *testing.T) {
	for _, words := range []string{"Error response from daemon: Pool overlaps with other one on this address space", "conflicts with network ab (br-ab): networks have overlapping IPv4"} {
		if !isOverlap(errors.New(words)) {
			t.Errorf("not read as another network's range: %s", words)
		}
	}
	if isOverlap(errors.New("no space left on device")) {
		t.Error("any refusal reads as another network's range")
	}
	refused := errors.New("Pool overlaps")
	r := officeLAN().Range
	for name, tc := range map[string]struct {
		answers map[string]string
		want    []string
	}{
		"found": {map[string]string{"/networks": `[{"Name": "shop_default", "IPAM": {"Config": [{"Subnet": "10.20.0.0/16"}]}}]`}, []string{`Docker's network "shop_default" already has 10.20.0.0/16`, "Remove that network"}},
		// One line, which StartLANs puts the LAN's name before.
		"two of them": {map[string]string{"/networks": `[{"Name": "a", "IPAM": {"Config": [{"Subnet": "10.20.0.0/25"}]}}, {"Name": "b", "IPAM": {"Config": [{"Subnet": "10.20.0.128/25"}]}}]`}, []string{`and run this again. Docker's network "b" already has`}},
		"gone":        {map[string]string{"/networks": `[]`}, []string{"10.20.0.0/24", "Pool overlaps", "run this again"}},
		"not known":   {nil, []string{"10.20.0.0/24", "Pool overlaps", "the engine is unwell"}},
	} {
		err := rangeTaken(context.Background(), engineAnswers(t, tc.answers), r, refused)
		for _, want := range tc.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v; want %q in it", name, err, want)
			}
		}
	}
}
