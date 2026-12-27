package suite

import "testing"

func TestAdminPort(t *testing.T) {
	want := map[int]string{
		22: "SSH", 2375: "Docker", 3389: "RDP", 5432: "Postgres",
		6379: "Redis", 9200: "Elasticsearch", 10250: "kubelet",
	}
	for port := range 1 << 16 {
		name, ok := AdminPort("tcp", port)
		if name != want[port] || ok != (want[port] != "") {
			t.Errorf("tcp %d: %q %v, want %q", port, name, ok, want[port])
		}
		// Not what listens there: the seven are TCP services.
		if name, ok := AdminPort("udp", port); ok || name != "" {
			t.Errorf("udp %d: %q %v", port, name, ok)
		}
	}
	// A cell's protocol is what carries its listener's traffic.
	if name, ok := AdminPort(ProtocolOf("http"), 9200); !ok || name != "Elasticsearch" {
		t.Errorf("an http listener on 9200: %q %v", name, ok)
	}
}
