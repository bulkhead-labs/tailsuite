package suite

// adminPorts are the ports that commonly run something an attacker can take
// over a machine or its data with. All are TCP services.
var adminPorts = map[int]string{
	22:    "SSH",
	2375:  "Docker",
	3389:  "RDP",
	5432:  "Postgres",
	6379:  "Redis",
	9200:  "Elasticsearch",
	10250: "kubelet",
}

// AdminPort names the service an admin port is for. protocol is what
// carries the traffic, tcp for an http listener too: a UDP listener on one of
// these numbers is something else.
func AdminPort(protocol string, port int) (string, bool) {
	if protocol != "tcp" {
		return "", false
	}
	name, ok := adminPorts[port]
	return name, ok
}
