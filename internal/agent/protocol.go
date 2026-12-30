// Package agent is the node agent: one small program in every lab node
// that runs listeners and probes (#7, decision 0020).
//
// The agent runs for the node's whole life, as its entrypoint, and owns the
// node's listeners. The host talks to it in sessions: each tailsuite
// process opens its own, through the sandbox's exec channel (decision
// 0019), so control traffic never crosses a lab network or the tailnet.
// Listeners don't belong to any session, because `tailsuite up` and
// `tailsuite test` are separate processes and the lab outlives `test`.
//
// The protocol is newline-delimited JSON. Each request carries an ID, its
// response carries the same ID, and requests run concurrently, so
// responses may come back in any order.
//
// To keep the agent small, this package uses the standard library, internal/login,
// which imports nothing, and one module: golang.org/x/crypto/ssh, for logins.
package agent

import (
	"encoding/json"
	"net/netip"
	"time"
)

// ProtocolVersion changes whenever a message changes incompatibly.
const ProtocolVersion = 3

// Ops a request can name.
const (
	OpHello        = "hello"
	OpSetListeners = "set_listeners"
	OpListeners    = "listeners"
	OpAccounts     = "accounts"
	OpProbe        = "probe"
)

// Request is one message from the host.
type Request struct {
	ID    uint64     `json:"id"`
	Op    string     `json:"op"`
	Want  []Listener `json:"want,omitempty"`  // set_listeners
	Names []string   `json:"names,omitempty"` // accounts
	Probe *ProbeSpec `json:"probe,omitempty"`
}

// Response answers one request: either Error, or the result for its op.
type Response struct {
	ID        uint64     `json:"id"`
	Error     string     `json:"error,omitempty"`
	Hello     *Hello     `json:"hello,omitempty"`
	Listeners []Listener `json:"listeners,omitempty"` // set_listeners, listeners
	// Generation counts the changes to the node's listeners, for
	// set_listeners and listeners. A runner reads it before and after its
	// probes, on one session: if it moved, another process changed the
	// listeners under them, and the probes prove nothing (#8). It restarts
	// with the agent, so a lost session makes the results UNKNOWN too.
	Generation uint64       `json:"generation,omitempty"`
	Accounts   []Account    `json:"accounts,omitempty"` // accounts
	Probe      *ProbeResult `json:"probe,omitempty"`
}

// Hello identifies the agent.
type Hello struct {
	Version int    `json:"version"`
	Node    string `json:"node"`
	// Addrs are the node's addresses by network interface, read as it
	// answers. They show whether a node really holds the address a probe
	// was sent to.
	Addrs map[string][]netip.Addr `json:"addrs,omitempty"`
}

// Account is what became of one name that an accounts request asked for.
type Account struct {
	Name string `json:"name"`
	// Exists says the node's own list of accounts has it, read after any
	// attempt to make it.
	Exists bool `json:"exists"`
	// Detail says why it doesn't.
	Detail string `json:"detail,omitempty"`
}

// Protocols a listener serves or a probe speaks. ICMP is a probe's only: a
// ping, which every node's own kernel answers. So is SSH: the server is
// Tailscale's own, which the node's client runs.
const (
	ProtoTCP  = "tcp"
	ProtoHTTP = "http"
	ProtoUDP  = "udp"
	ProtoICMP = "icmp"
	ProtoSSH  = "ssh"
)

// Listener is one listener on the node: wanted, in a set_listeners
// request, or open, in a response.
type Listener struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
	// Addr is the local address to bind. Empty means every interface, as
	// a service in production usually does.
	Addr string `json:"addr,omitempty"`
}

// ProbeSpec asks for one probe.
type ProbeSpec struct {
	Proto string `json:"proto"`
	Host  string `json:"host"`
	// Port is 0 for a ping, which has none.
	Port int `json:"port"`
	// Path is the HTTP request's path, a plain path with no query,
	// fragment or escape. Empty means "/".
	Path string `json:"path,omitempty"`
	// User is the login an SSH probe tries, a name that login.CanBeAccount
	// takes. Empty tries none: the probe then reads the server's first line and
	// stops, which shows that the network lets it in and nothing about logins.
	User string `json:"user,omitempty"`
	// Via names the network interface the probe has to go through, such as
	// tailscale0. If the node's route to Host doesn't lead there, nothing
	// is sent, and the result says NoRoute. Empty lets the probe take any
	// route the node has.
	Via string `json:"via,omitempty"`
	// Timeout bounds the whole probe. Zero means DefaultProbeTimeout.
	Timeout Duration `json:"timeout,omitempty"`
}

// DefaultProbeTimeout bounds a probe whose spec sets no timeout.
const DefaultProbeTimeout = 3 * time.Second

// Outcome is how a probe ended. Each means something different to a test,
// so they're never merged:
type Outcome string

const (
	// Success: the connection opened, and for HTTP, a response came back.
	// For UDP: a datagram came back from the probed address and port. For
	// ICMP: the reply to this probe's ping came back from the address. For
	// SSH: Tailscale's server accepted the login, or, without a User, it sent
	// its first line.
	Success Outcome = "success"
	// Refused: something answered with a refusal; for UDP, a port
	// unreachable. Usually that's the target, with nothing listening on the
	// port; a REJECT rule on the path answers the same way. It isn't a
	// drop, and a Tailscale filter only drops, so it isn't the lab's deny
	// either. ICMP has no port to refuse, so it never says this.
	Refused Outcome = "refused"
	// Timeout: no answer within the timeout. A Tailscale filter drops
	// denied packets silently, so a deny looks like this; so does a node
	// that's down. For UDP it's all silence can mean: a closed port may
	// stay silent too, since kernels limit how many refusals they send. For
	// SSH, Connected tells a connection that never opened from a server that
	// then said nothing.
	Timeout Outcome = "timeout"
	// Denied, SSH only: the server said, in exactly the words it has for it,
	// that the policy doesn't let this device log in. It says the same when it
	// has no policy yet, and it can when it has no such account, so on its own
	// this isn't the policy's deny.
	Denied Outcome = "denied"
	// Check, SSH only: the server asked for an SSH check, which somebody would
	// have to complete in a browser. The probe hung up. The login was neither
	// accepted nor refused.
	Check Outcome = "check"
	// NoAccount, SSH only: the policy lets the login in, and the server has no
	// account with that name.
	NoAccount Outcome = "no-account"
	// Error: anything else, such as no route to the address (NoRoute), or
	// words from an SSH server that the probe doesn't know. Detail says what.
	Error Outcome = "error"
)

// ProbeResult is what one probe saw.
type ProbeResult struct {
	Outcome Outcome `json:"outcome"`
	// Detail is the error behind any outcome but Success, or what an SSH
	// server said. It never has a link: one from an SSH check would let its
	// reader complete the check.
	Detail string `json:"detail,omitempty"`
	// NoRoute says the node has no route to the address through the spec's
	// Via, so nothing was sent. It comes with Error, and only from looking
	// the route up: an interface that's missing, down or without an address
	// is an Error without it.
	NoRoute bool `json:"no_route,omitempty"`
	// Connected says the TCP connection opened, even if the probe then
	// failed, such as an HTTP server that never answered.
	Connected bool `json:"connected"`
	// Peer is the node name the far end's tailsuite listener reported,
	// if it reported one. It proves which node answered. For UDP it's
	// only taken from an answer that carries this probe's random value;
	// a Success without it means nothing that came back did. ICMP never
	// has one: a kernel's reply names no node. Nor does SSH.
	Peer string `json:"peer,omitempty"`
	// HTTPStatus is the response's status code, for HTTP.
	HTTPStatus int `json:"http_status,omitempty"`
	// Sent is how many datagrams or pings went out, for UDP and ICMP.
	Sent int `json:"sent,omitempty"`
	// Connect is how long the TCP connection took to open, if it did.
	Connect Duration `json:"connect,omitempty"`
	// Total is how long the whole probe took.
	Total Duration `json:"total"`
}

// Duration is a time.Duration that travels as a string, such as "1.5s".
type Duration time.Duration

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}
