package launch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/sandbox"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
	"github.com/buildwarden/buildwarden-specs/conformance/upstream"
)

// hostRelay is the exec launcher for a relay on a frames link on darwin,
// which has no Linux sandbox: each start is a fresh relay run as a process
// of this host, its end of a frame socket as its file descriptor 3, its
// claim endpoint on a free port of loopback. Its upstream is this host's
// own network, on which each of upstream.HostAddresses is an alias of the
// loopback interface that the machine's provisioning adds; the harness adds
// none, and runs unprivileged. darwin lets an unprivileged process bind a
// port below 1024 on the wildcard address only, so the harness's upstream
// servers listen above 1024 on their own address (Redirects), and the
// packet filter (pf), which the same provisioning sets up, redirects the
// ports below to them.
// The build environment is the harness's own, on its end of the frame
// socket.
type hostRelay struct{ f target.File }

// newHostRelay is the attachment of f, an exec relay on a frames link, on
// darwin. It is an error, naming what is missing and how to add it, when
// this host does not hold every upstream address, as local reads them, or
// does not redirect their ports below 1024, as probe finds them.
func newHostRelay(f target.File, local func() ([]netip.Addr, error), probe redirectProbe) (attach.Attachment, error) {
	if err := claimHeld(f); err != nil {
		return nil, err
	}
	have, err := local()
	if err != nil {
		return nil, fmt.Errorf("%s: reading this host's addresses: %w", f.Path, err)
	}
	if err := upstreamHeld(have); err != nil {
		return nil, fmt.Errorf("%s: %w", f.Path, err)
	}
	if err := redirectHeld(probe); err != nil {
		return nil, fmt.Errorf("%s: %w", f.Path, err)
	}
	return &hostRelay{f: f}, nil
}

// Redirect is a port below 1024 that the harness's upstream servers serve
// (From), the port above 1024 they listen on instead on darwin (To), on the
// same address, and the protocols pf redirects from one to the other.
type Redirect struct {
	From, To int
	Networks []string
}

// Redirects are the upstream side's ports below 1024: DNS on 53, over UDP
// and TCP, and HTTP and HTTPS on 80 and 443 (the origins, and relay-claim's
// collector on the upstream). Each To is From plus 10000, so a log that
// names one says which it stands for.
var Redirects = []Redirect{
	{From: 53, To: 10053, Networks: []string{"udp", "tcp"}},
	{From: 80, To: 10080, Networks: []string{"tcp"}},
	{From: 443, To: 10443, Networks: []string{"tcp"}},
}

// redirectPorts is Redirects as attach.HostRedirected takes them.
func redirectPorts() map[int]int {
	m := map[int]int{}
	for _, r := range Redirects {
		m[r.From] = r.To
	}
	return m
}

// PFAnchor is the pf anchor that holds the redirects. macOS's own
// /etc/pf.conf evaluates every anchor under com.apple/ (its rdr-anchor
// "com.apple/*"), so loading the rules there needs no edit of pf.conf, which
// a macOS update may replace.
const PFAnchor = "com.apple/buildwarden-conformance"

// ProvisionCommand is the command, run as root, that provisions a darwin
// test machine once per boot: it adds the upstream addresses as aliases of
// loopback, loads into PFAnchor a redirect of each address's ports below
// 1024 to its Redirects port on the same address, and enables pf. The
// harness's README gives it, and the launchd job that runs it at each boot.
var ProvisionCommand = provisionCommand(upstream.HostAddresses(), Redirects)

// provisionCommand is ProvisionCommand for addrs and rs. It is one line of
// sh, with no character XML escapes (no & or <), so that the README's
// launchd job carries it as written. Each address gets its own rule per
// port: pf's rdr names one target address, and each redirect keeps its
// address.
func provisionCommand(addrs []netip.Addr, rs []Redirect) string {
	names := make([]string, len(addrs))
	for i, a := range addrs {
		names[i] = a.String()
	}
	list := strings.Join(names, " ")
	var rules []string
	for _, r := range rs {
		proto := r.Networks[0]
		if len(r.Networks) > 1 {
			proto = "{ " + strings.Join(r.Networks, " ") + " }"
		}
		rules = append(rules, fmt.Sprintf(`echo "rdr pass on lo0 inet proto %s from any to $a port %d -> $a port %d"`, proto, r.From, r.To))
	}
	return "for a in " + list + `; do ifconfig lo0 alias "$a" 255.255.255.255; done; ` +
		"for a in " + list + "; do " + strings.Join(rules, "; ") + "; done | pfctl -a " + PFAnchor + " -f -; pfctl -E"
}

// upstreamHeld is an error, naming the first address missing and the
// command that adds them, unless have holds every upstream address.
func upstreamHeld(have []netip.Addr) error {
	held := map[netip.Addr]bool{}
	for _, a := range have {
		held[a.Unmap()] = true
	}
	var missing []netip.Addr
	for _, a := range upstream.HostAddresses() {
		if !held[a] {
			missing = append(missing, a)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("on darwin the harness's upstream servers listen on documentation addresses, aliases of lo0 that this machine's provisioning adds, and %d are missing, %v the first: as root, run\n  %s\nonce, or install the launchd job that the harness's README gives",
		len(missing), missing[0], ProvisionCommand)
}

// redirectProbe is an error unless what is sent over network to addr at
// port from reaches a listener of this process at port to of addr.
type redirectProbe func(network string, addr netip.Addr, from, to int) error

// redirectHeld is an error, naming the first address, port and protocol
// that probe finds not redirected and the command that redirects them,
// unless every upstream address's every Redirects port is redirected. The
// harness checks this before any case, so a machine without the redirects
// fails once, saying how to add them, rather than in every case.
func redirectHeld(probe redirectProbe) error {
	for _, a := range upstream.HostAddresses() {
		for _, r := range Redirects {
			for _, nw := range r.Networks {
				if err := probe(nw, a, r.From, r.To); err != nil {
					return fmt.Errorf("on darwin the harness's upstream servers listen above port 1024, and pf, which this machine's provisioning sets up, redirects the ports below to them, but %s to %s does not reach %s (%v): as root, run\n  %s\nonce, or install the launchd job that the harness's README gives",
						nw, netip.AddrPortFrom(a, uint16(r.From)), netip.AddrPortFrom(a, uint16(r.To)), err, ProvisionCommand)
				}
			}
		}
	}
	return nil
}

// probeLimit bounds one probe of a redirect: on loopback a redirected
// connection or datagram arrives at once, and one that is not is refused or
// lost.
const probeLimit = 2 * time.Second

// probeRedirect is the redirectProbe of this host's network: it listens on
// to, sends to from, and is an error unless what it sent arrives.
func probeRedirect(network string, addr netip.Addr, from, to int) error {
	at := func(port int) string { return netip.AddrPortFrom(addr, uint16(port)).String() }
	deadline := time.Now().Add(probeLimit)
	switch network {
	case "tcp":
		ln, err := net.Listen("tcp", at(to))
		if err != nil {
			return err
		}
		defer func() { _ = ln.Close() }()
		c, err := net.DialTimeout("tcp", at(from), probeLimit)
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		// The connection is accepted by this listener only if it was
		// redirected; another process's on from would leave it waiting.
		_ = ln.(*net.TCPListener).SetDeadline(deadline)
		a, err := ln.Accept()
		if err != nil {
			return err
		}
		return a.Close()
	case "udp":
		pc, err := net.ListenPacket("udp", at(to))
		if err != nil {
			return err
		}
		defer func() { _ = pc.Close() }()
		c, err := net.Dial("udp", at(from))
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		want := []byte("buildwarden-conformance redirect probe")
		if _, err := c.Write(want); err != nil {
			return err
		}
		_ = pc.SetReadDeadline(deadline)
		buf := make([]byte, 64)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if string(buf[:n]) != string(want) {
			return fmt.Errorf("a datagram other than the probe arrived")
		}
		return nil
	}
	return fmt.Errorf("no probe for %s", network)
}

// interfaceAddrs is every address this host's interfaces hold.
func interfaceAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out, nil
}

func (a *hostRelay) Declared() target.Declared { return a.f.Declared() }

// Network is loopback on the claim side and this host's own network at
// the harness's upstream address on the upstream side; the build side is
// the frame link each instance gives.
func (a *hostRelay) Network(s attach.Side) (attach.Network, error) {
	switch s {
	case attach.Claim:
		return attach.Host(netip.AddrFrom4([4]byte{127, 0, 0, 1})), nil
	case attach.Upstream:
		return attach.HostRedirected(sandbox.UpstreamHarness, redirectPorts()), nil
	case attach.Build:
		return nil, fmt.Errorf("the relay's build link is a frame link, which each instance gives: %w", attach.ErrNoSide)
	}
	return nil, fmt.Errorf("a relay target has no %s side: %w", s, attach.ErrNoSide)
}

func (a *hostRelay) Close() error { return nil }

// Start starts a fresh relay, with a claim token of its own when its
// command line takes one and p does not ask for none, and returns once it
// serves its claim endpoint.
func (a *hostRelay) Start(ctx context.Context, p attach.Params) (attach.Instance, error) {
	d := a.f.Declared()
	if p.NoClaimToken && !d.NoClaimToken {
		return nil, fmt.Errorf("%s: the relay's command line requires {token}, so it cannot be started without a claim token", a.f.Path)
	}
	var token string
	if !p.NoClaimToken && d.ClaimToken {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		token = hex.EncodeToString(b)
	}
	claim, err := freePort()
	if err != nil {
		return nil, err
	}
	argv, env, err := execCommand(a.f, map[string]string{"claim": claim, "token": token})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", a.f.Path, err)
	}
	relayEnd, harnessEnd, err := framePair()
	if err != nil {
		return nil, fmt.Errorf("%s: a frame socket for the relay: %w", a.f.Path, err)
	}
	in := &hostProcess{harnessEnd: harnessEnd, done: make(chan struct{})}
	// The process outlives the start's context: it is ended by Stop.
	in.cmd = exec.Command(program(a.f, argv[0]), argv[1:]...)
	in.cmd.Env = env
	in.cmd.ExtraFiles = []*os.File{relayEnd}
	in.cmd.Stdout, in.cmd.Stderr = &in.log, &in.log
	err = in.cmd.Start()
	_ = relayEnd.Close()
	if err != nil {
		_ = harnessEnd.Close()
		return nil, fmt.Errorf("%s: starting %q: %w", a.f.Path, argv[0], err)
	}
	cmd := in.cmd
	go func() {
		_ = cmd.Wait()
		close(in.done)
	}()
	in.endpoint = attach.Endpoint{Address: claim, Token: token}
	if err := awaitClaim(ctx, in, claim); err != nil {
		err = fmt.Errorf("%s: %w", a.f.Path, err)
		if serr := in.Stop(); serr != nil {
			err = errors.Join(err, serr)
		}
		if log := in.Log(); len(log) > 0 {
			err = fmt.Errorf("%w\nthe relay's output:\n%s", err, log)
		}
		return nil, err
	}
	return in, nil
}

// awaitClaim waits, for at most sandbox.StartLimit, for the process p to
// accept a connection at claim, a loopback address, and is an error when
// it exits first.
func awaitClaim(ctx context.Context, p *hostProcess, claim string) error {
	n := attach.Host(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
	deadline := time.Now().Add(sandbox.StartLimit)
	for {
		c, err := n.Dial(ctx, "tcp", claim)
		if err == nil {
			_ = c.Close()
			return nil
		}
		select {
		case <-p.done:
			return fmt.Errorf("the relay exited before it served its claim endpoint (%s)", p.Exit())
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sandbox.StartPoll):
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the relay did not serve its claim endpoint %s within %s", claim, sandbox.StartLimit)
		}
	}
}

// onDarwin is the attachment of a relay target f that a launcher starts,
// on darwin: an exec or a qemu relay on a frames link, a vz relay, whose
// link is always one, or an error for any other.
func onDarwin(f target.File, local func() ([]netip.Addr, error), probe redirectProbe) (attach.Attachment, error) {
	if f.Launcher == "qemu" {
		if f.Relay.Link != "frames" {
			return nil, fmt.Errorf("%s: on darwin the qemu launcher starts a relay on a frames link only", f.Path)
		}
		return newQEMURelay(f)
	}
	if f.Launcher == "vz" {
		return newVZRelay(f)
	}
	if f.Launcher != "exec" || f.Relay == nil || f.Relay.Link != "frames" {
		return nil, fmt.Errorf("%s: on darwin the exec launcher starts a relay on a frames link only", f.Path)
	}
	return newHostRelay(f, local, probe)
}
