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
// none, and runs unprivileged. Its servers on ports below 1024 (DNS on 53,
// the origins on 80 and 443) share the wildcard address of their port,
// which is all darwin lets an unprivileged process bind there
// (attach.Shared).
// The build environment is the harness's own, on its end of the frame
// socket.
type hostRelay struct {
	f target.File
	// up is the upstream side, one for the attachment, since its servers
	// share the ports they listen on.
	up attach.Network
}

// newHostRelay is the attachment of f, an exec relay on a frames link, on
// darwin. It is an error, naming what is missing and how to add it, when
// this host does not hold every upstream address.
func newHostRelay(f target.File, local func() ([]netip.Addr, error)) (attach.Attachment, error) {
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
	return &hostRelay{f: f, up: attach.Shared(sandbox.UpstreamHarness)}, nil
}

// AliasCommand is the command, run as root, that adds the upstream
// addresses as aliases of loopback on darwin, once per boot; the harness's
// README gives the launchd job that runs it at each boot.
var AliasCommand = aliasCommand(upstream.HostAddresses())

func aliasCommand(addrs []netip.Addr) string {
	names := make([]string, len(addrs))
	for i, a := range addrs {
		names[i] = a.String()
	}
	return "for a in " + strings.Join(names, " ") + `; do ifconfig lo0 alias "$a" 255.255.255.255; done`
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
		len(missing), missing[0], AliasCommand)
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
		return a.up, nil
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
// on darwin: an exec relay on a frames link, or an error for any other.
func onDarwin(f target.File, local func() ([]netip.Addr, error)) (attach.Attachment, error) {
	if f.Launcher != "exec" || f.Relay == nil || f.Relay.Link != "frames" {
		return nil, fmt.Errorf("%s: on darwin the exec launcher starts a relay on a frames link only", f.Path)
	}
	return newHostRelay(f, local)
}
