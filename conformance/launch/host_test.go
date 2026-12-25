package launch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
	"github.com/buildwarden/buildwarden-specs/conformance/upstream"
)

// hostTarget is a relay target on a frames link, as on darwin, whose
// program is bin.
func hostTarget(t *testing.T, bin string) target.File {
	return parse(t, `role = "relay"
os = ["linux", "darwin"]
launcher = "exec"
[exec]
argv = ['`+bin+`', "--mode=host", "--claim-addr={claim}", "--fd=3"]
env = { WARDEN_CLAIM_TOKEN = "{token}" }
[relay]
mode = "host"
link = "frames"
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
`)
}

func allUpstream() ([]netip.Addr, error) {
	return append([]netip.Addr{netip.MustParseAddr("127.0.0.1")}, upstream.HostAddresses()...), nil
}

// redirected is a probe that finds every redirect in place.
func redirected(string, netip.Addr, int, int) error { return nil }

// The README gives the provisioning command, once by itself and once in
// the launchd job, as written: the job's XML carries it unescaped.
func TestREADMEGivesTheProvisionCommand(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(readme), ProvisionCommand); n != 2 {
		t.Errorf("README.md gives the provisioning command %d times, want 2:\n%s", n, ProvisionCommand)
	}
	if strings.ContainsAny(ProvisionCommand, "&<") {
		t.Errorf("the command has a character the launchd job's XML would have to escape: %s", ProvisionCommand)
	}
}

// The command aliases each address and redirects each of its ports below
// 1024 to the same address's Redirects port, one pf rule per address and
// port, since an rdr names one target address.
func TestProvisionCommandRedirectsEachAddressToItself(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("203.0.113.10")}
	got := provisionCommand(addrs, Redirects)
	for _, want := range []string{
		`for a in 192.0.2.53 203.0.113.10; do ifconfig lo0 alias "$a" 255.255.255.255; done; `,
		`echo "rdr pass on lo0 inet proto { udp tcp } from any to $a port 53 -> $a port 10053"`,
		`echo "rdr pass on lo0 inet proto tcp from any to $a port 80 -> $a port 10080"`,
		`echo "rdr pass on lo0 inet proto tcp from any to $a port 443 -> $a port 10443"`,
		"done | pfctl -a com.apple/buildwarden-conformance -f -; pfctl -E",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the command lacks %q:\n%s", want, got)
		}
	}
}

// Every upstream address's every port below 1024 is probed for each of its
// protocols, and the first that is not redirected is an error that names
// it and the command that redirects it.
func TestRedirectHeld(t *testing.T) {
	type probe struct {
		network  string
		addr     netip.Addr
		from, to int
	}
	var probed []probe
	all := func(nw string, a netip.Addr, from, to int) error {
		probed = append(probed, probe{nw, a, from, to})
		return nil
	}
	if err := redirectHeld(all); err != nil {
		t.Fatal(err)
	}
	if want := len(upstream.HostAddresses()) * 4; len(probed) != want {
		t.Errorf("%d probes, want %d (udp and tcp on 53, tcp on 80 and 443, at each address)", len(probed), want)
	}
	for _, p := range probed {
		if p.to != p.from+10000 {
			t.Errorf("%s %s:%d probed at %d", p.network, p.addr, p.from, p.to)
		}
	}
	udp53 := func(nw string, a netip.Addr, from, to int) error {
		if nw == "udp" && a == netip.MustParseAddr("192.0.2.53") {
			return errors.New("i/o timeout")
		}
		return nil
	}
	err := redirectHeld(udp53)
	if err == nil {
		t.Fatal("no error with udp to 192.0.2.53:53 not redirected")
	}
	for _, want := range []string{"udp to 192.0.2.53:53 does not reach 192.0.2.53:10053 (i/o timeout)", ProvisionCommand, "launchd"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q: %v", want, err)
		}
	}
}

// The upstream side binds a server's port below 1024 at its Redirects port
// on the same address, and leaves every other port as asked.
func TestHostRelayUpstreamListensAtTheRedirectPorts(t *testing.T) {
	a, err := newHostRelay(hostTarget(t, "relay"), allUpstream, redirected)
	if err != nil {
		t.Fatal(err)
	}
	n, err := a.Network(attach.Upstream)
	if err != nil {
		t.Fatal(err)
	}
	// 127.0.0.1 stands for an alias, which this host may not hold.
	ln, err := n.Listen(t.Context(), "tcp", "127.0.0.1:443")
	if err != nil {
		t.Skipf("127.0.0.1:10443 is taken here: %v", err)
	}
	defer func() { _ = ln.Close() }()
	if got := ln.Addr().String(); got != "127.0.0.1:10443" {
		t.Errorf("a server on 443 listens on %s, want 127.0.0.1:10443", got)
	}
}

func TestUpstreamHeld(t *testing.T) {
	have, _ := allUpstream()
	if err := upstreamHeld(have); err != nil {
		t.Fatal(err)
	}
	err := upstreamHeld(have[2:])
	if err == nil {
		t.Fatal("no error with 192.0.2.9 missing")
	}
	for _, want := range []string{"1 are missing, 192.0.2.9 the first", ProvisionCommand, "launchd"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q: %v", want, err)
		}
	}
}

func TestOnDarwinRefusesEveryRelayButExecOnFrames(t *testing.T) {
	saved := hostOS
	hostOS = "darwin"
	t.Cleanup(func() { hostOS = saved })
	others := map[string]string{
		"an exec relay on an ip link": `role = "relay"
os = ["linux", "darwin"]
launcher = "exec"
[exec]
argv = ["relay", "--claim-addr={claim}", "--build-if={build_if}"]
[relay]
mode = "vm"
link = "ip"
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
`,
		"an oci relay": `role = "relay"
os = ["linux", "darwin"]
launcher = "oci"
[oci]
runtime = "docker"
image = "relay:test"
args = ["--claim-addr={claim}"]
[relay]
mode = "container"
link = "ip"
address_by_launcher = true
`,
	}
	for name, text := range others {
		t.Run(name, func(t *testing.T) {
			f := parse(t, text)
			_, err := Attach(f)
			want := f.Path + ": on darwin the exec launcher starts a relay on a frames link only"
			if err == nil || err.Error() != want {
				t.Fatalf("got %v, want %s", err, want)
			}
		})
	}
	q := parse(t, qemuRelayFile)
	want := q.Path + ": on darwin the qemu launcher starts a relay on a frames link only"
	if _, err := Attach(q); err == nil || err.Error() != want {
		t.Fatalf("a qemu relay on an ip link: got %v, want %s", err, want)
	}
	// On a frames link it gets as far as its program: neither the aliases
	// nor the redirects, which this host has none of, are asked for.
	q = parse(t, strings.Replace(onFrames(qemuRelayFile), "qemu-system-x86_64", "bw-no-such-qemu", 1))
	if _, err := Attach(q); err == nil || !strings.Contains(err.Error(), `qemu.binary "bw-no-such-qemu"`) {
		t.Fatalf("a qemu relay on a frames link: %v", err)
	}
	f := hostTarget(t, "relay")
	if _, err := onDarwin(f, allUpstream, redirected); err != nil {
		t.Fatalf("an exec relay on a frames link: %v", err)
	}
	none := func() ([]netip.Addr, error) { return nil, nil }
	if _, err := onDarwin(f, none, redirected); err == nil || !strings.Contains(err.Error(), "are missing") {
		t.Fatalf("with no alias: %v", err)
	}
	failing := func() ([]netip.Addr, error) { return nil, errors.New("no interfaces") }
	if _, err := onDarwin(f, failing, redirected); err == nil || !strings.Contains(err.Error(), "no interfaces") {
		t.Fatalf("with the addresses unreadable: %v", err)
	}
	missing := func(string, netip.Addr, int, int) error { return errors.New("connection refused") }
	if _, err := onDarwin(f, allUpstream, missing); err == nil || !strings.Contains(err.Error(), "redirects the ports below") {
		t.Fatalf("with no redirect: %v", err)
	}
}

// hostRelayEnv makes the test binary a host-mode relay (standInHostRelay).
const hostRelayEnv = "BW_LAUNCH_HOST_RELAY"

// standInHostRelay is the test binary run as a host-mode relay that serves no
// claim: it takes --fd as such a relay does, an inherited datagram socket
// without which it refuses to start, listens at --claim-addr, and ends when
// it is interrupted. It returns its exit status. The fixture releases' binary
// cannot stand here, since a release has no host mode.
func standInHostRelay(args []string) int {
	var claim, fd string
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--claim-addr="); ok {
			claim = v
		}
		if v, ok := strings.CutPrefix(a, "--fd="); ok {
			fd = v
		}
	}
	if fd != "3" {
		fmt.Fprintln(os.Stderr, "stand-in: --fd=3 is missing")
		return 2
	}
	frames, err := net.FileConn(os.NewFile(3, "frames"))
	if err != nil || frames.LocalAddr().Network() != "unixgram" {
		fmt.Fprintf(os.Stderr, "stand-in: --fd=3 is not a frame socket: %v\n", err)
		return 2
	}
	ln, err := net.Listen("tcp", claim)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stand-in:", err)
		return 1
	}
	defer func() { _ = ln.Close() }()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	<-stop
	return 0
}

// The darwin start runs a host-mode relay, the test binary standing in for
// one, as a process of this host on any Unix host: its claim endpoint on
// loopback, its frame socket as its descriptor 3, and the networks of its
// sides.
func TestHostRelayStartsARelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no frame socket to give a relay")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	standIn := func() target.File {
		f := hostTarget(t, bin)
		f.Exec.Env[helperEnv], f.Exec.Env[hostRelayEnv] = "1", "1"
		return f
	}
	a, err := newHostRelay(standIn(), allUpstream, redirected)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if n, err := a.Network(attach.Claim); err != nil || n.Address().String() != "127.0.0.1" {
		t.Errorf("claim side: %v, %v", n, err)
	}
	if n, err := a.Network(attach.Upstream); err != nil || n.Address().String() != "203.0.113.10" {
		t.Errorf("upstream side: %v, %v", n, err)
	}
	if _, err := a.Network(attach.Build); !errors.Is(err, attach.ErrNoSide) {
		t.Errorf("build side: %v", err)
	}
	in, err := a.Start(ctx, attach.Params{})
	if err != nil {
		t.Fatal(err)
	}
	e := in.Claim()
	if !strings.HasPrefix(e.Address, "127.0.0.1:") || len(e.Token) != 32 {
		t.Errorf("endpoint %+v", e)
	}
	c, err := net.Dial("tcp", e.Address)
	if err != nil {
		t.Fatalf("the claim endpoint: %v", err)
	}
	_ = c.Close()
	frames, err := in.Frames()
	if err != nil {
		t.Fatal(err)
	}
	_ = frames.Close()
	if err := in.Stop(); err != nil {
		t.Fatal(err)
	}
	if in.Exit() == "" {
		t.Error("the relay had not exited after Stop")
	}
	if err := in.Stop(); err != nil {
		t.Errorf("a second Stop, as the runner makes after a case's own: %v", err)
	}

	// A relay that exits at once is a start error that carries its output.
	f := standIn()
	f.Exec.Argv = f.Exec.Argv[:len(f.Exec.Argv)-1]
	bad := &hostRelay{f: f}
	if _, err := bad.Start(ctx, attach.Params{}); err == nil || !strings.Contains(err.Error(), "exited before it served its claim endpoint") || !strings.Contains(err.Error(), "--fd") {
		t.Fatalf("a relay without --fd: %v", err)
	}
}

// unusedPort is a port of 127.0.0.1 that nothing of network listens on as
// this returns.
func unusedPort(t *testing.T, network string) int {
	t.Helper()
	switch network {
	case "tcp":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		return ln.Addr().(*net.TCPAddr).Port
	default:
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pc.Close() }()
		return pc.LocalAddr().(*net.UDPAddr).Port
	}
}

// probeRedirect, the only code that finds a missing pf redirect, is tested
// on loopback without pf: a probe from a port to itself stands for a
// redirect in place, since what it sends reaches its own listener; one
// from a port nothing listens on, or another listener holds, stands for a
// missing redirect, and must fail within probeLimit rather than pass.
func TestProbeRedirect(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	for _, nw := range []string{"tcp", "udp"} {
		t.Run(nw+"/redirected", func(t *testing.T) {
			p := unusedPort(t, nw)
			if err := probeRedirect(nw, lo, p, p); err != nil {
				t.Errorf("a probe that reaches its own listener: %v", err)
			}
		})
		t.Run(nw+"/not redirected", func(t *testing.T) {
			from, to := unusedPort(t, nw), unusedPort(t, nw)
			if from == to {
				t.Skip("the two free ports are one")
			}
			start := time.Now()
			if err := probeRedirect(nw, lo, from, to); err == nil {
				t.Errorf("%s from %d to %d, nothing on %d: no error", nw, from, to, from)
			}
			if d := time.Since(start); d > probeLimit+time.Second {
				t.Errorf("the probe took %v, longer than probeLimit %v", d, probeLimit)
			}
		})
		// Another process's listener on from takes what is sent: the probe
		// must count only what reaches its own listener on to.
		t.Run(nw+"/another listener", func(t *testing.T) {
			var from int
			switch nw {
			case "tcp":
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = ln.Close() }()
				from = ln.Addr().(*net.TCPAddr).Port
			default:
				pc, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = pc.Close() }()
				from = pc.LocalAddr().(*net.UDPAddr).Port
			}
			to := unusedPort(t, nw)
			if to == from {
				t.Skip("the free port is the listener's")
			}
			if err := probeRedirect(nw, lo, from, to); err == nil {
				t.Errorf("%s from %d, held by another listener, to %d: no error", nw, from, to)
			}
		})
	}
}

// The probe refuses a network it has no probe for.
func TestProbeRedirectUnknownNetwork(t *testing.T) {
	if err := probeRedirect("sctp", netip.MustParseAddr("127.0.0.1"), 1, 1); err == nil {
		t.Error("sctp: no error")
	}
}
