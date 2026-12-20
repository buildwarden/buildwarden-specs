package launch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/release/fixture"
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

func TestHostAddressesAreTheRangesHostAddresses(t *testing.T) {
	got := upstream.HostAddresses()
	if len(got) != 3*254 {
		t.Fatalf("%d addresses, want %d", len(got), 3*254)
	}
	for _, a := range []string{"192.0.2.1", "192.0.2.254", "198.51.100.53", "203.0.113.10"} {
		if !contains(got, netip.MustParseAddr(a)) {
			t.Errorf("%s is missing", a)
		}
	}
	for _, a := range []string{"192.0.2.0", "192.0.2.255", "203.0.113.255", "10.0.0.1"} {
		if contains(got, netip.MustParseAddr(a)) {
			t.Errorf("%s is there", a)
		}
	}
}

func contains(s []netip.Addr, a netip.Addr) bool {
	for _, b := range s {
		if a == b {
			return true
		}
	}
	return false
}

// The README gives the command that adds the aliases, and the command adds
// exactly upstream.HostAddresses.
func TestAliasCommandAddsTheUpstreamAddresses(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), AliasCommand) {
		t.Errorf("README.md does not give the alias command:\n%s", AliasCommand)
	}
	nets, ok := strings.CutPrefix(AliasCommand, "for net in ")
	nets, _, cut := strings.Cut(nets, "; do for i in $(seq 1 254);")
	if !ok || !cut {
		t.Fatalf("the alias command is not the loop this test reads: %s", AliasCommand)
	}
	var added []netip.Addr
	for _, n := range strings.Fields(nets) {
		for i := 1; i <= 254; i++ {
			added = append(added, netip.MustParseAddr(n+"."+strconv.Itoa(i)))
		}
	}
	want := upstream.HostAddresses()
	if len(added) != len(want) {
		t.Fatalf("the command adds %d addresses, want %d", len(added), len(want))
	}
	for i := range added {
		if added[i] != want[i] {
			t.Fatalf("the command's address %d is %s, want %s", i, added[i], want[i])
		}
	}
}

func TestUpstreamHeld(t *testing.T) {
	have, _ := allUpstream()
	if err := upstreamHeld(have); err != nil {
		t.Fatal(err)
	}
	err := upstreamHeld(have[2:])
	if err == nil {
		t.Fatal("no error with 192.0.2.1 missing")
	}
	for _, want := range []string{"1 are missing, 192.0.2.1 the first", AliasCommand, "launchd"} {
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
	f := hostTarget(t, "relay")
	if _, err := onDarwin(f, allUpstream); err != nil {
		t.Fatalf("an exec relay on a frames link: %v", err)
	}
	none := func() ([]netip.Addr, error) { return nil, nil }
	if _, err := onDarwin(f, none); err == nil || !strings.Contains(err.Error(), "are missing") {
		t.Fatalf("with no alias: %v", err)
	}
	failing := func() ([]netip.Addr, error) { return nil, errors.New("no interfaces") }
	if _, err := onDarwin(f, failing); err == nil || !strings.Contains(err.Error(), "no interfaces") {
		t.Fatalf("with the addresses unreadable: %v", err)
	}
}

// The darwin start runs the fixture relay as a process of this host on any
// Unix host: its claim endpoint on loopback, its frame socket as its
// descriptor 3, and the networks of its sides.
func TestHostRelayStartsTheFixtureRelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no frame socket to give a relay")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	bin, err := fixture.Binary(ctx, fixture.None)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fixture.Cleanup)
	a, err := newHostRelay(hostTarget(t, bin), allUpstream)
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

	// A relay that exits at once is a start error that carries its output.
	f := hostTarget(t, bin)
	f.Exec.Argv = f.Exec.Argv[:len(f.Exec.Argv)-1]
	bad := &hostRelay{f: f}
	if _, err := bad.Start(ctx, attach.Params{}); err == nil || !strings.Contains(err.Error(), "exited before it served its claim endpoint") || !strings.Contains(err.Error(), "--fd") {
		t.Fatalf("a relay without --fd: %v", err)
	}
}
