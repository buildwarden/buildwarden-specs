package launch

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/netstack"
	"github.com/buildwarden/buildwarden-specs/conformance/sandbox"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// The vz launcher's tests boot no VM: the runner is a Swift program that only
// a Mac compiles. The test binary stands in for it, on the links the launcher
// makes, which any Unix host has.

const vzRelayFile = `role = "relay"
os = ["darwin"]
launcher = "vz"
[vz]
runner = "bin/vzrun"
kernel = "appliance/vmlinuz"
initrd = "/abs/initramfs"
memory_mib = 512
append = "console=hvc0 warden.nat_ip={upstream_addr} warden.nat_prefix={upstream_prefix} warden.nat_gw={upstream_gw} warden.claim_token={token}"
ready = '^relay: serving'
[relay]
mode = "vm"
link = "frames"
kernel_interface = true
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
pre_claim_address = false
no_resolver_config = true
token_required = true
`

func TestVZArgv(t *testing.T) {
	f := parse(t, vzRelayFile)
	v := map[string]string{"token": "abc", "upstream_addr": "100.64.0.5", "upstream_prefix": "30", "upstream_gw": "100.64.0.6"}
	got, err := vzArgv(f, v)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"bin/vzrun",
		"--kernel", filepath.Join(filepath.Dir(f.Path), "appliance/vmlinuz"), "--initrd", "/abs/initramfs",
		"--append", "console=hvc0 warden.nat_ip=100.64.0.5 warden.nat_prefix=30 warden.nat_gw=100.64.0.6 warden.claim_token=abc",
		"--memory-mib", "512",
		"--nic", "fd:3:52:54:00:62:77:01", "--nic", "fd:4:52:54:00:62:77:02",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	delete(v, "token")
	if _, err := vzArgv(f, v); err == nil || !strings.Contains(err.Error(), "vz.append: {token} has no value") {
		t.Errorf("a start with no token: %v", err)
	}
}

// vzrunEnv makes the test binary, started as a component (helperEnv), stand
// in for the runner; its value is what the stand-in does.
const vzrunEnv = "BW_LAUNCH_VZRUN"

// standInRunner is the runner's stand-in: it takes the runner's own command
// line, and serves the claim endpoint a guest would, on the socket that is
// the guest's upstream NIC ("serve"), and also ignores SIGTERM ("deaf"), or
// ends with an error before it serves ("exit").
func standInRunner(how string, args []string) int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "stand-in:", err)
		return 2
	}
	fs := flag.NewFlagSet("vzrun", flag.ContinueOnError)
	var nics []string
	fs.String("kernel", "", "")
	fs.String("initrd", "", "")
	fs.Int("memory-mib", 0, "")
	line := fs.String("append", "", "")
	fs.Func("nic", "", func(s string) error { nics = append(nics, s); return nil })
	if err := fs.Parse(args); err != nil {
		return fail(err)
	}
	if how == "exit" {
		return fail(fmt.Errorf("the VM does not start"))
	}
	if how == "deaf" {
		signal.Ignore(syscall.SIGTERM)
	}
	key := map[string]string{}
	for _, w := range strings.Fields(*line) {
		k, v, _ := strings.Cut(w, "=")
		key[k] = v
	}
	addr, err := netip.ParsePrefix(key["warden.nat_ip"] + "/" + key["warden.nat_prefix"])
	if err != nil {
		return fail(err)
	}
	gw, err := netip.ParseAddr(key["warden.nat_gw"])
	if err != nil {
		return fail(err)
	}
	// The second NIC is the upstream one: fd:<n>:<mac>.
	nic := strings.SplitN(nics[1], ":", 3)
	var fd uintptr
	if _, err := fmt.Sscan(nic[1], &fd); err != nil {
		return fail(err)
	}
	mac, err := net.ParseMAC(nic[2])
	if err != nil {
		return fail(err)
	}
	c, err := net.FileConn(os.NewFile(fd, "upstream"))
	if err != nil {
		return fail(err)
	}
	st, err := netstack.New(c, netstack.Config{MAC: mac, Address: addr, Gateway: gw})
	if err != nil {
		return fail(err)
	}
	l, err := st.Network().Listen(context.Background(), "tcp", netip.AddrPortFrom(addr.Addr(), sandbox.ClaimPort).String())
	if err != nil {
		return fail(err)
	}
	fmt.Print("relay: serving\r\n")
	for {
		conn, err := l.Accept()
		if err != nil {
			return fail(err)
		}
		_ = conn.Close()
	}
}

// vzTarget is a vz target of the stand-in, on a host that is taken for a Mac.
func vzTarget(t *testing.T, how string) target.File {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the vz launcher runs on darwin; this checks its process handling on a POSIX host")
	}
	saved := hostOS
	hostOS = "darwin"
	t.Cleanup(func() { hostOS = saved })
	t.Setenv(helperEnv, "1")
	t.Setenv(vzrunEnv, how)
	file := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return parse(t, strings.NewReplacer(`"bin/vzrun"`, self(t),
		`"appliance/vmlinuz"`, "'"+file+"'", `"/abs/initramfs"`, "'"+file+"'").Replace(vzRelayFile))
}

// The start returns once the claim endpoint is reached over the upstream
// NIC's socket, and Stop ends the runner, by SIGTERM or, when it ignores
// that, killed after StopGrace.
func TestVZStartAndStop(t *testing.T) {
	for how, signal := range map[string]string{"serve": "signal: terminated", "deaf": "signal: killed"} {
		t.Run(how, func(t *testing.T) {
			a, err := Attach(vzTarget(t, how))
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			in, err := a.Start(ctx, attach.Params{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := in.Frames(); err != nil {
				t.Errorf("the build link: %v", err)
			}
			if in.Claim().Token == "" {
				t.Error("the relay was given no claim token")
			}
			if err := in.Stop(); err != nil {
				t.Fatal(err)
			}
			if got := in.Exit(); !strings.HasPrefix(got, signal) {
				t.Errorf("the runner ended %q, want %q", got, signal)
			}
		})
	}
}

// A runner that ends before the ready line fails the start at once, with
// what it said on standard error.
func TestVZRunnerExitsBeforeReady(t *testing.T) {
	a, err := Attach(vzTarget(t, "exit"))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	_, err = a.Start(context.Background(), attach.Params{})
	if err == nil {
		t.Fatal("the start succeeded")
	}
	for _, want := range []string{`the VM exited before a line of its serial console matched vz.ready "^relay: serving"`, "stand-in: the VM does not start"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q: %v", want, err)
		}
	}
}

func TestNewVZRelayErrors(t *testing.T) {
	f := vzTarget(t, "serve")
	hostOS = "linux"
	if _, err := Attach(f); err == nil || !strings.Contains(err.Error(), "the vz launcher starts a relay's VM under Apple's Virtualization framework, on darwin only") {
		t.Errorf("on linux: %v", err)
	}
	hostOS = "darwin"
	for _, tt := range []struct {
		name, want string
		drop       func(*target.VZ)
	}{
		{"no such runner", `vz.runner "bw-no-such-vzrun"`, func(z *target.VZ) { z.Runner = "bw-no-such-vzrun" }},
		{"no such kernel", "vz.kernel: stat ", func(z *target.VZ) { z.Kernel = "/none" }},
		{"no such initrd", "vz.initrd: stat ", func(z *target.VZ) { z.Initrd = "/none" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g, z := f, *f.VZ
			tt.drop(&z)
			g.VZ = &z
			if _, err := Attach(g); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want one containing %q", err, tt.want)
			}
		})
	}
}
