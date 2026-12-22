package launch

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
)

// The qemu launcher's tests are tier 0, as the other relay launchers' are:
// they check the command line it builds, its readiness on the serial
// console and its stop, with the test binary as a fake qemu, and none builds
// a sandbox or boots a VM.

const qemuRelayFile = `role = "relay"
os = ["linux"]
launcher = "qemu"
[qemu]
binary = "qemu-system-x86_64"
machine = "q35"
kernel = "appliance/vmlinuz"
initrd = "/abs/initramfs"
memory_mib = 256
append = "console=ttyS0 warden.nat_ip={upstream_addr} warden.nat_prefix={upstream_prefix} warden.nat_gw={upstream_gw} warden.claim_token={token}"
ready = '^relay: serving'
[relay]
mode = "vm"
link = "ip"
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
pre_claim_address = false
no_resolver_config = true
token_required = true
`

func TestQEMUArgv(t *testing.T) {
	f := parse(t, qemuRelayFile)
	v := map[string]string{"token": "abc", "upstream_addr": "100.64.0.5", "upstream_prefix": "30", "upstream_gw": "100.64.0.6"}
	dir := filepath.Dir(f.Path)
	for _, tt := range []struct{ accel, cpu string }{{"kvm", "host"}, {"tcg", "max,-sha-ni"}} {
		got, err := qemuArgv(f, "linux", tt.accel, v)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{
			"qemu-system-x86_64",
			"-machine", "q35", "-accel", tt.accel, "-cpu", tt.cpu, "-m", "256",
			"-kernel", filepath.Join(dir, "appliance/vmlinuz"), "-initrd", "/abs/initramfs",
			"-append", "console=ttyS0 warden.nat_ip=100.64.0.5 warden.nat_prefix=30 warden.nat_gw=100.64.0.6 warden.claim_token=abc",
			"-nodefaults", "-no-user-config", "-display", "none", "-serial", "stdio", "-no-reboot",
			"-device", "virtio-rng-pci,disable-legacy=on,addr=2",
			"-netdev", "tap,id=n0,fd=3", "-device", "virtio-net-pci,netdev=n0,mac=52:54:00:62:77:01,romfile=,disable-legacy=on,addr=1",
			"-netdev", "tap,id=n1,fd=4", "-device", "virtio-net-pci,netdev=n1,mac=52:54:00:62:77:02,romfile=,disable-legacy=on,addr=3",
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", tt.accel, got, want)
		}
	}
	delete(v, "token")
	if _, err := qemuArgv(f, "linux", "kvm", v); err == nil || !strings.Contains(err.Error(), "qemu.append: {token} has no value") {
		t.Errorf("a start with no token: %v", err)
	}
}

// onFrames is the text of a qemu relay's file on a frames link.
func onFrames(text string) string {
	return strings.Replace(text, `link = "ip"`, `link = "frames"`, 1)
}

// On a frames link the build NIC is the inherited socket, and on darwin the
// upstream NIC is one too; the CPU is the host's under HVF.
func TestQEMUArgvLinks(t *testing.T) {
	const tap, dgram = "tap,id=n%d,fd=%d", "dgram,id=n%d,local.type=fd,local.str=%d"
	v := map[string]string{"token": "abc", "upstream_addr": "100.64.0.5", "upstream_prefix": "30", "upstream_gw": "100.64.0.6"}
	for _, tt := range []struct {
		name, text, goos, accel, cpu string
		netdevs                      [2]string
	}{
		{"ip on linux", qemuRelayFile, "linux", "kvm", "host", [2]string{tap, tap}},
		{"frames on linux", onFrames(qemuRelayFile), "linux", "tcg", "max,-sha-ni", [2]string{dgram, tap}},
		// The flag is an x86_64 CPU's alone: another refuses to start with it.
		{"an emulated aarch64", strings.Replace(qemuRelayFile, "qemu-system-x86_64", "/opt/qemu-system-aarch64", 1), "linux", "tcg", "max", [2]string{tap, tap}},
		{"frames on darwin", onFrames(qemuRelayFile), "darwin", "hvf", "host", [2]string{dgram, dgram}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			argv, err := qemuArgv(parse(t, tt.text), tt.goos, tt.accel, v)
			if err != nil {
				t.Fatal(err)
			}
			var netdevs []string
			for i, a := range argv {
				if a == "-netdev" {
					netdevs = append(netdevs, argv[i+1])
				}
			}
			want := []string{fmt.Sprintf(tt.netdevs[0], 0, 3), fmt.Sprintf(tt.netdevs[1], 1, 4)}
			if !slices.Equal(netdevs, want) {
				t.Errorf("the NICs are %q, want %q", netdevs, want)
			}
			if i := slices.Index(argv, "-cpu"); argv[i+1] != tt.cpu {
				t.Errorf("the CPU is %q, want %q", argv[i+1], tt.cpu)
			}
		})
	}
}

// With initrd_addr the file is guest-loader's and -initrd is not given; its
// path's commas do not end the option.
func TestQEMUArgvInitrdAddr(t *testing.T) {
	text := strings.NewReplacer("memory_mib = 256", "memory_mib = 256\ninitrd_addr = 0x48000000", "/abs/initramfs", "/a,b/relay").Replace(qemuRelayFile)
	v := map[string]string{"token": "abc", "upstream_addr": "100.64.0.5", "upstream_prefix": "30", "upstream_gw": "100.64.0.6"}
	argv, err := qemuArgv(parse(t, text), "linux", "tcg", v)
	if err != nil {
		t.Fatal(err)
	}
	if want := "guest-loader,addr=0x48000000,initrd=/a,,b/relay"; !slices.Contains(argv, want) || slices.Contains(argv, "-initrd") {
		t.Errorf("got %q, want the device %q and no -initrd", argv, want)
	}
}

func TestQEMUDeclared(t *testing.T) {
	d := parse(t, qemuRelayFile).Declared()
	if !d.FreshInstances || !d.ClaimToken || d.NoClaimToken || !d.NoPreClaimAddress || d.ResolverConfig || !d.NoResolverConfig {
		t.Errorf("Declared = %+v", d)
	}
}

func TestNewQEMURelayErrors(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "vmlinuz")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	none := filepath.Join(dir, "none")
	target := func(binary, kernel, initrd string) string {
		r := strings.NewReplacer(`"qemu-system-x86_64"`, `'`+binary+`'`,
			`"appliance/vmlinuz"`, `'`+kernel+`'`, `"/abs/initramfs"`, `'`+initrd+`'`)
		return r.Replace(qemuRelayFile)
	}
	for _, tt := range []struct{ name, text, want string }{
		{"no such binary", target("bw-no-such-qemu", file, file), `qemu.binary "bw-no-such-qemu"`},
		{"no such kernel", target(exe, none, file), "qemu.kernel: stat " + none},
		{"no such initrd", target(exe, file, none), "qemu.initrd: stat " + none},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newQEMURelay(parse(t, tt.text))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestConsole(t *testing.T) {
	var log logBuffer
	c := newConsole(&log, regexp.MustCompile(`^relay: serving$`))
	for _, p := range []string{"init: up\r\n", "relay: ser", "ving at x\r\n", "relay: serv", "ing\r", "\nafter"} {
		if _, err := c.Write([]byte(p)); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.waitReady(context.Background(), time.Second, nil, "^relay: serving$"); err != nil {
		t.Fatal(err)
	}
	if got, want := string(log.Bytes()), "init: up\r\nrelay: serving at x\r\nrelay: serving\r\nafter"; got != want {
		t.Errorf("log %q, want %q", got, want)
	}

	c = newConsole(&log, regexp.MustCompile(`^never$`))
	if err := c.waitReady(context.Background(), 50*time.Millisecond, nil, "^never$"); err == nil || !strings.Contains(err.Error(), `matched qemu.ready "^never$" within 50ms`) {
		t.Errorf("no ready line: %v", err)
	}
	exited := make(chan struct{})
	close(exited)
	if err := c.waitReady(context.Background(), time.Second, exited, "^never$"); err == nil || !strings.Contains(err.Error(), "the VM exited before") {
		t.Errorf("an exited VM: %v", err)
	}
}

// TestFakeQEMU runs the test binary as qemu: its console line is matched
// once it is whole, and Stop's termination ends it.
func TestFakeQEMU(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the qemu launcher runs on Linux; this checks its process handling on a POSIX host")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var log logBuffer
	c := newConsole(&log, regexp.MustCompile(`^relay: serving on 100\.64\.0\.1:8301$`))
	cmd := exec.Command(exe, "console=relay: serving on 100.64.0.1:8301", "wait")
	cmd.Env = append(os.Environ(), helperEnv+"=1")
	cmd.Stdout = c
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	if err := c.waitReady(context.Background(), 30*time.Second, done, "ready"); err != nil {
		t.Fatalf("%v\n%s", err, log.Bytes())
	}
	stopProcess(cmd.Process, done, syscall.SIGTERM)
	select {
	case <-done:
	default:
		t.Fatal("stopProcess returned before the process exited")
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || ws.Signal() != syscall.SIGTERM {
		t.Errorf("the fake qemu ended %v, want by SIGTERM", cmd.ProcessState)
	}
	// A process that has exited is not signalled again.
	stopProcess(cmd.Process, done, syscall.SIGTERM)
}

// TestWaitAccepting: the claim endpoint is served once it accepts a
// connection, however late in the limit; an endpoint that never accepts,
// or a VM that exits, fails with its reason.
func TestWaitAccepting(t *testing.T) {
	local := attach.Host(netip.MustParseAddr("127.0.0.1"))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	go func() {
		time.Sleep(100 * time.Millisecond)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return
		}
		defer l.Close()
		if c, err := l.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	if err := waitAccepting(context.Background(), 5*time.Second, nil, local, addr); err != nil {
		t.Fatalf("a late listener: %v", err)
	}

	l, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	_ = l.Close()
	if err := waitAccepting(context.Background(), 100*time.Millisecond, nil, local, closed); err == nil || !strings.Contains(err.Error(), "did not serve its claim endpoint") {
		t.Errorf("an endpoint that never accepts: %v", err)
	}
	exited := make(chan struct{})
	close(exited)
	if err := waitAccepting(context.Background(), 5*time.Second, exited, local, closed); err == nil || !strings.Contains(err.Error(), "the VM exited before") {
		t.Errorf("an exited VM: %v", err)
	}
}
