package launch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/sandbox"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// The firecracker launcher's tests boot no VM and build no sandbox: they
// check the configuration it writes, its refusals, and its process handling
// with the test binary standing in for firecracker.

const firecrackerRelayFile = `role = "relay"
os = ["linux"]
launcher = "firecracker"
[firecracker]
binary = "bin/firecracker"
kernel = "appliance/vmlinuz"
initrd = "/abs/initramfs"
memory_mib = 512
append = "console=ttyS0 reboot=k warden.nat_ip={upstream_addr} warden.nat_prefix={upstream_prefix} warden.nat_gw={upstream_gw} warden.claim_token={token}"
ready = '^relay: serving'
[relay]
mode = "vm"
link = "ip"
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
pre_claim_address = false
no_resolver_config = true
token_required = true
`

// The configuration is the VM the design gives, in firecracker's form; it is
// readable by its owner alone, and the claim token is in it and not on the
// command line.
func TestFirecrackerArgv(t *testing.T) {
	f := parse(t, firecrackerRelayFile)
	dir := t.TempDir()
	v := map[string]string{"token": "abc", "upstream_addr": "100.64.0.5", "upstream_prefix": "30", "upstream_gw": "100.64.0.6"}
	got, err := firecrackerArgv(f, dir, v)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, firecrackerConfig)
	want := []string{"bin/firecracker", "--no-api", "--config-file", file, "--log-path", "/dev/stderr", "--level", "Warning"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if slices.ContainsFunc(got, func(a string) bool { return strings.Contains(a, "abc") }) {
		t.Errorf("the token is among firecracker's arguments: %q", got)
	}
	st, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("the configuration's mode is %v, want 0600", st.Mode().Perm())
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(b, &config); err != nil {
		t.Fatal(err)
	}
	wantConfig := map[string]any{
		"boot-source": map[string]any{
			"kernel_image_path": filepath.Join(filepath.Dir(f.Path), "appliance/vmlinuz"),
			"initrd_path":       "/abs/initramfs",
			"boot_args":         "console=ttyS0 reboot=k warden.nat_ip=100.64.0.5 warden.nat_prefix=30 warden.nat_gw=100.64.0.6 warden.claim_token=abc",
		},
		"machine-config": map[string]any{"vcpu_count": 1.0, "mem_size_mib": 512.0},
		// The build link's NIC first: the guest's eth0.
		"network-interfaces": []any{
			map[string]any{"iface_id": "build", "host_dev_name": sandbox.GuestTaps[0], "guest_mac": sandbox.GuestMACs[0]},
			map[string]any{"iface_id": "upstream", "host_dev_name": sandbox.GuestTaps[1], "guest_mac": sandbox.GuestMACs[1]},
		},
		"entropy": map[string]any{},
		"drives":  []any{},
	}
	if g, w := fmt.Sprint(config), fmt.Sprint(wantConfig); g != w {
		t.Errorf("the configuration is\n%s\nwant\n%s", g, w)
	}
	delete(v, "token")
	if _, err := firecrackerArgv(f, dir, v); err == nil || !strings.Contains(err.Error(), "firecracker.append: {token} has no value") {
		t.Errorf("a start with no token: %v", err)
	}
}

func TestFirecrackerDeclared(t *testing.T) {
	d := parse(t, firecrackerRelayFile).Declared()
	if !d.FreshInstances || !d.ClaimToken || d.NoClaimToken || !d.NoPreClaimAddress || d.ResolverConfig || !d.NoResolverConfig {
		t.Errorf("Declared = %+v", d)
	}
}

// A host other than linux on amd64, or one whose /dev/kvm does not open, is
// refused before anything is made; then a program or file that is not there.
func TestNewFirecrackerRelayErrors(t *testing.T) {
	f := firecrackerTarget(t, "serve")
	savedOS, savedArch, savedKVM := hostOS, hostArch, openKVM
	t.Cleanup(func() { hostOS, hostArch, openKVM = savedOS, savedArch, savedKVM })
	openKVM = func() error { return nil }
	for _, host := range [][2]string{{"darwin", "arm64"}, {"linux", "arm64"}, {"windows", "amd64"}} {
		hostOS, hostArch = host[0], host[1]
		want := fmt.Sprintf("%s: the firecracker launcher runs on linux on amd64 only, and this host is %s on %s", f.Path, host[0], host[1])
		if _, err := Attach(f); err == nil || err.Error() != want {
			t.Errorf("on %s: %v, want %q", host, err, want)
		}
	}
	hostOS, hostArch = "linux", "amd64"
	openKVM = func() error { return errors.New("open /dev/kvm: no such file or directory") }
	if _, err := Attach(f); err == nil || err.Error() != f.Path+": the firecracker launcher needs /dev/kvm: open /dev/kvm: no such file or directory" {
		t.Errorf("with no /dev/kvm: %v", err)
	}
	openKVM = func() error { return nil }
	for _, tt := range []struct {
		name, want string
		drop       func(*target.Firecracker)
	}{
		{"no such binary", `firecracker.binary "bw-no-such-firecracker"`, func(c *target.Firecracker) { c.Binary = "bw-no-such-firecracker" }},
		{"no such kernel", "firecracker.kernel: stat ", func(c *target.Firecracker) { c.Kernel = "/none" }},
		{"no such initrd", "firecracker.initrd: stat ", func(c *target.Firecracker) { c.Initrd = "/none" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g, c := f, *f.Firecracker
			tt.drop(&c)
			g.Firecracker = &c
			if _, err := Attach(g); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want one containing %q", err, tt.want)
			}
		})
	}
}

// firecrackerEnv makes the test binary, started as a component (helperEnv),
// stand in for firecracker; its value is what the stand-in does, as
// standInRunner's.
const firecrackerEnv = "BW_LAUNCH_FIRECRACKER"

// standInFirecracker is firecracker's stand-in: it takes firecracker's
// command line, fails unless the configuration file is its owner's alone and
// the token is not among its arguments, and then does what the vz runner's
// stand-in does with the configuration's kernel command line. Its NICs are
// the inherited sockets of the links the tests make (firecrackerTarget),
// not the taps the configuration names, which only the sandbox makes.
func standInFirecracker(how string, args []string) int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "stand-in:", err)
		return 2
	}
	at := slices.Index(args, "--config-file")
	if at < 0 || at+1 >= len(args) || !slices.Contains(args, "--no-api") {
		return fail(fmt.Errorf("not firecracker's command line: %q", args))
	}
	st, err := os.Stat(args[at+1])
	if err != nil {
		return fail(err)
	}
	if st.Mode().Perm() != 0o600 {
		return fail(fmt.Errorf("the configuration's mode is %v", st.Mode().Perm()))
	}
	b, err := os.ReadFile(args[at+1])
	if err != nil {
		return fail(err)
	}
	var config struct {
		BootSource struct {
			BootArgs string `json:"boot_args"`
		} `json:"boot-source"`
		NICs []struct {
			MAC string `json:"guest_mac"`
		} `json:"network-interfaces"`
	}
	if err := json.Unmarshal(b, &config); err != nil {
		return fail(err)
	}
	for _, w := range strings.Fields(config.BootSource.BootArgs) {
		if token, ok := strings.CutPrefix(w, "warden.claim_token="); ok && slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, token) }) {
			return fail(errors.New("the token is among firecracker's arguments"))
		}
	}
	runner := []string{"--append", config.BootSource.BootArgs}
	for i, n := range config.NICs {
		runner = append(runner, "--nic", fmt.Sprintf("fd:%d:%s", 3+i, n.MAC))
	}
	return standInRunner(how, runner)
}

// firecrackerTarget is a firecracker target of the stand-in, with its VMs on
// the links of the host's own process (hostGuests), which need no root: the
// sandbox's are the qemu launcher's, and this checks what firecracker's
// launcher adds to them.
func firecrackerTarget(t *testing.T, how string) target.File {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the firecracker launcher runs on Linux; this checks its process handling on a POSIX host")
	}
	t.Setenv(helperEnv, "1")
	t.Setenv(firecrackerEnv, how)
	file := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return parse(t, strings.NewReplacer(`"bin/firecracker"`, self(t),
		`"appliance/vmlinuz"`, "'"+file+"'", `"/abs/initramfs"`, "'"+file+"'").Replace(firecrackerRelayFile))
}

// firecrackerRelay is the attachment of the stand-in's target f on the
// links of the host's process.
func firecrackerRelay(t *testing.T, f target.File) attach.Attachment {
	t.Helper()
	saved := hostOS
	hostOS = "darwin"
	t.Cleanup(func() { hostOS = saved })
	a, err := newVMRelay(f, firecrackerVMM(f))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

// The start returns once the claim endpoint is reached, and Stop ends
// firecracker, by SIGTERM or, when it ignores that, killed after StopGrace,
// and removes the instance's directory with its configuration.
func TestFirecrackerStartAndStop(t *testing.T) {
	for how, signal := range map[string]string{"serve": "signal: terminated", "deaf": "signal: killed"} {
		t.Run(how, func(t *testing.T) {
			a := firecrackerRelay(t, firecrackerTarget(t, how))
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			in, err := a.Start(ctx, attach.Params{})
			if err != nil {
				t.Fatal(err)
			}
			if in.Claim().Token == "" {
				t.Error("the relay was given no claim token")
			}
			dir := in.(*vmInstance).dir
			if _, err := os.Stat(filepath.Join(dir, firecrackerConfig)); err != nil {
				t.Errorf("the configuration while the VM runs: %v", err)
			}
			if err := in.Stop(); err != nil {
				t.Fatal(err)
			}
			if got := in.Exit(); !strings.HasPrefix(got, signal) {
				t.Errorf("firecracker ended %q, want %q", got, signal)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the instance's directory after Stop: %v", err)
			}
		})
	}
}

// A firecracker that ends before the ready line, as it does when the guest
// resets (reboot=k), fails the start at once, with what it said on standard
// error, and leaves no configuration behind.
func TestFirecrackerExitsBeforeReady(t *testing.T) {
	// The instance's directory is made here, where nothing else is.
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	a := firecrackerRelay(t, firecrackerTarget(t, "exit"))
	_, err := a.Start(context.Background(), attach.Params{})
	if err == nil {
		t.Fatal("the start succeeded")
	}
	for _, want := range []string{`the VM exited before a line of its serial console matched firecracker.ready "^relay: serving"`, "stand-in: the VM does not start"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q: %v", want, err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(tmp, "bw-conformance-vm-*")); len(left) > 0 {
		t.Errorf("the instance's directory is left: %s", left)
	}
}
