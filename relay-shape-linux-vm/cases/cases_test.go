package cases

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance"
	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/inprocess"
	"github.com/buildwarden/buildwarden-specs/conformance/launch"
	"github.com/buildwarden/buildwarden-specs/conformance/release"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
	relayshapelinuxvm "github.com/buildwarden/buildwarden-specs/relay-shape-linux-vm"
)

// The harness's own fixture release has no shape, and a real image is not
// this repository's to hold, so these tests write releases of their own: the
// smallest files that meet the document, which would not boot. The boot cases
// are held to their verdicts with a release that boots nothing (booted,
// below).

// The architectures of the fixture's entries, and a binary's stand-in.
var archs = []string{"amd64", "arm64"}

func relayOf(arch string) []byte { return []byte("the relay for " + arch) }

// kernelOf is the header alone of a kernel of arch.
func kernelOf(arch string) []byte {
	b := make([]byte, 1024)
	if arch == "arm64" {
		copy(b, "MZ")
		copy(b[0x38:], "ARM\x64")
		return b
	}
	binary.LittleEndian.PutUint16(b[0x1fe:], 0xaa55)
	copy(b[0x202:], "HdrS")
	binary.LittleEndian.PutUint16(b[0x206:], 0x020f)
	b[0x211] = 1
	binary.LittleEndian.PutUint16(b[0x236:], 1)
	return b
}

// node is a file of a fixture's initramfs.
type node struct {
	name string
	mode uint32
	data []byte
}

const (
	regular   = 0o100000
	directory = 0o040000
)

func newc(nodes ...node) []byte {
	var b bytes.Buffer
	for _, n := range append(nodes, node{name: "TRAILER!!!"}) {
		fmt.Fprintf(&b, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
			0, n.mode, 0, 0, 1, 0, len(n.data), 0, 0, 0, 0, len(n.name)+1, 0)
		b.WriteString(n.name + "\x00")
		b.Write(make([]byte, (4-b.Len()%4)%4))
		b.Write(n.data)
		b.Write(make([]byte, (4-b.Len()%4)%4))
	}
	// Archives are commonly padded to a block.
	b.Write(make([]byte, 512))
	return b.Bytes()
}

func zipped(b []byte) []byte {
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	_, _ = z.Write(b)
	_ = z.Close()
	return out.Bytes()
}

func initramfsOf(relay []byte) []byte {
	return zipped(newc(
		node{"sbin", directory | 0o755, nil},
		node{"sbin/relay", regular | 0o755, relay},
		node{"init", regular | 0o755, []byte("#!")}))
}

// fixture is a release: its manifest as JSON decodes it, and its files.
type fixture struct {
	manifest map[string]any
	files    map[string][]byte
}

// put adds the file name with b and returns its description.
func (f *fixture) put(name string, b []byte) map[string]any {
	f.files[name] = b
	size, sum, _ := release.Digest(bytes.NewReader(b))
	return map[string]any{"name": name, "size": size, "sha256": sum}
}

// entry is the shape entry i, and roles its files.
func (f *fixture) entry(i int) map[string]any {
	return f.manifest["shapes"].([]any)[i].(map[string]any)
}

func (f *fixture) roles(i int) map[string]any { return f.entry(i)["files"].(map[string]any) }

// conforming is a release that meets the document, with an entry for each
// architecture.
func conforming() *fixture {
	f := &fixture{files: map[string][]byte{}}
	var bins, shapes []any
	for _, a := range archs {
		bins = append(bins, map[string]any{"os": "linux", "arch": a, "modes": []string{"vm"}, "file": f.put("relay_linux_"+a, relayOf(a))})
		shapes = append(shapes, map[string]any{
			"shape": shape, "os": "linux", "arch": a, "memory_mib": 512,
			"files": map[string]any{
				"kernel":    f.put("linux-vm_"+a+"_kernel", kernelOf(a)),
				"initramfs": f.put("linux-vm_"+a+"_initramfs", initramfsOf(relayOf(a))),
			},
		})
	}
	f.manifest = map[string]any{
		"manifest_version": 1, "relay": "fixture", "version": "0.0.0-fixture",
		"specs": []string{"relay-release-forms/v0.1.0"}, "binaries": bins, "shapes": shapes,
	}
	return f
}

// open writes f to a directory and attaches it as go test attaches the
// harness's fixture release.
func (f *fixture) open(t *testing.T) attach.Release {
	t.Helper()
	dir := t.TempDir()
	for name, b := range f.files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if f.manifest != nil {
		b, err := json.Marshal(f.manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, release.ManifestName), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := launch.NewRelease("fixture", dir, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// verdicts runs cases against a and gives each one's result, and the report.
// The runner closes a.
func verdicts(t *testing.T, a attach.Attachment, cases []runner.Case) (map[string]runner.Result, string) {
	t.Helper()
	l, err := relayshapelinuxvm.Spec.Load()
	if err != nil {
		t.Fatal(err)
	}
	h, err := conformance.Version()
	if err != nil {
		t.Fatal(err)
	}
	r := runner.Runner{Spec: relayshapelinuxvm.Spec.Directory, Version: l.Version, Harness: h}
	rep := r.Run(t.Context(), t.Name(), a, cases)
	var b bytes.Buffer
	_ = rep.Write(&b)
	out := map[string]runner.Result{}
	for _, c := range rep.Cases {
		out[c.Name] = c.Result
	}
	return out, b.String()
}

// TestConformingRelease: the cases of the files pass, and the boots are not
// applicable where the release's attachment boots nothing.
func TestConformingRelease(t *testing.T) {
	got, rep := verdicts(t, conforming().open(t), Cases)
	for _, c := range Cases {
		want := runner.Pass
		if c.Name == staticBootTakesAClaim.Name || c.Name == bootWithoutATokenPowersOff.Name {
			want = runner.NotApplicable
		}
		if got[c.Name] != want {
			t.Errorf("%s: %v, want %v", c.Name, got[c.Name], want)
		}
	}
	if t.Failed() {
		t.Log(rep)
	}
}

// TestReleaseWithoutTheShape: a release that carries only a binary, or
// another shape, is not judged by this suite.
func TestReleaseWithoutTheShape(t *testing.T) {
	none, other := conforming(), conforming()
	delete(none.manifest, "shapes")
	for i := range archs {
		other.entry(i)["shape"] = "example-vm-image/v1"
	}
	for name, f := range map[string]*fixture{"no shapes": none, "another shape": other} {
		got, rep := verdicts(t, f.open(t), Cases)
		for _, c := range Cases {
			if got[c.Name] != runner.NotApplicable {
				t.Errorf("%s: %s is %v, want not applicable\n%s", name, c.Name, got[c.Name], rep)
			}
		}
	}
}

// TestUnreadableManifest: a release whose manifest cannot be read fails, so
// that a wrong source is never a run with nothing to check.
func TestUnreadableManifest(t *testing.T) {
	f := conforming()
	f.manifest = nil
	got, rep := verdicts(t, f.open(t), Cases)
	for _, c := range Cases {
		if got[c.Name] != runner.Fail {
			t.Errorf("%s is %v, want a failure\n%s", c.Name, got[c.Name], rep)
		}
	}
}

// TestFaults holds each case of the files to failing a release with a fault
// it looks for, and to naming it.
func TestFaults(t *testing.T) {
	// initramfs puts b in place of the first entry's.
	initramfs := func(b []byte) func(*fixture) {
		return func(f *fixture) { f.roles(0)["initramfs"] = f.put("linux-vm_amd64_initramfs", b) }
	}
	kernel := func(i int, b []byte) func(*fixture) {
		return func(f *fixture) { f.roles(i)["kernel"] = f.put("linux-vm_"+archs[i]+"_kernel", b) }
	}
	relay := node{"sbin/relay", regular | 0o755, relayOf("amd64")}
	low := kernelOf("amd64")
	low[0x236] = 0
	old := kernelOf("amd64")
	binary.LittleEndian.PutUint16(old[0x206:], 0x020b)
	zboot := kernelOf("arm64")
	copy(zboot[4:], "zimg")
	for _, c := range []struct {
		name   string
		change func(*fixture)
		in     runner.Case
		want   string
	}{
		{"no initramfs", func(f *fixture) { delete(f.roles(0), "initramfs") }, entryValid, "initramfs"},
		{"no kernel", func(f *fixture) { delete(f.roles(1), "kernel") }, entryValid, "kernel"},
		{"no memory", func(f *fixture) { delete(f.entry(0), "memory_mib") }, entryValid, "memory_mib"},
		{"an architecture that is not the shape's", func(f *fixture) { f.entry(0)["arch"] = "riscv64" }, entryValid, "arch"},
		{"two entries for an architecture", func(f *fixture) { f.manifest["shapes"] = append(f.manifest["shapes"].([]any), f.entry(0)) }, entryValid, "more than one"},
		{"a file that is not there", func(f *fixture) { delete(f.files, "linux-vm_arm64_kernel") }, filesAsStated, "linux-vm_arm64_kernel"},
		{"a file of another digest", func(f *fixture) { f.files["linux-vm_amd64_kernel"][0]++ }, filesAsStated, "the manifest states"},
		{"the other architecture's kernel on amd64", kernel(0, kernelOf("arm64")), kernelOfItsArchitecture, "not a bzImage"},
		{"the other architecture's kernel on arm64", kernel(1, kernelOf("amd64")), kernelOfItsArchitecture, "arm64 Image"},
		{"a kernel with no 64-bit entry point", kernel(0, low), kernelOfItsArchitecture, "64-bit"},
		{"a kernel of an older boot protocol", kernel(0, old), kernelOfItsArchitecture, "2.11"},
		{"a kernel in an EFI zboot file", kernel(1, zboot), kernelOfItsArchitecture, "zboot"},
		{"an initramfs that is not gzip", initramfs(newc(relay)), initramfsHoldsInitAndRelay, "gzip"},
		{"an initramfs that is not newc", initramfs(zipped(bytes.Repeat([]byte("070707"), 100))), initramfsHoldsInitAndRelay, "070701"},
		{"an initramfs cut short", initramfs(zipped(newc(relay)[:130])), initramfsHoldsInitAndRelay, "cut short"},
		{"two archives", initramfs(zipped(append(newc(relay), newc(relay)...))), initramfsHoldsInitAndRelay, "follows the archive"},
		{"no init", initramfs(zipped(newc(relay))), initramfsHoldsInitAndRelay, "no executable regular file init"},
		{"an init elsewhere", initramfs(zipped(newc(relay, node{"sbin/init", regular | 0o755, nil}))), initramfsHoldsInitAndRelay, "no executable regular file init"},
		{"an init that is not executable", initramfs(zipped(newc(relay, node{"init", regular | 0o644, nil}))), initramfsHoldsInitAndRelay, "no executable regular file init"},
		{"a directory named init", initramfs(zipped(newc(relay, node{"init", directory | 0o755, nil}))), initramfsHoldsInitAndRelay, "no executable regular file init"},
		{"another relay", initramfs(initramfsOf(relayOf("arm64"))), initramfsHoldsInitAndRelay, "runs another relay"},
		{"no binary of the entry's platform", func(f *fixture) { f.manifest["binaries"] = f.manifest["binaries"].([]any)[1:] }, initramfsHoldsInitAndRelay, "no binary for linux/amd64"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := conforming()
			c.change(f)
			got, rep := verdicts(t, f.open(t), []runner.Case{c.in})
			if got[c.in.Name] != runner.Fail || !strings.Contains(rep, c.want) {
				t.Errorf("%s: %v, want a failure that says %q\n%s", c.in.Name, got[c.in.Name], c.want, rep)
			}
		})
	}
}

// booted is a release whose boots are given: the harness's own relay in the
// image's form, vm mode with no address before the claim, in place of
// StartVM's machine, and run in place of RunVM's.
type booted struct {
	attach.Release
	relay  attach.Attachment
	start  error
	log    func(address string) string
	run    attach.VMRun
	runErr error

	// asked is the last machine a case asked for.
	asked *attach.VM
}

func (b booted) Declared() target.Declared {
	d := b.Release.Declared()
	d.Boots = true
	return d
}

func (b booted) StartVM(ctx context.Context, vm attach.VM) (attach.Instance, attach.Network, error) {
	*b.asked = vm
	if b.start != nil {
		return nil, nil, b.start
	}
	in, err := b.relay.Start(ctx, attach.Params{})
	if err != nil {
		return nil, nil, err
	}
	n, err := b.relay.Network(attach.Claim)
	return logged{in, b.log(in.Claim().Address)}, n, err
}

func (b booted) RunVM(_ context.Context, vm attach.VM) (attach.VMRun, error) {
	*b.asked = vm
	return b.run, b.runErr
}

func (b booted) Close() error { return errors.Join(b.Release.Close(), b.relay.Close()) }

// logged is an instance with a console of its own.
type logged struct {
	attach.Instance
	log string
}

func (l logged) Log() []byte { return []byte(l.log) }

// TestBoots holds the two boot cases to their verdicts on what a boot showed.
func TestBoots(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("the shape has no image for " + runtime.GOARCH)
	}
	started := func(address string) string { return "INFO relay started: mode vm, claim address " + address + "\n" }
	container, err := inprocess.Relay("container")
	if err != nil {
		t.Fatal(err)
	}
	off := attach.VMRun{Exit: "exit status 0", Console: []byte("init: warden.claim_token is not set\nreboot: Power down\n")}
	for _, c := range []struct {
		name   string
		change func(*booted)
		in     runner.Case
		want   string // "" is a pass
	}{
		{"a claim taken", func(*booted) {}, staticBootTakesAClaim, ""},
		{"no boot", func(b *booted) { b.start = errors.New("the VM exited before its line") }, staticBootTakesAClaim, "the VM exited before its line"},
		{"a console without the start line", func(b *booted) { b.log = func(string) string { return "" } }, staticBootTakesAClaim, "LINUXVM-20"},
		{"a start line with another address", func(b *booted) { b.log = func(string) string { return started("10.0.0.9:8301") } }, staticBootTakesAClaim, "LINUXVM-20"},
		// A relay in container mode has a segment and refuses a build_link.
		{"a claim refused", func(b *booted) { b.relay = container }, staticBootTakesAClaim, "not 200"},
		{"powered off", func(b *booted) { b.run = off }, bootWithoutATokenPowersOff, ""},
		{"still on", func(b *booted) { b.runErr = errors.New("still on") }, bootWithoutATokenPowersOff, "until the machine powers itself off: still on"},
		{"answered first", func(b *booted) { b.run = off; b.run.Answered = true }, bootWithoutATokenPowersOff, "accepted a connection"},
		// qemu's -no-reboot ends with 0 on a reset too; only the kernel's
		// line tells it from the power-off that LINUXVM-22 asks for.
		{"a reset", func(b *booted) {
			b.run = off
			b.run.Console = []byte("init: warden.claim_token is not set\nreboot: Restarting system\n")
		}, bootWithoutATokenPowersOff, "other than by powering off"},
		{"a kernel panic", func(b *booted) { b.run = off; b.run.Console = []byte("Kernel panic - not syncing") }, bootWithoutATokenPowersOff, "other than by powering off"},
		{"a machine that was never made", func(b *booted) { b.run = off; b.run.Exit = "exit status 1" }, bootWithoutATokenPowersOff, "other than by powering off"},
		{"powered off without saying why", func(b *booted) { b.run = off; b.run.Console = []byte("reboot: Power down\n") }, bootWithoutATokenPowersOff, "did not say on the console"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var asked attach.VM
			b := booted{Release: conforming().open(t), relay: inprocess.VMWithoutPreClaimAddress(), log: started, asked: &asked}
			c.change(&b)
			got, rep := verdicts(t, b, []runner.Case{c.in})
			want := runner.Fail
			if c.want == "" {
				want = runner.Pass
			}
			if got[c.in.Name] != want || !strings.Contains(rep, c.want) {
				t.Errorf("%s: %v, want %v with %q\n%s", c.in.Name, got[c.in.Name], want, c.want, rep)
			}
			// The machine is the entry's, and its command line has the token
			// in the one case alone.
			if asked.Kernel != "linux-vm_"+runtime.GOARCH+"_kernel" || asked.Initrd != "linux-vm_"+runtime.GOARCH+"_initramfs" || asked.MemoryMiB != 512 ||
				strings.Contains(asked.Append, "{token}") != (c.in.Name == staticBootTakesAClaim.Name) {
				t.Errorf("%s asked for %+v", c.in.Name, asked)
			}
		})
	}
}

// TestNoEntryForThisHost: a release for the other architecture alone is
// checked by its files and booted nowhere.
func TestNoEntryForThisHost(t *testing.T) {
	f := conforming()
	f.manifest["shapes"] = []any{f.entry(map[string]int{"amd64": 1}[runtime.GOARCH])}
	b := booted{Release: f.open(t), relay: inprocess.VMWithoutPreClaimAddress(), asked: new(attach.VM)}
	got, rep := verdicts(t, b, []runner.Case{entryValid, staticBootTakesAClaim, bootWithoutATokenPowersOff})
	if got[entryValid.Name] != runner.Pass || got[staticBootTakesAClaim.Name] != runner.NotApplicable || got[bootWithoutATokenPowersOff.Name] != runner.NotApplicable {
		t.Errorf("%v\n%s", got, rep)
	}
}
