package launch

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/release"
	"github.com/buildwarden/buildwarden-specs/conformance/release/fixture"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// releaseDir is a release of a manifest alone, or of nothing when it is "".
func releaseDir(t *testing.T, manifest string) string {
	t.Helper()
	dir := t.TempDir()
	if manifest != "" {
		if err := os.WriteFile(filepath.Join(dir, release.ManifestName), []byte(manifest), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const shapeManifest = `{"manifest_version": 1, "relay": "r", "version": "0.0.0", "specs": [], "binaries": [],
"shapes": [{"shape": "linux-vm/v1", "os": "linux", "arch": "arm64"}, {"shape": "example/v2"}]}`

// TestReleaseDeclares: a release's attachment declares its shapes, that it
// boots nothing outside the sandbox, and a manifest it could not read, by
// which a suite tells "no such shape" from "nobody knows".
func TestReleaseDeclares(t *testing.T) {
	for _, tt := range []struct {
		name, manifest string
		shapes         []target.ReleaseShape
		unread         bool
	}{
		{"shapes", shapeManifest, []target.ReleaseShape{{Name: "linux-vm/v1", OS: "linux", Arch: "arm64"}, {Name: "example/v2"}}, false},
		{"no manifest", "", nil, true},
		{"not JSON", "{", nil, true},
	} {
		dir := releaseDir(t, tt.manifest)
		for _, sandboxed := range []bool{false, true} {
			r, err := NewRelease("r", dir, dir, sandboxed)
			if err != nil {
				t.Fatal(err)
			}
			d := r.Declared()
			boots := sandboxed && runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
			if !slices.Equal(d.Shapes, tt.shapes) || d.ManifestUnread != tt.unread || d.Boots != boots {
				t.Errorf("%s, sandboxed %v: %+v, unread %v, boots %v", tt.name, sandboxed, d.Shapes, d.ManifestUnread, d.Boots)
			}
			// Whether docker is there is not declared: its absence fails the
			// case that starts an image, and says so.
			if d.Containers != (sandboxed && runtime.GOOS == "linux") {
				t.Errorf("%s, sandboxed %v: containers %v", tt.name, sandboxed, d.Containers)
			}
			if err := r.Close(); err != nil {
				t.Error(err)
			}
		}
	}
}

// TestReleaseStartsBinary: a release's binary serves its claim endpoint on
// loopback, requiring its token, and refuses a start without any one value,
// both alike whether the attachment is sandboxed or not: the sandbox is for
// the boot of a release's image alone. The fixture's binary is a relay
// started in container mode only, so a start in another mode would fail here.
func TestReleaseStartsBinary(t *testing.T) {
	t.Cleanup(fixture.Cleanup)
	dir := t.TempDir()
	if err := fixture.Write(t.Context(), dir, fixture.None); err != nil {
		t.Fatal(err)
	}
	for _, sandboxed := range []bool{false, true} {
		r, err := NewRelease("r", dir, dir, sandboxed)
		if err != nil {
			t.Fatal(err)
		}
		name := r.Declared().Binary
		if name != fixture.BinaryName() {
			t.Fatalf("sandboxed %v: the release declares the binary %q, want %q", sandboxed, name, fixture.BinaryName())
		}
		in, n, err := r.StartBinary(t.Context(), name)
		if err != nil {
			t.Fatalf("StartBinary, sandboxed %v: %v", sandboxed, err)
		}
		ep := in.Claim()
		if ap, err := netip.ParseAddrPort(ep.Address); err != nil || !ap.Addr().IsLoopback() {
			t.Errorf("sandboxed %v: the claim endpoint is at %q, want an address of loopback", sandboxed, ep.Address)
		}
		// The fixture's log says "mode container", the words of
		// relay-shape-oci-image's OCIIMAGE-14: the check is still that the
		// binary was started in container mode.
		if !strings.Contains(string(in.Log()), "mode container") {
			t.Errorf("sandboxed %v: the binary was not started in container mode: %s", sandboxed, in.Log())
		}
		c := &http.Client{Transport: &http.Transport{DialContext: n.Dial}}
		resp, err := c.Post("http://"+ep.Address+"/v1/claim", "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("sandboxed %v: %v", sandboxed, err)
		}
		_ = resp.Body.Close()
		if ep.Token == "" || resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("sandboxed %v: token %q, a claim without it answered %s, want 401", sandboxed, ep.Token, resp.Status)
		}
		if _, err := in.Frames(); !errors.Is(err, attach.ErrNoFrames) {
			t.Errorf("sandboxed %v: Frames: %v, want ErrNoFrames", sandboxed, err)
		}
		if err := in.Stop(); err != nil {
			t.Errorf("Stop, sandboxed %v: %v", sandboxed, err)
		}
		for _, omit := range attach.Omissions {
			status, stderr, err := r.RunBinary(t.Context(), name, omit)
			// The refusal names the value, so it is of that omission and not
			// of another fault in how the harness starts the binary.
			if named := strings.Contains(strings.ToLower(string(stderr)), omit); err != nil || status == 0 || !named {
				t.Errorf("RunBinary without %s, sandboxed %v: status %d, %v: %s", omit, sandboxed, status, err, stderr)
			}
		}
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	}
}

// TestReleaseDeclaresContainerBinary: the launch cases apply by the mode
// container alone, so a release whose binary for this host lists another mode
// declares no binary to start.
func TestReleaseDeclaresContainerBinary(t *testing.T) {
	for _, tt := range []struct{ modes, want string }{
		{`"container", "vm"`, "b"},
		{`"vm"`, ""},
		{`"host"`, ""},
	} {
		dir := releaseDir(t, `{"manifest_version": 1, "relay": "r", "version": "0.0.0", "specs": [], "binaries": [{"os": "`+
			runtime.GOOS+`", "arch": "`+runtime.GOARCH+`", "modes": [`+tt.modes+`], "file": {"name": "b", "size": 0, "sha256": ""}}]}`)
		r, err := NewRelease("r", dir, dir, true)
		if err != nil {
			t.Fatal(err)
		}
		if d := r.Declared(); d.Binary != tt.want || d.ManifestUnread {
			t.Errorf("modes [%s]: the binary %q, unread %v, want %q", tt.modes, d.Binary, d.ManifestUnread, tt.want)
		}
		_ = r.Close()
	}
}

// TestReleaseVMRefusals: a boot this host cannot make is an error that says
// what is missing, before anything is copied or started.
func TestReleaseVMRefusals(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := releaseDir(t, shapeManifest)
	for _, sandboxed := range []bool{false, true} {
		r, err := NewRelease("r", dir, dir, sandboxed)
		if err != nil {
			t.Fatal(err)
		}
		want := "boots a release's VM in the Linux sandbox"
		if r.Declared().Boots {
			want = "`sudo apt-get install " + machines[runtime.GOARCH].pkg + "`"
		}
		_, _, err = r.StartVM(t.Context(), attach.VM{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("StartVM, sandboxed %v: %v, want an error that says %q", sandboxed, err, want)
		}
		if _, err = r.RunVM(t.Context(), attach.VM{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("RunVM, sandboxed %v: %v, want an error that says %q", sandboxed, err, want)
		}
		_ = r.Close()
	}
}

// loopbackVM is one VM's links on this host's loopback, with its claim
// endpoint at claim: a VM here is only a process.
type loopbackVM struct{ claim netip.AddrPort }

func (l loopbackVM) Claim() netip.AddrPort { return l.claim }
func (l loopbackVM) Upstream() (relay, harness netip.Prefix) {
	p := netip.PrefixFrom(l.claim.Addr(), 8)
	return p, p
}
func (loopbackVM) Build(int) error           { return nil }
func (loopbackVM) GuestNICs() []*os.File     { return nil }
func (loopbackVM) Start(cmd *exec.Cmd) error { return cmd.Start() }
func (loopbackVM) Frames() (net.Conn, bool)  { return nil, false }
func (loopbackVM) Close() error              { return nil }

// loopbackGuests gives every VM those links.
type loopbackGuests struct{ vm loopbackVM }

func (g loopbackGuests) Harness() attach.Network    { return attach.Host(g.vm.claim.Addr()) }
func (loopbackGuests) Build() attach.Network        { return nil }
func (g loopbackGuests) links() (guestLinks, error) { return g.vm, nil }
func (loopbackGuests) Close() error                 { return nil }

// TestRunToPowerOff runs the test binary as a VM that ends by itself, one
// whose claim endpoint answers first, and one that stays on.
func TestRunToPowerOff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the qemu launcher runs on Linux and darwin; this checks its process handling on a POSIX host")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(helperEnv, "1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	serving := netip.MustParseAddrPort(ln.Addr().String())
	free, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	silent := netip.MustParseAddrPort(free)
	for _, tt := range []struct {
		name     string
		claim    netip.AddrPort
		how      string
		answered bool
		exit     string
		err      string
	}{
		{"powers off", silent, "exit=0", false, "exit status 0", ""},
		{"fails", silent, "exit=1", false, "exit status 1", ""},
		{"answers first", serving, "exit=0", true, "exit status 0", ""},
		{"stays on", silent, "wait", false, "signal: terminated", "did not power off by itself"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := parse(t, qemuRelayFile)
			m := vmm{table: "qemu", argv: func(target.File, string, io.Writer, map[string]string) ([]string, error) {
				return []string{exe, "console=init: no token", tt.how}, nil
			}}
			a := &vmRelay{f: f, vmm: m, sb: loopbackGuests{loopbackVM{tt.claim}}, ready: regexp.MustCompile("^never$")}
			// Long enough for the test binary to start; the one that stays
			// on is waited for no longer.
			limit := 30 * time.Second
			if tt.err != "" {
				limit = time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			run, err := a.runToPowerOff(ctx)
			if tt.err == "" && err != nil || tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)) {
				t.Errorf("error %v, want %q", err, tt.err)
			}
			if run.Answered != tt.answered || run.Exit != tt.exit || tt.err == "" && !strings.Contains(string(run.Console), "init: no token") {
				t.Errorf("answered %v, %s, console %q", run.Answered, run.Exit, run.Console)
			}
		})
	}
}
