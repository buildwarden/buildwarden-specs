package cases

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance"
	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/launch"
	"github.com/buildwarden/buildwarden-specs/conformance/release"
	"github.com/buildwarden/buildwarden-specs/conformance/release/fixture"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	relayshapeociimage "github.com/buildwarden/buildwarden-specs/relay-shape-oci-image"
)

func TestMain(m *testing.M) {
	code := m.Run()
	fixture.Cleanup()
	os.Exit(code)
}

// The harness's own fixture release has no shape, so these tests write
// releases of their own, whose image is the harness's fixture image
// (fixture.Image) of a relay that is only bytes, and would not run.

// fixture is a release: its manifest as JSON decodes it, and its files.
type fixtureRelease struct {
	manifest map[string]any
	files    map[string][]byte
}

// put adds the file name with b and returns its description.
func (f *fixtureRelease) put(name string, b []byte) map[string]any {
	f.files[name] = b
	size, sum, _ := release.Digest(bytes.NewReader(b))
	return map[string]any{"name": name, "size": size, "sha256": sum}
}

func (f *fixtureRelease) entry() map[string]any {
	return f.manifest["shapes"].([]any)[0].(map[string]any)
}

func (f *fixtureRelease) roles() map[string]any { return f.entry()["files"].(map[string]any) }

// putImage makes im the entry's archive, and its image the reference by the
// manifest's digest.
func (f *fixtureRelease) putImage(t *testing.T, im fixture.Image) {
	t.Helper()
	b, digest, err := im.Archive()
	if err != nil {
		t.Fatal(err)
	}
	f.roles()["archive"] = f.put("oci-image_amd64.tar", b)
	f.entry()["image"] = "ghcr.io/example/relay@" + digest
}

// putLayout makes the archive of im's layout after change.
func (f *fixtureRelease) putLayout(t *testing.T, im fixture.Image, change func(map[string][]byte)) {
	t.Helper()
	files, _, err := im.Layout()
	if err != nil {
		t.Fatal(err)
	}
	change(files)
	b, err := fixture.Tar(files)
	if err != nil {
		t.Fatal(err)
	}
	f.roles()["archive"] = f.put("oci-image_amd64.tar", b)
	delete(f.entry(), "image")
}

const relayBytes = "the relay"

// conforming is a release that meets the document, for amd64.
func conforming(t *testing.T) *fixtureRelease {
	f := &fixtureRelease{files: map[string][]byte{}}
	f.manifest = map[string]any{
		"manifest_version": 1, "relay": "fixture", "version": "0.0.0-fixture",
		"specs": []string{"relay-release-forms/v0.1.0"},
		"binaries": []any{map[string]any{"os": "linux", "arch": "amd64", "modes": []string{"container"},
			"file": f.put("relay_linux_amd64", []byte(relayBytes))}},
		"shapes": []any{map[string]any{"shape": shape, "os": "linux", "arch": "amd64", "files": map[string]any{}}},
	}
	f.putImage(t, fixture.ConformingImage([]byte(relayBytes), "amd64"))
	return f
}

// open writes f to a directory and attaches it as go test attaches the
// harness's fixture release, or as the command does when sandboxed.
func (f *fixtureRelease) open(t *testing.T, sandboxed bool) attach.Release {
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
	r, err := launch.NewRelease("fixture", dir, dir, sandboxed)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// verdicts runs cases against a and gives each one's result, and the report.
// The runner closes a.
func verdicts(t *testing.T, a attach.Attachment, cases []runner.Case) (map[string]runner.Result, string) {
	t.Helper()
	l, err := relayshapeociimage.Spec.Load()
	if err != nil {
		t.Fatal(err)
	}
	h, err := conformance.Version()
	if err != nil {
		t.Fatal(err)
	}
	r := runner.Runner{Spec: relayshapeociimage.Spec.Directory, Version: l.Version, Harness: h}
	rep := r.Run(t.Context(), t.Name(), a, cases)
	var b bytes.Buffer
	_ = rep.Write(&b)
	out := map[string]runner.Result{}
	for _, c := range rep.Cases {
		out[c.Name] = c.Result
	}
	return out, b.String()
}

// static are the cases that read the release's files alone.
var static = []runner.Case{entryValid, filesAsStated, archiveIsOneImage, imageIsTheRelayAlone}

func wantAll(t *testing.T, name string, f *fixtureRelease, cases []runner.Case, want runner.Result) {
	t.Helper()
	got, rep := verdicts(t, f.open(t, false), cases)
	for _, c := range cases {
		if got[c.Name] != want {
			t.Errorf("%s: %s is %v, want %v\n%s", name, c.Name, got[c.Name], want, rep)
		}
	}
}

func TestConformingRelease(t *testing.T) {
	wantAll(t, "whole", conforming(t), static, runner.Pass)
	bare := conforming(t)
	delete(bare.entry(), "image")
	wantAll(t, "without the optional image", bare, static, runner.Pass)
	plain := conforming(t)
	im := fixture.ConformingImage([]byte(relayBytes), "amd64")
	im.Gzip, im.DockerManifest = false, false
	plain.putImage(t, im)
	wantAll(t, "a plain layer, and no manifest.json of docker's", plain, static, runner.Pass)
	// Outside the sandbox no image is started, which is said, not failed.
	wantAll(t, "the starts, not sandboxed", conforming(t), []runner.Case{containerTakesAClaim, containerWithoutATokenExits}, runner.NotApplicable)
}

// TestReleaseWithoutTheShape: a release that carries only a binary, or
// another shape, is not judged by this suite.
func TestReleaseWithoutTheShape(t *testing.T) {
	none, other := conforming(t), conforming(t)
	delete(none.manifest, "shapes")
	other.entry()["shape"] = "linux-vm/v1"
	wantAll(t, "no shapes", none, Cases, runner.NotApplicable)
	wantAll(t, "another shape", other, Cases, runner.NotApplicable)
}

// TestUnreadableManifest: a release whose manifest cannot be read fails, so
// that a wrong source is never a run with nothing to check.
func TestUnreadableManifest(t *testing.T) {
	f := conforming(t)
	f.manifest = nil
	wantAll(t, "no manifest", f, static, runner.Fail)
}

// index edits the layout's index.json.
func index(change func(map[string]any)) func(map[string][]byte) {
	return func(files map[string][]byte) {
		var idx map[string]any
		_ = json.Unmarshal(files["index.json"], &idx)
		change(idx)
		files["index.json"], _ = json.Marshal(idx)
	}
}

// TestFaults holds each case to failing a release with a fault it looks for,
// and to naming it.
func TestFaults(t *testing.T) {
	good := func() fixture.Image { return fixture.ConformingImage([]byte(relayBytes), "amd64") }
	image := func(change func(*fixture.Image)) func(*testing.T, *fixtureRelease) {
		return func(t *testing.T, f *fixtureRelease) {
			im := good()
			change(&im)
			f.putImage(t, im)
		}
	}
	layout := func(change func(map[string][]byte)) func(*testing.T, *fixtureRelease) {
		return func(t *testing.T, f *fixtureRelease) { f.putLayout(t, good(), change) }
	}
	for _, c := range []struct {
		name   string
		change func(*testing.T, *fixtureRelease)
		in     runner.Case
		want   string
	}{
		{"no archive", func(_ *testing.T, f *fixtureRelease) { delete(f.roles(), "archive") }, entryValid, "archive"},
		{"another arch", func(_ *testing.T, f *fixtureRelease) { f.entry()["arch"] = "riscv64" }, entryValid, "arch"},
		{"two entries for amd64", func(_ *testing.T, f *fixtureRelease) {
			f.manifest["shapes"] = append(f.manifest["shapes"].([]any), f.entry())
		}, entryValid, "more than one"},
		{"a tag in image", func(_ *testing.T, f *fixtureRelease) { f.entry()["image"] = "ghcr.io/example/relay:v1.0.0" }, entryValid, "image"},
		{"an image with no repository", func(_ *testing.T, f *fixtureRelease) {
			f.entry()["image"] = "relay@sha256:" + strings.Repeat("0", 64)
		}, entryValid, "image"},
		{"a file that is not there", func(_ *testing.T, f *fixtureRelease) { delete(f.files, "oci-image_amd64.tar") }, filesAsStated, "oci-image_amd64.tar"},
		{"a file of another digest", func(_ *testing.T, f *fixtureRelease) { f.files["oci-image_amd64.tar"][600]++ }, filesAsStated, "the manifest states"},
		{"an image of another digest", func(_ *testing.T, f *fixtureRelease) {
			f.entry()["image"] = "ghcr.io/example/relay@sha256:" + strings.Repeat("0", 64)
		}, archiveIsOneImage, "OCIIMAGE-4"},
		{"no tar", func(_ *testing.T, f *fixtureRelease) {
			f.roles()["archive"] = f.put("oci-image_amd64.tar", []byte("not a tar"))
		}, archiveIsOneImage, "OCIIMAGE-3"},
		{"no oci-layout", layout(func(m map[string][]byte) { delete(m, "oci-layout") }), archiveIsOneImage, "no oci-layout"},
		{"two manifests", layout(index(func(idx map[string]any) {
			m := idx["manifests"].([]any)
			idx["manifests"] = append(m, m[0])
		})), archiveIsOneImage, "names 2 descriptors"},
		{"an index in the index", layout(index(func(idx map[string]any) {
			idx["manifests"].([]any)[0].(map[string]any)["mediaType"] = fixture.MediaIndex
		})), archiveIsOneImage, "not an image manifest"},
		{"another platform in the descriptor", layout(index(func(idx map[string]any) {
			idx["manifests"].([]any)[0].(map[string]any)["platform"] = map[string]any{"os": "linux", "architecture": "arm64"}
		})), archiveIsOneImage, "linux/arm64, not linux/amd64"},
		{"a blob that is not its digest", layout(func(m map[string][]byte) {
			// The layer, the one blob that is gzip.
			for p, b := range m {
				if strings.HasPrefix(p, "blobs/") && bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
					b[len(b)/2]++
				}
			}
		}), archiveIsOneImage, "its descriptor gives"},
		{"a blob that is not there", layout(func(m map[string][]byte) {
			for p, b := range m {
				if strings.HasPrefix(p, "blobs/") && bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
					delete(m, p)
				}
			}
		}), archiveIsOneImage, "is not in the layout"},
		{"an image of another architecture", image(func(im *fixture.Image) { im.Arch = "arm64" }), archiveIsOneImage, "not linux/amd64"},
		{"another relay", image(func(im *fixture.Image) { im.Relay = []byte("another relay") }), imageIsTheRelayAlone, "it runs another relay"},
		{"no binary", func(t *testing.T, f *fixtureRelease) {
			f.manifest["binaries"].([]any)[0].(map[string]any)["arch"] = "arm64"
		}, imageIsTheRelayAlone, "no binary for linux/amd64"},
		{"a second file in the root", image(func(im *fixture.Image) { im.Extra = map[string][]byte{"etc/passwd": []byte("x")} }), imageIsTheRelayAlone, "more than /relay: /etc/passwd"},
		{"another mode", image(func(im *fixture.Image) { im.Mode = 0o755 }), imageIsTheRelayAlone, "mode 0755"},
		{"another owner", image(func(im *fixture.Image) { im.UID = 65532 }), imageIsTheRelayAlone, "owned by 65532:0"},
		{"another user", image(func(im *fixture.Image) { im.User = "0:0" }), imageIsTheRelayAlone, `user "0:0"`},
		{"another entry point", image(func(im *fixture.Image) { im.Entrypoint = []string{"/bin/sh"} }), imageIsTheRelayAlone, "entry point"},
		{"a Cmd", image(func(im *fixture.Image) { im.Cmd = []string{"--mode=container"} }), imageIsTheRelayAlone, "Cmd"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := conforming(t)
			c.change(t, f)
			got, rep := verdicts(t, f.open(t, false), []runner.Case{c.in})
			if got[c.in.Name] != runner.Fail || !strings.Contains(rep, c.want) {
				t.Errorf("%s: %v, want a failure that says %q\n%s", c.in.Name, got[c.in.Name], c.want, rep)
			}
		})
	}
}

// TestWhiteouts: a later layer's whiteout removes what an earlier one added,
// so that an image built in more than one step is read as a runtime has it.
func TestWhiteouts(t *testing.T) {
	root := map[string]rootFile{"/relay": {}, "/etc/a": {}, "/etc/b": {}, "/tmp/x": {}}
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, name := range []string{"etc/.wh..wh..opq", ".wh.tmp"} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg})
	}
	_ = tw.Close()
	if err := apply(root, &b); err != nil {
		t.Fatal(err)
	}
	if _, ok := root["/relay"]; len(root) != 1 || !ok {
		t.Errorf("after the whiteouts: %v", root)
	}
}

// TestSuiteStartsTheImage runs the whole suite, sandboxed, against a release
// whose image is the harness's fixture relay, and one whose image refuses
// nothing without a token. It needs root and docker on Linux, as the suite's
// starts do: CI's jobs here have no docker in a sandbox, and the release
// workflows that run the suite on a real image have both.
func TestSuiteStartsTheImage(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 || exec.Command("docker", "version").Run() != nil {
		t.Skip("starting an image needs root and docker on Linux")
	}
	for _, tt := range []struct {
		fault fixture.Fault
		want  map[string]runner.Result
	}{
		{fixture.None, nil},
		// It starts with no token, and so does not exit.
		{fixture.Token, map[string]runner.Result{containerWithoutATokenExits.Name: runner.Fail}},
	} {
		bin, err := fixture.Binary(t.Context(), tt.fault)
		if err != nil {
			t.Fatal(err)
		}
		relay, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		f := &fixtureRelease{files: map[string][]byte{}}
		f.manifest = map[string]any{
			"manifest_version": 1, "relay": "fixture", "version": "0.0.0-fixture", "specs": []string{},
			"binaries": []any{map[string]any{"os": "linux", "arch": runtime.GOARCH, "modes": []string{"container"},
				"file": f.put("relay_linux_"+runtime.GOARCH, relay)}},
			"shapes": []any{map[string]any{"shape": shape, "os": "linux", "arch": runtime.GOARCH, "files": map[string]any{}}},
		}
		b, _, err := fixture.ConformingImage(relay, runtime.GOARCH).Archive()
		if err != nil {
			t.Fatal(err)
		}
		f.roles()["archive"] = f.put("oci-image_"+runtime.GOARCH+".tar", b)
		got, rep := verdicts(t, f.open(t, true), Cases)
		for _, c := range Cases {
			want := runner.Pass
			if w, ok := tt.want[c.Name]; ok {
				want = w
			}
			if got[c.Name] != want {
				t.Errorf("fault %q: %s is %v, want %v\n%s", tt.fault, c.Name, got[c.Name], want, rep)
			}
		}
	}
}
