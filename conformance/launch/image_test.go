package launch

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance/release"
	"github.com/buildwarden/buildwarden-specs/conformance/release/fixture"
)

// untar is a tar file's regular files by name, in its order.
func untar(t *testing.T, b []byte) (map[string][]byte, []string) {
	t.Helper()
	files := map[string][]byte{}
	var names []string
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files, names
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			files[h.Name], _ = io.ReadAll(tr)
			names = append(names, h.Name)
		}
	}
}

// TestLoadable: what the runtime is handed is the layout, its one manifest
// named by the harness, and a manifest.json of the harness's that says the
// same, so that a tag the archive names, in its own manifest.json, never
// replaces one of the host's. The harness writes it whether or not the
// archive has one: docker's classic image store loads by it alone.
func TestLoadable(t *testing.T) {
	const name = "docker.io/library/bw-conformance-image-1-1:abc"
	for _, docker := range []bool{true, false} {
		im := fixture.ConformingImage([]byte("relay"), "amd64")
		im.DockerManifest = docker
		testLoadable(t, im, name)
	}

	two, _, _ := fixture.ConformingImage([]byte("relay"), "amd64").Layout()
	var idx map[string]any
	_ = json.Unmarshal(two["index.json"], &idx)
	m := idx["manifests"].([]any)
	idx["manifests"] = append(m, m[0])
	two["index.json"], _ = json.Marshal(idx)
	tb, _ := fixture.Tar(two)
	if _, err := loadable(bytes.NewReader(tb), "n:t"); err == nil || !strings.Contains(err.Error(), "names 2 manifests") {
		t.Errorf("two manifests: %v", err)
	}
	gone, digest, _ := fixture.ConformingImage([]byte("relay"), "amd64").Layout()
	delete(gone, "blobs/sha256/"+strings.TrimPrefix(digest, "sha256:"))
	gb, _ := fixture.Tar(gone)
	if _, err := loadable(bytes.NewReader(gb), "n:t"); err == nil || !strings.Contains(err.Error(), digest) {
		t.Errorf("no image manifest among the blobs: %v", err)
	}
	if _, err := loadable(strings.NewReader("not a tar"), "n:t"); err == nil {
		t.Error("a file that is not a tar is loadable")
	}
}

// testLoadable holds what loadable makes of im under name to TestLoadable.
func testLoadable(t *testing.T, im fixture.Image, name string) {
	t.Helper()
	archive, digest, err := im.Archive()
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadable(bytes.NewReader(archive), name)
	if err != nil {
		t.Fatal(err)
	}
	files, names := untar(t, b)
	if !slices.Contains(names, "oci-layout") {
		t.Errorf("the loadable layout holds %q", names)
	}
	// Its name, and only that, is the harness's; what it loads is the
	// image the OCI manifest names, configuration and layers.
	var oci struct {
		Config struct {
			Digest string `json:"digest"`
		} `json:"config"`
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	blob := func(digest string) string { return "blobs/sha256/" + strings.TrimPrefix(digest, "sha256:") }
	if err := json.Unmarshal(files[blob(digest)], &oci); err != nil || len(oci.Layers) != 1 {
		t.Fatalf("the image manifest: %v: %s", err, files[blob(digest)])
	}
	var docker []struct {
		Config           string
		RepoTags, Layers []string
	}
	if err := json.Unmarshal(files["manifest.json"], &docker); err != nil || len(docker) != 1 {
		t.Fatalf("manifest.json: %v: %s", err, files["manifest.json"])
	}
	if d := docker[0]; !slices.Equal(d.RepoTags, []string{name}) || d.Config != blob(oci.Config.Digest) || !slices.Equal(d.Layers, []string{blob(oci.Layers[0].Digest)}) {
		t.Errorf("manifest.json %s", files["manifest.json"])
	}
	var index struct {
		Manifests []struct {
			Digest      string            `json:"digest"`
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(files["index.json"], &index); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"io.containerd.image.name": name, "org.opencontainers.image.ref.name": "abc"}
	if len(index.Manifests) != 1 || index.Manifests[0].Digest != digest || fmt.Sprint(index.Manifests[0].Annotations) != fmt.Sprint(want) {
		t.Errorf("index.json %s", files["index.json"])
	}
}

// TestImageRefusals: an image this host cannot start is an error that says
// what is missing, before anything is loaded.
func TestImageRefusals(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := releaseDir(t, shapeManifest)
	for _, sandboxed := range []bool{false, true} {
		r, err := NewRelease("r", dir, dir, sandboxed)
		if err != nil {
			t.Fatal(err)
		}
		want := "starts a release's image in the Linux sandbox"
		if r.Declared().Containers {
			want = "needs docker"
		}
		if _, _, err := r.StartImage(t.Context(), "oci-image_amd64.tar"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("StartImage, sandboxed %v: %v, want an error that says %q", sandboxed, err, want)
		}
		if _, _, err := r.RunImage(t.Context(), "oci-image_amd64.tar"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("RunImage, sandboxed %v: %v, want an error that says %q", sandboxed, err, want)
		}
		_ = r.Close()
	}
}

// dockerRuns says whether this host can run the sandbox's containers: root
// on Linux, with a docker that answers.
func dockerRuns() bool {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return false
	}
	return exec.Command(imageRuntime, "version").Run() == nil
}

// TestImageStartsAndIsRemoved starts the fixture relay's image, with and
// without docker's manifest.json, as a shape's launcher does: it serves its
// claim endpoint, and once stopped neither its image nor its container is
// left. Without a token it exits by itself, with the relay's status. It
// needs root and docker, which CI's harness job has not: the release
// workflows that run the suite on an image have both.
func TestImageStartsAndIsRemoved(t *testing.T) {
	if !dockerRuns() {
		t.Skip("starting an image needs root and docker on Linux")
	}
	bin, err := fixture.Binary(t.Context(), fixture.None)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	for _, docker := range []bool{true, false} {
		im := fixture.ConformingImage(relay, runtime.GOARCH)
		im.DockerManifest = docker
		archive, _, err := im.Archive()
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "image.tar"), archive, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, release.ManifestName), []byte(shapeManifest), 0o644)
		r, err := NewRelease("r", dir, dir, true)
		if err != nil {
			t.Fatal(err)
		}
		in, n, err := r.StartImage(t.Context(), "image.tar")
		if err != nil {
			t.Fatalf("docker's manifest.json %v: %v", docker, err)
		}
		c, err := n.Dial(t.Context(), "tcp", in.Claim().Address)
		if err != nil {
			t.Errorf("the claim endpoint %s: %v", in.Claim().Address, err)
		} else {
			_ = c.Close()
		}
		if !strings.Contains(string(in.Log()), "mode container") {
			t.Errorf("the relay's log: %s", in.Log())
		}
		if err := in.Stop(); err != nil {
			t.Error(err)
		}
		status, log, err := r.RunImage(t.Context(), "image.tar")
		if err != nil || status == 0 || !strings.Contains(string(log), "WARDEN_CLAIM_TOKEN") {
			t.Errorf("without a token: %d, %v\n%s", status, err, log)
		}
		left, _ := exec.Command(imageRuntime, "ps", "--all", "--format", "{{.Names}} {{.Image}}").CombinedOutput()
		imgs, _ := exec.Command(imageRuntime, "image", "ls", "--format", "{{.Repository}}").CombinedOutput()
		mine := fmt.Sprintf("bw-conformance-image-%d-", os.Getpid())
		if strings.Contains(string(left), mine) || strings.Contains(string(left), fmt.Sprintf("bw-conformance-run-%d-", os.Getpid())) || strings.Contains(string(imgs), mine) {
			t.Errorf("left after the stop:\n%s\n%s", left, imgs)
		}
		_ = r.Close()
	}
}
