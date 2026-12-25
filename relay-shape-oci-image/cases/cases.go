// Package cases is the relay-shape-oci-image suite: the cases that check the
// oci-image/v1 entries of a relay's release against the requirements of
// relay-shape-oci-image/v1.md, each citing the ones it checks.
//
// Every entry is checked by its file: its members, its file against the
// manifest, and its archive read to the image's root file system and
// configuration. The archive for the harness's own architecture is started
// too, with docker in the Linux sandbox and only as the document has a
// launcher start it. The suite never pulls an image and never resolves an
// entry's image: it compares that reference's digest with the archive's. What
// a file is compared with is the release's own manifest: the suite holds no
// producer's digest, key or name. The requirements of the launcher, and those
// of the image that these starts cannot reach, are in not-machine-checked.txt.
package cases

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"

	"github.com/buildwarden/buildwarden-specs/conformance/claimant"
	"github.com/buildwarden/buildwarden-specs/conformance/collector"
	"github.com/buildwarden/buildwarden-specs/conformance/release"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
	relayshapeociimage "github.com/buildwarden/buildwarden-specs/relay-shape-oci-image"
)

// Cases are the suite's cases.
var Cases = []runner.Case{
	entryValid,
	filesAsStated,
	archiveIsOneImage,
	imageIsTheRelayAlone,
	containerTakesAClaim,
	containerWithoutATokenExits,
}

// The suite's role, and the shape it checks.
const (
	role  = "release"
	shape = "oci-image/v1"
)

// entry is one oci-image/v1 entry of the manifest.
type entry struct {
	Arch  string                  `json:"arch"`
	Image string                  `json:"image"`
	Files map[string]release.File `json:"files"`

	// raw is the entry as the manifest has it, with every member.
	raw json.RawMessage
}

// entries are the release's entries of the shape, and its manifest. A
// manifest that cannot be read fails the case.
func entries(t *runner.T) ([]entry, release.Manifest) {
	r := t.Release()
	b, err := r.Manifest(t.Context())
	if err != nil {
		t.Fatalf("reading %s at %s: %v", release.ManifestName, r.Source(), err)
	}
	m, err := release.Parse(b)
	if err != nil {
		t.Fatalf("%s of %s: %v", release.ManifestName, r.Source(), err)
	}
	// release.Shape has a shape's common members alone.
	var raw struct {
		Shapes []json.RawMessage `json:"shapes"`
	}
	if err := json.Unmarshal(b, &raw); err != nil || len(raw.Shapes) != len(m.Shapes) {
		t.Fatalf("the shapes of %s: %v", r.Source(), err)
	}
	var out []entry
	for i, s := range m.Shapes {
		if s.Shape != shape {
			continue
		}
		e := entry{raw: raw.Shapes[i]}
		if err := json.Unmarshal(e.raw, &e); err != nil {
			t.Fatalf("the %s entry shapes[%d] of %s (OCIIMAGE-1): %v", shape, i, r.Source(), err)
		}
		out = append(out, e)
	}
	return out, m
}

// carries is the Applies of every case: the release has an entry of the
// shape. When its manifest could not be read nobody knows, and the case runs
// and fails with the reason.
func carries(d target.Declared) string {
	if d.ManifestUnread {
		return ""
	}
	for _, s := range d.Shapes {
		if s.Name == shape {
			return ""
		}
	}
	return "the release's manifest has no " + shape + " entry"
}

// starts is the Applies of the cases that start the image. Whether docker is
// there is not one of its reasons: without it the case fails and says so.
func starts(d target.Declared) string {
	if why := carries(d); why != "" || d.ManifestUnread {
		return why
	}
	if !d.Containers {
		return "this harness starts an image in the Linux sandbox, and this host is " + runtime.GOOS
	}
	for _, s := range d.Shapes {
		if s.Name == shape && s.Arch == runtime.GOARCH {
			return ""
		}
	}
	return "the release has no " + shape + " entry for this host's architecture, " + runtime.GOARCH
}

// file is the whole of an entry's file of the role given; ok is false when it
// could not be read, which the case has then reported.
func file(t *runner.T, e entry, role string) (b []byte, ok bool) {
	f, has := e.Files[role]
	if !has {
		t.Errorf("the %s entry has no %s", e.Arch, role)
		return nil, false
	}
	rc, err := t.Release().Open(t.Context(), f.Name)
	if err != nil {
		t.Errorf("the %s of the %s entry: %v", role, e.Arch, err)
		return nil, false
	}
	defer rc.Close()
	b, err = io.ReadAll(rc)
	if err != nil {
		t.Errorf("reading the %s of the %s entry, %s: %v", role, e.Arch, f.Name, err)
		return nil, false
	}
	return b, true
}

// archive is the image an entry's archive holds; ok is false when it could
// not be read, which the case has then reported.
func archive(t *runner.T, e entry) (*image, bool) {
	b, ok := file(t, e, "archive")
	if !ok {
		return nil, false
	}
	im, err := readArchive(b, e.Arch)
	if err != nil {
		t.Errorf("the archive of the %s entry, %s, is not an OCI image layout of one image for linux/%s (OCIIMAGE-3): %v", e.Arch, e.Files["archive"].Name, e.Arch, err)
		return nil, false
	}
	return im, true
}

var entryValid = runner.Case{
	Name:    "entry-valid",
	Cites:   []string{"OCIIMAGE-1"},
	Role:    role,
	Applies: carries,
	Run: func(t *runner.T) {
		es, _ := entries(t)
		seen := map[string]bool{}
		for _, e := range es {
			if err := relayshapeociimage.Spec.Validate(relayshapeociimage.EntrySchema, e.raw); err != nil {
				t.Errorf("the entry for %q: %v", e.Arch, err)
			}
			if seen[e.Arch] {
				t.Errorf("the manifest has more than one %s entry for %s", shape, e.Arch)
			}
			seen[e.Arch] = true
		}
	},
}

var filesAsStated = runner.Case{
	Name:    "files-as-stated",
	Cites:   []string{"OCIIMAGE-2"},
	Role:    role,
	Applies: carries,
	Run: func(t *runner.T) {
		es, _ := entries(t)
		for _, e := range es {
			for role, f := range e.Files {
				b, ok := file(t, e, role)
				if !ok {
					continue
				}
				size, sum, _ := release.Digest(bytes.NewReader(b))
				if size != f.Size || sum != f.SHA256 {
					t.Errorf("the %s of the %s entry, %s, is %d bytes with the SHA-256 digest %s, and the manifest states %d and %s", role, e.Arch, f.Name, size, sum, f.Size, f.SHA256)
				}
			}
		}
	},
}

var archiveIsOneImage = runner.Case{
	Name:    "archive-is-one-image-of-its-platform",
	Cites:   []string{"OCIIMAGE-3", "OCIIMAGE-4"},
	Role:    role,
	Applies: carries,
	Run: func(t *runner.T) {
		es, _ := entries(t)
		for _, e := range es {
			im, ok := archive(t, e)
			if !ok || e.Image == "" {
				continue
			}
			// The reference's form is the schema's; its digest is all that is
			// compared, and nothing is pulled.
			if _, digest, _ := strings.Cut(e.Image, "@"); digest != im.manifest {
				t.Errorf("the %s entry's image %s names the digest %s, and its archive's image manifest is %s (OCIIMAGE-4)", e.Arch, e.Image, digest, im.manifest)
			}
		}
	},
}

var imageIsTheRelayAlone = runner.Case{
	Name:    "image-is-the-release-s-relay-alone",
	Cites:   []string{"OCIIMAGE-5"},
	Role:    role,
	Applies: carries,
	Run: func(t *runner.T) {
		es, m := entries(t)
		for _, e := range es {
			im, ok := archive(t, e)
			if !ok {
				continue
			}
			what := fmt.Sprintf("the image of the %s entry", e.Arch)
			relay := ""
			for _, bin := range m.Binaries {
				if bin.OS == "linux" && bin.Arch == e.Arch {
					relay = bin.File.SHA256
				}
			}
			f, has := im.root["/relay"]
			switch {
			case relay == "":
				t.Errorf("the release has a %s entry for %s and no binary for linux/%s, which the image runs", shape, e.Arch, e.Arch)
			case !has || f.typeflag != tar.TypeReg:
				t.Errorf("%s has no regular file /relay", what)
			case f.sha256 != relay:
				t.Errorf("%s has a /relay with the SHA-256 digest %s, and the release's binary for linux/%s is %s: it runs another relay", what, f.sha256, e.Arch, relay)
			}
			if has && (f.mode != 0o555 || f.uid != 0 || f.gid != 0) {
				t.Errorf("%s has /relay of mode %04o, owned by %d:%d, not 0555 and 0:0", what, f.mode, f.uid, f.gid)
			}
			var others []string
			for p := range im.root {
				if p != "/relay" {
					others = append(others, p)
				}
			}
			if len(others) > 0 {
				slices.Sort(others)
				t.Errorf("%s holds more than /relay: %s", what, strings.Join(others, ", "))
			}
			if !slices.Equal(im.entrypoint, []string{"/relay"}) {
				t.Errorf("%s has the entry point %q, not [\"/relay\"]", what, im.entrypoint)
			}
			if im.cmd != nil {
				t.Errorf("%s has the Cmd %q, and it has none", what, im.cmd)
			}
			if im.user != "65532:65532" {
				t.Errorf("%s runs as the user %q, not 65532:65532", what, im.user)
			}
		}
	},
}

// ownArchive is the name of the archive of the entry for this host's
// architecture.
func ownArchive(t *runner.T) string {
	es, _ := entries(t)
	for _, e := range es {
		if e.Arch == runtime.GOARCH {
			if f, ok := e.Files["archive"]; ok {
				return f.Name
			}
		}
	}
	t.Fatalf("the release has no %s entry with an archive for %s", shape, runtime.GOARCH)
	return ""
}

var containerTakesAClaim = runner.Case{
	Name:    "container-takes-a-claim",
	Cites:   []string{"OCIIMAGE-9", "OCIIMAGE-14"},
	Role:    role,
	Applies: starts,
	Run: func(t *runner.T) {
		name := ownArchive(t)
		in, network, err := t.Release().StartImage(t.Context(), name)
		if err != nil {
			t.Fatalf("starting a container of %s in container mode, with a claim token, until it serves its claim endpoint (OCIIMAGE-9): %v", name, err)
		}
		t.Cleanup(func() {
			if err := in.Stop(); err != nil {
				t.Errorf("stopping the container: %v", err)
			}
		})
		ep := in.Claim()
		_, port, _ := net.SplitHostPort(ep.Address)
		started := false
		for _, line := range strings.Split(string(in.Log()), "\n") {
			started = started || strings.Contains(line, "mode container") && strings.Contains(line, ":"+port)
		}
		if !started {
			t.Errorf("no line of the relay's log holds `mode container` and its claim endpoint, at the port %s (OCIIMAGE-14)\nthe log:\n%s", port, in.Log())
		}
		// The claim needs no upstream: its collector is on the tunnel, and
		// no build asks for anything.
		c := claimant.Claimant{Net: network, Endpoint: ep}
		tunnel, reply, err := c.Session(t.Context(), collector.New(collector.Form{}, nil), claimant.Config{
			UpstreamDNS: []string{"192.0.2.53"},
		})
		if tunnel != nil {
			t.Cleanup(func() { _ = tunnel.Close() })
		}
		switch {
		case err != nil:
			t.Errorf("claiming the relay at %s with upstream_dns and no build_link (OCIIMAGE-9): %v\nthe log:\n%s", ep.Address, err, in.Log())
		case reply.Status != http.StatusOK:
			t.Errorf("a claim with upstream_dns and no build_link was answered %d %q, not 200 (OCIIMAGE-9)\nthe log:\n%s", reply.Status, reply.Body, in.Log())
		default:
			if _, _, _, err := reply.Identity(); err != nil {
				t.Errorf("a claim with upstream_dns and no build_link: %v", err)
			}
		}
	},
}

var containerWithoutATokenExits = runner.Case{
	Name:    "container-without-a-token-exits",
	Cites:   []string{"OCIIMAGE-17"},
	Role:    role,
	Applies: starts,
	Run: func(t *runner.T) {
		name := ownArchive(t)
		status, log, err := t.Release().RunImage(t.Context(), name)
		if err != nil {
			t.Fatalf("starting a container of %s with no WARDEN_CLAIM_TOKEN, until it exits by itself (OCIIMAGE-17): %v\nthe log:\n%s", name, err, log)
		}
		if status == 0 {
			t.Errorf("started with no WARDEN_CLAIM_TOKEN, the container exited with the status 0 (OCIIMAGE-17)\nthe log:\n%s", log)
		}
	},
}
