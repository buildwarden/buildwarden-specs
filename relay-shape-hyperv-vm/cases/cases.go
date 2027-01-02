// Package cases is the relay-shape-hyperv-vm suite: the cases that check the
// hyperv-vm/v1 entries of a relay's release against the requirements of
// relay-shape-hyperv-vm/v1.md, each citing the ones it checks.
//
// An entry is checked by its files alone: its members, its files against the
// manifest, and its disk read back to the file its firmware boots. Nothing is
// booted: no host of the harness has Hyper-V, and the image boots nowhere
// else. What a file is compared with is the release's own manifest: the suite
// holds no producer's digest, key or name. The requirements of the launcher
// and of the booted image are in not-machine-checked.txt.
package cases

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/buildwarden/buildwarden-specs/conformance/release"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
	relayshapehypervvm "github.com/buildwarden/buildwarden-specs/relay-shape-hyperv-vm"
)

// Cases are the suite's cases.
var Cases = []runner.Case{
	entryValid,
	filesAsStated,
	diskHoldsItsBootFile,
}

// The suite's role, and the shape it checks.
const (
	role  = "release"
	shape = "hyperv-vm/v1"
)

// entry is one hyperv-vm/v1 entry of the manifest.
type entry struct {
	Arch  string                  `json:"arch"`
	Files map[string]release.File `json:"files"`

	// raw is the entry as the manifest has it, with every member.
	raw json.RawMessage
}

// entries are the release's entries of the shape. A manifest that cannot be
// read fails the case.
func entries(t *runner.T) []entry {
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
			t.Fatalf("the %s entry shapes[%d] of %s (HYPERVVM-1): %v", shape, i, r.Source(), err)
		}
		out = append(out, e)
	}
	return out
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

var entryValid = runner.Case{
	Name:    "entry-valid",
	Cites:   []string{"HYPERVVM-1"},
	Role:    role,
	Applies: carries,
	Run: func(t *runner.T) {
		seen := map[string]bool{}
		for _, e := range entries(t) {
			if err := relayshapehypervvm.Spec.Validate(relayshapehypervvm.EntrySchema, e.raw); err != nil {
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
	Cites:   []string{"HYPERVVM-2"},
	Role:    role,
	Applies: carries,
	Run: func(t *runner.T) {
		for _, e := range entries(t) {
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

var diskHoldsItsBootFile = runner.Case{
	Name:    "disk-holds-its-boot-file",
	Cites:   []string{"HYPERVVM-3"},
	Role:    role,
	Applies: carries,
	Run: func(t *runner.T) {
		for _, e := range entries(t) {
			b, ok := file(t, e, "disk")
			if !ok {
				continue
			}
			boot, err := bootFile(b)
			if err == nil {
				err = checkEFI(boot)
			}
			if err != nil {
				t.Errorf("the disk of the %s entry, %s: %v", e.Arch, e.Files["disk"].Name, err)
			}
		}
	},
}
