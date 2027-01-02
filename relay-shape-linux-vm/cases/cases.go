// Package cases is the relay-shape-linux-vm suite: the cases that check the
// linux-vm/v1 entries of a relay's release against the requirements of
// relay-shape-linux-vm/v1.md, each citing the ones it checks.
//
// Every entry is checked by its files: its members, its files against the
// manifest, the kernel's header and the initramfs's contents. The entry for
// the harness's own architecture is booted too, in the Linux sandbox and only
// as the document says, with nothing taken from the release's builder. What
// a file is compared with is the release's own manifest: the suite holds no
// producer's digest, key or name. The requirements of the launcher, and those
// of the image that these boots cannot reach, are in not-machine-checked.txt.
package cases

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/claimant"
	"github.com/buildwarden/buildwarden-specs/conformance/collector"
	"github.com/buildwarden/buildwarden-specs/conformance/release"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
	relayshapelinuxvm "github.com/buildwarden/buildwarden-specs/relay-shape-linux-vm"
)

// Cases are the suite's cases.
var Cases = []runner.Case{
	entryValid,
	filesAsStated,
	kernelOfItsArchitecture,
	initramfsHoldsInitAndRelay,
	staticBootTakesAClaim,
	bootWithoutATokenPowersOff,
}

// The suite's role, and the shape it checks.
const (
	role  = "release"
	shape = "linux-vm/v1"
)

// entry is one linux-vm/v1 entry of the manifest.
type entry struct {
	Arch      string                  `json:"arch"`
	MemoryMiB int                     `json:"memory_mib"`
	Files     map[string]release.File `json:"files"`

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
			t.Fatalf("the %s entry shapes[%d] of %s (LINUXVM-1): %v", shape, i, r.Source(), err)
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

// boots is the Applies of the cases that boot the image.
func boots(d target.Declared) string {
	if why := carries(d); why != "" || d.ManifestUnread {
		return why
	}
	if !d.Boots {
		return "this harness boots an image in the Linux sandbox, on amd64 and arm64, and this host is " + runtime.GOOS + "/" + runtime.GOARCH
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

var entryValid = runner.Case{
	Name:    "entry-valid",
	Cites:   []string{"LINUXVM-1"},
	Role:    role,
	Applies: carries,
	Run: func(t *runner.T) {
		es, _ := entries(t)
		seen := map[string]bool{}
		for _, e := range es {
			if err := relayshapelinuxvm.Spec.Validate(relayshapelinuxvm.EntrySchema, e.raw); err != nil {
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
	Cites:   []string{"LINUXVM-2"},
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

var kernelOfItsArchitecture = runner.Case{
	Name:    "kernel-of-its-architecture",
	Cites:   []string{"LINUXVM-3"},
	Role:    role,
	Applies: carries,
	Run: func(t *runner.T) {
		es, _ := entries(t)
		for _, e := range es {
			if b, ok := file(t, e, "kernel"); ok {
				if err := checkKernel(b, e.Arch); err != nil {
					t.Errorf("the kernel of the %s entry, %s: %v", e.Arch, e.Files["kernel"].Name, err)
				}
			}
		}
	},
}

var initramfsHoldsInitAndRelay = runner.Case{
	Name:    "initramfs-holds-init-and-the-release-s-relay",
	Cites:   []string{"LINUXVM-4", "LINUXVM-5"},
	Role:    role,
	Applies: carries,
	Run: func(t *runner.T) {
		es, m := entries(t)
		for _, e := range es {
			b, ok := file(t, e, "initramfs")
			if !ok {
				continue
			}
			what := fmt.Sprintf("the initramfs of the %s entry, %s", e.Arch, e.Files["initramfs"].Name)
			root, err := readInitramfs(bytes.NewReader(b))
			if err != nil {
				t.Errorf("%s, is not a gzip file of a newc archive (LINUXVM-4): %v", what, err)
				continue
			}
			if !root.init {
				t.Errorf("%s, has no executable regular file init at its root (LINUXVM-4)", what)
			}
			relay := ""
			for _, bin := range m.Binaries {
				if bin.OS == "linux" && bin.Arch == e.Arch {
					relay = bin.File.SHA256
				}
			}
			switch {
			case relay == "":
				t.Errorf("the release has a %s entry for %s and no binary for linux/%s, which the image runs (LINUXVM-5)", shape, e.Arch, e.Arch)
			case !root.sums[relay]:
				t.Errorf("%s, holds no file with the SHA-256 digest %s, the release's binary for linux/%s: it runs another relay (LINUXVM-5)", what, relay, e.Arch)
			}
		}
	},
}

// buildLink is the build_link of the case's claim, a segment outside every
// range the harness's upstream uses.
var buildLink = target.BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"}

// The command lines of the boots, in the document's words. They have no
// panic=: a kernel that panics then stays where it is, so a machine that ends
// by itself was powered off or reset.
const (
	withoutToken = "console={console} quiet warden.net=static warden.nat_ip={upstream_addr} warden.nat_prefix={upstream_prefix} warden.nat_gw={upstream_gw}"
	withToken    = withoutToken + " warden.claim_token={token}"
)

// machine is the VM of the entry for this host's architecture, with the
// memory it states and its files' names, and nothing else of the release.
func machine(t *runner.T, cmdline string) attach.VM {
	es, _ := entries(t)
	for _, e := range es {
		if e.Arch == runtime.GOARCH {
			return attach.VM{
				Kernel: e.Files["kernel"].Name, Initrd: e.Files["initramfs"].Name, MemoryMiB: e.MemoryMiB,
				Append: cmdline, Ready: `mode vm.*:8301`, BuildLink: buildLink,
			}
		}
	}
	t.Fatalf("the release has no %s entry for %s", shape, runtime.GOARCH)
	return attach.VM{}
}

var staticBootTakesAClaim = runner.Case{
	Name:    "static-boot-takes-a-claim",
	Cites:   []string{"LINUXVM-13", "LINUXVM-14", "LINUXVM-20"},
	Role:    role,
	Applies: boots,
	Run: func(t *runner.T) {
		in, network, err := t.Release().StartVM(t.Context(), machine(t, withToken))
		if err != nil {
			t.Fatalf("booting the image with the static words and a claim token, until its console says that it serves its claim endpoint and it does (LINUXVM-13, LINUXVM-14, LINUXVM-20): %v", err)
		}
		t.Cleanup(func() {
			if err := in.Stop(); err != nil {
				t.Errorf("stopping the machine: %v", err)
			}
		})
		ep := in.Claim()
		started := false
		for _, line := range strings.Split(string(in.Log()), "\n") {
			started = started || strings.Contains(line, "mode vm") && strings.Contains(line, ep.Address)
		}
		if !started {
			t.Errorf("no line of the console holds `mode vm` and the claim endpoint %s (LINUXVM-20)", ep.Address)
		}

		// The claim needs no upstream: its collector is on the tunnel, and
		// no build asks for anything.
		c := claimant.Claimant{Net: network, Endpoint: ep}
		tunnel, reply, err := c.Session(t.Context(), collector.New(collector.Form{}, nil), claimant.Config{
			UpstreamDNS: []string{"192.0.2.53"},
			BuildLink:   &claimant.BuildLink{Prefix: buildLink.Prefix, Relay: buildLink.Relay, Guest: buildLink.Guest},
		})
		if tunnel != nil {
			t.Cleanup(func() { _ = tunnel.Close() })
		}
		switch {
		case err != nil:
			t.Errorf("claiming the relay at %s with a build_link (LINUXVM-13): %v\nthe console:\n%s", ep.Address, err, in.Log())
		case reply.Status != http.StatusOK:
			t.Errorf("a claim with a build_link was answered %d %q, not 200 (LINUXVM-13, LINUXVM-14)\nthe console:\n%s", reply.Status, reply.Body, in.Log())
		default:
			if _, _, _, err := reply.Identity(); err != nil {
				t.Errorf("a claim with a build_link: %v", err)
			}
		}
	},
}

var bootWithoutATokenPowersOff = runner.Case{
	Name:    "boot-without-a-token-powers-off",
	Cites:   []string{"LINUXVM-22"},
	Role:    role,
	Applies: boots,
	Run: func(t *runner.T) {
		run, err := t.Release().RunVM(t.Context(), machine(t, withoutToken))
		if err != nil {
			t.Fatalf("booting the image with no warden.claim_token, until the machine powers itself off: %v\nthe console:\n%s", err, run.Console)
		}
		if run.Answered {
			t.Errorf("booted with no warden.claim_token, the image accepted a connection at its claim endpoint\nthe console:\n%s", run.Console)
		}
		// The program that runs the machine ends with 0 when the guest powers
		// it off or resets it, and otherwise when it could not run it at all.
		// The kernel says which on its last line: this one is Linux's own, in
		// kernel/reboot.c, at a level that quiet does not hide, so it asks
		// nothing of the image's words.
		if run.Exit != "exit status 0" || !bytes.Contains(run.Console, []byte("reboot: Power down")) {
			t.Errorf("booted with no warden.claim_token, the machine ended other than by powering off (%s)\nthe console:\n%s", run.Exit, run.Console)
		}
		// The document gives the image no words to say why in, so any that
		// name the token will do. Nothing but the image can have written it:
		// this command line does not hold the word for the kernel to repeat.
		if !bytes.Contains(bytes.ToLower(run.Console), []byte("token")) {
			t.Errorf("booted with no warden.claim_token, the image did not say on the console that the claim token is why it stopped\nthe console:\n%s", run.Console)
		}
	},
}
