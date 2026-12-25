// Package cases is the relay-release-forms suite: the cases that check a
// relay's release against the requirements of relay-release-forms/v1.md,
// each citing the ones it checks.
//
// The suite checks a release, as any operator may run it against their own
// build or anyone's: its manifest against the schema, each file against its
// own manifest, each binary against the platform its entry names, a
// container-mode start of the binary for the harness's own platform on the
// launch interface, and the binary's refusal to start without each value
// the interface requires. It is not a check a launcher makes, and it holds
// no producer's digest, key or name: what it compares a file with is the
// release's own manifest. The requirements of the launcher and of the
// environment are listed in not-machine-checked.txt.
package cases

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/release"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
	relayreleaseforms "github.com/buildwarden/buildwarden-specs/relay-release-forms"
)

// Cases are the suite's cases.
var Cases = []runner.Case{
	manifestValid,
	filesAsStated,
	binariesOfTheirPlatforms,
	start,
	refusesWithoutValues,
}

// The suite's role: every case runs against a release.
const role = "release"

// manifest reads the release's manifest, failing the case when it cannot be
// read or decoded.
func manifest(t *runner.T) ([]byte, release.Manifest) {
	r := t.Release()
	b, err := r.Manifest(t.Context())
	if err != nil {
		t.Fatalf("reading %s at %s: %v", release.ManifestName, r.Source(), err)
	}
	m, err := release.Parse(b)
	if err != nil {
		t.Fatalf("%s of %s: %v", release.ManifestName, r.Source(), err)
	}
	return b, m
}

var manifestValid = runner.Case{
	Name:  "manifest-valid",
	Cites: []string{"FORM-1", "FORM-3", "FORM-14", "FORM-17", "FORM-42"},
	Role:  role,
	Run: func(t *runner.T) {
		r := t.Release()
		b, err := r.Manifest(t.Context())
		if err != nil {
			t.Fatalf("reading %s at %s (FORM-1): %v", release.ManifestName, r.Source(), err)
		}
		if len(b) > release.MaxManifest {
			t.Errorf("the manifest of %s is more than %d bytes (FORM-42)", r.Source(), release.MaxManifest)
		}
		if err := relayreleaseforms.Spec.Validate(relayreleaseforms.ManifestSchema, b); err != nil {
			t.Fatalf("the manifest of %s (FORM-3, FORM-14, FORM-17, FORM-42): %v", r.Source(), err)
		}
		if _, err := release.Parse(b); err != nil {
			t.Errorf("the manifest of %s (FORM-3): %v", r.Source(), err)
		}
	},
}

var filesAsStated = runner.Case{
	Name:  "files-as-stated",
	Cites: []string{"FORM-4"},
	Role:  role,
	Run: func(t *runner.T) {
		_, m := manifest(t)
		r := t.Release()
		for _, f := range m.Files() {
			what := fmt.Sprintf("the %s file %s of %s", f.Role, f.File.Name, f.Of)
			if err := release.CheckName(f.File.Name); err != nil {
				t.Errorf("%s: %v", what, err)
				continue
			}
			rc, err := r.Open(t.Context(), f.File.Name)
			if err != nil {
				t.Errorf("%s is not at the release's base location: %v", what, err)
				continue
			}
			size, sum, err := release.Digest(rc)
			_ = rc.Close()
			switch {
			case err != nil:
				t.Errorf("reading %s: %v", what, err)
			case size != f.File.Size:
				t.Errorf("%s is %d bytes, and the manifest states %d", what, size, f.File.Size)
			case sum != f.File.SHA256:
				t.Errorf("%s has the SHA-256 digest %s, and the manifest states %s", what, sum, f.File.SHA256)
			}
		}
	},
}

var binariesOfTheirPlatforms = runner.Case{
	Name:  "binaries-of-their-platforms",
	Cites: []string{"FORM-6", "FORM-7", "FORM-9", "FORM-10"},
	Role:  role,
	Run: func(t *runner.T) {
		_, m := manifest(t)
		r := t.Release()
		if len(m.Binaries) == 0 {
			t.Fatalf("the release carries no binary (FORM-6)")
		}
		seen := map[string]bool{}
		for _, b := range m.Binaries {
			p := b.Platform()
			if seen[p] {
				t.Errorf("the manifest gives the platform %s more than once (FORM-6)", p)
			}
			seen[p] = true
			if !slices.Contains(release.GOOS, b.OS) || !slices.Contains(release.GOARCH, b.Arch) {
				t.Errorf("the platform %s is not one of Go's names (FORM-7)", p)
			}
			rc, err := r.Open(t.Context(), b.File.Name)
			if err != nil {
				t.Errorf("the binary of %s, %s: %v (FORM-6)", p, b.File.Name, err)
				continue
			}
			body, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				t.Errorf("reading the binary of %s, %s: %v", p, b.File.Name, err)
				continue
			}
			goos, goarch, err := release.Header(bytes.NewReader(body))
			if err != nil {
				t.Errorf("the binary of %s, %s, is not a plain executable a launcher can start as it is (FORM-6, FORM-9): %v", p, b.File.Name, err)
				continue
			}
			// Header reads an ELF executable as Linux's; one for another
			// operating system that uses ELF is held to its machine only.
			osMatches := goos == b.OS || goos == "linux" && b.OS != "darwin" && b.OS != "windows"
			if goarch != b.Arch || !osMatches {
				t.Errorf("the binary of %s, %s, is an executable of %s/%s (FORM-9)", p, b.File.Name, goos, goarch)
			}
			if b.OS == "linux" {
				if err := release.Static(bytes.NewReader(body)); err != nil {
					t.Errorf("the binary of %s, %s, is not statically linked (FORM-10): %v", p, b.File.Name, err)
				}
			}
		}
	},
}

// launches is the Applies of the cases that start the release's binary.
func launches(d target.Declared) string {
	if d.Binary == "" {
		return "the release's manifest names no binary of this host's platform, " + runtime.GOOS + "/" + runtime.GOARCH + ", with the mode container"
	}
	return ""
}

// start starts the binary in container mode on loopback and never claims it,
// so it needs neither the sandbox nor a privilege (attach.Release).
var start = runner.Case{
	Name:    "start",
	Cites:   []string{"FORM-28", "FORM-30"},
	Role:    role,
	Applies: launches,
	Run: func(t *runner.T) {
		r := t.Release()
		name := t.Declared().Binary
		in, n, err := r.StartBinary(t.Context(), name)
		if err != nil {
			t.Fatalf("starting the binary %s in container mode on the launch interface (FORM-28, FORM-30): %v", name, err)
		}
		t.Cleanup(func() {
			if err := in.Stop(); err != nil {
				t.Errorf("stopping the binary: %v", err)
			}
		})
		ep := in.Claim()
		if ep.Token == "" {
			t.Fatalf("the binary was started with no claim token")
		}
		c := &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return n.Dial(ctx, network, addr)
			}},
		}
		defer c.CloseIdleConnections()
		// A request without the token is refused 401 (relay-claim,
		// CLAIM-5), which the binary requires since it was started with one
		// (FORM-30). The claim's body is never read: the token comes first
		// (CLAIM-42).
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+ep.Address+"/v1/claim", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("%v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("the binary does not serve its claim endpoint at --claim-addr=%s (FORM-30): %v", ep.Address, err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("a claim without the token given in WARDEN_CLAIM_TOKEN was answered %s %q, not 401 (FORM-28, FORM-30)", resp.Status, body)
		}
	},
}

var refusesWithoutValues = runner.Case{
	Name:    "refuses-without-values",
	Cites:   []string{"FORM-29"},
	Role:    role,
	Applies: launches,
	Run: func(t *runner.T) {
		r := t.Release()
		name := t.Declared().Binary
		// Each start is its own process, so they run at once: a binary that
		// does not refuse is given RefuseLimit to exit, each.
		var wg sync.WaitGroup
		for _, omit := range attach.Omissions {
			wg.Add(1)
			go func() {
				defer wg.Done()
				refuses(t, r, name, omit)
			}()
		}
		wg.Wait()
	},
}

// refuses checks that the binary name, started in container mode without the
// value omit names, refuses to start (FORM-29).
func refuses(t *runner.T, r attach.Release, name, omit string) {
	what := "--" + omit
	if omit == "token" {
		what = "WARDEN_CLAIM_TOKEN"
	}
	status, stderr, err := r.RunBinary(t.Context(), name, omit)
	switch {
	case err != nil:
		t.Errorf("started in container mode without %s, the binary did not refuse (FORM-29): %v\nits output:\n%s", what, err, stderr)
	case status == 0:
		t.Errorf("started in container mode without %s, the binary exited with status 0 (FORM-29)\nits output:\n%s", what, stderr)
	case len(bytes.TrimSpace(stderr)) == 0:
		t.Errorf("started in container mode without %s, the binary exited with status %d and said nothing on its standard error (FORM-29)", what, status)
	}
}
