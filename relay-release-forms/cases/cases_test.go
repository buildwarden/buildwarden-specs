package cases

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance"
	"github.com/buildwarden/buildwarden-specs/conformance/inprocess"
	"github.com/buildwarden/buildwarden-specs/conformance/release/fixture"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	relayreleaseforms "github.com/buildwarden/buildwarden-specs/relay-release-forms"
)

func TestMain(m *testing.M) {
	code := m.Run()
	fixture.Cleanup()
	os.Exit(code)
}

// TestAgainstTheHarness runs the suite against the harness's conforming
// fixture release.
func TestAgainstTheHarness(t *testing.T) {
	inprocess.Suite(t, relayreleaseforms.Spec, Cases)
}

// TestFaults runs each case against the fixture release with its own fault,
// and holds it to failing there: a case that passed a release with the
// fault it looks for would check nothing.
func TestFaults(t *testing.T) {
	byFault := map[fixture.Fault]runner.Case{
		fixture.Schema:   manifestValid,
		fixture.Missing:  filesAsStated,
		fixture.Size:     filesAsStated,
		fixture.Digest:   filesAsStated,
		fixture.Platform: binariesOfTheirPlatforms,
		fixture.Token:    start,
		fixture.Defaults: refusesWithoutValues,
	}
	l, err := relayreleaseforms.Spec.Load()
	if err != nil {
		t.Fatal(err)
	}
	h, err := conformance.Version()
	if err != nil {
		t.Fatal(err)
	}
	r := runner.Runner{Spec: relayreleaseforms.Spec.Directory, Version: l.Version, Harness: h}
	for _, f := range fixture.Faults {
		c, ok := byFault[f]
		if !ok {
			t.Errorf("no case is held to failing the fault %q", f)
			continue
		}
		t.Run(string(f), func(t *testing.T) {
			t.Parallel()
			a, err := inprocess.Release(f)
			if err != nil {
				t.Fatal(err)
			}
			rep := r.Run(t.Context(), "fixture "+string(f), a, []runner.Case{c})
			var b bytes.Buffer
			_ = rep.Write(&b)
			if len(rep.Cases) != 1 || rep.Cases[0].Result != runner.Fail {
				t.Errorf("the case %s did not fail against the fixture release with the fault %q:\n%s", c.Name, f, b.String())
			} else if want := "without --build-if, the binary did not refuse"; f == fixture.Defaults && !strings.Contains(b.String(), want) {
				// The interface is read only at the claim, which the case never
				// makes, so nothing else would catch a binary that defaults it.
				t.Errorf("the case %s failed, and not for a binary that serves without --build-if:\n%s", c.Name, b.String())
			} else if testing.Verbose() {
				t.Logf("as it should, the case failed:\n%s", b.String())
			}
		})
	}
}
