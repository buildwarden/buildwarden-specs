package cases

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance"
	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/inprocess"
	"github.com/buildwarden/buildwarden-specs/conformance/launch"
	"github.com/buildwarden/buildwarden-specs/conformance/registry"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/fixture"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/modelclient"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/standin"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	driverregistry "github.com/buildwarden/buildwarden-specs/driver-registry"
)

// TestMain lets this program be the model client and the stand-in drivers,
// both of which run copies of it.
func TestMain(m *testing.M) {
	standin.Main()
	modelclient.Main()
	os.Exit(m.Run())
}

// TestAgainstTheHarness runs the suite against the harness's conforming
// fixture registry, in both forms, and its conforming client, released and
// pre-release, with one registry and with several.
func TestAgainstTheHarness(t *testing.T) {
	inprocess.Suite(t, driverregistry.Spec, Cases)
}

// run is the report of the cases against a.
func run(t *testing.T, a attach.Attachment, cases []runner.Case) runner.Report {
	t.Helper()
	l, err := driverregistry.Spec.Load()
	if err != nil {
		t.Fatal(err)
	}
	h, err := conformance.Version()
	if err != nil {
		t.Fatal(err)
	}
	r := runner.Runner{Spec: driverregistry.Spec.Directory, Version: l.Version, Harness: h}
	return r.Run(t.Context(), t.Name(), a, cases)
}

// fails holds the case want to failing against a.
func fails(t *testing.T, a attach.Attachment, want runner.Case) {
	t.Helper()
	rep := run(t, a, []runner.Case{want})
	var b bytes.Buffer
	_ = rep.Write(&b)
	if len(rep.Cases) != 1 || rep.Cases[0].Result != runner.Fail || len(rep.Errors) > 0 {
		t.Errorf("the case %s did not fail:\n%s", want.Name, b.String())
	} else if testing.Verbose() {
		t.Logf("as it should, the case failed:\n%s", b.String())
	}
}

// TestRegistryFaults holds the case that looks for each fault of a fixture
// registry to failing there, in each form that shows the fault, and every
// registry case to having a fault it fails for: a case that passed a
// registry with its fault would check nothing.
func TestRegistryFaults(t *testing.T) {
	byFault := map[fixture.Fault]runner.Case{
		fixture.Unsorted:   namesFile,
		fixture.NoVersion:  namesFile,
		fixture.NoFile:     namesMatchFiles,
		fixture.PathName:   namesMatchFiles,
		fixture.NoName:     namesMatchFiles,
		fixture.BOM:        driverFiles,
		fixture.Trailing:   driverFiles,
		fixture.Guest:      driverFiles,
		fixture.TooLarge:   driverFiles,
		fixture.OtherName:  driverNames,
		fixture.Duplicate:  entriesUnique,
		fixture.Version:    versionsSemantic,
		fixture.Location:   locations,
		fixture.Digest:     locations,
		fixture.LongReason: limits,
		fixture.ManyGuests: limits,
		fixture.Relays:     noRelays,
	}
	held := map[string]bool{}
	for _, f := range fixture.Faults {
		c, ok := byFault[f]
		if !ok {
			t.Errorf("no case is held to failing the fault %q", f)
			continue
		}
		held[c.Name] = true
		for _, form := range inprocess.RegistryForms {
			if f.OnlyInDirectory() && form != inprocess.Directory {
				continue
			}
			t.Run(string(f)+"/"+form, func(t *testing.T) {
				t.Parallel()
				a, err := inprocess.Registry(form, f)
				if err != nil {
					t.Fatal(err)
				}
				fails(t, a, c)
			})
		}
	}
	everyCaseHeld(t, registryCases, held)
}

// TestNumbers: a registry that conforms passes every case however its
// numbers are written. The suite takes 1.0 for the integer 1, as the schemas
// do, and a number that no int or float64 holds, both in a spec_version,
// whose integers have no bound (REG-15), and in a member the document does
// not name (REG-39).
func TestNumbers(t *testing.T) {
	drivers := []string{registry.DriverPlace("finch"), registry.DriverPlace("qemu")}
	all := append([]string{registry.NamesFile}, drivers...)
	for name, edit := range map[string]struct {
		files []string
		find  *regexp.Regexp
		with  string
	}{
		"an integer with a fraction":        {all, regexp.MustCompile(`(?m)^(\s*(?:"registry_version": )?[12])(,?)$`), "$1.0$2"},
		"a large number in unknown members": {all, regexp.MustCompile(`"(registry_version|version|forms)":`), `"later": [1e400, -1e400, 9223372036854775808, 0.1e-400], "$1":`},
		"large integers in spec_version":    {drivers, regexp.MustCompile(`"spec_version": \[`), `"spec_version": [9223372036854775807, 9223372036854775808, 1e400,`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := fixture.Write(dir, fixture.None); err != nil {
				t.Fatal(err)
			}
			for _, rel := range edit.files {
				p := filepath.Join(dir, filepath.FromSlash(rel))
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				if !edit.find.Match(b) {
					t.Fatalf("%s has nothing that matches %s:\n%s", rel, edit.find, b)
				}
				if err := os.WriteFile(p, edit.find.ReplaceAll(b, []byte(edit.with)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			a, err := launch.NewRegistry(t.Name(), dir, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			if rep := run(t, a, registryCases); rep.Failed() {
				var b bytes.Buffer
				_ = rep.Write(&b)
				t.Errorf("the registry does not pass:\n%s", b.String())
			}
		})
	}
}

func everyCaseHeld(t *testing.T, cases []runner.Case, held map[string]bool) {
	t.Helper()
	for _, c := range cases {
		if !held[c.Name] {
			t.Errorf("no fault is held to failing the case %s", c.Name)
		}
	}
}

// TestClientFaults is TestRegistryFaults for the model client's faults. The
// client takes several registries and declares its timeout, so that every
// case applies to it. It is declared released, so PicksPrerelease is also a
// pre-release client whose target does not say so, which is held to a
// released one's half of REG-32 and not excused.
func TestClientFaults(t *testing.T) {
	byFault := map[modelclient.Fault][]runner.Case{
		modelclient.JoinsText:       {baseForms},
		modelclient.AnyBase:         {otherBases},
		modelclient.FollowsHTTP:     {noRedirectToHTTP},
		modelclient.NeedsType:       {contentTypes},
		modelclient.MissingIsDone:   {missingDriver},
		modelclient.ReadsRelays:     {relaysUnread},
		modelclient.NeedsNames:      {namesFileUnneeded},
		modelclient.TakesFirst:      {newest},
		modelclient.PicksPrerelease: {newest, noneQualifies},
		modelclient.PicksYanked:     {newest, noneQualifies},
		modelclient.PicksOtherHost:  {newest, noneQualifies, exactVersion},
		modelclient.PicksUnspoken:   {newest, noneQualifies},
		modelclient.NearVersion:     {exactVersion},
		modelclient.SilentYanked:    {yankedVersion},
		modelclient.LocalFiles:      {locationForms},
		modelclient.RunsFirst:       {digestDiffers},
		modelclient.KeepsDiffering:  {digestDiffers},
		modelclient.SkipsDigest:     {digestUnknown},
		modelclient.NeedsDigest:     {digestAbsent},
		modelclient.AnyStatement:    {statementDiffers},
		modelclient.AnyEncoding:     {badFile},
		modelclient.GoodEntries:     {badEntry},
		modelclient.RefusesMembers:  {unknownMembers},
		modelclient.RefusesValues:   {unknownValues},
		modelclient.SmallFiles:      {largeFile},
		modelclient.ReadsLater:      {firstRegistryOwns, failureIsOutcome, noSubstitute},
		modelclient.NeedsEntry:      {firstRegistryOwns},
		modelclient.MovesOn:         {failureIsOutcome},
		modelclient.Substitutes:     {noSubstitute},
		modelclient.Unbounded:       {boundedWait},
		modelclient.UnnamedBase:     {otherBases},
		modelclient.UnnamedLocation: {digestDiffers},
		modelclient.UnnamedStated:   {digestDiffers},
		modelclient.UnnamedComputed: {digestDiffers},
		modelclient.UnnamedMember:   {statementDiffers},
		modelclient.UnnamedPlace:    {badFile, badEntry},
	}
	held := map[string]bool{}
	for _, f := range modelclient.Faults {
		if len(byFault[f]) == 0 {
			t.Errorf("no case is held to failing the fault %q", f)
		}
		for _, c := range byFault[f] {
			held[c.Name] = true
			t.Run(string(f)+"/"+c.Name, func(t *testing.T) {
				t.Parallel()
				a, err := inprocess.Client(modelclient.Config{Fault: f, Several: true, Timeout: inprocess.ClientTimeout})
				if err != nil {
					t.Fatal(err)
				}
				fails(t, a, c)
			})
		}
	}
	everyCaseHeld(t, clientCases, held)
}
