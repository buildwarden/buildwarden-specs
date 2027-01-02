package cases

import (
	"slices"
	"testing"

	bootstrapconfig "github.com/buildwarden/buildwarden-specs/bootstrap-config"
	"github.com/buildwarden/buildwarden-specs/conformance/inprocess"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
)

// TestAgainstTheHarness runs the suite against the harness's own relay in
// each of its modes, and its own collector in each form.
func TestAgainstTheHarness(t *testing.T) {
	t.Parallel()
	inprocess.Suite(t, bootstrapconfig.Spec, slices.DeleteFunc(slices.Clone(Cases), ofExecutor))
}

func ofExecutor(c runner.Case) bool { return c.Role == roleExecutor }

// TestAgainstTheModelExecutor runs the executor's cases, which need docker,
// against the harness's model.
func TestAgainstTheModelExecutor(t *testing.T) {
	t.Parallel()
	inprocess.NeedsGuests(t)
	inprocess.Suite(t, bootstrapconfig.Spec, slices.DeleteFunc(slices.Clone(Cases),
		func(c runner.Case) bool { return !ofExecutor(c) }))
}

// TestExecutorFaults holds the executor's cases to failing for the model's
// faults in reading the config.
func TestExecutorFaults(t *testing.T) {
	t.Parallel()
	inprocess.ExecutorFaults(t, bootstrapconfig.Spec, Cases, map[string][]runner.Case{
		"always-append":      {appliesMode},
		"always-exclusive":   {appliesMode, defaults},
		"config-twice":       {readsOnce},
		"config-blank":       {emptyConfig},
		"config-empty-fails": {emptyConfig},
		"config-status":      {refusedConfig},
		"config-names":       {rejects},
		"config-duplicates":  {rejects},
		"config-trailing":    {rejects},
		"config-members":     {rejects},
		"config-types":       {rejects},
		"config-version":     {rejects},
		"config-modes":       {rejects},
		"config-null-fails":  {defaults},
	})
}

// TestBeyondSchema holds the check of BOOTCFG-4 (b) to the bodies the
// schema passes and the requirement does not, and to the two documents the
// reference producer sends.
func TestBeyondSchema(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{
		`{"version":1,"trust":{"mode":"exclusive"}}`,
		`{"version":1,"trust":{"mode":"append"}}`,
		`{"version": 1}`,
	} {
		if err := beyondSchema([]byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
		if err := bootstrapconfig.Spec.Validate(schemaFile, []byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{"version":1.0}`,
		`{"version":1e0}`,
		"\xef\xbb\xbf{\"version\":1}",
		`{"version":1,"version":1}`,
		`{"version":1,"trust":{"mode":"append","mode":"append"}}`,
		"{\"version\":1,\"trust\":{\"mode\":\"\xff\"}}",
	} {
		if err := beyondSchema([]byte(bad)); err == nil {
			t.Errorf("%q passed", bad)
		}
	}
}
