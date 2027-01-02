package inprocess

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/executor"
	"github.com/buildwarden/buildwarden-specs/conformance/launch"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/spec"
)

// containerRuntime runs the guests of the model executor.
const containerRuntime = "docker"

// NeedsGuests skips a test of an executor's cases on a host that has no docker
// that answers. In CI it never does: the test then fails, and says why.
func NeedsGuests(t *testing.T) {
	t.Helper()
	if os.Getenv("CI") == "" && exec.CommandContext(t.Context(), containerRuntime, "version").Run() != nil {
		t.Skip("an executor's cases need docker, which does not answer here; CI has it")
	}
}

// ExecutorFaults runs, against the model executor with each fault, the cases
// that must fail for it, and holds each of the suite's executor cases to having
// a fault: a case that passes an executor with its fault checks nothing.
func ExecutorFaults(t *testing.T, s spec.Spec, cases []runner.Case, faults map[string][]runner.Case) {
	t.Helper()
	held := map[string]bool{}
	for _, cs := range faults {
		for _, c := range cs {
			held[c.Name] = true
		}
	}
	for _, c := range cases {
		if c.Role == "executor" && !held[c.Name] {
			t.Errorf("no fault is held to failing the case %q", c.Name)
		}
	}
	NeedsGuests(t)
	r, err := newRunner(s, cases)
	if err != nil {
		t.Fatal(err)
	}
	for fault, cs := range faults {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			a, err := Executor(fault)
			if err != nil {
				t.Fatal(err)
			}
			rep := r.Run(t.Context(), fault, a, cs)
			var b bytes.Buffer
			_ = rep.Write(&b)
			passed, _, notRun := rep.Counts()
			if passed+notRun > 0 || len(rep.Cases) != len(cs) || len(rep.Errors) > 0 {
				t.Errorf("not every case fails an executor with the fault %s:\n%s", fault, b.String())
			} else if testing.Verbose() {
				t.Logf("as they should, the cases failed:\n%s", b.String())
			}
		})
	}
}

// Executor is an attachment of the model executor (executor/modelagent), run
// as an executor target is, conforming or with the fault, one of its Faults.
// The model is built for this host, once in a process, and is the stand-in
// relay too, since a test's own program may be linked dynamically.
func Executor(fault string) (attach.Executor, error) {
	built.once.Do(buildModel)
	if built.err != nil {
		return nil, built.err
	}
	name := "model executor"
	if fault != "" {
		name += " (" + fault + ")"
	}
	return launch.NewExecutor(executor.Config{
		Name: name, Binary: built.path, Runtime: containerRuntime, StandIn: built.path,
		Env: map[string]string{"MODEL_FAULT": fault},
	})
}

var built struct {
	once sync.Once
	path string
	err  error
}

// buildModel leaves the program in a directory of the system's temporary one,
// which outlives the test that built it for the others.
func buildModel() {
	dir, err := os.MkdirTemp("", "bw-conformance-model-executor-")
	if err != nil {
		built.err = err
		return
	}
	built.path = filepath.Join(dir, "model-agent")
	cmd := exec.Command("go", "build", "-o", built.path,
		"github.com/buildwarden/buildwarden-specs/conformance/executor/modelagent")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		built.err = errors.Join(errors.New("building the model executor: "+string(out)), err)
	}
}
