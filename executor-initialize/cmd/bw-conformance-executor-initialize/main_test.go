package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance/command"
	executorinitialize "github.com/buildwarden/buildwarden-specs/executor-initialize"
	"github.com/buildwarden/buildwarden-specs/executor-initialize/cases"
)

func run(t *testing.T, args ...string) (status int, output string) {
	t.Helper()
	var out bytes.Buffer
	status = command.Main(executorinitialize.Spec, cases.Cases, args, &out, &out)
	return status, out.String()
}

// TestRequirements: requirements -check passes, and every requirement of the
// document is listed with the cases that cite it or the reason it has none.
// While the specification had no suite each had a reason, which this test then
// held; that none is left out is what it holds, as before.
func TestRequirements(t *testing.T) {
	t.Parallel()
	if c, out := run(t, "requirements", "-check"); c != 0 {
		t.Fatalf("requirements -check exited %d: %s", c, out)
	}
	c, out := run(t, "requirements")
	if c != 0 {
		t.Fatalf("requirements exited %d: %s", c, out)
	}
	l, err := executorinitialize.Spec.Load()
	if err != nil {
		t.Fatal(err)
	}
	listed := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "INIT-") {
			if !strings.Contains(line, "\tcases: ") && !strings.Contains(line, "\tnot machine-checked: ") {
				t.Errorf("a requirement is listed with neither a case nor a reason: %q", line)
			}
			listed++
		}
	}
	if want := len(l.Requirements); listed != want || want == 0 {
		t.Errorf("requirements printed %d requirements, and the document has %d", listed, want)
	}
}

// TestRunOfAnotherRole: a relay is no executor, so nothing of it is started,
// not even its program, which does not exist: the run reports no case and
// succeeds. So it was for every target before the suite had cases.
func TestRunOfAnotherRole(t *testing.T) {
	t.Parallel()
	tf := filepath.Join(t.TempDir(), "relay.toml")
	body := `role = "relay"
os = ["linux", "darwin", "windows"]
launcher = "exec"

[exec]
argv = ["./no-such-relay", "-mode", "host"]

[relay]
mode = "host"
link = "frames"
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
`
	if err := os.WriteFile(tf, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	c, out := run(t, "run", "-target", tf)
	if c != 0 || !strings.Contains(out, "0 passed, 0 failed, 0 not applicable") {
		t.Errorf("run exited %d and reported:\n%s", c, out)
	}
}

// TestRunWithoutARuntime: a host without the container runtime is an error that
// names it, and no case is skipped or passed.
func TestRunWithoutARuntime(t *testing.T) {
	t.Parallel()
	tf := filepath.Join(t.TempDir(), "executor.toml")
	body := `role = "executor"
os = ["linux"]

[executor]
binary = "agent"
runtime = "no-such-runtime"
`
	if err := os.WriteFile(tf, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	c, out := run(t, "run", "-target", tf)
	if c != command.ExitFail || !strings.Contains(out, "no-such-runtime") || strings.Contains(out, "passed") {
		t.Errorf("run exited %d and said:\n%s", c, out)
	}
}
