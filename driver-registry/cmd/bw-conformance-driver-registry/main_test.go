package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance/command"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/fixture"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/modelclient"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/standin"
	driverregistry "github.com/buildwarden/buildwarden-specs/driver-registry"
	"github.com/buildwarden/buildwarden-specs/driver-registry/cases"
)

// TestMain lets this program be the model client and the stand-in drivers,
// as main lets the command be the latter.
func TestMain(m *testing.M) {
	standin.Main()
	modelclient.Main()
	os.Exit(m.Run())
}

func run(t *testing.T, args ...string) (status int, output string) {
	t.Helper()
	var out bytes.Buffer
	status = command.Main(driverregistry.Spec, cases.Cases, args, &out, &out)
	return status, out.String()
}

// TestRequirements: requirements -check passes, and every requirement of the
// document is listed with the cases that cite it or the reason it has none.
// Before the suite was written every one had a reason; that none is left out
// is what the test holds, as it did then.
func TestRequirements(t *testing.T) {
	t.Parallel()
	if c, out := run(t, "requirements", "-check"); c != 0 {
		t.Fatalf("requirements -check exited %d: %s", c, out)
	}
	c, out := run(t, "requirements")
	if c != 0 {
		t.Fatalf("requirements exited %d: %s", c, out)
	}
	l, err := driverregistry.Spec.Load()
	if err != nil {
		t.Fatal(err)
	}
	listed := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "REG-") {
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

// TestRunRunsNothingForAnotherRole has run read a relay's target file, whose
// program does not exist: the suite has no case for a relay, so it starts
// nothing, reports no case and succeeds.
func TestRunRunsNothingForAnotherRole(t *testing.T) {
	t.Parallel()
	tf := write(t, t.TempDir(), "relay.toml", `role = "relay"
os = ["linux", "darwin", "windows"]
launcher = "exec"

[exec]
argv = ["./no-such-relay", "-mode", "host"]

[relay]
mode = "host"
link = "frames"
build_link = { prefix = "10.100.0.0/30", relay = "10.100.0.1", guest = "10.100.0.2" }
`)
	c, out := run(t, "run", "-target", tf)
	if c != 0 || !strings.Contains(out, "0 passed, 0 failed, 0 not applicable") {
		t.Errorf("run exited %d and reported:\n%s", c, out)
	}
}

func write(t *testing.T, dir, name, text string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestRunRegistry runs a registry's target file, whose base is relative to
// it, for a good registry and a faulty one.
func TestRunRegistry(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		fault  fixture.Fault
		status int
		says   string
	}{
		{fixture.None, 0, ": 9 passed, 0 failed, 0 not applicable"},
		{fixture.Unsorted, 1, `"qemu" comes before "finch"`},
	} {
		dir := t.TempDir()
		reg := filepath.Join(dir, "registry")
		if err := os.Mkdir(reg, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := fixture.Write(reg, tt.fault); err != nil {
			t.Fatal(err)
		}
		c, out := run(t, "run", "-target", write(t, dir, "registry.toml", "role = \"registry\"\n[registry]\nbase = \"registry\"\n"))
		if c != tt.status || !strings.Contains(out, tt.says) {
			t.Errorf("with the fault %q, run exited %d and reported:\n%s", tt.fault, c, out)
		}
	}
}

// TestRunClient runs one case of a client's target file, written as a user
// writes one: the model client, by its command line in TOML.
func TestRunClient(t *testing.T) {
	t.Parallel()
	f, err := modelclient.Target("model client", modelclient.Config{})
	if err != nil {
		t.Fatal(err)
	}
	quote := func(argv []string) string {
		var q []string
		for _, w := range argv {
			q = append(q, "'"+w+"'") // a TOML literal string, for a Windows path
		}
		return "[" + strings.Join(q, ", ") + "]"
	}
	var env []string
	for k, v := range f.Client.Env {
		env = append(env, fmt.Sprintf("%s = '%s'", k, v))
	}
	tf := write(t, t.TempDir(), "client.toml", fmt.Sprintf(`role = "client"
os = ["linux", "darwin", "windows"]
[client]
fetch = %s
fetch_version = %s
env = { %s }
spec_version = [1]
`, quote(f.Client.Fetch), quote(f.Client.FetchVersion), strings.Join(env, ", ")))
	c, out := run(t, "run", "-target", tf, "-case", "exact-version", "-case", "bounded-wait")
	if c != 0 || !strings.Contains(out, "1 passed, 0 failed, 1 not applicable") || !strings.Contains(out, "not applicable: the target declares no timeout") {
		t.Errorf("run exited %d and reported:\n%s", c, out)
	}
}
