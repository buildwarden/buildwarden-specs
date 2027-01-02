package standin

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance/registry"
	"github.com/buildwarden/buildwarden-specs/conformance/release"
)

// TestMain lets this program be the stand-ins that TestRun makes of it.
func TestMain(m *testing.M) {
	Main()
	os.Exit(m.Run())
}

var statement = registry.Statement{
	Name: "finch", Version: "0.2.0", SpecVersion: registry.Integers(1), Host: "darwin/arm64",
	Guests:   []string{"container:linux/arm64"},
	External: &registry.External{Executables: []string{"finch"}},
}

// TestRun writes a stand-in and runs it: it states what it was made to, and
// each run of it, and of no other, is reported before it answers. It is not
// parallel: a process that another test starts meanwhile could hold the file
// open for writing for a moment, and Linux runs no such file.
func TestRun(t *testing.T) {
	m, err := NewMaker()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	f, err := m.Make(statement)
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.Make(statement)
	if err != nil {
		t.Fatal(err)
	}
	if f.ID == other.ID || f.Digest == other.Digest {
		t.Error("two stand-ins of one statement are one file")
	}
	path := filepath.Join(t.TempDir(), "driver.exe")
	if err := f.Write(path); err != nil {
		t.Fatal(err)
	}
	if id, err := ID(path); err != nil || id != f.ID {
		t.Errorf("ID() = %q, %v; want %q", id, err, f.ID)
	}
	r, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	n, sum, err := release.Digest(r)
	_ = r.Close()
	if err != nil || sum != f.Digest || n != f.Size() {
		t.Errorf("the file written is %d bytes of digest %s, %v; want %d of %s", n, sum, err, f.Size(), f.Digest)
	}
	out, err := exec.Command(path, "describe").Output()
	if err != nil {
		t.Fatalf("describe: %v", err)
	}
	var got registry.Statement
	if err := json.Unmarshal(out, &got); err != nil || !reflect.DeepEqual(got, statement) {
		t.Errorf("describe printed %s (%v), want the statement %+v", out, err, statement)
	}
	// The members the driver contract's describe requires beside it.
	var members map[string]any
	if err := json.Unmarshal(out, &members); err != nil || members["commands"] == nil || members["capabilities"] == nil {
		t.Errorf("describe printed %s (%v), with no commands or no capabilities", out, err)
	}
	if err := exec.Command(path, "run").Run(); err == nil {
		t.Error("a command that a stand-in does not implement succeeds")
	}
	want := []Run{{ID: f.ID, Args: []string{"describe"}}, {ID: f.ID, Args: []string{"run"}}}
	if runs := m.Runs(f.ID); !reflect.DeepEqual(runs, want) {
		t.Errorf("Runs() = %v, want %v", runs, want)
	}
	if runs := m.Runs(other.ID); len(runs) != 0 {
		t.Errorf("a stand-in that was not run is reported to have been: %v", runs)
	}
	// A run that nobody hears of is not one that succeeds.
	_ = m.Close()
	if err := exec.Command(path, "describe").Run(); err == nil {
		t.Error("a stand-in whose run cannot be reported succeeds")
	}
}

func TestIDOfNoStandIn(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	short, ends := filepath.Join(dir, "short"), filepath.Join(dir, "ends")
	for p, b := range map[string]string{short: "x", ends: "\xff\xff\xff\xff\xff\xff\xff\xff" + magic} {
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{exe, short, ends} {
		if id, err := ID(p); id != "" || err != nil {
			t.Errorf("ID(%s) = %q, %v; want none", p, id, err)
		}
	}
}

// TestPlatforms makes a stand-in of a program built for each platform a
// suite's command is released for. Its header is still that platform's, and
// the whole of the program is still what it starts with, so that the code
// signature the linker gives a darwin/arm64 program, which covers its bytes
// up to the signature, still holds.
func TestPlatforms(t *testing.T) {
	t.Parallel()
	goCmd := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goCmd); err != nil {
		goCmd = "go"
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, goarch := range []string{"amd64", "arm64"} {
			t.Run(goos+"-"+goarch, func(t *testing.T) {
				t.Parallel()
				out := filepath.Join(t.TempDir(), "tool")
				cmd := exec.CommandContext(t.Context(), goCmd, "build", "-trimpath", "-o", out, "./testdata/tool")
				cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch)
				if b, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%v\n%s", err, b)
				}
				base, err := os.ReadFile(out)
				if err != nil {
					t.Fatal(err)
				}
				m, err := newMaker(base)
				if err != nil {
					t.Fatal(err)
				}
				defer m.Close()
				f, err := m.Make(statement)
				if err != nil {
					t.Fatal(err)
				}
				b, err := io.ReadAll(f.Open())
				if err != nil || !bytes.HasPrefix(b, base) {
					t.Fatalf("the stand-in does not start with the program (%v)", err)
				}
				if o, a, err := release.Header(bytes.NewReader(b)); err != nil || o != goos || a != goarch {
					t.Errorf("the stand-in's header is %s/%s's, %v", o, a, err)
				}
			})
		}
	}
}
