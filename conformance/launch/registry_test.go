package launch

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/registry"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// shellClient is a client whose fetch is a shell script, run as
// ./client.sh relative to the target file.
func shellClient(t *testing.T, script string, change func(*target.Client)) attach.Client {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the client is a shell script")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "client.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	argv := []string{"/bin/sh", filepath.Join(dir, "client.sh"), "{name}", "{registries}", "{dir}", "{ca}"}
	c := &target.Client{Fetch: argv, FetchVersion: append(slices.Clone(argv), "{version}"), SpecVersion: []int{1}}
	if change != nil {
		change(c)
	}
	a, err := NewClient(target.File{Path: filepath.Join(dir, "t.toml"), Role: "client", OS: []string{runtime.GOOS}, Client: c})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	})
	return a
}

// TestClientFetch: a run is given its values, an empty directory to keep a
// driver in, an empty one to work in, the authority's certificate and no key,
// and no variable that its target does not name; and what it left is told by
// the stand-in and not by the file's name.
func TestClientFetch(t *testing.T) {
	t.Setenv("BW_LAUNCH_PASSED", "passed")
	t.Setenv("BW_LAUNCH_UNNAMED", "unnamed")
	c := shellClient(t, `
echo "name=$1 registries=$2 version=$5"
echo "passed=$BW_LAUNCH_PASSED unnamed=$BW_LAUNCH_UNNAMED"
/bin/ls -A "$3" . | /bin/grep -v ":$"
/bin/cat "$4"
/bin/cp "$2/driver" "$3/some-name"
/bin/cp "$2/driver" "$3/again"
echo no driver > "$3/index"
exit 3
`, func(c *target.Client) { c.PassEnv = []string{"BW_LAUNCH_PASSED"} })
	f, err := c.StandIn(registry.Statement{Name: "finch"})
	if err != nil {
		t.Fatal(err)
	}
	reg := t.TempDir()
	if err := f.Write(filepath.Join(reg, "driver")); err != nil {
		t.Fatal(err)
	}
	r, err := c.Fetch(t.Context(), attach.Fetch{Name: "finch", Version: "1.2.3", Registries: []string{reg}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != 3 || r.Killed || !slices.Equal(r.Kept, []string{f.ID}) {
		t.Errorf("Fetch() = %+v, want status 3 and the stand-in %s", r, f.ID)
	}
	want := "name=finch registries=" + reg + " version=1.2.3\npassed=passed unnamed=\n\n-----BEGIN CERTIFICATE-----"
	if !strings.HasPrefix(r.Output, want) || strings.Contains(r.Output, "KEY") {
		t.Errorf("the client wrote:\n%s\nwant it to start with:\n%s", r.Output, want)
	}
}

// TestClientEnvironment: a client whose target gives it no variable has
// none, and not the harness's own.
func TestClientEnvironment(t *testing.T) {
	t.Setenv("BW_LAUNCH_UNNAMED", "unnamed")
	c := shellClient(t, `echo "unnamed=$BW_LAUNCH_UNNAMED"`, nil)
	r, err := c.Fetch(t.Context(), attach.Fetch{Name: "finch", Registries: []string{"r"}})
	if err != nil || r.Status != 0 || r.Output != "unnamed=\n" {
		t.Errorf("Fetch() = %+v, %v", r, err)
	}
}

// TestClientRegistries: several bases are joined by the target's separator,
// which none of them may contain.
func TestClientRegistries(t *testing.T) {
	c := shellClient(t, `echo "$2"`, func(c *target.Client) { sep := ";"; c.Separator = &sep })
	r, err := c.Fetch(t.Context(), attach.Fetch{Name: "finch", Registries: []string{"a", "b"}})
	if err != nil || r.Output != "a;b\n" {
		t.Errorf("Fetch() = %+v, %v", r, err)
	}
	_, err = c.Fetch(t.Context(), attach.Fetch{Name: "finch", Registries: []string{"a", "b;c"}})
	if want := `{registries}: the base b;c contains the separator ";"`; err == nil || err.Error() != want {
		t.Errorf("a base with the separator: %v, want %s", err, want)
	}
	one := shellClient(t, `echo "$2"`, nil)
	if _, err := one.Fetch(t.Context(), attach.Fetch{Name: "finch", Registries: []string{"a", "b"}}); err == nil {
		t.Error("a client of one registry is given two")
	}
}

// TestClientLimit: a client that outlives its limit is killed, which is its
// outcome and no error of the harness's.
func TestClientLimit(t *testing.T) {
	c := shellClient(t, `exec /bin/sleep 60`, nil)
	r, err := c.Fetch(t.Context(), attach.Fetch{Name: "finch", Registries: []string{"r"}, Limit: 100 * time.Millisecond})
	if err != nil || !r.Killed || r.Status == 0 || r.Took > 30*time.Second {
		t.Errorf("Fetch() = %+v, %v, want it killed", r, err)
	}
}

// TestClientProgram: a program's path is relative to the target file, and
// not to the directory a run works in, also when the file's own path is
// relative.
func TestClientProgram(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the client is a shell script")
	}
	t.Chdir(t.TempDir())
	if err := os.WriteFile("client.sh", []byte("#!/bin/sh\necho ran\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	argv := []string{"./client.sh"}
	c, err := NewClient(target.File{Path: "t.toml", Role: "client", Client: &target.Client{Fetch: argv, FetchVersion: argv, SpecVersion: []int{1}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r, err := c.Fetch(t.Context(), attach.Fetch{Name: "finch", Registries: []string{"r"}})
	if err != nil || r.Output != "ran\n" {
		t.Errorf("Fetch() = %+v, %v", r, err)
	}
}

// TestAttachRegistry: a registry is reached by its form, and neither role
// has a side or an instance.
func TestAttachRegistry(t *testing.T) {
	dir := t.TempDir()
	for base, form := range map[string]string{dir: "directory", "https://drivers.invalid": "https"} {
		a, err := Attach(target.File{Path: filepath.Join(dir, "t.toml"), Role: "registry", Registry: &target.Registry{Base: base}})
		if err != nil {
			t.Fatal(err)
		}
		if d := a.Declared(); d.Role != "registry" || d.Launcher != form {
			t.Errorf("%s: Declared() = %+v", base, d)
		}
		if _, err := a.Network(attach.Upstream); err == nil {
			t.Error("a registry has a network side")
		}
		if _, err := a.Start(t.Context(), attach.Params{}); err == nil {
			t.Error("a registry starts")
		}
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	}
	_, err := Attach(target.File{Path: "t.toml", Role: "registry", Registry: &target.Registry{Base: filepath.Join(dir, "absent")}})
	if err == nil || !strings.Contains(err.Error(), "t.toml: registry.base:") {
		t.Errorf("a base that does not exist: %v", err)
	}
}

// TestPassEnvOfNothing: an environment of nothing is not os/exec's nil, which
// gives a program the whole of the harness's.
func TestPassEnvOfNothing(t *testing.T) {
	if got := passEnv(nil, []string{"BW_LAUNCH_UNSET"}); got == nil || len(got) != 0 {
		t.Errorf("passEnv() = %#v, want an empty environment that is not nil", got)
	}
}
