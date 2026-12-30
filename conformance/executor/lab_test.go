package executor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestNewErrors: what a host or a target lacks is an error that names it, and
// never a lab with fewer guests. The runtime here is a program that answers
// nothing, so no container is started.
func TestNewErrors(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("an executor target runs on Linux")
	}
	dir := t.TempDir()
	file := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	agent := file("agent", "x")
	silent := file("runtime", "#!/bin/sh\necho the daemon is away >&2\nexit 1\n")
	tests := []struct {
		name string
		c    Config
		want string
	}{
		{"no runtime", Config{Binary: agent, Runtime: "no-such-runtime"}, "an executor is run in containers of executor.runtime, which this host has not"},
		{"no executor", Config{Binary: filepath.Join(dir, "absent"), Runtime: silent}, "executor.binary: "},
		{"an executor that is a directory", Config{Binary: dir, Runtime: silent}, "is no file"},
		{"a stand-in that is no program", Config{Binary: agent, Runtime: silent, StandIn: agent}, "which is no Linux program"},
		{"a stand-in that needs libraries", Config{Binary: agent, Runtime: silent, StandIn: dynamic(t)}, "build it with CGO_ENABLED=0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.c.Name = "t.toml"
			l, err := New(tt.c)
			if err == nil {
				_ = l.Close()
				t.Fatal("a lab was made")
			}
			if !strings.HasPrefix(err.Error(), "t.toml: ") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("the error is %q, want it to name the target and %q", err, tt.want)
			}
		})
	}
}

// dynamic is a program of this host that has a loader: its shell, or the
// test is skipped where that is linked statically.
func dynamic(t *testing.T) string {
	t.Helper()
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip(err)
	}
	if static(sh) == nil {
		t.Skipf("%s is linked statically", sh)
	}
	return sh
}

// TestRecord: a request whose answer reached the guest before the relay wrote
// its line is in the record once the mark asked for after it is, in the order
// of its arrival and not of its end.
func TestRecord(t *testing.T) {
	var b strings.Builder
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	r := &standIn{open: 1, out: json.NewEncoder(&b)}
	_ = r.out.Encode(Request{Method: "GET", Host: "artifacts", Path: "/second", At: at.Add(time.Second)})
	marked := make(chan struct{})
	go func() { r.mark(1); close(marked) }()
	time.Sleep(20 * time.Millisecond)
	r.mu.Lock()
	_ = r.out.Encode(Request{Method: "GET", Host: "artifacts", Path: "/first", At: at})
	r.open--
	r.mu.Unlock()
	<-marked
	rs, marks, err := record(b.String() + `{"Method":"GE`)
	if err != nil || marks != 1 || len(rs) != 2 || rs[0].Path != "/first" || rs[1].Path != "/second" {
		t.Errorf("the record is %v with %d marks, %v", rs, marks, err)
	}
	if _, _, err := record("no JSON\n"); err == nil {
		t.Error("a line that is no JSON is no error")
	}
}
