package cases

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/executor"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
)

// The requests of the document's table, as the stand-in relay records them.
const (
	health    = "GET :8300/health"
	ca        = "GET artifacts/ca.pem"
	config    = "GET artifacts/bootstrap"
	jks       = "GET artifacts/ca.jks"
	script    = "GET artifacts/build-script"
	output    = "POST :8300/v1/output"
	heartbeat = "GET artifacts/heartbeat"
	exit      = "POST artifacts/exit"
	complete  = "POST :8300/v1/complete"
)

// atOnce bounds a stop that waits for nothing.
const atOnce = 10 * time.Second

// answers is a guest's Setup with these answers of the relay's.
func answers(a map[string][]executor.Answer) executor.Setup { return executor.Setup{Answers: a} }

// built is a guest's Setup whose build has the script.
func built(text string) executor.Setup {
	return answers(map[string][]executor.Answer{script: executor.Script(text)})
}

func run(t *runner.T, g *executor.Guest, c executor.Command) executor.Result {
	r, err := g.Run(t.Context(), c)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return r
}

// exits runs c and holds it to its exit status.
func exits(t *runner.T, g *executor.Guest, want int, c executor.Command) executor.Result {
	r := run(t, g, c)
	if r.Status != want {
		t.Fatalf("%s exited %d, want %d", strings.Join(c.Args[1:], " "), r.Status, want)
	}
	return r
}

func must(t *runner.T, g *executor.Guest, sh string) string {
	out, err := g.Must(t.Context(), sh)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return out
}

func write(t *runner.T, g *executor.Guest, p, content, mode string) {
	if err := g.Write(t.Context(), p, content, mode); err != nil {
		t.Fatalf("%v", err)
	}
}

func read(t *runner.T, g *executor.Guest, p string) string {
	b, ok, err := g.Read(t.Context(), p)
	switch {
	case err != nil:
		t.Fatalf("%v", err)
	case !ok:
		t.Fatalf("the guest has no %s", p)
	}
	return b
}

func holdsFile(t *runner.T, g *executor.Guest, p, want string) {
	if got := read(t, g, p); got != want {
		t.Errorf("%s is %q, want %q", p, got, want)
	}
}

func requests(t *runner.T, g *executor.Guest) []executor.Request {
	rs, err := g.Requests(t.Context())
	if err != nil {
		t.Fatalf("%v", err)
	}
	return rs
}

// kind is what the request asks, without its query.
func kind(r executor.Request) string {
	k, _, _ := strings.Cut(r.String(), "?")
	return k
}

// of are the requests of one kind.
func of(rs []executor.Request, k string) []executor.Request {
	return slices.DeleteFunc(slices.Clone(rs), func(r executor.Request) bool { return kind(r) != k })
}

// oneOf is the one request of a kind.
func oneOf(t *runner.T, rs []executor.Request, k string) executor.Request {
	got := of(rs, k)
	if len(got) != 1 {
		t.Fatalf("the relay was asked %s %d times, want once", k, len(got))
	}
	return got[0]
}

// ran is the file a build script of notRun leaves.
const ran = "/script-ran"

// notRun is a script that must not run.
func notRun() []executor.Answer { return executor.Script("touch " + ran + "\n") }

// stopped holds a result to a stop before the script (INIT-43): status 1, a
// line of standard error that has each of names, and no script. It returns
// that line.
func stopped(t *runner.T, g *executor.Guest, r executor.Result, names ...string) string {
	if r.Status != 1 {
		t.Errorf("initialize exited %d, want 1", r.Status)
	}
	line := ""
	for l := range strings.Lines(r.Stderr) {
		if !slices.ContainsFunc(names, func(n string) bool { return !strings.Contains(l, n) }) {
			line = strings.TrimSpace(l) // the last that has them all
		}
	}
	if line == "" {
		t.Errorf("no line of standard error has %q:\n%s", names, r.Stderr)
	}
	if _, there, err := g.Read(t.Context(), ran); err != nil || there {
		t.Errorf("the build script ran (%v)", err)
	}
	return line
}

// unreported holds the relay to have been told nothing.
func unreported(t *runner.T, g *executor.Guest) {
	for _, r := range requests(t, g) {
		if k := kind(r); k == output || k == complete || k == exit {
			t.Errorf("the relay was told %s", r)
		}
	}
}

// reported is stopped for a failure once the relay has answered: its line is
// the build's output, followed by the completion with code 1, and nothing else
// is reported.
func reported(t *runner.T, g *executor.Guest, r executor.Result, names ...string) {
	stopped(t, g, r, names...)
	rs := requests(t, g)
	told := of(rs, output)
	if len(told) != 1 {
		t.Fatalf("the relay was sent output %d times, want once: the error's line", len(told))
	}
	line := strings.TrimSpace(string(told[0].Body))
	if line == "" || strings.Contains(line, "\n") || !strings.Contains(r.Stderr, line) {
		t.Errorf("the build's output is %q, want the error's line of standard error", told[0].Body)
	}
	for _, n := range names {
		if !strings.Contains(line, n) {
			t.Errorf("the build's output is %q, which does not name %s", line, n)
		}
	}
	done := oneOf(t, rs, complete)
	if done.Path != "/v1/complete?code=1" || done.At.Before(told[0].Done) {
		t.Errorf("the completion is %s at %s, want code 1 after the output, answered at %s", done, done.At, told[0].Done)
	}
	if n := len(of(rs, exit)); n != 0 {
		t.Errorf("the exit was reported to the reserved host too, %d times", n)
	}
}

// near says whether d is at least want, and past it by no more than the slack
// of a loaded host.
func near(d, want, slack time.Duration) error {
	// A container's clock is the host's, so only scheduling is between them.
	if d < want-50*time.Millisecond || d > want+slack {
		return fmt.Errorf("%s, want %s", d.Round(time.Millisecond), want)
	}
	return nil
}
