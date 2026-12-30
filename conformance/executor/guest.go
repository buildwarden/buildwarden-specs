package executor

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// executorDir is the directory that holds the executor alone in a guest.
const executorDir = "/opt/conformance"

// Guest is a system that an executor runs in, and the relay beside it.
type Guest struct {
	System System
	// Gateway is the relay's address, and Binary the executor's path in the
	// guest.
	Gateway, Binary string

	l           *Lab
	name, relay string
	tmp         string

	mu  sync.Mutex
	log []string

	// asking holds the relay to one mark at a time, and marks counts them.
	asking sync.Mutex
	marks  int
}

// Result is a command that ended in a guest.
type Result struct {
	// Status is its exit status. A program that a signal ended is 128 and
	// the signal's number.
	Status         int
	Stdout, Stderr string
	Took           time.Duration
}

// Command is a command to run in a guest, as root.
type Command struct {
	Args []string
	// Dir is its working directory, by default the root.
	Dir   string
	Env   map[string]string
	Stdin string
}

// Run runs a command in the guest to its end. A command that ctx ends is an
// error, and goes on in the guest until that is closed.
func (g *Guest) Run(ctx context.Context, c Command) (Result, error) {
	args := []string{"exec", "--interactive", "--user", "0"}
	if c.Dir != "" {
		args = append(args, "--workdir", c.Dir)
	}
	for k, v := range c.Env {
		args = append(args, "--env", k+"="+v)
	}
	cmd := exec.CommandContext(ctx, g.l.runtime, append(append(args, g.name), c.Args...)...)
	cmd.Stdin = strings.NewReader(c.Stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	start := time.Now()
	err := cmd.Run()
	r := Result{Status: cmd.ProcessState.ExitCode(), Stdout: out.String(), Stderr: errb.String(), Took: time.Since(start)}
	how := fmt.Sprintf("exit status %d", r.Status)
	if ctx.Err() != nil {
		how = "still running after " + r.Took.Round(time.Second).String()
	}
	g.mu.Lock()
	g.log = append(g.log, fmt.Sprintf("%s: %s\nstdout:\n%s\nstderr:\n%s", strings.Join(c.Args, " "), how,
		tail(r.Stdout), tail(r.Stderr)))
	g.mu.Unlock()
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return r, fmt.Errorf("%s: %s", strings.Join(c.Args, " "), how)
	case err != nil && !errors.As(err, &ee):
		return r, err
	}
	return r, nil
}

// Initialize is the command that starts the executor's initialize with this
// guest's gateway and the arguments.
func (g *Guest) Initialize(args ...string) Command {
	return Command{Args: append([]string{g.Binary, "initialize", "--gateway=" + g.Gateway}, args...)}
}

// Shell is a command of the guest's own shell.
func Shell(script string) Command { return Command{Args: []string{"/bin/sh", "-c", script}} }

// Must runs a command of the suite's own that has to succeed, and returns its
// standard output.
func (g *Guest) Must(ctx context.Context, script string) (string, error) {
	r, err := g.Run(ctx, Shell(script))
	if err == nil && r.Status != 0 {
		err = fmt.Errorf("in the guest %s, %s: exit status %d: %s", g.System.Name, script, r.Status, tail(r.Stderr+r.Stdout))
	}
	return r.Stdout, err
}

// Write makes a file in the guest.
func (g *Guest) Write(ctx context.Context, p, content string, mode string) error {
	r, err := g.Run(ctx, Command{Args: []string{"/bin/sh", "-c",
		`mkdir -p "$(dirname "$1")" && cat > "$1" && chmod "$2" "$1"`, "sh", p, mode}, Stdin: content})
	if err == nil && r.Status != 0 {
		err = fmt.Errorf("writing %s in the guest: %s", p, r.Stderr)
	}
	return err
}

// TrustSecond makes the second root one that the guest trusts, by the system's
// own means and beside the roots of its image (System.Anchors).
func (g *Guest) TrustSecond(ctx context.Context) error {
	err := g.Write(ctx, g.System.Anchors+"/second.crt", string(g.l.c.Second.PEM()), "644")
	if err != nil {
		return err
	}
	_, err = g.Must(ctx, g.System.Update)
	return err
}

// Trusts says whether the guest's own OpenSSL, by the system's roots, accepts
// a server that has a certificate of the relay's authority, and one that has
// one of the second root's.
func (g *Guest) Trusts(ctx context.Context) (relay, second bool, err error) {
	for port, accepted := range map[int]*bool{relayTLSPort: &relay, secondTLSPort: &second} {
		r, err := g.Run(ctx, Shell(fmt.Sprintf("openssl s_client -connect %s:%d -servername %s "+
			"-verify_hostname %[3]s -verify_return_error </dev/null", g.Gateway, port, tlsName)))
		if err != nil {
			return false, false, err
		}
		*accepted = r.Status == 0
		// Anything but a refused certificate says nothing of the guest's trust.
		if r.Status != 0 && !strings.Contains(r.Stdout+r.Stderr, "verify error") {
			return false, false, fmt.Errorf("the guest's openssl: exit status %d: %s", r.Status, tail(r.Stderr))
		}
	}
	return relay, second, nil
}

// SecondDER is the second root's certificate, to look for in a store that is
// not PEM.
func (g *Guest) SecondDER() []byte { return g.l.c.Second.Certificate().Raw }

// Second is the second root's certificate in PEM.
func (g *Guest) Second() []byte { return g.l.c.Second.PEM() }

// RelayDER is the relay's.
func (g *Guest) RelayDER() []byte { return g.l.c.Relay.Certificate().Raw }

// CA is the relay's certificate as it serves it.
func (g *Guest) CA() []byte { return g.l.CA() }

// Read is a file of the guest's, through its links; ok is false when nothing
// is there.
func (g *Guest) Read(ctx context.Context, p string) (content string, ok bool, err error) {
	r, err := g.Run(ctx, Command{Args: []string{"/bin/sh", "-c", `[ -e "$1" ] || exit 44; cat "$1"`, "sh", p}})
	switch {
	case err != nil:
		return "", false, err
	case r.Status == 44:
		return "", false, nil
	case r.Status != 0:
		return "", false, fmt.Errorf("reading %s in the guest: %s", p, r.Stderr)
	}
	return r.Stdout, true, nil
}

// Requests are the requests the relay has answered, or given up on with their
// client, in the order it received them.
func (g *Guest) Requests(ctx context.Context) ([]Request, error) {
	g.asking.Lock()
	defer g.asking.Unlock()
	if _, err := g.l.docker(ctx, "kill", "--signal", "HUP", g.relay); err != nil {
		return nil, err
	}
	g.marks++
	ctx, cancel := context.WithTimeout(ctx, commandLimit)
	defer cancel()
	for {
		// The runtime keeps the relay's output, and may be behind it too.
		out, err := g.l.docker(ctx, "logs", g.relay)
		if err != nil {
			return nil, err
		}
		rs, marks, err := record(out)
		if err != nil {
			return nil, err
		}
		if marks >= g.marks {
			return rs, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// record reads the stand-in relay's: its requests, in the order it received
// them, and the last mark. A last line that is not whole yet is left out.
func record(out string) (rs []Request, marks int, err error) {
	for l := range strings.Lines(out) {
		if !strings.HasSuffix(l, "\n") {
			break
		}
		var line struct {
			mark
			Request
		}
		if err := json.Unmarshal([]byte(l), &line); err != nil {
			return nil, 0, fmt.Errorf("the stand-in relay's record: %w", err)
		}
		if line.Mark > 0 {
			marks = line.Mark
			continue
		}
		rs = append(rs, line.Request)
	}
	slices.SortStableFunc(rs, func(a, b Request) int { return a.At.Compare(b.At) })
	return rs, marks, nil
}

// relayServes waits until the stand-in relay listens.
func (g *Guest) relayServes(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, commandLimit)
	defer cancel()
	for {
		cmd := exec.CommandContext(ctx, g.l.runtime, "logs", g.relay)
		out, err := cmd.CombinedOutput()
		switch {
		case err != nil:
			return fmt.Errorf("the stand-in relay ended: %w: %s", err, out)
		case bytes.Contains(out, []byte(serving)):
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Log is what ran in the guest and what the relay was asked, for a failure.
func (g *Guest) Log() string {
	ctx, cancel := context.WithTimeout(context.Background(), commandLimit)
	defer cancel()
	g.mu.Lock()
	out := "the guest " + g.System.Name + ":\n" + strings.Join(g.log, "\n")
	g.mu.Unlock()
	rs, err := g.Requests(ctx)
	if err != nil {
		return out + "\n" + err.Error()
	}
	out += "\nthe relay's requests:"
	for _, r := range rs {
		out += fmt.Sprintf("\n%s %s (%d bytes)", r.At.Format("15:04:05.000"), r, len(r.Body))
	}
	return out
}

// Close ends the guest and its relay.
func (g *Guest) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), commandLimit)
	defer cancel()
	// Force also passes over a container that is not there.
	_, err := g.l.docker(ctx, "rm", "--force", "--volumes", g.name, g.relay)
	return errors.Join(err, os.RemoveAll(g.tmp))
}

// copyProgram puts the program from, a file of this host's, into the container
// at p, for all to run, and makes p's directory.
func (l *Lab) copyProgram(ctx context.Context, container, p, from string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	var layer bytes.Buffer
	w := tar.NewWriter(&layer)
	if dir := path.Dir(p); dir != "/" {
		err = w.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: dir[1:] + "/", Mode: 0o755})
	}
	err = errors.Join(err, w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: p[1:], Mode: 0o755, Size: int64(len(b))}))
	if err == nil {
		_, err = w.Write(b)
	}
	if err = errors.Join(err, w.Close()); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, l.runtime, "cp", "-", container+":/")
	cmd.Stdin = &layer
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s cp of %s: %w: %s", l.c.Runtime, from, err, out)
	}
	return nil
}
