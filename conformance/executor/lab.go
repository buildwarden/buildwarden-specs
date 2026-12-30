// Package executor runs an executor under test (the role "executor"), the
// program that sets a build environment up and runs its build
// (executor-initialize), and gives a case the relay and the system around it.
//
// Each guest a case starts is a container of a Linux system that is thrown
// away with it, since an executor changes its system's trust and name
// resolution. Beside it, in a container of its own, is a stand-in relay: it
// answers every name with its own address, serves the guest's side of
// relay-guest-api with answers that the case chooses, and records each
// request. The two are on a network of the runtime's with no way out.
//
// The stand-in relay is a copy of the program that runs the suite, which
// calls Main first of all, so the program is linked statically: its container
// has another system's libraries.
package executor

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"debug/elf"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Limits of a lab. They are constants of a harness release, not settings.
const (
	// prepareLimit is how long the guests' images may take to make, which
	// the first run on a host does.
	prepareLimit = 20 * time.Minute
	// guestLife is how long a container lives at most, so that one that a
	// killed run left behind goes by itself.
	guestLife = 10 * time.Minute
	// commandLimit bounds one command of the runtime's that runs nothing of
	// the executor's.
	commandLimit = time.Minute
)

// Config is what a Lab is made of.
type Config struct {
	// Name is the target's, which an error names.
	Name string
	// Binary is the executor: one file, as a driver delivers it.
	Binary string
	// Runtime is the container runtime's program.
	Runtime string
	// StandIn is a program that calls Main and is linked statically. Empty,
	// it is this program.
	StandIn string
	// Env is given to every guest. Only the harness's own tests set it.
	Env map[string]string
	// Relay is the relay's authority, and Second that of a root the guest
	// trusts before its executor runs. Their names differ.
	Relay, Second Authority
}

// Authority is a certificate authority, package upstream's.
type Authority interface {
	PEM() []byte
	Certificate() *x509.Certificate
	Leaf(names ...string) (tls.Certificate, error)
}

// Lab makes the guests of one executor.
type Lab struct {
	c       Config
	runtime string
	network string
	plan    plan
	guests  atomic.Int64
}

var labs atomic.Int64

// New makes a lab: it checks that the runtime answers, makes each system's
// image that this host has not, and a network.
func New(c Config) (_ *Lab, err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("%s: %w", c.Name, err)
		}
	}()
	l := &Lab{c: c}
	if l.runtime, err = exec.LookPath(c.Runtime); err != nil {
		return nil, fmt.Errorf("an executor is run in containers of executor.runtime, which this host has not: %w", err)
	}
	if fi, err := os.Stat(c.Binary); err != nil {
		return nil, fmt.Errorf("executor.binary: %w", err)
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("executor.binary: %s is no file", c.Binary)
	}
	if l.c.StandIn == "" {
		if l.c.StandIn, err = os.Executable(); err != nil {
			return nil, err
		}
	}
	if err := static(l.c.StandIn); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), prepareLimit)
	defer cancel()
	if _, err := l.docker(ctx, "version", "--format", "{{.Server.Version}}"); err != nil {
		return nil, fmt.Errorf("%s does not answer: %w", c.Runtime, err)
	}
	if err := l.prepare(ctx); err != nil {
		return nil, err
	}
	if err := l.certificates(); err != nil {
		return nil, err
	}
	l.network = fmt.Sprintf("bw-conformance-%d-%d", os.Getpid(), labs.Add(1))
	if _, err := l.docker(ctx, "network", "create", "--internal", l.network); err != nil {
		return nil, err
	}
	return l, nil
}

// static refuses a program that needs a loader and libraries, as one built
// with cgo does.
func static(program string) error {
	f, err := elf.Open(program)
	if err != nil {
		return fmt.Errorf("the stand-in relay is a copy of %s, which is no Linux program: %w", program, err)
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return fmt.Errorf("the stand-in relay is a copy of %s, which is not linked statically: "+
				"build it with CGO_ENABLED=0", program)
		}
	}
	return nil
}

// making holds the guests' images to one maker in this process.
var making sync.Mutex

func (l *Lab) prepare(ctx context.Context) error {
	making.Lock()
	defer making.Unlock()
	errs := make([]error, len(Systems))
	var wg sync.WaitGroup
	for i, s := range Systems {
		wg.Go(func() { errs[i] = s.ensure(ctx, l.runtime) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// certificates makes what the stand-in relay serves of the two authorities.
func (l *Lab) certificates() error {
	for ca, to := range map[Authority]*pair{l.c.Relay: &l.plan.RelayTLS, l.c.Second: &l.plan.SecondTLS} {
		leaf, err := ca.Leaf(tlsName)
		if err != nil {
			return err
		}
		if *to, err = encode(leaf); err != nil {
			return err
		}
	}
	return nil
}

// tlsName is the name the stand-in relay's TLS servers are certified for.
const tlsName = "origin.test"

func encode(c tls.Certificate) (pair, error) {
	key, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return pair{}, err
	}
	var p pair
	for _, der := range c.Certificate {
		p.Cert = append(p.Cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	p.Key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	return p, nil
}

// CA is the relay's certificate, as it serves it.
func (l *Lab) CA() []byte { return l.c.Relay.PEM() }

// Close removes the lab's network. Each guest has been closed first.
func (l *Lab) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), commandLimit)
	defer cancel()
	_, err := l.docker(ctx, "network", "rm", l.network)
	return err
}

// docker runs the runtime to its end and returns its standard output.
func (l *Lab) docker(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, l.runtime, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", l.c.Runtime, strings.Join(args, " "), err, tail(errb.String()))
	}
	return out.String(), nil
}

// Setup is what a case asks of a guest.
type Setup struct {
	// System is the guest's; the zero one is Debian.
	System System
	// Answers are added to the relay's own (see Serves), or take their place.
	Answers map[string][]Answer
	// Env is the guest's environment besides its image's.
	Env map[string]string
	// ReadOnly are files that nothing in the guest can write, root included,
	// with what they hold.
	ReadOnly map[string][]byte
}

// Script is the answer that serves a build script.
func Script(text string) []Answer { return []Answer{{Body: []byte(text)}} }

// Truststore is what the stand-in relay serves as the Java truststore. An
// executor saves it as it is and has no use of its own for it.
var Truststore = []byte("\xfe\xed\xfe\xed the relay's truststore \x00\xff")

// The trust modes' configs.
const (
	Exclusive = `{"version":1,"trust":{"mode":"exclusive"}}`
	Append    = `{"version":1,"trust":{"mode":"append"}}`
)

// serves is a relay whose build has the config exclusive and a script that
// does nothing.
func (l *Lab) serves() map[string][]Answer {
	ok := []Answer{{}}
	return map[string][]Answer{
		"GET :8300/health":           ok,
		"GET artifacts/ca.pem":       {{Body: l.CA()}},
		"GET artifacts/bootstrap":    {{Body: []byte(Exclusive)}},
		"GET artifacts/ca.jks":       {{Body: Truststore}},
		"GET artifacts/build-script": Script("true\n"),
		"GET artifacts/heartbeat":    ok,
		"POST artifacts/exit":        ok,
		"POST :8300/v1/output":       ok,
		"POST :8300/v1/complete":     ok,
	}
}

// Start starts a guest and its relay.
func (l *Lab) Start(ctx context.Context, s Setup) (_ *Guest, err error) {
	if s.System.Name == "" {
		s.System = Debian
	}
	name := fmt.Sprintf("%s-%d", l.network, l.guests.Add(1))
	g := &Guest{
		System: s.System, Binary: executorDir + "/" + filepath.Base(l.c.Binary),
		l: l, name: name, relay: name + "-relay",
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, g.Close())
		}
	}()
	if g.tmp, err = os.MkdirTemp("", "bw-conformance-guest-"); err != nil {
		return nil, err
	}
	p := l.plan
	p.Answers = l.serves()
	maps.Copy(p.Answers, s.Answers)
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if err := l.run(ctx, g.relay, nil, Debian.Image(), map[string]string{"/stand-in": l.c.StandIn},
		map[string][]byte{relayPlan: b}, g.tmp, "/stand-in", standInWord); err != nil {
		return nil, err
	}
	addr, err := l.docker(ctx, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", g.relay)
	if err != nil {
		return nil, err
	}
	g.Gateway = strings.TrimSpace(addr)
	if err := g.relayServes(ctx); err != nil {
		return nil, err
	}
	var opts []string
	env := maps.Clone(l.c.Env)
	if env == nil {
		env = map[string]string{}
	}
	maps.Copy(env, s.Env)
	for k, v := range env {
		opts = append(opts, "--env", k+"="+v)
	}
	n := 0
	for p, content := range s.ReadOnly {
		n++
		f := filepath.Join(g.tmp, fmt.Sprintf("read-only-%d", n))
		if err := os.WriteFile(f, content, 0o644); err != nil {
			return nil, err
		}
		opts = append(opts, "--volume", f+":"+p+":ro")
	}
	return g, l.run(ctx, name, opts, s.System.Image(), map[string]string{g.Binary: l.c.Binary}, nil, g.tmp,
		"sleep", fmt.Sprint(int(guestLife.Seconds())))
}

// run makes a container, puts files in it, programs from this host and others
// from their content, and starts it.
func (l *Lab) run(ctx context.Context, name string, opts []string, image string, programs map[string]string,
	files map[string][]byte, tmp string, command ...string) error {
	args := append([]string{"create", "--name", name, "--network", l.network, "--user", "0", "--rm",
		"--log-driver", "json-file", "--entrypoint", command[0]}, opts...)
	if _, err := l.docker(ctx, append(append(args, image), command[1:]...)...); err != nil {
		return err
	}
	for p, content := range files {
		f := filepath.Join(tmp, "file")
		if err := os.WriteFile(f, content, 0o644); err != nil {
			return err
		}
		if _, err := l.docker(ctx, "cp", f, name+":"+p); err != nil {
			return err
		}
	}
	for p, from := range programs {
		if err := l.copyProgram(ctx, name, p, from); err != nil {
			return err
		}
	}
	_, err := l.docker(ctx, "start", name)
	return err
}
