package launch

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/sandbox"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// vmRelay is what the launchers of a relay's VM image, qemu, vz and
// firecracker, share:
// each start boots a fresh VM of the image, by a program that runs one VM
// and exits with it, on links that guests makes. In an instance of the Linux
// sandbox that is a tap for each of the relay's veth links, bridged to it,
// and the relay's end of a frames build link's socket pair; the program
// gives the guest these as its NICs, the build link's first, so the guest's
// NICs sit on the same links an exec relay's interfaces do. On darwin, on a
// frames link alone, the program is a process of the host and both NICs are
// socket pairs (hostGuests). The guest holds the relay's upstream address,
// which its kernel command line gives it, and serves its claim endpoint
// there, at sandbox.ClaimPort.
type vmRelay struct {
	f     target.File
	vmm   vmm
	sb    guests
	ready *regexp.Regexp
}

// vmm is the program that runs a VM, as one launcher uses it.
type vmm struct {
	// table is the launcher's name and its table's in the target file.
	table string
	// programKey is the table's key of the program: "binary" or "runner".
	programKey string
	// program, kernel, initrd and ready are the values of the table's keys.
	program, kernel, initrd string
	ready                   string
	// argv is the command line that boots the file's image with the kernel
	// command line's placeholders at v. The VM's NICs are the inherited
	// file descriptors 3 and 4, in the order of sandbox.GuestMACs, or, when
	// the guest's taps are persistent, the taps of sandbox.GuestTaps by
	// name. dir is the instance's own directory, which only its owner
	// reads and which goes with the instance, for what the program reads
	// besides its command line. What the launcher chose for this host it
	// says in log.
	argv func(f target.File, dir string, log io.Writer, v map[string]string) ([]string, error)
}

// newVMRelay is the attachment of f, whose VMs m runs: an error when the
// program or a file of the image is not there, before anything is made.
func newVMRelay(f target.File, m vmm) (attach.Attachment, error) {
	if _, err := exec.LookPath(program(f, m.program)); err != nil {
		return nil, fmt.Errorf("%s: %s.%s %q: %w", f.Path, m.table, m.programKey, m.program, err)
	}
	for _, k := range []struct{ key, path string }{{"kernel", m.kernel}, {"initrd", m.initrd}} {
		if _, err := os.Stat(program(f, k.path)); err != nil {
			return nil, fmt.Errorf("%s: %s.%s: %w", f.Path, m.table, k.key, err)
		}
	}
	ready, err := regexp.Compile(m.ready)
	if err != nil {
		return nil, fmt.Errorf("%s: %s.ready: %w", f.Path, m.table, err)
	}
	sb, err := newGuests(f)
	if err != nil {
		return nil, err
	}
	return &vmRelay{f: f, vmm: m, sb: sb, ready: ready}, nil
}

func (a *vmRelay) Declared() target.Declared { return a.f.Declared() }

func (a *vmRelay) Network(s attach.Side) (attach.Network, error) {
	switch s {
	case attach.Claim, attach.Upstream:
		return a.sb.Harness(), nil
	case attach.Build:
		if a.f.Relay.Link == "frames" {
			return nil, fmt.Errorf("the relay's build link is a frame link, which each instance gives: %w", attach.ErrNoSide)
		}
		return a.sb.Build(), nil
	}
	return nil, fmt.Errorf("a relay target has no %s side: %w", s, attach.ErrNoSide)
}

func (a *vmRelay) Close() error { return a.sb.Close() }

// Start boots a fresh VM on links of its own, with a claim
// token of its own when its kernel command line takes one, and returns once
// a line of its serial console matches the target's ready and then its claim
// endpoint accepts a connection.
func (a *vmRelay) Start(ctx context.Context, p attach.Params) (attach.Instance, error) {
	sb, err := a.sb.links()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", a.f.Path, err)
	}
	in := a.instance(sb)
	if err := in.start(ctx, p); err != nil {
		err = fmt.Errorf("%s: %w", a.f.Path, err)
		if serr := in.Stop(); serr != nil {
			err = errors.Join(err, serr)
		}
		if log := in.log.Bytes(); len(log) > 0 {
			err = fmt.Errorf("%w\nthe VM's serial console:\n%s", err, log)
		}
		return nil, err
	}
	return in, nil
}

func (a *vmRelay) instance(sb guestLinks) *vmInstance {
	in := &vmInstance{f: a.f, vmm: a.vmm, sb: sb, harness: a.sb.Harness(), done: make(chan struct{})}
	in.console = newConsole(&in.log, a.ready)
	in.console.table = a.vmm.table
	return in
}

// runToPowerOff boots a fresh VM, waits until it has ended by itself, and
// says whether its claim endpoint accepted a connection before it did.
func (a *vmRelay) runToPowerOff(ctx context.Context) (run attach.VMRun, err error) {
	sb, err := a.sb.links()
	if err != nil {
		return run, fmt.Errorf("%s: %w", a.f.Path, err)
	}
	in := a.instance(sb)
	defer func() {
		err = errors.Join(err, in.Stop())
		run.Exit, run.Console = in.Exit(), in.Log()
	}()
	if err := in.boot(attach.Params{}); err != nil {
		return run, fmt.Errorf("%s: %w", a.f.Path, err)
	}
	ctx, cancel := context.WithTimeout(ctx, sandbox.StartLimit)
	defer cancel()
	for {
		// Until the guest holds its address nothing answers a dial at all,
		// so each has a limit of its own.
		dial, done := context.WithTimeout(ctx, 250*time.Millisecond)
		if c, err := in.harness.Dial(dial, "tcp", in.endpoint.Address); err == nil {
			_ = c.Close()
			run.Answered = true
		}
		done()
		select {
		case <-in.done:
			return run, nil
		case <-ctx.Done():
			return run, fmt.Errorf("%s: the VM did not power off by itself within %s", a.f.Path, sandbox.StartLimit)
		case <-time.After(sandbox.StartPoll):
		}
	}
}

// vmInstance is one VM.
type vmInstance struct {
	f        target.File
	vmm      vmm
	sb       guestLinks
	harness  attach.Network
	endpoint attach.Endpoint
	cmd      *exec.Cmd
	done     chan struct{}
	log      logBuffer
	console  *console
	// dir is the instance's own directory (vmm.argv), removed by Stop.
	dir      string
	stopOnce sync.Once
	stopErr  error

	mu   sync.Mutex
	exit string
}

// start boots the VM and waits until it serves its claim endpoint.
func (in *vmInstance) start(ctx context.Context, p attach.Params) error {
	if err := in.boot(p); err != nil {
		return err
	}
	deadline := time.Now().Add(sandbox.StartLimit)
	if err := in.console.waitReady(ctx, sandbox.StartLimit, in.done, in.vmm.ready); err != nil {
		return err
	}
	// A relay may log its start before it listens; the claim endpoint is
	// served once it accepts a connection, within the same StartLimit.
	return waitAccepting(ctx, time.Until(deadline), in.done, in.harness, in.endpoint.Address)
}

// boot makes the VM's links and starts its program.
func (in *vmInstance) boot(p attach.Params) error {
	d := in.f.Declared()
	if p.NoClaimToken && !d.NoClaimToken {
		return errors.New("the relay's kernel command line requires {token}, so it cannot be started without a claim token")
	}
	if !p.NoClaimToken && d.ClaimToken {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		in.endpoint.Token = hex.EncodeToString(b)
	}
	in.endpoint.Address = in.sb.Claim().String()
	if err := in.sb.Build(0); err != nil {
		return err
	}
	relay, harness := in.sb.Upstream()
	v := map[string]string{
		"token":           in.endpoint.Token,
		"upstream_addr":   relay.Addr().String(),
		"upstream_prefix": strconv.Itoa(relay.Bits()),
		"upstream_mask":   net.IP(net.CIDRMask(relay.Bits(), 32)).String(),
		"upstream_gw":     harness.Addr().String(),
		"build_mac":       sandbox.GuestMACs[0],
	}
	// MkdirTemp makes it with mode 0700.
	var err error
	if in.dir, err = os.MkdirTemp("", "bw-conformance-vm-"); err != nil {
		return fmt.Errorf("the instance's directory: %w", err)
	}
	argv, err := in.vmm.argv(in.f, in.dir, &in.log, v)
	if err != nil {
		return err
	}
	in.cmd = exec.Command(program(in.f, argv[0]), argv[1:]...)
	in.cmd.Stdout, in.cmd.Stderr = in.console, &in.log
	// The NICs are the VM's file descriptors 3 and 4 (vmm.argv).
	in.cmd.ExtraFiles = in.sb.GuestNICs()
	if err := in.sb.Start(in.cmd); err != nil {
		in.cmd = nil
		return fmt.Errorf("starting %q: %w", argv[0], err)
	}
	go in.wait()
	return nil
}

// waitAccepting waits, for at most limit, until address accepts a TCP
// connection from n, the claimant's side, which it then closes, or until
// exited is closed.
func waitAccepting(ctx context.Context, limit time.Duration, exited <-chan struct{}, n attach.Network, address string) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		c, err := n.Dial(ctx, "tcp", address)
		if err == nil {
			_ = c.Close()
			return nil
		}
		select {
		case <-exited:
			return fmt.Errorf("the VM exited before it served its claim endpoint %s", address)
		case <-ctx.Done():
			return fmt.Errorf("the VM did not serve its claim endpoint %s within %s", address, sandbox.StartLimit)
		case <-time.After(sandbox.StartPoll):
		}
	}
}

func (in *vmInstance) wait() {
	err := in.cmd.Wait()
	in.mu.Lock()
	switch {
	case in.cmd.ProcessState != nil:
		in.exit = in.cmd.ProcessState.String()
	case err != nil:
		in.exit = err.Error()
	}
	in.mu.Unlock()
	close(in.done)
}

func (in *vmInstance) Claim() attach.Endpoint { return in.endpoint }
func (in *vmInstance) Log() []byte            { return in.log.Bytes() }

func (in *vmInstance) Exit() string {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.exit
}

// Frames is the harness's end of the instance's frame link.
func (in *vmInstance) Frames() (net.Conn, error) {
	if c, ok := in.sb.Frames(); ok {
		return c, nil
	}
	return nil, fmt.Errorf("%s: the relay's build link is ip: %w", in.f.Path, attach.ErrNoFrames)
}

func (in *vmInstance) ReadBack(context.Context) (string, error) {
	return "", errors.New(in.f.Path + ": a relay has no read-back")
}

// Stop ends the VM, terminating its program and killing it if it has not
// exited within StopGrace, and then removes the instance's links, what the
// sandbox made for them and the instance's directory. A second Stop does
// nothing more and returns the first's result.
func (in *vmInstance) Stop() error {
	in.stopOnce.Do(func() {
		if in.cmd != nil {
			stopProcess(in.cmd.Process, in.done, syscall.SIGTERM)
		}
		in.stopErr = in.sb.Close()
		if in.dir != "" {
			in.stopErr = errors.Join(in.stopErr, os.RemoveAll(in.dir))
		}
	})
	return in.stopErr
}

// stopProcess sends p sig, unless it has exited (done is closed), and kills
// it if it has not exited within StopGrace; it returns once p has exited.
func stopProcess(p *os.Process, done <-chan struct{}, sig os.Signal) {
	select {
	case <-done:
		return
	default:
	}
	if err := p.Signal(sig); err != nil {
		_ = p.Kill()
	}
	select {
	case <-done:
	case <-time.After(StopGrace):
		_ = p.Kill()
		<-done
	}
}

// console is a VM's serial console: what it writes is kept in the
// instance's log, and each line is matched against the ready pattern.
type console struct {
	log   *logBuffer
	ready *regexp.Regexp
	// table is the launcher's table in the target file, whose key ready an
	// error of waitReady names.
	table string
	once  sync.Once
	seen  chan struct{}

	mu   sync.Mutex
	line []byte
}

func newConsole(log *logBuffer, ready *regexp.Regexp) *console {
	return &console{log: log, ready: ready, table: "qemu", seen: make(chan struct{})}
}

// Write keeps p and matches each line it completes; a line is matched
// without its line ending.
func (c *console) Write(p []byte) (int, error) {
	_, _ = c.log.Write(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.line = append(c.line, p...)
	for {
		i := bytes.IndexByte(c.line, '\n')
		if i < 0 {
			break
		}
		if c.ready.Match(bytes.TrimRight(c.line[:i], "\r")) {
			c.once.Do(func() { close(c.seen) })
		}
		c.line = c.line[i+1:]
	}
	// A console line is bounded by what is kept of the log.
	if len(c.line) > LogLimit {
		c.line = c.line[len(c.line)-LogLimit:]
	}
	return len(p), nil
}

// waitReady waits, for at most limit, until a console line matches the
// ready pattern, pattern as the file gives it, or until exited is closed.
func (c *console) waitReady(ctx context.Context, limit time.Duration, exited <-chan struct{}, pattern string) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	select {
	case <-c.seen:
		return nil
	case <-exited:
		return fmt.Errorf("the VM exited before a line of its serial console matched %s.ready %q", c.table, pattern)
	case <-ctx.Done():
		return fmt.Errorf("no line of the VM's serial console matched %s.ready %q within %s", c.table, pattern, limit)
	}
}
