package launch

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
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

// qemuRelay is the qemu launcher: each start boots a fresh VM of the relay's
// image, by the qemu program the file names, in the relay's network
// namespace of an instance of the Linux sandbox. The sandbox bridges each of
// the relay's links to a tap, the build link's first, and qemu gives the
// guest the taps as its NICs, in that order: the guest's NICs sit on the
// same links an exec relay's interfaces do. The guest holds the relay's
// upstream address, which its kernel command line gives it, and serves its
// claim endpoint there, at sandbox.ClaimPort.
type qemuRelay struct {
	f     target.File
	sb    *sandbox.Sandbox
	ready *regexp.Regexp
}

func newQEMURelay(f target.File) (attach.Attachment, error) {
	q := f.QEMU
	if _, err := exec.LookPath(program(f, q.Binary)); err != nil {
		return nil, fmt.Errorf("%s: qemu.binary %q: %w", f.Path, q.Binary, err)
	}
	for _, k := range []struct{ key, path string }{{"qemu.kernel", q.Kernel}, {"qemu.initrd", q.Initrd}} {
		if _, err := os.Stat(program(f, k.path)); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", f.Path, k.key, err)
		}
	}
	ready, err := regexp.Compile(q.Ready)
	if err != nil {
		return nil, fmt.Errorf("%s: qemu.ready: %w", f.Path, err)
	}
	sb, err := sandbox.New(f)
	if err != nil {
		return nil, err
	}
	return &qemuRelay{f: f, sb: sb, ready: ready}, nil
}

func (a *qemuRelay) Declared() target.Declared { return a.f.Declared() }

func (a *qemuRelay) Network(s attach.Side) (attach.Network, error) {
	switch s {
	case attach.Claim, attach.Upstream:
		return a.sb.Harness(), nil
	case attach.Build:
		return a.sb.Build(), nil
	}
	return nil, fmt.Errorf("a relay target has no %s side: %w", s, attach.ErrNoSide)
}

func (a *qemuRelay) Close() error { return a.sb.Close() }

// Start boots a fresh VM in a new instance of the sandbox, with a claim
// token of its own when its kernel command line takes one, and returns once
// a line of its serial console matches qemu.ready and then its claim
// endpoint accepts a connection.
func (a *qemuRelay) Start(ctx context.Context, p attach.Params) (attach.Instance, error) {
	sb, err := a.sb.Reserve()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", a.f.Path, err)
	}
	in := &qemuInstance{f: a.f, sb: sb, harness: a.sb.Harness(), done: make(chan struct{})}
	in.console = newConsole(&in.log, a.ready)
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

// qemuInstance is one VM booted in the sandbox.
type qemuInstance struct {
	f        target.File
	sb       *sandbox.Instance
	harness  attach.Network
	endpoint attach.Endpoint
	cmd      *exec.Cmd
	done     chan struct{}
	log      logBuffer
	console  *console
	stopOnce sync.Once
	stopErr  error

	mu   sync.Mutex
	exit string
}

func (in *qemuInstance) start(ctx context.Context, p attach.Params) error {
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
		"upstream_gw":     harness.Addr().String(),
	}
	accel := hostAccel()
	argv, err := qemuArgv(in.f, accel, v)
	if err != nil {
		return err
	}
	fmt.Fprintf(&in.log, "qemu launcher: accelerator %s (%s)\n", accel, accelWhy(accel))
	in.cmd = exec.Command(program(in.f, argv[0]), argv[1:]...)
	in.cmd.Stdout, in.cmd.Stderr = in.console, &in.log
	// The taps are the VM's file descriptors 3 and 4 (qemuArgv).
	in.cmd.ExtraFiles = in.sb.Taps()
	if err := in.sb.Start(in.cmd); err != nil {
		in.cmd = nil
		return fmt.Errorf("starting %q: %w", argv[0], err)
	}
	go in.wait()
	deadline := time.Now().Add(sandbox.StartLimit)
	if err := in.console.waitReady(ctx, sandbox.StartLimit, in.done, in.f.QEMU.Ready); err != nil {
		return err
	}
	// A relay may log its start before it listens; the claim endpoint is
	// served once it accepts a connection, within the same StartLimit.
	return waitAccepting(ctx, time.Until(deadline), in.done, in.harness, in.endpoint.Address)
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

// hostAccel is the accelerator a VM is booted with: KVM when /dev/kvm
// opens, and TCG, qemu's emulation, otherwise.
func hostAccel() string {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return "tcg"
	}
	_ = f.Close()
	return "kvm"
}

func accelWhy(accel string) string {
	if accel == "kvm" {
		return "/dev/kvm opens"
	}
	return "/dev/kvm does not open on this host"
}

// qemuArgv is the qemu command line that boots the file's image with the
// accelerator accel and the kernel command line's placeholders at v: the
// image's kernel and initramfs booted directly, with no default device, no
// display and no reboot; the serial console on standard output; an entropy
// device (relay-release-forms FORM-33); and one virtio NIC per tap, each on
// the inherited file descriptor 3 + its index, with GuestMACs and no option
// ROM: a kernel booted directly needs none, and qemu refuses a NIC whose ROM
// file is not installed (Debian's ipxe-qemu is only recommended on arm64).
// The CPU is
// the host's under KVM and qemu's most capable model under TCG, either of
// which runs the guest's architecture's kernel.
func qemuArgv(f target.File, accel string, v map[string]string) ([]string, error) {
	q := f.QEMU
	appendLine, err := target.Expand(q.Append, v)
	if err != nil {
		return nil, fmt.Errorf("qemu.append: %w", err)
	}
	cpu := "max"
	if accel == "kvm" {
		cpu = "host"
	}
	argv := []string{
		q.Binary,
		"-machine", q.Machine, "-accel", accel, "-cpu", cpu, "-m", strconv.Itoa(q.MemoryMiB),
		"-kernel", program(f, q.Kernel), "-initrd", program(f, q.Initrd), "-append", appendLine,
		"-nodefaults", "-no-user-config", "-display", "none", "-serial", "stdio", "-no-reboot",
		"-device", "virtio-rng-pci",
	}
	for i, mac := range sandbox.GuestMACs {
		id := "n" + strconv.Itoa(i)
		argv = append(argv,
			"-netdev", fmt.Sprintf("tap,id=%s,fd=%d", id, 3+i),
			"-device", fmt.Sprintf("virtio-net-pci,netdev=%s,mac=%s,romfile=", id, mac))
	}
	return argv, nil
}

func (in *qemuInstance) wait() {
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

func (in *qemuInstance) Claim() attach.Endpoint { return in.endpoint }
func (in *qemuInstance) Log() []byte            { return in.log.Bytes() }

func (in *qemuInstance) Exit() string {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.exit
}

func (in *qemuInstance) Frames() (net.Conn, error) {
	return nil, fmt.Errorf("%s: the relay's build link is ip: %w", in.f.Path, attach.ErrNoFrames)
}

func (in *qemuInstance) ReadBack(context.Context) (string, error) {
	return "", errors.New(in.f.Path + ": a relay has no read-back")
}

// Stop ends the VM, terminating qemu and killing it if it has not exited
// within StopGrace, and then removes the instance's taps, bridges, links and
// namespaces. A second Stop does nothing more and returns the first's
// result.
func (in *qemuInstance) Stop() error {
	in.stopOnce.Do(func() {
		if in.cmd != nil {
			stopProcess(in.cmd.Process, in.done, syscall.SIGTERM)
		}
		in.stopErr = in.sb.Close()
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
	once  sync.Once
	seen  chan struct{}

	mu   sync.Mutex
	line []byte
}

func newConsole(log *logBuffer, ready *regexp.Regexp) *console {
	return &console{log: log, ready: ready, seen: make(chan struct{})}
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
		return fmt.Errorf("the VM exited before a line of its serial console matched qemu.ready %q", pattern)
	case <-ctx.Done():
		return fmt.Errorf("no line of the VM's serial console matched qemu.ready %q within %s", pattern, limit)
	}
}
