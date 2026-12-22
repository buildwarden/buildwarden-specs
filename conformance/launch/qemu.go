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
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/sandbox"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// qemuRelay is the qemu launcher: each start boots a fresh VM of the relay's
// image, by the qemu program the file names, in the relay's network
// namespace of an instance of the Linux sandbox. The sandbox gives a tap for
// each of the relay's veth links, bridged to it, and the relay's end of a
// frames build link's socket pair, and qemu gives the guest these as its
// NICs, the build link's first: the guest's NICs sit on the same links an
// exec relay's interfaces do. On darwin, on a frames link alone, qemu is a
// process of the host and both NICs are socket pairs (hostGuests). The guest
// holds the relay's upstream address, which its kernel command line gives
// it, and serves its claim endpoint there, at sandbox.ClaimPort.
type qemuRelay struct {
	f     target.File
	sb    guests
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
	sb, err := newGuests(f)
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
		if a.f.Relay.Link == "frames" {
			return nil, fmt.Errorf("the relay's build link is a frame link, which each instance gives: %w", attach.ErrNoSide)
		}
		return a.sb.Build(), nil
	}
	return nil, fmt.Errorf("a relay target has no %s side: %w", s, attach.ErrNoSide)
}

func (a *qemuRelay) Close() error { return a.sb.Close() }

// Start boots a fresh VM on links of its own, with a claim
// token of its own when its kernel command line takes one, and returns once
// a line of its serial console matches qemu.ready and then its claim
// endpoint accepts a connection.
func (a *qemuRelay) Start(ctx context.Context, p attach.Params) (attach.Instance, error) {
	sb, err := a.sb.links()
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

// qemuInstance is one VM.
type qemuInstance struct {
	f        target.File
	sb       guestLinks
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
		"upstream_mask":   net.IP(net.CIDRMask(relay.Bits(), 32)).String(),
		"upstream_gw":     harness.Addr().String(),
		"build_mac":       sandbox.GuestMACs[0],
	}
	accel, why := hostAccel()
	argv, err := qemuArgv(in.f, hostOS, accel, v)
	if err != nil {
		return err
	}
	fmt.Fprintf(&in.log, "qemu launcher: accelerator %s (%s)\n", accel, why)
	in.cmd = exec.Command(program(in.f, argv[0]), argv[1:]...)
	in.cmd.Stdout, in.cmd.Stderr = in.console, &in.log
	// The NICs are the VM's file descriptors 3 and 4 (qemuArgv).
	in.cmd.ExtraFiles = in.sb.GuestNICs()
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

// hostAccel is the accelerator a VM is booted with, and why: on Linux KVM
// when /dev/kvm opens, and TCG, qemu's emulation, otherwise; on darwin HVF,
// with no fallback, so qemu's own error says why it cannot be used.
func hostAccel() (accel, why string) {
	if hostOS == "darwin" {
		return "hvf", "this host is darwin"
	}
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return "tcg", "/dev/kvm does not open on this host"
	}
	_ = f.Close()
	return "kvm", "/dev/kvm opens"
}

// emulatedCPU is the CPU that the qemu program binary emulates under TCG: its
// most capable model, without the SHA extensions on x86_64. There qemu (seen
// in 8.2.2) runs the SHA-256 instructions without the device-not-available
// fault that a kernel switching the vector registers lazily, as Hermit's
// does, waits for. A thread preempted in a digest then goes on with another
// thread's registers, and TLS fails at random. Other CPUs have no such flag.
func emulatedCPU(binary string) string {
	if strings.HasSuffix(filepath.Base(binary), "x86_64") {
		return "max,-sha-ni"
	}
	return "max"
}

// qemuArgv is the qemu command line that boots the file's image on a host of
// the system goos with the accelerator accel and the kernel command line's
// placeholders at v: the image's kernel and initramfs booted directly, with
// no default device, no display and no reboot; the serial console on
// standard output; an entropy device (relay-release-forms FORM-33); and one
// virtio NIC per link, each on the inherited file descriptor 3 + its index
// (a tap, or a datagram socket for a frames link and for every link on
// darwin), with GuestMACs and no option ROM: a kernel booted directly needs
// none, and qemu refuses a NIC whose ROM file is not installed (Debian's
// ipxe-qemu is only recommended on arm64). Each virtio device is a modern
// one alone: a transitional one, qemu's default on some machines, needs a
// driver for the interface that preceded virtio 1.0, which a kernel other
// than Linux may not have. The NICs sit in slots 1 and 3, so that no
// interrupt line is shared between them: q35's firmware gives slots 2 and 3
// one line, and 1 and 4 the other, and a kernel that takes a PCI line as
// edge-triggered, as Hermit's does, loses the interrupts of both for good
// when they overlap on it. Neither sits past slot 3, where Hermit's aarch64
// kernel finds a device of the virt machine no interrupt: it does not apply
// the mask of the devicetree's interrupt map, which lists the first four
// slots. The entropy device, in slot 2, shares the upstream NIC's line on
// q35 and interrupts only when it is asked. The CPU is the host's under KVM
// and HVF, and emulatedCPU's under TCG, each of which runs the guest's
// architecture's kernel.
func qemuArgv(f target.File, goos, accel string, v map[string]string) ([]string, error) {
	q := f.QEMU
	appendLine, err := target.Expand(q.Append, v)
	if err != nil {
		return nil, fmt.Errorf("qemu.append: %w", err)
	}
	cpu := "host"
	if accel == "tcg" {
		cpu = emulatedCPU(q.Binary)
	}
	initrd := []string{"-initrd", program(f, q.Initrd)}
	if q.InitrdAddr != nil {
		// A comma ends an option's value, unless it is doubled.
		file := strings.ReplaceAll(program(f, q.Initrd), ",", ",,")
		initrd = []string{"-device", fmt.Sprintf("guest-loader,addr=%#x,initrd=%s", *q.InitrdAddr, file)}
	}
	argv := []string{
		q.Binary,
		"-machine", q.Machine, "-accel", accel, "-cpu", cpu, "-m", strconv.Itoa(q.MemoryMiB),
		"-kernel", program(f, q.Kernel),
	}
	argv = append(argv, initrd...)
	argv = append(argv,
		"-append", appendLine,
		"-nodefaults", "-no-user-config", "-display", "none", "-serial", "stdio", "-no-reboot",
		"-device", "virtio-rng-pci,disable-legacy=on,addr=2",
	)
	for i, mac := range sandbox.GuestMACs {
		id := "n" + strconv.Itoa(i)
		netdev := fmt.Sprintf("tap,id=%s,fd=%d", id, 3+i)
		if goos == "darwin" || (i == 0 && f.Relay.Link == "frames") {
			netdev = fmt.Sprintf("dgram,id=%s,local.type=fd,local.str=%d", id, 3+i)
		}
		argv = append(argv,
			"-netdev", netdev,
			"-device", fmt.Sprintf("virtio-net-pci,netdev=%s,mac=%s,romfile=,disable-legacy=on,addr=%d", id, mac, 1+2*i))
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

// Frames is the harness's end of the instance's frame link.
func (in *qemuInstance) Frames() (net.Conn, error) {
	if c, ok := in.sb.Frames(); ok {
		return c, nil
	}
	return nil, fmt.Errorf("%s: the relay's build link is ip: %w", in.f.Path, attach.ErrNoFrames)
}

func (in *qemuInstance) ReadBack(context.Context) (string, error) {
	return "", errors.New(in.f.Path + ": a relay has no read-back")
}

// Stop ends the VM, terminating qemu and killing it if it has not exited
// within StopGrace, and then removes the instance's links and what the
// sandbox made for them. A second Stop does nothing more and returns the first's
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
