package launch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/release"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// RefuseLimit is how long a binary started without a value of its launch
// interface has to exit before RunHost gives up on it and kills it. It is a
// constant of a harness release.
const RefuseLimit = 10 * time.Second

// hostLink is the build_link the harness's claim would name for a host-mode
// binary it starts in the sandbox: a segment outside every range the
// sandbox uses. The launch cases send no claim, so the relay never takes it.
var hostLink = &target.BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"}

// releaseAttachment is the attachment of a relay's release: the source a
// release target names, or a fixture release's directory. Its binary for
// this host is started in the Linux sandbox, an instance of it as an exec
// relay would be, when sandboxed; otherwise, as for the harness's own
// fixture releases under go test, as a process of this host with its claim
// endpoint on loopback. A binary started to be refused runs as a process of
// this host either way: it must exit before it serves anything (FORM-29).
// A VM of the release's files is booted as the qemu launcher boots a relay's
// VM image, when sandboxed only, on this host's architecture.
// A container of an image among its files is started as the oci launcher
// starts a relay's image, when sandboxed only (image.go).
type releaseAttachment struct {
	name      string
	src       *release.Source
	sandboxed bool
	tmp       string
	declared  target.Declared
}

// NewRelease makes the attachment of the release at source, an https URL or
// a path relative to dir, as a release target names it. When sandboxed its
// host-mode starts are in the Linux sandbox, and it can start its binary on
// Linux only; otherwise they are processes of this host on loopback, on any
// host but Windows, which has no frame socket to give.
func NewRelease(name, source, dir string, sandboxed bool) (attach.Release, error) {
	src, err := release.Open(source, dir)
	if err != nil {
		return nil, fmt.Errorf("%s: release.source: %w", name, err)
	}
	tmp, err := os.MkdirTemp("", "bw-conformance-release-")
	if err != nil {
		return nil, err
	}
	a := &releaseAttachment{name: name, src: src, sandboxed: sandboxed, tmp: tmp}
	a.declared = target.Declared{Role: "release", FreshInstances: true}
	if sandboxed {
		// The binary is started as the exec launcher starts a relay, and
		// the report names it so.
		a.declared.Launcher = "exec"
		a.declared.Launches = runtime.GOOS == "linux"
		_, known := machines[runtime.GOARCH]
		a.declared.Boots = a.declared.Launches && known
		// docker is looked for when an image is started, so that a host
		// without it fails the case that needs it, and says so.
		a.declared.Containers = a.declared.Launches
	} else {
		a.declared.Launches = runtime.GOOS != "windows"
	}
	// The release declares its platforms in its manifest. One the harness
	// cannot read declares none, and the case that reads it says why.
	ctx, cancel := context.WithTimeout(context.Background(), release.FetchLimit)
	defer cancel()
	a.declared.ManifestUnread = true
	if b, err := src.Manifest(ctx); err == nil {
		if m, err := release.Parse(b); err == nil {
			a.declared.ManifestUnread = false
			for _, bin := range m.Binaries {
				if bin.OS == runtime.GOOS && bin.Arch == runtime.GOARCH && bin.Runs("host") && release.CheckName(bin.File.Name) == nil {
					a.declared.HostBinary = bin.File.Name
					break
				}
			}
			for _, s := range m.Shapes {
				a.declared.Shapes = append(a.declared.Shapes, target.ReleaseShape{Name: s.Shape, OS: s.OS, Arch: s.Arch})
			}
		}
	}
	return a, nil
}

func (a *releaseAttachment) Declared() target.Declared { return a.declared }

func (a *releaseAttachment) Source() string { return a.src.Given }

func (a *releaseAttachment) Network(s attach.Side) (attach.Network, error) {
	return nil, fmt.Errorf("a release has no %s side of its own; StartHost gives a started binary's: %w", s, attach.ErrNoSide)
}

func (a *releaseAttachment) Start(context.Context, attach.Params) (attach.Instance, error) {
	return nil, errors.New(a.name + ": a release is not started as a whole; its cases start its binary through StartHost and RunHost")
}

func (a *releaseAttachment) Close() error { return os.RemoveAll(a.tmp) }

func (a *releaseAttachment) Manifest(ctx context.Context) ([]byte, error) {
	return a.src.Manifest(ctx)
}

func (a *releaseAttachment) Open(ctx context.Context, name string) (io.ReadCloser, error) {
	return a.src.Open(ctx, name)
}

// local is the release's file name copied to a directory of its own, as an
// executable this host can start.
func (a *releaseAttachment) local(ctx context.Context, name string) (string, error) {
	dir, err := os.MkdirTemp(a.tmp, "bin-")
	if err != nil {
		return "", err
	}
	return a.src.Local(ctx, name, dir)
}

func (a *releaseAttachment) StartHost(ctx context.Context, name string) (attach.Instance, attach.Network, error) {
	if !a.declared.Launches {
		return nil, nil, fmt.Errorf("%s: this harness starts a release's binary %s, and this host is %s", a.name, a.where(), runtime.GOOS)
	}
	bin, err := a.local(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	if a.sandboxed {
		return a.startSandboxed(ctx, bin)
	}
	return a.startLoopback(ctx, bin)
}

func (a *releaseAttachment) where() string {
	if a.sandboxed {
		return "in the Linux sandbox"
	}
	return "on a host with frame sockets"
}

// startSandboxed starts bin as the sandbox starts an exec relay in host
// mode, on a frames link that is its file descriptor 3.
func (a *releaseAttachment) startSandboxed(ctx context.Context, bin string) (attach.Instance, attach.Network, error) {
	f := target.File{
		Path: a.name, Role: "relay", OS: []string{"linux"}, Launcher: "exec",
		Exec: &target.Exec{
			Argv: target.Argv{{Words: []string{bin}}, {Words: []string{"--mode=host"}}, {Words: []string{"--claim-addr={claim}"}}, {Words: []string{"--fd=3"}}},
			Env:  map[string]string{"WARDEN_CLAIM_TOKEN": "{token}"},
		},
		Relay: &target.Relay{Mode: "host", Link: "frames", BuildLink: hostLink},
	}
	sa, err := newSandboxRelay(f)
	if err != nil {
		return nil, nil, err
	}
	in, err := sa.Start(ctx, attach.Params{})
	if err != nil {
		_ = sa.Close()
		return nil, nil, err
	}
	n, err := sa.Network(attach.Claim)
	if err != nil {
		_ = in.Stop()
		_ = sa.Close()
		return nil, nil, err
	}
	return &closing{Instance: in, close: sa.Close}, n, nil
}

// closing is an instance whose Stop also closes what started it.
type closing struct {
	attach.Instance
	close func() error
}

func (c *closing) Stop() error { return errors.Join(c.Instance.Stop(), c.close()) }

// startLoopback starts bin as a process of this host, its claim endpoint on
// a free port of loopback, and waits for the endpoint to accept a
// connection.
func (a *releaseAttachment) startLoopback(ctx context.Context, bin string) (attach.Instance, attach.Network, error) {
	claim, err := freePort()
	if err != nil {
		return nil, nil, err
	}
	token := newToken()
	p, err := a.run(bin, claim, token, "")
	if err != nil {
		return nil, nil, err
	}
	p.endpoint = attach.Endpoint{Address: claim, Token: token}
	if err := awaitClaim(ctx, p, claim); err != nil {
		_ = p.Stop()
		return nil, nil, fmt.Errorf("%s: %w\nits output:\n%s", a.name, err, p.Log())
	}
	return p, attach.Host(netip.MustParseAddr("127.0.0.1")), nil
}

func (a *releaseAttachment) RunHost(ctx context.Context, name, omit string) (int, []byte, error) {
	if !a.declared.Launches {
		return 0, nil, fmt.Errorf("%s: this harness starts a release's binary %s, and this host is %s", a.name, a.where(), runtime.GOOS)
	}
	bin, err := a.local(ctx, name)
	if err != nil {
		return 0, nil, err
	}
	// A binary that does not refuse serves on a free port of loopback, so
	// that the case sees it running rather than failing to bind.
	claim, err := freePort()
	if err != nil {
		return 0, nil, err
	}
	p, err := a.run(bin, claim, newToken(), omit)
	if err != nil {
		return 0, nil, err
	}
	select {
	case <-p.done:
	case <-time.After(RefuseLimit):
		_ = p.Stop()
		return 0, p.Log(), fmt.Errorf("it did not exit within %s; it was killed", RefuseLimit)
	case <-ctx.Done():
		_ = p.Stop()
		return 0, p.Log(), ctx.Err()
	}
	_ = p.Stop()
	return p.cmd.ProcessState.ExitCode(), p.Log(), nil
}

// machine is how the qemu launcher boots a VM of one architecture.
type machine struct{ binary, machine, console, pkg string }

// machines are the machines a release's VM is booted on, by Go's name of the
// host's architecture, whose kernels alone it runs. pkg is Debian's package
// of the binary.
var machines = map[string]machine{
	"amd64": {"qemu-system-x86_64", "q35", "ttyS0", "qemu-system-x86"},
	"arm64": {"qemu-system-aarch64", "virt", "ttyAMA0", "qemu-system-arm"},
}

// vm is a VM of the release's files as the qemu launcher's relay, booted
// from copies in a directory of its own, whatever the source.
func (a *releaseAttachment) vm(ctx context.Context, vm attach.VM) (*vmRelay, error) {
	if !a.declared.Boots {
		return nil, fmt.Errorf("%s: this harness boots a release's VM in the Linux sandbox, on amd64 and arm64, and this host is %s/%s", a.name, runtime.GOOS, runtime.GOARCH)
	}
	m := machines[runtime.GOARCH]
	if _, err := exec.LookPath(m.binary); err != nil {
		return nil, fmt.Errorf("%s: booting a release's VM needs %s: install qemu (on Debian and Ubuntu, `sudo apt-get install %s`): %w", a.name, m.binary, m.pkg, err)
	}
	kernel, err := a.local(ctx, vm.Kernel)
	if err != nil {
		return nil, err
	}
	initrd, err := a.local(ctx, vm.Initrd)
	if err != nil {
		return nil, err
	}
	noAddress := false
	r, err := newQEMURelay(target.File{
		Path: a.name, Role: "relay", OS: []string{"linux"}, Launcher: "qemu",
		QEMU: &target.QEMU{
			Binary: m.binary, Machine: m.machine, Kernel: kernel, Initrd: initrd, MemoryMiB: vm.MemoryMiB,
			Append: strings.ReplaceAll(vm.Append, "{console}", m.console), Ready: vm.Ready,
		},
		Relay: &target.Relay{Mode: "vm", Link: "ip", BuildLink: &vm.BuildLink, PreClaimAddress: &noAddress},
	})
	if err != nil {
		return nil, err
	}
	return r.(*vmRelay), nil
}

func (a *releaseAttachment) StartVM(ctx context.Context, vm attach.VM) (attach.Instance, attach.Network, error) {
	r, err := a.vm(ctx, vm)
	if err != nil {
		return nil, nil, err
	}
	in, err := r.Start(ctx, attach.Params{})
	if err != nil {
		_ = r.Close()
		return nil, nil, err
	}
	return &closing{Instance: in, close: r.Close}, r.sb.Harness(), nil
}

func (a *releaseAttachment) RunVM(ctx context.Context, vm attach.VM) (attach.VMRun, error) {
	r, err := a.vm(ctx, vm)
	if err != nil {
		return attach.VMRun{}, err
	}
	run, err := r.runToPowerOff(ctx)
	return run, errors.Join(err, r.Close())
}

// run starts bin in host mode with claim and token, less the value omit
// names, with its own end of a fresh frame socket as its descriptor 3.
func (a *releaseAttachment) run(bin, claim, token, omit string) (*hostProcess, error) {
	relayEnd, harnessEnd, err := framePair()
	if err != nil {
		return nil, fmt.Errorf("%s: a frame socket for the binary: %w", a.name, err)
	}
	var args, env []string
	if omit != "mode" {
		args = append(args, "--mode=host")
	}
	if omit != "claim-addr" {
		args = append(args, "--claim-addr="+claim)
	}
	if omit != "fd" {
		args = append(args, "--fd=3")
	}
	if omit != "token" {
		env = append(env, "WARDEN_CLAIM_TOKEN="+token)
	}
	p := &hostProcess{harnessEnd: harnessEnd, done: make(chan struct{})}
	// A binary just copied may still be open for writing in a child that
	// another goroutine forked meanwhile, until that child execs: the start
	// is then refused as busy, and is tried again.
	for try := 0; ; try++ {
		p.cmd = exec.Command(bin, args...)
		p.cmd.Env = env
		p.cmd.ExtraFiles = []*os.File{relayEnd}
		p.cmd.Stdout, p.cmd.Stderr = &p.log, &p.log
		err = p.cmd.Start()
		if !errors.Is(err, syscall.ETXTBSY) || try == 20 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cmd := p.cmd
	_ = relayEnd.Close()
	if err != nil {
		_ = harnessEnd.Close()
		return nil, fmt.Errorf("%s: starting %s: %w", a.name, filepath.Base(bin), err)
	}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

// hostProcess is a release's binary started as a process of this host.
type hostProcess struct {
	cmd        *exec.Cmd
	harnessEnd *os.File
	endpoint   attach.Endpoint
	done       chan struct{}
	log        logBuffer
}

func (p *hostProcess) Claim() attach.Endpoint { return p.endpoint }
func (p *hostProcess) Log() []byte            { return p.log.Bytes() }

func (p *hostProcess) Exit() string {
	select {
	case <-p.done:
		return p.cmd.ProcessState.String()
	default:
		return ""
	}
}

// Frames is the harness's end of the binary's frame socket.
func (p *hostProcess) Frames() (net.Conn, error) { return net.FileConn(p.harnessEnd) }

func (p *hostProcess) ReadBack(context.Context) (string, error) {
	return "", errors.New("a relay has no read-back")
}

// Stop interrupts the process, and kills it if it has not exited within
// StopGrace. A stop after the first does nothing, as a sandbox instance's.
func (p *hostProcess) Stop() error {
	select {
	case <-p.done:
	default:
		if err := p.cmd.Process.Signal(os.Interrupt); err != nil {
			_ = p.cmd.Process.Kill()
		}
		select {
		case <-p.done:
		case <-time.After(StopGrace):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	}
	if err := p.harnessEnd.Close(); !errors.Is(err, os.ErrClosed) {
		return err
	}
	return nil
}

// freePort is an address of loopback whose port was free a moment ago.
func freePort() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	return addr, ln.Close()
}

func newToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
