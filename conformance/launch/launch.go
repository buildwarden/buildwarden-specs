// Package launch makes an attachment of what a target file describes: it
// starts the component under test, or reaches it where it already runs, by
// the launcher the file names.
//
// This harness builds the exec launcher for a collector that claims, which
// runs as a process of this host; the exec and oci launchers for a relay,
// which start each instance in the Linux sandbox (package sandbox), an exec
// relay as a process and an oci relay as a container of the runtime the file
// names; the qemu launcher for a relay's VM image, which boots each instance
// as a VM in the sandbox's relay namespace; the firecracker launcher, which
// boots each instance of such an image there too, under firecracker, on
// Linux on amd64 under KVM alone; on darwin, which has no sandbox,
// the exec and qemu launchers for a relay on a frames link alone, and the vz
// launcher, darwin's own, which boots a VM image under Apple's
// Virtualization framework, each of which starts an instance as a process of
// this host (an exec relay's upstream addresses being aliases of loopback,
// and a VM's upstream NIC being on the harness's own network stack), any
// other relay a launcher starts being an error there; the external launcher for a relay; and, for a relay's release,
// which is files and not a running component, an attachment that reads its
// source, starts its binary for this host as a process of it and, in the
// sandbox, boots a VM of its files as the qemu launcher would. For a driver
// registry, which is files too, it makes an attachment that reads them, and
// for a client of registries one that runs the client's command as a process
// of this host, against registries it serves on loopback. For an
// executor it makes one that runs it in containers (package executor). A
// collector by
// oci and a collector that listens are not built yet: the format names them so that it
// does not assume a collector is started as a process or is its own
// claimant. A target that needs one of them is an error that says so, never
// a skip.
package launch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// Limits of the launchers. They are constants of a harness release, not
// settings.
const (
	// StopGrace is how long a stopped process has to exit after it is
	// interrupted before it is killed.
	StopGrace = 5 * time.Second
	// CommandLimit is how long a target's own command (an external relay's
	// request, a read-back) may run.
	CommandLimit = 60 * time.Second
	// LogLimit is how much of a component's output is kept for a failure:
	// the last LogLimit bytes.
	LogLimit = 1 << 20
)

// hostOS and hostArch are the operating system and the architecture the
// launchers start components on.
var (
	hostOS   = runtime.GOOS
	hostArch = runtime.GOARCH
)

// ErrNotBuilt is wrapped by the error for a target whose launcher or
// attachment this harness does not build yet.
var ErrNotBuilt = errors.New("not built by this harness yet")

// Attach makes the attachment of the target f describes.
func Attach(f target.File) (attach.Attachment, error) {
	switch {
	case f.Role == "release":
		return NewRelease(f.Path, f.Release.Source, filepath.Dir(f.Path), true)
	case f.Role == "registry":
		return NewRegistry(f.Path, f.Registry.Base, filepath.Dir(f.Path), nil)
	case f.Role == "client":
		return NewClient(f)
	case f.Role == "executor":
		return executorTarget(f)
	// Before darwin's: firecracker's own refusal says why it does not run
	// on this host.
	case f.Launcher == "firecracker":
		return newFirecrackerRelay(f)
	case f.Role == "relay" && f.Launcher != "external" && hostOS == "darwin":
		return onDarwin(f, interfaceAddrs, probeRedirect)
	case f.Launcher == "qemu":
		return newQEMURelay(f)
	case f.Launcher == "vz":
		return newVZRelay(f)
	case f.Role == "relay" && f.Launcher != "external":
		// Not returned as it is: a nil *sandboxRelay would be an attachment
		// that is not nil.
		a, err := newSandboxRelay(f)
		if err != nil {
			return nil, err
		}
		return a, nil
	case f.Launcher == "oci":
		return nil, fmt.Errorf("%s: the oci launcher for a collector is %w", f.Path, ErrNotBuilt)
	case f.Role == "collector" && f.Collector.Attachment == "listens":
		return nil, fmt.Errorf("%s: a collector that listens is named by the target-file format and %w", f.Path, ErrNotBuilt)
	case f.Role == "collector":
		return &execCollector{f: f}, nil
	default:
		up, err := netip.ParseAddr(f.External.Upstream)
		if err != nil {
			return nil, fmt.Errorf("%s: external.upstream: %w", f.Path, err)
		}
		return &externalRelay{f: f, upstream: up}, nil
	}
}

// program resolves a target's program: a path with a separator is relative
// to the target file's directory, and a bare name is looked up in PATH.
func program(f target.File, name string) string {
	name = filepath.FromSlash(name)
	if filepath.IsAbs(name) || !strings.ContainsRune(name, filepath.Separator) {
		return name
	}
	return filepath.Join(filepath.Dir(f.Path), name)
}

func values(p attach.Params) map[string]string {
	return map[string]string{
		"claim":   p.Claim,
		"token":   p.Token,
		"out":     p.Out,
		"context": p.Context,
		"script":  p.Script,
		"capture": p.Capture,
	}
}

// runCommand runs a target's own command to its end, within CommandLimit,
// and returns its standard output.
func runCommand(ctx context.Context, f target.File, key string, argv []string, log *logBuffer) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, CommandLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, program(f, argv[0]), argv[1:]...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = log
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s: %s did not end within %s", f.Path, key, CommandLimit)
		}
		return nil, fmt.Errorf("%s: %s %q: %w", f.Path, key, argv, err)
	}
	return stdout.Bytes(), nil
}

// logBuffer keeps the last LogLimit bytes written to it.
type logBuffer struct {
	mu      sync.Mutex
	b       []byte
	dropped bool
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b = append(l.b, p...)
	if over := len(l.b) - LogLimit; over > 0 {
		l.b = append(l.b[:0], l.b[over:]...)
		l.dropped = true
	}
	return len(p), nil
}

func (l *logBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dropped {
		return append([]byte("[earlier output dropped]\n"), l.b...)
	}
	return append([]byte(nil), l.b...)
}
