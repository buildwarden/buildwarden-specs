package launch

import (
	"fmt"
	"io"
	"strconv"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/sandbox"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// newVZRelay is the vz launcher: each VM (vmRelay) is a process of the
// runner the file names, a program of its own because the process that makes
// a VM under Apple's Virtualization framework needs an entitlement, and Go
// could call the framework through cgo only. The runner's source is
// conformance/vzrun, of the same commit as this launcher: its command line
// is between the two alone.
func newVZRelay(f target.File) (attach.Attachment, error) {
	if hostOS != "darwin" {
		return nil, fmt.Errorf("%s: the vz launcher starts a relay's VM under Apple's Virtualization framework, on darwin only", f.Path)
	}
	z := f.VZ
	return newVMRelay(f, vmm{
		table: "vz", programKey: "runner",
		program: z.Runner, kernel: z.Kernel, initrd: z.Initrd, ready: z.Ready,
		argv: func(f target.File, _ string, _ io.Writer, v map[string]string) ([]string, error) {
			return vzArgv(f, v)
		},
	})
}

// vzArgv is the runner's command line that boots the file's image with the
// kernel command line's placeholders at v: one virtio NIC per link, each the
// inherited datagram socket 3 + its index, with GuestMACs. The rest of the
// VM, one CPU, an entropy device and the serial console on standard output,
// is the runner's own.
func vzArgv(f target.File, v map[string]string) ([]string, error) {
	z := f.VZ
	appendLine, err := target.Expand(z.Append, v)
	if err != nil {
		return nil, fmt.Errorf("vz.append: %w", err)
	}
	argv := []string{
		z.Runner,
		"--kernel", program(f, z.Kernel), "--initrd", program(f, z.Initrd),
		"--append", appendLine, "--memory-mib", strconv.Itoa(z.MemoryMiB),
	}
	for i, mac := range sandbox.GuestMACs {
		argv = append(argv, "--nic", fmt.Sprintf("fd:%d:%s", 3+i, mac))
	}
	return argv, nil
}
