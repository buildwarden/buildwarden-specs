package launch

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/sandbox"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// newQEMURelay is the qemu launcher: each VM (vmRelay) is a process of the
// qemu program the file names.
func newQEMURelay(f target.File) (attach.Attachment, error) {
	q := f.QEMU
	return newVMRelay(f, vmm{
		table: "qemu", programKey: "binary",
		program: q.Binary, kernel: q.Kernel, initrd: q.Initrd, ready: q.Ready,
		argv: func(f target.File, _ string, log io.Writer, v map[string]string) ([]string, error) {
			accel, why := hostAccel()
			_, _ = fmt.Fprintf(log, "qemu launcher: accelerator %s (%s)\n", accel, why)
			return qemuArgv(f, hostOS, accel, v)
		},
	})
}

// hostAccel is the accelerator a VM is booted with, and why: on Linux KVM
// when /dev/kvm opens, and TCG, qemu's emulation, otherwise; on darwin HVF,
// with no fallback, so qemu's own error says why it cannot be used.
func hostAccel() (accel, why string) {
	if hostOS == "darwin" {
		return "hvf", "this host is darwin"
	}
	if openKVM() != nil {
		return "tcg", "/dev/kvm does not open on this host"
	}
	return "kvm", "/dev/kvm opens"
}

// openKVM is nil when /dev/kvm opens for reading and writing, as a VM's
// program opens it, and otherwise why it does not. The tests replace it.
var openKVM = func() error {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return f.Close()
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
// than Linux may not have. The CPU is the host's under KVM and HVF and
// qemu's most capable model under TCG, each of which runs the guest's
// architecture's kernel.
func qemuArgv(f target.File, goos, accel string, v map[string]string) ([]string, error) {
	q := f.QEMU
	appendLine, err := target.Expand(q.Append, v)
	if err != nil {
		return nil, fmt.Errorf("qemu.append: %w", err)
	}
	cpu := "max"
	if accel != "tcg" {
		cpu = "host"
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
		"-device", "virtio-rng-pci,disable-legacy=on",
	)
	for i, mac := range sandbox.GuestMACs {
		id := "n" + strconv.Itoa(i)
		netdev := fmt.Sprintf("tap,id=%s,fd=%d", id, 3+i)
		if goos == "darwin" || (i == 0 && f.Relay.Link == "frames") {
			netdev = fmt.Sprintf("dgram,id=%s,local.type=fd,local.str=%d", id, 3+i)
		}
		argv = append(argv,
			"-netdev", netdev,
			"-device", fmt.Sprintf("virtio-net-pci,netdev=%s,mac=%s,romfile=,disable-legacy=on", id, mac))
	}
	return argv, nil
}
