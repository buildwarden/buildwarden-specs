package launch

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/sandbox"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// newFirecrackerRelay is the firecracker launcher: each VM (vmRelay) is a
// process of the firecracker program the file names, in the Linux sandbox
// as a qemu VM is, on KVM with no emulation in its place. firecracker opens
// each NIC as a tap by its name and takes no descriptor, so the sandbox makes
// the guest's taps persistent and holds none of them (sandbox.GuestTaps). A
// host that cannot run it is refused before anything is made.
func newFirecrackerRelay(f target.File) (attach.Attachment, error) {
	if hostOS != "linux" || hostArch != "amd64" {
		return nil, fmt.Errorf("%s: the firecracker launcher runs on linux on amd64 only, and this host is %s on %s", f.Path, hostOS, hostArch)
	}
	if err := openKVM(); err != nil {
		return nil, fmt.Errorf("%s: the firecracker launcher needs /dev/kvm: %w", f.Path, err)
	}
	return newVMRelay(f, firecrackerVMM(f))
}

// firecrackerVMM is the firecracker program as vmRelay runs it.
func firecrackerVMM(f target.File) vmm {
	c := f.Firecracker
	return vmm{
		table: "firecracker", programKey: "binary",
		program: c.Binary, kernel: c.Kernel, initrd: c.Initrd, ready: c.Ready,
		argv: func(f target.File, dir string, _ io.Writer, v map[string]string) ([]string, error) {
			return firecrackerArgv(f, dir, v)
		},
	}
}

// firecrackerConfig is the name, in the instance's directory, of the
// configuration file firecracker boots the VM from.
const firecrackerConfig = "firecracker.json"

// firecrackerArgv writes the configuration of the file's VM, with the
// kernel command line's placeholders at v, to the file firecrackerConfig in
// dir, readable by its owner alone, and returns the command line that boots
// it. The claim token is then in that file and not among the arguments,
// which any user of the host can read. firecracker's API is off, and its own
// log goes to its standard error: by default it is written to standard
// output, among the guest's console lines, where it could break the line
// that ready waits for.
func firecrackerArgv(f target.File, dir string, v map[string]string) ([]string, error) {
	b, err := firecrackerConfigJSON(f, v)
	if err != nil {
		return nil, err
	}
	file := filepath.Join(dir, firecrackerConfig)
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return nil, fmt.Errorf("the VM's configuration: %w", err)
	}
	return []string{
		f.Firecracker.Binary,
		"--no-api", "--config-file", file,
		"--log-path", "/dev/stderr", "--level", "Warning",
	}, nil
}

// firecrackerConfigJSON is the VM's configuration, in the form of
// firecracker's --config-file: the image's kernel and initramfs booted
// directly with the expanded kernel command line; one CPU and the target's
// memory; an entropy device (relay-release-forms FORM-33); and one NIC per
// link, each the tap of sandbox.GuestTaps by name with the MAC address of
// sandbox.GuestMACs, the build link's first, which is the order the guest's
// kernel finds them in. Nothing else: no drive (the key is required), no
// VM socket, no MMDS, no balloon.
func firecrackerConfigJSON(f target.File, v map[string]string) ([]byte, error) {
	c := f.Firecracker
	bootArgs, err := target.Expand(c.Append, v)
	if err != nil {
		return nil, fmt.Errorf("firecracker.append: %w", err)
	}
	type nic struct {
		ID  string `json:"iface_id"`
		Tap string `json:"host_dev_name"`
		MAC string `json:"guest_mac"`
	}
	config := struct {
		BootSource struct {
			Kernel   string `json:"kernel_image_path"`
			Initrd   string `json:"initrd_path"`
			BootArgs string `json:"boot_args"`
		} `json:"boot-source"`
		Machine struct {
			VCPUs     int `json:"vcpu_count"`
			MemoryMiB int `json:"mem_size_mib"`
		} `json:"machine-config"`
		NICs    []nic      `json:"network-interfaces"`
		Entropy struct{}   `json:"entropy"`
		Drives  []struct{} `json:"drives"`
	}{}
	config.BootSource.Kernel = program(f, c.Kernel)
	config.BootSource.Initrd = program(f, c.Initrd)
	config.BootSource.BootArgs = bootArgs
	config.Machine.VCPUs = 1
	config.Machine.MemoryMiB = c.MemoryMiB
	config.Drives = []struct{}{}
	for i, mac := range sandbox.GuestMACs {
		config.NICs = append(config.NICs, nic{ID: []string{"build", "upstream"}[i], Tap: sandbox.GuestTaps[i], MAC: mac})
	}
	return json.MarshalIndent(config, "", "  ")
}
