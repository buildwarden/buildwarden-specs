package cases

import (
	"slices"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// TestKernelInterface holds that kernel_interface makes a target on a frame
// link a relay on a kernel interface, as the document has it: the cases of
// the four requirements on a relay that reads its frame link itself leave,
// with the reason in the report, GUEST-2's comes, DNS is asked over TCP too,
// and no other case changes. A target that does not declare the key, on
// either link, keeps the cases of its link.
func TestKernelInterface(t *testing.T) {
	t.Parallel()
	frames := target.Declared{
		Role: "relay", Launcher: "qemu", Mode: "vm", Link: "frames",
		BuildLink:        &target.BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"},
		NoResolverConfig: true, ClaimToken: true, NoPreClaimAddress: true, FreshInstances: true,
	}
	kernel, ip := frames, frames
	kernel.KernelInterface = true
	ip.Link = "ip"

	const (
		readByKernel = "the relay serves an interface of its own kernel, which reads the frame link's frames in its place (relay.kernel_interface)"
		noInterface  = "the relay reads its frame link itself, and serves no kernel interface"
	)
	var left, came []string
	for _, c := range Cases {
		if c.Applies == nil {
			continue
		}
		switch without, with := c.Applies(frames), c.Applies(kernel); {
		case without == with:
		case without == "" && with == readByKernel:
			left = append(left, c.Cites...)
		case without == noInterface && with == "":
			came = append(came, c.Cites...)
			if reason := c.Applies(ip); reason != "" {
				t.Errorf("%s: applies with the key, and not on an ip link: %s", c.Name, reason)
			}
		default:
			t.Errorf("%s: %q without the key, and %q with it", c.Name, without, with)
		}
	}
	slices.Sort(left)
	if want := []string{"GUEST-4", "GUEST-5", "GUEST-6", "GUEST-7"}; !slices.Equal(left, want) {
		t.Errorf("kernel_interface leaves out the cases of %v, and not of %v", left, want)
	}
	if want := []string{"GUEST-2"}; !slices.Equal(came, want) {
		t.Errorf("kernel_interface brings the cases of %v, and not of %v", came, want)
	}

	for _, tt := range []struct {
		name string
		d    target.Declared
		want []string
	}{
		{"a frame link", frames, []string{"udp"}},
		{"a frame link with kernel_interface", kernel, []string{"udp", "tcp"}},
		{"an ip link", ip, []string{"udp", "tcp"}},
	} {
		if got := transports(tt.d); !slices.Equal(got, tt.want) {
			t.Errorf("on %s the DNS cases ask over %v, want %v", tt.name, got, tt.want)
		}
	}
}
