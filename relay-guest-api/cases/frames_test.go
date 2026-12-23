package cases_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance/target"
	"github.com/buildwarden/buildwarden-specs/relay-guest-api/cases"
)

// TestKernelInterface holds what a target that declares kernel_interface
// leaves out: the cases of the four requirements on a relay that reads its
// frame link itself, with the reason in the report, and no other case. A
// target that does not declare it runs all four.
func TestKernelInterface(t *testing.T) {
	t.Parallel()
	frames := target.Declared{
		Role: "relay", Launcher: "qemu", Mode: "vm", Link: "frames",
		BuildLink:        &target.BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"},
		NoResolverConfig: true, ClaimToken: true, NoPreClaimAddress: true, FreshInstances: true,
	}
	kernel := frames
	kernel.KernelInterface = true
	var left []string
	for _, c := range cases.Cases {
		if c.Applies == nil {
			continue
		}
		without, with := c.Applies(frames), c.Applies(kernel)
		if without == with {
			continue
		}
		if without != "" || !strings.Contains(with, "relay.kernel_interface") {
			t.Errorf("%s: %q without the key, and %q with it", c.Name, without, with)
		}
		left = append(left, c.Cites...)
	}
	slices.Sort(left)
	if want := []string{"GUEST-4", "GUEST-5", "GUEST-6", "GUEST-7"}; !slices.Equal(left, want) {
		t.Errorf("kernel_interface leaves out the cases of %v, and not of %v", left, want)
	}
}
