package cases

import (
	"bytes"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance"
	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/inprocess"
	"github.com/buildwarden/buildwarden-specs/conformance/relay"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
	relayclaim "github.com/buildwarden/buildwarden-specs/relay-claim"
)

// statingPreClaim is an in-process attachment that states the opposite of
// what its vm-mode relay's build interface holds before the claim.
type statingPreClaim struct{ attach.Attachment }

func (s statingPreClaim) Declared() target.Declared {
	d := s.Attachment.Declared()
	d.NoPreClaimAddress = !d.NoPreClaimAddress
	return d
}

// TestPreClaimAddressBranches runs the case of CLAIM-38 against each vm-mode
// relay: each of its two branches passes against the relay that does what
// its target states, and fails against the one that does the other.
func TestPreClaimAddressBranches(t *testing.T) {
	t.Parallel()
	vm := func() attach.Attachment {
		a, err := inprocess.Relay(relay.ModeVM)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	for _, tc := range []struct {
		name string
		a    func() attach.Attachment
		want runner.Result
	}{
		{"an address, stated", vm, runner.Pass},
		{"no address, stated", inprocess.VMWithoutPreClaimAddress, runner.Pass},
		// It accepts the claim the case expects it to refuse.
		{"an address, none stated", func() attach.Attachment { return statingPreClaim{vm()} }, runner.Fail},
		// It refuses the claim the case expects it to accept.
		{"no address, one stated", func() attach.Attachment { return statingPreClaim{inprocess.VMWithoutPreClaimAddress()} }, runner.Fail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l, err := relayclaim.Spec.Load()
			if err != nil {
				t.Fatal(err)
			}
			h, err := conformance.Version()
			if err != nil {
				t.Fatal(err)
			}
			r := runner.Runner{Spec: relayclaim.Spec.Directory, Version: l.Version, Harness: h}
			rep := r.Run(t.Context(), tc.name, tc.a(), []runner.Case{vmNoLink})
			var b bytes.Buffer
			_ = rep.Write(&b)
			if len(rep.Cases) != 1 || rep.Cases[0].Result != tc.want {
				t.Errorf("the case against a relay with %s is not %s:\n%s", tc.name, tc.want, b.String())
			}
		})
	}
}
