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

// stating is an in-process attachment that states the segment segment in
// place of the one its relay was started with: a stand-in whose relay
// holds the other behaviour from the one its target states.
type stating struct {
	attach.Attachment
	segment *target.BuildLink
}

func (s stating) Declared() target.Declared {
	d := s.Attachment.Declared()
	d.Segment = s.segment
	return d
}

// TestSegmentCases holds the host-mode cases of CLAIM-39 to failing against
// a relay that does not do what its target states: a case that passed it
// would check nothing.
func TestSegmentCases(t *testing.T) {
	t.Parallel()
	host := func() attach.Attachment {
		a, err := inprocess.Relay(relay.ModeHost)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	other := &target.BuildLink{Prefix: "10.103.0.0/30", Relay: "10.103.0.1", Guest: "10.103.0.2"}
	for _, tc := range []struct {
		name string
		c    runner.Case
		a    func() attach.Attachment
	}{
		// Started without a segment, it refuses the claim the case expects
		// it to build on the segment stated.
		{"no segment, one stated", hostNoLink, func() attach.Attachment {
			return stating{inprocess.HostWithoutSegment(), &inprocess.Segment}
		}},
		// Started with inprocess.Segment, it leases from there, not from
		// the segment stated.
		{"another segment stated", hostNoLink, func() attach.Attachment { return stating{host(), other} }},
		// Started with a segment, it accepts the claim the case expects it
		// to refuse.
		{"a segment, none stated", hostNoSegment, func() attach.Attachment { return stating{host(), nil} }},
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
			rep := r.Run(t.Context(), tc.name, tc.a(), []runner.Case{tc.c})
			var b bytes.Buffer
			_ = rep.Write(&b)
			if len(rep.Cases) != 1 || rep.Cases[0].Result != runner.Fail {
				t.Errorf("the case %s did not fail against a relay %s:\n%s", tc.c.Name, tc.name, b.String())
			} else if testing.Verbose() {
				t.Logf("as it should, the case failed:\n%s", b.String())
			}
		})
	}
}
