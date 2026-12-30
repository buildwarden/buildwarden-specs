// Package inprocess is the harness's in-process attachment: a Go API that a
// module's tests hand to the runner in place of a target file, so that every
// suite runs, under plain go test, against the harness's own model of the
// role it tests (the relay cases against package relay's relay in each of
// its three modes, the collector cases against package collector's collector
// in each form, the release cases against the harness's fixture release,
// package fixture's, the registry cases against its fixture registry, and the
// client cases against its model client, and the executor cases against its
// model executor, in docker's containers). It is not a launcher: the target-file format has no
// name for it, and no command can select it.
//
// It gives the model, from memory, each thing a launcher gives a real relay
// from the kernel: a fresh instance for each start; a claim endpoint; the
// build link, a frame pipe in host mode ("frames") and the relay's listeners
// at its own address on an in-memory network in vm and container mode
// ("ip"); the upstream, an in-memory network on which a case starts the
// harness's resolvers and origins (package upstream); the resolver
// configuration that stands for /etc/resolv.conf, and the build interface's
// addresses and routes, as start parameters; and the mode. For a collector it
// gives the harness's collector with the harness's claimant in front of it,
// as a "claims" target has, which claims the relay a case starts at the
// attachment's claim side.
//
// Each attachment has three in-memory segments of its own, so that a party on
// one reaches no other: the claim side, the upstream, and the build link of
// vm and container mode. Their addresses are fixed, and exported below.
//
// A specification module's go test hands its suite to Suite, which runs it
// against each of Configurations. No case is known that no in-process
// configuration can carry: each case runs at least once, where it applies,
// against one of them, and Suite fails a case that does not.
package inprocess

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/launch"
	"github.com/buildwarden/buildwarden-specs/conformance/memnet"
	registryfixture "github.com/buildwarden/buildwarden-specs/conformance/registry/fixture"
	"github.com/buildwarden/buildwarden-specs/conformance/relay"
	"github.com/buildwarden/buildwarden-specs/conformance/release/fixture"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// The address plan of an in-process attachment.
var (
	// ClaimRelay is where a relay's claim endpoint listens, on a port the
	// segment chooses, and where the harness's relay waits for a collector
	// that claims; ClaimHarness is where the harness's claimant dials from.
	ClaimRelay   = netip.MustParseAddr("198.18.0.1")
	ClaimHarness = netip.MustParseAddr("198.18.0.2")
	// UpstreamRelay is the relay's own address on the upstream, and
	// UpstreamHarness the harness's there: the address the attachment's
	// upstream side gives the roles, and the nameserver of the resolver
	// configuration.
	UpstreamRelay   = netip.MustParseAddr("198.51.100.1")
	UpstreamHarness = netip.MustParseAddr("203.0.113.10")
	// BuildLink is what a host-mode and a vm-mode attachment declare the
	// harness sends as a claim's build_link.
	BuildLink = target.BuildLink{Prefix: "10.100.0.0/30", Relay: "10.100.0.1", Guest: "10.100.0.2"}
	// Segment is the segment a host-mode relay of Relay is started with,
	// and which its attachment states, for a claim without a build_link
	// (relay-claim CLAIM-39). It is neither BuildLink nor the Go relay's
	// default -subnet, and its addresses are in an order no default has,
	// so that a case sees which segment the relay built its link on.
	Segment = target.BuildLink{Prefix: "10.102.0.0/30", Relay: "10.102.0.2", Guest: "10.102.0.1"}
	// VMInterface is the address on a vm-mode relay's build interface
	// before a claim gives it one (CLAIM-38), and VMOtherAddresses and
	// VMOtherRoutes those of its other interface, the upstream's, which a
	// build_link may not use (CLAIM-36).
	VMInterface      = netip.MustParsePrefix("10.0.2.15/24")
	VMOtherAddresses = []netip.Prefix{netip.PrefixFrom(UpstreamRelay, 24)}
	VMOtherRoutes    = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("172.31.0.0/16"), netip.MustParsePrefix("0.0.0.0/0")}
	// ContainerRelay is the address a container-mode relay is given on its
	// build link, and ContainerGuest the build environment's there.
	ContainerRelay = netip.MustParsePrefix("10.88.0.2/16")
	ContainerGuest = netip.MustParseAddr("10.88.0.3")
	// ResolvConf is the nameservers of the resolver configuration a relay
	// is started with, in order: 127.0.0.1, which a relay leaves out
	// (CLAIM-32), then the harness's upstream address.
	ResolvConf = []netip.Addr{netip.MustParseAddr("127.0.0.1"), UpstreamHarness}
)

// Modes are the relay's three modes, each an in-process configuration.
var Modes = []string{relay.ModeHost, relay.ModeVM, relay.ModeContainer}

// NoSegment is the name of the in-process configuration of a host-mode
// relay started without a segment (HostWithoutSegment).
const NoSegment = "host-without-segment"

// NoResolverConfig is the name of the in-process configuration of a
// container-mode relay that reads no resolver configuration
// (ContainerWithoutResolverConfig).
const NoResolverConfig = "container-without-resolver-config"

// NoPreClaimAddress is the name of the in-process configuration of a vm-mode
// relay whose build interface holds no address before the claim
// (VMWithoutPreClaimAddress).
const NoPreClaimAddress = "vm-without-pre-claim-address"

// Relay is an attachment of the harness's relay in mode. In host mode the
// relay is started with Segment, which the attachment states.
func Relay(mode string) (attach.Attachment, error) {
	a := &relayAttachment{mode: mode, claim: memnet.New(), up: memnet.New(), build: memnet.New()}
	switch mode {
	case relay.ModeHost:
		a.d = a.declared("frames")
		a.d.BuildLink = &BuildLink
		a.d.Segment = &Segment
	case relay.ModeVM:
		a.d = a.declared("ip")
		a.d.BuildLink = &BuildLink
	case relay.ModeContainer:
		a.d = a.declared("ip")
		a.d.AddressByLauncher = true
		a.d.Address = ContainerRelay.Addr().String()
	default:
		return nil, fmt.Errorf("inprocess: mode %q is none of %v", mode, Modes)
	}
	return a, nil
}

// HostWithoutSegment is an attachment of the harness's relay in host mode
// started without a segment, as a binary of relay-release-forms is, which
// states none: it refuses a claim without a build_link (relay-claim
// CLAIM-39).
func HostWithoutSegment() attach.Attachment {
	a := &relayAttachment{mode: relay.ModeHost, claim: memnet.New(), up: memnet.New(), build: memnet.New()}
	a.d = a.declared("frames")
	a.d.BuildLink = &BuildLink
	return a
}

// ContainerWithoutResolverConfig is an attachment of the harness's relay in
// container mode that reads no resolver configuration, as a relay that reads
// no file does, and declares so: it refuses a claim without upstream_dns
// (relay-claim CLAIM-32).
func ContainerWithoutResolverConfig() attach.Attachment {
	a := &relayAttachment{mode: relay.ModeContainer, claim: memnet.New(), up: memnet.New(), build: memnet.New(), noResolvConf: true}
	a.d = a.declared("ip")
	a.d.AddressByLauncher = true
	a.d.Address = ContainerRelay.Addr().String()
	a.d.ResolverConfig, a.d.NoResolverConfig = false, true
	return a
}

// VMWithoutPreClaimAddress is an attachment of the harness's relay in vm
// mode whose build interface holds no address before the claim, as a VM's
// init that brings it up unaddressed gives it, and which declares so: it
// refuses a claim without a build_link (relay-claim CLAIM-38).
func VMWithoutPreClaimAddress() attach.Attachment {
	a := &relayAttachment{mode: relay.ModeVM, claim: memnet.New(), up: memnet.New(), build: memnet.New(), noPreClaim: true}
	a.d = a.declared("ip")
	a.d.BuildLink = &BuildLink
	a.d.NoPreClaimAddress = true
	return a
}

type relayAttachment struct {
	mode string
	// noResolvConf starts the relay with no resolver configuration.
	noResolvConf bool
	// noPreClaim starts a vm-mode relay with no address on its build
	// interface.
	noPreClaim bool
	d          target.Declared
	claim      *memnet.Net
	up         *memnet.Net
	build      *memnet.Net
}

func (a *relayAttachment) declared(link string) target.Declared {
	return target.Declared{
		Role: "relay", Mode: a.mode, Link: link,
		ResolverConfig: true, ClaimToken: true, NoClaimToken: true, FreshInstances: true,
	}
}

func (a *relayAttachment) Declared() target.Declared { return a.d }

// Network is the claimant's address on the claim side, the build
// environment's on the build link of vm and container mode, and the
// harness's on the upstream.
func (a *relayAttachment) Network(s attach.Side) (attach.Network, error) {
	switch s {
	case attach.Claim:
		return a.claim.Host(ClaimHarness), nil
	case attach.Upstream:
		return a.up.Host(UpstreamHarness), nil
	case attach.Build:
		switch a.mode {
		case relay.ModeVM:
			return a.build.Host(netip.MustParseAddr(BuildLink.Guest)), nil
		case relay.ModeContainer:
			return a.build.Host(ContainerGuest), nil
		}
		return nil, fmt.Errorf("a host-mode relay's build link is a frame link, which each instance gives: %w", attach.ErrNoSide)
	}
	return nil, fmt.Errorf("a relay has no %s side: %w", s, attach.ErrNoSide)
}

func (a *relayAttachment) Close() error { return nil }

// Start starts a fresh relay: with a claim token of its own unless p asks
// for none, and in host mode with a fresh frame pipe.
func (a *relayAttachment) Start(ctx context.Context, p attach.Params) (attach.Instance, error) {
	in := &relayInstance{}
	gc := relay.GuestConfig{Mode: a.mode}
	own := []netip.Addr{UpstreamRelay}
	switch a.mode {
	case relay.ModeHost:
		in.harness, in.relayEnd = memnet.Frames()
		gc.Frames = in.relayEnd
		if s := a.d.Segment; s != nil {
			gc.Segment = &relay.BuildLink{
				Prefix: netip.MustParsePrefix(s.Prefix), Relay: netip.MustParseAddr(s.Relay), Guest: netip.MustParseAddr(s.Guest),
			}
		}
	case relay.ModeVM:
		gc.Net = a.build.Host(VMInterface.Addr())
		gc.OtherAddresses, gc.OtherRoutes = VMOtherAddresses, VMOtherRoutes
		if !a.noPreClaim {
			gc.Interface = []netip.Prefix{VMInterface}
			own = append(own, VMInterface.Addr())
		}
	case relay.ModeContainer:
		gc.Net = a.build.Host(ContainerRelay.Addr())
		gc.Interface = []netip.Prefix{ContainerRelay}
		own = append(own, ContainerRelay.Addr())
	}
	guest, err := relay.NewGuest(gc)
	if err != nil {
		in.closeFrames()
		return nil, err
	}
	var token string
	if !p.NoClaimToken {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		token = hex.EncodeToString(b)
	}
	conf := ResolvConf
	if a.noResolvConf {
		conf = nil
	}
	r, err := relay.Start(ctx, relay.Config{
		Net: a.claim.Host(ClaimRelay), Token: token,
		Upstream: a.up.Host(UpstreamRelay), ResolvConf: conf, Own: own,
		Build: guest,
	})
	if err != nil {
		in.closeFrames()
		return nil, err
	}
	in.Relay = r
	return in, nil
}

// relayInstance is one started relay, with the harness's end of its frame
// link in host mode.
type relayInstance struct {
	*relay.Relay
	harness, relayEnd net.Conn
	once              sync.Once
}

// Frames is the harness's end of the frame pipe in host mode.
func (in *relayInstance) Frames() (net.Conn, error) {
	if in.harness == nil {
		return nil, fmt.Errorf("the relay's build link is ip: %w", attach.ErrNoFrames)
	}
	return in.harness, nil
}

// Stop ends the relay and closes both ends of its frame pipe.
func (in *relayInstance) Stop() error {
	err := in.Relay.Stop()
	in.closeFrames()
	return err
}

func (in *relayInstance) closeFrames() {
	in.once.Do(func() {
		for _, c := range []net.Conn{in.harness, in.relayEnd} {
			if c != nil {
				_ = c.Close()
			}
		}
	})
}

// Configuration is one in-process configuration of a role: a name for it,
// and a fresh attachment of it.
type Configuration struct {
	Name string
	New  func() (attach.Attachment, error)
}

// Configurations are the in-process configurations of role, in a fixed
// order: for "relay" the three modes, host mode started with Segment,
// then host mode without a segment (NoSegment), then container mode with no
// resolver configuration (NoResolverConfig), then vm mode with no address on
// its build interface (NoPreClaimAddress); for "collector" the eight
// forms; for "release" the conforming fixture release; for "registry" the
// conforming fixture registry in each form of base (RegistryForms); and for
// "client" the model client (Clients); and for "executor" the model executor,
// which needs docker (NeedsGuests). A module's go
// test runs its suite against each, so that each case runs at least once
// where it applies.
func Configurations(role string) []Configuration {
	var out []Configuration
	switch role {
	case "relay":
		for _, m := range Modes {
			out = append(out, Configuration{Name: m, New: func() (attach.Attachment, error) { return Relay(m) }})
		}
		out = append(out, Configuration{Name: NoSegment, New: func() (attach.Attachment, error) { return HostWithoutSegment(), nil }})
		out = append(out, Configuration{Name: NoResolverConfig, New: func() (attach.Attachment, error) { return ContainerWithoutResolverConfig(), nil }})
		out = append(out, Configuration{Name: NoPreClaimAddress, New: func() (attach.Attachment, error) { return VMWithoutPreClaimAddress(), nil }})
	case "collector":
		forms := Forms()
		names := make([]string, 0, len(forms))
		for n := range forms {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			f := forms[n]
			out = append(out, Configuration{Name: n, New: func() (attach.Attachment, error) { return Collector(f), nil }})
		}
	case "release":
		out = append(out, Configuration{Name: "conforming", New: func() (attach.Attachment, error) { return Release(fixture.None) }})
	case "registry":
		for _, form := range RegistryForms {
			out = append(out, Configuration{Name: form, New: func() (attach.Attachment, error) { return Registry(form, registryfixture.None) }})
		}
	case "client":
		for _, c := range Clients {
			out = append(out, Configuration{Name: c.Name, New: func() (attach.Attachment, error) { return Client(c.Config) }})
		}
	case "executor":
		out = append(out, Configuration{Name: "model", New: func() (attach.Attachment, error) { return Executor("") }})
	}
	return out
}

// Release is an attachment of the fixture release with fault f, written to
// a directory of its own that closing the attachment removes. Its binary is
// built for this host and started as a process of it, its claim endpoint
// on loopback, as the command starts a release's.
func Release(f fixture.Fault) (attach.Release, error) {
	dir, err := os.MkdirTemp("", "bw-conformance-fixture-release-")
	if err != nil {
		return nil, err
	}
	if err := fixture.Write(context.Background(), dir, f); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("the fixture release %q: %w", f, err)
	}
	name := "fixture release"
	if f != fixture.None {
		name += " (" + string(f) + ")"
	}
	r, err := launch.NewRelease(name, dir, dir, false)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return &ownedRelease{Release: r, dir: dir}, nil
}

// ownedRelease is a release attachment that removes its directory when it
// is closed.
type ownedRelease struct {
	attach.Release
	dir string
}

func (r *ownedRelease) Close() error { return errors.Join(r.Release.Close(), os.RemoveAll(r.dir)) }
