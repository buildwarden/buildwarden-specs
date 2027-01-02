package cases

import (
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/buildenv"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
	"github.com/buildwarden/buildwarden-specs/conformance/upstream"
)

// modeContainer is the relay mode, as a target declares it (RELAY-04 in
// buildwarden/buildwarden), that has no build link.
const modeContainer = "container"

// withBuildLink is the Applies of a case for a relay with a build link: one
// in vm mode or host mode, whose claim carries the build_link the target
// declares. It refuses the addresses of that link (GUEST-46) and serves on
// it alone (GUEST-57).
func withBuildLink(d target.Declared) string {
	switch {
	case d.Mode == modeContainer:
		return "a container-mode relay has no build link: what it may reach, and what reaches it from its other networks, is the driver's"
	case d.BuildLink == nil:
		return "the target declares no build_link for its claim"
	}
	return ""
}

// linkInPrivate is the Applies of a case that lists a network around the
// build link as an exception: withBuildLink's, for a link that such a network
// is allowed around (relay-claim, CLAIM-56).
func linkInPrivate(d target.Declared) string {
	if why := withBuildLink(d); why != "" {
		return why
	}
	if p, err := netip.ParsePrefix(d.BuildLink.Prefix); err != nil || !p.Addr().IsPrivate() || p.Bits() < 17 {
		return "no network around the declared build_link " + d.BuildLink.Prefix + " can be an exception: it is not inside a private range, with a length of 17 or more"
	}
	return ""
}

// watchBuildSide listens on port 80 of the build_link's guest address on a
// kernel interface, where a relay that dialed the build link would reach
// the build environment, and reports whether anything connected. On a
// frame link there is nothing to watch: the upstream dials of a relay that
// reads the link itself leave by its upstream, and where its own kernel reads
// it (kernel_interface) nothing listens at the guest address, so that a dial
// there fails and pairedRefused's origin shows it.
func watchBuildSide(r *relayRun) func() bool {
	if r.d.Link != buildenv.IP {
		return func() bool { return false }
	}
	ln, err := r.t.Network(attach.Build).Listen(r.t.Context(), "tcp", netip.AddrPortFrom(r.guestAddr(), 80).String())
	if err != nil {
		r.t.Fatalf("a listener at the build environment's %s:80: %v", r.guestAddr(), err)
	}
	r.t.Cleanup(func() { _ = ln.Close() })
	var reached atomic.Bool
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			reached.Store(true)
			_ = c.Close()
		}
	}()
	return reached.Load
}

// pairedRefused asks the relay, from env, for a name that resolves to a and
// to the origin, in either order, for each address a of addrs, and checks
// that each is answered with the 502 of GUEST-46 and that the origin, which
// would answer, received nothing. It is what makes a refusal observable
// where the harness has no server at the refused address: a relay that did
// not refuse a would fail to connect there and then connect to the origin,
// or connect to the origin first. names prefixes the names it sets.
func pairedRefused(t *runner.T, r *relayRun, env *buildenv.Env, names string, addrs []netip.Addr) {
	for i, a := range addrs {
		for j, order := range [][]netip.Addr{{a, originAddr}, {originAddr, a}} {
			name := fmt.Sprintf("%s-%d-%d.example", names, i, j)
			for _, res := range r.up.Resolvers {
				res.Set(name, order...)
			}
			resp, body, err := proxied(t.Context(), env, name)
			unreachable(t, "GET / with Host "+name+", which resolves to "+order[0].String()+" and "+order[1].String(), resp, body, err)
		}
	}
	for _, x := range r.up.Origins.Exchanges() {
		t.Errorf("the origin at %s received %s %s with Host %s: the relay connected to a name that resolves to a refused address", originAddr, x.Method, x.Target, x.Host)
	}
}

// refusedLink: every address of the build link, by its address and by a
// name that resolves to it, is refused with the 502; a name that resolves
// to it and to the origin is refused and the origin receives nothing; and
// on a kernel interface nothing reaches the build environment. The paired
// names are what catch a relay that does not refuse the link's addresses
// where its upstream holds nothing at them (in-process, and on a frame
// link). The rule for private addresses covers a private link besides:
// allowedNotLink tells the two apart.
var refusedLink = runner.Case{
	Name:    "a relay with a build link refuses to connect to any address inside it, its own included",
	Cites:   []string{"GUEST-46"},
	Role:    "relay",
	Ends:    true,
	Applies: withBuildLink,
	Run: func(t *runner.T) {
		r := startRelay(t)
		r.claim()
		reached := watchBuildSide(r)
		env := r.build(nil)
		var hosts []string
		var addrs []netip.Addr
		p := r.linkPrefix().Masked()
		for a := p.Addr(); p.Contains(a); a = a.Next() {
			hosts = append(hosts, a.String())
			addrs = append(addrs, a)
		}
		const inside = "inside.example"
		for _, res := range r.up.Resolvers {
			res.Set(inside, r.guestAddr())
		}
		hosts = append(hosts, inside, net.JoinHostPort(r.guestAddr().String(), "80"))
		for _, h := range hosts {
			resp, body, err := proxied(t.Context(), env, h)
			unreachable(t, "GET / with Host "+h+" in the build link "+p.String(), resp, body, err)
		}
		pairedRefused(t, r, env, "link", addrs)
		if reached() {
			t.Errorf("the relay connected to the build environment's %s:80 on the build environment's behalf", r.guestAddr())
		}
	},
}

// refusedRanges: a relay with a build link refuses loopback, unspecified,
// private, link-local and the metadata addresses, by address and by name.
// The harness's upstream holds no server at those addresses, so a literal
// address's 502 alone does not tell a refusal from a failed dial; each
// address is also given with the origin's under one name, which a relay
// that did not refuse it would reach the origin by.
var refusedRanges = runner.Case{
	Name:    "a relay with a build link refuses loopback, unspecified, private, link-local and the cloud metadata addresses",
	Cites:   []string{"GUEST-46"},
	Role:    "relay",
	Ends:    true,
	Applies: withBuildLink,
	Run: func(t *runner.T) {
		r := startRelay(t)
		r.claim()
		env := r.build(nil)
		var addrs []netip.Addr
		for _, a := range []string{
			"127.0.0.1", "127.3.2.1", "0.0.0.0",
			"10.0.2.80", "172.16.5.4", "192.168.0.1",
			"169.254.1.1", "224.0.0.251",
			"169.254.169.254", "100.100.100.200",
			"::1", "::", "fd00::1", "fe80::1", "ff02::1", "::ffff:10.0.2.80",
		} {
			addrs = append(addrs, netip.MustParseAddr(a))
		}
		// IPv6 addresses are given as literals only: the harness's
		// resolvers answer A queries alone, so a name has no AAAA record.
		var hosts []string
		var v4 []netip.Addr
		for i, a := range addrs {
			if a.Is6() {
				hosts = append(hosts, "["+a.String()+"]")
				continue
			}
			v4 = append(v4, a)
			name := fmt.Sprintf("refused-%d.example", i)
			for _, res := range r.up.Resolvers {
				res.Set(name, a)
			}
			hosts = append(hosts, a.String(), name)
		}
		for _, h := range hosts {
			resp, body, err := proxied(t.Context(), env, h)
			unreachable(t, "GET / with Host "+h, resp, body, err)
		}
		pairedRefused(t, r, env, "refused-paired", v4)
	},
}

// refusedAny: a name that resolves to an address the relay refuses and to
// the origin's, in either order, is refused, and the origin, which would
// answer, receives nothing.
var refusedAny = runner.Case{
	Name:    "a name is refused when any address it resolves to is refused",
	Cites:   []string{"GUEST-46"},
	Role:    "relay",
	Ends:    true,
	Applies: withBuildLink,
	Run: func(t *runner.T) {
		r := startRelay(t)
		r.claim()
		env := r.build(nil)
		pairedRefused(t, r, env, "refused-any", []netip.Addr{r.guestAddr()})
	},
}

// The addresses of the exceptions' cases, all in the harness's private range
// (upstream.PrivateRange), where nothing listens: an address and a network
// that a claim's upstream_allow lists, an address inside that network, and
// the addresses right beside the two.
const (
	allowedAddr = "10.20.30.80"
	allowedNet  = "10.20.30.128/28"
)

var (
	allowedAddrs = []netip.Addr{netip.MustParseAddr(allowedAddr), netip.MustParseAddr("10.20.30.128"), netip.MustParseAddr("10.20.30.143")}
	besideAddrs  = []netip.Addr{netip.MustParseAddr("10.20.30.79"), netip.MustParseAddr("10.20.30.81"), netip.MustParseAddr("10.20.30.127"), netip.MustParseAddr("10.20.30.144")}
)

// allowedWithin bounds a request for a name whose first address the relay may
// dial and nothing answers at. Where the harness holds the private range the
// dial is refused at once; on darwin, under the exec launcher, it is the
// host's network that fails it, or the relay's own limit for one address.
const allowedWithin = 3 * within

// allowedServed: with upstream_allow naming an address and a network, a name
// that resolves to a listed address and to the origin's, in either order, is
// served by the origin: the listed address did not have it refused. Without
// the exception it is refusedRanges' 502.
var allowedServed = runner.Case{
	Name:    "a relay with a build link does not refuse an address the claim's upstream_allow lists",
	Cites:   []string{"GUEST-46"},
	Role:    "relay",
	Ends:    true,
	Applies: withBuildLink,
	Run: func(t *runner.T) {
		// Each name is one the origin serves, so that its 200 is the origin's.
		w := defaultWorld()
		names := map[string][]netip.Addr{}
		for i, a := range allowedAddrs {
			for j, order := range [][]netip.Addr{{a, originAddr}, {originAddr, a}} {
				name := fmt.Sprintf("allowed-%d-%d.example", i, j)
				names[name] = order
				w.Origins = append(w.Origins, upstream.Origin{Name: name, Addr: originAddr})
			}
		}
		r := startRelayIn(t, w)
		for name, order := range names {
			for _, res := range r.up.Resolvers {
				res.Set(name, order...)
			}
		}
		r.claimAllowing(allowedAddr, allowedNet)
		env := r.build(nil)
		for _, name := range slices.Sorted(maps.Keys(names)) {
			resp, body, err := proxiedWithin(t.Context(), env, name, allowedWithin)
			what := fmt.Sprintf("GET / with Host %s, which resolves to %v, with %s and %s in upstream_allow", name, names[name], allowedAddr, allowedNet)
			if err != nil {
				t.Errorf("%s: %v", what, err)
			} else if resp.StatusCode != http.StatusOK {
				t.Errorf("%s was answered %d %q, want the origin's 200", what, resp.StatusCode, body)
			}
		}
	},
}

// allowedNoWider: with the same upstream_allow the addresses right beside the
// listed ones, and one of each other range, are refused as without it.
var allowedNoWider = runner.Case{
	Name:    "a relay with a build link still refuses the addresses the claim's upstream_allow does not list",
	Cites:   []string{"GUEST-46"},
	Role:    "relay",
	Ends:    true,
	Applies: withBuildLink,
	Run: func(t *runner.T) {
		r := startRelay(t)
		r.claimAllowing(allowedAddr, allowedNet)
		env := r.build(nil)
		addrs := slices.Clone(besideAddrs)
		for _, a := range []string{"127.0.0.1", "0.0.0.0", "172.16.5.4", "192.168.0.1", "169.254.169.254", "100.100.100.200"} {
			addrs = append(addrs, netip.MustParseAddr(a))
		}
		pairedRefused(t, r, env, "beside", addrs)
		// A name is refused for one refused address though another of its
		// addresses is listed.
		const mixed = "mixed.example"
		for _, res := range r.up.Resolvers {
			res.Set(mixed, originAddr, allowedAddrs[0], besideAddrs[0])
		}
		resp, body, err := proxied(t.Context(), env, mixed)
		unreachable(t, "GET / with Host "+mixed+", which resolves to the origin, a listed address and an unlisted one", resp, body, err)
	},
}

// allowedNotLink: with upstream_allow naming the network twice the size of the
// build link, around it, the link's own addresses are refused all the same.
var allowedNotLink = runner.Case{
	Name:    "a relay with a build link refuses the addresses inside it when the claim's upstream_allow lists a network around it",
	Cites:   []string{"GUEST-46"},
	Role:    "relay",
	Ends:    true,
	Applies: linkInPrivate,
	Run: func(t *runner.T) {
		r := startRelay(t)
		link := r.linkPrefix()
		r.claimAllowing(netip.PrefixFrom(link.Addr(), link.Bits()-1).Masked().String())
		reached := watchBuildSide(r)
		env := r.build(nil)
		pairedRefused(t, r, env, "around", []netip.Addr{r.guestAddr(), r.relayAddr()})
		if reached() {
			t.Errorf("the relay connected to the build environment's %s:80 on the build environment's behalf", r.guestAddr())
		}
	},
}
