// Package upstream is the harness's upstream world: what a relay under test
// reaches past itself. It has DNS resolvers on port 53, which a case can
// make silent or failing; origin servers on ports 80 and 443; and the
// certificate authority of the origins, which a claim carries in
// upstream_ca_certs with upstream_system_ca false (relay-claim).
//
// Every server is on an address in the documentation ranges, 192.0.2.0/24,
// 198.51.100.0/24 and 203.0.113.0/24 (RFC 5737), because a relay with a build link
// refuses to dial loopback, private and link-local addresses. They listen
// on the attach.Network they are given: the in-memory network in a module's
// own tests, and under a launcher the sandbox's upstream network or, on
// darwin, the host's own, where each of HostAddresses is an alias of
// loopback and a server's port below 1024 is bound above 1024, at the port
// pf redirects it to (launch.Redirects).
package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
)

// DocumentationRanges are the IPv4 ranges RFC 5737 reserves for
// documentation, in which every upstream server has its address.
var DocumentationRanges = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
}

// PrivateRange is the one private range the harness holds, where a launcher
// gives it an upstream network of its own: nothing listens in it, so that a
// connection a relay opens to an address its claim's upstream_allow lists
// (relay-claim CLAIM-56) is refused at once, and does not wait out the
// relay's limit. On darwin the exec launcher's relays have the host's own
// network, where such a connection fails as that network has it.
var PrivateRange = netip.MustParsePrefix("10.20.30.0/24")

// HostAddresses are the documentation addresses the seven suites' cases
// and the harness itself use, in order. On darwin, which has no sandbox to
// make the ranges local, each is an alias of the loopback interface that
// the test machine's provisioning adds (the README's "On darwin"), and the
// exec launcher refuses to start a relay while one is missing. An address a
// case only dials is among them, so that no dial leaves the machine, but for
// the dials into PrivateRange.
//
// They are listed one by one, and not the ranges' 762 host addresses,
// because macOS's mDNSResponder does not bear that many: it spins, and
// every name lookup on the machine hangs. A case that needs another address
// adds it here, which the package's test holds the cases to.
func HostAddresses() []netip.Addr {
	return []netip.Addr{
		netip.MustParseAddr("192.0.2.9"),
		netip.MustParseAddr("192.0.2.53"),
		netip.MustParseAddr("192.0.2.54"),
		netip.MustParseAddr("192.0.2.55"),
		netip.MustParseAddr("192.0.2.70"),
		netip.MustParseAddr("192.0.2.71"),
		netip.MustParseAddr("192.0.2.80"),
		netip.MustParseAddr("192.0.2.201"),
		netip.MustParseAddr("198.51.100.53"),
		netip.MustParseAddr("198.51.100.77"),
		netip.MustParseAddr("203.0.113.10"),
		netip.MustParseAddr("203.0.113.99"),
	}
}

// CheckAddress is an error unless a is an IPv4 address in the documentation
// ranges.
func CheckAddress(a netip.Addr) error {
	for _, p := range DocumentationRanges {
		if p.Contains(a) {
			return nil
		}
	}
	return fmt.Errorf("upstream: %v is not in the documentation ranges (%v): a relay with a build link refuses to dial loopback, private and link-local addresses", a, DocumentationRanges)
}

// World is what to start: the resolvers' addresses, in the order a claim
// lists them in upstream_dns, and the origins, each of whose names every
// resolver answers with its address.
type World struct {
	Resolvers []netip.Addr
	Origins   []Origin
}

// Upstream is a started World.
type Upstream struct {
	CA        *CA
	Resolvers []*Resolver
	Origins   *Origins
}

// Start starts w on n with a fresh CA.
func Start(ctx context.Context, n attach.Network, w World) (*Upstream, error) {
	ca, err := NewCA()
	if err != nil {
		return nil, err
	}
	zone := map[string][]netip.Addr{}
	for _, o := range w.Origins {
		zone[o.Name] = append(zone[o.Name], o.Addr)
	}
	u := &Upstream{CA: ca}
	for _, a := range w.Resolvers {
		r, err := StartResolver(ctx, n, a, zone)
		if err != nil {
			_ = u.Close()
			return nil, err
		}
		u.Resolvers = append(u.Resolvers, r)
	}
	if u.Origins, err = StartOrigins(ctx, n, ca, w.Origins); err != nil {
		_ = u.Close()
		return nil, err
	}
	return u, nil
}

// DNS is the resolvers' addresses in order: a claim's upstream_dns.
func (u *Upstream) DNS() []string {
	var s []string
	for _, r := range u.Resolvers {
		s = append(s, r.Address().String())
	}
	return s
}

// Close stops every server.
func (u *Upstream) Close() error {
	var errs []error
	for _, r := range u.Resolvers {
		errs = append(errs, r.Close())
	}
	if u.Origins != nil {
		errs = append(errs, u.Origins.Close())
	}
	return errors.Join(errs...)
}
