package attach

import (
	"context"
	"net"
	"net/netip"
	"strconv"
)

// Host is the host's own network, on which the harness's address on a side
// is addr: the launchers' network for a component that runs as a process of
// this host or that is reached at addresses a target file gives.
func Host(addr netip.Addr) Network { return host{addr: addr} }

type host struct{ addr netip.Addr }

func (h host) Address() netip.Addr { return h.addr }

func (h host) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, network, address)
}

func (h host) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, network, address)
}

func (h host) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

// HostRedirected is the host's own network at addr, as Host gives it, on
// which a listener asked for a port that ports maps binds the port it maps
// to instead, on the same address. A dial is not changed. It is the
// network of a host whose packet filter redirects each such port to the
// one it maps to: on darwin an unprivileged process binds a port below
// 1024 on the wildcard address only, so the harness's servers on those
// ports listen above 1024, and what is sent to the port below reaches
// them, through the filter, with each address's and each port's own
// behaviour (a closed port refuses) unchanged.
func HostRedirected(addr netip.Addr, ports map[int]int) Network {
	return redirected{host: host{addr: addr}, ports: ports}
}

type redirected struct {
	host
	ports map[int]int
}

func (r redirected) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return r.host.Listen(ctx, network, r.at(address))
}

func (r redirected) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return r.host.ListenPacket(ctx, network, r.at(address))
}

// at is address with its port replaced by the port it is redirected to, or
// address itself when its port is not redirected or it is not host:port.
func (r redirected) at(address string) string {
	h, p, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return address
	}
	if to, ok := r.ports[n]; ok {
		return net.JoinHostPort(h, strconv.Itoa(to))
	}
	return address
}
