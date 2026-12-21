package attach

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
)

// reservedPorts is the first port that is not reserved: an unprivileged
// process on darwin binds a port below it on the wildcard address only.
const reservedPorts = 1024

// Shared is the host's own network, on which the harness's address on a side
// is addr, for a host that lets an unprivileged process bind a port below
// 1024 on the wildcard address only, as darwin does (127.0.0.1 and its lo0
// aliases included). A server that listens on such a port of one address
// binds the wildcard address on that port instead, shared with every other
// server on the port, and is given only the connections and datagrams sent
// to its own address; its replies leave from that address. A connection to
// an address on the port that no server listens on is reset, and a
// datagram to one is dropped: a refusal of a UDP port, an ICMP port
// unreachable, is the kernel's alone, and an unprivileged process cannot
// send one. Every other listen, and every dial, is the host's own.
func Shared(addr netip.Addr) Network { return newShared(addr, reservedPorts) }

// newShared is Shared with the ports below below shared; a test shares
// ports an unprivileged process can bind anywhere.
func newShared(addr netip.Addr, below int) *shared {
	return &shared{host: host{addr: addr}, below: below, ports: map[portKey]*port{}}
}

type shared struct {
	host
	below int

	mu    sync.Mutex
	ports map[portKey]*port
}

// portKey is a shared wildcard socket: "tcp" or "udp", and its port.
type portKey struct {
	network string
	port    uint16
}

// port is one wildcard socket and the servers it is shared among, by
// address.
type port struct {
	key     portKey
	ln      net.Listener     // tcp
	pc      *ipv4.PacketConn // udp
	servers map[netip.Addr]*server
}

// server is one address's share of a port: the connections or datagrams
// sent to it, until it is closed.
type server struct {
	s     *shared
	p     *port
	addr  netip.AddrPort
	conns chan net.Conn
	grams chan datagram
	done  chan struct{}
	once  sync.Once

	mu       sync.Mutex
	deadline time.Time
	wake     chan struct{}
}

type datagram struct {
	b    []byte
	from net.Addr
}

// sharedAddress is the address and port of a listen that is shared: an
// IPv4 address that is not the wildcard, on a port below s.below that is
// not 0.
func (s *shared) sharedAddress(network, address string) (string, netip.AddrPort, bool) {
	var kind string
	switch network {
	case "tcp", "tcp4":
		kind = "tcp"
	case "udp", "udp4":
		kind = "udp"
	default:
		return "", netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !ap.Addr().Unmap().Is4() || ap.Addr().IsUnspecified() || ap.Port() == 0 || int(ap.Port()) >= s.below {
		return "", netip.AddrPort{}, false
	}
	return kind, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func (s *shared) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	kind, ap, ok := s.sharedAddress(network, address)
	if !ok || kind != "tcp" {
		return s.host.Listen(ctx, network, address)
	}
	sv, err := s.join(ctx, kind, ap)
	if err != nil {
		return nil, err
	}
	return (*sharedListener)(sv), nil
}

func (s *shared) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	kind, ap, ok := s.sharedAddress(network, address)
	if !ok || kind != "udp" {
		return s.host.ListenPacket(ctx, network, address)
	}
	sv, err := s.join(ctx, kind, ap)
	if err != nil {
		return nil, err
	}
	return (*sharedPacketConn)(sv), nil
}

// join adds a server at ap to the wildcard socket of its port, binding it
// first when the port has none. Two servers at one address and port are
// an error, as two binds of it would be.
func (s *shared) join(ctx context.Context, kind string, ap netip.AddrPort) (*server, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := portKey{kind, ap.Port()}
	p := s.ports[key]
	if p == nil {
		p = &port{key: key, servers: map[netip.Addr]*server{}}
		wildcard := net.JoinHostPort("0.0.0.0", strconv.Itoa(int(ap.Port())))
		var lc net.ListenConfig
		if kind == "tcp" {
			ln, err := lc.Listen(ctx, "tcp4", wildcard)
			if err != nil {
				return nil, fmt.Errorf("listen tcp %s, shared on %s: %w", ap, wildcard, err)
			}
			p.ln = ln
			go s.accept(p)
		} else {
			c, err := lc.ListenPacket(ctx, "udp4", wildcard)
			if err != nil {
				return nil, fmt.Errorf("listen udp %s, shared on %s: %w", ap, wildcard, err)
			}
			p.pc = ipv4.NewPacketConn(c)
			// The destination address says which server a datagram is for.
			if err := p.pc.SetControlMessage(ipv4.FlagDst, true); err != nil {
				_ = c.Close()
				return nil, fmt.Errorf("listen udp %s, shared on %s: reading each datagram's destination: %w", ap, wildcard, err)
			}
			go s.read(p)
		}
		s.ports[key] = p
	}
	if _, taken := p.servers[ap.Addr()]; taken {
		return nil, fmt.Errorf("listen %s %s: address already in use", kind, ap)
	}
	sv := &server{s: s, p: p, addr: ap, done: make(chan struct{}), wake: make(chan struct{})}
	if kind == "tcp" {
		sv.conns = make(chan net.Conn)
	} else {
		sv.grams = make(chan datagram, 64)
	}
	p.servers[ap.Addr()] = sv
	return sv, nil
}

// leave takes sv off its port, and closes the port's wildcard socket when
// sv was its last server, so that the port is refused again.
func (s *shared) leave(sv *server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := sv.p
	if p.servers[sv.addr.Addr()] != sv {
		return
	}
	delete(p.servers, sv.addr.Addr())
	if len(p.servers) > 0 {
		return
	}
	delete(s.ports, p.key)
	if p.ln != nil {
		_ = p.ln.Close()
	} else {
		_ = p.pc.Close()
	}
}

// serverAt is the server at address a of port p, or nil.
func (s *shared) serverAt(p *port, a netip.Addr) *server {
	s.mu.Lock()
	defer s.mu.Unlock()
	return p.servers[a.Unmap()]
}

// accept hands each connection the wildcard listener of p takes to the
// server at the address it was made to, and resets any other.
func (s *shared) accept(p *port) {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		var sv *server
		if la, ok := c.LocalAddr().(*net.TCPAddr); ok {
			sv = s.serverAt(p, la.AddrPort().Addr())
		}
		if sv == nil {
			reset(c)
			continue
		}
		go func() {
			select {
			case sv.conns <- c:
			case <-sv.done:
				reset(c)
			}
		}()
	}
}

// reset closes c with a reset, the nearest an accepted connection comes to
// one the port refused.
func reset(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

// read hands each datagram the wildcard socket of p receives to the server
// at its destination address, and drops any other, and any its server has
// no room for, as a full socket buffer would.
func (s *shared) read(p *port) {
	buf := make([]byte, 65536)
	for {
		n, cm, from, err := p.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if cm == nil || cm.Dst == nil {
			continue
		}
		dst, ok := netip.AddrFromSlice(cm.Dst)
		if !ok {
			continue
		}
		sv := s.serverAt(p, dst)
		if sv == nil {
			continue
		}
		select {
		case sv.grams <- datagram{b: append([]byte(nil), buf[:n]...), from: from}:
		default:
		}
	}
}

func (sv *server) close() error {
	sv.once.Do(func() {
		close(sv.done)
		sv.s.leave(sv)
	})
	return nil
}

func (sv *server) netAddr() net.Addr {
	if sv.p.key.network == "tcp" {
		return net.TCPAddrFromAddrPort(sv.addr)
	}
	return net.UDPAddrFromAddrPort(sv.addr)
}

// sharedListener is a server's share of a TCP port, as a net.Listener.
type sharedListener server

func (l *sharedListener) Accept() (net.Conn, error) {
	sv := (*server)(l)
	select {
	case c := <-sv.conns:
		return c, nil
	case <-sv.done:
		return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: sv.netAddr(), Err: net.ErrClosed}
	}
}

func (l *sharedListener) Close() error   { return (*server)(l).close() }
func (l *sharedListener) Addr() net.Addr { return (*server)(l).netAddr() }

// sharedPacketConn is a server's share of a UDP port, as a net.PacketConn
// whose datagrams are those sent to its address and whose replies leave
// from it.
type sharedPacketConn server

func (c *sharedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	sv := (*server)(c)
	for {
		sv.mu.Lock()
		deadline, wake := sv.deadline, sv.wake
		sv.mu.Unlock()
		var timer *time.Timer
		var expired <-chan time.Time
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, nil, &net.OpError{Op: "read", Net: "udp", Addr: sv.netAddr(), Err: os.ErrDeadlineExceeded}
			}
			timer = time.NewTimer(d)
			expired = timer.C
		}
		var g datagram
		var got, closed bool
		select {
		case g = <-sv.grams:
			got = true
		case <-sv.done:
			closed = true
		case <-expired:
			// Read the deadline again: it may have moved.
		case <-wake:
			// The deadline changed: wait again under the new one.
		}
		if timer != nil {
			timer.Stop()
		}
		switch {
		case got:
			return copy(b, g.b), g.from, nil
		case closed:
			return 0, nil, &net.OpError{Op: "read", Net: "udp", Addr: sv.netAddr(), Err: net.ErrClosed}
		}
	}
}

func (c *sharedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	sv := (*server)(c)
	select {
	case <-sv.done:
		return 0, &net.OpError{Op: "write", Net: "udp", Addr: addr, Err: net.ErrClosed}
	default:
	}
	// The reply leaves from the server's address, not from whichever
	// address the kernel would choose for a wildcard socket, so a client
	// that connected its socket to that address takes it.
	return sv.p.pc.WriteTo(b, &ipv4.ControlMessage{Src: sv.addr.Addr().AsSlice()}, addr)
}

func (c *sharedPacketConn) Close() error        { return (*server)(c).close() }
func (c *sharedPacketConn) LocalAddr() net.Addr { return (*server)(c).netAddr() }

func (c *sharedPacketConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *sharedPacketConn) SetReadDeadline(t time.Time) error {
	sv := (*server)(c)
	sv.mu.Lock()
	sv.deadline = t
	close(sv.wake)
	sv.wake = make(chan struct{})
	sv.mu.Unlock()
	return nil
}

// SetWriteDeadline does nothing: a write to the shared socket does not
// block for long.
func (c *sharedPacketConn) SetWriteDeadline(time.Time) error { return nil }
