package attach

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// sharedAddrs are three addresses of this host to share a port among: on
// Linux, where all of 127.0.0.0/8 is local, three of loopback; elsewhere
// three of the lo0 aliases a darwin test machine's provisioning adds, or
// the test is skipped.
func sharedAddrs(t *testing.T) (a, b, c netip.Addr) {
	t.Helper()
	if runtime.GOOS == "linux" {
		return netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3"), netip.MustParseAddr("127.0.0.4")
	}
	want := []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.54"), netip.MustParseAddr("192.0.2.55")}
	have, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var held []netip.Addr
	for _, h := range have {
		if p, err := netip.ParsePrefix(h.String()); err == nil {
			held = append(held, p.Addr())
		}
	}
	for _, w := range want {
		if !slices.Contains(held, w) {
			t.Skipf("this host does not hold %s, an alias of lo0 that the harness's README has a darwin test machine add", w)
		}
	}
	return want[0], want[1], want[2]
}

// freePort is a port free for both TCP and UDP on the wildcard address.
func freePort(t *testing.T) int {
	t.Helper()
	for range 20 {
		ln, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		pc, err := net.ListenPacket("udp4", "0.0.0.0:"+strconv.Itoa(port))
		if err == nil {
			_ = pc.Close()
			return port
		}
	}
	t.Fatal("no port free for both TCP and UDP")
	return 0
}

// allShared is the network with every port shared, as darwin shares those
// below 1024, so that an unprivileged test can bind them.
func allShared(t *testing.T) *shared {
	t.Helper()
	return newShared(netip.MustParseAddr("127.0.0.1"), 65536)
}

func at(a netip.Addr, port int) string { return net.JoinHostPort(a.String(), strconv.Itoa(port)) }

// echoUDP answers each datagram pc reads with the same bytes.
func echoUDP(pc net.PacketConn) {
	b := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(b[:n], from)
	}
}

// askUDP sends msg from a socket connected to to, which takes only a reply
// from that address, and returns the reply, or the error of the read.
func askUDP(t *testing.T, to, msg string, wait time.Duration) (string, error) {
	t.Helper()
	c, err := net.Dial("udp4", to)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte(msg)); err != nil {
		return "", err
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	b := make([]byte, 1500)
	n, err := c.Read(b)
	return string(b[:n]), err
}

// Two UDP servers on one port each get only the datagrams sent to their
// own address, and answer from it: the client's connected socket would
// drop a reply from any other address.
func TestSharedUDPServesEachAddressItsOwn(t *testing.T) {
	a, b, _ := sharedAddrs(t)
	n, port := allShared(t), freePort(t)
	ctx := context.Background()
	pa, err := n.ListenPacket(ctx, "udp", at(a, port))
	if err != nil {
		t.Fatal(err)
	}
	defer pa.Close()
	pb, err := n.ListenPacket(ctx, "udp", at(b, port))
	if err != nil {
		t.Fatal(err)
	}
	defer pb.Close()
	if got := pa.LocalAddr().String(); got != at(a, port) {
		t.Errorf("the server's address is %s, want %s", got, at(a, port))
	}
	go echoUDP(pa)
	go readTagged(pb, "b:")
	for _, to := range []netip.Addr{a, b} {
		got, err := askUDP(t, at(to, port), "hello", 2*time.Second)
		want := "hello"
		if to == b {
			want = "b:hello"
		}
		if err != nil || got != want {
			t.Errorf("asking %s: %q, %v; want %q from it", to, got, err, want)
		}
	}
}

// readTagged answers each datagram with tag and the bytes, so a reply says
// which server read it.
func readTagged(pc net.PacketConn, tag string) {
	b := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(append([]byte(tag), b[:n]...), from)
	}
}

// A datagram to an address of the port that no server serves is dropped
// while another server holds the port, and refused once none does: the
// wildcard socket is closed with its last server.
func TestSharedUDPDropsThenRefusesAnUnservedAddress(t *testing.T) {
	a, b, _ := sharedAddrs(t)
	n, port := allShared(t), freePort(t)
	ctx := context.Background()
	pa, err := n.ListenPacket(ctx, "udp", at(a, port))
	if err != nil {
		t.Fatal(err)
	}
	pb, err := n.ListenPacket(ctx, "udp", at(b, port))
	if err != nil {
		t.Fatal(err)
	}
	go echoUDP(pb)
	_ = pa.Close()
	if got, err := askUDP(t, at(a, port), "x", 300*time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("asking %s with its server closed and %s's open: %q, %v; want no reply", a, b, got, err)
	}
	if got, err := askUDP(t, at(b, port), "y", 2*time.Second); err != nil || got != "y" {
		t.Errorf("asking %s, still served: %q, %v", b, got, err)
	}
	_ = pb.Close()
	if _, err := askUDP(t, at(a, port), "z", 2*time.Second); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("asking %s with no server on the port: %v, want it refused", a, err)
	}
	// The port is free again, for a server of its own.
	again, err := n.ListenPacket(ctx, "udp", at(a, port))
	if err != nil {
		t.Fatalf("listening on %s again: %v", at(a, port), err)
	}
	_ = again.Close()
}

// Two TCP servers on one port each accept only the connections made to
// their own address; a connection to an address no server holds is reset,
// and once no server holds the port, refused.
func TestSharedTCPAcceptsEachAddressItsOwn(t *testing.T) {
	a, b, c := sharedAddrs(t)
	n, port := allShared(t), freePort(t)
	ctx := context.Background()
	la, err := n.Listen(ctx, "tcp", at(a, port))
	if err != nil {
		t.Fatal(err)
	}
	lb, err := n.Listen(ctx, "tcp", at(b, port))
	if err != nil {
		t.Fatal(err)
	}
	if got := la.Addr().String(); got != at(a, port) {
		t.Errorf("the listener's address is %s, want %s", got, at(a, port))
	}
	for _, l := range []net.Listener{la, lb} {
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = conn.Write([]byte(l.Addr().String()))
				_ = conn.Close()
			}
		}()
	}
	for _, to := range []netip.Addr{a, b} {
		if got, err := readAll(at(to, port)); err != nil || got != at(to, port) {
			t.Errorf("a connection to %s was answered by %q (%v), want its own server", to, got, err)
		}
	}
	if got, err := readAll(at(c, port)); err == nil {
		t.Errorf("a connection to %s, which no server holds, read %q, want it reset", c, got)
	}
	_ = la.Close()
	_ = lb.Close()
	if _, err := net.DialTimeout("tcp4", at(a, port), 2*time.Second); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("dialling %s with no server on the port: %v, want it refused", a, err)
	}
}

func readAll(to string) (string, error) {
	c, err := net.DialTimeout("tcp4", to, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	out, err := io.ReadAll(c)
	return string(out), err
}

// A second server at an address and port that one holds is refused, as a
// second bind is; a listen on a port not shared, or on the wildcard
// address, is the host's own.
func TestSharedRefusesASecondServerAndPassesOthersThrough(t *testing.T) {
	a, _, _ := sharedAddrs(t)
	ctx := context.Background()
	n, port := allShared(t), freePort(t)
	l, err := n.Listen(ctx, "tcp", at(a, port))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if l2, err := n.Listen(ctx, "tcp", at(a, port)); err == nil {
		_ = l2.Close()
		t.Errorf("a second listener on %s was given", at(a, port))
	}
	// Under the real bound, a high port binds its own address.
	real := newShared(a, reservedPorts)
	own, err := real.Listen(ctx, "tcp", at(a, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	if _, ok := own.(*net.TCPListener); !ok {
		t.Errorf("a listen on port 0 was shared (%T), want the host's own", own)
	}
	wild, err := n.ListenPacket(ctx, "udp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wild.Close()
	if _, ok := wild.(*net.UDPConn); !ok {
		t.Errorf("a listen on the wildcard address was shared (%T), want the host's own", wild)
	}
}
