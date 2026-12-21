package attach

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
)

// freePort is a TCP and UDP port of 127.0.0.1 that nothing listened on a
// moment ago.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// A listener asked for a redirected port binds the port it maps to, on the
// address asked for, for TCP and UDP alike; any other port is bound as
// asked. Port 1 stands for a port below 1024, which the test never binds.
func TestHostRedirectedListensOnTheRedirectPort(t *testing.T) {
	ctx := context.Background()
	to := freePort(t)
	n := HostRedirected(netip.MustParseAddr("127.0.0.1"), map[int]int{1: to})
	want := "127.0.0.1:" + strconv.Itoa(to)

	ln, err := n.Listen(ctx, "tcp", "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if got := ln.Addr().String(); got != want {
		t.Errorf("tcp: listening on %s, want %s", got, want)
	}
	_ = ln.Close()

	pc, err := n.ListenPacket(ctx, "udp", "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if got := pc.LocalAddr().String(); got != want {
		t.Errorf("udp: listening on %s, want %s", got, want)
	}
	_ = pc.Close()

	ln, err = n.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if got := ln.Addr().(*net.TCPAddr).Port; got == to {
		t.Errorf("an unredirected port was moved to %d", got)
	}
	_ = ln.Close()
	if n.Address() != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("address %s", n.Address())
	}
}
