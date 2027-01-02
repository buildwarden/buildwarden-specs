//go:build unix

package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/netstack"
	"github.com/buildwarden/buildwarden-specs/conformance/sandbox"
)

// The VMs' links on darwin are made of nothing of darwin's, so any Unix host
// tests them. The harness's own stack stands for each VM's, on the files its
// qemu would inherit.

// guest is a VM on links of g's: its network on the upstream link.
func guest(t *testing.T, g *hostGuests) (guestLinks, attach.Network) {
	t.Helper()
	l, err := g.links()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Build(0); err != nil {
		t.Fatal(err)
	}
	c, err := net.FileConn(l.GuestNICs()[1])
	if err != nil {
		t.Fatal(err)
	}
	mac, err := net.ParseMAC(sandbox.GuestMACs[1])
	if err != nil {
		t.Fatal(err)
	}
	relay, harness := l.Upstream()
	st, err := netstack.New(c, netstack.Config{MAC: mac, Address: relay, Gateway: harness.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return l, st.Network()
}

// echo answers each connection l accepts with name and what it read.
func echo(l net.Listener, name string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			b := make([]byte, 64)
			n, _ := c.Read(b)
			_, _ = fmt.Fprintf(c, "%s %s", name, b[:n])
		}()
	}
}

// ask connects to address from n and is the answer to say.
func ask(t *testing.T, n attach.Network, address, say string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := n.Dial(ctx, "tcp", address)
	if err != nil {
		t.Fatalf("dialing %s: %v", address, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, say); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestHostGuestsShareOneUpstream: two VMs at once, whose NICs have one MAC
// address, each reach the harness's servers at documentation addresses, and
// the harness each VM's claim endpoint; one's end leaves the other's links
// working and frees its own.
func TestHostGuestsShareOneUpstream(t *testing.T) {
	g, err := newHostGuests()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	ctx := context.Background()
	harness := g.Harness()
	if harness.Address() != sandbox.UpstreamHarness {
		t.Errorf("the harness is at %s, want %s", harness.Address(), sandbox.UpstreamHarness)
	}
	origin, err := harness.Listen(ctx, "tcp", "198.51.100.77:443")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go echo(origin, "origin")
	resolver, err := harness.ListenPacket(ctx, "udp", "192.0.2.53:53")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	go func() {
		b := make([]byte, 64)
		for {
			n, from, err := resolver.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = resolver.WriteTo(append([]byte("resolver "), b[:n]...), from)
		}
	}()

	one, first := guest(t, g)
	two, second := guest(t, g)
	if one.Claim() == two.Claim() {
		t.Fatalf("both VMs' claim endpoints are %s", one.Claim())
	}
	vm := func(name string, l guestLinks, n attach.Network) {
		t.Helper()
		claim, err := n.Listen(ctx, "tcp", l.Claim().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = claim.Close() })
		go echo(claim, name)
	}
	vm("one", one, first)
	vm("two", two, second)
	check := func(name string, l guestLinks, n attach.Network) {
		t.Helper()
		if got, want := ask(t, harness, l.Claim().String(), "claim"), name+" claim"; got != want {
			t.Errorf("%s answers %q, want %q", l.Claim(), got, want)
		}
		if got, want := ask(t, n, "198.51.100.77:443", name), "origin "+name; got != want {
			t.Errorf("the origin answers %s %q, want %q", name, got, want)
		}
		c, err := n.Dial(ctx, "udp", "192.0.2.53:53")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(c, name); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 64)
		if n, err := c.Read(b); err != nil || string(b[:n]) != "resolver "+name {
			t.Errorf("the resolver answers %s %q, %v", name, b[:n], err)
		}
	}
	check("one", one, first)
	check("two", two, second)

	// What the harness's namespace does not hold is no address of the
	// stack's either: another VM, or an address that is not a
	// documentation one.
	for _, address := range []string{two.Claim().String(), "10.1.2.3:443"} {
		ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		if c, err := first.Dial(ctx, "tcp", address); err == nil {
			_ = c.Close()
			t.Errorf("a VM reached %s", address)
		}
		cancel()
	}

	freed := one.Claim()
	if err := one.Close(); err != nil {
		t.Fatal(err)
	}
	check("two", two, second)
	three, third := guest(t, g)
	if three.Claim() != freed {
		t.Errorf("a third VM is at %s, want the first's freed %s", three.Claim(), freed)
	}
	vm("three", three, third)
	check("three", three, third)
	for _, l := range []guestLinks{two, three} {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	}
}

// A VM's end ends the harness's connections with it, though the VM closed
// none: the slot's next VM has the same address, and one with a source port
// of the last's would otherwise reach the last's connection.
func TestHostGuestsDropAClosedVMsConnections(t *testing.T) {
	g, err := newHostGuests()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	origin, err := g.Harness().Listen(ctx, "tcp", "203.0.113.10:80")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	one, first := guest(t, g)
	two, second := guest(t, g)
	defer two.Close()
	var served [2]net.Conn
	for i, n := range []attach.Network{first, second} {
		c, err := n.Dial(ctx, "tcp", "203.0.113.10:80")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if served[i], err = origin.Accept(); err != nil {
			t.Fatal(err)
		}
		defer served[i].Close()
	}
	if err := one.Close(); err != nil {
		t.Fatal(err)
	}
	var timeout net.Error
	b := make([]byte, 1)
	_ = served[0].SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := served[0].Read(b); err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Errorf("reading from the closed VM: %v, want the connection ended", err)
	}
	// The other VM's connection stays.
	_ = served[1].SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := served[1].Read(b); !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Errorf("reading from the open VM: %v, want a timeout", err)
	}
}

// The build link is a pair of its own, whose frames reach only its two ends.
func TestHostGuestsBuildLink(t *testing.T) {
	g, err := newHostGuests()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	l, _ := guest(t, g)
	defer l.Close()
	nic, err := net.FileConn(l.GuestNICs()[0])
	if err != nil {
		t.Fatal(err)
	}
	defer nic.Close()
	c, ok := l.Frames()
	if !ok {
		t.Fatal("the links have no frame link")
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	b := make([]byte, 64)
	if _, err := nic.Write([]byte("a frame")); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(b); err != nil || string(b[:n]) != "a frame" {
		t.Errorf("the build environment read %q, %v", b[:n], err)
	}
}

// Every slot of the address plan is one VM's, and no more.
func TestHostGuestsSlots(t *testing.T) {
	g, err := newHostGuests()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	seen := map[netip.AddrPort]bool{}
	for range sandbox.Slots {
		l, err := g.links()
		if err != nil {
			t.Fatal(err)
		}
		seen[l.Claim()] = true
	}
	if len(seen) != sandbox.Slots {
		t.Errorf("%d claim endpoints for %d VMs", len(seen), sandbox.Slots)
	}
	if _, err := g.links(); err == nil {
		t.Error("a VM past the last slot has links")
	}
}
