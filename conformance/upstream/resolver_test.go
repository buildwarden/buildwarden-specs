package upstream

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/memnet"
)

// slowClose is a network whose packet sockets take a while to close, and
// answer a second Close at once while the first is under way, as net's do.
type slowClose struct {
	attach.Network
	open atomic.Int32
}

func (n *slowClose) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	pc, err := n.Network.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	n.open.Add(1)
	return &slowConn{PacketConn: pc, n: n}, nil
}

type slowConn struct {
	net.PacketConn
	n       *slowClose
	closing atomic.Bool
}

func (c *slowConn) Close() error {
	if c.closing.Swap(true) {
		return net.ErrClosed
	}
	time.Sleep(5 * time.Millisecond)
	defer c.n.open.Add(-1)
	return c.PacketConn.Close()
}

// TestCloseFreesThePort closes a resolver often enough for each of the two
// closes of its UDP socket, Shutdown's and the server's, to come first.
func TestCloseFreesThePort(t *testing.T) {
	t.Parallel()
	n := &slowClose{Network: memnet.New().Host(resolverA)}
	for i := range 50 {
		r, err := StartResolver(context.Background(), n, resolverA, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if open := n.open.Load(); open != 0 {
			t.Fatalf("close %d returned with the UDP socket still open", i+1)
		}
	}
}
