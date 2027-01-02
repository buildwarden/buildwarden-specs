package launch

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"sync"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/netstack"
	"github.com/buildwarden/buildwarden-specs/conformance/sandbox"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// guests is where the VMs of the qemu and vz launchers have their links: the
// Linux sandbox, or on darwin, which has none, the harness's own process
// (hostGuests).
type guests interface {
	// Harness is the harness's network: its claim side and its upstream.
	Harness() attach.Network
	// Build is the build environment's network on an "ip" link.
	Build() attach.Network
	// links reserves the links of one VM.
	links() (guestLinks, error)
	// Close frees what the VMs share; every VM's links have been closed.
	Close() error
}

// guestLinks are one VM's links, as sandbox.Instance has them.
type guestLinks interface {
	Claim() netip.AddrPort
	Upstream() (relay, harness netip.Prefix)
	// Build makes the links. A VM's program is started by Start, so pid is 0.
	Build(pid int) error
	// GuestNICs are what the VM's program inherits, one file for each NIC in
	// the order of sandbox.GuestMACs.
	GuestNICs() []*os.File
	Start(cmd *exec.Cmd) error
	Frames() (net.Conn, bool)
	Close() error
}

// newGuests is where the VMs of the relay f have their links on this
// host.
func newGuests(f target.File) (guests, error) {
	if hostOS == "darwin" {
		return newHostGuests()
	}
	sb, err := sandbox.New(f)
	if err != nil {
		return nil, err
	}
	return sandboxGuests{sb}, nil
}

// sandboxGuests is the Linux sandbox as guests.
type sandboxGuests struct{ *sandbox.Sandbox }

func (s sandboxGuests) links() (guestLinks, error) { return s.Reserve() }

// harnessMAC is the Ethernet address of the harness's own stack on every
// VM's upstream link. It is locally administered.
var harnessMAC = net.HardwareAddr{0x02, 0x62, 0x77, 0x00, 0x00, 0x01}

// hostGuests gives each VM its links with no network of the host's, and so
// with no privilege: each NIC is one end of a datagram socket pair. The
// build link's other end is the build environment's (Frames). The upstream
// links' other ends meet in one stack of the harness's own, which stands for
// the sandbox's harness namespace: it is at sandbox.UpstreamHarness, holds
// every documentation address, and has each VM on a link addressed from
// sandbox.LinkRange. It is one stack because the attachment's upstream
// side, on which a case starts its resolvers and origins, is one network,
// whichever VM the case claims.
type hostGuests struct {
	hub   *hub
	stack *netstack.Stack

	mu    sync.Mutex
	slots [sandbox.Slots]bool
}

func newHostGuests() (*hostGuests, error) {
	h := newHub()
	st, err := netstack.New(h, netstack.Config{
		MAC: harnessMAC,
		// Every VM is on the stack's link: the hub tells them apart.
		Address:    netip.PrefixFrom(sandbox.UpstreamHarness, 0),
		AnyAddress: true,
	})
	if err != nil {
		return nil, err
	}
	return &hostGuests{hub: h, stack: st}, nil
}

func (g *hostGuests) Harness() attach.Network { return g.stack.Network() }

// Build is none: the VMs' build links are frame links (onDarwin).
func (g *hostGuests) Build() attach.Network { return nil }

func (g *hostGuests) Close() error { return g.stack.Close() }

func (g *hostGuests) links() (guestLinks, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	slot := slices.Index(g.slots[:], false)
	if slot < 0 {
		return nil, fmt.Errorf("the harness holds %d VMs already, all it has addresses for", sandbox.Slots)
	}
	g.slots[slot] = true
	return &hostLinks{g: g, slot: slot}, nil
}

// hostLinks are one VM's links to the harness's process.
type hostLinks struct {
	g        *hostGuests
	slot     int
	nics     []*os.File
	frames   net.Conn
	upstream *hubLink
}

func (l *hostLinks) Claim() netip.AddrPort                   { return sandbox.Claim(l.slot) }
func (l *hostLinks) Upstream() (relay, harness netip.Prefix) { return sandbox.Upstream(l.slot) }
func (l *hostLinks) GuestNICs() []*os.File                   { return l.nics }
func (l *hostLinks) Frames() (net.Conn, bool)                { return l.frames, l.frames != nil }
func (l *hostLinks) Start(cmd *exec.Cmd) error               { return cmd.Start() }

func (l *hostLinks) Build(int) error {
	var err error
	if l.frames, err = l.nic(); err != nil {
		return fmt.Errorf("the build link: %w", err)
	}
	up, err := l.nic()
	if err != nil {
		return fmt.Errorf("the upstream link: %w", err)
	}
	relay, harness := l.Upstream()
	l.upstream = l.g.hub.add(up, relay.Addr(), harness.Addr())
	return nil
}

// nic makes a frame pair, keeps the VM's end for its program, and returns the
// other.
func (l *hostLinks) nic() (net.Conn, error) {
	vm, harness, err := framePair()
	if err != nil {
		return nil, err
	}
	l.nics = append(l.nics, vm)
	c, err := net.FileConn(harness)
	_ = harness.Close()
	return c, err
}

func (l *hostLinks) Close() error {
	var errs []error
	if l.upstream != nil {
		errs = append(errs, l.g.hub.remove(l.upstream))
		// The slot's next VM has this one's address, and a unikernel may
		// number its source ports from the same first one at each boot, as
		// Hermit does: a connection left in TIME-WAIT would keep the next
		// VM from the same origin.
		l.g.stack.Drop(l.upstream.relay)
	}
	// The build environment owns the frame socket once it starts on it,
	// and may have closed it already.
	if l.frames != nil {
		if err := l.frames.Close(); !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	for _, f := range l.nics {
		errs = append(errs, f.Close())
	}
	l.g.mu.Lock()
	l.g.slots[l.slot] = false
	l.g.mu.Unlock()
	return errors.Join(errs...)
}

// hubQueue is how many frames wait on the hub's way to the stack, and to
// each VM, before one is dropped, as a switch's queue does.
const hubQueue = 1024

// hub joins the VMs' upstream links into the one link that a stack is made
// on. Every VM's NIC has the same MAC address (sandbox.GuestMACs), as in the
// sandbox, so the hub finds a frame's VM by its IPv4 address, and answers
// ARP itself: for a VM's address to the stack, and for any other to the VM,
// whose link has nobody else on it. It drops what a VM sends to an address
// that the sandbox's harness namespace does not hold.
type hub struct {
	toStack chan []byte
	closed  chan struct{}
	once    sync.Once

	mu   sync.Mutex
	open []*hubLink
}

// hubLink is one VM's upstream link on the hub.
type hubLink struct {
	c              net.Conn
	relay, harness netip.Addr
	toVM           chan []byte
	done           chan struct{}
}

func newHub() *hub {
	return &hub{toStack: make(chan []byte, hubQueue), closed: make(chan struct{})}
}

// add joins the link whose end is c, with the VM at relay and the harness at
// harness.
func (h *hub) add(c net.Conn, relay, harness netip.Addr) *hubLink {
	l := &hubLink{c: c, relay: relay, harness: harness, toVM: make(chan []byte, hubQueue), done: make(chan struct{})}
	h.mu.Lock()
	h.open = append(h.open, l)
	h.mu.Unlock()
	go h.receive(l)
	go l.transmit()
	return l
}

func (h *hub) remove(l *hubLink) error {
	h.mu.Lock()
	h.open = slices.DeleteFunc(h.open, func(o *hubLink) bool { return o == l })
	h.mu.Unlock()
	close(l.done)
	return l.c.Close()
}

// receive takes what the VM sends, until its link is closed.
func (h *hub) receive(l *hubLink) {
	buf := make([]byte, 1<<16)
	for {
		n, err := l.c.Read(buf)
		if err != nil {
			return
		}
		f := slices.Clone(buf[:n])
		if who, ok := arpRequest(f); ok {
			if who != l.relay {
				l.send(arpReply(f, harnessMAC))
			}
			continue
		}
		if dst, ok := destination(f); ok && (dst == l.harness || harnessHolds(dst)) {
			enqueue(h.toStack, f)
		}
	}
}

func (l *hubLink) send(f []byte) { enqueue(l.toVM, f) }

func (l *hubLink) transmit() {
	for {
		select {
		case <-l.done:
			return
		case f := <-l.toVM:
			// A frame the socket does not take is lost, as on any
			// link: darwin refuses one (ENOBUFS) while the VM's
			// buffer is full.
			_, _ = l.c.Write(f)
		}
	}
}

func enqueue(q chan []byte, f []byte) {
	select {
	case q <- f:
	default:
	}
}

// Read is the stack's next frame.
func (h *hub) Read(p []byte) (int, error) {
	select {
	case <-h.closed:
		return 0, io.EOF
	case f := <-h.toStack:
		return copy(p, f), nil
	}
}

// Write takes a frame of the stack's to the VM it is for.
func (h *hub) Write(p []byte) (int, error) {
	f := slices.Clone(p)
	if who, ok := arpRequest(f); ok {
		if h.link(who) != nil {
			mac, err := net.ParseMAC(sandbox.GuestMACs[1])
			if err != nil {
				return 0, err
			}
			enqueue(h.toStack, arpReply(f, mac))
		}
	} else if dst, ok := destination(f); ok {
		if l := h.link(dst); l != nil {
			l.send(f)
		}
	}
	return len(p), nil
}

func (h *hub) Close() error {
	h.once.Do(func() { close(h.closed) })
	return nil
}

// link is the open link of the VM at a, or nil.
func (h *hub) link(a netip.Addr) *hubLink {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, l := range h.open {
		if l.relay == a {
			return l
		}
	}
	return nil
}

func harnessHolds(a netip.Addr) bool {
	return slices.ContainsFunc(sandbox.HarnessRanges, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Where the fields the hub reads are in a frame: an Ethernet header, then an
// IPv4 header (RFC 791) or an ARP packet for IPv4 (RFC 826).
const (
	etherType  = 12
	etherBody  = 14
	ipv4Length = etherBody + 20
	arpLength  = etherBody + 28
)

// destination is where the IPv4 packet that f carries goes.
func destination(f []byte) (netip.Addr, bool) {
	if len(f) < ipv4Length || binary.BigEndian.Uint16(f[etherType:]) != netstack.EtherTypeIPv4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte(f[etherBody+16 : ipv4Length])), true
}

// arpRequest is the address that the ARP request f asks for.
func arpRequest(f []byte) (netip.Addr, bool) {
	if len(f) < arpLength || binary.BigEndian.Uint16(f[etherType:]) != netstack.EtherTypeARP {
		return netip.Addr{}, false
	}
	p := f[etherBody:]
	return netip.AddrFrom4([4]byte(p[24:28])), binary.BigEndian.Uint16(p[6:]) == 1
}

// arpReply answers the ARP request f: the address it asks for is at mac.
func arpReply(f []byte, mac net.HardwareAddr) []byte {
	r := slices.Clone(f[:arpLength])
	q, p := f[etherBody:arpLength], r[etherBody:]
	copy(r[0:6], f[6:12])
	copy(r[6:12], mac)
	binary.BigEndian.PutUint16(p[6:], 2)
	copy(p[8:14], mac)
	copy(p[14:18], q[24:28])
	copy(p[18:28], q[8:18])
	return r
}
