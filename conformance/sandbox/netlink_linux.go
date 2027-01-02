//go:build linux

package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// The few rtnetlink requests the sandbox makes, each in the network namespace
// of the thread that calls it (inNS): it runs no program to make them.

// vethInfoPeer is VETH_INFO_PEER of linux/veth.h.
const vethInfoPeer = 1

// addrGenModeNone is IN6_ADDR_GEN_MODE_NONE of linux/if_link.h.
const addrGenModeNone = 1

// linkUp sets the interface name up.
func linkUp(name string) error {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	return request(unix.RTM_NEWLINK, 0, ifInfo(ifi.Index, unix.IFF_UP, unix.IFF_UP))
}

// addAddr adds the IPv4 address p to the interface name.
func addAddr(name string, p netip.Prefix) error {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	a := p.Addr().As4()
	m := make([]byte, unix.SizeofIfAddrmsg)
	m[0], m[1], m[3] = unix.AF_INET, byte(p.Bits()), unix.RT_SCOPE_UNIVERSE
	binary.NativeEndian.PutUint32(m[4:], uint32(ifi.Index))
	m = append(m, attr(unix.IFA_LOCAL, a[:])...)
	m = append(m, attr(unix.IFA_ADDRESS, a[:])...)
	return request(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL, m)
}

// addVeth creates a veth pair, name here and peer in the network namespace
// the file peerNS holds.
func addVeth(name, peer string, peerNS *os.File) error {
	fd := make([]byte, 4)
	binary.NativeEndian.PutUint32(fd, uint32(peerNS.Fd()))
	p := ifInfo(0, 0, 0)
	p = append(p, attr(unix.IFLA_IFNAME, cstring(peer))...)
	p = append(p, attr(unix.IFLA_NET_NS_FD, fd)...)
	info := attr(unix.IFLA_INFO_KIND, []byte("veth"))
	info = append(info, attr(unix.IFLA_INFO_DATA, attr(vethInfoPeer, p))...)
	m := ifInfo(0, 0, 0)
	m = append(m, attr(unix.IFLA_IFNAME, cstring(name))...)
	m = append(m, attr(unix.IFLA_LINKINFO, info)...)
	return request(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, m)
}

// addBridge creates the bridge name. It does not snoop multicast, for which
// it would join a group and say so on its ports.
func addBridge(name string) error {
	info := attr(unix.IFLA_INFO_KIND, []byte("bridge"))
	info = append(info, attr(unix.IFLA_INFO_DATA, attr(unix.IFLA_BR_MCAST_SNOOPING, []byte{0}))...)
	m := ifInfo(0, 0, 0)
	m = append(m, attr(unix.IFLA_IFNAME, cstring(name))...)
	m = append(m, attr(unix.IFLA_LINKINFO, info)...)
	return request(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, m)
}

// noIPv6Address keeps the interface name from taking an IPv6 link-local
// address when it is set up, and from sending what announces one. A kernel
// without IPv6 gives none anyway.
func noIPv6Address(name string) error {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	inet6 := attr(unix.AF_INET6, attr(unix.IFLA_INET6_ADDR_GEN_MODE, []byte{addrGenModeNone}))
	err = request(unix.RTM_NEWLINK, 0, append(ifInfo(ifi.Index, 0, 0), attr(unix.IFLA_AF_SPEC, inet6)...))
	if errors.Is(err, unix.EAFNOSUPPORT) {
		return nil
	}
	return err
}

// setMaster makes the interface name a port of the bridge master.
func setMaster(name, master string) error {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	br, err := net.InterfaceByName(master)
	if err != nil {
		return err
	}
	idx := make([]byte, 4)
	binary.NativeEndian.PutUint32(idx, uint32(br.Index))
	m := ifInfo(ifi.Index, 0, 0)
	m = append(m, attr(unix.IFLA_MASTER, idx)...)
	return request(unix.RTM_NEWLINK, 0, m)
}

// openTap creates the tap name, a NIC's frames with no packet information,
// and returns the file that holds it: the tap is removed when every holder
// of the file has closed it.
func openTap(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF: %w", err)
	}
	return os.NewFile(uintptr(fd), "tap-"+name), nil
}

// persistTap makes the tap that tap holds persistent, so that it stays when
// tap is closed, and closes tap: the tap can then be opened by its name, as
// a program that takes no descriptor does, and is removed with its network
// namespace.
func persistTap(tap *os.File) error {
	err := unix.IoctlSetInt(int(tap.Fd()), unix.TUNSETPERSIST, 1)
	if cerr := tap.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("TUNSETPERSIST: %w", err)
	}
	return nil
}

// addDefaultRoute adds the default route via gw.
func addDefaultRoute(gw netip.Addr) error {
	a := gw.As4()
	m := make([]byte, unix.SizeofRtMsg)
	m[0], m[4], m[5], m[6], m[7] = unix.AF_INET, unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST
	m = append(m, attr(unix.RTA_GATEWAY, a[:])...)
	return request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, m)
}

// addLinkRoute routes p out of the interface name, with no gateway.
func addLinkRoute(name string, p netip.Prefix) error {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	a := p.Addr().As4()
	oif := make([]byte, 4)
	binary.NativeEndian.PutUint32(oif, uint32(ifi.Index))
	m := make([]byte, unix.SizeofRtMsg)
	m[0], m[1], m[4], m[5], m[6], m[7] = unix.AF_INET, byte(p.Bits()), unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, unix.RT_SCOPE_LINK, unix.RTN_UNICAST
	m = append(m, attr(unix.RTA_DST, a[:])...)
	m = append(m, attr(unix.RTA_OIF, oif)...)
	return request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, m)
}

// addLocalRoute makes every address of p local, on loopback, so that a
// socket may be bound to any of them.
func addLocalRoute(p netip.Prefix) error {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return err
	}
	a := p.Addr().As4()
	oif := make([]byte, 4)
	binary.NativeEndian.PutUint32(oif, uint32(lo.Index))
	m := make([]byte, unix.SizeofRtMsg)
	m[0], m[1], m[4], m[5], m[6], m[7] = unix.AF_INET, byte(p.Bits()), unix.RT_TABLE_LOCAL, unix.RTPROT_BOOT, unix.RT_SCOPE_HOST, unix.RTN_LOCAL
	m = append(m, attr(unix.RTA_DST, a[:])...)
	m = append(m, attr(unix.RTA_OIF, oif)...)
	return request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, m)
}

// delLink deletes the interface name, and with a veth its pair. One that is
// gone already, with the namespace of its pair, is not an error.
func delLink(name string) error {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		if strings.Contains(err.Error(), "no such network interface") {
			return nil
		}
		return err
	}
	err = request(unix.RTM_DELLINK, 0, ifInfo(ifi.Index, 0, 0))
	if errors.Is(err, unix.ENODEV) {
		return nil
	}
	return err
}

func ifInfo(index int, flags, change uint32) []byte {
	m := make([]byte, unix.SizeofIfInfomsg)
	m[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(m[4:], uint32(index))
	binary.NativeEndian.PutUint32(m[8:], flags)
	binary.NativeEndian.PutUint32(m[12:], change)
	return m
}

func cstring(s string) []byte { return append([]byte(s), 0) }

// attr is one route attribute, padded to four bytes.
func attr(typ uint16, data []byte) []byte {
	n := unix.SizeofRtAttr + len(data)
	b := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint16(b[0:], uint16(n))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[unix.SizeofRtAttr:], data)
	return b
}

// request sends one rtnetlink request and waits for its acknowledgement.
func request(typ, flags uint16, body []byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("netlink: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("netlink: %w", err)
	}
	const seq = 1
	msg := make([]byte, unix.NLMSG_HDRLEN, unix.NLMSG_HDRLEN+len(body))
	binary.NativeEndian.PutUint32(msg[0:], uint32(unix.NLMSG_HDRLEN+len(body)))
	binary.NativeEndian.PutUint16(msg[4:], typ)
	binary.NativeEndian.PutUint16(msg[6:], flags|unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(msg[8:], seq)
	msg = append(msg, body...)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("netlink: %w", err)
	}
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return fmt.Errorf("netlink: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return fmt.Errorf("netlink: %w", err)
		}
		for _, m := range msgs {
			if m.Header.Seq != seq || m.Header.Type != unix.NLMSG_ERROR || len(m.Data) < 4 {
				continue
			}
			if e := int32(binary.NativeEndian.Uint32(m.Data)); e != 0 {
				return syscall.Errno(-e)
			}
			return nil
		}
	}
}
