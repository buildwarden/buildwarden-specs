//go:build unix

package launch

import (
	"os"
	"syscall"
)

// framePair is a frame socket, a pair of connected datagram sockets: the
// relay's end, which a binary inherits, and the harness's.
func framePair() (relayEnd, harnessEnd *os.File, err error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	// Room for bursts of full-size frames, as the Linux sandbox's pair has.
	// The default buffers are small on darwin (net.local.dgram.recvspace
	// is 4 KiB, two 1514-byte frames): a burst overflows them, the relay
	// drops what it cannot send, and a body stalls behind TCP's
	// retransmission. Both ends are set here, the relay's included, since
	// the relay adopts its end as it is. An error leaves the default, which
	// is slower but still correct.
	for _, fd := range fds {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4<<20)
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	}
	return os.NewFile(uintptr(fds[0]), "frames-relay"), os.NewFile(uintptr(fds[1]), "frames-harness"), nil
}
