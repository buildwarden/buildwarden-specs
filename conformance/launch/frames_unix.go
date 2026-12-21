//go:build unix

package launch

import (
	"fmt"
	"os"
	"syscall"
)

// frameBuffer is the send and receive buffer of each end of a frame pair:
// room for bursts of full-size frames.
const frameBuffer = 4 << 20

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
	// retransmission past the cases' limits. Both ends are set here, the
	// relay's included, since the relay adopts its end as it is. A refusal
	// is an error, not the default: on the default the suites fail case by
	// case at the relay's bodies, naming no cause. Linux clamps the size to
	// net.core.[rw]mem_max and refuses nothing; darwin refuses (ENOBUFS)
	// a size above kern.ipc.maxsockbuf.
	for _, fd := range fds {
		for _, opt := range []struct {
			name string
			opt  int
		}{{"SO_SNDBUF", syscall.SO_SNDBUF}, {"SO_RCVBUF", syscall.SO_RCVBUF}} {
			if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, opt.opt, frameBuffer); err != nil {
				_ = syscall.Close(fds[0])
				_ = syscall.Close(fds[1])
				return nil, nil, fmt.Errorf("setting %s to %d bytes on a frame socket (on darwin, kern.ipc.maxsockbuf must allow it): %w", opt.name, frameBuffer, err)
			}
		}
	}
	return os.NewFile(uintptr(fds[0]), "frames-relay"), os.NewFile(uintptr(fds[1]), "frames-harness"), nil
}
