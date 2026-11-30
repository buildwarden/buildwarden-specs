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
	return os.NewFile(uintptr(fds[0]), "frames-relay"), os.NewFile(uintptr(fds[1]), "frames-harness"), nil
}
