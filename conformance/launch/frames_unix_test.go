//go:build unix

package launch

import (
	"syscall"
	"testing"
)

// TestFramePairEnlargesBothBuffersOfBothEnds reads each end's buffers back
// and compares them with a plain socket pair's defaults: without
// framePair's setsockopt the darwin suites stall on 4 KiB buffers, and only
// a macos-vz run would notice. Linux clamps the size to net.core.[rw]mem_max
// and reports it doubled, so the check is "larger than the default", not
// the exact size.
func TestFramePairEnlargesBothBuffersOfBothEnds(t *testing.T) {
	plain, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(plain[0])
	defer syscall.Close(plain[1])
	relayEnd, harnessEnd, err := framePair()
	if err != nil {
		t.Fatal(err)
	}
	defer relayEnd.Close()
	defer harnessEnd.Close()
	for _, opt := range []struct {
		name string
		opt  int
	}{{"SO_SNDBUF", syscall.SO_SNDBUF}, {"SO_RCVBUF", syscall.SO_RCVBUF}} {
		def, err := syscall.GetsockoptInt(plain[0], syscall.SOL_SOCKET, opt.opt)
		if err != nil {
			t.Fatal(err)
		}
		for name, fd := range map[string]int{"relay": int(relayEnd.Fd()), "harness": int(harnessEnd.Fd())} {
			got, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, opt.opt)
			if err != nil {
				t.Fatal(err)
			}
			if got <= def {
				t.Errorf("%s end: %s is %d, no larger than the default %d", name, opt.name, got, def)
			}
		}
	}
}
