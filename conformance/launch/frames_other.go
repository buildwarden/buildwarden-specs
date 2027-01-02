//go:build !unix

package launch

import (
	"errors"
	"os"
)

// framePair is an error off Unix, which has no datagram socket pair to give
// a binary as its frame socket.
func framePair() (relayEnd, harnessEnd *os.File, err error) {
	return nil, nil, errors.New("this host has no datagram socket pair to give a binary as its frame socket")
}
