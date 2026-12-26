// Package attach is the one interface through which the runner gives a case
// the component under test and the networks the harness's roles use around
// it. A case is written once against it and does not know whether a
// launcher or the harness itself stands behind it. Every role takes its
// listeners and connections from an attachment's Network and never opens a
// socket of its own choosing, so the same role runs on the host's network,
// in a sandbox, or on the harness's in-memory network.
package attach

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"

	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// Side names one side of the component under test, on which the harness's
// roles listen and dial.
type Side int

// The sides of a component under test.
const (
	// Claim is where a relay's claim endpoint is, and where the harness's
	// relay waits for a collector that claims.
	Claim Side = iota + 1
	// Build is a relay's build link on an "ip" link: where the harness's
	// build environment connects.
	Build
	// Upstream is the relay's upstream network: where the harness's
	// resolver and origin servers listen.
	Upstream
)

func (s Side) String() string {
	switch s {
	case Claim:
		return "claim"
	case Build:
		return "build"
	case Upstream:
		return "upstream"
	}
	return "unknown"
}

// Network is where the harness's roles listen and dial on one side.
type Network interface {
	// Address is the harness's own address on this side: the host a role
	// listens on.
	Address() netip.Addr
	Listen(ctx context.Context, network, address string) (net.Listener, error)
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
	Dial(ctx context.Context, network, address string) (net.Conn, error)
}

// Params are what one start of the component under test is given. A value
// left empty is not given: the optional part of a command line that holds
// it is left out. Two starts with equal Params are the same start, which is
// how the runner shares one instance among the cases that leave it usable.
type Params struct {
	// NoClaimToken starts a relay without a claim token.
	NoClaimToken bool

	// Claim is the claim address a collector that claims is started
	// against, and Token the claim token it sends there.
	Claim string
	Token string
	// Out, Context, Script and Capture are a collector's output location,
	// build context directory, build script file and capture mode.
	Out     string
	Context string
	Script  string
	Capture string
}

// Endpoint is a relay's claim endpoint and the claim token it was started
// with, empty when it has none.
type Endpoint struct {
	Address string
	Token   string
}

// Instance is one started instance of the component under test.
type Instance interface {
	// Claim is a relay instance's claim endpoint; it is empty for a
	// collector.
	Claim() Endpoint
	// Frames is the harness's end of a relay instance's frame link: a
	// socket that carries one Ethernet frame per datagram, which the build
	// environment brings its own network stack to. It is an error for an
	// instance whose build link is not "frames", and for a collector.
	Frames() (net.Conn, error)
	// ReadBack returns a directory, in the disk layout, of what a
	// collector instance stored. It is called after the session's
	// completion and is an error for a target that declares no read-back.
	ReadBack(ctx context.Context) (string, error)
	// Log is what the component wrote, attached to a failure and never
	// asserted on.
	Log() []byte
	// Exit is how the component ended, or empty while it runs. Like the
	// log, it is attached to a failure and never asserted on.
	Exit() string
	// Stop ends the instance and frees what its start took.
	Stop() error
}

// Attachment is the component under test, as the runner hands it to the
// cases.
type Attachment interface {
	// Declared is what the component declares, by which a case is not
	// applicable.
	Declared() target.Declared
	// Network is where the harness's roles listen and dial on side s. It
	// is an error for a side the component has not.
	Network(s Side) (Network, error)
	// Start starts a fresh instance.
	Start(ctx context.Context, p Params) (Instance, error)
	// Close frees what the attachment holds; every instance has been
	// stopped first.
	Close() error
}

// ErrNoSide is returned by Network for a side the component has not.
var ErrNoSide = errors.New("the component under test has no such side")

// ErrNoFrames is wrapped by Instance.Frames's error for an instance that has
// no frame link.
var ErrNoFrames = errors.New("the instance has no frame link")

// Release is the attachment of a relay's release (the role "release"): the
// files its source gives, and the starts of its binary the cases make. A
// release is not started as a whole, so its Start is an error; a case
// reaches it through runner.T's Release.
type Release interface {
	Attachment
	// Source is the release's source as the target gives it, which a
	// case's failure names.
	Source() string
	// Manifest is the release's manifest, its bytes as its source gives
	// them.
	Manifest(ctx context.Context) ([]byte, error)
	// Open opens the release's file name, relative to its base location.
	Open(ctx context.Context, name string) (io.ReadCloser, error)
	// StartBinary starts the release's binary file name in container mode on
	// the launch interface of relay-release-forms, as a process of this host
	// with this process's privileges, with the loopback interface as its
	// build interface and a claim endpoint on loopback and a claim token of
	// the attachment's, and returns once it serves its claim endpoint: the
	// instance, whose Claim names the endpoint and the token, and the
	// network the endpoint is reached on. A relay reads its build interface
	// when it is claimed (relay-claim CLAIM-54), and a case never claims this
	// one, so the start needs no link, privilege or sandbox. The caller
	// stops the instance.
	StartBinary(ctx context.Context, name string) (Instance, Network, error)
	// RunBinary starts the release's binary file name as StartBinary does,
	// less the value omit names, one of Omissions, and waits for it to exit.
	// It returns the exit status and what the binary wrote to its standard
	// error, or an error when it did not exit within RefuseLimit, after
	// which it was killed.
	RunBinary(ctx context.Context, name, omit string) (status int, stderr []byte, err error)
	// StartVM boots a VM of the release's files, on the links the qemu
	// launcher gives a relay's VM image, with a claim token of the
	// attachment's, and returns once it serves its claim endpoint: the
	// instance, and the network that is both the claimant's side and the
	// relay's upstream. The caller stops the instance.
	StartVM(ctx context.Context, vm VM) (Instance, Network, error)
	// RunVM boots a VM of the release's files as StartVM does, and waits for
	// it to power off by itself, dialling its claim endpoint all the while.
	// It is an error when the VM is still on at the start limit, after which
	// it was killed.
	RunVM(ctx context.Context, vm VM) (VMRun, error)
	// StartImage starts a container of the image in the release's file
	// archive, an OCI image layout, in the Linux sandbox and as the oci
	// launcher starts a relay's image, in container mode with a claim token
	// of the attachment's, and returns once it serves its claim endpoint:
	// the instance, and the network that is both the claimant's side and
	// the relay's upstream. The image is loaded into docker under a name of
	// the harness's own and removed again when the instance stops. The
	// caller stops the instance.
	StartImage(ctx context.Context, archive string) (Instance, Network, error)
	// RunImage starts a container of the image in the release's file
	// archive as StartImage does, but with no claim token and on no
	// network, and waits for it to exit. It returns the relay's exit status
	// and its log, or an error when the container never ran or did not exit
	// within the launch package's RefuseLimit, after which it was removed.
	RunImage(ctx context.Context, archive string) (status int, log []byte, err error)
}

// VM is a virtual machine made of a release's files, as a shape's document
// has a launcher boot it: a Linux direct kernel boot on this host's
// architecture.
type VM struct {
	// Kernel and Initrd are the release's file names.
	Kernel, Initrd string
	MemoryMiB      int
	// Append is the kernel command line, with a qemu target's placeholders
	// and {console}, the machine's serial console.
	Append string
	// Ready is a regular expression: StartVM waits until a line of the
	// console matches it. RunVM does not read it.
	Ready string
	// BuildLink is the build_link the case claims the relay with.
	BuildLink target.BuildLink
}

// VMRun is what RunVM saw of a VM that powered off by itself.
type VMRun struct {
	// Answered says that the claim endpoint accepted a connection.
	Answered bool
	// Exit is how the program that ran the VM ended, and Console what the
	// VM's console and that program wrote.
	Exit    string
	Console []byte
}

// Omissions are the values of the launch interface a start needs, as
// RunBinary's omit names them.
var Omissions = []string{"mode", "claim-addr", "build-if", "token"}
