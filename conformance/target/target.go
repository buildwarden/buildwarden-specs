// Package target reads a target file: the TOML file that describes a
// component under test to the harness. A target file names the component's
// role, the launcher that starts it or reaches it, the host operating systems
// it can run on, and the attachment points the suites need. It names no
// specification and no version: the command that is run says what the
// component is tested against.
//
// The format, key by key:
//
//	name     = "my-relay"                            optional: what a report calls the target, by default the file's path
//	role     = "relay" | "collector" | "release" | "registry" | "client" | "executor"  required
//	os       = ["linux", "darwin", "windows"]        required, the hosts it runs on (not for a release or a registry)
//	launcher = "exec" | "oci" | "qemu" | "vz" | "firecracker" | "external"  required for a relay or a collector alone
//
//	[exec]                                           launcher "exec": a program
//	argv     = ["path", "--flag", "{placeholder}", ["--opt", "{script}"]]
//	env      = { NAME = "value with {placeholders}" }
//	pass_env = ["PATH"]                              the harness's variables it is given
//
//	[oci]                                            launcher "oci": an image
//	runtime  = "docker"                              the container runtime that runs it
//	image    = "buildwarden-relay:conformance"
//	args     = [...]                                 as exec's argv, after the image
//	env      = { ... }
//
//	[qemu]                                           launcher "qemu": a relay's VM image, booted by qemu
//	binary     = "qemu-system-x86_64"                the qemu program
//	machine    = "q35"                               its -machine
//	kernel     = "path/vmlinuz"                      direct kernel boot: the kernel
//	initrd     = "path/initramfs"                    and its initramfs
//	initrd_addr = 0x48000000                         optional: the guest address it is loaded at
//	memory_mib = 256                                 the guest's memory
//	append     = "console=ttyS0 key={token} ..."     the kernel command line
//	ready      = "regular expression"                a console line that says the relay started
//
//	[vz]                                             launcher "vz": a relay's VM image, booted by Apple's framework
//	runner     = "path/vzrun"                        the harness's vzrun, built and signed
//	kernel     = "path/vmlinuz"                      these as [qemu]'s
//	initrd     = "path/initramfs"
//	memory_mib = 512
//	append     = "console=hvc0 key={token} ..."
//	ready      = "regular expression"
//
//	[firecracker]                                    launcher "firecracker": a relay's VM image, booted by firecracker
//	binary     = "path/firecracker"                  the firecracker program
//	kernel     = "path/vmlinuz"                      these as [qemu]'s; the kernel a bzImage or an ELF
//	initrd     = "path/initramfs"
//	memory_mib = 512
//	append     = "console=ttyS0 reboot=k key={token} ..."
//	ready      = "regular expression"
//
//	[external]                                       launcher "external": already running
//	claim    = "host:port"                           a relay: its claim endpoint, or
//	request  = ["program", ...]                      a command that prints a fresh relay's
//	token    = "..."                                 the relay's claim token, if it has one
//	address  = "192.0.2.1"                           the relay's own address, with address_by_launcher
//	upstream = "198.51.100.1"                        where the harness's upstream servers listen
//	url      = "https://..."                         a "listens" collector: its base URL
//	session_token = ["program", ...]                 and a command that prints a session token
//
//	[relay]                                          role "relay"
//	mode     = "host" | "vm" | "container"
//	link     = "frames" | "ip"
//	address_by_launcher = true                       or the table build_link, not both
//	[relay.build_link]                               sent as the claim's build_link
//	prefix = "192.0.2.0/30"; relay = "192.0.2.1"; guest = "192.0.2.2"
//	[relay.segment]                                  host mode, optional: the segment it was started with
//	prefix = "10.100.0.0/30"; relay = "10.100.0.1"; guest = "10.100.0.2"
//	no_resolver_config = true                        optional: it reads no resolver configuration
//	token_required = true                            optional, exec and oci: it cannot start without {token}
//	pre_claim_address = false                        optional, vm mode: its build interface holds no address before the claim
//	kernel_interface = true                          optional, on a frames link: it serves an interface of its own kernel
//
//	[collector]                                      role "collector"
//	attachment = "claims" | "listens"
//	[collector.forms]                                what it can be started as
//	no_script = false; no_context = false; no_bootstrap = false; no_token = false
//	serves_after_completion = false
//	[collector.read_back]                            optional: what it stored
//	dir  = "{out}"                                   a directory in the disk layout, or
//	argv = ["program", "{out}", "{dir}"]             a command that writes one into {dir}
//
//	[release]                                        role "release": a relay's release
//	source = "https://..." | "path"                  its base location, or its manifest
//
//	[registry]                                       role "registry": a driver registry
//	base = "https://..." | "path"                    its base (driver-registry REG-1)
//
//	[client]                                         role "client": what fetches drivers from registries
//	fetch         = ["path", "install", "{name}"]             fetches the newest version
//	fetch_version = ["path", "install", "{name}@{version}"]   fetches the version it is asked for
//	env           = { NAME = "value with {placeholders}" }
//	pass_env      = ["PATH"]                         the harness's variables it is given
//	separator     = ","                              optional: joins several bases in {registries}
//	spec_version  = [1]                              the driver contract versions it speaks
//	prerelease    = false                            optional: its own version has a pre-release
//	timeout       = "30s"                            optional: its bound on a registry file (REG-44)
//
//	[executor]                                       role "executor": what initializes a build environment
//	binary  = "path"                                 the executor, one static file
//	runtime = "docker"                               the container runtime that runs its guests
//
// A release target is files, not a running component: it has no os, no
// launcher and no launcher's table, and names no producer and no digest.
// Its source is an https URL or a path, relative to the file's directory,
// of the release's base location, the directory or URL that holds its
// relay-release.json, or of the manifest itself (relay-release-forms). The
// harness starts the release's binary for this host itself, as a process of
// it, on the binary's launch interface.
//
// A registry target is files too, with no os, launcher or launcher's table.
// Its base is an https URL or the path of a directory, relative to the file's
// directory. The harness reads the registry's own files and no other: never
// what an entry's location names. Over https it trusts the host's roots.
//
// A client target is a program the harness runs to its end, once for each
// step of a case, so it has an os and no launcher: "fetch this driver, from
// these registries, into this directory". Its placeholders are {name}, the
// driver; {version}, in fetch_version alone; {registries}, the bases of the
// step's registries, in order, joined by separator; {dir}, a fresh directory
// under which the client keeps what it fetches; and {ca}, the path of a PEM
// file of the authority of the harness's https origin, which the client must
// trust for that run. Each command line needs each of its placeholders, in
// the command line or in env, {version} in the command line. A run ends with
// status 0 when the client fetched the driver, and with any other when it
// refused. It gets exactly env and the variables pass_env names. Absent,
// separator says that the client takes one registry, prerelease that it is a
// released client, and timeout that its bound is not declared; a timeout is
// below a case's limit.
//
// An executor target is one file, the program that initializes a build
// environment (executor-initialize), so it has no launcher. Its os is
// ["linux"] alone: the harness runs it as root in containers of several Linux
// systems, each beside a stand-in relay, on a network with no way out
// (package executor). binary is relative to the file's directory, a bare name
// too; runtime is looked up in PATH unless it is a path. Both are required,
// with no default.
//
// A key the format does not name is an error, so a misspelt key is never
// silently left out.
//
// A qemu target is a relay's VM image: a kernel and an initramfs that qemu
// boots directly, in the relay's network namespace of the Linux sandbox, or
// on darwin, on a frames link alone, as a process of the host, with one
// virtio NIC per link, the build link's first. Every key of [qemu] but
// initrd_addr is required, with no default. A relative kernel or initrd is
// relative to the file's directory, and binary as an exec program is.
// initrd_addr is the guest address at which qemu's guest-loader device
// places initrd, for a kernel that is not Linux's: on aarch64 qemu ignores
// its own -initrd for one. Without it, initrd is qemu's -initrd. Its append
// holds the placeholders {token}, {upstream_addr}, {upstream_prefix},
// {upstream_mask}, {upstream_gw} and {build_mac}: the claim token; the
// guest's address, prefix length, netmask and gateway on its upstream link,
// which the guest configures; and the MAC address of its build link's NIC.
// {claim} and {build_if} are refused, since the guest owns both. Its ready is
// a regular expression (Go's syntax) that a line of the serial console
// matches once the relay has started; the instance is ready when, after it,
// the claim endpoint accepts a connection. A qemu relay's link is
// "ip", or "frames", the guest's build NIC being one end of the socket whose
// other the harness has. It has a build_link, it declares
// no_resolver_config, since the harness gives a guest no resolver
// configuration, and pre_claim_address = false, since the harness cannot
// address a guest's interface.
//
// A vz target is the same image, a Linux kernel's, on Apple's Virtualization
// framework: its os is ["darwin"] alone, its link "frames", both NICs being
// sockets, and it declares kernel_interface = true, since what the framework
// boots here is a Linux image. Every key of [vz] is required, with no
// default. runner is the program built from the harness's vzrun directory,
// signed with its entitlement; it is found as binary is, and it, not the
// file, is what gives the VM its one CPU, its entropy device and its serial
// console (hvc0). The other keys are [qemu]'s of the same name, with its
// placeholders, and the relay declares what a qemu one does.
//
// A firecracker target is the same image under firecracker, on KVM: its os
// is ["linux"] alone, the one system firecracker runs on, and its link
// "ip", since firecracker opens each NIC as a tap by its name and takes no
// socket. Every key of [firecracker] is required, with no default. binary is
// the firecracker program, found as qemu's is; kernel is what firecracker's
// boot source takes, a bzImage or an ELF; the other keys are [qemu]'s of the
// same name, with its placeholders, and firecracker adds words of its own to
// the kernel command line (its devices, pci=off). The VM has one CPU, an
// entropy device and the serial console (ttyS0), and the relay declares what
// a qemu one does.
//
// pre_claim_address = false declares that a vm-mode relay's build
// interface holds no address before the claim (relay-claim CLAIM-38): the
// sandbox puts none on it, and a claim without a build_link is then
// expected to be refused. Its default, true, is the address the sandbox
// puts on an exec or oci relay's build interface. It is given for an "ip"
// link, or by a qemu relay on either, or by a vz or firecracker relay.
//
// kernel_interface = true declares that a relay on a frames link does not
// read the link's frames itself: they reach a network card of its own
// kernel, Linux's in a VM image, and the relay serves that kernel's
// interface. The requirements on a relay that reads the frames
// (relay-guest-api GUEST-4 to GUEST-7) are then not ones it has, and their
// cases are not applicable, and those on a relay on a kernel interface
// (GUEST-2, and DNS over TCP, GUEST-12) are: their cases run as on an "ip"
// link. Every other case runs as on any frames link. It is an error on an
// "ip" link, which is a kernel interface already. Its default is false.
//
// A relay target whose launcher is exec or oci is started in the Linux
// sandbox (package sandbox), or on darwin, an exec relay on a frames link
// alone, as a process of the host (package launch); either chooses its
// claim endpoint: its command
// line holds {claim}, outside an optional group or in a variable of its env;
// its build_link and its segment are outside the ranges the sandbox uses;
// and an oci relay's link is "ip". The sandbox gives an exec relay a frames
// link as its file descriptor 3, and names an "ip" build link's relay end in
// {build_if}, which a relay on a frames link or an external one cannot hold.
//
// no_resolver_config declares that the relay reads no resolver
// configuration of its platform, so that the sandbox's is not one it has:
// the cases for a claim with no upstream_dns then expect a refusal.
// token_required declares that the relay cannot start without a claim
// token, wherever its command line or env holds {token}, which it must:
// a token given in a variable of env is otherwise one the harness may leave
// out.
package target

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// The values each enumerated key takes. Roles, launchers and attachments are
// not closed sets of the format: a later harness may know more, and a file
// that names one this harness does not know is an error that lists the ones
// it does.
var (
	Roles       = []string{"relay", "collector", "release", "registry", "client", "executor"}
	Launchers   = []string{"exec", "oci", "qemu", "vz", "firecracker", "external"}
	OSes        = []string{"linux", "darwin", "windows"}
	Modes       = []string{"host", "vm", "container"}
	Links       = []string{"frames", "ip"}
	Attachments = []string{"claims", "listens"}
)

// File is what a target file says.
type File struct {
	// Path is the file the target was read from. Relative program paths in
	// it are relative to the file's directory.
	Path string `toml:"-"`

	// Name is what a report calls the target. Empty, it is Path.
	Name     string   `toml:"name"`
	Role     string   `toml:"role"`
	OS       []string `toml:"os"`
	Launcher string   `toml:"launcher"`

	Exec *Exec `toml:"exec"`
	OCI  *OCI  `toml:"oci"`
	QEMU *QEMU `toml:"qemu"`
	VZ   *VZ   `toml:"vz"`
	// Firecracker is the firecracker launcher's table.
	Firecracker *Firecracker `toml:"firecracker"`
	External    *External    `toml:"external"`

	Relay     *Relay     `toml:"relay"`
	Collector *Collector `toml:"collector"`
	Release   *Release   `toml:"release"`
	Registry  *Registry  `toml:"registry"`
	Client    *Client    `toml:"client"`
	Executor  *Executor  `toml:"executor"`
}

// Release is what a release target names: where the release is.
type Release struct {
	// Source is an https URL or a path, relative to the target file's
	// directory, of the release's base location or of its manifest.
	Source string `toml:"source"`
}

// Exec is the exec launcher's table: the program that is the component, run
// with exactly the environment it names.
type Exec struct {
	Argv Argv              `toml:"argv"`
	Env  map[string]string `toml:"env"`
	// PassEnv names variables of the harness's own environment that the
	// program is given as well, such as PATH or, on Windows, SYSTEMROOT.
	// Nothing else of the harness's environment reaches it.
	PassEnv []string `toml:"pass_env"`
}

// OCI is the oci launcher's table: an image run by the container runtime it
// names. The harness has no default runtime.
type OCI struct {
	Runtime string            `toml:"runtime"`
	Image   string            `toml:"image"`
	Args    Argv              `toml:"args"`
	Env     map[string]string `toml:"env"`
}

// QEMU is the qemu launcher's table: a relay's VM image, a kernel and an
// initramfs, booted directly by the qemu program it names. Every key but
// InitrdAddr is required.
type QEMU struct {
	Binary  string `toml:"binary"`
	Machine string `toml:"machine"`
	Kernel  string `toml:"kernel"`
	Initrd  string `toml:"initrd"`
	// InitrdAddr, when it is given, is the guest address at which qemu's
	// guest-loader places Initrd, in place of -initrd.
	InitrdAddr *int64 `toml:"initrd_addr"`
	MemoryMiB  int    `toml:"memory_mib"`
	// Append is the kernel command line, with the placeholders of
	// guestPlaceholders.
	Append string `toml:"append"`
	// Ready is a regular expression that a line of the serial console
	// matches once the relay serves its claim endpoint.
	Ready string `toml:"ready"`
}

// VZ is the vz launcher's table: a relay's VM image, a Linux kernel and an
// initramfs, booted by the harness's runner (vzrun) under Apple's
// Virtualization framework. Every key is required, and each but Runner is
// QEMU's of the same name.
type VZ struct {
	Runner    string `toml:"runner"`
	Kernel    string `toml:"kernel"`
	Initrd    string `toml:"initrd"`
	MemoryMiB int    `toml:"memory_mib"`
	Append    string `toml:"append"`
	Ready     string `toml:"ready"`
}

// Firecracker is the firecracker launcher's table: a relay's VM image, a
// Linux kernel and an initramfs, booted by the firecracker program it names.
// Every key is required, and each but Binary is QEMU's of the same name;
// Kernel is a bzImage or an ELF, as firecracker's boot source takes.
type Firecracker struct {
	Binary    string `toml:"binary"`
	Kernel    string `toml:"kernel"`
	Initrd    string `toml:"initrd"`
	MemoryMiB int    `toml:"memory_mib"`
	Append    string `toml:"append"`
	Ready     string `toml:"ready"`
}

// External is the external launcher's table: a component that is already
// running, given by its addresses.
type External struct {
	// Claim is a relay's claim endpoint, host:port. With it the target is
	// one relay, which allows only the cases that do not end it.
	Claim string `toml:"claim"`
	// Request is a command that asks for a fresh relay and prints its claim
	// endpoint, host:port, as the first line of its standard output.
	Request []string `toml:"request"`
	// Token is the relay's claim token, when it was started with one.
	Token string `toml:"token"`
	// Address is the relay's own address on its build link, given when
	// whoever started it assigned it (Relay.AddressByLauncher).
	Address string `toml:"address"`
	// Upstream is the address of this host, reachable from the relay, on
	// which the harness's resolver and origin servers listen.
	Upstream string `toml:"upstream"`
	// URL is a "listens" collector's base URL.
	URL string `toml:"url"`
	// SessionToken is a command that prints a session token for a
	// "listens" collector, one for each case.
	SessionToken []string `toml:"session_token"`
}

// Relay is what a relay target declares.
type Relay struct {
	// Mode is the relay's mode, which selects the cases whose expected
	// result differs by mode.
	Mode string `toml:"mode"`
	// Link is the kind of its build link: "frames", a socket carrying one
	// Ethernet frame per datagram, or "ip", a kernel interface.
	Link string `toml:"link"`
	// BuildLink is what the harness sends as the claim's build_link.
	BuildLink *BuildLink `toml:"build_link"`
	// AddressByLauncher says that the relay's address is assigned by its
	// launcher, and the harness sends no build_link.
	AddressByLauncher bool `toml:"address_by_launcher"`
	// Segment is the segment a host-mode relay was started with, on which
	// it builds its link for a claim without a build_link, such as the Go
	// relay's -subnet. Absent, the relay was started without one, and
	// refuses such a claim (relay-claim CLAIM-39).
	Segment *BuildLink `toml:"segment"`
	// NoResolverConfig declares that the relay reads no resolver
	// configuration of its platform (relay-claim CLAIM-32).
	NoResolverConfig bool `toml:"no_resolver_config"`
	// TokenRequired declares that the relay cannot be started without a
	// claim token, which its command line or env gives as {token}.
	TokenRequired bool `toml:"token_required"`
	// PreClaimAddress, when it is given as false, declares that a vm-mode
	// relay's build interface holds no address before the claim
	// (relay-claim CLAIM-38). Absent, it is true.
	PreClaimAddress *bool `toml:"pre_claim_address"`
	// KernelInterface declares that the relay serves an interface of its
	// own kernel although its build link is a frames link: that kernel
	// reads the frames, not the relay (relay-guest-api GUEST-2, and not
	// GUEST-4 to GUEST-7).
	KernelInterface bool `toml:"kernel_interface"`
}

// HasPreClaimAddress is what pre_claim_address declares, true when it is
// absent.
func (r *Relay) HasPreClaimAddress() bool { return r.PreClaimAddress == nil || *r.PreClaimAddress }

// BuildLink is a claim's build_link: the segment's network and the relay's
// and the build environment's addresses on it.
type BuildLink struct {
	Prefix string `toml:"prefix"`
	Relay  string `toml:"relay"`
	Guest  string `toml:"guest"`
}

// Collector is what a collector target declares.
type Collector struct {
	// Attachment is how the harness's relay reaches the collector:
	// "claims", the collector is also the claimant and is started against
	// a claim address; or "listens", it is already serving at a base URL.
	Attachment string `toml:"attachment"`
	// Forms are what it can be started as.
	Forms Forms `toml:"forms"`
	// ReadBack, when given, is how the harness reads what the collector
	// stored, after the session's completion.
	ReadBack *ReadBack `toml:"read_back"`
}

// Forms are the forms a collector can be started as. For the script and the
// context the harness starts the form without one by leaving out the
// optional group of the command line that holds its placeholder; the others
// are what the collector is as its command line starts it.
type Forms struct {
	NoScript              bool `toml:"no_script"`
	NoContext             bool `toml:"no_context"`
	NoBootstrap           bool `toml:"no_bootstrap"`
	NoToken               bool `toml:"no_token"`
	ServesAfterCompletion bool `toml:"serves_after_completion"`
}

// ReadBack is a collector's read-back: a directory in the disk layout, or a
// command that writes one into the directory {dir}.
type ReadBack struct {
	Dir  string   `toml:"dir"`
	Argv []string `toml:"argv"`
}

// Read reads and checks the target file at path.
func Read(path string) (File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return File{}, fmt.Errorf("target file: %w", err)
	}
	return Parse(path, string(b))
}

// Parse decodes and checks a target file's text; path is the file it was
// read from, named in errors and the base of relative program paths.
func Parse(path, text string) (File, error) {
	var f File
	md, err := toml.Decode(text, &f)
	if err == nil {
		err = undecoded(md)
	}
	if err == nil {
		err = f.check()
	}
	if err != nil {
		return File{}, fmt.Errorf("target file %s: %w", path, err)
	}
	f.Path = path
	return f, nil
}

func undecoded(md toml.MetaData) error {
	keys := md.Undecoded()
	if len(keys) == 0 {
		return nil
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	k := keys[0]
	switch k[len(k)-1] {
	case "specification", "specifications", "spec", "version", "versions":
		return fmt.Errorf("key %q: a target file names no specification and no version; the command that is run says what the component is tested against", k.String())
	}
	return fmt.Errorf("key %q is not one the target-file format names", k.String())
}

func oneOf(key, value string, known []string) error {
	list := strings.Join(known, ", ")
	switch {
	case value == "":
		return fmt.Errorf("%s is missing; it is one of %s", key, list)
	case !slices.Contains(known, value):
		return fmt.Errorf("%s %q is not one this harness knows (%s)", key, value, list)
	}
	return nil
}

func (f File) check() error {
	if err := oneOf("role", f.Role, Roles); err != nil {
		return err
	}
	for _, t := range []struct {
		role  string
		given bool
	}{{"release", f.Release != nil}, {"registry", f.Registry != nil}, {"client", f.Client != nil}, {"executor", f.Executor != nil}} {
		if t.given && f.Role != t.role {
			return fmt.Errorf("the table [%s] is for %s target, and this target's role is %s", t.role, a(t.role), f.Role)
		}
	}
	switch f.Role {
	case "release":
		return f.checkRelease()
	case "registry", "client", "executor":
		if f.Relay != nil || f.Collector != nil {
			return fmt.Errorf("the tables [relay] and [collector] are for a running component, and this target's role is %s", f.Role)
		}
		if f.Role == "registry" {
			return f.checkRegistry()
		}
	}
	if len(f.OS) == 0 {
		return fmt.Errorf("os is missing; it lists the host operating systems the target runs on, of %s", strings.Join(OSes, ", "))
	}
	for i, o := range f.OS {
		if err := oneOf("os", o, OSes); err != nil {
			return err
		}
		if slices.Contains(f.OS[:i], o) {
			return fmt.Errorf("os names %q twice", o)
		}
	}
	switch f.Role {
	case "client":
		return f.checkClient()
	case "executor":
		return f.checkExecutor()
	}
	if err := oneOf("launcher", f.Launcher, Launchers); err != nil {
		return err
	}
	tables := map[string]bool{"exec": f.Exec != nil, "oci": f.OCI != nil, "qemu": f.QEMU != nil, "vz": f.VZ != nil, "firecracker": f.Firecracker != nil, "external": f.External != nil}
	for _, l := range Launchers {
		switch {
		case l == f.Launcher && !tables[l]:
			return fmt.Errorf("launcher %q needs the table [%s]", l, l)
		case l != f.Launcher && tables[l]:
			return fmt.Errorf("the table [%s] is for launcher %q, and this target's launcher is %q", l, l, f.Launcher)
		}
	}
	switch f.Role {
	case "relay":
		if f.Collector != nil {
			return errors.New("the table [collector] is for a collector target, and this target's role is relay")
		}
		return f.checkRelay()
	default:
		if f.Relay != nil {
			return errors.New("the table [relay] is for a relay target, and this target's role is collector")
		}
		return f.checkCollector()
	}
}

// checkRelease checks a release target: a source, and nothing of a
// running component's.
func (f File) checkRelease() error {
	switch {
	case len(f.OS) > 0:
		return errors.New("a release target has no os: it is files, and the harness starts its binary for this host itself")
	case f.Launcher != "" || f.Exec != nil || f.OCI != nil || f.QEMU != nil || f.VZ != nil || f.Firecracker != nil || f.External != nil:
		return errors.New("a release target has no launcher and no launcher's table: the harness starts the release's binary on its launch interface itself")
	case f.Relay != nil || f.Collector != nil:
		return errors.New("the tables [relay] and [collector] are for a running component, and this target's role is release")
	case f.Release == nil:
		return errors.New("a release target needs the table [release], with source, the release's base location or its manifest")
	}
	src := f.Release.Source
	switch {
	case src == "":
		return errors.New("release.source is missing: an https URL or a path of the release's base location or of its manifest")
	case strings.Contains(src, "://") && !strings.HasPrefix(src, "https://"):
		return fmt.Errorf("release.source %q is a URL that is not https; a source is an https URL or a path", src)
	}
	return nil
}

func (f File) checkRelay() error {
	r := f.Relay
	if r == nil {
		return errors.New("a relay target needs the table [relay]")
	}
	if err := oneOf("relay.mode", r.Mode, Modes); err != nil {
		return err
	}
	if err := oneOf("relay.link", r.Link, Links); err != nil {
		return err
	}
	switch {
	case r.BuildLink == nil && !r.AddressByLauncher:
		return errors.New("[relay] needs the table build_link, which the harness sends as the claim's build_link, or address_by_launcher = true")
	case r.BuildLink != nil && r.AddressByLauncher:
		return errors.New("[relay] has both build_link and address_by_launcher; it is one or the other")
	case r.BuildLink != nil:
		if err := r.BuildLink.check("relay.build_link"); err != nil {
			return err
		}
	}
	if !r.HasPreClaimAddress() {
		switch {
		case r.Mode != "vm":
			return fmt.Errorf("relay.pre_claim_address is a vm-mode relay's, and this relay's mode is %q", r.Mode)
		// A qemu or vz relay's build link is its guest's NIC on either kind
		// of link, and the harness addresses it on neither. A firecracker
		// relay's is too, and its own check refuses a link that is not "ip",
		// naming why.
		case (r.Link != "ip" && !slices.Contains([]string{"qemu", "vz", "firecracker"}, f.Launcher)) || r.BuildLink == nil:
			return errors.New("relay.pre_claim_address = false is for a relay on an \"ip\" link with a build_link, the build interface that a claim with one addresses")
		}
	}
	if r.KernelInterface && r.Link != "frames" {
		return fmt.Errorf("relay.kernel_interface = true is for a relay on a \"frames\" link whose own kernel reads the frames, and this relay's relay.link is %q", r.Link)
	}
	if r.Segment != nil {
		if r.Mode != "host" {
			return fmt.Errorf("relay.segment is a host-mode relay's, and this relay's mode is %q", r.Mode)
		}
		if err := r.Segment.check("relay.segment"); err != nil {
			return err
		}
	}
	switch f.Launcher {
	case "exec":
		if err := checkArgv("exec.argv", f.Exec.Argv, f.Exec.Env, relayPlaceholders, true); err != nil {
			return err
		}
		return f.checkRelayStart(f.Exec.Argv, f.Exec.Env)
	case "oci":
		if err := checkOCI(f.OCI); err != nil {
			return err
		}
		if err := checkArgv("oci.args", f.OCI.Args, f.OCI.Env, relayPlaceholders, false); err != nil {
			return err
		}
		return f.checkRelayStart(f.OCI.Args, f.OCI.Env)
	case "qemu":
		return f.checkQEMU()
	case "vz":
		return f.checkVZ()
	case "firecracker":
		return f.checkFirecracker()
	}
	if r.TokenRequired {
		return errors.New("relay.token_required is for a relay the harness starts, with {token} in its command line or env; an external relay's token is external.token")
	}
	e := f.External
	if e.URL != "" || len(e.SessionToken) > 0 {
		return errors.New("external.url and external.session_token are for a collector that listens, and this target is a relay")
	}
	switch {
	case e.Claim == "" && len(e.Request) == 0:
		return errors.New("an external relay needs external.claim, its claim endpoint, or external.request, a command that prints a fresh relay's")
	case e.Claim != "" && len(e.Request) > 0:
		return errors.New("external has both claim and request; it is one or the other")
	case e.Claim != "":
		if err := hostPort("external.claim", e.Claim); err != nil {
			return err
		}
	default:
		if err := plainArgv("external.request", e.Request, nil); err != nil {
			return err
		}
	}
	if r.Link == "frames" {
		return errors.New("an external relay's relay.link must be \"ip\": a frames link is a socket that the relay's launcher hands it")
	}
	if _, err := addr("external.upstream", e.Upstream); err != nil {
		return err
	}
	switch {
	case r.AddressByLauncher:
		if _, err := addr("external.address", e.Address); err != nil {
			return fmt.Errorf("%w (an external relay with address_by_launcher names its own address)", err)
		}
	case e.Address != "":
		return errors.New("external.address is for a relay with address_by_launcher; this relay's address is relay.build_link.relay")
	}
	return nil
}

// checkRelayStart checks what an exec or oci relay's command line and env
// hold against what its [relay] declares: {build_if} names the relay's end
// of an "ip" build link, so a frames link cannot give it, and token_required
// needs {token} somewhere to give.
func (f File) checkRelayStart(argv Argv, env map[string]string) error {
	var names []string
	for _, a := range argv {
		for _, w := range a.Words {
			names = append(names, placeholderNames(w)...)
		}
	}
	for _, v := range env {
		names = append(names, placeholderNames(v)...)
	}
	if f.Relay.Link == "frames" && slices.Contains(names, "build_if") {
		return errors.New("{build_if} names the relay's interface of an \"ip\" build link, and this relay's relay.link is \"frames\", a socket it is handed as its file descriptor 3")
	}
	if f.Relay.TokenRequired && !slices.Contains(names, "token") {
		return errors.New("relay.token_required is declared, and the command line and env hold no {token} to give the relay its claim token")
	}
	return nil
}

// checkQEMU checks a qemu relay: its table and what its [relay] must
// declare.
func (f File) checkQEMU() error {
	q := f.QEMU
	if err := required("qemu", q.MemoryMiB, [][2]string{
		{"binary", q.Binary}, {"machine", q.Machine}, {"kernel", q.Kernel},
		{"initrd", q.Initrd}, {"append", q.Append}, {"ready", q.Ready},
	}); err != nil {
		return err
	}
	if q.InitrdAddr != nil && *q.InitrdAddr <= 0 {
		return fmt.Errorf("qemu.initrd_addr %d is not a guest address, which is above 0", *q.InitrdAddr)
	}
	if err := checkText("qemu.binary", q.Binary, nil); err != nil {
		return err
	}
	return f.checkGuest("qemu", q.Append, q.Ready)
}

// checkVZ checks a vz relay: its table, the one host and link it can be on,
// and what its [relay] must declare.
func (f File) checkVZ() error {
	z := f.VZ
	if err := required("vz", z.MemoryMiB, [][2]string{
		{"runner", z.Runner}, {"kernel", z.Kernel}, {"initrd", z.Initrd},
		{"append", z.Append}, {"ready", z.Ready},
	}); err != nil {
		return err
	}
	if err := checkText("vz.runner", z.Runner, nil); err != nil {
		return err
	}
	switch {
	case !slices.Equal(f.OS, []string{"darwin"}):
		return fmt.Errorf("a vz relay's os is [\"darwin\"] alone, the one system that has Apple's Virtualization framework, and this target's is %q", f.OS)
	case f.Relay.Link != "frames":
		return fmt.Errorf("a vz relay's relay.link is \"frames\", its guest's NICs being sockets, and this relay's is %q", f.Relay.Link)
	case !f.Relay.KernelInterface:
		return errors.New("a vz relay declares relay.kernel_interface = true: its image is a Linux one, whose kernel reads the frames")
	}
	return f.checkGuest("vz", z.Append, z.Ready)
}

// checkFirecracker checks a firecracker relay: its table, the one system
// and link it can be on, and what its [relay] must declare.
func (f File) checkFirecracker() error {
	c := f.Firecracker
	if err := required("firecracker", c.MemoryMiB, [][2]string{
		{"binary", c.Binary}, {"kernel", c.Kernel}, {"initrd", c.Initrd},
		{"append", c.Append}, {"ready", c.Ready},
	}); err != nil {
		return err
	}
	if err := checkText("firecracker.binary", c.Binary, nil); err != nil {
		return err
	}
	switch {
	case !slices.Equal(f.OS, []string{"linux"}):
		return fmt.Errorf("a firecracker relay's os is [\"linux\"] alone, the one system firecracker runs on, and this target's is %q", f.OS)
	case f.Relay.Link != "ip":
		return fmt.Errorf("a firecracker relay's relay.link is \"ip\", firecracker opening its NICs as taps by name, and this relay's is %q", f.Relay.Link)
	}
	return f.checkGuest("firecracker", c.Append, c.Ready)
}

// required is an error for the first of a guest launcher's keys, each a name
// and its value, or its memory_mib, that the table does not give.
func required(table string, memoryMiB int, keys [][2]string) error {
	for _, k := range keys {
		if k[1] == "" {
			return fmt.Errorf("%s.%s is missing; every key of [%s] is required, with no default", table, k[0], table)
		}
	}
	if memoryMiB <= 0 {
		return fmt.Errorf("%s.memory_mib is missing; every key of [%s] is required, with no default: the guest's memory in MiB, above 0", table, table)
	}
	return nil
}

// checkGuest checks what the launchers of a guest, qemu, vz and
// firecracker, have in common: its kernel command line and ready pattern,
// the table's append and ready, and what its [relay] must declare of a guest
// the harness boots.
func (f File) checkGuest(launcher, appendLine, ready string) error {
	r := f.Relay
	for _, n := range placeholderNames(appendLine) {
		if n == "claim" || n == "build_if" {
			return fmt.Errorf("%s.append holds {%s}, which a %s relay's init sets itself: the claim endpoint is at {upstream_addr}, port %d, and the build interface is the guest's first NIC", launcher, n, launcher, 8301)
		}
	}
	if err := checkText(launcher+".append", appendLine, guestPlaceholders); err != nil {
		return err
	}
	if _, err := regexp.Compile(ready); err != nil {
		return fmt.Errorf("%s.ready %q is not a regular expression: %w", launcher, ready, err)
	}
	switch {
	case r.BuildLink == nil:
		return fmt.Errorf("a %s relay needs relay.build_link: the harness cannot assign a guest's address, so address_by_launcher is not one it can have", launcher)
	case r.HasPreClaimAddress():
		return fmt.Errorf("a %s relay declares relay.pre_claim_address = false: the harness cannot put an address on a guest's interface", launcher)
	case !r.NoResolverConfig:
		return fmt.Errorf("a %s relay declares relay.no_resolver_config = true: the harness gives a guest no resolver configuration", launcher)
	case r.TokenRequired && !slices.Contains(placeholderNames(appendLine), "token"):
		return fmt.Errorf("relay.token_required is declared, and %s.append holds no {token} to give the relay its claim token", launcher)
	}
	return nil
}

func (f File) checkCollector() error {
	c := f.Collector
	if c == nil {
		return errors.New("a collector target needs the table [collector]")
	}
	if err := oneOf("collector.attachment", c.Attachment, Attachments); err != nil {
		return err
	}
	if c.ReadBack != nil {
		rb := c.ReadBack
		switch {
		case rb.Dir == "" && len(rb.Argv) == 0:
			return errors.New("collector.read_back needs dir, a directory in the disk layout, or argv, a command that writes one into {dir}")
		case rb.Dir != "" && len(rb.Argv) > 0:
			return errors.New("collector.read_back has both dir and argv; it is one or the other")
		case rb.Dir != "":
			if err := checkText("collector.read_back.dir", rb.Dir, []string{"out"}); err != nil {
				return err
			}
		default:
			if err := plainArgv("collector.read_back.argv", rb.Argv, []string{"out", "dir"}); err != nil {
				return err
			}
		}
	}
	if c.Attachment == "listens" {
		if f.Launcher != "external" {
			return fmt.Errorf("a collector that listens is already serving, so its launcher is \"external\", not %q", f.Launcher)
		}
		e := f.External
		if e.Claim != "" || len(e.Request) > 0 || e.Token != "" || e.Address != "" || e.Upstream != "" {
			return errors.New("external.claim, request, token, address and upstream are for a relay; a collector that listens has url and session_token")
		}
		if e.URL == "" {
			return errors.New("a collector that listens needs external.url, its base URL")
		}
		return plainArgv("external.session_token", e.SessionToken, nil)
	}
	var argv Argv
	var env map[string]string
	switch f.Launcher {
	case "exec":
		if err := checkArgv("exec.argv", f.Exec.Argv, f.Exec.Env, collectorPlaceholders, true); err != nil {
			return err
		}
		argv, env = f.Exec.Argv, f.Exec.Env
	case "oci":
		if err := checkOCI(f.OCI); err != nil {
			return err
		}
		if err := checkArgv("oci.args", f.OCI.Args, f.OCI.Env, collectorPlaceholders, false); err != nil {
			return err
		}
		argv, env = f.OCI.Args, f.OCI.Env
	default:
		return errors.New("a collector that claims is started against a claim address, so its launcher is \"exec\" or \"oci\", not \"external\"")
	}
	where := map[string]string{}
	for _, a := range argv {
		for _, w := range a.Words {
			for _, n := range placeholderNames(w) {
				if a.Optional {
					where[n] += "o"
				} else {
					where[n] += "r"
				}
			}
		}
	}
	for _, v := range env {
		for _, n := range placeholderNames(v) {
			where[n] += "r"
		}
	}
	if where["claim"] == "" {
		return errors.New("a collector that claims is started against the harness's claim address, so its command line holds {claim}")
	}
	for _, p := range []struct {
		name string
		no   bool
		key  string
	}{
		{"script", c.Forms.NoScript, "no_script"},
		{"context", c.Forms.NoContext, "no_context"},
	} {
		w := where[p.name]
		switch {
		case w == "":
			return fmt.Errorf("the command line holds no {%s}, so the harness cannot give the collector a %s", p.name, p.name)
		case p.no && strings.Contains(w, "r"):
			return fmt.Errorf("collector.forms.%s is declared, so {%s} is only in optional groups of the command line, which the harness leaves out to start it without one", p.key, p.name)
		case !p.no && strings.Contains(w, "o"):
			return fmt.Errorf("{%s} is in an optional group, which is how a collector is started without one; declare collector.forms.%s or move it out of the group", p.name, p.key)
		}
	}
	return nil
}

func checkOCI(o *OCI) error {
	switch {
	case o.Runtime == "":
		return errors.New("oci.runtime is missing: an oci target names the container runtime that runs it, and the harness has no default")
	case o.Image == "":
		return errors.New("oci.image is missing")
	}
	return nil
}

// check refuses a segment that is not a network with both addresses inside
// it; key is the table it was given as, which the error names.
func (b *BuildLink) check(key string) error {
	p, err := netip.ParsePrefix(b.Prefix)
	if err != nil {
		return fmt.Errorf("%s.prefix %q is not a network in CIDR form", key, b.Prefix)
	}
	for _, a := range []struct{ key, v string }{{"relay", b.Relay}, {"guest", b.Guest}} {
		ip, err := addr(key+"."+a.key, a.v)
		if err != nil {
			return err
		}
		if !p.Contains(ip) {
			return fmt.Errorf("%s.%s %s is not inside prefix %s", key, a.key, a.v, b.Prefix)
		}
	}
	return nil
}

func addr(key, v string) (netip.Addr, error) {
	if v == "" {
		return netip.Addr{}, fmt.Errorf("%s is missing", key)
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%s %q is not an IP address", key, v)
	}
	return a, nil
}

func hostPort(key, v string) error {
	if host, port, err := net.SplitHostPort(v); err != nil || host == "" || port == "" {
		return fmt.Errorf("%s %q is not host:port", key, v)
	}
	return nil
}

// a is the role with its article.
func a(role string) string {
	if role == "executor" {
		return "an " + role
	}
	return "a " + role
}
