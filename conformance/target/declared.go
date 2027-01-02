package target

import "slices"

// Declared is what a component under test declares to the cases: the
// state a case is not applicable by. A case is reported not applicable only
// for what is here, never for what happened when it ran. A target file
// gives it through File.Declared; an attachment with no target file behind
// it (the harness's own roles under go test) builds it itself.
type Declared struct {
	// Role is the role of the component under test.
	Role string
	// Launcher names the launcher, or is empty where no launcher stands
	// behind the attachment. A registry, which has none, has the form of its
	// base here for the report: directory or https.
	Launcher string

	// Mode, Link, BuildLink, AddressByLauncher and Segment are a relay's:
	// see Relay.
	Mode              string
	Link              string
	BuildLink         *BuildLink
	AddressByLauncher bool
	Segment           *BuildLink
	// Address is the relay's own address on its build link where its
	// launcher assigns it (AddressByLauncher), and empty where the harness
	// cannot know it before a lease. A case on an "ip" link connects to it,
	// or to BuildLink's relay.
	Address string
	// ResolverConfig says that the relay is started with a resolver
	// configuration the harness gives it, which the cases for an absent
	// upstream_dns need. An external relay is not, and nor is one whose
	// file declares no_resolver_config; NoResolverConfig says the latter:
	// the relay reads no resolver configuration at all.
	ResolverConfig   bool
	NoResolverConfig bool
	// ClaimToken says whether the relay can be started with a claim token,
	// and NoClaimToken whether it can be started without one. A relay whose
	// file declares token_required cannot be, wherever its {token} is.
	ClaimToken   bool
	NoClaimToken bool
	// NoPreClaimAddress says that a vm-mode relay's build interface holds
	// no address before the claim (relay-claim CLAIM-38), as a file that
	// declares pre_claim_address = false does.
	NoPreClaimAddress bool
	// KernelInterface says that the relay serves an interface of its own
	// kernel although Link is "frames": see Relay.
	KernelInterface bool

	// Attachment, Forms, Capture and ReadBack are a collector's: see
	// Collector. Capture says that the harness can choose its capture mode.
	Attachment string
	Forms      Forms
	Capture    bool
	ReadBack   bool

	// Binary is a release's: the name of its file of a binary for this
	// host's platform whose entry lists the mode container, as its manifest
	// states it, or empty when it has none. The launch cases need it.
	Binary string
	// Shapes are the shape entries of the release's manifest, and Boots says
	// that the attachment can boot a VM of the release's files on this host.
	// ManifestUnread says that the manifest could not be read or decoded, so
	// that Binary and Shapes say nothing: a case that goes by them runs
	// all the same, and fails with the reason, rather than be not applicable.
	Shapes         []ReleaseShape
	Boots          bool
	ManifestUnread bool
	// Containers says that the attachment can start a container of an
	// image among the release's files on this host: in the Linux sandbox,
	// with docker, whose absence is then an error and not a reason for a
	// case to be not applicable.
	Containers bool

	// Client is a client's own table: its Separator, Prerelease, SpecVersion
	// and Timeout are what its cases go by.
	Client *Client

	// FreshInstances says that the harness can have a fresh instance for
	// each case that ends one. Without it the target is one instance, and
	// a case that ends its instance is not applicable.
	FreshInstances bool
}

// ReleaseShape is a shape entry of a release's manifest: its name and the
// platform it is for.
type ReleaseShape struct{ Name, OS, Arch string }

// Declared is what the file declares.
func (f File) Declared() Declared {
	d := Declared{Role: f.Role, Launcher: f.Launcher}
	var argv Argv
	var env map[string]string
	switch f.Launcher {
	case "exec":
		argv, env = f.Exec.Argv, f.Exec.Env
		d.FreshInstances = true
	case "oci":
		argv, env = f.OCI.Args, f.OCI.Env
		d.FreshInstances = true
	case "qemu":
		// The kernel command line is one word to the placeholders: each
		// is required.
		argv = Argv{{Words: []string{f.QEMU.Append}}}
		d.FreshInstances = true
	case "vz":
		argv = Argv{{Words: []string{f.VZ.Append}}} // as qemu's
		d.FreshInstances = true
	case "firecracker":
		argv = Argv{{Words: []string{f.Firecracker.Append}}} // as qemu's
		d.FreshInstances = true
	case "external":
		d.FreshInstances = len(f.External.Request) > 0
	}
	switch f.Role {
	case "release", "registry":
		// A release's cases start what they need themselves, and a
		// registry's start nothing.
		d.FreshInstances = true
	case "executor":
		// An executor is run in guests that its cases start, each fresh.
		d.Launcher, d.FreshInstances = f.Executor.Runtime, true
	case "client":
		// A client is started as a process, for each step of a case.
		d.Launcher, d.FreshInstances, d.Client = "exec", true, f.Client
	}
	// required are the placeholders a start cannot leave without a value.
	var names, required []string
	for _, a := range argv {
		for _, w := range a.Words {
			names = append(names, placeholderNames(w)...)
			if !a.Optional {
				required = append(required, placeholderNames(w)...)
			}
		}
	}
	for _, v := range env {
		names = append(names, placeholderNames(v)...)
	}
	if r := f.Relay; r != nil {
		d.Mode, d.Link, d.BuildLink, d.AddressByLauncher, d.Segment = r.Mode, r.Link, r.BuildLink, r.AddressByLauncher, r.Segment
		d.NoResolverConfig = r.NoResolverConfig
		d.NoPreClaimAddress = !r.HasPreClaimAddress()
		d.KernelInterface = r.KernelInterface
		if f.Launcher == "external" {
			d.Address = f.External.Address
			d.ClaimToken = f.External.Token != ""
			d.NoClaimToken = !d.ClaimToken
		} else {
			d.ResolverConfig = !r.NoResolverConfig
			d.ClaimToken = slices.Contains(names, "token")
			d.NoClaimToken = !slices.Contains(required, "token") && !r.TokenRequired
		}
	}
	if c := f.Collector; c != nil {
		d.Attachment, d.Forms, d.ReadBack = c.Attachment, c.Forms, c.ReadBack != nil
		d.Capture = slices.Contains(names, "capture")
	}
	return d
}

// RunsOn reports whether the file declares the host operating system goos.
// A release runs on no host of its own: the harness starts its binary for
// the host it runs on, so a release target runs on every host. A registry is
// read on any.
func (f File) RunsOn(goos string) bool {
	return f.Role == "release" || f.Role == "registry" || slices.Contains(f.OS, goos)
}
