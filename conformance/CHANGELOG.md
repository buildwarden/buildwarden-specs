# Changelog

The harness the eleven specifications' suites share, released as the tags
`conformance/vX.Y.Z`. The newest version comes first. A change to this
directory adds the version it will be released as, and raises the `replace`
line of `go.work` to it.

## v0.3.0

- `speccheck release -program` and `speccheck tag -program` name no one
  branch. The rules they hold a change and a tag to are those of a pre-release
  branch, one whose changes are tagged as pre-releases until they are
  released: `main` is one until BuildWarden 1.0.0, and so is a program's
  branch. What they check is unchanged, and their messages say so.
- An executor is a role of the target format, `role = "executor"`, with no
  launcher: the table `[executor]` has `binary`, one file, and `runtime`, the
  container runtime, both required, and `os` is `["linux"]` alone.
  `runner.T.Guest` starts a guest for a case (package `executor`): a container
  of Debian, Alpine, Enterprise Linux 9 or 10, Fedora, or a system with no
  certificates, with the executor in it, beside a stand-in relay in a container
  of its own that answers as the case says and records each request. Each
  guest's image is a public one named by its digest, prepared once on a host
  with its own certificates package and kept. A command that has executor cases
  calls `executor.Main` first, and is linked statically. There is no skip: a
  host without the runtime is an error.
- `executor/modelagent` is the model executor, conforming or with one fault,
  and `inprocess.ExecutorFaults` holds a suite's executor cases to failing for
  its faults. `inprocess` runs executor cases against it, in docker.
- A target file may have a `name`, which its report then calls the target in
  place of the file's path.
- `upstream.NewNamedCA` makes an authority with a name of its own.
- A driver registry and a client of registries (`driver-registry`) are roles
  of the target format, neither with a launcher:
  - `role = "registry"`, with the table `[registry]` whose `base` is an
    `https` URL or a directory, relative to the file's own. It has no `os`.
    `runner.T.Registry` gives a case its files (package `registry`), each read
    once and within `registry.ReadLimit`, in either form, and over `https` by
    the host's roots.
  - `role = "client"`, with `os` and the table `[client]`: the commands
    `fetch` and `fetch_version`, their `env` and `pass_env`, `separator`,
    `spec_version`, `prerelease` and `timeout`. `runner.T.Client` gives a case
    the client (`attach.Client`), run to its end once for each step, with a
    path of the harness's `https` origin on `127.0.0.1` (`registry/origin`)
    for each registry over `https`, and stand-in drivers made of the
    command's own executable (`registry/standin`), which report each run. A
    command that has client cases calls `standin.Main` first.
  - `registry/fixture` writes the fixture registries and
    `registry/modelclient` is the model client, each conforming or with one
    fault; `inprocess` runs a suite's cases of the two roles against the
    conforming ones. A test that uses them calls `standin.Main` and
    `modelclient.Main` first in its `TestMain`.
- An `exec` target that names no `env` and no `pass_env` that is set starts
  its program with no environment, as the format says. It was given the
  whole of the harness's.
- `target.CaseLimit` is what `runner.CaseLimit` was, which is now defined as
  it, since a client's `timeout` is held to it.
- A release's binary is started in container mode, on loopback with
  `--build-if=lo` and never claimed, as a process of this host with the
  harness's privileges, and no longer in host mode in the Linux sandbox:
  `attach.Release.StartHost` and `RunHost` are `StartBinary` and `RunBinary`,
  `attach.Omissions` is `mode`, `claim-addr`, `build-if` and `token`, and
  `target.Declared.HostBinary` is `Binary`. `Launches` is removed, since every
  host can start its own platform's binary. A command no longer re-runs itself
  in a user namespace for a release; the boot of a release's VM stays in the
  sandbox and needs root, as before. The fixture releases' binary runs
  container and vm mode only.
- The harness's relay takes the claim's `trailing_download_timeout_seconds`
  (`relay-claim` CLAIM-57, `relay-guest-api` GUEST-61):
  `relay.Claim.TrailingDownloadTimeout`, and
  `claimant.Config.TrailingDownloadTimeout` to send one. It records a proxied
  exchange's opening before it sends the request upstream; at the completion
  it waits for the exchanges in progress as the field says, with its
  heartbeat going on, and then cuts them off, which without the field is at
  once, where it waited for an artifact being stored; and it answers a request it
  would record after the completion `503`, not `409`. A completion made
  again before the first has been sent waits for it.
- A release's attachment boots a VM of the release's files, as the document
  of a shape has a launcher boot it, in the Linux sandbox and as the `qemu`
  launcher boots a relay's VM image: `attach.Release.StartVM` returns one
  that serves its claim endpoint, and `RunVM` waits for one that is to power
  itself off (`attach.VM`, `attach.VMRun`). They need root and qemu for the
  host's architecture, and say which package has it.
- A release's attachment starts a container of an image among the release's
  files, an OCI image layout in a tar file, as `relay-shape-oci-image` has a
  launcher start it, in the Linux sandbox and as the `oci` launcher starts a
  relay's image, with docker: `attach.Release.StartImage` returns one that
  serves its claim endpoint in container mode, with a read-only root, no
  capability and the ports from 53 up open to its user, and `RunImage` waits
  for one started with no claim token to exit, and gives its status. The
  image is handed to docker under a name of the harness's own, as its layout
  and the `manifest.json` docker's classic image store loads by, whether or
  not the archive has one, and removed with the instance. They need root and docker,
  and a host without docker is an error that says so;
  `target.Declared.Containers` says that the attachment can start one here.
  The fixture release's relay logs `mode <mode>` when it starts, and
  `fixture.Image` writes an image of it.
- A release's attachment declares the shapes of its manifest
  (`target.Declared.Shapes`), whether it can boot one on this host
  (`Boots`), and that its manifest could not be read (`ManifestUnread`).
- The `qemu` launcher boots a relay that is not Linux, a unikernel, too, and
  on a `frames` link:
  - a `qemu` relay's `relay.link` may be `frames`, with `pre_claim_address =
    false` as on an `ip` link. The guest's build NIC is then the relay's end
    of the datagram socket pair, and `attach.Instance.Frames` gives the
    other;
  - `qemu.append` takes `{upstream_mask}`, the guest's netmask on its
    upstream link, and `{build_mac}`, the MAC address of its build NIC;
  - `qemu.initrd_addr`, optional, is the guest address at which qemu's
    `guest-loader` device places `initrd`, in place of `-initrd`, which qemu
    ignores on aarch64 for a kernel that is not Linux's;
  - every virtio device is a modern one alone (`disable-legacy=on`);
  - the taps, bridges and veth ends that make a guest's NIC send no frame of
    their own (no multicast snooping, no IPv6 address), so that the first
    frame a guest receives on its build link is the build environment's, as
    `relay-guest-api` GUEST-4 has a relay on a frame link rely on.
- The harness's relay refuses in vm mode what it refuses in host mode, and
  takes the claim's `upstream_allow` (`relay-claim` CLAIM-56,
  `relay-guest-api` GUEST-46): `relay.Claim.UpstreamAllow`, and
  `claimant.Config.UpstreamAllow` to send one.
- The sandbox, and the upstream network of the `qemu` launcher on darwin,
  hold the private range `upstream.PrivateRange`, `10.20.30.0/24`, besides
  the documentation ranges, with nothing listening in it, so that a relay's
  connection to an address `upstream_allow` lists is refused at once. A
  relay target's `build_link` or `segment` may not overlap it.
- `[relay] kernel_interface = true`, by default false, declares that a relay
  on a `frames` link serves an interface of its own kernel, which reads the
  link's frames in its place, as a Linux VM image's does
  (`target.Declared.KernelInterface`). A case for a relay that reads the
  frames itself is then not applicable (`relay-guest-api` GUEST-4 to
  GUEST-7), one for a relay on a kernel interface is (GUEST-2, and DNS over
  TCP), and every other case runs. On an `ip` link it is an error.
- `buildenv.Env.ExchangeWithin` is `Exchange` with a time limit of the
  case's own.
- On darwin, the `qemu` launcher starts a relay on a `frames` link as a
  process of the host, unprivileged and under HVF, with no fallback. Both
  NICs are datagram socket pairs, and the upstream links of every VM meet in
  one network stack of the harness's own, which holds every documentation
  address at any port: neither an alias of `lo0` nor a `pf` rule is needed.
  On an `ip` link it is an error: `<file>: on darwin the qemu launcher starts
  a relay on a frames link only`.
- The `vz` launcher boots a relay's Linux VM image on darwin, unprivileged,
  under Apple's Virtualization framework, on the links the `qemu` launcher
  gives one there. Its table is `[vz]`: `runner`, `kernel`, `initrd`,
  `memory_mib`, `append` and `ready`, each required, with no default, the
  last five as `[qemu]`'s. The target's `os` is `["darwin"]` alone, its link
  `frames`, and it declares `kernel_interface = true`, besides what a `qemu`
  relay declares; anything else is an error. The runner is
  `conformance/vzrun`, a Swift program that is built with `swiftc` and signed
  ad hoc with its entitlements file, from the same version of the harness.
  Its kernel's console is `hvc0`.
- The `firecracker` launcher boots a relay's Linux VM image on Linux on
  amd64, as root, under firecracker on KVM, in the sandbox's relay namespace
  on the links the `qemu` launcher gives one there. Its table is
  `[firecracker]`: `binary`, `kernel` (a `bzImage` or an ELF, as
  firecracker's boot source takes), `initrd`, `memory_mib`, `append` and
  `ready`, each required, with no default, the last five as `[qemu]`'s. The
  target's `os` is `["linux"]` alone and its link `ip`, besides what a
  `qemu` relay declares; anything else is an error. A host other than linux
  on amd64, or whose `/dev/kvm` does not open, is refused before anything is
  made. firecracker opens each NIC as a tap by its name, so the sandbox makes
  a `firecracker` relay's taps persistent and holds none of them
  (`sandbox.GuestTaps`); they go with the relay's namespace. The VM is
  booted from a configuration file in a directory of the instance's, which
  only its owner reads and which holds the claim token, with firecracker's
  API off and its own log on its standard error.
- `sandbox.Instance.GuestNICs` replaces `Taps`, since a guest's NIC is no
  longer always a tap, and `netstack.New` takes any `io.ReadWriteCloser` that
  carries a frame per read and write.
- A `netstack` listener takes an address and port that connections of a
  closed listener still hold, as Go's own does on Unix (`SO_REUSEADDR`), and
  `netstack.Stack.Drop` ends the stack's TCP connections with a peer that is
  gone. The qemu launcher on darwin drops a VM's when it stops, so that one
  case leaves nothing in the way of the next.
- `upstream.Resolver.Close` returns once the resolver's port is free. It could
  return just before, and the next case's resolver then failed to bind.
- On darwin, the `exec` launcher starts a relay on a `frames` link as a
  process of the host, with no sandbox: its end of a datagram socket pair
  as its file descriptor 3, its claim endpoint on a free port of
  `127.0.0.1`, and the host's own network as its upstream, the harness at
  `203.0.113.10`. The harness runs unprivileged and adds no address: each
  of `upstream.HostAddresses`, the documentation addresses the suites use,
  must be an alias of `lo0` that the test machine's provisioning
  adds (the README gives the command and a launchd job), and a missing one
  is an error that names it. Since darwin lets an unprivileged process bind
  a port below 1024 on the wildcard address only, the upstream servers on
  53, 80 and 443 listen at that port plus 10000 on their own address
  (`launch.Redirects`, `attach.HostRedirected`), and the same provisioning
  loads `pf` rules into the anchor `com.apple/buildwarden-conformance` that
  redirect each address's ports to them; the harness probes every redirect
  before any case, and a missing one is an error that names it and the
  command. Any other relay that a launcher starts is an
  error on darwin: `<file>: on darwin the exec launcher starts a relay on a
  frames link only`.
- `truststore` writes the truststores of `relay-guest-api` GUEST-58 to
  GUEST-60 for a certificate: `truststore.JKS` and `truststore.PKCS12`,
  the same bytes for the same certificate, with the MAC's key derivation
  (RFC 7292 Appendix B, SHA-256) and the JKS digest; its test has `keytool`
  list both stores and OpenSSL read the PKCS #12 store where they run. The
  harness's relay serves them at `http://artifacts/ca.jks` and
  `/ca.p12`, for `GET` alone and unrecorded, and takes a `POST` to either
  as an upload.
- A relay's release is a role of the target format: `role = "release"`,
  with the table `[release]` whose `source` is the release's base location
  or its manifest, an `https` URL or a path, and no `os`, launcher or
  launcher's table. The target names no producer and no digest.
- `release` is the harness's model of a release (`relay-release-forms`): it
  reads a source's manifest and files, decodes the manifest strictly, and
  reads the platform an executable's header states and whether a Linux
  binary is statically linked. It holds no digest of anyone's release.
- `attach.Release` is the attachment of a release, which `runner.T.Release`
  gives a case: its source's files, and starts of its binary for this host
  on the launch interface, or, to be refused, without one of its values.
- `release/fixture` writes the in-process fixture releases, one that
  conforms and one for each fault the suite's cases look for, around the
  binary `release/fixture/fixturerelay`, the harness's relay stand-in on the
  launch interface; `inprocess` runs a suite's release cases against the
  conforming one.
- `speccheck release -program` counts the harness as touched when the
  tree's `conformance/` differs from the harness's newest pre-release tag of
  its head, not from the merge base with `main`: measured from `main`, the
  program trunk's own harness work counted as every change's, and each
  changed specification was asked for a `-dev` tag that no change would
  bring. A head with no pre-release tag is measured from the merge base, as
  before.
- A host-mode relay target states the segment its relay was started with,
  if any, in the table `[relay.segment]` (`prefix`, `relay`, `guest`, as
  `build_link`), which a relay builds its link on for a claim without a
  `build_link` (`relay-claim` CLAIM-39), and which only a host-mode target
  has. A target that states none was started without one.
- The relay stand-in has no default segment: `relay.DefaultSegment` is
  removed, and a host-mode relay whose `GuestConfig.Segment` is nil was
  started without one, so it refuses a claim without a `build_link` with
  `400` and `claim refused: `, and stays claimable. `inprocess`'s host-mode
  relay is started with, and states, `inprocess.Segment`, and the relay
  role gains the configuration `host-without-segment`
  (`inprocess.HostWithoutSegment`), started with none.
- A relay target's command line may hold `{build_if}`, the name of the
  relay's end of its `ip` build link, which the sandbox reserves with the
  instance and creates before the relay is claimed; the exec and oci
  launchers give it alike. A target whose link is `frames`, and an
  external relay, cannot hold it.
- `[relay]` may declare `no_resolver_config = true`, a relay that reads no
  resolver configuration (`target.Declared.NoResolverConfig`; the cases
  that need the sandbox's then do not apply), and, for an exec or oci
  relay, `token_required = true`, a relay that cannot start without the
  claim token its command line or env gives as `{token}`, which must be
  there.
- The claimant always sends `upstream_ca_certs`: a nil
  `claimant.Config.UpstreamCACerts` is `null`, no roots. `UpstreamSystemCA`
  is removed (`relay-claim` v0.2.0, CLAIM-26, CLAIM-27).
- The harness's relay refuses an absent or empty `upstream_ca_certs`,
  accepts `null` for that member alone and then opens no upstream TLS
  connection, answering `502`; it has no system roots, refuses an `https`
  `collector_url` at its start, offers X25519MLKEM768 first upstream
  (`relay-guest-api` v0.2.0, GUEST-43), and reads `build_timeout_seconds`,
  its CA valid until the claim plus the larger of 24 hours and it, plus an
  hour (CLAIM-55).
- The origins prefer X25519MLKEM768, record the group each exchange's
  handshake negotiated (`upstream.Exchange.Group`), and count every TLS
  handshake begun on 443 (`upstream.Origins.Handshakes`), whether or not a
  request followed.
- The in-process configurations gain `container-without-resolver-config`
  (`inprocess.NoResolverConfig`), a container-mode relay that reads no
  resolver configuration and declares so.
- An exec or oci relay instance's `Stop` is idempotent, so that a case may
  stop a relay it started before it starts the next at the same address.
- The models are written from `relay-claim` and `relay-guest-api` v0.2.0.
- The `qemu` launcher boots a relay's VM image: a kernel and an initramfs
  that the qemu program `[qemu]` names boots directly (`binary`,
  `machine`, `kernel`, `initrd`, `memory_mib`, `append`, `ready`, each
  required, with no default), in the relay's network namespace of the Linux
  sandbox, with KVM when `/dev/kvm` opens and TCG otherwise, which the
  instance's log names. Each of the relay's links is bridged there to a
  tap, the build link's first, which qemu gives the guest as a virtio NIC
  with a fixed MAC and no option ROM; the guest holds the relay's upstream address, which its
  kernel command line gives it through the placeholders `{token}`,
  `{upstream_addr}`, `{upstream_prefix}` and `{upstream_gw}` (`{claim}` and
  `{build_if}` are refused: the guest's init owns both). The instance is
  ready when a line of its serial console, which is its log, matches
  `ready` and then its claim endpoint accepts a connection, both within the
  sandbox's start limit. It needs root, as `oci` does.
  A qemu relay has a `build_link`, and it declares
  `no_resolver_config` and `pre_claim_address = false`.
- `[relay] pre_claim_address = false` declares that a vm-mode relay's build
  interface holds no address before the claim: the sandbox puts none on
  it, and `Declared.NoPreClaimAddress` says so to the cases. Absent, it is
  true, today's behaviour.
- `run -case <name>`, repeatable, runs only the named cases of the suite,
  in the suite's order; a name that is no case of the suite is a usage
  error that lists its cases.
- `inprocess` has the configuration `vm-without-pre-claim-address`, a
  vm-mode relay whose build interface holds no address before the claim.


## v0.2.1

- A capturing stack, `netstack.Stack.Capture` (the in-process relay's),
  keeps no TCP TIME-WAIT. gVisor hands a SYN that reuses the 4-tuple of a
  connection in TIME-WAIT only to a listening endpoint, never to a
  forwarder, so the in-process relay ignored a reconnection from a source
  port the build environment had used before for 60 s, against GUEST-6, and
  a case's dial gave up at its 10 s. A stack that only dials keeps gVisor's
  default.
- The oci launcher bounds the runtime's start of a relay's container by
  `CommandLimit` (60 s), the bound of a target's own command, not the
  relay's `sandbox.StartLimit`, which still runs from when the container is
  running; that failure says the runtime did not start the container and
  the relay under test was never running. Each oci start records when the
  runtime's run started, when inspect first returned the container, when it
  had a process and when the claim endpoint answered, and a failed start
  prints them with the runtime's inspect state of the container.

## v0.2.0

- The `release` workflow's check of the tag it releases, `speccheck tag`,
  accepts a pre-release, `<directory>/vX.Y.Z-dev.N` or
  `<directory>/vX.Y.Z-rc.N`, on a program trunk it names with `-program`,
  when its X.Y.Z is the version at the head of the directory's
  `CHANGELOG.md` and, with `-pushed`, newer than every release of the
  directory; any other suffix is refused. For a specification's tag it also
  checks that the harness version its `go.mod` requires is tagged, and a
  release's is a release.
- `speccheck release -program` (the Makefile's `PROGRAM`, which `ci` sets on
  `program/**`) holds a program trunk's change to the next minor after each
  changed directory's newest release, and a changed specification, while
  the harness's head is unreleased, to the pre-release of it the tree's
  harness is: its newest tag, or the next `-dev` tag when the change touches
  the harness. `speccheck modules` accepts a `go.work` replace line at a
  pre-release of the harness's head only when a `go.mod` requires it, and
  requires one for each a `go.mod` requires.
- `speccheck release` measures a changed directory's head against its newest
  release, not its newest tag, so a program trunk's pre-release tags do not
  stop `main` from releasing a patch or a minor below them.

## v0.1.0

- The first release: the target-file format and its launchers, the runner and
  its report, the roles each suite drives a component through, the in-process
  attachment that runs every suite against the harness's own relay and
  collector under `go test`, the checks `ci` runs, and the `release`
  workflow's check of the tag it releases.
