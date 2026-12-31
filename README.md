# buildwarden-specs

Seam specifications for BuildWarden and their conformance suites.

A *seam* is a boundary between two of BuildWarden's components that another
implementation may take the place of one side of. Each specification here says
what crosses one seam, in numbered requirements, and comes with a suite of
cases that checks an implementation against them. The project, its
documentation and its issue tracker are in
[buildwarden/buildwarden](https://github.com/buildwarden/buildwarden); the
book's [Component seams](https://buildwarden.github.io/buildwarden/concepts/seams.html)
page says which package implements each seam there.

## Specifications

Each directory is one specification: its document `v1.md`, its JSON Schemas
and OpenAPI descriptions, its suite in `cases/`, the command that runs the
suite, and its `CHANGELOG.md`; the ledger's ten (seam 4) have no suite and no
command (**The ledger's documents**, below). A release of a specification is a tag
`<directory>/vX.Y.Z` on `main` (**Releases**, below).

| Seam | Specification | Requirement prefix | Newest release |
|---|---|---|---|
| 1, the claim | [`relay-claim`](relay-claim/v1.md) | `CLAIM` | [`v0.1.0`](https://github.com/buildwarden/buildwarden-specs/releases/tag/relay-claim/v0.1.0); `v0.2.0` is next |
| 2, the outputs a collector stores | [`collector-outputs`](collector-outputs/v1.md) | `COLLOUT` | [`v0.1.0`](https://github.com/buildwarden/buildwarden-specs/releases/tag/collector-outputs/v0.1.0); `v0.2.0` is next |
| 2, the inputs and signals a collector serves | [`collector-inputs`](collector-inputs/v1.md) | `COLLIN` | [`v0.1.0`](https://github.com/buildwarden/buildwarden-specs/releases/tag/collector-inputs/v0.1.0); `v0.2.0` is next |
| 3, the relay's guest API | [`relay-guest-api`](relay-guest-api/v1.md) | `GUEST` | [`v0.1.0`](https://github.com/buildwarden/buildwarden-specs/releases/tag/relay-guest-api/v0.1.0); `v0.2.0` is next |
| 4, the ledger's wire format | [`build-ledger`](build-ledger/v1.md) | None | Not yet released |
| 4, the metadata of an HTTP channel's open record | [`metadata-http-open`](metadata-http-open/v1.md) | None | Not yet released |
| 4, the metadata of HTTP headers | [`metadata-http-headers`](metadata-http-headers/v1.md) | None | Not yet released |
| 4, the metadata of an HTTP body | [`metadata-http-body`](metadata-http-body/v1.md) | None | Not yet released |
| 4, the metadata of an artifact | [`metadata-artifact`](metadata-artifact/v1.md) | None | Not yet released |
| 4, the metadata of a record without its own | [`metadata-redacted`](metadata-redacted/v1.md) | None | Not yet released |
| 4, the metadata of the environment | [`metadata-environment`](metadata-environment/v1.md) | None | Not yet released |
| 4, the metadata of the environment in old ledgers | [`metadata-environment-container`](metadata-environment-container/v1.md) | None | Not yet released |
| 4, the environment payload `oci-image/v1` | [`environment-oci-image`](environment-oci-image/v1.md) | None | Not yet released |
| 4, the environment payload `vm-disk-chain/v1` | [`environment-vm-disk-chain`](environment-vm-disk-chain/v1.md) | None | Not yet released |
| 5, the executor's `initialize` | [`executor-initialize`](executor-initialize/v1.md) | `INIT` | [`v0.1.0`](https://github.com/buildwarden/buildwarden-specs/releases/tag/executor-initialize/v0.1.0); `v0.2.0` is next |
| 6, the bootstrap config | [`bootstrap-config`](bootstrap-config/v1.md) | `BOOTCFG` | [`v0.1.0`](https://github.com/buildwarden/buildwarden-specs/releases/tag/bootstrap-config/v0.1.0); `v0.2.0` is next |
| 8, the relay's release forms | [`relay-release-forms`](relay-release-forms/v1.md) | `FORM` | Not yet released |
| 8, the shape `linux-vm/v1` of a release | [`relay-shape-linux-vm`](relay-shape-linux-vm/v1.md) | `LINUXVM` | Not yet released |
| 8, the shape `hyperv-vm/v1` of a release | [`relay-shape-hyperv-vm`](relay-shape-hyperv-vm/v1.md) | `HYPERVVM` | Not yet released |
| 8, the shape `oci-image/v1` of a release | [`relay-shape-oci-image`](relay-shape-oci-image/v1.md) | `OCIIMAGE` | Not yet released |
| The driver registry | [`driver-registry`](driver-registry/v1.md) | `REG` | Not yet released |

`conformance/` is not a specification: it is the harness the suites share,
a Go module released under its own tags `conformance/vX.Y.Z`, with no
requirements and no binaries of its own. Nor is `ledgercheck/`, the checks of
the ledger's documents, which is never tagged.

The name `driver-contract/` is reserved for the driver contract (seam 9), which
is specified in
[buildwarden/buildwarden](https://github.com/buildwarden/buildwarden/tree/main/specs/driver-contract).

## Implementations

| Implementation | Repository | Implements |
|---|---|---|
| The Go relay, `cmd/relay`, no longer developed | The releases and the history of [buildwarden/buildwarden](https://github.com/buildwarden/buildwarden) | `relay-claim` (relay), `collector-outputs` and `collector-inputs` (relay), `relay-guest-api`, `bootstrap-config` (carrier) |
| The disk collector, `cmd/collector` | [buildwarden/buildwarden](https://github.com/buildwarden/buildwarden) | `collector-outputs` and `collector-inputs` (collector), `bootstrap-config` (producer), `relay-claim` (claimant) |
| The executor, `cmd/warden-io` | [buildwarden/buildwarden](https://github.com/buildwarden/buildwarden) | `executor-initialize`, `bootstrap-config` (reader) |

The releases of
[buildwarden-relay](https://github.com/buildwarden/buildwarden-relay)
implement `relay-release-forms`, and `relay-shape-linux-vm`,
`relay-shape-hyperv-vm` and `relay-shape-oci-image` (release) from the first
one that carries its Linux VM image, its Hyper-V disk and its container image. The Go relay's releases predate
`relay-release-forms`, and its document lists how they differ (Known
divergences).

## The ledger's documents

The ten directories of seam 4, `build-ledger/`, `metadata-<name>/` and
`environment-<type>/`, came here from buildwarden/buildwarden as they were.
They are the one specification here with no numbered requirements, no suite and
no command, so the conventions below do not hold in them, but for **Versions**.
Their index, their layout, the policy of their `$id`s and their rule,
RELAY-05, are in [`build-ledger/README.md`](build-ledger/README.md), and
`make check-ledger` holds them to it.

## Conventions

These hold in every other specification directory.

- **The document.** `v<N>.md` is version `N` of the protocol or format. Every
  document has the same sections, in this order: Scope and roles; Transport;
  Messages and fields; Ordering; Errors; Limits; Versioning; Conformance; and
  Known divergences, where what the reference implementation does differs from
  a rule or a comment of its own repository. Its header links the book's page
  for the concept and names the reference implementation.
- **Requirements.** Each normative statement uses the RFC 2119 words and is
  numbered. Its identifier is the specification's prefix, a hyphen and a
  decimal number with no leading zero: `CLAIM-7`. A requirement is stated in
  a paragraph or a list item that starts with its identifier in bold followed
  by a full stop, `**CLAIM-7.** The relay MUST ...`; an identifier elsewhere
  in the text, or inside a code block, refers to one and states nothing. An
  identifier is unique in its document and is never given to another
  requirement, also after the one it named is removed. A document states only
  requirements with its own prefix, and names another specification by its
  directory and section.
- **Requirements that no case checks** are listed in the directory's
  `not-machine-checked.txt`, one to a line: the identifier, a space and the
  reason. Blank lines and lines that start with `#` are ignored. Every
  requirement is cited by a case of the directory's own suite or listed
  there.
- **Cases.** A suite is the package `cases/` of its directory's module, which
  exports its cases as `Cases`. Each case is a `runner.Case` of the harness and
  names, in its `Cites` field, the requirements it checks, which are its own
  specification's only. It also names the role of the component it runs
  against (`Role`, `relay`, `collector`, `release`, `registry`, `client` or `executor`); whether it ends the instance it
  runs against (`Ends`), so that it is given a fresh one while the cases that
  leave theirs usable share one; and, in `Applies`, what it needs the target
  to declare, which is the only way a case is not applicable. A case reaches
  the component and the networks around it through the attachment its
  `runner.T` gives it, and never opens a socket of its own choosing.
- **The directory's package.** The Go package at the root of each directory
  embeds the document with its schemas and OpenAPI descriptions (`v1*`), the
  `CHANGELOG.md` and the list, so that a command built with `go install`
  carries them.
- **The command.** `cmd/bw-conformance-<directory>` runs the suite.
  `run -target <file>` runs it against the component a target file describes
  (below), and `-case <name>`, repeatable, runs only the cases it names (a
  name that is no case of the suite is a usage error): the cases for the
  target's role, each reported as `pass`, `fail` or
  `n/a` (not applicable by what the target declares), with no skip and no
  retry; when the suite has no case for that role it says so and does not
  fail. Each case's line names its verdict, the specification and its
  version, the harness's version, the case and the requirements it cites; a
  failure is followed by what failed and the output of the instances it used,
  and the report's last line counts the verdicts. `run` exits 1 when a case
  failed or the target cannot be run on this host (a launcher this harness
  does not build yet, an `os` that does not name the host, a sandbox this
  process may not build), and 2 on a usage
  error. `requirements` lists each requirement with the cases that cite it or
  the reason it has none, and `version` prints the specification's version,
  the harness's, and the specification versions the harness's models were
  written from, which every report carries too.
- **Target files.** A target file is TOML and describes one component under
  test: its `role` (`relay` or `collector`; four more below are not running
  components), the host operating systems it
  runs on (`os`), its `launcher` (`exec`, a program; `oci`, an image;
  `qemu`, a relay's VM image; `vz`, the same under Apple's Virtualization
  framework; `firecracker`, the same under firecracker; `external`, already
  running) with that
  launcher's table, and the attachment
  points of its role in `[relay]` or `[collector]`. A relay's release, the
  role `release`, is files and not a running component: its file has no
  `os`, no launcher and no launcher's table, only `[release]`, whose `source`
  is the release's base location or its manifest, an `https` URL or a path;
  the harness starts the release's binary for its own host itself, in
  container mode on the binary's launch interface, as a process of the host
  with the harness's own privileges, on loopback, and never claims it; it
  boots a VM of a shape's files in the Linux sandbox as a `qemu` relay's,
  which needs what that one does: root, and qemu for the host's
  architecture; and it starts a container of a shape's image there as an
  `oci` relay's, with docker and root: it hands docker the image under
  a name of its own, in a form each of docker's image stores loads, and
  removes the image and the container after. A driver registry (the role
  `registry`) is files too, with no `os` and no launcher: its file has only
  `[registry]`, whose `base` is the registry's base, an `https` URL or the
  path of a directory, relative to the file's own. The harness reads the
  registry's own files, over `https` by the host's roots, and nothing that an
  entry's `location` names. A client of driver registries (the role
  `client`) is a command and has an `os` and no launcher: see **A client's
  target file**, below. An executor (the role `executor`) is a program that is
  run in guests: see **An executor's target file**, below. Any file may have a
  `name`, which the report calls the target by in place of the file's path. A target file names no
  specification and no version, and a release's file names no producer and
  no digest. A key the format does not name is an error. Command lines
  hold placeholders, `{claim}`, `{token}`, for a relay on an `ip` link
  `{build_if}`, the name of its build link's interface, and, for a
  collector, `{out}`, `{context}`, `{script}` and `{capture}`, and an
  element of a command line that is itself an array is an optional group,
  given only when the start has a value for each placeholder in it. The
  `exec` program gets exactly the `env` the file gives, and the variables
  of the harness's own environment that `pass_env` names. A relay's
  `[relay]` may declare `no_resolver_config`, a relay that reads no
  resolver configuration, and `token_required`, one that cannot start
  without the `{token}` its command line or env gives it. The package comment of `conformance/target` gives
  the format key by key. A vm-mode relay's `[relay]` may declare
  `pre_claim_address = false`, a build interface that holds no address
  before the claim, which the sandbox then gives it. A relay on a `frames`
  link may declare `kernel_interface = true` (by default false): its own
  kernel reads the frames and the relay serves that kernel's interface, as
  in a Linux VM image, so the cases for a relay that reads them itself
  (`relay-guest-api` GUEST-4 to GUEST-7) are reported not applicable, with
  that reason, and those for a relay on a kernel interface (GUEST-2, and DNS
  over TCP) run as on an `ip` link. On an `ip` link the key is an error.
  This harness release runs a collector that claims by `exec`, a relay by
  `exec`, `oci`, `qemu` or `firecracker` in the Linux sandbox (below), on darwin a relay by
  `exec` or `qemu` on a `frames` link, or by `vz`, as a process of the host
  (below), and a
  relay by `external`; a collector by `oci` and a collector that `listens` are
  errors that say they are not built yet, and on darwin so is any other
  relay that a launcher starts.
- **A client's target file** describes a program that fetches a driver from
  driver registries into a directory, which the harness runs to its end once
  for each step of a case:

  ```toml
  role = "client"
  os   = ["linux", "darwin", "windows"]

  [client]
  fetch         = ["warden", "driver", "install", "{name}"]
  fetch_version = ["warden", "driver", "install", "{name}@{version}"]
  env           = { REGISTRIES = "{registries}", DRIVERS = "{dir}", CA_FILE = "{ca}" }
  pass_env      = ["PATH"]
  separator     = ","
  spec_version  = [1]
  prerelease    = false
  timeout       = "30s"
  ```

  | Key | Required | Meaning |
  |---|---|---|
  | `fetch` | yes | The command that fetches the newest version of a driver |
  | `fetch_version` | yes | The command that fetches the version it is asked for |
  | `env` | no | The command's environment. Without it the client gets what `pass_env` names and nothing else |
  | `pass_env` | no | The variables of the harness's own environment it is given |
  | `separator` | no | What joins several bases in `{registries}`. Without it the client takes one registry, and the cases that need two are not applicable |
  | `spec_version` | yes | The versions of the driver contract the client speaks |
  | `prerelease` | no | The client's own version has a pre-release. By default `false`: it is held to a released client's part of `REG-32` |
  | `timeout` | no | The client's bound on a registry file, below a case's limit of two minutes. Without it the case for `REG-44` is not applicable |

  The placeholders are `{name}`, the driver; `{version}`, in `fetch_version`
  alone; `{registries}`, the registries' bases, in order; `{dir}`, a fresh
  directory under which the client keeps what it fetches; and `{ca}`, the
  path of a PEM file of the authority of the harness's `https` origin, which
  the client must trust for that run. Each command needs each of its
  placeholders, in its command line or, but for `{version}`, in `env`. A run
  that exits with status 0 fetched the driver, and one that exits with any
  other refused. The names of the variables above are an example: they are the
  client's own. A case that makes a base which contains the `separator` fails
  and says so, as every case over `https` does for `:`.

  The suite runs the client, and the stand-in drivers it fetches, as
  processes of this host with the harness's own privileges. The origin
  listens on `127.0.0.1` alone. Its authority is made for the run, and its key
  is never written.
- **An executor's target file** names the program that initializes a build
  environment and the container runtime the harness tries it with:

  ```toml
  name = "my-agent"
  role = "executor"
  os   = ["linux"]

  [executor]
  binary  = "/path/to/agent"
  runtime = "docker"
  ```

  | Key | Required | Meaning |
  |---|---|---|
  | `binary` | yes | The executor for Linux guests, one file that runs on any of them, as a driver delivers it. A relative path is relative to the file's directory |
  | `runtime` | yes | The container runtime, a program that takes docker's commands |

  `os` is `["linux"]` and nothing else, and there is no launcher. For each case
  the harness starts a guest, a container that is thrown away afterwards, puts
  the executor in it and runs it there as root; beside it, in a second
  container, is a stand-in relay. The two are on a network of the runtime's with
  no way out. The guests are Debian, Alpine, Enterprise Linux 9 and 10 and
  Fedora, public images named by digest in `conformance/executor`. The first
  run on a host prepares each, with its own OpenSSL and certificates package,
  from the image's registry and the system's package mirrors, which takes a few
  minutes; the prepared images stay, as `bw-conformance-guest:<system>-<digest>`,
  and later runs need no network. A new harness release may name others:
  `docker image rm` removes the old ones. The suite never skips: a host with no
  docker, or that cannot prepare a guest, is an error. The suite's own command
  is the stand-in relay in its container, so one built from source is built with
  `CGO_ENABLED=0`, as the released ones are.
- **The sandbox.** `conformance/sandbox` is where the `exec`, `oci`, `qemu`
  and `firecracker` launchers start each instance of a relay, on Linux only: network
  namespaces that are the relay's whole world, made by the harness over
  rtnetlink with no program run but the relay the target file names and, for
  `oci`, the container runtime it names. Every address of the documentation
  ranges is the harness's, so a case starts its resolvers on port 53 and its
  origins on 80 and 443 at any of them; the relay reaches them over a link of
  its own, on whose address it serves its claim endpoint (`{claim}`). So is
  every address of one private range, `10.20.30.0/24`
  (`upstream.PrivateRange`), where nothing listens: a relay that dials an
  address there, which its claim's `upstream_allow` lists, is refused at
  once. A
  `frames` link is a datagram socket pair, the relay's end its file
  descriptor 3; an `ip` link is a veth pair to a namespace of the build
  environment's, and the relay's end is created before its upstream link, so
  that a relay that takes its first address as its own takes its build
  address. An `exec` relay runs in a mount namespace with the sandbox's
  resolver configuration bound over `/etc/resolv.conf` and a sysfs of its own
  network namespace on `/sys`; an `oci` relay is run with no network of the
  runtime's (`--network none`), the file mounted in, and is given the same
  links in its container's namespace. A `qemu` relay's VM runs in the
  relay's namespace, where each veth link's relay end holds no address and is
  bridged to a tap, the guest's NIC, the build link's first; a `frames`
  build link's NIC is the relay's end of the socket pair itself. The guest
  holds the relay's upstream address and serves its claim endpoint there,
  and nothing but the build environment sends it a frame on its build link
  first. A `firecracker` relay's VM is on the same links, on an `ip` link
  alone, under KVM with no emulation in its place, on Linux on amd64:
  firecracker opens each tap by its name, so the taps are persistent and held
  by nothing of the harness's, and go with the relay's namespace. The VM's
  configuration, its claim token included, is a file that only its owner
  reads, removed with the instance, and never on firecracker's command line.
  firecracker runs as root without its jailer, as qemu does here.
  Every link and container is named after
  the harness process and the instance and removed when the instance ends, so
  two runs share a host. Building it needs root or, for `exec`, unprivileged
  user namespaces, in which case the command re-runs itself in a user
  namespace of its own; `oci`, `qemu` and `firecracker` need root. A sandbox that cannot be built is
  an error that names what is missing, never a skip. The package comment
  gives the address plan.
- **On darwin**, which has no sandbox, the `exec` launcher starts a relay
  on a `frames` link, and no other, as a process of the host: its end of a
  datagram socket pair as its file descriptor 3, its claim endpoint
  (`{claim}`) on a free port of `127.0.0.1`, and the host's own network as
  its upstream, the harness's address there `203.0.113.10`. Any other `exec`
  or `oci` relay is an error there: `<file>: on darwin the
  exec launcher starts a relay on a frames link only`. The `qemu` launcher
  too starts a relay on a `frames` link only, and says so in the same words
  of itself. Its VM runs under HVF, with no fallback, and both its NICs are
  datagram socket pairs: the upstream links of all its VMs meet in a network
  stack of the harness's own, which holds every documentation address at any
  port. The `vz` launcher, for darwin alone, gives a VM the same links under
  Apple's Virtualization framework. Its image is a Linux one, so its target
  has `os = ["darwin"]`, a `frames` link and `kernel_interface = true`, and
  the console is `hvc0`. The program that makes the VM, `vz.runner`, is the
  harness's own, in Swift, since it needs the entitlement
  `com.apple.security.virtualization`. Whoever runs a `vz` target builds and
  signs it first, from `conformance/vzrun` at the harness's own version,
  unprivileged and with no certificate, as the head of its `main.swift` says.
  Neither launcher of a VM needs any of the provisioning that follows, which
  is the `exec` launcher's. For that one the harness runs
  unprivileged and changes no network: the test machine's provisioning,
  run as root, does, and the harness checks it before any case. Each
  documentation address the suites use (`upstream.HostAddresses`) must be
  an alias of `lo0`. A case that uses another address adds it to that list,
  which a test holds the cases to. Never alias the whole ranges: with their
  762 addresses on `lo0`, macOS's `mDNSResponder` spins and every name
  lookup on the machine hangs. The one case that has a relay dial a private
  address (`relay-guest-api`, an address that `upstream_allow` lists) needs
  no alias: the dial, to `10.20.30.0/24`, goes to the host's own network,
  and the case waits out the relay's limit for it. And since macOS lets an unprivileged process
  bind a port below 1024 on the wildcard address only, the harness's
  upstream servers on such a port (DNS on 53, over UDP and TCP; HTTP and
  HTTPS on 80 and 443) listen on their own address at that port plus 10000
  (`launch.Redirects`), and `pf` redirects each address's 53, 80 and 443 to
  them on the same address, so that every case sees what it would in the
  sandbox: a closed port is refused and `127.0.0.1` is untouched. The rules
  are loaded into the anchor `com.apple/buildwarden-conformance`, which
  macOS's own `/etc/pf.conf` evaluates (its `rdr-anchor "com.apple/*"`), so
  `pf.conf` is not edited. A missing alias or redirect is an error that
  names it and this command. This is test setup only: no BuildWarden user
  adds an alias or a `pf` rule for host mode. Root provisions the machine
  with

  ```sh
  for a in 192.0.2.9 192.0.2.53 192.0.2.54 192.0.2.55 192.0.2.70 192.0.2.71 192.0.2.80 192.0.2.201 198.51.100.53 198.51.100.77 203.0.113.10 203.0.113.99; do ifconfig lo0 alias "$a" 255.255.255.255; done; for a in 192.0.2.9 192.0.2.53 192.0.2.54 192.0.2.55 192.0.2.70 192.0.2.71 192.0.2.80 192.0.2.201 198.51.100.53 198.51.100.77 203.0.113.10 203.0.113.99; do echo "rdr pass on lo0 inet proto { udp tcp } from any to $a port 53 -> $a port 10053"; echo "rdr pass on lo0 inet proto tcp from any to $a port 80 -> $a port 10080"; echo "rdr pass on lo0 inet proto tcp from any to $a port 443 -> $a port 10443"; done | pfctl -a com.apple/buildwarden-conformance -f -; pfctl -E
  ```

  and, since neither the aliases nor the `pf` rules survive a reboot, again
  at each boot by one launchd job,
  `/Library/LaunchDaemons/com.buildwarden.conformance.plist`:

  ```xml
  <?xml version="1.0" encoding="UTF-8"?>
  <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
  <plist version="1.0">
  <dict>
    <key>Label</key><string>com.buildwarden.conformance</string>
    <key>RunAtLoad</key><true/>
    <key>ProgramArguments</key>
    <array>
      <string>/bin/sh</string>
      <string>-c</string>
      <string>for a in 192.0.2.9 192.0.2.53 192.0.2.54 192.0.2.55 192.0.2.70 192.0.2.71 192.0.2.80 192.0.2.201 198.51.100.53 198.51.100.77 203.0.113.10 203.0.113.99; do ifconfig lo0 alias "$a" 255.255.255.255; done; for a in 192.0.2.9 192.0.2.53 192.0.2.54 192.0.2.55 192.0.2.70 192.0.2.71 192.0.2.80 192.0.2.201 198.51.100.53 198.51.100.77 203.0.113.10 203.0.113.99; do echo "rdr pass on lo0 inet proto { udp tcp } from any to $a port 53 -> $a port 10053"; echo "rdr pass on lo0 inet proto tcp from any to $a port 80 -> $a port 10080"; echo "rdr pass on lo0 inet proto tcp from any to $a port 443 -> $a port 10443"; done | pfctl -a com.apple/buildwarden-conformance -f -; pfctl -E</string>
    </array>
  </dict>
  </plist>
  ```

  installed once with `sudo launchctl bootstrap system <that file>`; it
  replaces a job that added the aliases alone. `sudo pfctl -a
  com.apple/buildwarden-conformance -s nat` lists the rules it loaded. A
  test of `conformance/launch` holds the command here to the addresses and
  ports the harness checks for.
- **The harness's roles.** A case drives the component under test through
  the harness's models of the roles around it, each a package of
  `conformance/`, written from the documents and sharing no code with the
  component: `claimant` claims a relay (`relay-claim`), opening the tunnel
  and serving the collector protocol on it; `collector` is the collector
  that tests a relay (`collector-outputs`, `collector-inputs`, and the
  bootstrap config it serves), startable in every form a collector target
  may declare and recording each request it received in order; `relay` is
  the harness's relay, both the relay that tests a collector (`relay-claim`'s
  relay, and the relay's side of `collector-outputs` and `collector-inputs`)
  and a relay under test in its own right, with its build side
  (`relay-guest-api`, and the relay's part of `bootstrap-config`) in each of
  the three modes; `buildenv` is the build environment, on a frame link with
  its own network stack (`netstack`, `dhcp`) or on an IP link; `upstream` is
  the relay's upstream world, its resolvers, origins and their CA; `ledger`
  verifies a ledger the relay wrote, and `ledgerwriter` writes the harness
  relay's own, each written separately from buildwarden/buildwarden's
  `specs/build-ledger/v1.md` at the commit its package comment names; and
  `release` reads a relay's release (`relay-release-forms`) from its source,
  holding no digest of anyone's release; and `registry` reads a driver
  registry's files (`driver-registry`), with, beside it, the origin and the
  stand-in drivers that a client is tested with (`registry/origin`,
  `registry/standin`) and the model client that the suite is tested with
  (`registry/modelclient`); and `executor` starts an executor's guests, each
  with the stand-in relay that `executor-initialize` looks at it from, and has
  the model executor that the suite is tested with (`executor/modelagent`).
  Their package comments say how
  each reads what its documents leave open.
- **The in-process attachment.** `conformance/inprocess` gives the runner the
  harness's own relay, in each of its three modes, and its own collector, in
  each of its forms, from memory, on in-memory networks (`memnet`): what a
  launcher gives a real component from the kernel. A module's `go test` runs
  its suite against each of these configurations, so that a suite and the
  model written beside it cannot disagree unnoticed, with no root, namespace
  or container runtime. For a release it gives the harness's fixture release
  (`conformance/release/fixture`), whose binary, the harness's relay
  stand-in on the launch interface, it builds with the `go` command and
  starts as a process of the host on loopback; each faulty fixture is held,
  by its suite's tests, to failing the case that looks for its fault. For a
  driver registry it gives the fixture registry
  (`conformance/registry/fixture`), as a directory and over `https`, and for a
  client the model client (`conformance/registry/modelclient`), a copy of the
  test's own program; their faulty ones are held to failing likewise. The
  model executor (`conformance/executor/modelagent`) it runs in docker's
  containers, as a target's is: `go test` skips those tests on a host whose
  docker does not answer, and never in CI. The attachment is
  not a launcher: no target file and no command can name it.
- **Versions.** Each directory's `CHANGELOG.md` starts with the version its
  next release will be, `## vX.Y.Z`, newest first; a pull request that changes
  a directory adds that version, and names it in the directory's row of the
  index above. The command reads its version from there. A
  specification's `go.mod` names the harness version it is released with.

## Releases

A release is a tag `<directory>/vX.Y.Z` on a commit of `main`, one directory
to a tag, at the version at the head of that directory's `CHANGELOG.md`; a
pre-release, below, is one with a suffix on a pre-release branch. A tag
is never moved: a fault found after a release is fixed by a pull request and a
new release of the directory at fault.

- **A specification's release** carries its command. The `release` workflow
  builds `bw-conformance-<directory>` with
  `go install github.com/buildwarden/buildwarden-specs/<directory>/cmd/bw-conformance-<directory>@<directory>/vX.Y.Z`,
  with `CGO_ENABLED=0`, for Linux, macOS and Windows on `amd64` and `arm64`,
  and attaches the six binaries,
  `bw-conformance-<directory>_vX.Y.Z_<os>_<arch>` (`.exe` on Windows), with
  `SHA256SUMS`. A binary carries the harness its release names, and so does a
  build from a `go.mod` that names the tag: `go install` builds exactly what
  the tag serves, with the versions its `go.mod` lists.
- **A release of a ledger directory** has the section of its `CHANGELOG.md`
  as its notes and attaches nothing: it has no command. Before a tag of one is
  released, the workflow checks it with `ledgercheck/`, by the rules for every
  tag.
- **The harness's release**, `conformance/vX.Y.Z`, attaches nothing. Its tag
  is pushed before the tags of the specifications that name it, because
  `go install` resolves it.
- **A pre-release** is a tag `<directory>/vX.Y.Z-dev.N` or
  `<directory>/vX.Y.Z-rc.N`, `N` counting from 1, the harness's included,
  pushed when a consumer's pin needs one. Its commit is on a *pre-release
  branch*, one whose changes are tagged as pre-releases until they are
  released: `main`, until BuildWarden 1.0.0, and a program's branch while the
  program runs, now `program/componentization`. Its `vX.Y.Z` is the version at
  the head of the directory's `CHANGELOG.md`, the next minor after the
  directory's newest release, which is what `ci` requires of a change to a
  pre-release branch (`make check-release PROGRAM=1`). So it orders above every
  release and below the release still to come; when pushed, a tag whose `vX.Y.Z` is not
  newer than every release is refused. It is built and attached as a
  release is, and published as a GitHub pre-release that is never marked
  latest, with the `CHANGELOG.md` section of `vX.Y.Z` as its notes. Any
  other suffix is refused.
- **A specification's go.mod on a pre-release branch** requires the harness at
  the head of `conformance/CHANGELOG.md` when that is released. When it is
  not, the harness's head has only pre-release tags and `go install`
  resolves the version the `go.mod` requires, so a changed specification
  requires the pre-release the tree's harness is: the harness's newest
  pre-release of its head, `conformance vX.Y.Z-dev.N` or `-rc.N`, or, when
  the same change touches the harness, the next `-dev` tag, which
  is made of that change (`make check-release PROGRAM=1` checks which).
  A change touches the harness when its tree's `conformance/` differs from
  that newest pre-release tag, not from `main`, whose harness may be ahead of
  it and from which a program's differs for as long as the program runs;
  while the harness's head has no pre-release tag, when it differs from the
  merge base with `main`, as for every other directory.
  `go.work` then replaces that version by `./conformance` too, and a replace
  line at a pre-release no `go.mod` requires is refused. The harness's tag
  is pushed first, and the `release` workflow confirms the required harness
  version is tagged before it builds (a release's must be a release).
- **From BuildWarden 1.0.0, `main` is no pre-release branch.** A
  specification there requires the harness's release, and a change heads a
  directory above its newest release, not its newest tag, so a patch or a
  minor may still be released below the version that a pre-release is of
  (`make check-release`, without `PROGRAM`).
- **Tags are pushed one to a push,** because a push of more than three tags
  starts no workflow run. A run that was missed or that failed is made again
  by hand, `release` with the existing tag as its input, without touching
  the tag. The ledger's ten directories are tagged in one round, at one
  version and one commit, by this command, in a clone of this repository:

  ```sh
  for d in build-ledger metadata-artifact metadata-environment metadata-environment-container metadata-http-body \
    metadata-http-headers metadata-http-open metadata-redacted environment-oci-image environment-vm-disk-chain; do
    git ls-remote --exit-code origin "refs/tags/$d/<version>" && continue
    git tag -f -a -m "$d/<version>" "$d/<version>" <commit> && git push origin "refs/tags/$d/<version>" || break
  done
  ```

  It stops at the first that fails; run it again as it is, with the same
  version and commit, until it ends without an error. It passes over a tag the
  remote already has, printing its line, and never moves one there: `-f`
  replaces a local tag only, such as one whose push failed. A later change of
  one directory is a tag of that one alone.

The `implementations` workflow, weekly and on demand, runs the newest release
of each specification's suite against each known implementation at its newest
release, and publishes the table in its run's summary. It is not a merge gate:
a specification change is merged before the code that implements it. It runs
the Go relay's image, `ghcr.io/buildwarden/relay:<tag>` at
buildwarden/buildwarden's newest release tag, with the target file
`tools/conformance/targets/relay-oci.toml` of that release, and each released
binary checked against its `SHA256SUMS`; and that release's executor,
`cmd/warden-io`, built from its tag as a driver builds it, with the target file
`warden-io.toml` beside the other, for `executor-initialize` and
`bootstrap-config`. A release that has no such file is
named so in the table and nothing is run against it.

## Working here

The eleven specifications' modules and the harness's form one workspace, `go.work`, whose `replace` line names
the harness version in progress, the one at the head of
`conformance/CHANGELOG.md`. The ledger's ten modules and `ledgercheck/` are
outside it, and are built with `GOWORK=off`: they require nothing of the
harness.

- `make check` runs everything `ci` runs. The executor's cases are tested in
  docker's containers, on images prepared on the first run (**An executor's
  target file**); without docker those tests are skipped, but not in `ci`.
- `make check-ledger`, a part of it, checks the ledger's documents alone. For a
  change to a branch other than `main`, `INTO=<branch>` names it.
- `make tidy` tidies each module's `go.mod` and `go.sum`. Run it instead of
  `go mod tidy`: a specification names a harness version that has no tag until
  it is released, which `go mod tidy` alone cannot resolve.
- No module here requires `github.com/buildwarden/buildwarden`: a suite that
  shared code with the Go relay would agree with its bugs.
