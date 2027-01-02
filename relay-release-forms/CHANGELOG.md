# Changelog

The `relay-release-forms` specification, released as the tags `relay-release-forms/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.1.0

- The first release: version 1 of the document, with its requirements
  `FORM-<n>`, the manifest's schema `v1.manifest.schema.json`, and the suite
  that checks a release against them.
- Container mode takes `--build-if` too (FORM-28, FORM-29): the interface
  that holds the relay's one IPv4 address by the time it is claimed
  (FORM-35; `relay-claim` CLAIM-54). The fixture release's binary takes it
  in container mode. Released with the harness at
  `conformance/v0.3.0-dev.4`.
- FORM-32 is amended: in vm mode the environment gives the build
  interface up, and may leave it with no address when every claim of the
  binary carries a `build_link` (`relay-claim` CLAIM-37 addresses it,
  CLAIM-38 refuses a claim without one); otherwise it configures the
  binary's pre-claim address and prefix. The gateway is gone from FORM-32
  and from FORM-35's vm sentence: the relay is the build link's gateway.
- The Conformance section: a release's binary meets FORM-28 to FORM-31 and
  FORM-33, and a launcher's environment FORM-32 to FORM-38. FORM-32 is the
  environment's.
- Shapes names the first shape, `linux-vm/v1`, whose document is
  `relay-shape-linux-vm`. No requirement changes. Released with the harness
  at `conformance/v0.3.0-dev.6`.
- Host mode is removed: no release carries it. `--fd` leaves the launch
  interface and `host` the manifest's `modes`, so `--build-if` is required in
  every mode (FORM-29); FORM-43 is withdrawn, and its number is not used
  again; and FORM-8, FORM-28, FORM-35, FORM-36 and the binary entries'
  examples lose their host-mode clauses. The suite starts the binary in
  container mode, on loopback and as a process of the host, where it started
  it in host mode in the Linux sandbox: the case `host-start` is `start`, and
  the launch cases apply where the manifest names a binary of the harness's
  platform with the mode `container`. Released with the harness at
  `conformance/v0.3.0-dev.8`.
- G3 is deleted: the Go relay's VM init brings its build interface up
  unaddressed and takes its upstream address by DHCP, which the amended
  FORM-32 allows.
- The ledger's specification is linked where it is now, `build-ledger/` of this
  repository. No requirement changes.
