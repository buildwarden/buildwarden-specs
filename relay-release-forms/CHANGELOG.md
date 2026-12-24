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
- G3 is deleted: the Go relay's VM init brings its build interface up
  unaddressed and takes its upstream address by DHCP, which the amended
  FORM-32 allows.
