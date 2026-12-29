# Changelog

The `collector-outputs` specification, released as the tags `collector-outputs/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.2.0

- The ledger's specification is linked where it is now, `build-ledger/` of this
  repository. No requirement changes.
- COLLOUT-26 is narrowed: the relay opens `PUT /v1/ledger` before it sends
  any output of the build (an artifact, a capture or the console), no longer
  before every other output of the session. `PUT /v1/environment`, which a
  relay sends at the moment it opens the ledger request, is ordered by
  COLLOUT-27 alone. Exactly one ledger request in a session stays. Every
  relay that met the old wording meets the new one.
- The case for the ledger's order compares the ledger request with the
  outputs of the build only. It read the order in which a collector's
  handlers start as the order the relay sent, which over the tunnel's one
  HTTP/2 connection it is not, and so failed a conforming relay now and
  then on `PUT /v1/environment`.
- The suite is released with the harness at `conformance/v0.3.0`, as a
  change on the program trunk is, and uses nothing new of it.
- The suite's claims carry `upstream_ca_certs` as `relay-claim` v0.2.0
  requires, and the suite needs the harness at `conformance/v0.3.0-dev.4`,
  whose claimant always sends it; no requirement changes.

## v0.1.0

- The first release: version 1 of the document, with its requirements
  `COLLOUT-<n>`, and the suite that checks them.
