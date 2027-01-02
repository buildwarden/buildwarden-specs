# Changelog

The `collector-inputs` specification, released as the tags `collector-inputs/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.2.0

- COLLIN-30: the relay's wait at the completion for the exchanges in progress
  (`relay-guest-api` GUEST-61) is activity, so the heartbeats go on while it
  waits. New case. The suite needs the harness at
  `conformance/v0.3.0-dev.8`.
- Released with the harness at `conformance/v0.3.0-dev.4`, whose claimant
  sends `upstream_ca_certs` in every claim (`relay-claim` v0.2.0), which
  changes no requirement.

## v0.1.0

- The first release: version 1 of the document, with its requirements
  `COLLIN-<n>`, and the suite that checks them.
