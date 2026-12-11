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
  `conformance/v0.3.0-dev.3`.
