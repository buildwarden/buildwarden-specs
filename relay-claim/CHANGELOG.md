# Changelog

The `relay-claim` specification, released as the tags `relay-claim/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.2.0

- CLAIM-39 is amended: a host-mode relay claimed without a `build_link`
  builds its link on the segment it was started with, where it was
  started with one, and refuses the claim with `400` and a body that starts
  `claim refused: ` where it was started without one. Every relay that met
  the old wording meets the new one.
- The case for a host-mode claim without a `build_link` applies to a
  target that states its segment, and checks the build's lease on that
  segment; a new case claims a host-mode target that states no segment
  without a `build_link`, expects the refusal, and then claims it with one
  (CLAIM-39, CLAIM-48). The suite needs the harness's `conformance/v0.3.0`,
  whose target format states a host-mode relay's segment.

## v0.1.0

- The first release: version 1 of the document, with its requirements
  `CLAIM-<n>`, and the suite that checks them.
