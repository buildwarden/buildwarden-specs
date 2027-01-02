# Changelog

The `relay-shape-oci-image` specification, released as the tags
`relay-shape-oci-image/vX.Y.Z`. The newest version comes first. A change to
this directory adds the version it will be released as.

## v0.1.0

- The first release: version 1 of the document, the shape `oci-image/v1`, with
  its requirements `OCIIMAGE-<n>`, the schema of its manifest entry
  `v1.entry.schema.json`, and the suite that checks a release's entries, reads
  each archive to its image, and starts the one for the harness's own
  architecture with docker.
