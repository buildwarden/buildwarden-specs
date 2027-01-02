# Changelog

The `driver-registry` specification, released as the tags `driver-registry/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.1.0

- The first release: version 1 of the document, with its requirements
  `REG-<n>`, and the schemas of the two files a registry serves.
- The suite, for a registry (`role = "registry"`) and for a client
  (`role = "client"`). Five requirements that no case checks are listed as
  not machine-checked, and the document's Conformance section says what the
  cases leave out of the others.
- REG-32: a client whose own version has a pre-release may count the entries
  that have one when it is asked for no version. A released client still does
  not.
