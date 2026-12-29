# Changelog

The `build-ledger` specification, released as the tags `build-ledger/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.1.0

- The first release here: the ledger's wire format, with the index and the
  rule (RELAY-05) of the ledger's documents, version 1, moved from
  buildwarden/buildwarden's `specs/build-ledger/`. The format is unchanged: a
  ledger written before the move is read and verified as it was.
