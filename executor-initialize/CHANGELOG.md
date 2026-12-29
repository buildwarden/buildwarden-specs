# Changelog

The `executor-initialize` specification, released as the tags `executor-initialize/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.2.0

- INIT-27: the executor fetches the Java truststore from the relay, `GET
  http://artifacts/ca.jks` (`relay-guest-api` GUEST-59), and saves it as
  served, in place of making one; any answer but `200` fails the step.
  INIT-39 makes that request the first of the baseline's step. The bytes are
  those v0.1.0 had the executor write, so one that meets this version meets
  v0.1.0 against a relay that serves GUEST-59.
- Released with the harness at `conformance/v0.3.0-dev.4`, whose launchers
  import its network stack; no requirement changes.

## v0.1.0

- The first release: version 1 of the document, with its requirements
  `INIT-<n>`, each listed as not machine-checked because the specification's suite
  is S2's.
