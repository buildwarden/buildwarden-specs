# Changelog

The `executor-initialize` specification, released as the tags `executor-initialize/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.2.0

- **A step that failed stops `initialize`.** Until now the network step on
  macOS and Windows, and a trust store that did not take the CA, were reported
  and passed. INIT-13, INIT-14, INIT-20, INIT-21 and INIT-22 say what has to be
  there afterwards. With `append` on Linux a failed `update-ca-certificates`
  no longer falls back to the bundle.
- **A failure before the script is reported to the relay**, once that has
  answered and without `--hold`: its line as the build's output, then the
  completion with code 1 (INIT-43). For a network step that failed, the
  executor still waits for the relay, as long as for a build, and then reports.
- **What cannot take effect is an error:** no gateway, or one that is not an
  IPv4 address (INIT-5); an argument that is no flag, or a flag with no value
  (INIT-6); `--ip` or `WARDEN_IP` on Linux and macOS (INIT-15); and `exclusive`
  on macOS and Windows (INIT-23). A launcher passes a new flag only to an
  executor that knows it (Versioning).
- **On macOS the launcher gives the CA its trust, and the executor checks it**
  (INIT-21). macOS 27.2.1 refuses root a change of the trust settings, so
  `security add-trusted-cert`, which v0.1.0 asked for, cannot work in a guest with
  no user. The executor stops when the system does not trust the CA, changes no
  trust setting and no right, and still puts the CA in the System keychain and
  `/etc/ssl/cert.pem`.
- **`exclusive` on Linux lasts** (INIT-19). It covers `/etc/pki/tls/certs`, which
  OpenSSL reads on Enterprise Linux 10, and the other bundles of Red Hat style
  systems; it writes through their links and keeps them, but for one whose
  target cannot be written, which it replaces; it takes the distribution's roots
  from p11-kit's trust sources, and leaves there the CA and those that a build or
  its image adds in `/etc/pki/ca-trust/source`; and its `update-ca-certificates` hook restores
  every one of its files. On Enterprise Linux there is then no
  `/etc/ssl/certs/ca-certificates.crt`, which came of replacing the link: the
  baseline's variables name `/etc/pki/tls/certs/ca-bundle.crt` (INIT-26,
  unchanged).
- A rewrite of the Windows hosts file adds no empty line (INIT-14).
- **The specification has a suite.** A target of the role `executor` runs it: in
  Linux guests, with docker. Only the requirements of Windows and macOS guests
  are still listed as not machine-checked. The suite needs the harness at
  `conformance/v0.3.0-dev.11`.
- The known divergences D12, D13, D14, N3, N4, N28, N29 and N30 are resolved.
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
