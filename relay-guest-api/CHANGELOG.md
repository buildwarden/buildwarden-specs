# Changelog

The `relay-guest-api` specification, released as the tags `relay-guest-api/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.2.0

- Notes only: GUEST-54 no longer says that the reference executor leaves a
  build that fails before its script incomplete, since it completes it
  (`executor-initialize` v0.2.0, INIT-43); and the known divergence D12 goes,
  since that executor, started with no gateway, stops at once and asks no
  `http://artifacts/health` (INIT-5). GUEST-32 still says that there is no such
  path. No requirement changes. The suite
  names the harness at `conformance/v0.3.0-dev.11`.
- The ledger's specification is linked where it is now, `build-ledger/` of this
  repository. No requirement changes.
- Notes only, no requirement of the relay changes: the executor saves the
  truststore of `/ca.jks` as served (`executor-initialize` v0.2.0, INIT-27)
  and learns that a relay does not serve it from its `404`.
- GUEST-61 is new: at the completion the relay stops taking requests it
  would record, waits for the exchanges in progress as the claim's
  `trailing_download_timeout_seconds` says (`relay-claim` v0.2.0, CLAIM-57),
  and cuts off those it has not recorded whole by then, which without the
  field is at once: their connection closes before the response's end, and
  the ledger holds their open record and no closing one. A completion made
  again during the wait is answered only once the first has been sent to the
  collector. GUEST-21 and GUEST-39 end the ledger
  after it, GUEST-55 excepts the rest of the exchanges it waits for, and
  GUEST-20 counts the wait as activity. The Go relay does not meet it (Known
  divergences, G3). New cases: a download still running at the completion,
  without the field, with a limit it ends within and one it does not, and
  with -1; an artifact still being stored; a new request, and a completion made again,
  during the wait; and a wait with nothing in progress. The suite needs the harness at
  `conformance/v0.3.0-dev.8`.
- GUEST-43: the relay verifies an upstream against the roots of the
  claim's `upstream_ca_certs` and no others, and with `null` opens no
  upstream TLS connection at all, the `https:` absolute form on port 80
  included (`relay-claim` v0.2.0, CLAIM-26). It SHOULD offer the hybrid
  post-quantum group X25519MLKEM768 (0x11EC), with a key share in its
  first ClientHello.
- GUEST-46: a relay whose claim gave no upstream roots refuses every
  upstream TLS connection; and a relay whose ledger stream failed records
  nothing more, answering every request it would record `503 ledger
  unavailable`, unrecorded, while its unrecorded endpoints, the
  completion and DNS go on. The second clause has no case yet.
- **Incompatible:** GUEST-46: every relay with a build link refuses the
  loopback, unspecified, private, link-local and cloud metadata addresses,
  which only a host-mode relay had to, except those the claim's
  `upstream_allow` lists (`relay-claim` v0.2.0, CLAIM-56), which it does not
  refuse. A vm-mode relay that carried a build to its host, its LAN or a
  metadata service no longer conforms: the Go relay does (Known divergences,
  G2). An IPv4 address mapped into IPv6 is held to the IPv4 rule, and the
  relay's own connections, to its resolvers and a `collector_url`, are not
  held to it. The case for the ranges applies to every relay with a build
  link, and new cases check that a listed address is not refused, that the
  addresses beside the listed ones are, and that a network listed around the
  build link opens no address of the link.
- GUEST-57: a relay with a build link (vm mode, and host mode) serves DNS,
  the proxy, interception and the control plane on the build link alone:
  on a kernel interface bound to the relay's address and to no address of
  another interface. That nothing reaches the relay's address over another
  interface is the driver's. GUEST-2's note says the Go relay binds them at
  the relay's address in vm mode. New case: none of them answers at the
  claim endpoint's address, where another build's relay on a shared
  network could reach it.
- GUEST-58 to GUEST-60: the relay serves its certificate authority's
  certificate in the formats in common use, as truststore paths
  `/ca.<format>` of `artifacts`: `GET /ca.jks`, a JKS keystore
  (`application/x-java-keystore`) byte for byte as `executor-initialize`
  INIT-27's, and `GET /ca.p12`, a PKCS #12 store (`application/x-pkcs12`)
  with one unencrypted trusted-certificate entry under the alias `warden`
  and an HMAC-SHA256 MAC under `changeit`, salted from the certificate. Both
  are the same bytes for the same certificate, and neither is recorded
  (GUEST-50). They are served for `GET` alone and reserve no name: a `POST`
  to either is an upload (GUEST-30, GUEST-31, GUEST-32), and GUEST-46's
  unrecorded endpoints name them. The Versioning paragraph no longer
  promises a version query with them. The Go relay serves neither (Known
  divergences, G1). New cases: each truststore served on port 80 and
  inside TLS, read and held to the bytes the document states, not
  recorded; a `POST` to each stored as an artifact while its `GET` still
  serves the truststore; a `/ca.<format>` that no requirement gives, and a
  truststore path by `PUT` or `DELETE`, answered `404`; and neither served
  on the control plane.
- New cases: the relay's upstream TLS negotiates X25519MLKEM768 with an
  origin that prefers it; and with `upstream_ca_certs` `null` a request
  inside TLS is answered `502` and recorded, no TLS handshake reaches the
  origin, and HTTP is proxied. Every claim the suite sends carries the
  harness's CA.
- The case for GUEST-16 gives each lookup 15 s, not 10: with one resolver
  silent and one refusing, a relay whose network stack does not tell it of
  the refusal waits the 5 s GUEST-15 allows for each. The answer it expects
  is unchanged.
- The cases for GUEST-4 to GUEST-7 are not applicable to a target that
  declares `kernel_interface`: its relay's own kernel reads the frame link,
  and the relay serves that kernel's interface. So GUEST-2's case applies to
  it, and the DNS cases ask over TCP too (GUEST-12), as on an `ip` link. No
  requirement changes, and no other target. The suite needs the harness at
  `conformance/v0.3.0-dev.4`.

## v0.1.0

- The first release: version 1 of the document, with its requirements
  `GUEST-<n>`, and the suite that checks them.
