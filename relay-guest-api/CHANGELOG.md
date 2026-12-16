# Changelog

The `relay-guest-api` specification, released as the tags `relay-guest-api/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.2.0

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
- GUEST-57: a relay with a build link (vm mode, and host mode) serves DNS,
  the proxy, interception and the control plane on the build link alone:
  on a kernel interface bound to the relay's address and to no address of
  another interface. That nothing reaches the relay's address over another
  interface is the driver's. GUEST-2's note says the Go relay binds them at
  the relay's address in vm mode. New case: none of them answers at the
  claim endpoint's address, where another build's relay on a shared
  network could reach it.
- New cases: the relay's upstream TLS negotiates X25519MLKEM768 with an
  origin that prefers it; and with `upstream_ca_certs` `null` a request
  inside TLS is answered `502` and recorded, no TLS handshake reaches the
  origin, and HTTP is proxied. Every claim the suite sends carries the
  harness's CA. The suite needs the harness at
  `conformance/v0.3.0-dev.3`.

## v0.1.0

- The first release: version 1 of the document, with its requirements
  `GUEST-<n>`, and the suite that checks them.
