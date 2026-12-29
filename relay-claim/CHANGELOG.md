# Changelog

The `relay-claim` specification, released as the tags `relay-claim/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.2.0

- The ledger's specification is linked where it is now, `build-ledger/` of this
  repository. No requirement changes.
- CLAIM-57 is new: the optional field `trailing_download_timeout_seconds`,
  how long the relay waits when the build completes for the exchanges still
  in progress (`relay-guest-api` GUEST-61): 0, as when absent, not at all; a
  positive integer, at most that many seconds; -1, until every one has ended.
  Any other value is refused `400 invalid claim: `. The Go relay knows no
  such field (Known divergences, N41). New cases: a claim with each kind of
  value that is taken, and one for each that is refused. The suite needs the
  harness at `conformance/v0.3.0-dev.8`.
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
- **Incompatible:** `upstream_ca_certs` is required (CLAIM-26). It is a
  non-empty array of PEM bundles, the only roots of the relay's upstream
  TLS, or `null`, no roots, with which the relay opens no upstream TLS
  connection at all. A claim with the field absent, an empty array, or an
  entry that holds no certificate or one that cannot be parsed is refused
  `400 invalid claim: `. Every claimant that leaves the field out is now
  refused: the Go relay's claimants do (Known divergences, N36). A relay
  has no roots of its own, and its upstream scheme is the one the build
  asked for.
- **Incompatible:** CLAIM-27 and the field `upstream_system_ca` are
  removed; a claim that carries it is refused as one with an unknown
  field (CLAIM-19). The identifier is not reused.
- CLAIM-55 is new: the optional field `build_timeout_seconds`, a positive
  integer, after which the relay's CA is valid until the claim plus the
  larger of 24 hours and the timeout, plus an hour; without it, the claim
  plus 25 hours.
- CLAIM-56 is new: the optional field `upstream_allow`, the private,
  link-local or metadata addresses, each an IPv4 address or network, that a
  relay with a build link carries the build's requests to where it would
  refuse them (`relay-guest-api` GUEST-46). An address inside the build link
  is never excepted, and a container-mode relay refuses a claim that carries
  the field. CLAIM-41 points to GUEST-46 for what else a relay refuses. The
  Go relay knows no such field (Known divergences, N40). New cases: a claim
  for each rule an entry breaks, one with an entry of each kind that is
  taken, and container mode's refusal. The suite needs the harness at
  `conformance/v0.3.0-dev.4`.
- CLAIM-54 is new: a container-mode relay takes as its address the one
  IPv4 address of the build interface its launch names
  (`relay-release-forms`, FORM-28), and refuses the claim with none or
  several. It is not machine-checked.
- CLAIM-8, CLAIM-12, CLAIM-25 and CLAIM-50 are narrowed, so that Known
  divergences D5 to D8 are no longer allowed: the token is accepted only
  as `Bearer <token>`; a tunnel request without its upgrade headers is
  answered `400`; a `capture_mode` that is none of its values is refused;
  and an unusable `environment` is found before the ledger stream opens.
- CLAIM-18, CLAIM-20 and CLAIM-32 say that `null` is a value of
  `upstream_ca_certs` of its own, that the field is not an optional one,
  and that a relay that reads no resolver configuration has none.
- Known divergences N34 to N39 are new, and the pointer to the design that
  numbered D1 to N33 names where it is kept now.
- The suite sends the harness's CA in every claim it means to be accepted,
  and gains cases for the refused `upstream_ca_certs`, for `null` (an HTTP
  fetch succeeds and the origin sees no TLS handshake), for a relay that
  declares it reads no resolver configuration, for an `https`
  `collector_url` that fails the start, and for the CA's lifetime. It
  drops the `upstream_system_ca` cases. It needs a harness whose target
  format declares `no_resolver_config`.
- The case for a vm-mode relay's lease (CLAIM-37) checks, for one whose
  build link is a frame link, the lease the build environment took on it.
- The case for a vm-mode claim without a `build_link` splits on what the
  target declares of the relay's build interface before the claim: where
  it holds an address, the claim is accepted, as before; where the target
  declares `pre_claim_address = false`, it holds none, and the case expects
  `400` and a body that starts `claim refused: ` (CLAIM-38), and then a
  claim with the `build_link` accepted (CLAIM-48). CLAIM-38's text is
  unchanged. The suite needs the harness's `conformance/v0.3.0`, whose
  target format states it.


## v0.1.0

- The first release: version 1 of the document, with its requirements
  `CLAIM-<n>`, and the suite that checks them.
