# The ledger format's documents

The BuildWarden ledger format, versioned and long-lived (RELAY-05, below). The
relay is a reference implementation of these documents; a third-party reader
or writer needs nothing else. They are in ten directories of this repository:
this one, which holds the wire format, and one for each schema. This page is
the index of all ten, and its rules are theirs.

Each directory is versioned by itself: its `CHANGELOG.md`, its tags
`<directory>/vX.Y.Z` and its Go module, by which a consumer pins it. Nothing
names a version of the whole format. A document names another by its directory
and its major version, with a relative link such as
`../metadata-http-open/v1.md`, and never by a `vX.Y.Z`: a tag is a commit of
the whole repository, so a link followed from a tag shows the other document as
it was at that tag.

## Layout

```
build-ledger/
  README.md                      this index
  v<N>.md                        ledger wire format, one per major version (prose only)
  v<N+1>.md                      a working draft of the next major version, on a program's branch only
metadata-<name>/
  v<N>.md                        a record metadata schema's document
  v<N>.schema.json               ... and its machine schema, beside it
environment-<type>/
  v<N>.md                        a signed environment payload's document
  v<N>.schema.json               ... and its machine schema, beside it
```

Each directory also has its `CHANGELOG.md`, its `go.mod`, which requires
nothing, and `spec.go`, a Go package that embeds the directory's files.

A schema and its document share a major version and change together; a new
major version adds `v<N+1>.schema.json` and `v<N+1>.md` beside the old pair,
which stays for ledgers already written.

The next major version of the ledger format, or of a schema it adds or
changes, may be developed as a *working draft* beside the current one, on a
program's branch (`program/<name>`) only. `main` takes no draft, although it
takes pre-releases until BuildWarden 1.0.0. Each draft document opens with
this status block:

> **Working draft, unreleased.** Not a released version of the
> ledger format. No released or pre-released build writes it; it may change
> until it is finalized as v<N>.

and the Documents list below names it "v<N> (working draft, unreleased)". Only
tests and conformance suites write a draft; every ledger a release wrote is
v1. A draft reaches `main` only finalized:
`make check-ledger` fails a document with the status block on a pull
request or push to `main`.

## Documents

- [Ledger wire format, v1](v1.md)

| `$id` | Document | Machine schema |
|-------|----------|----------------|
| `https://github.com/buildwarden/buildwarden/schemas/v1/http-open.json` | [metadata-http-open v1](../metadata-http-open/v1.md) | [v1.schema.json](../metadata-http-open/v1.schema.json) |
| `https://github.com/buildwarden/buildwarden/schemas/v1/http-headers.json` | [metadata-http-headers v1](../metadata-http-headers/v1.md) | [v1.schema.json](../metadata-http-headers/v1.schema.json) |
| `https://github.com/buildwarden/buildwarden/schemas/v1/http-body.json` | [metadata-http-body v1](../metadata-http-body/v1.md) | [v1.schema.json](../metadata-http-body/v1.schema.json) |
| `https://github.com/buildwarden/buildwarden/schemas/v1/artifact.json` | [metadata-artifact v1](../metadata-artifact/v1.md) | [v1.schema.json](../metadata-artifact/v1.schema.json) |
| `https://github.com/buildwarden/buildwarden/schemas/v1/redacted.json` | [metadata-redacted v1](../metadata-redacted/v1.md) | [v1.schema.json](../metadata-redacted/v1.schema.json) |
| `https://github.com/buildwarden/buildwarden/schemas/v1/environment.json` | [metadata-environment v1](../metadata-environment/v1.md) | [v1.schema.json](../metadata-environment/v1.schema.json) |
| `https://github.com/buildwarden/buildwarden/schemas/v1/environment-container.json` | [metadata-environment-container v1](../metadata-environment-container/v1.md) (legacy) | [v1.schema.json](../metadata-environment-container/v1.schema.json) |
| `https://github.com/buildwarden/buildwarden/schemas/v1/environment-oci-image.json` | [environment-oci-image v1](../environment-oci-image/v1.md) | [v1.schema.json](../environment-oci-image/v1.schema.json) |
| `https://github.com/buildwarden/buildwarden/schemas/v1/environment-vm-disk-chain.json` | [environment-vm-disk-chain v1](../environment-vm-disk-chain/v1.md) | [v1.schema.json](../environment-vm-disk-chain/v1.schema.json) |

## `$id` policy

A schema's `$id` is a stable name, not a location. Ledgers list these
strings in their header's `schemas` array, so they never change:

- The `$id`s above, of the form
  `https://github.com/buildwarden/buildwarden/schemas/v1/<name>.json`, date
  from before this layout, and from when these documents were in
  buildwarden/buildwarden, and are kept for good. They do not resolve to a
  file; use the table above to find one.
- A schema added later takes an `$id` that mirrors its path here:
  `https://github.com/buildwarden/buildwarden-specs/<directory>/v<N>.schema.json`.

## RELAY-05 — Versioned, long-lived spec and schema docs

The rule came here with the documents and keeps the number that other
documents cite.

**Severity:** MUST
**Check:** automated + agent-judgment

The ledger format is strongly versioned: one spec document per major version, with
prior versions preserved for historical reference and support. Metadata schemas
BuildWarden defines or uses get their own schema documents under the same
per-version discipline, so additional metadata layouts can be added without
disturbing existing ones. The reader stays backward-compatible across the versions
it claims to support.

The relay is a reference implementation. Pre-1.0 it may still drive frequent schema
updates; post-1.0, breaking format changes are rare and deliberate given how long
these documents live.

**Target layout** — documentation and machine-enforced schema live side by side
and are enforced to match:

```
build-ledger/
  v1.md                ledger wire-format spec (prose; binary format)
  v2.md                (future major versions kept alongside)
  README.md            index of the specs
metadata-http-open/
  v1.md                schema documentation
  v1.schema.json       machine-enforced schema, beside its doc
metadata-<name>/
  v1.md
  v1.schema.json
environment-<type>/
  v1.md                signed environment payload schema documentation
  v1.schema.json
```

`build-ledger/` is prose only (it describes a binary wire format, with no JSON
counterpart). Each `metadata-<name>/` carries the doc and the machine schema
together. `environment-<type>/` holds the schemas of signed environment
payloads (an OCI image, a VM disk chain), paired like `metadata-<name>/`.

**Schema identity.** A schema's `$id` is a stable name, not a location. Ids
already written into ledgers, including the pre-migration
`https://github.com/buildwarden/buildwarden/schemas/v1/<name>.json` forms,
never change; new schemas take ids that mirror their path.

**Enforced-to-match**, split by what is checkable:

- Deterministic: a machine schema and its doc are co-located, share the major
  version, and CI fails if one changes in a commit without the other. A new schema
  version with no matching doc, or vice versa, is a hard fail.
- Agent-judgment: field-level parity, i.e. the doc actually describes what the
  schema enforces and has not drifted in meaning.

The layout is in place: the ledger spec and every schema live in the ten
directories, and `make check-ledger` enforces the deterministic half.

## The checks

`make check-ledger`, a part of `make check`, holds the ten directories to this
page; the package comment of [`ledgercheck/`](../ledgercheck/main.go) lists what
it checks. It measures a change of a schema or a document from the branch the
pull request goes to. A change that is rightly of one of the two alone, such as
a corrected typing error in a document, is excused by a trailer in the message
of one of the pull request's commits:

```
Tier1-Allow: RELAY-05 <path-glob>: <reason>
```

`*` and `?` in the glob match within one path element, and a glob that ends in
`/` matches everything in that directory.
