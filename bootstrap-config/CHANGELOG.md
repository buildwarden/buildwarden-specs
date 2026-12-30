# Changelog

The `bootstrap-config` specification, released as the tags `bootstrap-config/vX.Y.Z`.
The newest version comes first. A change to this directory adds the version
it will be released as.

## v0.2.0

- **An executor reads the config strictly.** BOOTCFG-14, which allowed four
  loose readings, is removed. BOOTCFG-12 now also rejects a member name that
  differs in case, a member given twice, a byte order mark, and anything but
  JSON white space after the object; and BOOTCFG-10 takes only JSON white space
  as the empty config. A producer that meets BOOTCFG-4 sends nothing of the
  kind.
- **An executor with no procedure for `exclusive` stops.** BOOTCFG-8 let it
  apply `append` instead.
- BOOTCFG-7: `exclusive` puts the relay's CA in place of the system's roots.
  Whether a build can then add a root of its own is `executor-initialize`'s to
  say (INIT-19), and it can on Red Hat style systems.
- The executor's cases are new, for BOOTCFG-7 and BOOTCFG-9 to BOOTCFG-13: a
  target of the role `executor` runs them, in Linux guests, with docker. The
  suite needs the harness at `conformance/v0.3.0-dev.11`.
- The known divergence N1 is resolved.
- Released with the harness at `conformance/v0.3.0-dev.4`, whose claimant
  sends `upstream_ca_certs` in every claim (`relay-claim` v0.2.0); no
  requirement changes.

## v0.1.0

- The first release: version 1 of the document, with its requirements
  `BOOTCFG-<n>`, and the suite that checks them.
