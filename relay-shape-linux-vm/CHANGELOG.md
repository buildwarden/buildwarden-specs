# Changelog

The `relay-shape-linux-vm` specification, released as the tags
`relay-shape-linux-vm/vX.Y.Z`. The newest version comes first. A change to this
directory adds the version it will be released as.

## v0.1.0

- The first release: version 1 of the document, the shape `linux-vm/v1`, with
  its requirements `LINUXVM-<n>`, the schema of its manifest entry
  `v1.entry.schema.json`, and the suite that checks a release's entries and
  boots the one for the harness's own architecture.
- `v0.1.0-dev.1` did not have LINUXVM-25: a launcher gives a machine that can
  power itself off, by ACPI's S5 state on `amd64` and by PSCI 0.2 or later on
  `arm64`. Nor did it say, as LINUXVM-22 does now, that a failed announcement
  of the relay's upstream address does not stop a boot. Its case of LINUXVM-22
  passed an image that resets the machine; it now asks for the kernel's own
  line that it powers off, `reboot: Power down`.
- `v0.1.0-dev.2` allowed only a machine that powers itself off. An `amd64`
  machine with no S5 state of ACPI, such as Firecracker's, may now end by a
  reset: its launcher gives `reboot=k`, ends the machine at its first reset and
  never lets it boot again (LINUXVM-25), and the image resets it where it would
  power another off (LINUXVM-22, LINUXVM-23), unless it stops before it knows
  which machine it is on: it never resets one then, and a machine with no
  power-off may stay up, halted (LINUXVM-22). On `amd64` the devices may be
  virtio over MMIO, described by ACPI tables, by `virtio_mmio.device=` words or
  by both in the same order (LINUXVM-8, LINUXVM-9). KVM's paravirtual clock may be the clock on
  `amd64` (LINUXVM-10), and the limit of the command line counts the words the
  hypervisor adds (LINUXVM-24). The suite and the entry are unchanged.
