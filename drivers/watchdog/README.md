# Watchdog drivers

The watchdog core and the hardware watchdog drivers.

- `src/class.rs` — the `WatchdogDevice` trait and the registry.
- `src/dev.rs` — what userspace sees of a registered device: `/dev/watchdog`,
  `/dev/watchdog<N>` and `/sys/class/watchdog/watchdog<N>/`, with the ioctls,
  magic close and `nowayout` of Linux `watchdog_dev.c`.
- `src/i6300esb.rs` — Intel 6300ESB, also QEMU's `-device i6300esb`.
- `src/itco.rs` — Intel TCO timer of PC chipsets, found through ACPI's WDDT;
  `src/itco_pci.rs` — which chipset it is, and so where NO_REBOOT is. Chipsets
  whose NO_REBOOT flag is out of reach get no device.
- `src/bcm2835.rs` — Raspberry Pi PM watchdog.
- `src/sbsa.rs`, `src/sp805.rs` — register models without a probe yet.

`dev.rs` and `i6300esb.rs` are derived from their Linux v6.8 counterparts
(GPL-2.0-or-later). See `specification/spec.md` for the interface and the
pinned register maps.
