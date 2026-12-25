# drivers/audio/intel8x0 — AC'97 controllers of PC chipsets

Intel ICH to ICH7, 440MX and ESB, and the AC'97 functions of AMD, SiS, nVidia
(nForce) and ALi; also QEMU's `-device AC97` and VirtualBox's default sound.
Derived from Linux v6.8 `sound/pci/intel8x0.c` (GPL-2.0-or-later).

- `src/regs.rs` — register maps of the five families, and the PCI ids.
- `src/quirks.rs` — boards with a known clock, swapped jacks, or a cold reset
  that must not be done.
- `src/link.rs` — codec access and link reset.
- `src/chip.rs` — the streams, clock measurement, sleep.
- `src/pci.rs` — probe and the sound card.
- `src/tests.rs` — the driver on a model of each family, which plays through
  the descriptor lists.

One difference from Linux: the ICH4's second microphone and line inputs work,
also beside the first ones; Linux has the streams for them but does not give
them any slots.

On aarch64 only Intel's controllers from the ICH4 on bind, which have all their
registers in memory: nothing there reaches a port BAR.

Built in only.

```
NARF_QEMU_EXTRA="-audiodev none,id=a0 -device AC97,audiodev=a0" \
cargo narf test test --kernel-tests-only --subsystem intel8x0
```

- Spec: [audio specification](../../../audio/specification/spec.md) §3.2
