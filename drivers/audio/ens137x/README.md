# drivers/audio/ens137x — Ensoniq AudioPCI

ES1370, ES1371, ES1373, CT5880 and EV1938: Sound Blaster PCI 64 and 128, on
many boards of around 2000, VMware's default sound card, and QEMU's
`-device ES1370`. Derived from Linux v6.8 `sound/pci/ens1370.c` and
`sound/pci/ak4531_codec.c` (GPL-2.0-or-later).

- `src/regs.rs` — registers, and what differs between the chips.
- `src/link.rs` — chip start-up, codec access, the ES1371's sample rate
  converter.
- `src/chip.rs` — DAC1, DAC2 and the ADC; sleep.
- `src/ak4531.rs` — the ES1370's codec.
- `src/mixer.rs` — the codec's controls, and the controller's own.
- `src/pci.rs` — probe and the sound card.
- `src/tests.rs` — the driver on a model of the chips.

Differences from Linux: the ES1370's DAC2 and ADC share one clock, and the
second one opened is held to the first one's rate instead of playing too fast
or slow; a new stream does not inherit the S/PDIF status of the last; the
AK4531's dB scales are on its volumes rather than on their switches.

Not covered: the MIDI and joystick ports. Built in only, and x86_64 only in
effect: the chips' registers are behind a port BAR, which nothing on aarch64
reaches.

```
NARF_QEMU_EXTRA="-audiodev none,id=a0 -device ES1370,audiodev=a0" \
cargo narf test test --kernel-tests-only --subsystem ens137x
```

- Spec: [audio specification](../../../audio/specification/spec.md) §3.2
