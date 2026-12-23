# drivers/net/e100 — Intel 8255x 10/100 Ethernet

The EtherExpress PRO/100 family (82557, 82558, 82559, 82550, 82551, 82552)
and the LAN function of the ICH southbridges: 42 PCI ids. QEMU emulates most
of them (`-device i82559c`, `i82551`, `i82557b`, …). Derived from Linux v6.8
`drivers/net/ethernet/intel/e100.c` (GPL-2.0-only).

- `src/hw.rs` — register, command block and receive frame layouts, the
  configure block, the microcode patch and the MAC generations.
- `src/chip.rs` — reset, self-test, serial EEPROM, MDIO and the mailbox that
  starts the command and receive units.
- `src/dev.rs` — one device: a ring of 128 command blocks that carries
  transmits, configuration and filters, a ring of 256 receive frames, link
  handling, recovery, suspend and wake-up.
- `src/netdev.rs` — probe, the pumps, and the `NicControl` operations that
  `ethtool` reaches: link settings, registers, EEPROM, statistics, self-test,
  LED blinking and Wake-on-LAN.
- `src/tests.rs` — the encoders and live traffic.

Interrupt-moderation microcode for some 82559 and 82551 revisions comes from
the firmware registry, as in Linux (`e100/d101m_ucode.bin`,
`e100/d101s_ucode.bin`, `e100/d102e_ucode.bin`). The 82559 runs without it;
the 82551 revisions that need it do not start.

Not covered: `rx-fcs`/`rx-all`, MII ioctls, changing the ring sizes, and a
`.ko`. `[drivers.net] e100 = "y" | "n"`.

Live test (QEMU user networking):

```
NARF_QEMU_EXTRA="-netdev user,id=n100 -device i82559c,netdev=n100" \
cargo narf test test --kernel-tests-only --subsystem drivers/net/e100
```

- Spec: [`../specification/spec.md`](../specification/spec.md)
