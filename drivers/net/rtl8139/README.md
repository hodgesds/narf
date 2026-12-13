# drivers/net/rtl8139 — Realtek RTL8139 NIC

Clean-room driver for the Realtek RTL8139 10/100 Mbps PCI NIC, from
the public Realtek programming guide — and the crate QEMU emulates
with `-device rtl8139`. `rtl8139.rs` brings the chip out of reset
(CONFIG1 unlock, CR.RST), reads the MAC from IDR0..5, installs a
64 KiB cyclic RX ring and four 2 KiB TX buffers, and implements
`transmit`, RX drain, link status, and `HwNic` with netdev
publication through `narf-drivers-net-core`.

Dual-build: the built-in build compiles `rtl8139.rs`; the `.ko` build
(`--no-default-features --features module`) compiles
`src/module_probe.rs`, a real datapath over the module KABI
(`drivers/net/module_platform.rs`), following Linux
`drivers/net/ethernet/realtek/8139too.c`:

- claims the 20 VID:DID rows of 8139too's `rtl8139_pci_tbl` (its three
  subsystem-only rows cannot be expressed by the KABI match);
- maps BAR1, resets the chip (`rtl8139_init_board`, `rtl8139_chip_reset`)
  and programs it as `rtl8139_hw_start` does;
- allocates the 64 KiB RX ring and the four 2 KiB TX buffers below 4 GiB
  (RxBuf/TSADn are 32-bit), leaves RCR.WRAP clear and copies frames that
  cross the ring end modulo the ring size (`wrap_copy`);
- restarts the receiver on a bad RX header (`rtl8139_rx_err`), times out
  a stuck early-RX FIFO copy, and recovers TX after a 6 s stall
  (`rtl8139_tx_timeout_task`);
- zero-pads runt TX frames to `ETH_ZLEN` and handles TX aborts and
  underruns (`rtl8139_tx_interrupt`);
- takes INTx through `narf_pci_intx_bind` with NAPI-style RX masking,
  falling back to the budgeted poller, and serialises RX cleaning
  between the interrupt callback and the poller;
- reports carrier and speed/duplex from MSR/BMCR/LPAR.

Not covered in the module: RX filter control (the receiver runs in
Linux's all-multicast mode: own MAC, broadcast and all multicast), WoL
and power management, ethtool/MII ioctls and counters, and 8139C+
specific features. `narf-drivers-net/rtl8139-module-only` keeps the
built-in driver linked but leaves its PCI id unclaimed so an
early-loaded `rtl8139.ko` owns the device. Host KABI-model tests live in
`src/module_tests.rs`
(`cargo test -p narf-drivers-net-rtl8139 --no-default-features --features module`).

- Spec: [drivers/net specification](../specification/spec.md)
