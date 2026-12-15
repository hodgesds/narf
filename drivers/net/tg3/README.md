# drivers/net/tg3 — Broadcom Tigon3 Gigabit NIC

Driver for the Broadcom Tigon3 (BCM57xx) NetXtreme family. `tg3.rs`
covers PCI probe, BAR0 mapping, MAC address read, MII/PHY link-state
refresh, and TX/RX descriptor rings with checksum and TSO descriptor
formats, and implements `HwNic` with netdev publication through
`narf-drivers-net-core`. The transmit path programs TX descriptors;
the mailbox doorbell write is still a Stage-3 item per an inline
comment (the file header's Stage-0 scope line predates the rings).
The register layout is cited from the Linux tg3 driver.

Dual-build: the built-in build compiles the real driver. The `.ko`
build (`--no-default-features --features module`) carries its own
datapath in `src/module_probe.rs`, over the device KABI and the shared
wired-NIC module platform (`../module_platform.rs`), re-implemented
from the Linux tg3 driver for the BCM5750, 5752, 5755 and 5787 copper
families (5721, 5722, 5750, 5751, 5753, 5754, 5755, 5756, 5786 and
5787 parts with their mobile and fast-Ethernet variants):

- Probe claims those 20 `tg3_pci_tbl` rows, reads the chip revision
  from `MISC_HOST_CTRL` through the KABI config window, and refuses
  other ASIC revisions, the 5750 A0, SerDes boards and APE boards with
  `-ENODEV`. PCI Express is detected from the capability list.
- Bring-up follows `tg3_get_invariants`, `tg3_get_eeprom_hw_cfg`,
  `tg3_chip_reset` (NVRAM arbitration, core-clock reset, bootcode
  wait), `tg3_reset_hw` and `tg3_rings_reset`: 32-bit DMA status block,
  standard RX ring (200 buffers posted), return ring and send ring; NIC
  SRAM through the PCI memory window; MAC from the bootcode mailbox.
- The copper PHY is reset and configured as `tg3_phy_reset` and
  `tg3_setup_copper_phy` do (BER/jitter DSP fixes, auto-MDIX,
  wirespeed, full advertisement with symmetric pause, autonegotiated
  flow control). Link attention arrives in the status block; a 1 s
  BMSR re-check covers a missed one.
- TX copies each frame into one of 128 bounce buffers (runts padded
  to 60 bytes) behind the KABI TX queue; RX copies out of the standard
  ring and recycles the buffer as `tg3_recycle_rx` does.
- INTx in non-tagged status mode (`tg3_interrupt`) with the budgeted
  poller finishing the work, or the poller alone when no line binds.
  The ASF heartbeat runs when management firmware is enabled.
- A 5 s TX stall, a bogus ring index or a `tg3_process_error` condition
  halts the chip and re-runs the whole bring-up behind a quiesced TX
  queue. Unload halts the chip, releases INTx, clears bus mastering and
  only then drops the DMA retain.

Not covered by the module: checksum, TSO and VLAN offloads, jumbo
frames, MSI/MSI-X, tagged status, multicast filtering (the hash accepts
all multicast), statistics, NVRAM MAC fallback, Wake-on-LAN and power
management, and every other Tigon3 family (5700-5705, 5714/5780,
5906, 5784 and later). Those parts keep the built-in driver; the facade
feature `tg3-module-only` suppresses the built-in registration.

Tests: `src/module_tests.rs` drives the compiled module against the
host KABI model (`../module_test_support.rs`) with a PCIe BCM5751
register, SRAM and PHY model.

- Spec: [drivers/net specification](../specification/spec.md)
