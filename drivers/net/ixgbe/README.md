# drivers/net/ixgbe — Intel 82599/X540/X550 10 GbE NIC

Clean-room driver for the Intel 82599 / X540 / X550 / X550EM 10 GbE
family, from the public Intel datasheets. `ixgbe.rs` covers reset,
EEPROM MAC read, advanced TX/RX, and MSI-X, and implements `HwNic`;
the `ixgbe/` modules split the features — `queues.rs`, `regs.rs`,
`rxdesc.rs`, `rss.rs`, `vlan.rs`, `vmdq.rs`, `aci.rs`, `dcb.rs`,
`eee.rs`, `ethtool.rs`, `fcoe.rs`, `fdir.rs`, `hic.rs`, `pm.rs`, and
`wol.rs`.

82599 (X520) and X540 link bring-up lives in `link.rs` (reset with
the PCIe pending-transaction poll, datapath enables, AUTOC, laser,
multispeed fiber, SmartSpeed, the "other" interrupt causes, the link
task's service step), `sfp.rs` (SFP+ / QSFP+ I2C, module
identification, NVM init sequences), `phy.rs` (X540 / TN1010 copper
PHY over MDIO, PHY reset, TN1010 overtemp) and `fc.rs` (link flow
control: pause advertisement, resolution, thresholds). These four,
and their tests in `link_tests.rs`, are GPL-2.0-only ports of Linux's
ixgbe (spec §13m). The link task waits on an MSI-X vector carrying
the link causes, falling back to a 250 ms poll.

Dual-build: the built-in build compiles the real driver; the `.ko`
build registers through the `narf_register_pci_driver` KSYMTAB export
and is registration-only until the device datapath ABI lands.

- Spec: [`../specification/ixgbe.md`](../specification/ixgbe.md) ·
  [drivers/net specification](../specification/spec.md)
