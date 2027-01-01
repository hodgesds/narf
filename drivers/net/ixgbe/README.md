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

Dual-build: the built-in build compiles the real driver. The `.ko`
build (`module_probe.rs`) drives the 82599 and X540: it registers
their PCI ids through `narf_register_pci_driver`, maps BAR0, resets
the MAC and brings the link up with the same `link.rs` / `sfp.rs` /
`phy.rs` / `fc.rs` code (compiled through `module_hw.rs` with KABI
time stand-ins), and runs one copy-mode TX/RX queue over the DMA and
net ABIs, cleaned from one MSI-X vector and a 1 ms poller. It sleeps
and wakes on LAN with the same `pm.rs` and `wol.rs`. X550,
X550EM and E610 stay built-in only: they need the firmware PHY and
admin-queue paths, which the module build does not carry. Host tests
for the module live in `module_tests.rs` (`cargo test -p
narf-drivers-net-ixgbe --no-default-features --features module`).

A kernel that loads `ixgbe.ko` selects `narf-drivers-net/ixgbe-module-only`
(the crate's `module-only` feature). The built-in driver then leaves the
82599 and X540 ids to the module and keeps claiming X550, X550EM and E610.
The x86_64 release image works this way: `packaging/release-modules.toml`
autoloads `ixgbe.ko`.

- Spec: [`../specification/ixgbe.md`](../specification/ixgbe.md) ·
  [drivers/net specification](../specification/spec.md)
