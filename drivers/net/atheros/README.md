# drivers/net/atheros — Atheros/Attansic L1c/L2c Gigabit NIC

Clean-room wired driver for the Atheros AR81xx (atl1c) family — the
L1c/L2c chips on consumer laptops — re-targeted at the wired NIC
(the module path previously held an AR9xxx Wi-Fi stub). `atheros.rs`
covers probe, MAC programming, the TPD/RFD/RRS descriptor rings,
`transmit`/`receive`, IRQ enable/acknowledge, link refresh, and PHY
access over MDIO, and implements `HwNic` with netdev publication
through `narf-drivers-net-core`.

Dual-build: the built-in build compiles `atheros.rs`. The `.ko` build
(`--no-default-features --features module`) carries its own datapath in
`src/module_probe.rs`, re-implemented from Linux atl1c over the device
KABI and the shared wired-NIC module platform
(`drivers/net/module_platform.rs`):

- Probe: the six rows of Linux `atl1c_pci_tbl` (vendor 0x1969, match
  name `atl1c`), BAR0, revision and subsystem ids from the PCI identity
  record (PCIe patch for AR8152 v1.0, 100 Mb/s PHY patch boards).
- Bring-up in Linux order: `atl1c_reset_pcie`, `atl1c_phy_reset`,
  `atl1c_reset_mac`, `atl1c_phy_init`, permanent address (BIOS, then
  TWSI EEPROM/OTP reload, then random), `atl1c_configure`.
- Rings: TPD/RFD/RRD in one 32-bit coherent block, 128 entries each,
  with 2 KiB copy buffers per slot. One TPD stays free; the KABI TX
  queue is enabled with that ring length.
- Link: speed/duplex from the PHY (BMSR, PSSR; `REG_MT_SPEED` on the
  multi-queue part). The MAC runs only while the link is up; a link loss
  resets the MAC and rebuilds the rings.
- Interrupts: INTx with the `ISR_DIS_INT` handshake and the budgeted
  poller; the poller alone without an INTx line. Hardware errors and a
  5 s TX stall rebuild the chip with TX quiesced.
- Unload: MAC reset, address restored, PHY powered down, INTx released,
  bus mastering off, then DMA retention dropped.
- System sleep and Wake-on-LAN (magic packet, link change) as
  `atl1c_suspend`, `atl1c_resume` and `atl1c_set_wol`, with `src/wol.rs`
  of the built-in driver.

Not covered by the module: checksum/TSO/VLAN offloads, multicast filter
lists (all-multicast is used), jumbo frames, MSI, ASPM (kept off), the
`athr_mt` multi-queue mode. The built-in path is unchanged.
The facade feature `atheros-module-only` leaves the PCI ids to the
loaded `atheros.ko`. Host tests: `src/module_tests.rs`
(`cargo test -p narf-drivers-net-atheros --no-default-features
--features module`).

- Spec: [drivers/net specification](../specification/spec.md)
