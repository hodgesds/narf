# drivers/net/forcedeth — NVIDIA nForce Ethernet controller

Driver for the Ethernet MAC integrated into the NVIDIA nForce MCP
(nForce through nForce 6xx/7xx), exposed as a PCI device. The whole
crate is `forcedeth.rs`: probe, TX/RX with checksum and TSO
descriptor formats, link-state refresh, and IRQ acknowledgement, plus
a `HwNic` implementation with netdev publication through
`narf-drivers-net-core`. The register names come from the Linux
forcedeth driver — the file notes the chip is otherwise undocumented
and every register name originates with that reverse-engineered
driver.

Dual-build: the built-in build compiles the real driver
(`forcedeth.rs`). The `.ko` build (`--no-default-features --features
module`) carries its own datapath in `src/module_probe.rs` over the
device KABI and the shared wired-NIC module platform, re-implementing
the Linux forcedeth sequences (`nv_probe`, `phy_init`, `nv_open`,
`nv_start_xmit`, `nv_tx_done`, `nv_rx_process`/`nv_getlen`,
`nv_update_linkspeed`, the `nv_do_nic_poll` recovery, `nv_close`,
`nv_remove`):

- all 40 Linux `pci_tbl` ids, with the descriptor version, register
  window, TX limit, pause, MSI and power-control behaviour their flags
  select;
- DESC_VER_1/2 rings and buffers below 4 GiB (32-bit descriptor
  addresses), DESC_VER_3 with Linux's 39-bit mask;
- the Linux MAC byte-order rules (`DEV_HAS_CORRECT_MACADDR`, then the
  TransmitPoll `MAC_ADDR_REV` bit), restored on unload;
- one copied descriptor per TX frame with the length field `len - 1`;
- RX validation as `nv_rx_process`/`nv_getlen`, every slot re-armed;
- one MSI vector where the chip has MSI, else the budgeted poller; RX
  cleaning serialised between the poller and the nested drain;
- ring rebuild and TX queue reset on a 5 s TX timeout or a recoverable
  MAC error, instead of failing the device;
- system sleep and Wake-on-LAN (magic packet) as `nv_suspend`,
  `nv_resume` and `nv_set_wol`, with `src/wol.rs` of the built-in driver.

Not covered by the module: checksum/TSO/VLAN offloads, statistics, MSI-X, INTx, forced speed/ethtool paths and jumbo
frames. The `narf-drivers-net/forcedeth-module-only` facade feature
keeps the built-in driver from claiming the device so the `.ko` can.
Host tests: `cargo test -p narf-drivers-net-forcedeth
--no-default-features --features module`.

- Spec: [drivers/net specification](../specification/spec.md)
