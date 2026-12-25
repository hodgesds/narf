# drivers/net — Network drivers

Network device drivers. Exports frames via the `HwNic` trait and the
`narf_net` packet helpers (Ethernet / ARP / IPv4 / ICMP).

- Spec: [`specification/spec.md`](./specification/spec.md)
- Research: [`research/README.md`](./research/README.md)

## In-tree NICs

| driver | scope | notes |
|---|---|---|
| `e100` | Intel 8255x (EtherExpress PRO/100) and ICH LAN, 10/100 Mbps | credited derived work of Linux `e100.c`: command-block and receive rings, INTx, MII link, filters, `ethtool` operations, Wake-on-LAN, suspend/resume. Built in only. |
| `e1000` | Intel 8254x family | clean-room from public Intel datasheet; TX + RX descriptor rings, polled. |
| `e1000e` | Intel 8257x family | shares the `e1000` core, extension VID/DIDs. |
| `ena` | Amazon Elastic Network Adapter (EC2) | credited derived work of Linux `ena`: a queue pair and MSI-X vector per CPU, low-latency queues, TSO, checksums, RSS, adaptive moderation, native XDP, `ethtool` operations, resets. Built in only. |
| `igc` | Intel I225 / I226 family — 2.5 GbE | Per-function multi-queue MSI-X/RSS, checked checksum/SCTP/TSO/VLAN offloads, jumbo RX, ethtool controls/stats, pause/EEE/WoL, PHC/packet timestamps, native TSN/MAC Merge and XDP/direct UMEM, PCI recovery/removal, PM and a functional copy-mode `.ko`. Linux reference: `~/git/linux` at `ecd997b0189a`. Physical I225-V acceptance remains open; see the [driver contract](specification/spec.md#3-public-interface). |
| `rtl8139` | Realtek RTL8139 10/100 Mbps | clean-room from public Realtek programming guide; CONFIG1 unlock + CR.RST + IDR0..5 MAC + 64 KiB cyclic RX ring + 4 × 2 KiB TX buffers + tx/rx + link status; a functional copy-mode `.ko` following Linux 8139too (INTx + poller, 32-bit DMA, `wrap_copy`, `rtl8139_rx_err`). |
| `atheros` | Atheros/Attansic AR813x / AR815x (atl1c: L1c, L2c, L1d) | clean-room built-in driver (MAC, TPD/RFD/RRS rings, MDIO PHY, link); a functional copy-mode `.ko` following Linux atl1c (full `atl1c_pci_tbl`, PCIe/PHY/MAC bring-up, INTx + poller, 32-bit DMA, PHY-driven link restart). |
| `r8169` | Realtek RTL81xx 1 GbE family | clean-room TX/RX descriptor rings + MSI-X. |
| `rtl8125` | Realtek RTL8125 / 8125B 2.5 GbE | clean-room PCI match + reset + MAC decode + TX descriptor layout (stages 1-3). |
| `ixgbe` | Intel 82599 / X540 / X550 / X550EM 10 GbE | clean-room; reset + EEPROM MAC + advanced TX + RX + MSI-X + `HwNic` impl. |
| `mlx4` | Mellanox ConnectX-3 (MT27500 `15b3:1003`) / ConnectX-3 Pro (`15b3:1007`) | clean-room from the public ConnectX-3 PRM — legacy HCR command interface + ICM context memory + firmware handshake + EQ/CQ/QP/MR + a single-queue Ethernet datapath (TX/RX WQEs with IP + TCP/UDP checksum offload) published into the stack like e1000/mlx5. QEMU emulates no mlx4 device; CI covers the wire formats and the TCP/UDP TX/RX checksum paths; silicon acceptance is a boot-time step. [`specification/mlx4.md`](./specification/mlx4.md). |
| `mlx5` | Mellanox ConnectX-4 / 5 / 6 family | clean-room v1.0 from the public Mellanox PRM — full lifecycle (cmdq, EQ/CQ/QP, WQE/CQE wire format, flow steering TIR/TIS/RQT, mkey, vport, async events, teardown). [`specification/mlx5.md`](./specification/mlx5.md) tracks the 16-stage build. The loadable module (`--features module`) is a separate engine following Linux `mlx5_core`/`mlx5e` for the ConnectX-4/4 Lx/5/5 Ex/6/6 Dx PFs: firmware pages, one polled TX/RX channel, NIC RX steering ([`specification/mlx5.md`](./specification/mlx5.md) §10). |

E1000 is the reference dual-build driver. The default facade feature claims
its PCI ids as a built-in; `e1000-module-only` suppresses that claim so an
initramfs-loaded `e1000.ko` can own the device exclusively. Run `cargo narf
e1000-module-net-smoke --arch=x86_64` for the live TCP/UDP/DNS acceptance path.

Operational PCI Ethernet drivers bind per bus address, including identical cards.
VMXNET3 exposes independent `ethN` interfaces, frame rings and link state;
e1000 and IGC also retain independent state for up to 32 devices in one
loadable module image. Interfaces appear individually in `/sys/class/net`
and rtnetlink; Ethernet interfaces do not allocate devfs character nodes.
USB Ethernet adapters publish separate `usb-rtlN`, `usb-ncmN`, `usb-ecmN`,
and other family-specific interfaces through the USB class drivers.
Wi-Fi drivers in `drivers/wireless/` have separate ownership paths. Several
PCI families still retain one controller; support for multiple Wi-Fi
adapters, including USB Wi-Fi, needs a separate audit.

To exercise two identical virtual NICs without configuring host networking:

```sh
XTASK_QEMU_VMXNET3=1 XTASK_QEMU_SECOND_NIC=1 cargo narf test test --arch=x86_64 --subsystem drivers/net/vmxnet3
XTASK_QEMU_SECOND_NIC=1 cargo narf test test --arch=x86_64 --subsystem modules/e2e
```

These use QEMU user networking. Physical-device acceptance remains a separate
check; successful enumeration alone does not validate hardware traffic.

## Conventions

- Each driver lives in `src/<name>.rs` (or `src/<name>/` directory
  module) with co-located smokes at `src/<name>/tests.rs`.
- `kernel_test_in!("drivers/net/<name>", smoke_*)` for registration,
  `#![cfg(target_arch = "x86_64")]` gating where the smoke needs
  x86-only infra.
- PCI matching via `narf_bus::register_pci_driver`. DMA via
  `narf-io::alloc_coherent`. Locks via `narf-lib::sync::IrqSafeSpinLock`.
- Except for `e100` and `ena`, credited derived works of their Linux
  counterparts, all built-in NIC drivers in this directory are clean-room — register layouts
  and command formats come from public datasheets / PRMs only, never
  from a GPL Linux source.
