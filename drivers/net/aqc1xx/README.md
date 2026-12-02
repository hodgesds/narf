# narf-drivers-net-aqc1xx — Aquantia/Marvell AQC1xx (Atlantic) NIC family

A port of Linux `drivers/net/ethernet/aquantia/atlantic/` (7.4-rc5)
for both Atlantic generations: the AQC113 family (`hw_atl2`) and the
AQC100/107/108/109/111/112 (`hw_atl` B1) plus D-series (`hw_atl`
A0/B0) parts. Fixture-validated against a simulated device
conversation; the silicon itself is untested.

## Layout (one module per Linux file)

| Module | Linux | Contents |
|---|---|---|
| `hw.rs` | `aq_hw.h`, `aq_hw_utils.c` | `AqHw` (`aq_hw_s`, carries `aq_nic_cfg_s`), `AqHwCaps`, `AqStats`, flags, unplug detection, the `HwOps` / `FwOps` traits (`aq_hw_ops` / `aq_fw_ops`, every member, NULL ops = `-EOPNOTSUPP` + `supports()`) |
| `defs.rs` | `aq_common.h`, `aq_cfg.h`, … | Linux constants |
| `pci.rs` | `aq_pci_func.c` | `aq_pci_tbl`, `hw_atl_boards[]` + every caps table, probe / remove / shutdown, IRQ helpers, controller table |
| `nic.rs` | `aq_nic.c` | the `aq_nic` state machine (cfg start, register, init, start, service task / link update, stop, deinit, power, shutdown, xmit, rx-mode, ksettings, stats, TC) |
| `vec.rs`, `ring.rs` | `aq_vec.c`, `aq_ring.c` | vectors and NAPI polls; rings with Linux's RX page flip / reuse and multi-descriptor chains, one copied DMA buffer per TX packet |
| `netdev.rs` | `aq_main.c` | ndo surface, `narf_net` registration, `Interface` / `HwNic` / `DeviceControl` adapter |
| `ethtool.rs` | `aq_ethtool.c` (+ the `aq_main.c` hwtstamp / mqprio / features / VLAN hooks) | the whole `narf_net::nic::NicControl` impl: ksettings (to 10G), pause, EEE, WoL, rings, channels, coalesce, RSS, rxnfc, stats strings, regs, drvinfo, priv flags (loopbacks), PHY tunables, module EEPROM, identify LED, ts_info |
| `filters.rs` | `aq_filters.c` | rxnfc rules (L2 ethertype, L3/L4 v4/v6, VLAN), VLAN membership with the vlan-promisc fallback, `aq_ndo_vlan_rx_{add,kill}_vid` |
| `ptp.rs` | `aq_ptp.c` | PHC (`narf_time::phc::HardwareClock`: adjfine/adjtime/settime/gettime, pins, EXTTS/PEROUT/PPS), PTP rings + vector, TX/RX hardware timestamps, hwtstamp config, PTP filters |
| `drvinfo.rs`, `phy.rs` (`mod aq_phy`) | `aq_drvinfo.c`, `aq_phy.c` | hwmon PHY / MAC temperature sensors; MDIO access and the PHY-ID scan |
| `macsec/` | `aq_macsec.c`, `macsec/macsec_api.c`, `macsec_struct.h`, `MSS_{Egress,Ingress}_registers.h` | MACsec offload (AQC107 family, FW 2.x `CAPS_LO_MACSEC`): `mod.rs` is `aq_macsec.c` and the `narf_net::macsec::MacsecOffload` ops (registered after `register_netdev`); `macsec_api.rs` / `macsec_struct.rs` / `mss_*_registers.rs` the MSS table access over MDIO; `tests.rs` the Linux-oracle fixtures |
| `hw_atl/` | `hw_atl/*` | `llh` (register accessors), `b0` (+ `b0/{ring,irq,offload,rss,filter,tc,ptp,misc}`), `a0`, `utils` (soft reset, FW 1.x), `fw2x` |
| `hw_atl2/` | `hw_atl2/*` | `llh`, `hw` (+ `hw/{filter,irq,ptp,rss,tc}`), `utils`, `fw` (A2 firmware mailbox) |
| `aqc113.rs`, `aqc100.rs` | — | per-family public facades + fixture tests |

Every Linux 7.4-rc5 function of the driver is ported; Linux quirks are kept as-is (e.g. A0 boards fail
`aq_nic_start` with `-EOPNOTSUPP` because `hw_atl_ops_a0` has no VLAN filter op). The fixtures' expected
values come from the Linux sources (several lanes compiled the Linux code with gcc as an oracle).

## Deliberate asymmetries

- Interrupt vectors are tasks: each requested MSI-X / MSI / INTx vector
  runs its handler (`aq_vec_isr` → the NAPI poll) in task context. With
  no interrupt type available (no MSI-X / MSI, no routable INTx) the
  probe keeps going in Linux's 2 s polling mode instead of failing
  `-ENOSPC`. MSI-X affinity masks are hints only, as in Linux; every
  vector starts on the probing CPU and moves through `irq_set_affinity`
  (`/proc/irq/<n>/smp_affinity`). Built in, INTx is Linux's
  `request_irq(.., aq_vec_isr_legacy, IRQF_SHARED)`: a shared GSI / SPI
  descriptor (`narf_interrupts::shared_intx`; x86_64: the `_PRT` walk of
  `acpi_pci_irq_lookup`, aarch64: `of_irq_parse_pci`), whose hard-IRQ action
  reads the cause register and masks the vector at the chip; the NAPI poll
  runs in the vector's task. The module build keeps the kernel's exclusive
  oneshot line (the KABI has no shared INTx), so there a GSI / SPI another
  owner routes is not shared and the probe polls instead.
- PCI power management goes through the PCI core (`narf_bus::wakeup`,
  `narf_power::pci_pm` with the ACPI platform of `narf_power::pci_acpi`):
  WoL arms the endpoint's PME and, when the firmware has a wake-capable
  companion on the path, its `_PRW` GPE, `_DSW` and wake power resources;
  `aq_pci_shutdown`'s `pci_wake_from_d3` before power-off leaves that GPE
  in the S5 wake mask. The rings, the RX data pages, the TX pool buffers and
  the copies of lent TX frames are allocated against the function's DMA
  device (`dma_alloc_coherent`: its coherent mask, its pool when it is not
  coherent); RX pages stay coherent instead of streaming-mapped.
- TX maps the frames the stack builds in place: each `netdev_queue` has a
  zero-copy pool of 64 KiB (`GSO_LEGACY_MAX_SIZE`) buffers, registered when a
  registered device's queues start with `AQ_TX_POOL_INITIAL` (8) buffers and
  grown by the stack when it runs dry (`narf_net::txq::tx_pool_grow`) up to one
  per worst-case frame its ring holds (`txds / 33`). TCP segments, UDP datagrams and the
  qdisc's copies are built in them and `aq_nic_map_skb` maps them where they
  lie; the clean returns the buffer to the ring's pool. A frame a sender
  lends (`try_xmit_copy`) is copied into a pool buffer, or into a coherent
  one when the pool is empty. Either is split into descriptors where Linux
  splits frags.
- Each `netdev_queue` is a `narf_net::txq::TxQueue` (`TxBackpressure`), stopped and woken where
  `aq_ring_update_queue_state` does, with the stack's `pfifo_fast` qdisc in front of it:
  every frame goes to the queue the stack picks (`tx_uses_picked_queue`, `netdev_pick_tx` with
  `skb->priority` and a forwarded frame's RX queue), a stopped queue is never offered one, and
  `NETDEV_TX_BUSY` hands the frame back to be requeued. Carrier on / off attach / detach the
  qdiscs (`dev_activate` / `dev_deactivate`; `noop_qdisc` drops). The device-wide gate
  (`netif_tx_disable` while carrier is off, a detached device) is kept beside the per-queue
  state.
- Frames reach the stack through `narf_net::iface::on_rx_frame_meta` /
  `on_native_rx_meta` with the skb fields Linux sets: the stripped VLAN
  tag (`__vlan_hwaccel_put_tag`, not re-inserted), the `aq_rx_checksum`
  verdict as `CHECKSUM_UNNECESSARY` levels, `skb_set_hash` with its L4 /
  NONE type, the hardware timestamp and `skb_record_rx_queue`. Ring
  consumers can take each RX queue's own ring
  (`Interface::rx_queue_ring`, Linux's per-vector NAPI delivery); queues
  nobody took stay on the aggregate ring with `Frame::queue`.
- XDP programs live in the bypass classifier; the driver registers its
  `ndo_bpf` / `ndo_xdp_xmit` there (`bypass::classifier::XdpDevice`), so an
  attach / detach reaches `aq_xdp_setup` (MTU and LRO interlocks, ring
  reallocation on a running device, `aq_xdp_locking_key`) and a redirect
  into the device reaches `aq_xdp_xmit` (`xdp_features`: basic, redirect,
  `ndo_xdp_xmit`, RX SG, `ndo_xdp_xmit` SG). The program runs inside the RX
  clean loop on the `xdp_buff` in place (head window with headroom, frags of a
  chained frame for a frags-capable program); XDP_TX maps the RX pages on the
  same-index TX ring (no copy), a redirect queues for `xdp_do_flush` after the
  NIC lock as an owned `xdp_frame` over the RX pages (no copy; the target
  returns it), and an `xdp_frame` another device hands over is mapped in place
  (`aq_xdp_xmit_frames`; a lent one is still copied). Rings keep the program
  they were allocated with. Vectors and the
  PTP ring are NAPI instances: the ISR schedules, a poll task polls — a
  vector's pinned to the CPU its interrupt is steered to (`aq_ring_param.cpu`),
  ahead of that CPU's tasks, with a normal-class deferral task as `ksoftirqd`;
  `napi_disable` waits for a pass in flight (outside the NIC lock), and a pass
  delivers its frames before the refill, as Linux's clean does.
- The interface registers down; `aq_ndev_open` / `aq_ndev_close` run on
  admin up / down from the driver's admin worker (NARF's open/stop hook
  must not block its caller), not synchronously in `dev_open`.
- TX timestamps reach the socket only for owned frames (`TxTiming::timestamp_cookie` is
  `SKBTX_HW_TSTAMP`, `Frame::tx_tstamp` the request with the skb's lifetime); a lent frame carries
  none. `aq_nic_xmit` and `aq_ptp_xmit` call `skb_tx_timestamp` where Linux does (software
  timestamps, suppressed on the PTP ring by `SKBTX_IN_PROGRESS` unless the socket set
  `SOF_TIMESTAMPING_OPT_TX_SWHW`); `aq_ptp_xmit` maps the frame in place and the skb ring keeps a
  reference on its request until `aq_ptp_tx_hwtstamp`'s timestamp is delivered.
- MACsec offload is reachable only from in-kernel callers (`narf_net::macsec::OffloadedSecY`): NARF has no
  software MACsec netdev or `ip macsec` netlink.
- The loadable module (`--no-default-features --features module`) runs the same driver files over
  the module backend of the OS facade (`src/os/`: KABI + `narf-module-rt`), for every `aq_pci_tbl`
  id. TX offloads, RX metadata,
  link facts, the stack's MAC / MTU / rx-mode and `aq_pm_ops` cross through the netdev and PCI PM
  exports (`modules/MODULE_AUTHORING.md`); `src/os/module/mod.rs` lists what each kernel name maps
  to.
  - Its datapath is the built-in one over the netdev datapath exports (`src/os/module/data*.rs`):
    per-queue TX queues behind the stack's `pfifo_fast` (busy frames handed back for requeue), owned
    frames built in kernel zero-copy pools and mapped in place by `aq_nic_map_skb`, `skb->priority`
    and `skb_tx_timestamp` with each frame, the driver's own `try_xmit_copy` with the sender's byte
    charge, the `Interface` registry adapter with per-queue RX rings (attached before the next
    receive pass, the consumer copy handed over without a second copy), and native XDP run on the
    RX pages in place.
  - Its control plane crosses as op channels (`src/os/module/ctl*.rs` over `modules/src/kabi_ctl.rs`,
    `kabi_ptp.rs`, `kabi_macsec.rs`): ethtool (every `aq_ethtool_ops` member), `ETHTOOL_GDRVINFO`,
    the hwmon temperatures, the PHC (`aq_ptp`'s clock, pins and EXTTS events) and the MACsec offload
    on the live SecY (SAs compared by object). `aq_pci_shutdown`, `aq_pci_remove` on a kernel
    unbind, the Devicetree MAC (with the nvmem `mac-address` cell), the routed INTx line (as a
    oneshot line, with `set_wake`) and `readq` reach the kernel through the PCI platform exports.
- Firmware lives in the device's flash; nothing is loaded.
