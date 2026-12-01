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
| `ethtool.rs`, `filters.rs`, `ptp.rs`, `macsec/`, `drvinfo.rs`, `phy.rs` | `aq_ethtool.c`, `aq_filters.c`, `aq_ptp.c`, `aq_macsec.c`, `aq_drvinfo.c`, `aq_phy.c` | entry points `aq_nic.c` calls (stubs for later ports) |
| `macsec/` | `aq_macsec.c`, `macsec/macsec_api.c`, `macsec_struct.h`, `MSS_{Egress,Ingress}_registers.h` | MACsec offload (AQC107 family, FW 2.x `CAPS_LO_MACSEC`): `mod.rs` is `aq_macsec.c` and the `narf_net::macsec::MacsecOffload` ops (registered after `register_netdev`); `macsec_api.rs` / `macsec_struct.rs` / `mss_*_registers.rs` the MSS table access over MDIO; `tests.rs` the Linux-oracle fixtures |
| `hw_atl/` | `hw_atl/*` | `llh` (register accessors), `b0` (+ `b0/{ring,irq,offload,rss,filter,tc,ptp,misc}`), `a0`, `utils` (soft reset, FW 1.x), `fw2x` |
| `hw_atl2/` | `hw_atl2/*` | `llh`, `hw` (+ `hw/{filter,irq,ptp,rss,tc}`), `utils`, `fw` (A2 firmware mailbox) |
| `aqc113.rs`, `aqc100.rs` | — | per-family public facades + fixture tests |

Unported Linux bodies are marked `// PORT(<lane>): <linux function>`.

## Deliberate asymmetries

- Interrupt vectors are tasks: each requested MSI-X / MSI / INTx vector
  runs its handler (`aq_vec_isr` → the NAPI poll) in task context. With
  no interrupt type available (no MSI-X / MSI, no routable INTx — e.g.
  aarch64) the probe keeps going in Linux's 2 s polling mode instead of
  failing `-ENOSPC`.
- TX copies the lent frame into one coherent buffer per packet (NARF's
  send hook lends a slice; Linux maps the skb), split into descriptors
  where Linux splits frags.
- The stack's receive entry takes bytes only: a stripped VLAN tag is put
  back into the frame for it (ring consumers get `RxMeta::vlan_tag`).
- XDP programs live in the bypass classifier (no `ndo_bpf`); the driver
  runs them natively per frame and treats them as frags-capable.
- The interface is opened at probe (NARF Ethernet interfaces are up on
  publication); there is no admin open/stop hook yet.
- Firmware lives in the device's flash; nothing is loaded.
