# ixgbe — Specification

> Status: **v0.2 — multi-queue, RSS, VLAN, WoL, PM, ethtool** (Stages 1-6 as v0.1, plus §9
> multi-queue addressing; RSS/VLAN/WoL/PM/ethtool land in later
> commits of the same stream).
>
> Clean-room driver for the Intel 82599 / X540 / X550 10 GbE
> controller family. Reference material: the public
> *Intel 82599 10 GbE Controller Datasheet* (rev. 3.3) plus the
> matching X540 / X550 datasheets. No GPL Linux `ixgbe` source
> consulted for the original bring-up; later sections that follow
> Linux say so. The 82599 / X540 link bring-up (§13m: `link.rs`,
> `sfp.rs`, `phy.rs`) is a GPL-2.0-only port of Linux v7.3-rc4
> `ixgbe_82599.c` / `ixgbe_phy.c` / `ixgbe_common.c` /
> `ixgbe_x540.c`, credited in those files' headers.

## 1. Scope

Owns the full bring-up of an 82599-class NIC: PCIe BAR0 mapping,
documented `CTRL.RST` reset, EEPROM-backed MAC read, TX/RX
descriptor rings per configured queue (advanced TX layout, legacy
RX layout for simplicity), MSI-X vectors per queue (or one shared
misc vector for 1/1), and a `HwNic` adapter exposing the same
surface the e1000/mlx5 drivers do.

Does NOT own: RSS.

## 2. PCI match

| device                         | vid    | did    | MAC / media (§13m) |
|--------------------------------|--------|--------|--------------------|
| 82599EB SFP+ (X520-DA1/DA2)    | 0x8086 | 0x10FB | 82599 / SFP+ |
| 82599 KX4                      | 0x8086 | 0x10F7 | 82599 / backplane |
| 82599 combo backplane          | 0x8086 | 0x10F8 | 82599 / backplane |
| 82599 CX4                      | 0x8086 | 0x10F9 | 82599 / CX4 |
| 82599 XAUI LOM                 | 0x8086 | 0x10FC | 82599 / backplane |
| 82599 SFP+ EM                  | 0x8086 | 0x1507 | 82599 / SFP+ |
| 82599 KX4 mezzanine            | 0x8086 | 0x1514 | 82599 / backplane |
| 82599 KR                       | 0x8086 | 0x1517 | 82599 / backplane |
| 82599 T3 LOM (TN1010)          | 0x8086 | 0x151C | 82599 / copper |
| 82599 SFP+ FCoE                | 0x8086 | 0x1529 | 82599 / SFP+ |
| 82599 backplane FCoE           | 0x8086 | 0x152A | 82599 / backplane |
| 82599 SFP+ quad-port           | 0x8086 | 0x154A | 82599 / SFP+ |
| 82599 SFP+ SF2                 | 0x8086 | 0x154D | 82599 / SFP+ |
| 82599 LS (fixed optics)        | 0x8086 | 0x154F | 82599 / fiber LCO |
| 82599EN SFP+                   | 0x8086 | 0x1557 | 82599 / SFP+ |
| 82599 QSFP+                    | 0x8086 | 0x1558 | 82599 / QSFP+ (shared I2C) |
| X540-AT2 / X540-T2             | 0x8086 | 0x1528 | X540 / copper |
| X540-T1                        | 0x8086 | 0x1560 | X540 / copper |
| X550                           | 0x8086 | 0x1563 | generic path |
| X550EM_x                       | 0x8086 | 0x15AB | generic path |

The X550EM_A and E610 IDs (§13f) also bind, on the generic path.

## 3. Register surface (BAR0)

All registers are 4-byte little-endian (host order). Offsets per
82599 §8.2.

| offset    | name      | notes                                |
|-----------|-----------|--------------------------------------|
| 0x00000   | CTRL      | Device Control (RST = bit 26)        |
| 0x00008   | STATUS    | LAN_ID + LINK_UP                     |
| 0x00018   | CTRL_EXT  | Extended Control (DRV_LOAD = bit 28) |
| 0x00800   | EICR      | Extended Interrupt Cause             |
| 0x00808   | EICS      | Extended Interrupt Cause Set         |
| 0x00810   | EIAC      | Extended Interrupt Auto-Clear        |
| 0x00880   | EIMS      | Extended Interrupt Mask Set/Read     |
| 0x00888   | EIMC      | Extended Interrupt Mask Clear        |
| 0x00890   | EIAM      | Extended Interrupt Auto-Mask         |
| 0x00898   | GPIE      | General-Purpose Interrupt Enable     |
| 0x00900+  | IVAR[n]   | Interrupt-vector allocation (n=0..63, 2 queues each) |
| 0x00A00   | IVAR_MISC | Misc (OTHER) interrupt-vector allocation |
| 0x00AA0   | EIMS_EX0  | Extended interrupt mask set, queues 0..31 (per-queue vectors) |
| 0x00AA4   | EIMS_EX1  | Extended interrupt mask set, queues 32..63 (per-queue vectors) |
| 0x00AD0   | EIAM_EX0  | Extended interrupt auto-mask, queues 32..63 |
| 0x01000+0x40*n | RDBAL[n] | RX desc base low (n=0..63; n=64..127 at 0x0D000+0x40*(n-64)) |
| 0x01004+0x40*n | RDBAH[n] | RX desc base high                    |
| 0x01008+0x40*n | RDLEN[n] | RX desc length                       |
| 0x01010+0x40*n | RDH[n]   | RX desc head                         |
| 0x01014+0x40*n | SRRCTL[n] | RX split control (0x02100+4*n alias for n=0..15) |
| 0x01018+0x40*n | RDT[n]   | RX desc tail                         |
| 0x01028+0x40*n | RXDCTL[n] | RX queue Enable (bit 25) + VME (bit 30) |
| 0x03000   | RXCTRL    | RX master enable (bit 0 = RXEN)      |
| 0x05080   | FCTRL     | Filter Control (BAM/MPE/UPE)         |
| 0x05088   | VLNCTRL   | VLAN Control (VET/VFE, see §11)      |
| 0x05800   | WUC       | Wake Up Control (PME_En bit 1, see §12) |
| 0x05808   | WUFC      | Wake Up Filter Control (see §12)     |
| 0x05810   | WUS       | Wake Up Status, RW1C (see §12)       |
| 0x0A000+4*n | VFTA[n] | VLAN Filter Table Array (n=0..127, see §11) |
| 0x0A200+8*n | RAL[n]  | Receive Address Low                  |
| 0x0A204+8*n | RAH[n]  | Receive Address High (AV = bit 31)   |
| 0x06000+0x40*n | TDBAL[n] | TX desc base low (n=0..127)      |
| 0x06004+0x40*n | TDBAH[n] | TX desc base high                    |
| 0x06008+0x40*n | TDLEN[n] | TX desc length                       |
| 0x06010+0x40*n | TDH[n]   | TX desc head                         |
| 0x06018+0x40*n | TDT[n]   | TX desc tail                         |
| 0x06028+0x40*n | TXDCTL[n] | TX queue enable (bit 25) + thresholds |
| 0x08120   | MTQC      | Multiple TX Queues Command (0 = non-DCB/non-VT, queues 0..63) |
| 0x05C00+4*n | RETA[n] | RSS redirection table (n=0..31, see §10; native alias 0x0EB00+4*n) |
| 0x05C80+4*n | RSSRK[n] | RSS random key (n=0..9, see §10; native alias 0x0EB80+4*n)    |
| 0x05818   | MRQC      | Multiple RX Queues Command (see §10; native alias 0x0EC80) |
| 0x04200   | LINKS     | LINK_UP = bit 30                     |
| 0x04074   | GPRC      | Good Packets Received Count (RC, see §13) |
| 0x04080   | GPTC      | Good Packets Transmitted Count (RC, see §13) |
| 0x01030+0x40*n | QPRC[n] | Queue packets received count, RC (n=0..15, see §13i) |
| 0x06030+0x40*n | QPTC[n] | Queue packets transmitted count, RC (n=0..15, see §13i) |
| 0x10010   | EERD      | EEPROM Read (legacy 82599 path)      |

Per-queue stride is 0x40 bytes. RX queues 0..63 use the 0x01000
bank; RX queues 64..127 use the 0x0D000 bank. TX queues use one
0x06000 bank for 0..127.

> Correction note (2026-10-31, datasheet §8.2): the v0.1 table
> listed IVAR at 0x01000, IVAR_MISC at 0x011E0, GPIE at 0x00A50,
> EIAM at 0x00A90, RDBAL at 0x02100+, and RAL at 0x05400. All six
> were wrong — 0x01000 is RDBAL[0], 0x00A90 is EICS[1], and
> 0x02100 is the SRRCTL alias range. The table above is the
> datasheet-grounded version, and `enable_msix_vector` was fixed
> to match (it had been routing MSI-X vectors into RDBAL[0]).

## 4. EEPROM read (82599 §10.2.4.2)

```
EERD = (addr << 2) | START(1<<0)
poll EERD.DONE (bit 1) up to ~10 ms
data = EERD >> 16
```

MAC bytes 0..2 live at EEPROM word 0; bytes 2..4 at word 1; bytes
4..6 at word 2 (byte-swapped per word — low byte = even index).

## 5. TX descriptor format (advanced TX, §7.2.3.2.4)

```
struct AdvTxDesc {
    addr:        u64,    // buffer phys
    cmd_type_len:u32,    // [29:24]=DTYP, [27]=DEXT, [25]=RS, [24]=EOP, [23:0]=DTALEN
    olinfo:      u32,    // [13:0]=PAYLEN, [3:0]=CC, [16]=IXSM, [13:0]
}
```

Stage 3 cut: legacy descriptor isn't supported on 82599 — we use
the advanced (DEXT=1) layout with `DTYP = 0x3` (Advanced Data
Descriptor).

## 6. RX descriptor format (advanced one-buffer, §7.1.6)

The ring uses advanced descriptors (§13k), not the legacy layout.
Software arms each slot with the read view; hardware overwrites
the same 16 bytes with the write-back view on completion:

```
struct AdvRxDescRead {  // arming
    pkt_addr: u64,      // packet buffer address
    hdr_addr: u64,      // header buffer address (0: one-buffer mode)
}
struct AdvRxDescWb {    // completion
    lo:           u32,  // RSS hash / packet-type dwords (bytes 0..8)
    hi:           u32,
    status_error: u32,  // status (low 20 bits) + error (high 12 bits)
    length:       u16,  // packet length (bytes 12..14)
    vlan:         u16,  // stripped VLAN tag (bytes 14..16, VP-gated)
}
```

The legacy `RxDesc` (addr/length/csum/status/errors/special) and
its coarse `csum_result` decoder were removed with the migration;
their only consumer was the RX path itself.

## 7. MSI-X (Stage 5)

82599 supports up to 64 MSI-X vectors. We allocate one shared
"misc" vector (link/RX/TX collapsed) for Stage 5. IVAR[0] maps
queue 0's RX/TX onto that vector; OTHER_CAUSES_IVAR routes
link-state changes to it as well. The bus-side `enable_msix`
helper does the table programming.

Per-queue vectors (`enable_msix_queue_vectors`) route RX queue
`q` and TX queue `q` to vector `q` (the Linux q_vector shape)
via `route_all_queue_vectors`, with the OTHER cause sharing
vector 0; queue causes are unmasked via EIMS_EX(0/1) and the
OTHER cause via EIMS bit 31 (EIMS_OTHER); EIAM/EIAM_EX0
auto-mask the same sets. The datapath stays polled — no
production path consumes these interrupts yet — so this is
routing + unmasking, not ISR wire-up. The EX-mask register
addresses were cross-checked against Linux ixgbe_type.h @
cbbddb6 (IXGBE_EIMS_EX / IXGBE_EIAM_EX / IXGBE_EIMS_OTHER);
all other layout in this spec is datasheet-sourced.
`enable_msix_vector` (single shared misc vector) remains as the
1/1 alternative; the two must not both run.

Production link interrupt (82599/X540, §13m): bring-up enables
MSI-X with table entry 0 delivered to the probing CPU and routes
only the "other" causes to it (IVAR_MISC = vector 0, EITR(0) =
1950, GPIE MSIX_MODE | PBA_SUPPORT | OCD | EIAME, EIAM_EX(0/1) all
ones, EIMS = `link::other_cause_mask`). Queue causes are not
routed; the datapath stays polled. Without a vector (MSI-X absent
or refused) the link task polls every 250 ms. The table is saved
and masked across `suspend`, restored on `resume`, and the vector
freed at detach.

## 9. Multi-queue (v0.2)

`drivers/net/ixgbe/src/ixgbe/queues.rs` owns queue addressing:
`rx_queue_regs(q)` / `tx_queue_regs(q)` (stride 0x40, second RX
bank for 64..127), `QueueConfig` validation (live cap 64 queues,
ring length a power of two in 32..=4096), and IVAR routing
(`route_queue_vector` / `route_queue_vector_dir` /
`route_misc_vector`: one IVAR per two queues, RX/TX fields +
valid bits per §8.2.3.5.16; OTHER cause via IVAR_MISC bits 14:8 +
valid bit 15). `Ixgbe::bring_up_with_config` allocates and
programs TX/RX DMA rings for every configured queue
(`program_tx_queue` / `program_rx_queue`, shared with the
fake-bank fixtures) and spawns a per-queue pump set: one RX pump
per RX queue (all fanning mirror copies into the one
`rx_mirror` producer; only queue 0's pump observes the link),
one TX pump per TX queue fed by a dispatcher from the
stack-facing channel, which gives every frame of a flow the same
queue (Linux `skb_tx_hash`); a single-TX-queue config keeps the
direct pump with no dispatcher hop, so the 1/1 topology is
unchanged. `Ixgbe::bring_up` is the 1/1 case of the same path.
`Ixgbe::num_tx_queues` / `num_rx_queues` (exposed via both
`HwNic` and `narf_net::Interface`) report the configured counts,
and `queue_affinity(q)` reports vector `q` for configured queues
(boot CPU; the polled RX pumps of a device share one CPU). Per-queue MSI-X vectors are
`enable_msix_queue_vectors` (see §7). Fixtures replay the queue-0
register conversation on a fake bank, plus multi-queue
conversations (queues 0..3 + 63), IVAR sibling-preservation
checks, and the full vector routing table (including asymmetric
configs) — all through the same production helpers bring-up uses.

## 10. RSS

`drivers/net/ixgbe/src/ixgbe/rss.rs` programs RSS-only mode
(MRQC at 0x05818, MRQE = 0001b = single 16-queue set, all six
hash-field enables: TcpIPv4/IPv4/IPv6/TcpIPv6/UdpIPv4/UdpIPv6),
the 40-byte key into RSSRK[0..9] (0x05C80 + 4*n, little-endian
words), and the 128-entry balanced indirection table into
RETA[0..31] (0x05C00 + 4*n, 4-bit entries). The key and table
come from `narf_net::rss` (standard conformance key + balanced
table), so hardware steering equals `RssConfig::rx_queue` for
the same frame — fixtures assert that agreement plus the
MRQC/RSSRK/RETA register conversation on a fake bank.
`Ixgbe::configure_rss(queues)` (1..=16) programs and records
the state; `HwNic`/`Interface::rss()` expose it and `caps()`
gains `RSS` once programmed. Bring-up leaves RSS off (queue 0
only) until configured; reprogramming requires RX disabled.
FlowDirector/ATR stays a follow-up (§14).

Register-map authority (issue #1397, resolved): the 82599
datasheet (rev. 2.6, 322429-007) dual-maps MRQC/RSSRK/RETA —
§8.2.3.7.12 lists MRQC at 0x0EC80 / 0x05818, §8.2.3.7.14 RSSRK
at 0x0EB80 / 0x05C80, §8.2.3.7.15 RETA at 0x0EB00 / 0x05C00,
each "also mapped ... to maintain compatibility with the
82598". Neither the old RSS path (0x0E block) nor the VMDq
path (0x05 block, PR #1398) programmed a wrong register: both
aliases are the same physical registers. `ixgbe/regs.rs` is the
single authority both paths must import (canonical = 0x05
block, following Linux's shipping map; native aliases kept
as pinned constants, not programmed), and the alias-map
fixture pins the pairing. The VMDq+RSS composition is done on
the VMDq path (`vmdq::enable_vmdq_rss`, `Ixgbe::configure_vmdq_rss`,
issue #1489): MRQE 0xB (64 pools + RSS per §8.2.3.7.12) with
the hash fields on, the shared 40-byte key, and the shared
128-entry RETA whose entries are queue offsets inside the pool
(datasheet §4.6.10.1.1: the table "is common to all the pools
and only indicates the queue inside the pool"), bounded per
pool by `PSRTYPE` RQPL (Linux `ixgbe_setup_psrtype`). The X550
per-pool registers (`PFVFMRQC` / `PFVFRETA` / `PFVFRSSRK`) do
not exist on 82599 and are not programmed.

## 11. VLAN filtering

`drivers/net/ixgbe/src/ixgbe/vlan.rs` programs the 4096-bit
VLAN filter: VFTA[0..127] at 0x0A000 + 4*n (bit i of register n
passes VID 32*n+i) plus VLNCTRL at 0x05088 (VET 0x8100, VFE
bit 30, optional CFI/CFIEN bits 28/29). `Ixgbe::configure_vlan`
programs and records the filter (caps gain `VLAN_TAGGING`);
`clear_vlan` restores the empty table + VFE off;
`set_vlan_strip(q, enable)` toggles per-queue RXDCTL.VME
(bit 30, strip the tag on that queue's 802.1Q frames).
Untagged frames are unaffected by the table. A stripped tag
is surfaced to the stack via the advanced write-back
descriptor's VLAN field (§13k): `RxMeta::vlan_tag` carries
the full TCI when the VP status bit is set, `None` otherwise.

## 12. Wake-on-LAN

`drivers/net/ixgbe/src/ixgbe/wol.rs` programs the 82599 wake
filters: WUFC at 0x05808 (LNKC 0, MAG 1, EX 2, MC 3, BC 4, ARP 5,
IPV4 6, IPV6 7, FLX0..5 16..21), WUC at 0x05800 (PME_En bit 1,
PME_Status bit 2), WUS at 0x05810 (RW1C, same bits + MNG 8),
IP4AT at 0x05840 + 8*n (n = 0..3) and IP6AT at 0x05880 + 4*n.
`Ixgbe::configure_wol` arms (clear status, program WUFC, set
PME_En) and records the config; `wol_status` decodes WUS.
ethtool reaches it through `Ixgbe::set_wol` (Linux `ixgbe_set_wol`, and
`ixgbe_set_wol_e610` for the E610): it keeps the filters, and the system
suspend arms them.
Per-part rule (Linux `ixgbe_wol_supported`): 82599 by device and
PCI subsystem ID — 0x10FB on the listed boards (560FLR, LOM SNAP6,
SFP WOL0 and SFP 2OCP on function 0 only; SP 560FLR, SFP, RNDC,
ECNA DP, SFP 1OCP and the two LOM OEM boards on any function),
0x1557 on the OCP1 board, 0x10F8 except the KX4/KR mezzanine, and
every 0x10F7; X540/X550/X550EM_x only when the board record
permits (Linux EEPROM-cap rule — see §13g). A port allowed to wake
keeps its current AUTOC link mode across resets (§13m). Such a port starts
with the magic packet, as `ixgbe_probe` leaves it. Without a permitting record,
X540+ stays unarmed, and X550's LOM/board gating IS the record.
IPAV is programmed (§13h): the datasheet
prints its address as 0x5838 (leading zero dropped in
extraction); Linux normalizes it to 0x05838, and §13h pins
the valid-bit layout.

## 12b. Power management and detach

`drivers/net/ixgbe/src/ixgbe/pm.rs` implements the PM plans on
a fake bank (fixtures assert the register conversations).
A suspend, in both builds, begins as `ixgbe_down` does. `link::stop_queues`
clears RXEN (RXCTRL 0x03000 bit 0), flushes and disables the receive queues,
masks the interrupts (EIMC = all-ones), then the transmit queues and
DMATXCTL.TE. It waits for the queues for as long as the PCIe completion timeout
allows, 2 s at most. The MAC reset follows, so no ring address stays in the chip.
A reset that fails is reported and stops no sleep.
`pm::set_wake` then arms WoL when given a config: broadcast and multicast
reception (`ixgbe_set_rx_mode`), no bus requests (CTRL.GIO_DIS), WUFC and WUC.
`resume_rebuild_plan` rebuilds the DMA rings
in place (see §13l) and re-enables RXEN and the misc vector
(EIMS = 1), after the MAC reset of `resume`; `detach_plan` masks, stops the
receiver and queue 0 and clears CTRL_EXT DRV_LOAD (bit 28, set at bring-up).

`pm::suspend_link` follows, in both builds, as `__ixgbe_shutdown` does. The
SFP+ optics are lit for a wake-up and dark without one. An 82599 that does not
wake drops its link in D3 when EEPROM word 1 has the core clock disable bit and
no management firmware runs (`link::stop_link_on_d3`,
`ixgbe_stop_mac_link_on_d3_82599`). The copper PHY of an X540 or X550 that does
not wake goes to low power (`phy::set_port_power`,
`ixgbe_set_copper_phy_power`). The E610 asks its firmware for the same, and to
negotiate at low power in D3cold (`e610.rs`: `ixgbe_set_phy_power_e610`,
`ixgbe_enter_lplu_e610`). On resume the MAC reset clears the D3 bits, the link
task lights the optics and powers the X540's PHY, and `resume` powers the PHY of
the X550 and the E610, which have no link task. A PHY that does not answer is
reported and stops no sleep.
`Ixgbe::suspend(wol)` / `resume()` / `prepare_detach()` drive
the plans and the `quiesced` flag, which makes `tx`/`tx_frame`
refuse and RX report nothing while set (pumps cannot be
cancelled — they hold Arc clones). `detach_controller()`
additionally drops the CONTROLLER slot, clears the RX mirror
note, and unregisters the iface (eth%d names are reused).
The PCI D-state step itself belongs to the platform PM layer,
not this driver. `resume()` returns `Result`: on error the
device stays quiesced and the caller may re-probe.

## 13. Ethtool surface

Probe records `ETHTOOL_GDRVINFO` data via
`narf_net::iface::set_driver_info` (driver "ixgbe", version
"0.1.0", PCIe bus address per the igb pattern) and the honest
offload set via `set_offloads` (TX checksum + RX checksum
reporting, TSO to the `tx()` bound, VLAN insertion). The
driver-side snapshot is `drivers/net/ixgbe/src/ixgbe/
ethtool.rs`: `EthtoolInfo` (identity, MTU, link, queue counts,
caps word, RSS/VLAN/WoL state) plus `read_stats`, which reads
GPRC (0x04074) / GPTC (0x04080) — both RC, so snapshots are
interval counters, not lifetime totals. `Ixgbe::ethtool_info`
builds the snapshot on demand. Honest advertisement: RX
checksum IS claimed (advanced write-back status/error bits
decoded conservatively into `RxMeta`, §13k); TSO claims the `tx()` bound (4096 bytes;
`tx_frame()` runs to 16384, see §13j); VLAN insertion IS
claimed (`TxMeta::vlan_tag` rides the context descriptor +
VLE). Checksum offload without TSO carries its own context
descriptor (see §13j), so VLAN + checksum offload is supported.

## 13j. TX VLAN insertion + TSO frame-cap fix (#1269)

`tx()` and `tx_frame()` plan each transmit with `tx_plan`,
which returns an optional context descriptor plus the data
descriptor. When TSO and/or VLAN insertion is requested, the
context goes in slot S and the data descriptor in slot S+1
(the tail advances past both; DD is polled on the data
descriptor only — context descriptors carry no DD
write-back). Frames with neither keep the old 1-slot form.

VLAN insertion: the context descriptor's `vlan_macip_lens`
carries the full 16-bit TCI (VID + PCP + CFI) in bits 31:16,
and the data descriptor sets DCMD.VLE (0x40000000). MACLEN
stays 14 with insertion (the tag is hardware-added, not
driver-supplied). The inserted TPID is the VLNCTRL.VET
default 0x8100; the TX path does not program VLNCTRL.

TSO: `parse_tso_headers` accepts IPv4/TCP only (untagged
frames; a tagged frame is a distinct error — strip the tag
or request `vlan_tag` insertion). The context carries
MACLEN/IPLEN/L4LEN, TUCMD IPV4|L4T_TCP, and MSS; the data
descriptor sets TSE. PAYLEN is the TCP payload size only
(frame length minus headers) — the old `with_tso` full-frame
PAYLEN was wrong for TSO. Single-send PAYLEN stays the full
frame size.

Bounds: non-TSO frames keep the 1518 cap. TSO frames run to
4096 through `tx()` (the per-slot copy-buffer size) and to
16384 through `tx_frame()` (Linux's per-descriptor data
length, `IXGBE_MAX_DATA_PER_TXD`). The advertised
`max_tso_bytes` is 4096 — the bound the registered send
path (`ixgbe_send_frame` → `tx()`) honors. Larger TSO needs
multi-descriptor scatter (see §14).

Advertisement: `caps()` adds `NicCaps::TSO` unconditionally
(the path now honors TSO); `VLAN_TAGGING` keeps its RX-filter
meaning. Probe `set_offloads` is `tx_checksum: true`,
`max_tso_bytes: 4096`, `vlan_insert: true`.

Checksum offload without TSO (Linux `ixgbe_tx_csum`):
`parse_csum_headers` finds MACLEN (Ethernet plus up to two
in-band tags; a hardware-inserted tag is not counted), IPLEN
(IPv4 IHL or the 40-byte IPv6 header) and the transport, and
every such frame gets a context descriptor with TUCMD.L4T
TCP/UDP (and the VLAN tag when inserting). The data descriptor
sets POPTS.TXSM only; IXSM is reserved for IPv4 TSO, as in
Linux `ixgbe_tx_olinfo_status`.

Rejected, not silently mis-sent: TSO with mss 0; checksum
offload on SCTP, on an IPv4 fragment, past an IPv6 extension
header, or with a protocol that does not match
`TxMeta::csum_l4`; TSO on a tagged or non-IPv4 frame; IPv6 TSO
(v4-only context constructor).

Grounding: Linux ixgbe @ cbbddb6 — VLE
`ixgbe_type.h:2962`, tag bits `ixgbe.h:166,169` +
`ixgbe_main.c` csum/TSO paths, per-descriptor cap
`ixgbe.h:250-251` + split loop `ixgbe_main.c:9010`, PAYLEN
`ixgbe_main.c:8916,8980`; datasheet rev. 2.0 §7.2.3.2.2
(context layout, MACLEN table, "MSS is ignored when TSE is
not set") and §7.2.3.2.4 (VLE, DTALEN 15.5 KB, PAYLEN
single-send vs TSO, 256 KB TSO).

Smokes: VLE bit + context packing (VLAN-only and TSO+VLAN),
TSO header parsing incl. options and all rejections, TSO
PAYLEN split, and the full `tx_plan` matrix (plain / TSO /
VLAN-only / VLAN+TSO / VLAN+csum rejection / mss-0
rejection).

## 13b. SR-IOV / VMDq (issue #1261)

`drivers/net/ixgbe/src/ixgbe/vmdq.rs` implements the PF side of
SR-IOV / VMDq, grounded in Linux ixgbe @ cbbddb6 (no local
datasheet copy; see the module header for the full grounding note
and the deliberate deviations). VT mode is 64 pools x 2 queues
(`MTQC` VT_ENA | 64VF, `MRQC` VMDQEN, `VT_CTL` default pool +
replication, VEB switching via `PFDTXGSWC`). RSS composes
on top via `configure_vmdq_rss` (MRQE 0xB + per-pool RETA,
see §10). Pool 0 is the PF's
(queues 0/1, the 1/1 default bring-up, untouched); VF `i` owns
pool `i+1` (at most 63 VFs — a documented deviation from Linux,
which numbers VF pools from 0 with the PF after them; pool
numbers are invisible to VFs). Pool registers: MPSAR pool bitmaps,
VLVF/VLVFB pool VLANs (VFTA bit set additively on add, never
cleared on remove — VFTA stays owned by §11), VMOLR/VMVIR,
VFRE/VFTE, QDE drop-enable, VMECM spoof counting, per-queue
TX write-back reset, VFLRE/VFLREC reset events, and RAR
programming (pool selected before RAH/RAL, per Linux). VF
primary MACs pin to RAR `i+1` (a NARF simplification vs Linux's
free-RAR scan). The VF mailbox (`PFMAILBOX` control +
`PFMBMEM` memory + `MBVFICR` request/ack bits) carries the PF/VF
message interface: RESET (full reset sequence, 4-word
MAC-or-NACK reply), SET_MAC_ADDR, SET_VLAN, SET_LPE, SET_MACVLAN
(delete-only for index <= 1; add is a success no-op because
Linux's add path is commented out), API_NEGOTIATE, and
GET_QUEUES (2 TX + 2 RX queues). All other message types
(SET_MULTICAST, RETA, RSS key, XCAST, link state, IPSEC,
features) are NACKed. `Ixgbe::configure_vmdq` enables VT mode
opt-in; the dispatcher is fixture-proven but awaits an
interrupt pump. PCI SR-IOV config-space enablement is delivered
by `Ixgbe::sriov_enable` (#2050): device half first
(`configure_vmdq`, standard config, unless VT is already
configured), then the bus half via `narf_bus::sriov::enable_sriov`
over the probe-retained authority, 1..=63 VFs (Linux caps the
82599's 64 at 63 so the PF keeps resources); the VF geometry is
stored for the enumeration lane (`sriov_geometry`), and
`sriov_disable` tears down the bus half only (VT mode stays
programmed — `configure_vmdq` has no inverse). Order follows
Linux `ixgbe_pci_sriov_enable` (device half, then
`pci_enable_sriov`), deliberately not igb's bus-first order,
and there is no MSI-X gate (the mailbox pump is polled; no
MSI-X prerequisite appears in Linux ixgbe's enable path).

## 13k. Advanced RX descriptors + RX metadata (issue #1270)

The RX ring migrated from legacy descriptors to advanced
one-buffer descriptors, and completion metadata is plumbed
into frame metadata. Implementation:
`drivers/net/ixgbe/src/ixgbe/rxdesc.rs` (descriptor views +
decode), `rx_recv` / `rx_recv_frame` / `rx_has_pending` in
`ixgbe.rs`, `RxMeta::vlan_tag` in `net/src/lib.rs`.

Program word: SRRCTL = `BSIZE_2K | DESCTYPE_ADV_ONEBUF`
(2 | 1 << 25 = 0x02000002). DESCTYPE 001 is Linux's
ADV_ONEBUF (`ixgbe_type.h:2462`); the datasheet (§7.1.6)
requires DESCTYPE != 000 for the advanced format.

Write-back decode (datasheet §7.1.6.2, Table 7.16; Linux
`union ixgbe_adv_rx_desc` @ `cbbddb6`, `ixgbe_type.h:2903`):
status_error u32 at offset 8 packs status (low 20 bits) and
error (high 12 bits); length u16 at 12; VLAN tag u16 at 14.
Status bits: DD 0x01, EOP 0x02, VP 0x08, UDPCS 0x10, L4CS
0x20, IPCS 0x40 (`ixgbe_type.h:2380-2400`, VP/DD/EOP/PIF
corroborated by datasheet Table 7.17). Error bits: TCPE
0x40000000, IPE 0x80000000 (mask 0xfff00000,
`ixgbe_type.h:2408-2426`).

Checksum decode mirrors Linux's `ixgbe_rx_checksum`
(`ixgbe_main.c:1676`) and the i40e conservative precedent:
`csum_l3 = IPCS && !IPE`, `csum_l4 = L4CS && !TCPE`. A
missing claim is fail-closed (the stack verifies in
software); a false claim would accept a corrupt frame, so
no claim is made on partial evidence. IPv6 never sets
`csum_l3` — IPv6 has no header checksum, so hardware never
sets IPCS for it.

VLAN reporting mirrors Linux's VLAN-accel path
(`ixgbe_main.c:1905-1909`): when the VP bit is set, the
write-back `vlan` field holds the stripped tag's full TCI
and `RxMeta::vlan_tag` carries it; when VP is clear,
`vlan_tag` is `None` even if the field holds a stale value.
No RX-VLAN capability flag exists in `OffloadCapabilities`
— reporting rides on `RxMeta` alone.

Composition notes. The decode helpers take a descriptor
value only (queue-agnostic), so the per-queue RX pumps of
the multi-queue stream can call them; this change assumes
no queue topology. The copy path (`rx_recv`) returns bytes
only and cannot carry metadata — `rx_recv_frame` is the
plumbing path, and the pump's mirror fan-in copies
`rx_meta` (see `drivers/net/core/src/publish.rs`), so no
publish changes were needed. Advanced write-back
overwrites the buffer address, so `rx_recv` reads the
buffer from the driver's own slot pool. `rx_has_pending`
reads the status_error u32 at descriptor offset 8 (the
legacy layout's status byte at offset 12 is gone).

Remainders (not silently dropped). (a) The 82599
UDP-zero-checksum errata carve-out (Linux ignores a TCPE
error on UDP frames with a zero checksum) is NOT
implemented — it needs packet-type decode plus ring state;
such frames report `csum_l4 = false`, which is
fail-closed, not wrong. (b) RSS hash / flow-director ID
(lo/hi dwords) are NOT surfaced; `RxMeta::rx_hash` stays 0
for ixgbe until the RSS row wires it. (c) RSC coalescing
counts are NOT surfaced; `gro_segs` stays 0. (d) The
X540/X550 datasheet re-grounding of this register block
rides on the #1266 remainders. (e) The 1/1 probe default
and queue topology are untouched; the multi-queue union
duty sits with whoever lands second. (f) The MRQC/RETA/
RSSRK map is untouched (issue #1397, no side picked).

Grounding status, stated honestly: the write-back layout
and DD/EOP/VP/PIF status positions are corroborated by
both Linux and the 82599 Datasheet; the IPCS/L4CS/TCPE/IPE
bit values are Linux-sourced with only loose datasheet
corroboration (the Table 7.17 "IPCS L4I UDPCS" ordering).
Nothing in this section is invented.

## 13c. Flow Director (FDIR)

Implemented surface (`drivers/net/ixgbe/src/ixgbe/fdir.rs`,
opt-in via `Ixgbe::configure_fdir` and friends; probe still
brings up 1/1): FDIR init in signature mode (hash keys +
FDIRCTRL: flex shift 6, max 0xA filters per bucket, full
threshold 4) and perfect mode (plus perfect-match enable and
drop queue 127), perfect-filter input masks (FDIRM + TCP/UDP
port masks + IPv4 masks; SCTP mask only on X550-family parts),
perfect-filter add (IPv4 only) and erase (query first, remove
if present), signature-filter add (the ATR primitive: ATR
signature hash + FDIRHASH/FDIRCMD write pair), table reinit
(CLEARHT toggle + FDIRCTRL rewrite + INIT_DONE poll +
statistics clear), and statistics reads (all read to clear).
IPv6 perfect-filter add (`add_perfect_ipv6`, Refs #1262): full
128-bit source-IPv6 per-filter match (FDIRSIPv6[0..2] + FDIRIPSA,
masked per byte by FDIRIP6M.SIPM); the destination has no
per-filter register — it compares as a whole against the single
global IP6AT entry (shared with WoL; `wol::program_ipv6` is the
single writer), gated by FDIRM.DIPv6 (clear = compare meaningful,
via `FdirMask::dst_ipv6_match`) and per-filter FDIRCMD.IPv6DMatch
(set = must match IP6AT, clear = must NOT match); FDIRIPDA is
written 0 for IPv6 filters and the destination still enters the
bucket hash. IPv6 mask register (`set_ip6_mask`, FDIRIP6M; DIPM
is hash/signature only, never the perfect-match destination
compare). Persistent filter state (`FdirState`): the configure /
mask / add methods record what was programmed; `restore`
(full init + masks + IP6AT + filters) rebuilds the tables after
reset / resume (`Ixgbe::resume` runs it as step 3b, fail-closed),
and `replay` (no init) re-programs them after `reinit_tables`,
which preserves FDIRCTRL mode; `fdir_reinit` is reinit + replay
and `fdir_erase_perfect` forgets from the store, so a later
restore does not resurrect an erased filter.

Grounding: Linux ixgbe @ cbbddb6 (`ixgbe_type.h` FDIR block +
`ixgbe_82599.c` FDIR functions) for structure and flow; every
register address and bit in the #1262 backfill was re-verified
against the Intel 82599 Datasheet rev. 2.6 text (public mirror),
which wins on disagreement — notably the address/mask register
byte order (register LS byte first on the wire, §8.2.3.21.16/.17/.18
and §8.2.3.21.4/.5) and the IPv6 perfect-match model (§7.1.2.7,
§8.2.3.21.8/.9/.22). Two landed-code corrections came out of that
re-grounding: (1) the address/mask registers were written with
host-order numerics verbatim, byte-reversing the programmed
address/mask on silicon — now byte-swapped (`swap_bytes` /
`u32::from_le_bytes` of the wire bytes); the bucket hash was
unaffected. (2) `perfect_bucket_hash` dropped the common
accumulator, putting filters in the wrong bucket (IPv4 control
vector hashed to 0x01b4 instead of the pinned 0x1f6c) — Linux's
perfect-hash path uses only the bucket macro with the raw key,
so the common-key bits are now folded back in, the same final
fold as `sig_hash`. This lane programs ONLY the 0x0EE00 FDIR block and never
touches MRQC / RETA / RSSRK (verified: no Linux FDIR function
writes them); the #1397 MRQC-map conflict therefore does not
block this lane, and this lane does not pick a side in it. The
"ATR interacts with RSS" note is steering semantics (an
FDIR-steered flow bypasses RSS indirection), not a register
dependency.

Limits (see §14): no TX sampling hook (no in-tree TX packet
parser; sample rate + queue binding are policy for a
follow-up), flex bytes fixed at the ethertype shift. Cloud /
MACVLAN filter modes are NOT a limit to implement: FDIRCTRL
bits 23:21 are Reserved on the 82599 (datasheet rev. 2.6
§8.2.3.21.1 and rev. 3.4 §8.2.3.21.1 agree; neither revision
mentions "Filter Mode", "MACVLAN", or "Cloud"), and Linux never
programs the field on any 82599 path (the `ixgbe_type.h` defines
are dead). This driver never sets those bits (pinned by fixture).
The signature-add 64-bit FDIRHASH write
is split into two 32-bit writes (hash, then command) because
`RegBank` is 32-bit. Section number is letter-suffixed so it
merges cleanly against §13b regardless of landing order.
## 13e. FCoE (driver-side programming surface)

FCoE transmit offload and receive DDP programming, mirroring Linux
`ixgbe_fcoe.c`. `FcoeConfig::apply` programs the enable sequence:
ETQF filter 2 = FCoE EtherType 0x8906 (with ETQF_FCOE and FILTER_EN,
plus POOL_ENABLE and the pool number when SR-IOV is in use),
ETQS filter 2 = 0 (no queue bits — the FCoE filter only tags),
FCRETA round-robin over the FCoE queues (8 entries on 82599/X540,
32 on X550; high half = next queue, as Linux writes it),
FCRECTL = ENA, ETQF filter 4 = FIP EtherType 0x8914 (FILTER_EN,
plus pool bits), ETQS filter 4 = QUEUE_EN plus the first FCoE
queue in bits 16..23, FCRXCTRL = FCCRCBO (CRC offload on).
`configure_fcoe` on the driver validates (non-empty queues, each
<= 127, pool <= 63), applies through `MmioBank`, and stores the
queue list for the future consumer.

DDP contexts (`ddp_context`) mirror Linux `ixgbe_fcoe_ddp_setup`:
buffers are split into 4 KiB pieces; the first piece may start
unaligned (its offset lands in FCBUFF firstoff); non-first pieces
must be 4 KiB-aligned; non-last pieces must end at a 4 KiB
boundary; a last piece of exactly 4 KiB appends the caller's extra
1-byte buffer and sets lastsize = 1 (no extra buffer is an error).
The count field is `count & 0xff`, so a full 256-piece context
writes 0 — Linux's edge, preserved literally. Xid validation
mirrors Linux's setup limit: xid >= ddp_max - 1 is rejected (the
top xid is unusable at setup even though the RX path allows
xid < ddp_max). X550 programs FCDDC/FCDFC directly; all other
family members program the indirect FCPTR/FCBUFF path. `program_ddp`
requires the caller to hold the driver lock across the indirect
sequence (Linux's spin_lock_bh); `invalidate_ddp` mirrors Linux
`ixgbe_fcoe_ddp_put` (clear filter + DMA context on error only,
read-back VALID check; the 100–150 µs settle wait is the caller's).
`wwn_compose` mirrors Linux `ixgbe_fcoe_get_wwn` (prefix in bits
48..63, SAN MAC bytes in 0..47; unset prefix, zero MAC, and
multicast MAC all refused). RX classification (`classify_rx`)
mirrors `ixgbe_fcoe_ddp`/`ixgbe_fcoe_ddp_get` and the RX descriptor
error decode: any FCEOFE/FCERR bit invalidates before the FCSTAT
switch; DDP completions bypass the stack; FCPRSP/NODDP completions
pass through with the DDP length (zero length is invalid); NOMTCH
and context-less completions are invalid. Checksum verdict
(`csum_verdict`) mirrors `ixgbe_fcoe_cksum`: BADCRC means the
checksum is bad, anything else means hardware already validated it.

Not in this surface: the FSO transmit path (needs a TX frame
parser the tree lacks — same gap as Flow Director's TX sampling
hook); SAN-MAC provisioning from NVM (no NVM-read path for the
SAN address exists in-tree); FC-frame xid parsing (EX_CTX →
ox_id else rx_id) for the consumer; a live consumer wiring
`configure_fcoe` + DDP into a receive path; silicon verification
of every register write. Datasheet grounding for this block is an
open follow-up: no 82599/X540/X550 datasheet copy exists in the
workspace, so every address/bit/sequence here is Linux-transcribed
(the single in-tree corroboration is none — no other module
programs these registers).

## 13d. DCB (Refs #1263)

`drivers/net/ixgbe/src/ixgbe/dcb.rs` programs Data Center
Bridging, opt-in via `Ixgbe::configure_dcb` (call before bringing
up traffic: the MTQC write reinterprets the queue layout).
Surface, all transcribed from Linux ixgbe @ cbbddb6 (see the
module header for the full grounding note): MTQC mode (non-VT
rows only: RT_ENA|8TC_8TQ = 0xD, RT_ENA|4TC_4TQ = 0x9, with the
TX descriptor arbiter disabled around the write and
SECTXMINIFG |= 0x1F00); packet-buffer partitioning, EQUAL
strategy (RX (512 or 384 KiB)/num << 10, TX 160 KiB/num,
TXPBTHRESH = TX/1024 - 10, unused TCs zeroed); RX packet
arbiter (RTRPCS disable, RTRUP2TC UP map, RTRPT4C per-TC
credits with LSP only, RTRPCS enable); TX descriptor arbiter
(128 per-queue credits cleared, RTTDT2C per-TC credits,
RTTDCS = TDPAC|TDRM); TX packet arbiter (RTTPCS disable with
ARBD_DCB, RTTUP2TC UP map, RTTPT2C per-TC credits, RTTPCS
enable); PFC (FCCFG priority FC, MFLCN per-TC bits on X540+
else the single RPFCE bit, per-TC FCRTL/FCRTH watermarks with
the RXPBSIZE-24 KiB guard for disabled TCs, FCTTV pause time,
FCRTV refresh); TC statistics (RQSMR 16 queues per TC, TQSM
32/32/16/16/8/8/8/8). The config struct carries explicit
per-TC credits; the pure `ieee_credits` helper ports Linux's
IEEE 802.1Qaz credit computation for callers starting from
bandwidth percentages. Queue plan: TX 32/32/16/16/8/8/8/8, RX
16 per TC; with the 1/1 probe, queue 0 belongs to TC0.

⚠️ Grounding status (do not soften): Linux-only. Issue #1263
asks for datasheet grounding for the DCB/TC registers + MTQC
DCB rows, and no 82599/X540/X550 datasheet copy exists in this
workspace; the sole in-tree corroboration is MTQC's address
0x08120 (§3 table). Re-grounding against the datasheet is a
follow-up. Composition notes: MTQC VT rows belong to #1398
(SR-IOV, unmerged) — whoever lands second reconciles MTQC
into one setup covering VT×DCB combos; RSS composition is
unvalidated (different queue-layout assumptions — callers
pick one mode); DCBx negotiation, CEE bandwidth-group
credits, IPv6-style extras, and a DCB disable path are NOT
implemented (re-probe restores non-DCB mode).

Lettering note: §13d anticipates #1398's §13b (VMDq) and
#1400's §13c (FlowDirector), so the three sections merge
cleanly regardless of landing order.
## 13f. EEE control/status (X550 MAC registers datasheet-grounded; FW-PHY/ACI live paths)

EEE in Linux ixgbe has no MAC register programming: `get_eee`
returns `-EOPNOTSUPP` unless the device is EEE-capable AND its
PHY is firmware-controlled. The driver-side model lives in
`drivers/net/ixgbe/src/ixgbe/eee.rs` (`EeeSpeeds`,
`LpModes`, `EeeState`, `EeeStatus`, `EeeRequest`,
`validate_request`), wired as `Ixgbe::configure_eee` /
`Ixgbe::eee_status` / `Ixgbe::eee_capable` with stored state
in `eee_state`, plus live paths in `hic.rs` (host-interface
transport + SW/FW sync + PHY token) and `aci.rs` (ACI
transport):

- Capability gate, exactly Linux's `ixgbe_set_eee_capable`
  switch: only X550EM_A_1G_T (0x15E4), X550EM_A_1G_T_L
  (0x15E5), and E610_BACKPLANE (0x57AE), E610_SFP (0x57AF),
  E610_10G_T (0x57B0), E610_2_5G_T (0x57B1) are capable.
  All six are now in the probe table (`ALL_DEV_IDS` +
  `name_for`); `Ixgbe::lan_id` is the PCI function
  (Linux `ixgbe_set_lan_id_multi_port_pcie`: lan_id =
  bus.func; Mmio → 0), needed by the FW-PHY port field
  and the ACI lport field.
- Enable semantics (Linux `set_eee`): enabled stores
  advertised = supported, disabled stores advertised = empty.
  Validation (Linux `validate_keee`, in check order):
  capability → TX-LPI enable → TX-LPI timer → advertised
  set → already-enabled. Only the enabled flag may move.
- Status derivations (Linux `get_eee_fw`): enabled =
  advertised non-empty, TX-LPI enabled = enabled, active =
  advertised ∩ link-partner non-empty over link modes.
- FW-PHY decode: `FW_PHY_ACT_UD_2` (0x1002) info word →
  partner modes via the `ixgbe_lp_map` (100M_TX/1G_T/10G_T/
  1G_KX/10G_KX4/10G_KR bits 1..6). X550 FW-PHY defaults are
  100M + 1G, supported and advertised.
- ACI computation: `aci_eee_cap` maps advertised speeds to
  the E610 capability word exactly as `setup_eee_e610`
  does (2.5G → BIT(12), 5G → BIT(11), 10G → BIT(2));
  100M/1G map to nothing. E610 defaults: 2.5G_T →
  {2.5G}, other E610 → {2.5G, 5G, 10G}.
- ethtool set entry point (issue #794): `Ixgbe::set_eee`
  validates the request against the stored state — or the
  identification defaults (`eee::default_state`: X550EM_A
  → 100M|1G, E610 → the defaults above) when nothing was
  ever configured — then applies it through
  `configure_eee`. Only the enabled flag may move; a
  no-op request succeeds without touching the firmware
  (Linux converts `-EALREADY` to success). ethtool get:
  `EthtoolInfo.eee` is the stored `EeeStatus` (None
  before any configuration / on non-capable parts), and
  the one-line `summary()` carries an `eee=` token
  (`on,active` / `on,idle` / `off` / `n/a`).

### Datasheet grounding — MET for the X550 MAC block

- 82599 Datasheet rev. 2.6: **no EEE at all** — zero
  matches for "Energy Efficient Ethernet", "Low Power
  Idle", "802.3az", "LPI" in the full text; the implemented
  spec list cites IEEE 802.3-2005, which predates
  802.3az. The 82599 MAC has no EEE/LPI registers; EEE
  would be external-PHY via MDIO Clause 45.
- X550 Datasheet rev. 2.7, §5.3.6 + Table 8-26: the EEE
  register block is TLPIC 0x000041F4 (Tx LPI entry
  counter, read-clear), RLPIC 0x000041F8 (Rx LPI entry
  counter, read-clear), EEE_SU 0x00004380 (DTW_MIN 7:0,
  TW_WAKE_MIN 21:16, TX_LU_LPI_DLY 25:24, TEEE_DLY
  31:26), EEE_STAT 0x00004398 (EEE_NEG bit 29, RX_LPI
  bit 30, TX_LPI bit 31, all RO), EEER 0x000043A0
  (TW_SYSTEM 15:0, TX_LPI_EN bit 16, RX_LPI_EN bit 17,
  EEE_FRC_AN bit 28). Tx LPI entry/exit, auto-neg
  next-page (Annex 73A), and LLDP Tw update are §5.3.6.1–
  §5.3.6.4. These registers are in `regs.rs` (EEE section)
  and read by `lpi_status_read` (gated to DID 0x1563,
  plain X550 — the only part the X550 datasheet covers).
- X550 Specification Update errata: "Energy Efficient
  Ethernet (EEE) is not enabled in the X550. The X550
  does not negotiate to or transition to EEE mode with a
  EEE-capable link partner." So the X550 MAC registers
  exist but the feature is errata-disabled; Linux never
  programs EEER, and neither does this driver — the live
  paths are FW-PHY (X550EM_A 1G_T) and ACI (E610).
- X540: no MAC EEE registers found; Intel ARK for
  X540-BT2 lists Ethernet Power Management: No; Linux
  does not include X540 in `ixgbe_set_eee_capable`.
- Host-interface transport, 82599 §10.5.3 + X550
  §11.8.2.1: control register HICR 0x15F00 (EN bit 0, C
  bit 1, SV bit 2), data RAM 0x15800–0x15EFF, flow
  (check EN → write command block → set C → poll C
  cleared → SV ⇒ valid status), command/status header
  (cmd, buf_len, ret_status, checksum; 8-bit inverse
  checksum summing to 0; buf_len 0xFF means the firmware
  does not check the checksum). `hic.rs` implements this
  flow with a 500 ms deadline.
- ⚠️ `FORCE_TLPI` has **no defined bit position**: it
  appears only in X550 §5.3.6.1 functional text; the
  EEER bit table has no FORCE_TLPI bit. It is NOT
  programmed; this is a recorded remainder, not a guess.

### Live paths (fixture-validated)

- `configure_fw_phy` (X550EM_A 1G_T/L): GET_PHY_INFO →
  GET_LINK_INFO pause decode (NONE fallback) →
  SETUP_LINK activity re-apply (pause<<16 | autoneg fw
  speed bits | HP BIT19 | AN BIT22 | EEE BIT20 iff
  advertised non-empty; response word0 == RSP_DOWN (1)
  → error). `status_fw_phy`: stored state or identify
  defaults → UD_2 partner modes.
- `configure_e610`: list_dev_caps eee_support gate →
  get_phy_caps REPORT_ACTIVE_CFG → set_phy_cfg (caps
  masked 0xEF, LINK + AUTO_LINK_UPDT, `aci_eee_cap`) →
  restart_an (LINK_RESTART always, LINK_ENABLE when the
  link comes up) → timer = eee_entry_delay when enabled.
  `status_e610`: get_link_info (LSE_DIS) → sync
  advertised to fw_enabled → fw_active from the ACI
  active bit → timer from get_phy_caps when enabled.
  `EeeState.fw_active: Option<bool>` carries the
  firmware-reported active bit (needed because 2.5G/5G
  have no UD_2 partner bits); None = compute from
  advertised∩lp.
- Link re-application after a set is the setup-link
  activity (FW) / set_phy_cfg + restart_an (ACI) itself;
  Linux's additional link reset is a vehicle, not an
  extra EEE step — the NARF driver does not reset the
  link on EEE set.
- `eee_status_live` queries the firmware and refreshes
  the stored snapshot; `eee_status` still returns the
  stored snapshot. `EthtoolInfo` is unchanged: EEE
  status is reported through `eee_status()` /
  `eee_status_live()`, not the snapshot.

### Still Linux-transcribed (no public datasheet)

FWSTS 0x15F0C / FWRI BIT(9) = 0x200, HICR FW_RESET bits
0x40/0x80, SWSM/SWFW_SYNC addresses (0x10140/0x10160,
X550EM_a 0x15F70/0x15F78) + PHY-token command 0x0A, and
the whole ACI surface (PF_HICR 0x82048, PF_HIDA
0x85000, PF_HIDA_2 0x85020, PF_HIBA 0x84000, opcodes,
descriptor layout, get/set_phy_caps and get_link_status
field offsets) are transcribed from Linux ixgbe @
`cbbddb6`; no public E610 datasheet was available.
`hic.rs` / `aci.rs` label these values as such.
NARF deviations are documented in place: ACI sync/async
wedge deadlines 10 s / 30 s (Linux 100 s / 150 s);
Linux's `aci_send_cmd` buffer-restore quirk (only its
first byte is ever copied) is deliberately NOT mirrored
(EBUSY precedes any mutation).

Remainders: FORCE_TLPI bit position; X550EM_X EEER
block presence (X550 datasheet covers X550-AT/AT2/BT2
only); the generic 82599 SWFW acquire variant
(SMBI+SWESMBI — no in-tree HIC user on those parts);
non-EEE-capable X550EM_A DIDs (KR 0x15C2, KR_L 0x15C3,
SFP_N 0x15C4, SGMII 0x15C6, SGMII_L 0x15C7, 10G_T
0x15C8, SFP 0x15CE), E610_SGMII 0x57B2, X550T1 0x15D1,
and VFs (0x15C5, 0x57AD) are census-only, not added to
the probe table. The one-line `eee_lpi_status` DID gate
in `ixgbe.rs` is review-only (no way to construct
`Ixgbe` without hardware/BAR mapping).

## 13g. X540 WoL grounding + X550 LOM opt-in (Linux model)

Grounding: Linux ixgbe @ `cbbddb6` — the X540/X550 datasheets
were NOT consulted, so this section is Linux-transcribed, not
datasheet-grounded (same standing as §13b–§13f, which are
unmerged drafts on sibling branches; whoever lands second must
union the §1/§14 areas, not overwrite them).

X540 verdict: SUPPORTED, via the shared wake block. Linux's
shutdown path programs `IXGBE_WUFC` with the stored filter word
for 82599/X540/X550/X550EM_x alike (`ixgbe_main.c`
`__ixgbe_shutdown`), and `pci_wake_from_d3` is enabled for the
same set — there are no X540-specific wake registers and no
per-part WoL ops. The in-tree `WolConfig::arm` conversation
(WUS clear, WUFC program, WUC.PME_En) is therefore the X540
conversation too, pinned by the §13g smoke.

The gate is a board record, not a device ID. Linux's
`ixgbe_wol_supported` (`ixgbe_main.c:11375`) reads the EEPROM
DEVICE_CAPS word at probe (`hw->eeprom.ops.read(hw, 0x2c, ...)`
at `:11913`) and, for mac.type >= X540 (enum order
`ixgbe_type.h:3216-3220`: 82598EB < 82599EB < X540 < X550 <
X550EM_x), arms WoL only when the masked cap word permits:
`wol_cap = eeprom_cap & 0xC` (`ixgbe_type.h:2179-2181`:
PORT0_1 0x4, PORT0 0x8, MASK 0xC); cap 0x4 permits any function,
cap 0x8 permits function 0 only (`hw->bus.func == 0`), anything
else — including 0xC, both bits set, which the equality
comparisons reject — permits nothing. 82599 and older use a
subdevice table instead; 82598 never wakes.

X550 LOM verdict: the same rule. Linux has no separate LOM
concept in `ixgbe_wol_supported` — the board's EEPROM image IS
the LOM/board opt-in, and a board that does not opt in never
wakes. Intel's adapter guidance (most 10 GbE adapters do not
support WoL; X550 supports it as LAN on Motherboard when the
board enables it) is consistent with this mechanism.

NARF design (`wol.rs` `WolBoardCap`, `wol_allowed`,
`Ixgbe::set_wol_board_cap`): the record carries the raw cap
bits plus the device's PCI function number, and `allows()`
implements the Linux rule literally, including the 0xC
rejection and the mask-then-compare order (so 0x14 masks to
0x4 and permits). The default record permits nothing;
`configure_wol` and `suspend` gate on `wol_allowed`, and the
ethtool snapshot's `wol_supported` reflects the gated verdict.
Probe fills the record from EEPROM word 0x2c and, when the port may
wake, keeps magic-packet-only for the system suspend
(`adapter->wol = IXGBE_WUFC_MAG` at `:11916-11917`). Setting a record
later arms nothing by itself. The rule covers X550EM_A and the E610.

Remainder: X540/X550 datasheet re-grounding (this section is
Linux-only). The 82599 per-subsystem-ID table is
ported (§12); a port it allows to wake sets `MacInfo::wol_enabled`,
which keeps the link mode across resets as Linux's
`hw->wol_enabled` does.

## 13h. IPAV — IP Address Valid (resolved by #1267)

#1267 asked for the true IPAV address: #1259 had left it
unprogrammed because the datasheet text extracted as "0x5838",
one hex digit short of the neighbouring 0x058xx registers.
Resolution: the Intel 82599 Datasheet rev. 2.0 §8.2.3.24.4
header itself prints "0x5838" — the PDF text drops the
leading zero, exactly as #1259 observed — and Linux
normalizes the same register to 0x05838 (`ixgbe_type.h:508`;
`e1000_hw.h:990` and igb `e1000_regs.h:304` agree, "IP
Address Valid - RW"). The slot between WUS (0x05810) and
IP4AT (0x05840) in the §8.2.3.24 sequence confirms it.
Datasheet grounding is MET for IPAV specifically (unlike
the sibling §13b–§13g items, which remain Linux-only).

Bit layout (datasheet §8.2.3.24.4, RW): V40 bit 0 =
IPv4 slot 0 valid, V41 bit 1 = slot 1, V42 bit 2 = slot 2,
V43 bit 3 = slot 3, V60 bit 16 = IPv6 address 0 valid;
all other bits reserved. V40 init comes from EEPROM
(IPv4[0] itself is EEPROM-loaded from MIPAF); the other
valid bits init 0b. The register states whether the
IP4AT/IP6AT entries are valid for wake matching.

Programming (`wol.rs`): `program_ipv4` sets the slot's
valid bit alongside the table write, `program_ipv6` sets
V60, `invalidate_ipv4` / `invalidate_ipv6` clear them.
`arm` / `disarm` do not touch IPAV: validity is per-entry
state, and with WUFC = 0 no filter can fire regardless of
the valid bits. Note Linux never writes IPAV on any path
(it appears only in ethtool register dumps), so there is
no Linux write sequence to copy — the datasheet layout
above is the sole authority for the programming, and the
smoke pins address, bits, set-on-program, and
clear-only-the-target-bit behavior. Per-part arming is
still governed by the §12 board-cap rule; IPAV
programming itself is part-agnostic register programming.

## 13i. Per-queue statistics (QPRC/QPTC)

Datasheet-grounded (82599 rev. 2.0 §8.2.3.23.74/.78), corroborated
by Linux ixgbe (`ixgbe_type.h:860-861`, `ixgbe_main.c` "16
register reads" loop, `ixgbe_ethtool.c` register dump):

- QPRC[n] at 0x01030 + 0x40*n, n = 0..15, RC: packets received
  for the queue. FCoE packets count even when posted only to the
  DDP queue (no trace in the legacy queue).
- QPTC[n] at 0x06030 + 0x40*n, n = 0..15, RC: packets transmitted
  for the queue (forwarded to the MAC and/or the internal Tx-to-Rx
  switch). Packets dropped by anti-spoofing filtering or VLAN tag
  validation are NOT counted. The datasheet also maps QPTC at
  0x08680 + 0x4*n; this driver reads the 82598-compatible
  0x06030 + 0x40*n mapping, which is the one Linux reads.
- Both counters are RC (read-clear), like GPRC/GPTC: a snapshot
  consumes the interval since the last read. `read_queue_stats`
  reads min(num_rx_queues, 16) QPRC and min(num_tx_queues, 16)
  QPTC registers into `QueueStats` (arrays of 16 plus
  `rx_valid`/`tx_valid` counts); `EthtoolInfo` carries it as
  `queue_stats`, read by the same `ethtool_info` call as the
  totals, so one snapshot consumes every interval counter.
  `summary()` keeps the totals line unchanged; per-queue detail
  lives in the struct field.
- The 16-queue bound is hardware, not policy: the QPRC block ends
  where QPRDC begins (0x01430 = 0x01030 + 16*0x40), and Linux
  reads exactly 16. A 64-queue bring-up therefore reports only
  the first 16 queues per-queue; queues >= 16 have no per-queue
  packet counter, and their traffic remains visible only in the
  GPRC/GPTC totals.
- Part scope: Linux reads this block for every mac type in the
  family (82599EB, X540, X550, X550EM_x, x550em_a, e610) with no
  per-part gating. The 82599 datasheet grounds the addresses;
  X540/X550 datasheet re-grounding stays open under #1266's
  remainders.

## 13l. Resume ring rebuild (issue #1271 decision: rebuild, not re-probe)

Decision: on resume, the driver REBUILDS the DMA rings in
place from the retained host buffers instead of requiring a
full re-probe after a suspend that lost DMA state.

Rationale, following Linux: Linux `ixgbe_resume`
(`ixgbe_main.c`) does `pci_enable_device_mem` →
`ixgbe_reset` → WUS clear → `ixgbe_init_interrupt_scheme`
→ `ixgbe_open` (when running), and `open` reconfigures the
rings from scratch (`ixgbe_configure_tx_ring` /
`ixgbe_configure_rx_ring`: clear the queue-enable bit,
program base / length / head / tail, then set enable).
NARF maps that shape onto what it retains: the driver owns
the ring buffers for the device's lifetime (`tx_ring` /
`rx_ring` / `tx_pool` / `rx_slots` are struct fields, never
freed on suspend), so the resume zeroes the TX ring,
re-arms every RX descriptor from its slot's current buffer
(slots rotate as frames are handed up — current contents,
not bring-up order, are the truth), resets the pump cursors,
and `pm::resume_rebuild_plan` reprograms one ring per
configured queue (never a hardcoded queue 0 — the plan takes
one DMA base per queue, which is what composes with
per-queue rings), restores SRRCTL / FCTRL / RXEN, and
unmasks the misc vector. The function sleeps in D3 and may
lose every register, so the resume first resets the MAC as
Linux does, and shares the whole program with the TX
recovery (`recover_inner`): RAR, RSS, VLAN, VMDq, DCB, Flow
Director, IPsec and MSI-X routing come back from the recorded
state, and the link task redoes the SFP+ / AUTOC / PHY setup.
The link task and the RX pump's link sampling keep off the
registers while the device sleeps.

VFs stop before the sleep and before every reset (`vmdq::vfs_down`:
no VF is clear to send, VFRE / VFTE go off, each driver gets
`PF_CONTROL_MSG`). Afterwards CTRL_EXT.PFRSTD is set and each driver
is told again (`vmdq::vfs_up`); it answers with RESET, which programs
its pool and address from the VF table. A link change tells them too.
The PCI layer restores the SR-IOV capability (`pci_state`).

Deliberate differences from Linux, each documented so the
maintainer can overrule:
- NO re-probe path. Re-probe would need a platform PM
  re-enumeration hook plus controller replacement under
  live pump `Arc` clones; neither exists in-tree. The
  fail-closed `Err` from `resume()` is the re-probe
  trigger instead: the device stays quiesced, pumps keep
  refusing work, and the caller may re-probe.

Fail-closed rules (all checked before any register or ring
memory is touched): queue config must validate; ring
length must equal the allocated ring lengths; RX slot count
must equal the ring length; per-queue base counts must
match the queue counts; every queue's register block must
resolve. Any violation returns `Err` with the device still
quiesced.

## 13m. 82599 (X520) / X540 link bring-up

`ixgbe/link.rs`, `ixgbe/sfp.rs`, `ixgbe/phy.rs`, ported from Linux
v7.3-rc4. Every function takes a `RegBank` and a `link::Delay`, so
the same code runs at probe (busy delays, `link::run_sync`), in the
link task (sleeping delays), and against the emulated MAC in
`ixgbe/link_tests.rs`.

MAC family comes from the device ID (`link::mac_kind`): every
Linux `board_82599` ID is `Mac82599`, X540T/X540T1 are `X540`,
everything else is `Other` and keeps the pre-existing generic reset
with no link task. `dcb::rx_pb_size_kb`,
`dcb::per_tc_pfc_supported` and `wol::is_x540_or_newer` map by
family; `wol::wol_supported` is Linux's per-subsystem-ID 82599 rule
(§12).

Bring-up / recovery / resume, in order:

1. **Reset** (`link::reset_mac_with`; `reset_mac` without config
   space). 82599: `ixgbe_stop_adapter_generic` (RXEN off,
   interrupts masked, every queue flushed with
   TXDCTL/RXDCTL.SWFLSH), PCIe primary disable (CTRL.GIO_DIS, wait
   for STATUS.GIO to drain). If it does not drain, the PCIe
   Device Status TRANSACTION_PENDING bit (config 0xAA) is polled
   for the completion timeout Device Control 2 (0xC8) selects,
   +10% (`link::pcie_timeout_poll`); still pending refuses the
   reset (`LinkError::PciePending`: probe fails as in Linux,
   `recover` reports it as it does a reset timeout; an all-ones
   read counts as removed). Otherwise a double reset
   follows, preceded by `ixgbe_clear_tx_pending` (HLREG0.LPBK,
   transaction drain, GCR_EXT.BUFFERS_CLEAR, both restored). On
   the QSFP+ part ESDP is set up for bus arbitration (SDP0 output,
   SDP1 input, both GPIO). On the T3 LOM the TN1010 is reset
   (PHY_XS CTRL1.RESET, 30 × 100 ms for self-clear; skipped when
   the PHY reports overtemp, except at probe, and under
   MMNGC.MNG_VETO). Then CTRL.LNK_RST, or CTRL.RST when link is
   up, and 50 ms. The first reset saves AUTOC/AUTOC2
   (`MacInfo::orig_autoc`); later resets restore them through
   `prot_autoc_write`, keeping the current link mode for
   multispeed fiber under manageability or a port that wakes on
   LAN. AUTOC2 link-disable bits are cleared. X540: the same stop,
   then CTRL.RST under the PHY semaphore, 100 ms, and RXPBSIZE(0)
   = 384 KiB (no PHY reset, as Linux).
2. **Probe facts** (`link::probe_info`): LESM firmware (NVM FW
   pointer chain), laser ownership (SFP+ — not QSFP+ — and not
   `ixgbe_mng_enabled`), the crosstalk filter (SFP+ and QSFP+), the
   any-module policy (DEVICE_CAPS word 0x2C bits 7 and 0), and the
   thermal sensor (T3 LOM; X540 with FWSM.TS_ENABLED).
3. **Datapath** (`link::init_datapath`, before any queue enable):
   DMATXCTL.TE, RDRXCTL (RSCFRSTSIZE cleared; RSCACKC, FCOE_WRFIX,
   CRCSTRIP set), RSCDBU.RSCACKDIS, HLREG0.JUMBOEN (MAXFRS holds
   the frame limit).
4. **Queues**: each RX queue's tail is written only after
   RXDCTL.ENABLE reads back (`link::enable_rx_queue`), at bring-up
   and in `pm::resume_rebuild_plan`.
5. **RX enable** (`link::enable_rx_dma`): on 82599 RXCTRL.RXEN is
   set between SECRXCTRL.RX_DIS (wait for SECRXSTAT.RDY) and its
   clear (`ixgbe_enable_rx_dma_82599` erratum workaround).

Link task (`ixgbe_link_task`, 82599/X540 only; replaces queue 0's
RX-pump link observer for these MACs). A pass runs when the link
vector fires (§7) or 250 ms after the last, whichever comes first.
Each pass acknowledges the link causes (EICS read, write-1 to EICR
for LSC/TS/SDP0-2/ECC only; mailbox, Flow Director and queue bits
stay latched for their owners), acts on them (`link::irq_step`),
runs `link::service_step` and `link::check_link`, ends a pending
link update, programs flow control at link-up, re-enables the
causes, and publishes carrier on change:

- **Interrupt causes** (`ixgbe_msix_other`): LSC masks LSC until
  link is up or 4 s pass; SDP2 (SFP module) identifies the module
  now; SDP1 (82599 SFP signal) redoes the link setup (a multispeed
  module tries 10G then 1G again; the laser is flapped only after a
  reset, as in Linux); ECC logs "Received ECC Err, initiating
  reset" and runs `recover`; T3 LOM SDP0 (or LSC with link down)
  asks the TN1010 for its temperature alarm, X540 TS is the
  on-die sensor — either logs Linux's overheat message.
- **SFP+ / QSFP+ ports** (82599 fiber): lights the laser (SFP+
  only; ESDP.SDP3 low), then while there is no configured module
  or no link, re-reads the module every 2 s. Identification reads the SFF-8472 ID page
  over bit-banged I2C on I2CCTL, one byte per transfer under the
  port's PHY semaphore, and classifies it as Linux does
  (`sfp::classify`). Accepted: any direct-attach cable, 1G and
  BX modules, Intel optics, and other optics only when DEVICE_CAPS
  allows any SFP+ or `Ixgbe::set_allow_unsupported_sfp(true)` was
  called (Linux's `allow_unsupported_sfp`). A new module gets the
  NVM's analog init sequence (`sfp::setup_sfp_modules`: NVM word
  0x2B list, written to CORECTL under MAC_CSR_SM, then a pipeline
  reset into 10G SFI), then link setup at the highest speed.
  Dual-rate optics go through multispeed autotry: 10G (rate
  select SDP5 high, laser flapped once to restart the partner,
  500 ms), then 1G (100 ms), else back to 10G. Only the SDP5 hard
  rate select exists on 82599 (Linux's soft rate select is
  X550EM-only).
- **QSFP+** (0x1558): each module byte is read with the shared bus
  requested on ESDP.SDP0 and granted on SDP1 (200 × 5 ms, else the
  read fails and the cage reads empty), released after. The
  SFF-8436 page classifies as passive DA, 10G SR/LR, or active DA
  (flagged, or pre-v3.6 non-separable 850 nm VCSEL assembly of
  non-zero length); cables from any vendor, optics as for SFP+.
  Dual-rate QSFP+ does not autoneg and gets no rate select (the
  module follows the MAC's speed); its multispeed autotry is
  otherwise the SFP+ one.
- **Other 82599 media**: `setup_mac_link_82599` with the
  AUTOC-derived capabilities. Backplane without LESM uses
  SmartSpeed (`link::setup_mac_link_smartspeed`): 3 tries at the
  full advertisement (5 × 100 ms link checks each); if KR and
  KX4/KX were advertised, KR is dropped for 6 × 100 ms; without
  link KR is restored. KR stays out of later setups while
  SmartSpeed holds.
- **Copper** (X540, 82599 T3 LOM): the clause-45 PHY is found by
  scanning MDIO addresses (`phy::identify`), powered up (X540),
  advertised 10G/1G/100M (or the `LinkState::advertised` subset),
  and autoneg restarted unless MMNGC.MNG_VETO is set.
- **Flow control** (`ixgbe/fc.rs`): the requested pause mode is
  advertised before each link setup (`fc::setup_fc`: PCS1GANA
  SYM/ASM on 82599, AUTOC SYM/ASM on backplane under the AUTOC
  lock, the copper PHY's AN register 16). At link-up, unless DCB
  PFC owns pause, `fc::on_link_change` sizes the per-TC XOFF/XON
  thresholds from the RX packet buffer and Linux's delay model
  (`fc::watermarks`), resolves the mode (`fc::fc_autoneg`, Annex
  28B: 1G fiber clause 37, backplane clause 73 with LINKS2 AN
  support, copper AN 16/19) and programs MFLCN, FCCFG,
  FCRTL/FCRTH(0..7), FCTTV and FCRTV (`fc::fc_enable`), then sets
  SRRCTL.DROP_EN under SR-IOV or with several RX queues and no TX
  pause. Defaults are Linux's: full pause, pause time 0xFFFF,
  negotiation initially disabled where it is supported.
  `Ixgbe::pause_params` / `set_pause_params` are ethtool's
  get/set (autoneg refused where the media cannot negotiate); a
  change re-advertises and restarts the link. `IxgbeMtuControl`
  serves them to ethtool (`NicControl::pause_status` /
  `set_pauseparam`: EINVAL for an autoneg the media cannot do,
  EOPNOTSUPP off 82599/X540); every other ethtool operation stays
  EOPNOTSUPP, as before ixgbe had a `NicControl`. MTU and DCB changes
  reprogram the thresholds.
- A failed setup is retried every 2 s and logged once.
- **Link check**: LINKS.UP and speed; with the crosstalk filter, an
  empty cage (ESDP.SDP2 low) is link down and a link-up is
  re-read 5 ms later.

Mutual exclusion with recovery: the task sets `link_busy` around a
step and skips while `recovering`; `recover` refuses while
`link_busy` (the watchdog retries). `recover` and `resume` set
`relink`, so the next tick redoes the module, AUTOC and PHY setup
the reset wiped.

The 82599 SW/FW semaphore is Linux's generic variant
(`link::acquire_swfw_82599`: SWSM.SMBI then SWESMBI, then GSSR);
X540 uses `hic::acquire_swfw_sync`.

Public surface added: `Ixgbe::set_allow_unsupported_sfp`,
`Ixgbe::sfp_module`, `Ixgbe::pause_params`,
`Ixgbe::set_pause_params`, `Ixgbe::subsystem_id`, the `link` /
`sfp` / `phy` / `fc` modules, `wol::wol_supported(device,
subsystem, func)` and `wol::wol_allowed(device, subsystem, func,
board)`, and the 16 device-ID constants in §2.

Status: verified against the emulated MAC in
`ixgbe/link_tests.rs` (QEMU); not yet run on X520 or X540
silicon.

## 13n. IPsec crypto offload (`ixgbe/ipsec.rs`, ledger C05h)

Ported from Linux v7.3-rc4 `ixgbe_ipsec.c` / `ixgbe_ipsec.h` (GPL-2.0;
the module is GPL-2.0-only). Built-in driver only; the loadable module
does not carry it.

- **Probe** (`Ixgbe::init_ipsec_offload`): when `SECTXSTAT` /
  `SECRXSTAT` show no `OFF_DIS`, allocate `ipsec::IpsecTables` (1024 RX
  SAs, 1024 TX SAs, 128 RX IP rows), stop the engine, scrub the device
  tables, install `ipsec::IxgbeXfrmOps` with
  `narf_net::xfrm::device::set_xfrmdev_ops`, then advertise
  `NETIF_F_HW_ESP | NETIF_F_HW_ESP_TX_CSUM` through
  `iface::set_hw_features` (`NETIF_F_GSO_ESP` is not: the stack makes no
  ESP GSO). `NicControl::set_features` accepts toggles of those bits
  only.
- **Registers**: `SECTXCTRL` 0x8800, `SECTXSTAT` 0x8804, `SECTXBUFFAF`
  0x8808, `SECTXMINIFG` 0x8810, `SECRXCTRL` 0x8D00, `SECRXSTAT` 0x8D04;
  TX table `IPSTXIDX` 0x8900 / `IPSTXSALT` 0x8904 / `IPSTXKEY(0..4)`
  0x8908; RX tables `IPSRXIDX` 0x8E00 / `IPSRXIPADDR(0..4)` 0x8E04 /
  `IPSRXSPI` 0x8E14 / `IPSRXIPIDX` 0x8E18 / `IPSRXKEY(0..4)` 0x8E1C /
  `IPSRXSALT` 0x8E2C / `IPSRXMOD` 0x8E30. A row is staged and latched
  with `index << 3 | WRITE` (RX: plus the table selector, IP=1, SPI=2,
  KEY=3, in bits 2:1). Byte orders follow Linux: key register `i` holds
  key bytes `4(3-i)..` big-endian, the salt big-endian, the SPI and IP
  words as little-endian loads of the wire bytes (IPv4 in word 3).
- **`xfrmdev_ops`** (`state_add` / `state_delete`; no ESN, packet offload
  or policy ops): ESP or AH, transport mode, crypto offload,
  `rfc4106(gcm(aes))` with a 128-bit ICV and a 160-bit (or 128-bit,
  salt 0) key; RX SAs refuse compression; TX SAs are refused while
  SR-IOV VFs are active (VEB). A destination the management controller
  filters (`MANC` / `MFVAL` / `MIPAF` / `BMCIP`) is refused. Handles are
  the RX row, or the TX row + 1024. Deletion rewrites the row with
  zeros; the last SA stops the engine. **Deviation:** a UDP-encapsulated
  SA gets `EOPNOTSUPP` (software ESP) — Linux accepts it although the
  engine only parses ESP straight after the IP header.
- **TX** (`tx_plan`): a frame whose `TxMeta::xfrm` names a TX row gets a
  context descriptor carrying the row (`fceof_saidx`), `IPSEC_TYPE_ESP |
  L4T_TCP | IPV4 (IPv4 only) | ENCRYPT_EN` and the trailer length (ICV 16
  + 2 + pad length, read 18 bytes before the end); with no checksum or
  VLAN context, MACLEN is the L2 header. The data descriptor gets
  `POPTS_IPSEC | CC`. A handle naming no TX row fails the post (Linux
  drops the frame). ESP with TSO is refused.
- **RX**: a descriptor with `SECP` and an ESP/AH packet type is matched
  by SPI, destination and protocol against the PF's RX rows (VF rows
  never match); the pump delivers the frame inside
  `xfrm::device::netif_receive_xfrm` with `CRYPTO_SUCCESS`. An ICV
  failure sets `IPSEC_AUTH_FAILED` (= `ERR_PE | ERR_OSE`), part of
  `ADV_RXD_ERR_FRAME_ERR_MASK`: the frame is dropped, as in Linux.
- **Reset**: `recover` and `resume` call `IpsecTables::restore`, which
  rewrites every PF row and drops VF rows (`ixgbe_ipsec_restore`).
  Detach removes the ops (deleting every SA while the device answers)
  before `prepare_detach`.
- **VF mailbox**: `vmdq::dispatch_vf_message_ipsec` /
  `mailbox_pump_step_ipsec` serve `IXGBE_VF_IPSEC_ADD` / `_DEL` for a
  trusted VF once `Ixgbe::set_vf_ipsec(true)` (Linux private flag
  `vf-ipsec`, default off; `EACCES` otherwise). RX only (`EOPNOTSUPP` for
  TX); word 1 of the reply is the handle or the negative errno; a VF
  RESET drops the VF's SAs. **Deviations:** Linux v7.3-rc4 never sets
  `xso.type` on the VF's state, so `ixgbe_ipsec_add_sa` refuses every VF
  request with `EINVAL` — here the request is a crypto-offload one; and
  the reply does not echo the key words back into mailbox memory.
- Tests: `drivers/net/ixgbe/ipsec` (`ixgbe/tests/ipsec_tests.rs`) run the
  engine, `xfrmdev_ops`, TX descriptors, RX write-back, restore and the
  VF mailbox against the fixture bank's model of the SA tables, and end
  with no key in the model.

## 14. Sequenced follow-ups (not silently dropped)

Per the v0.1 exclusion list, still open after this stream:

- SR-IOV / VMDq remainders (see §13b): the mailbox interrupt
  pump; SET_MULTICAST and
  the other NACKed message types; 32-VF mode; spoof-check
  enforcement; DCB+VT combinations. PCI SR-IOV config-space
  enablement landed (#2050). The #1397 address question
  is settled (datasheet dual-map; `ixgbe/regs.rs` is the shared
  authority), and the MRQE 0xB + per-pool RETA composition is
  done (#1489).
- FlowDirector remainders (see §13c): TX sampling hook for ATR
  (packet parser + sample-rate policy + queue binding) only.
  IPv6 perfect filters and persistent filter restore landed
  (Refs #1262); cloud / MACVLAN filter modes are closed as
  not-available-on-82599 (FDIRCTRL bits 23:21 Reserved in
  datasheet rev. 2.6 and rev. 3.4; Linux defines dead) — no
  action, and the driver never sets those bits.
- DCB — see §13d (Refs #1263; Linux-grounded, datasheet
  re-grounding + MTQC VT×DCB reconciliation + DCBx + CEE
  credits + disable path remain).
- FCoE (see §13e): datasheet re-grounding of the whole block;
  FSO transmit path; SAN-MAC provisioning from NVM; FC-frame xid
  parsing; live consumer wiring; silicon verification.
- EEE: model + capability gate + FW-PHY decode + ACI cap
  computation + X550 MAC register grounding + FW-PHY
  activity / ACI transports + live link re-application +
  X550EM_A / E610 device support landed (§13f).
  Remainders: FORCE_TLPI bit position (no bit defined
  in the X550 datasheet), X550EM_X EEER block presence,
  the generic 82599 SWFW acquire variant, and the
  census-only non-EEE-capable DIDs (§13f).
- X540 / X550EM_x WoL grounding + X550 LOM opt-in — landed as
  the Linux-cap-rule model (§13g); remainders are datasheet
  re-grounding, the EEPROM word-0x2c reader, and E610/X550EM_A
  DIDs.
- Per-queue statistics counters (QPRC/QPTC) — landed (§13i);
  QPRDC (per-queue drops) and QBRC/QBTC (per-queue bytes) remain
  as follow-ups.
- IPv6 TSO (the TSO context constructor is v4-only; the parser
  rejects non-IPv4 frames — a v6 constructor + parser leg is a
  separate change).
- Multi-descriptor TSO scatter for frames above 16384 bytes, and
  `tx()` copy-buffer growth for larger `tx()` TSO (the advertised
  bound is the `tx()` one until then).
- X540/X550 descriptor-format re-grounding against their own
  datasheets (this lane's descriptor grounding is 82599 rev.
  2.0 + Linux, which programs the same format across parts).

Per project rule, smokes live in `drivers/net/src/ixgbe/tests.rs`
and register via `kernel_test_in!("drivers/net/ixgbe", …)`.
Coverage:

- PCI match table includes the documented IDs; every 82599/X540
  ID is matched with its own name and MAC family
  (`smoke_ixgbe_link_mac_family_table`).
- §13m against an emulated MAC (`ixgbe/link_tests.rs`): SFP+
  classification and support policy, I2C identification of real
  module ID pages (bit-level slave), NVM init sequences under
  MAC_CSR_SM, the 82599 / X540 reset sequences and AUTOC
  save/restore, datapath enables and RX enable/tail order, the
  SW/FW semaphore, AUTOC link-mode switching, the crosstalk
  filter, multispeed fallback, module insert/remove/reject
  through the link service, and X540 PHY discovery, power-up,
  advertisement and retry.
- `eeprom_decode` round-trips a synthetic EEPROM word.
- `AdvTxDesc::ctrl_word` packs `EOP|RS|DEXT|DTYP=3|len`.
- `RxDesc` size + alignment.
- (live) `bring_up` against an attached 82599 — `Skip` if absent.
