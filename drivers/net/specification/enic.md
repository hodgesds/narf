# enic (Cisco VIC) driver specification

Ethernet vNIC driver for the Cisco VIC (`1137:0043`, Linux
`PCI_DEVICE_ID_CISCO_VIC_ENET`, the sole `enic_id_table` entry),
built from Linux `drivers/net/ethernet/cisco/enic/`. No Cisco VIC
is in the recorded fleet; everything here is fixture-validated
only and no silicon claim is made. Issue #3948 tracks the
programme; this document is slice 1 (grounded wire formats).

## Device model

A VIC function is a *virtual* NIC: firmware (the adapter's
management CPU) owns the physical port and presents the host with

- a **resource table** in BAR0 describing queue/control regions,
- a **devcmd** firmware command channel (devcmd1 register window,
  or the newer devcmd2 ring), and
- **WQ/RQ/CQ descriptor rings** in host DMA memory, with
  per-queue control registers in the resource regions.

There is no register-level MAC to program directly; link state,
MAC address, packet filter and queue enablement all go through
devcmd. That is why enic was deferred as a server part (#798) and
why bring-up is a firmware-negotiation sequence, not a reset +
descriptor-ring fill.

## Resource discovery (Linux `vnic_resource.h`, `vnic_dev.c`)

BAR0 starts with `struct vnic_resource_header`
(`magic = VNIC_RES_MAGIC 0x766e6963` `'vnic'`, `version = 0`), or
the management variant `struct mgmt_barmap_hdr`
(`MGMTVNIC_MAGIC 0x544d474d` `'MGMT'`, 28 bytes). Linux refuses
(`-EINVAL`) if neither magic/version pair matches, or if BAR0 is
shorter than `VNIC_MAX_RES_HDR_SIZE`
(`sizeof(header) + sizeof(vnic_resource) * RES_TYPE_MAX`).

Following the header is a list of `struct vnic_resource`
(12 bytes: `type`, `bar`, `pad[2]`, `bar_offset`, `count`)
terminated by `RES_TYPE_EOL` (0). Types that matter here
(`enum vnic_res_type`): WQ=1, RQ=2, CQ=3, NIC_CFG=5,
INTR_CTRL=10, INTR_TABLE=11, INTR_PBA=12, INTR_PBA_LEGACY=13,
DEVCMD=16, DEVCMD2=24, SRIOV_INTR=45, ADMIN_WQ/RQ/CQ=49/50/51.

Discovery semantics transcribed in `wire::walk_resources`:

- Stride-indexed types (WQ, RQ, CQ, INTR_CTRL, admin queues)
  occupy `count * VNIC_RES_STRIDE` (128) bytes; instance *i* is at
  `bar_offset + i * 128`.
- DEVCMD / DEVCMD2 / INTR_PBA_LEGACY / SRIOV_INTR occupy `count`
  bytes.
- Reserved and unrecorded types are skipped; later entries
  overwrite earlier ones of the same type.
- A resource extending past its BAR length is `-EINVAL` in Linux;
  `wire::Resource::fits_in_bar` is that check (overflow refuses
  instead of wrapping).

NARF deviation, deliberate: Linux walks MMIO until EOL with no
bound. `walk_resources` parses a bounded byte window and refuses
an unterminated table, so a corrupt/missing EOL cannot walk the
BAR. The MMIO slice must supply a window of at least
`VNIC_MAX_RES_HDR_SIZE` bytes.

## devcmd1 (Linux `vnic_devcmd.h`, `_vnic_dev_cmd`)

`struct vnic_devcmd` is a 128-byte region: `status` (RO, +0),
`cmd` (RW, +4), `args[15]` (RW little-endian `u64`, +8; Linux
`writeq`/`readq` split each into two 32-bit accesses).

Command word (`_CMDCF`): `nr` bits 0..14, vtype bits 14..24
(ENET=1, FC=2, SCSI=4, ALL=7), flags bits 24..30
(NOWAIT=1), direction bits 30..32 (NONE=0, WRITE=1, READ=2,
RW=3). `wire::DevCmd` encodes/decodes this and names the
bring-up subset: CAPABILITY (36), MCPU_FW_INFO (1),
GET_MAC_ADDR (9), OPEN (23, NOWAIT) + OPEN_STATUS (24),
INIT (35, NOWAIT) + INIT_STATUS (31), ENABLE (28, NOWAIT),
DISABLE (29), DEINIT (34, NOWAIT), CLOSE (25),
PACKET_FILTER (7, NOWAIT), NOTIFY (21), SOFT_RESET (19, NOWAIT)
+ SOFT_RESET_STATUS (20).

Execution protocol (Linux `_vnic_dev_cmd`, transcribed in
`wire::poll_devcmd_status`):

1. Read `status`; `0xffffffff` ⇒ PCIe target gone (`-ENODEV`).
   `STAT_BUSY` (bit 0) already set ⇒ `-EBUSY`, do not post.
2. If direction has WRITE, write all 15 args, write-barrier,
   then write `cmd`. NOWAIT commands return immediately;
   completion is polled via the matching `*_STATUS` command.
3. Otherwise poll `status` (Linux: 100 µs steps, caller-supplied
   wait, typically 1000) until `STAT_BUSY` clears.
   `STAT_ERROR` (bit 1) ⇒ error code in `args[0]`
   (`enum vnic_devcmd_error`: 0 success, 1 EINVAL, 2 EFAULT,
   3 EPERM, 4 EBUSY, 5 ECMDUNKNOWN, 6 EBADSTATE, 7 ENOMEM,
   8 ETIMEDOUT, 9 ELINKDOWN, 10 EMAXRES, 11 ENOTSUPPORTED,
   12 EINPROGRESS; Linux returns `-err`).
4. If direction has READ, read-barrier and read args back.

Argument conventions used by bring-up: MAC addresses pack into
`a0` low 6 bytes little-endian (`wire::pack_mac`/`unpack_mac`);
`CMD_INIT` takes `CMD_INITF_DEFAULT_MAC` (0x1) in `a0`;
`CMD_PACKET_FILTER` takes `CMD_PFILTER_*` bits (DIRECTED 0x01,
MULTICAST 0x02, BROADCAST 0x04, PROMISCUOUS 0x08,
ALL_MULTICAST 0x10); `CMD_NOTIFY` takes the DMA address of the
40-byte `vnic_devcmd_notify` in `a0` (0 unsets) with size/intr
packed in `a1`. Notify fields (link_state, port_speed, mtu,
status `VNIC_STF_*`, …) are parsed by `wire::Notify`; its `csum`
verification is left to the bring-up slice.

devcmd2 (`RES_TYPE_DEVCMD2`, ring of 128-byte descriptors,
`CMD_INITIALIZE_DEVCMD2` nr 57) is preferred by Linux
(`vnic_devcmd_init` tries devcmd2, falls back to devcmd1 with a
warning). Slice 1 records its presence in admission but does not
encode it; the bring-up slice decides devcmd1-first vs
devcmd2-first. SR-IOV V2 VFs may require devcmd2 — unresolved
without hardware/firmware documentation in-tree.

## Descriptor rings (Linux `vnic_dev.h`, `enic_res.h`, `*_desc.h`)

Ring geometry (`vnic_dev_desc_ring_size`): count 0 means
`VNIC_DESC_MAX_COUNT` (4096); count aligns up to groups of
`VNIC_DESC_COUNT_ALIGN` (32); descriptor size aligns up to
`VNIC_DESC_SIZE_ALIGN` (16); ring base aligns to
`VNIC_DESC_BASE_ALIGN` (512), so allocation is
`size + 512`. Queue descriptor counts are bounded by
`ENIC_MIN_WQ_DESCS`/`ENIC_MIN_RQ_DESCS` (64) and
`ENIC_MAX_WQ_DESCS`/`ENIC_MAX_RQ_DESCS` (16384).
`wire::ring_geometry` is this math with overflow refusal.

All Ethernet descriptors are 16 bytes, little-endian:

- **WQ** (`wq_enet_desc_enc`): `address` u64; `length` 14 bits;
  `mss_loopback` = MSS 14 bits at shift 2, loopback at shift 1;
  `header_length_flags` = header length 10 bits, offload mode
  2 bits at shift 10 (CSUM=0, RESERVED=1, CSUM_L4=2, TSO=3),
  EOP shift 12, CQ-entry shift 13, FCoE-encap shift 14,
  VLAN-tag-insert shift 15; `vlan_tag` u16.
  `wire::encode_wq_desc`. Frames longer than the 14-bit length
  mask must be split across descriptors (Linux
  `WQ_ENET_MAX_DESC_LEN`).
- **RQ** (`rq_enet_desc_enc`): `address` u64; `length_type` =
  length 14 bits, type 2 bits at shift 14 (ONLY_SOP=0,
  NOT_SOP=1); 6 reserved zero bytes. `wire::encode_rq_desc`.
- **CQ** (`cq_desc.h`, `cq_enet_desc.h`): `completed_index`
  12 bits (+ RQ flags SOP/EOP/FCoE/ingress-port at bits 15/14/
  13/12), `q_number` 10 bits, type-specific middle, `type_color`
  last byte (type low 4 bits: WQ_ENET=0, DESC_COPY=1, WQ_EXCH=2,
  RQ_ENET=3, RQ_FCP=4; color bit 7 flips per ring wrap — an
  entry is fresh iff its color matches the expected color).
  RQ completions add RSS hash, `bytes_written` 14 bits
  (+ TRUNCATED bit 14, VLAN_STRIPPED bit 15), VLAN TCI,
  checksum and a flags byte. `wire::decode_cq_desc` /
  `wire::decode_rq_cq_desc`. 32/64-byte RQ CQ entries
  (`CMD_CQ_ENTRY_SIZE_SET`) are not decoded in slice 1; the
  default 16-byte entry is the bring-up target.

Queue control registers (fetch/posted indices, enable bits in
each 128-byte resource slot; Linux `vnic_wq.h`/`vnic_rq.h`/
`vnic_cq.h`/`vnic_intr.h`) are **not** transcribed yet — that is
the next slice, together with the OPEN → INIT → NOTIFY →
GET_MAC_ADDR → queue alloc/enable → ENABLE → PACKET_FILTER
sequence and its unwind (DISABLE → DEINIT → CLOSE), over the
shared `drivers/net/module_platform.rs` BAR/DMA/netif KABI so
both builds share one engine (mlx4 shape).

## Admission and honesty rules

- Probe still refuses (`NotForThisDriver` built-in, `-ENOSYS`
  module) until the bring-up slice can complete the full
  sequence; a half-bound vNIC that firmware believes is open is
  worse than an explicit refusal. `wire::ResTable::admits_datapath`
  is the admission predicate that slice will gate on (≥1 WQ/RQ/CQ
  plus a devcmd region), not a bind decision by itself.
- No allocation at registration/probe-refusal time; ring and
  notify DMA allocate only on a real bind attempt, and are
  retained (not freed) on failure until a reset/drain proof
  exists, per the mlx4 DMA-retention rule.
- Firmware negotiation failure (ECMDUNKNOWN, EBADSTATE, timeout,
  device-gone) refuses probe; the device is never presented as
  bound.
- No `"m"` config row until a real datapath binds in both builds
  (#3944 lane-2 rule).

## Open questions / calls owed

1. Hardware: no Cisco VIC in the fleet — acquire a card (which
   generation? VIC 1200/1300/1400 differ in devcmd2/admin-channel
   expectations) or stay fixture-only like other server-NIC work.
2. devcmd1-first (simpler, older firmware) vs devcmd2-first
   (Linux preference, required by some SR-IOV V2 VFs).
3. Interrupt model for the polled first slice: INTR_CTRL masking
   must still be programmed so the device does not raise INTx
   nobody services.
