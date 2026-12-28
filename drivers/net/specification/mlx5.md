# mlx5 — Specification

> Status: **v1.1** (Stage 17: Ethernet datapath — RX/TX pumps + iface publication, fixture-validated; silicon RX steering is a remainder, see §8).
>
> The built-in driver (`src/mlx5.rs`, `src/mlx5/`) is a clean-room
> driver for Mellanox / NVIDIA ConnectX-4 / 5 / 6 / 7 family
> Ethernet + InfiniBand HCAs, written from the public *Mellanox
> Programmer's Reference Manual* (PRM).
>
> The loadable module engine (`src/engine.rs`, `src/engine/ifc.rs`,
> `src/module_probe.rs`, §10) is **not** clean-room: it is a Rust
> reimplementation that follows the GPL-2.0 Linux `mlx5_core` /
> `mlx5e` driver and its interface headers. The Linux files and
> functions it follows are listed in §10.8; no C was copied. The
> crate is GPL-2.0-or-later and the Linux credits are in
> `LICENSES.md`.
>
> The built-in kTLS offload (`src/mlx5/ktls.rs`, §11) is likewise not
> clean-room: it follows Linux `en_accel/ktls*.c`, `lib/crypto.c` and the
> `mlx5_ifc.h` layouts (GPL-2.0 OR Linux-OpenIB; the file takes the
> GPL-2.0 option and carries the upstream notices). So do the shared DEK
> commands (`src/mlx5/dek.rs`) and the IPsec offload
> (`src/mlx5/ipsec.rs`, §12), which follows `en_accel/ipsec*.c` and
> `lib/aso.c`.

## 1. Purpose & scope

**Owns:** Bring-up of ConnectX-class HCAs through the documented
init-segment register set + 64-byte command-mailbox interface,
followed by EQ/CQ/QP/WQ allocation via firmware commands.

**Does NOT own (Stage 1):** RDMA verbs, fast-path WQE
construction, RoCE / steering tables, SR-IOV management.

## 2. Why mlx5 is clean-room friendly

Unlike GPUs (per-family register-offset sprawl), an mlx5 HCA
exposes a tiny, *uniform* surface:

- **BAR0 init segment** — ~32 documented dwords (fw_rev,
  cmdif_rev, cmd_dbell, initializing-bit, health buffer). Same
  layout across every ConnectX-4..7 SKU.
- **64-byte command mailbox** at `cmdq_addr` — input/output
  blocks both 64 bytes, opcode + opmod fields, all opcodes
  enumerated in the PRM.
- **BAR2 doorbell** — 4-KiB UAR (User Access Region) pages,
  uniform across the family.
- **WQE / CQE descriptors** in host RAM — formats fully
  documented per packet type (Send / Recv / RoCE-v2 / etc.).

There is no equivalent to amdgpu's "DCN block base shifts per
SKU" — one offset table covers the whole family.

## 3. Stage 1 scope

This stage lands the *passive* pieces:

- PCI match table covering ConnectX-4 (`0x1011`),
  ConnectX-4 Lx (`0x1013`), ConnectX-4 Lx VF (`0x1015`),
  ConnectX-5 (`0x1017`), ConnectX-5 Ex (`0x1019`),
  ConnectX-6 (`0x101B`), and ConnectX-6 Dx (`0x101D`),
  vendor `0x15B3` (Mellanox / NVIDIA).
- `InitSegment` decoder over a 4 KiB BAR0 buffer, surfacing:
  - `fw_rev_major` / `fw_rev_minor` / `fw_rev_subminor`
  - `cmd_interface_rev`
  - `cmdq_log_size` / `cmdq_addr` (host phys for the cmd
    mailbox)
  - `initializing` bit (set by FW while it is starting up;
    driver waits for it to clear).
  - 64-byte `health_buffer` raw block (parsed deeper in a
    later stage).
- `Mlx5Hca` struct with a `bring_up()` placeholder that:
  - claims BAR0,
  - decodes the init segment,
  - polls the initializing bit with a documented timeout,
  - records the bound driver against `narf-drivers`.
- All register fields decoded as **big-endian**, per PRM §1.4
  (the HCA register space is BE; driver byte-swaps on read).

What this stage does NOT do:

- Issue any firmware command (Stage 2).
- Allocate EQ/CQ/QP (Stage 3+).
- Bring up a queue or send/receive a packet.

## 4. Init-segment layout (BAR0)

The PRM defines the init segment at offset 0 of BAR0. Stage-1
fields:

| BAR0 off | name                | width | notes                |
|----------|---------------------|-------|----------------------|
| 0x0000   | `fw_rev_major`      | u16   | BE                   |
| 0x0002   | `fw_rev_minor`      | u16   | BE                   |
| 0x0004   | `fw_rev_subminor`   | u16   | BE                   |
| 0x0006   | `cmd_interface_rev` | u16   | BE                   |
| 0x0010   | `cmdq_addr_high`    | u32   | BE                   |
| 0x0014   | `cmdq_addr_low_sz`  | u32   | low 4 bits = log2 sz |
| 0x0018   | `cmd_dbell_vector`  | u32   | BE; one bit per slot |
| 0x001C   | `health_buffer[64]` | bytes | raw, parsed later    |
| 0x0FFC   | `initializing`      | u32   | bit 31 = initializing |

The "initializing" register at offset `0x0FFC` is the documented
gate: the driver MUST poll it and only proceed once bit 31
clears. The PRM specifies a 2-second worst-case wait before the
driver should declare the HCA dead.

## 5. Public API (Stage 1)

```rust
pub struct InitSegment { /* decoded fields above */ }
pub fn decode_init_segment(raw: &[u8; 0x1000]) -> InitSegment;
pub fn is_initializing(raw: &[u8; 0x1000]) -> bool;

pub struct Mlx5Hca { /* mmio + decoded segment */ }
impl Mlx5Hca {
    pub unsafe fn bring_up(dev: &BusDevice, cap: &Cap<…, Write>)
        -> Result<Self, Mlx5Error>;
    pub fn fw_rev(&self) -> (u16, u16, u16);
    pub fn cmd_interface_rev(&self) -> u16;
}
```

## 6. Smokes

Per the user's "co-locate driver smokes with the driver" rule,
all mlx5 smokes live in `drivers/net/src/mlx5/tests.rs` rather
than the shared `drivers/net/src/tests.rs`. They:

- assert the PCI match table is registered for the seven
  ConnectX-4..6 IDs,
- decode a synthetic 4 KiB init-segment buffer round-trip,
- verify `is_initializing` correctly reads bit 31 of the
  `0x0FFC` dword.

Live-silicon `bring_up` tests will land alongside these once we
have a server target with a ConnectX HCA in CI.

## 7. Future stages

- **Stage 2** — issue NOP / QUERY_HCA_CAP commands through the
  64-byte mailbox, verify `cmd_dbell_vector` polling.
- **Stage 3** — allocate UAR + EQ + CQ; subscribe to async
  events.
- **Stage 4** — allocate QP/SQ/RQ + send a single Ethernet
  frame.
- **Stage 5** — RSS steering table + multi-queue.
- **Stage 6+** — RoCE-v2, RDMA verbs surface.

## 8. Changelog

- **v0.1** (Stage 1): PCI match + init-segment decoder +
  initializing-bit poll + smokes co-located in driver dir.
- **v1.1** (Stage 17): Ethernet datapath + iface publication
  (issue #800, mlx5 slice). `setup_datapath` (called from
  `bring_up`, before the pumps spawn) builds UAR + PD, an EQ +
  a CQ bound to it, a Raw-Ethernet QP driven RST → INIT → RTR →
  RTS via the Stage-9 zero-input `MODIFY_QP` form, a TIS + a
  direct TIR (inline RQN = the QP; no RQT — single-queue, no
  RSS), one mkey per buffer pool, and posts one recv WQE per RQ
  slot. Ring sizing is pinned by the Stage-11 constraint that
  `post_send` / `post_recv` / `poll_cq` index `pages[0]` by byte
  offset: SQ log 4 (16), RQ log 5 (32), CQ/EQ log 6 (64) — SQ+RQ
  = 3 KiB in one page, max 48 simultaneous completions under
  the 64-entry CQ. `transmit` copies into a TX staging slot
  (8 × 2048 B pool, one mkey) and posts a `Send` WQE with
  `AlwaysCqe`; the wqe→slot map (`TxSlotPool`) is recorded
  under the datapath lock so a TX CQE can only reap a recorded
  slot. `drain_datapath` (shared by the async RX pump and the
  synchronous `mlx5_rx_pump_step`) classifies each CQE
  (`classify_cqe`): TX completions free their slot, RX
  completions mirror a pristine copy to the frame ring then
  deliver the pool bytes to the kernel stack and repost the
  slot; error completions still retire their WQE. Pumps poll
  the CQ every 1 ms (no MSI-X vector bound yet). Probe
  publishes a dynamic `eth%d` iface via
  `publish_netdev_with_context` with the `CONTROLLERS` index as
  the cookie send path (`mlx5_send_frame`), after a
  best-effort vport-context refresh for the MAC, plus driver
  info + software GRO + the sync RX drain. Four new smokes,
  including a TX→RX loopback fixture driving the production
  WQE/CQE/ring helpers in pump order. Remainders, all
  unprovable without a ConnectX in CI: RX steering on silicon
  also needs a flow-table root + rule (Stage 14 has no builder
  for either — TIR/TIS/RQT only); `post_recv` advances the
  software RQ tail without writing an RQ doorbell record (no
  in-tree layout for it yet); the QP transitions use the
  zero-input `MODIFY_QP` form. No live-silicon validation.
- **v1.0** (Stage 16): destroy / dealloc paths. Five new
  opcodes — `DestroyEq` (0x302), `DestroyCq` (0x401),
  `DeallocPd` (0x801), `DeallocUar` (0x803). (`DestroyQp`
  / `DestroyMkey` / `DestroyTir` / `DestroyTis` / `DestroyRqt`
  / `DestroyFlowTable` were already in the catalog.)
  `Mlx5Hca::destroy_qp` / `destroy_cq` / `destroy_eq` /
  `dealloc_pd` / `dealloc_uar` post the matching inline command
  and remove the resource from its driver-side registry.
  `teardown_all()` drains every QP/CQ/EQ/PD/UAR in dependency
  order — used by driver-shutdown + re-bring-up paths. One
  smoke pinning all destroy/dealloc opcodes to wire values.
  This closes out the clean-room driver's bring-up + steady-
  state + tear-down lifecycle.
- **v0.15** (Stage 15): async events. `mlx5/eqe.rs` lays out
  the 64-byte EQE — event_type at byte 0x01, event_sub_type
  at 0x03, owner bit (bit 0 of byte 0x3F). Typed `EventType`
  catalog (CompletionEvent / PathMigrated / CommErrorReceived
  / SendQueueDrained / SrqLastWqeReached / PortStateChange /
  CommandInterfaceCompletion / PageRequest / SrqLimitReached /
  NicVportChange / Unknown(raw)) per PRM §16.4.5.
  `pop_event(eq_bytes, capacity, consumer)` mirrors
  `pop_completion`. `Mlx5Hca::poll_eq(eq_number)` reads from the
  EQ DMA backing at the cursor, advances on success.
  `arm_eq(uar_page, eq_number, consumer)` writes the EQ doorbell
  at UAR offset 0x40 to ack consumed events. `LiveEq` gains a
  `consumer` cursor. Three smokes: EQE decode round-trip,
  EventType catalog, pop_event ring walk.
- **v0.14** (Stage 14): flow-steering primitives — Transport
  Interface Receive (TIR), Transport Interface Send (TIS),
  Receive Queue Table (RQT). Nine new opcodes spanning the
  CREATE/DESTROY pairs plus `SetFlowTableRoot`.
  `mlx5/steering.rs` lays out:
  - 256-byte TIR context with disp_type byte (TIR_DISP_DIRECT
    /TIR_DISP_INDIRECT_RQT) at 0x04, inline_rqn (BE u32 at
    0x1C), transport_domain (BE u32 at 0x24);
  - 256-byte TIS context with priority byte at 0x00 +
    transport_domain at 0x24;
  - RQT context with max_size + actual_size at 0x10 / 0x14
    followed by an N-entry 4-byte BE rqn list at 0x20.
  `Mlx5Hca::create_tir`, `create_tis`, `create_rqt` post via
  Stage-7 input-mailbox transport and return the FW-assigned
  IDs. Validation: RqtError::TooLarge for > 128 RQs in an RQT.
  Four smokes: opcode pins, TIR layout (direct + indirect
  paths), TIS layout, RQT layout + validation.
- **v0.13** (Stage 13): memory-region registration. Two new
  opcodes `CreateMkey` (0x200) + `DestroyMkey` (0x202).
  `mlx5/mkey.rs` lays out the 64-byte mkey context — access
  flags (high nibble of byte 0x00, MKC_ACCESS_LOCAL_WRITE/
  LOCAL_READ/REMOTE_READ/REMOTE_WRITE), pd (BE u32 at 0x04 low
  24 bits), start_addr (BE u64 at 0x18), length (BE u64 at 0x20),
  log_page_size (BE u32 at 0x2C) — followed by an N-entry
  8-byte BE phys-addr list at offset 0x40.
  `Mlx5Hca::create_mkey(params, &pages)` posts CREATE_MKEY and
  returns the L_KEY (mkey_index << 8); WQE pointer-data segments
  carry this directly. `destroy_mkey(l_key)` releases. New error:
  `MkeyBuild`. Four smokes: full layout round-trip, validation
  (BadPd / NoPages), L_KEY packing math, opcode pins.
- **v0.12** (Stage 12): per-vport NIC context (MAC + MTU). Two
  new opcodes `QueryNicVportContext` (0x754) +
  `ModifyNicVportContext` (0x755). `mlx5/vport.rs` decodes the
  256-byte vport context — MTU as BE u32 at byte 0x24,
  permanent_mac (6 B at 0xF4) + current_mac (6 B at 0xFA).
  `Mlx5Hca::query_nic_vport_context()` + `set_mtu(mtu)` live
  wrappers. `refresh_nic_state()` caches MAC + MTU on the
  driver. `impl HwNic for Mlx5Hca` plugs the driver into the
  shared `narf-drivers-net` registry alongside e1000 / r8169 /
  qcnfa765. New error: `VportDecode`. Four smokes.
- **v0.11** (Stage 11): high-level `post_send` / `post_recv` /
  `poll_cq`. `mlx5/ring.rs` factors the SQ/RQ/CQ ring layout
  into pure-data helpers: `WQE_STRIDE` = 64 (16-byte ctrl + up
  to 3 16-byte data segments — `MAX_DATA_SEGS_PER_WQE` = 3),
  `CQE_STRIDE` = 64, `sq_offset_of` / `rq_offset_of` /
  `cq_offset_of` index calculators, `sq_size_bytes` /
  `rq_size_bytes` for QP-buffer region sizing (SQ first, RQ
  follows). `IoVec { va, l_key, len }` scatter/gather descriptor.
  `build_send_wqe(qp, idx, opcode, cqe_req, &iovecs)` produces
  a complete 64-byte send WQE with control segment + data
  segments; `build_recv_wqe(&iovecs)` produces the 64-byte recv
  WQE (segment-count u16 BE at offset 0 + data segments).
  `pop_completion(cq_bytes, capacity, consumer)` walks the CQ
  ring at the consumer cursor and returns the first SW-owned
  CQE + advanced consumer. `QpParams::uar_page` records the
  UAR bound to the QP for SQ doorbells.
  Live transport on `Mlx5Hca`: `post_send(qp_num, opcode,
  cqe_req, &iovecs)` builds the WQE, copies it into the SQ
  slot at `sq_tail`, advances the tail, and rings the SQ
  doorbell via the QP's `uar_page`. `post_recv(qp_num,
  &iovecs)` does the same against the RQ region. `poll_cq(
  cq_num)` reads the CQE at the CQ's consumer cursor, returns
  `None` if HW still owns it, otherwise decodes + advances the
  cursor. New errors: `RingBuild(RingError)`, `UnknownQp`,
  `UnknownCq`. `LiveQp` gains `sq_tail` / `rq_tail`; `LiveCq`
  gains `consumer`.
  Five new smokes: ring-offset arithmetic + wraparound, send-WQE
  layout for a 2-iovec list (ds = 1 + 2, qp_num + wqe_idx in
  control, both data segments round-trip), recv-WQE layout
  (segment-count BE at 0x00 + data seg at 0x10), validation
  rejection paths (NoSegments / TooManySegments for both
  send + recv), pop_completion walks a synthetic 8-CQE ring
  (slot 0 SW-owned → returned + cursor advances; slot 1
  HW-owned → None).
- **v0.10** (Stage 10): WQE / CQE wire format work + SQ
  doorbell. `mlx5/wqe.rs` lays out the 16-byte send-WQE control
  segment (`build_ctrl_segment(opcode, qp_num, wqe_idx, ds,
  cqe_req, signature)` — opcode at bits[7:0] of dword 0, wqe_idx
  at bits[23:8] of dword 0, qp_num at bits[31:8] of dword 1, ds
  count at bits[7:0] of dword 1, signature at bits[31:24] of
  dword 2) plus the 16-byte pointer-data segment (`build_data_seg_ptr(
  byte_count, l_key, va)` — four BE u32 dwords). `SendOpcode`
  enum surfaces NOP / SND_INV / RDMA_WRITE / SEND / SEND_IMM /
  RDMA_READ / ATOMIC_CS / ATOMIC_FA at their PRM-pinned values.
  `mlx5/cqe.rs` lays out the 64-byte CQE — `byte_count` (BE u32
  at 0x14), `status` (byte 0x37), `wqe_counter` (BE u16 at 0x38),
  `qp_op_own` (BE u32 at 0x3C: bits[31:8] qp_num, bits[7:4]
  opcode, bit[0] owner). `decode_cqe` returns a typed `CqeView`;
  `is_hw_owned` polls bit 0 of byte 0x3F. `CqeOpcode` enum
  (Requester / ResponderRdmaWrite / ResponderSend / Resize /
  NoOp / Error) + `CqeStatus` catalog (Success / LocalLengthError
  / LocalQpOpError / LocalProtectionError / WrFlushedError /
  MwBindError / BadResponseError / LocalAccessError /
  RemoteInvalidRequest / RemoteAccessError / RemoteOpError /
  Unknown(raw)). `simulate_completion` test-harness helper.
  `Mlx5Hca::ring_sq_doorbell(uar_page, qp_num, wqe_idx)` writes
  to UAR offset 0x800 — the documented SQ-doorbell offset within
  a UAR page; doorbell value packs qp_num in high 24 bits and
  the wqe_idx low byte. Live `post_send` / `post_recv` /
  `poll_cq` higher-level wrappers will land in Stage 11 once the
  SQ/RQ-region offsets within the QP buffer are finalised.
  Six new smokes: control-segment round-trip, data-segment
  round-trip, send-opcode discriminants pinned, CQE
  decode round-trip via simulate_completion, ownership-bit
  toggle isolated to bit 0 of byte 0x3F, CqeStatus catalog
  including unmapped → Unknown.
- **v0.9** (Stage 9): six new opcodes for the QP family —
  `CreateQp` (0x500), `DestroyQp` (0x501), `Rst2InitQp`
  (0x502), `Init2RtrQp` (0x503), `Rtr2RtsQp` (0x504), `ToRstQp`
  (0x50A). `mlx5/qp.rs` lays out the 512-byte QP context
  (qpc) + `build_create_qp_input(params, &pages)` — state
  (high nibble of byte 0x00) | qp_type (low nibble: Rc 0x0 / Uc
  0x1 / Ud 0x2 / Xrc 0x3 / Dct 0x6 / RawEthernet 0x9), bit-
  packed pd (24 bits at byte 0x10), cqn_snd (24 bits at 0x18),
  cqn_rcv (24 bits at 0x20), log_sq_size (5 bits at byte 0x29
  low) + log_rq_size (5 bits at 0x2B low), byte-aligned
  log_page_size (0x2C), followed by an 8-byte BE phys-addr
  list at offset 0x200. `decode_qp_state` / `decode_qp_type`
  / `decode_create_qp_input` round-trip. `Mlx5Hca::create_qp(
  params, page_count)` posts CREATE_QP via the input-mailbox
  transport, masks 24 bits of output_modifier as `qp_number`,
  and pushes a `LiveQp { qp_number, _pages, params, state }`
  onto the registry — initial state is `Rst`. `Mlx5Hca::
  modify_qp(qp_number, transition)` walks the documented state
  machine — each `QpTransition` (ToRst / RstToInit / InitToRtr
  / RtrToRts) maps to one of the dedicated opcodes; qp_number
  rides in input_modifier; the driver's mirrored state field is
  updated on success. `qp_state(qp_number)` introspection.
  `Mlx5Error::QpBuild` surfaces builder errors. Five new smokes:
  six QP opcodes pinned, CREATE_QP layout (length, state|type
  byte, log_page_size, BE phys list, full param round-trip),
  validation rejection paths (BadLogSqSize / BadLogRqSize / BadPd
  / BadCqn / NoPages), state-byte high-nibble round-trip across
  Rst/Init/Rtr/Rts/Sqer/Err while preserving qp_type low nibble,
  transition-to-opcode mapping (no collisions, all in 0x5xx
  range).
- **v0.8** (Stage 8): three new opcodes — `AllocUar` (0x802),
  `AllocPd` (0x800), `CreateCq` (0x400). `Mlx5Hca::alloc_uar()`
  + `alloc_pd()` issue inline-output commands and stash the
  FW-assigned 24-bit IDs on the driver's `uars` / `pds`
  registries (every alloc stays owned until a future free path
  is added). `mlx5/cq.rs` lays out the 256-byte CQ context
  (cqc) + `build_create_cq_input(params, &pages)` —
  bit-packed `log_cq_size` (5 bits at byte 0x07 low) +
  `uar_page` (24 bits across 0x08..0x0A), byte-aligned
  `log_page_size` (0x0C) + `c_eqn` (0x0F — the bound EQ for
  async events), followed by an N-entry 8-byte BE phys-addr
  list. `Mlx5Hca::create_cq(params, page_count)` allocates
  the CQE-buffer pages, posts CREATE_CQ via the Stage-7
  input-mailbox transport, masks 24 bits of `output_modifier`
  as `cq_number`, and pushes a `LiveCq` onto the registry.
  `Mlx5Error::CqBuild` surfaces validation errors.
  Introspection: `cq_count()` / `uar_count()` / `pd_count()`.
  Four new smokes: opcode discriminants pinned, CREATE_CQ
  layout (length, log_page_size + c_eqn placements, BE
  phys-addr list, full param round-trip), validation rejection
  paths, `c_eqn` binding lands at byte 0x0F.
- **v0.7** (Stage 7): `Mlx5Hca::issue_command_with_input_mailbox`
  — input rides through the chained-mailbox transport, output
  fits in the CQE's 8-byte inline window (eq_number / cq_number
  / pd ride in `output_modifier`). `Mlx5Hca::create_eq(params,
  page_count)` is the first live resource-creating command:
  allocates `page_count` 4-KiB DMA pages, builds the CREATE_EQ
  payload via Stage-6 `eq::build_create_eq_input`, posts via
  the input-mailbox transport, masks low 24 bits of
  output_modifier as `eq_number`, and stashes a `LiveEq` record
  (eq_number + DMA pages + params) on the driver so the backing
  isn't dropped while the EQ is live. `eq_count()` query.
  `uar_write32(uar_page, byte_offset, value)` — 4-byte BE
  doorbell into the UAR page at BAR0 + `UAR_BASE_DEFAULT (0x100000)
  + uar_page*4096 + byte_offset`. `Mlx5Error::EqBuild` surfaces
  Stage-6 EQ-builder validation errors. Three new smokes:
  input-mb + inline-output CQE layout (input_mb populated,
  output_mb zero, signature still XOR-balanced), eq_number
  mask of low 24 bits from output_modifier, UAR base + per-page
  byte-offset arithmetic.
- **v0.6** (Stage 6): `bit_field.rs` provides MSB-first absolute-bit
  read/write helpers (`read_bits_be` / `write_bits_be`) for the
  `mlx5_ifc` convention used everywhere in the PRM. Two new
  bit-packed cap accessors land on `HcaGeneralCaps` —
  `log_max_qp` (5 bits at byte 0x47 low) and `log_max_eq` (4 bits
  at byte 0x47 low nibble). `CmdOp::CreateEq = 0x301` opcode.
  `mlx5/eq.rs` lays out the 256-byte EQ context (eqc) +
  `build_create_eq_input(params, &pages)` producing the
  CREATE_EQ input mailbox payload (eqc + 8-byte BE phys-addr
  list); `decode_create_eq_input` round-trips the bit-packed +
  byte-aligned fields (log_eq_size, uar_page, intr_vector,
  log_page_size). Validation rejects oversize log_eq_size /
  uar_page + empty page lists. Live CREATE_EQ posting + UAR
  doorbell wiring are Stage 7.
- **v0.5** (Stage 5): typed cap decoders in `mlx5/caps.rs`.
  `HcaGeneralCaps` exposes vhca_id (BE u16 at 0x10),
  log_max_srq_sz (0x40), log_max_qp_sz (0x41), log_max_cq_sz
  (0x53), log_max_eq_sz (0x5B), log_max_mkey (0x60), log_max_pd
  (0x68); `EthernetOffloadCaps` exposes per-byte offload flags
  (tx_csum / rx_csum / lso / lro / rss / vlan_insert /
  vlan_strip) plus max_lso_size (BE u32 at 0x14). Both retain
  `raw()` for fields we haven't committed to and reject buffers
  shorter than the highest committed offset
  (`CapsDecodeError::Truncated`). `Mlx5Hca::query_general_caps`
  + `query_ethernet_offload_caps` wrap Stage-4
  `query_hca_cap` with the typed views. Bit-packed sub-fields
  (e.g. log_max_qp at the low 5 bits of 0x47) defer to a later
  stage that adds a `bit_field!` helper rather than inlining
  masks here.
- **v0.4** (Stage 4): multi-block mailbox chain support
  (`mailbox.rs` — `block_count_for`, `write_input_chain`,
  `read_output_chain`), `Mlx5Hca::issue_command_with_mailboxes`
  full-stack live transport (allocates input + output chain
  pages, populates input chunks, threads next-pointers through
  output blocks so FW can scatter its reply, posts the
  mailbox-CQE, polls completion, reassembles the contiguous
  output Vec<u8>), `query_hca_cap(group, current)` returning the
  raw 4-KiB response (structured decode lives in Stage 5),
  `HcaCapGroup` enum (GeneralDevice / EthernetOffload / Atomic /
  Roce / IpoibOffloads), and a NOP self-test posted from probe
  whose result lives on `Mlx5Hca::nop_selftest()` — non-fatal
  so a slow host doesn't fail bring-up.
- **v0.3** (Stage 3): cmdq DMA backing allocated in `bring_up`
  + `cmdq_addr_high` / `cmdq_addr_low_sz` registers programmed
  to point firmware at it (4-KiB-aligned phys, log_size = 0,
  one slot for synchronous bring-up). Live transport surface:
  `Mlx5Hca::issue_command_inline(op, input_modifier, &inline)`
  writes the CQE into slot 0, calls `ring_cmd_doorbell(1)` (BAR0
  + 0x18, BE-encoded slot mask), polls the slot's `status_own`
  byte until bit 0 clears, and decodes the inline reply through
  Stage-2 `decode_response`. DMA-mailbox transport: 512-byte
  `MailboxBlock` layout (480-byte payload + chain pointer at
  0x1F0/0x1F4 + block metadata at 0x1FC..0x200) and
  `build_cqe_with_mailboxes` for opcodes whose input + output
  exceed the inline 8-byte windows. Stage 4 will chain multi-
  block mailbox payloads + post the first NOP from probe.
- **v0.2** (Stage 2): 64-byte Command Queue Entry layout
  (`cmd.rs`) — builder for inline-mode CQEs, BE opcode + input
  modifier encoding, byte-XOR signature, ownership-bit poll,
  inline-response decoder, mapped status-code catalog
  (`CmdStatus`), `simulate_completion` test-harness helper for
  driving the decoder against synthesised replies. Opcodes
  surfaced: `Nop` (0x101) and `QueryHcaCap` (0x100).
  Live cmdq DMA + doorbell programming is deferred to Stage 3
  so the format can be locked + smoke-tested in isolation.

## 9. Stage 2 — command-mailbox layout

The Command Queue Entry (CQE) is a 64-byte structure laid out
according to PRM §3.5. All multi-byte fields are big-endian.
Software:

1. Builds a CQE in a 64-byte slot of the cmdq (allocated in
   Stage 3); the CQE has `status_own` bit 0 set to 1 ("HW owns").
2. Rings the `cmd_dbell` register at BAR0+0x18 with a bitmask of
   slot indices to launch.
3. Polls the slot's `status_own` byte until bit 0 clears.
4. Decodes the `command_output_inline` (16 B) + status code at
   offset 0x20.

Inline-mode CQEs are sufficient for opcodes whose input + output
both fit in 8 bytes each (NOP, simple QUERY_*). Larger commands
use DMA-mailbox pointers at offsets 0x08 / 0x30 — Stage 3.

### Status codes

| Raw | Variant         | Meaning                            |
|-----|-----------------|------------------------------------|
| 00  | `Ok`            | Command completed successfully     |
| 01  | `InternalErr`   | Firmware internal error            |
| 02  | `BadOp`         | Opcode unknown to firmware         |
| 03  | `BadParam`      | Bad input modifier / inline arg    |
| 04  | `BadSysState`   | HCA in wrong state for opcode      |
| 05  | `BadResource`   | Resource handle invalid            |
| 06  | `ResourceBusy`  | Resource currently in use          |
| 08  | `ExceedLim`     | Resource limit reached             |
| 09  | `BadResState`   | Resource in wrong state            |
| 0A  | `BadIndex`      | Index out of range                 |
| 0F  | `NoResources`   | Out of HW resources                |
| 50  | `BadInputLen`   | input_length mismatch              |
| 51  | `BadOutputLen`  | output_length mismatch             |
| —   | `Unknown(b)`    | Unmapped — preserves the raw byte  |

## 10. Loadable module (`--features module`)

The `module` build replaces the registration-only stub with a working
PF driver. It does not use the built-in `mlx5/` helpers (see §10.7);
it runs `engine::Mlx5` over `drivers/net/module_platform.rs`, the same
KABI platform as mlx4, so the built-in path can move onto the engine
later. The built-in driver is unchanged. The facade feature
`narf-drivers-net/mlx5-module-only` keeps the built-in implementation
linked but leaves its PCI ids unclaimed, so an early-loaded `mlx5.ko`
owns the device.

### 10.1 Devices

The module claims the physical functions of Linux
`mlx5_core_pci_table`: `15b3:1013` (ConnectX-4), `15b3:1015`
(ConnectX-4 Lx), `15b3:1017` (ConnectX-5), `15b3:1019` (ConnectX-5 Ex),
`15b3:101b` (ConnectX-6) and `15b3:101d` (ConnectX-6 Dx). Virtual
functions (`1012/1014/1016/1018/101a/101c/101e`) and Connect-IB
(`1011`, InfiniBand only) are not claimed. A port that does not report
`port_type` Ethernet, or firmware without ISSI 1, NIC flow tables or
Ethernet offload capabilities, is refused with `-EOPNOTSUPP`.

The built-in `mlx5.rs` id constants label `0x1011` as ConnectX-4 and
`0x1013` as ConnectX-4 Lx; Linux names `0x1011` Connect-IB and `0x1013`
ConnectX-4. The built-in table is not changed by this port.

### 10.2 Bring-up order

`Mlx5::bring_up` follows `mlx5_function_enable`, `mlx5_function_open`,
`mlx5_load` and `mlx5e` in that order:

1. `wait_fw_init` (pre-initializing, 120 s) on `initializing` bit 31;
   `mlx5_cmd_init`: `cmdif_rev` must be 5, the `log_sz`/`log_stride`
   layout byte is checked (at most 32 entries, at least two, 64-byte or
   larger entries, the whole queue within one 4 KiB page), one 4 KiB
   command page is handed over through `cmdq_addr_h`/`cmdq_addr_l_sz`
   with `nic_interface` = full driver; `wait_fw_init` again (2 s).
   Regular commands use entry 0 (one at a time, doorbell bit 0);
   MANAGE_PAGES always uses the last entry, `(1 << log_sz) - 1`, at
   `idx << log_stride` with doorbell `1 << idx` and its own lock and
   token, as `cmd.c` reserves it (`max_reg_cmds`, `pages_sem`).
2. `ENABLE_HCA`; `QUERY_ISSI`/`SET_ISSI(1)` (`mlx5_core_set_issi`).
3. `QUERY_PAGES(boot)` and `MANAGE_PAGES(give)`
   (`mlx5_satisfy_startup_pages`).
4. `ACCESS_REG(HOST_ENDIANNESS)` (`set_hca_ctrl`).
5. `handle_hca_cap`: `QUERY_HCA_CAP` general current then maximum,
   `SET_HCA_CAP` with the current caps plus the fields Linux sets
   unconditionally for this host: `pkey_table_size` 0 (128 entries),
   `log_max_qp` = min(18, max), `cmdif_checksum` 0,
   `log_uar_page_sz` 0 and `cache_line_128byte` 0 (64-byte lines).
   `uar_4k` is only set by Linux for pages larger than 4 KiB.
6. `QUERY_PAGES(init)` and `MANAGE_PAGES(give)`; `INIT_HCA`;
   `SET_DRIVER_VERSION` (`"narf,mlx5,<version>"`) only when the current
   general capability has `driver_version`, any failure but a timeout
   ignored (`mlx5_set_driver_version`).
7. `mlx5_query_hca_caps` for the general and Ethernet-offload caps.
8. `QUERY_NIC_VPORT_CONTEXT`: permanent MAC and, when
   `wqe_inline_mode` is VPORT_CONTEXT, `min_wqe_inline_mode`
   (`mlx5_query_min_inline`).
9. `ALLOC_UAR`; one async EQ (256 entries, owner bits initialised to 1,
   `MLX5_ASYNC_EVENT_MASK` plus PAGE_REQUEST). From here on, every
   regular command's wait also drains this EQ and answers PAGE_REQUEST
   through the page slot, so firmware that holds a command until it
   gets pages does not stall bring-up.
10. `ALLOC_PD`, `ALLOC_TRANSPORT_DOMAIN`, `CREATE_MKEY` (PA mode, local
    read/write, `length64`), `CREATE_TIS`
    (`mlx5e_create_mdev_resources`).
11. `mlx5e_nic_enable`: `ACCESS_REG(PAOS)` admin down (best effort,
    `mlx5e_modify_admin_state`), then `mlx5e_set_mtu`: `ACCESS_REG(PMTU)`
    with hardware MTU 1522 (required) and
    `MODIFY_NIC_VPORT_CONTEXT(mtu)` (best effort).
12. Channel: TX and RX CQs (64-byte CQEs, `op_own` initialised to
    `0xf1`), `CREATE_SQ` + `MODIFY_SQ` RST→RDY, `CREATE_RQ` +
    `MODIFY_RQ` RST→RDY, whole RQ posted.
13. Steering: direct `CREATE_TIR` to the RQ, one level-0 NIC RX flow
    table with two groups (full destination MAC; multicast bit) and three
    entries forwarding to the TIR (own unicast, broadcast, all
    multicast), `SET_FLOW_TABLE_ROOT`.
14. `MODIFY_NIC_VPORT_CONTEXT` unicast list (own MAC) and allmulti
    (`mlx5e_vport_context_update`, best effort); `ACCESS_REG(PAOS)`
    admin up (result ignored, as in Linux).
15. Carrier from `QUERY_VPORT_STATE`, speed from `ACCESS_REG(PTYS)`
    (`mlx5_port_ptys2info` tables, extended table first).

Resource numbers (UAR, EQN, PD, TD, mkey, TIS/SQ/RQ/CQ/TIR, table and
group ids) are always taken from firmware output.

### 10.3 Runtime

The platform's budgeted poller drives everything; no interrupt is used
and the EQ is never armed (its consumer index is updated without arm).

- **TX** (`mlx5e_sq_xmit_wqe`): the frame is copied into a per-slot
  2 KiB buffer; the WQE is a control segment, an Ethernet segment with
  the inline header the device requires (`mlx5e_calc_min_inline` for the
  mode from step 8) and one data segment for the rest. NOP WQEs pad the
  ring edge. Doorbell order follows `mlx5e_notify_hw`: write barrier,
  doorbell record, full barrier, then the control segment's first eight
  bytes to the BlueFlame register as two 32-bit writes (`mlx5_write64`
  on 32-bit hosts). The KABI ring length is sized so every admitted frame
  fits the SQ with padding.
- **TX completions** (`mlx5e_poll_tx_cq`): each CQE retires every WQE up
  to its `wqe_counter`; error CQEs retire their frames too, so the KABI
  FIFO always gets slot and byte counts. The CQ doorbell record is
  written once per drain. After an error CQE, once the SQ has flushed,
  its state is read with `QUERY_SQ` (`mlx5_core_query_sq_state`): an SQ
  in ERR is moved ERR→RST→RDY (`mlx5e_health_sq_to_ready`) and its
  counters restart at 0; in any other state only the recovery mark is
  cleared and the counters carry on
  (`mlx5e_tx_reporter_err_cqe_recover`). A firmware status on any of
  these commands leaves TX stopped (Linux leaves the queue disabled)
  while RX, events and carrier continue; a timeout or delivery error
  stops the device.
- **RX** (`mlx5e_poll_rx_cq`): CQ ownership per wrap
  (`mlx5_cqwq`), frames delivered from the RQ slot named by
  `wqe_counter`; the CQ record is written before the RQ producer is
  returned. Error CQEs are counted and logged (rate limited).
- **Events**: PAGE_REQUEST is served from the poller and from the wait
  of any outstanding regular command, through the MANAGE_PAGES entry —
  a positive count gives pages (`give_pages`, `page_notify_fail` on
  allocation failure), a negative count reclaims (`reclaim_pages`, at
  most 50 000 per event; returned addresses are masked to their 4 KiB
  page as `free_4k` does with `MLX5_U64_4K_PAGE_MASK`). Page handling
  never takes the regular-command lock and is not re-entered from the
  page entry's own wait.
  CQ/WQ error events stop the device. PORT_CHANGE is not acted on; the
  carrier is resampled instead.
- **Carrier**: at most one `QUERY_VPORT_STATE` per second. A failed
  sample keeps the last good state; PTYS is only read when the link comes
  up or the speed is unknown. A command timeout withdraws the carrier.

### 10.4 Bounded waits and failures

Every command has a 60 s deadline, and bring-up as a whole has a 300 s
budget that caps each wait; a regular command's wait includes any page
request served during it. A command that does not complete, in either
entry, is terminal: its entry and mailboxes are never reused or freed,
the device is marked failed, and no further command is issued. A required command
that fails aborts the probe. Commands Linux treats as best effort are
logged and skipped. On a failed required command or a timeout the
16-dword health buffer is read once and printed only if it is nonzero;
it is never read on the hot path.

### 10.4a System sleep

`Mlx5::suspend` is `mlx5_unload_one`: PAOS down, then the command that
undoes each step of the bring-up, last step first (every bring-up step
records its own in `undo`), `TEARDOWN_HCA`, MANAGE_PAGES (take) until the
firmware holds no page or gives none for 5 s, and `DISABLE_HCA`. After
that the queues and the command page are freed. `Mlx5::resume` is
`mlx5_load_one`: the bring-up of §10.2 again. The shared platform keeps
the poller, transmits and ethtool out between the two. A refused
`TEARDOWN_HCA` or a timed-out command leaves the device failed with its
memory pinned, and the system goes on to sleep.

The built-in driver has no `INIT_HCA` to undo. Its `Mlx5Hca::suspend`
destroys the TIR, the TIS, the queue pair, the CQ, the EQ, the memory keys,
the PD and the UAR, and `Mlx5Hca::resume` hands the command queue over and
runs `setup_datapath` again.

### 10.5 DMA contract

All buffers come from `narf_dma_alloc_mapped` with 64-bit addressing.
`BusDevice::prepare` sets retain-on-teardown, and the engine never frees
memory the device may still own: command mailboxes are freed only after
the device returns the entry, a timed-out command's mailboxes stay
pinned, and firmware pages, queues, doorbell records and packet
buffers stay pinned for the life of the module, including on every
probe error path; only a completed `DISABLE_HCA` (§10.4a) frees them. Reclaimed firmware pages return to a pinned pool and
are reused. MANAGE_PAGES is batched at 512 pages per command (one
mailbox chain); the pool is capped at 1 Mi pages.

### 10.6 Not covered

Teardown and unload of a bound device (memory stays pinned), VFs and
SR-IOV, multiple channels and RSS, interrupts (MSI-X), checksum and
segmentation offloads, VLAN stripping (tags stay in the frame), LRO,
striding RQ, PTP timestamps, queue counters, RX error recovery,
PORT_CHANGE-driven carrier, ISSI-0 firmware, and the optional
`handle_hca_cap` fields and other capability handlers Linux sets
(ODP, RoCE, DCT, `release_all_pages`, ...).

### 10.7 Relationship to the built-in helpers

The engine reuses `mlx5/bit_field.rs` only. The other built-in
encoders do not match `mlx5_ifc.h`/`device.h` in places the engine
depends on, so `engine/ifc.rs` carries its own encoders and the
built-in behaviour is unchanged:

- command mailbox block: Linux 576 bytes with 512 data bytes,
  `next` at 0x230, `block_num` 0x238, `token` 0x23d (built-in
  `mailbox.rs` uses a 512-byte block with 480 data bytes);
- command output: status byte 0, syndrome big-endian u32 at byte 4
  (built-in `cmd.rs` decodes a 24-bit syndrome at byte 1);
- CQE: `byte_cnt` at 0x2c and `wqe_counter` at 0x3c (built-in
  `cqe.rs` uses 0x14 and 0x38);
- PCI id labels as noted in §10.1.

Each engine encoder is checked against hand-written `mlx5_ifc.h` bit
offsets in `src/module_tests.rs`.

### 10.8 Linux sources followed

`drivers/net/ethernet/mellanox/mlx5/core/`:
`main.c` (`mlx5_core_pci_table`, `wait_fw_init`,
`mlx5_function_enable`, `mlx5_function_open`, `mlx5_load`,
`mlx5_core_enable_hca`, `mlx5_core_set_issi`, `set_hca_ctrl`,
`handle_hca_cap`, `mlx5_core_get_caps`, `mlx5_set_driver_version`,
`mlx5_query_hca_caps`, `mlx5_unload_one`, `mlx5_load_one`,
`mlx5_function_teardown`, `mlx5_core_disable_hca`), `fw.c`
(`mlx5_cmd_teardown_hca`),
`cmd.c` (`mlx5_cmd_init`, `cmd_exec`, `cmd_alloc_index`, `get_inst`,
`cmd_work_handler`, `mlx5_copy_to_msg`, `mlx5_cmd_check`),
`pagealloc.c` (`mlx5_satisfy_startup_pages`, `give_pages`,
`reclaim_pages`, `mlx5_reclaim_root_pages`, `free_4k`, `req_pages_handler`, `page_notify_fail`),
`transobj.c` (`mlx5_core_query_sq_state`), `en/health.c`
(`mlx5e_health_sq_to_ready`),
`eq.c` (`create_map_eq`), `lib/eq.h` (`eq_update_ci`), `health.c`
(`print_health_info`), `uar.c` (`mlx5_cmd_alloc_uar`), `pd.c`
(`mlx5_core_alloc_pd`), `mr.c` (`mlx5_core_create_mkey`),
`en_common.c` (`mlx5e_create_mdev_resources`,
`mlx5_core_alloc_transport_domain`, `mlx5e_create_tis`), `port.c`
(`mlx5_set_port_mtu`, `mlx5_set_port_admin_status`,
`mlx5_query_port_ptys`, `mlx5_port_ptys2info`), `vport.c`
(`mlx5_query_nic_vport_mac_address`, `mlx5_query_nic_vport_min_inline`,
`mlx5_query_min_inline`, `mlx5_modify_nic_vport_mtu`,
`mlx5_modify_nic_vport_mac_list`, `mlx5_modify_nic_vport_promisc`,
`mlx5_query_vport_state`), `fs_cmd.c` (`mlx5_cmd_create_flow_table`,
`mlx5_cmd_create_flow_group`, `mlx5_cmd_update_root_ft`, `mlx5_cmd_set_fte`),
`en/tir.c` (`mlx5e_tir_builder_build_direct`), `en/params.c`
(`mlx5e_build_sq_param`, `mlx5e_build_rq_param`), `en_main.c`
(`mlx5e_nic_enable`, `mlx5e_modify_admin_state`, `mlx5e_open_channel`, `mlx5e_create_sq`, `mlx5e_modify_sq`,
`mlx5e_create_rq`, `mlx5e_set_mtu`, `mlx5e_update_carrier`), `en_fs.c`
(`mlx5e_vport_context_update`), `en_tx.c` (`mlx5e_calc_min_inline`,
`mlx5e_sq_xmit_wqe`, `mlx5e_poll_tx_cq`), `en_rx.c`
(`mlx5e_post_rx_wqes`, `mlx5e_poll_rx_cq`), `en/txrx.h`
(`mlx5e_notify_hw`), `en/reporter_tx.c`
(`mlx5e_tx_reporter_err_cqe_recover`), `wq.h` (`mlx5_cqwq_*`,
`mlx5_cqwq_update_db_record`); `include/linux/mlx5/`: `mlx5_ifc.h`
(every command, context and register layout), `device.h` (init segment,
command layout, mailbox block, EQE/CQE, event types), `qp.h` (WQE
segments), `cq.h`, `driver.h` and `doorbell.h` (`mlx5_write64`).

### 10.9 Validation

`src/module_tests.rs` drives the compiled module against the shared
KABI test model with a test-local ConnectX-5 model whose decoders use
their own `mlx5_ifc.h` offsets: the full bring-up in Linux order, an
8193-page boot request (17 MANAGE_PAGES commands), runtime page give
and reclaim with page reuse, TX and RX through non-identity DMA
addresses, steering accept (own unicast, broadcast, multicast) and
reject (foreign unicast) decided by the model from the programmed flow
table, TX error completions with the SQ found in ERR (QUERY_SQ then
ERR→RST→RDY, counters restart), still RDY (QUERY_SQ only, counters
carry on) and a failed MODIFY_SQ (TX stopped, RX still running),
carrier sampling and preservation, a stuck command (bounded, terminal,
mailboxes pinned), a required command failure aborting the probe,
ISSI-0 refusal, a runtime timeout withdrawing the carrier, and firmware
holding CREATE_SQ until a PAGE_REQUEST raised meanwhile is answered
through the page entry. A sleep runs the whole unload and load: the
model checks that every object is named as created and outlives its users,
and that every page is back before DISABLE_HCA. The model accepts MANAGE_PAGES only in the last
command entry and everything else only in entry 0, returns reclaimed
page addresses with low bits set, and checks SET_DRIVER_VERSION
(sent only with the capability, failure ignored) and the PAOS
down/PMTU/PAOS up order. Separate tests pin each
encoder against hand-written `mlx5_ifc.h` offsets and
`mlx5e_calc_min_inline`. The `modules/e2e/wired` kernel smoke loads the
real `.ko`, checks its six match rows and probe rejection, and unloads
it. QEMU emulates no ConnectX device, so none of this has run on
silicon: firmware acceptance of the command sequence, BlueFlame
doorbells, PTYS speeds and steering need hardware qualification.

## 11. kTLS offload (built-in, model-tested)

`src/mlx5/ktls.rs` implements NIC TLS offload for
`narf_net::ktls::device` the way Linux `mlx5e` does it on ConnectX-6 Dx
and later. It is **model-tested only**: the built-in datapath does not
post its WQEs yet, and QEMU has no ConnectX.

### 11.1 Capabilities and netdev

`KtlsCaps::decode` reads `cmd_hca_cap.tls_tx` / `tls_rx` (bits 0x481 /
0x482), `log_max_dek` (0x5b3, 5 bits), `general_obj_types` (0x400) and
`tls_cap` (`MLX5_CAP_TLS` = 0x11: TLS 1.2 / 1.3 × AES-GCM-128 / 256).
`is_ktls_device` is `mlx5e_is_ktls_device` (TX or RX, a DEK space, a TLS
1.2 GCM cipher); `type_check` admits TLS 1.2 with a supported key size.
`build_netdev` installs the ops and sets `tls-hw-tx-offload` (on) and
`tls-hw-rx-offload` (offered, off) like `mlx5e_ktls_build_netdev`. The
flow-steering tables Linux creates when RX is enabled
(`mlx5e_accel_fs_tcp_create`) are not ported.

### 11.2 Objects

Each offloaded direction gets one DEK: `CREATE_GENERAL_OBJECT` of type
`ENCRYPTION_KEY` (0xc), purpose TLS, the key in `key[1]` (128-bit) or
`key` (256-bit), the device PD (`mlx5_crypto_create_dek_key`; the bulk
DEK pool is not ported). The DEK commands live in `src/mlx5/dek.rs`
(`dek::create` / `dek::destroy` with a `DekPurpose`), shared with IPsec
(§12.2). The command buffer is scrubbed when dropped; the key is never
logged. TX adds a TIS with `tls_en` (Linux takes it from
a pre-created pool; NARF creates it per connection), RX a TIR with
`tls_en`, indirect dispatch over the channel RQT, `INVERTED_XOR8` and
self-loopback blocked. `tls_dev_del` destroys them; a command status
maps to an errno as `cmd_status_to_err`.

### 11.3 TX

The first segment posts the static parameters (UMR WQE, opmod
`TLS_TIS_STATIC_PARAMS`: record number, salt, DEK index), the progress
parameters (`SET_PSV`, tracker START) and a fence NOP, then every TLS
segment's send WQE names the TIS. A segment not at the expected
sequence (`tx_tls_ooo`) asks the core for its record
(`TlsDevCtx::tx_sync_info`): from before offload → sent as is
(`tx_tls_skip_no_sync_data`); acknowledged or unknown → dropped
(`tx_tls_drop_no_sync_data`); otherwise the static parameters are
reposted unless the record number is unchanged, the progress parameters
and a fence follow, and the record's earlier bytes are replayed in DUMP
WQEs of at most `hw_mtu` bytes (`tx_tls_dump_packets` / `_bytes`).

### 11.4 RX

Add posts the TIR's static parameters (`resync_tcp_sn` 0) and progress
parameters at the first offloaded sequence on the async ICOSQ and sets
the context's resync type to `TLS_OFFLOAD_SYNC_TYPE_DRIVER_REQ_ASYNC`.
`handle_rx_cqe` is `mlx5e_ktls_handle_rx_skb`: DECRYPTED marks the bytes
(`skb->decrypted`), RESYNC starts an async resync request for the
segment and reads the TIR's progress parameters with `GET_PSV`; a
tracker TRACKING with auth NO_OFFLOAD ends the request at
`hw_resync_tcp_sn`, anything else cancels it (`rx_tls_resync_req_skip`).
When the core confirms the record (`tls_dev_resync`), the static
parameters are reposted with its sequence and record number
(`rx_tls_resync_res_ok`). ERROR counts `rx_tls_err`. The model completes
a WQE at post, so the GET_PSV result is processed right after it; a live
ICOSQ would call `get_psv_completion` from its completion handler.

### 11.5 Validation

`src/mlx5/ktls_model.rs` models the firmware and datapath: it parses
the commands and WQEs from their `mlx5_ifc.h` layouts and refuses
malformed ones, keeps DEKs, TISes and TIRs (keys and salts in storage
scrubbed when their object is destroyed), encrypts TLS sends through
a per-TIS record tracker (DUMPs advance it silently), and decrypts RX
in sequence, searches for a header after a gap, tracks it until the
static parameters confirm it and resumes at the next record boundary.
`src/mlx5/ktls_tests.rs` (group `drivers/net/mlx5/ktls`) pins the
encoders to Linux offsets, adds and deletes contexts (refused DEK / TIS
/ TIR leave nothing behind; device down, close and unregister delete),
checks TX wire bytes against the software record layer in order and for
retransmissions with both GCM key sizes, and runs RX through a lost
segment to a confirmed resync. Every test ends with no DEK, TIS or TIR
left in the model. None of it has run on silicon.

## 12. IPsec offload (built-in, model-tested)

`src/mlx5/ipsec.rs` implements `narf_net::xfrm::device::XfrmDevOps` the
way Linux `mlx5e` does (`en_accel/ipsec.c`, `ipsec_offload.c`,
`ipsec_fs.c`, `ipsec_rxtx.c`, `ipsec_stats.c`, `lib/aso.c`): crypto
offload and transport-mode packet offload of `rfc4106(gcm(aes))` SAs,
with packet-offload policies. It is **model-tested only**: the built-in
datapath does not post its WQEs or read CQE metadata yet, and QEMU has
no ConnectX. The device seam is the `IpsecHw` trait (command exec, a send
WQE on the TX SQ, an ACCESS_ASO WQE on the ASO SQ, as `KtlsHw` is for
kTLS).

### 12.1 Capabilities and netdev

`IpsecCaps::parse` reads `cmd_hca_cap.ipsec_offload` (0x46a),
`log_max_dek`, `general_obj_types` (the IPsec object, type 0x13), the
Ethernet `swp` / `insert_trailer` bits, the NIC flow-table
`ipsec_decrypt` / `ipsec_encrypt` / `decap` / ESP-transport reformat
bits and `ipsec_cap` (full / crypto offload, ESN, AES-GCM-128/256).
`device_caps` is `mlx5_ipsec_device_caps` without tunnel, ESP-in-UDP,
priority and RoCE support (`MLX5_IPSEC_CAP_CRYPTO`, `_PACKET_OFFLOAD`,
`_ESN`); `Mlx5Ipsec::new` refuses a device without them (`EOPNOTSUPP`)
and allocates the four steering counters. `build_netdev` installs the
ops and turns on `esp-hw-offload`; `esp-tx-csum-hw-offload` and ESP GSO
are not ported and stay off. `cleanup` detaches and frees the counters.

### 12.2 SAs

`state_add` is `mlx5e_xfrm_add_state`: an acquire-flow larval state
takes nothing; otherwise `mlx5e_xfrm_validate_state` (AEAD
`rfc4106(gcm(aes))` with a 128-bit ICV and a 128- or 256-bit key, no
auth / crypt / comp, no TFC padding, no encapsulation, selector protocol
0 / UDP / TCP, transport or tunnel mode; packet offload also needs a
reqid, transport mode, a 32/64/128/256 inbound replay window, sane soft
and hard lifetimes, and a hard packet limit under 2^31, one ASO round).
A 256-bit key also needs the AES-GCM-256 capabilities, which Linux does
not check. The SA gets an IPsec-purpose DEK (`dek.rs`, §11.2) and an
IPsec object (salt, 16-byte ICV, ESN enable / MSB / overlap, the DEK;
packet offload adds the ASO context: valid, INC_SN from the first
sequence number outbound, replay protection inbound with ESN, the
`remove_flow_pkt_cnt` countdown and its soft / hard arms, the ESN event
arm, return register `reg_c_4`). The offload handle is the object id.
`state_delete` stops inbound metadata naming the SA; `state_free`
removes its rules, object and DEK. `state_advance_esn` recomputes the
ESN window and, when the overlap bit moves, queries and modifies the
object (`mlx5_modify_ipsec_obj`). `state_update_stats` adds the SA's
ICV-failure counter to `integrity_failed` and, for packet offload, the
device's packets and bytes (less the L2 and IP headers) to `curlft`.
`handle_event` is `mlx5e_ipsec_handle_event` for an object-change
event: it reads the ASO, reports a soft or hard packet lifetime to the
stack (`check_expire`) and follows an ESN wrap (MSB / overlap, re-arm
the ESN event through a bitwise ASO update, modify the object).

### 12.3 Steering

Tables are made on first use per direction and destroyed with their
last user (`rx_get` / `tx_get`). RX: SA table (level 1; per SA: match
addresses, SPI, ESP, no fragments; set `reg_b` and `reg_c_2` to
`object id | BIT(31)`, crypto offload also `reg_c_4` = 0xAA; decrypt,
count, packet offload removes the ESP transport header; miss → TIR), a
status table (per SA drops for ICV and trailer syndromes, counted; crypto
pass → TIR; packet pass (`reg_c_4` = ASO OK) → policy table; anything
else dropped and counted) and a policy table (miss → TIR). TX: policy
table (packet-offload policies set `reg_c_4` to the template reqid; miss
→ SA table), SA table (crypto: addresses, SPI, ESP and the WQE's
`FT_META_IPSEC` in `reg_a`; packet: `reg_c_4` = reqid and an ESP
transport reformat; encrypt, count) and a status table that counts
everything. Rules go into autogroups of 64 with the rule's criteria;
the fixed rules sit at the table's tail. Linux's `setup_fte_addr6`
matches the source under the destination mask and vice versa; NARF
uses each address's own mask. `policy_add` is `mlx5e_xfrm_add_policy`
(main type, at most one template, packet offload only, selector protocol
0 / UDP / TCP, priority 0, allow or block; block drops and counts).

### 12.4 Datapath

`handle_tx` is `mlx5e_ipsec_handle_tx_skb` + `mlx5e_ipsec_tx_build_eseg`
for a crypto-offload frame: it removes the trailer and ICV room the stack
built, fixes the IP length and checksum, and returns the Ethernet
segment (SWP offsets, `FT_META_IPSEC`, `INSERT_TRAILER` with the IP or
L4 association) and the trailer, which `xmit` posts as an inline
segment. The trailer is the stack's: Linux recomputes the padding from
`skb->len`, which counts the L2 header. Packet-offload frames are sent
plain. `rx_handle` is `mlx5e_ipsec_offload_handle_rx_skb`: CQE metadata
with marker `0b10` names an inbound SA (`XfrmRxOffload`, status
`CRYPTO_SUCCESS`) or counts `ipsec_rx_drop_sadb_miss`. `stats_strings`
gives the `ethtool -S` names of `mlx5e_ipsec_hw_stats` (from the four
counters; `ipsec_rx_drop_mismatch_sa_sel` stays 0, the selector check
rule is not ported) and `mlx5e_ipsec_sw_stats`.

Not ported: UDP encapsulation, tunnel-mode packet offload, policy
priorities and chains, the RX SA-selector and replay-drop rules,
eswitch / RoCE / multi-port, ESP TX checksum and GSO, and packet
lifetimes of 2^31 or more.

### 12.5 Validation

`src/mlx5/ipsec_model.rs` models the firmware and the steering
pipeline: it parses the DEK, IPsec object, flow table / group / entry,
modify-header, reformat and counter commands from their `mlx5_ifc.h`
layouts, refuses malformed ones, rules with values outside their
group's criteria and the destruction of anything still referenced, and
walks frames through the tables (count, modify registers, AES-GCM
decrypt / encrypt with the DEK and salt, add / remove the ESP transport
header, drop, forward) with the ASO's sequence number and packet
countdown. Keys and salts live in scrubbed storage and leave with their
object. `src/mlx5/ipsec_tests.rs` (group `drivers/net/mlx5/ipsec`) pins
the layouts to Linux offsets, checks every validate refusal, runs crypto
offload both ways against the software ESP (and a bad ICV into
`integrity_failed`), packet offload with policies, decapsulation and a
soft lifetime event, ESN advance for both types, and the netdev hookup.
Every test ends with nothing left in the model. None of it has run on
silicon.
