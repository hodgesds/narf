# mlx4 (ConnectX-3) driver specification

Ethernet bring-up driver for the Mellanox ConnectX-3 family
(MT27500 `15b3:1003`, ConnectX-3 Pro MT27520 `15b3:1007`), built from the
public ConnectX-3 PRM and checked against Linux mlx4. ConnectX-3 predates the ConnectX-4+ host command
queue that `mlx5` implements; it uses the legacy HCR command register and
the ICM context-memory model, so none of the mlx5 wire formats apply.

## Device model (how it differs from mlx5)

| aspect | ConnectX-3 (mlx4) | ConnectX-4+ (mlx5) |
|---|---|---|
| command interface | 28-byte HCR register window in BAR0 (`0x80680`), GO/token/status | 64-byte command entries in a host command queue |
| context memory | ICM — driver pages mapped to firmware virtual addresses (MAP_FA/MAP_ICM) | host-owned, referenced per object |
| doorbells | BAR2 UAR pages (send `+0x14`, CQ `+0x20`, EQ `+0x800+8·(eqn%4)`) | BAR0 UAR region |
| TX WQE | ctrl seg + data seg; csum bits in `srcrb_flags` | ctrl seg + data seg; csum via eth seg |

## Bring-up sequence (`run_bringup`)

0. Claim PF ownership and perform Linux's HCA reset/PCI restore sequence
   through `bus::mlx4_reset` (the module uses `narf_mlx4_reset`).
1. `QUERY_FW` — firmware version, ICM firmware-area page count and error buffer.
2. `MAP_FA` — map the firmware area's ICM pages (VPM mailbox).
3. `RUN_FW`.
   Then `MOD_STAT_CFG` sets `log_pg_sz_m=1`, `log_pg_sz=0`, as in Linux
   `mlx4_init_fw`, before querying capabilities. Failure aborts probe.
4. `QUERY_DEV_CAP` — object counts, entry sizes, port count.
5. Plan ICM layout → `SET_ICM_SIZE` → `MAP_ICM_AUX` → `MAP_ICM` per table.
6. `INIT_HCA` — hand firmware the table bases + log sizes.
   The physical EQ context/cMPT tables cover Linux's 1024 EQs, or the
   firmware's `num_sys_eqs` rounded up to a power of two. The PF's usable
   EQ quota is separate. With `SYS_EQS`, encode `log_num_eqs=0x1f` and
   `num_sys_eqs`, then issue `QUERY_FUNC` for EQ/UAR reservations. Legacy
   firmware reserves at least four EQs per reserved UAR. SRQ sizing and
   the first usable protection domain also honor firmware reservations.
7. `QUERY_ADAPTER` — board id / interrupt pin (informational).
8. `setup_datapath`: EQ → CQ → QP (RST→INIT→RTR→RTS), one physical MR over
   the datapath buffers, `SET_PORT` MTU and unicast MAC, and post the RX ring.
   A0 firmware also takes `SET_PORT RQP_CALC` at this stage.
9. `INIT_PORT` (port 1), attach the B0 receive rules when selected,
   then `QUERY_PORT` for actual carrier.

The PF selects B0 steering when `QUERY_DEV_CAP` advertises both VEP
unicast and multicast steering. This matches Linux's legacy steering
selection. `INIT_HCA` enables unicast steering and splits the group
table equally between hash heads and collision entries. The driver
hashes the port MAC and broadcast GIDs with `MGID_HASH` and installs
exact Ethernet group members with native `READ_MCG` and `WRITE_MCG`.
If the firmware returns the same hash for both, the driver writes the
collision entry before linking the head. The multicast default receives
other group destinations. Foreign unicast has no default member. Failure
to install a required rule aborts probe before interface publication.

The PF now follows Linux `mlx4_write_mtt_chunk`: write big-endian
page-address/present entries into the coherent host pages mapped for the
MTT, then publish with a memory barrier before queue commands. Firmware's
reserved MTT range is rounded to a 64-byte DMA cache line. Queue contexts
still carry the byte offset `entry_index * mtt_entry_sz`. The previous
native HCR `WRITE_MTT` path is no longer used; Linux's wrapped VF command
is a different interface, intercepted by its PF resource tracker.

## Datapath

The QP context follows Linux `include/linux/mlx4/qp.h`: 248 bytes,
with two 44-byte address paths. `pri_path.sched_queue` is at 0x38,
send/receive CQs at 0x7c/0x9c, the receive doorbell at 0xa0, `param3`
at 0xc0, and page-size/MTT fields at 0xc8/0xcb/0xcc. The transition
mailbox prefixes that context with eight bytes. The module model and
wire tests check these Linux offsets independently of the encoder.

The port has one EQ, a shared TX/RX CQ, and one QP. The built-in driver
publishes a queue-local DMA pool to TCP. On ports with Ethernet LSO
(`QUERY_DEV_CAP` flags bit 15, as in Linux `mlx4_en`), both owned and
copied TCP super-frames use the same LSO submission path. The control
segment requests checksum offload, the LSO prefix holds the MSS and inline
headers, and the data segment points to the remaining payload. A CQE
releases the buffer and returns the original byte count to BQL and the socket.
The module copies ordinary sends into its staging slots.

RX uses scatter WQEs into a pool. On completion, the driver delivers the
frame and reposts the slot. It marks an IP-OK TCP/UDP frame with a folded
checksum of `0xffff` as L4 checksum verified.

The send and receive rings each target 1024 entries, capped by the
firmware-reported QP depth and half the maximum shared CQ depth. The SQ
retains 33 slots of prefetch headroom. Built-in slots hold a WQE of up to
256 bytes, including VLAN and TCP options. Module slots are 64 bytes.
Every raw Ethernet send sets bit 1 (SOLICITED) in `srcrb_flags` to inhibit
InfiniBand ICRC generation. This applies to both plain and checksum-offloaded
frames. Linux sets the bit in `mlx4_en_init_netdev`, and the
[iPXE Ethernet send builder](https://github.com/ipxe/ipxe/blob/master/src/drivers/infiniband/hermon.c)
documents its transport-specific meaning.

All empty blocks start with the software-owned `0xffffffff` stamp. Each
completion stamps the preceding block in its retired phase, following
Linux `mlx4_en_process_tx_cq`. Every page of the shared CQ and combined
SQ/RQ buffer has an MTT entry. Send publication writes the data segment address and key,
then the byte count, then the owner/opcode, before ringing the doorbell.

## System sleep (`suspend`, `resume`)

As in `mlx4_suspend`, the driver takes everything down that the bring-up
built (`mlx4_unload_one`): `CLOSE_PORT`, the QP to reset, the CQ, the EQ and
the memory region back to software, `CLOSE_HCA`, `UNMAP_ICM` for each table,
`UNMAP_ICM_AUX` and `UNMAP_FA`. A command that fails is left out. The pages
stay with the driver until the resume, which resets the PF first
(`mlx4_reset`) and so proves that the HCA has none of them. Then it frees them
and runs the bring-up sequence again. If the firmware reports other
capabilities than before, or a step fails, the interface stays down. While the
device sleeps, the pumps and the link poll find no datapath and give no
command. The module does the same through its SUSPEND and RESUME callback.

## Test coverage (`src/mlx4/tests.rs`, group `drivers/net/mlx4`)

The kernel wire-format tests cover:

- HCR GO-word / status / pending encoding.
- `QUERY_FW` / `QUERY_DEV_CAP` / `QUERY_ADAPTER` decode.
- VPM mailbox + `INIT_HCA` field placement; ICM layout consistency.
- MTT entry + lkey swizzle round-trip; MPT context.
- EQ/CQ/QP context field placement; EQE/CQE decode + ownership phase.
- `SET_PORT` GENERAL + MAC-table build; `QUERY_PORT` + link-speed decode.
- **TX WQE requests IP + TCP/UDP checksum offload** and points its data
  segment at the staging buffer; a plain send leaves the bits clear.
- **RX CQE reports TCP and UDP L4 checksum verified** on the IP-OK /
  `0xffff` fast path; a partial checksum does not claim OK; a bad-FCS
  completion is flagged for drop.
- Borrowed 65,536-byte and sub-2-KiB TSO submissions through the TX queue,
  with a VLAN tag and maximum TCP header. A RAM-backed SQ, doorbell and CQ
  exercise payload DMA, socket charge lifetime and BQL completion accounting.
- The commands of a suspend, in their order, and a sleeping device that gets
  none. The module test runs a whole sleep against the firmware model.
- TX staging-slot recycle; PCI match table.

## Silicon validation

On 2026-12-12 UTC, the built-in driver at `1c8be242b` brought up an
MT27500 (`15b3:1003`, firmware 2.36.5000) with B0 steering and Ethernet
LSO enabled. The gateway answered ARP on the Mellanox port. The local
iperf3 server received 21.8 GiB in each of two 20-second, eight-stream TCP
uploads. A separate single-stream, 1 GiB upload and an eight-second
reverse transfer also completed. The interface TX drop and error counters
stayed at zero across these checks. This exercise covered the built-in
driver on this card. The MT27520 and loadable module still need hardware
qualification.

### Bring-up history

The wire encodings are unit-validated, and the resource numbers are now
derived from `QUERY_DEV_CAP` rather than hardcoded: with 4-KiB UAR pages,
the driver's CQ/send doorbell page is `max(128, reserved_uars)`, following
Linux `mlx4_get_num_reserved_uar` and `mlx4_set_num_reserved_uars`. The
first 128 hardware UAR pages are reserved for EQ doorbells independently
of the firmware reservation. The EQ/CQ/QP/MPT numbers
and the MTT base sit at the first index past each resource's reserved
range; and the ICM context tables are sized to cover `reserved + 1` so
those objects always fit.

The 2026-11-28 MT27500 boot reached `INIT_HCA` with firmware 2.36.5000 and
1542 firmware pages (6168 KiB), then failed `SW2HW_CQ` with `InternalErr`.
The driver was sending MTT indices as native byte offsets; the corrected
host model rejects that encoding and accepts the fixed module. The same
boot accepted the sparse, size-aligned ICM profile. cMPT bank addresses
use Linux's type index at bits 25:24; host tests check it.

The subsequent physical boot with the corrected MTT encoding still failed
`SW2HW_CQ` with `InternalErr`. The MTT change therefore does not establish
working networking on this card. Bring-up logs now include decoded device
caps, and a CQ failure records the object numbers, DMA addresses, exact CQ
mailbox words and ICM layout so the next hardware log can distinguish the
remaining resource and translation hypotheses. No recovery retry or reset
is attempted after this failure.

The captured CQ used `uar=2`, matching the firmware's reported reservation
but falling inside the EQ-only UAR range. CQ/QP contexts and the send
doorbell now use page 128 on this card. The module model rejects a CQ in
the EQ-only range and checks both queue contexts and the actual send MMIO
address; it fails with the old allocator. This corrects a Linux-reference
mismatch, but the subsequent physical boot still rejected `SW2HW_CQ` with
`InternalErr` and `uar=128` (`narf-boot-0004.log`). The UAR change alone
did not fix this card.

The boot with Linux PF reset, page-size configuration, direct host MTT
writes and physical EQ reservations (`narf-boot-0005.log`) passed EQ/CQ
creation, then failed `RST2INIT_QP` with `BadParam`. An audit against
Linux's actual C struct found the old encoder assumed 28-byte address
paths instead of 44, shifting the queue/translation fields. The corrected
encoder passes a regression that fails on the old layout. At that point
physical QP acceptance and traffic were still unverified.

Boot 0010 activated the QP and port and recorded inbound traffic.
The first reported TX error was a flushed request (syndrome `0x05`) at
WQE 1. The disk log recorded at least 64 flushes and the gateway
neighbour on the Mellanox interface entered FAILED. That boot did not
establish bidirectional traffic. Runtime recovery from a QP fault would require
quiescing both directions, tearing down queues and restarting the port.

On boot 0011 the physical Mellanox interface submitted 84 frames totaling
3528 bytes and received 1457 frames. The firmware reported no TX CQ errors.
The Realtek interface learned the Mellanox MAC, but gateway resolution on
the Mellanox interface still failed. Linux on the same port reports
`Steering Mode 1` (B0) and receives unicast gateway ARP replies. That boot
of NARF used A0. The host module model checks exact unicast, broadcast,
multicast, foreign-unicast rejection and both hash-collision cases. The B0
path subsequently resolved the gateway and carried the TCP traffic
described above.

## Module interface and bounded waits

The `builtin` and `module` features select adapters around the same engine.
Module `register() -> i32` installs both PCI IDs and propagates failure.
BAR access, CPU/device DMA mappings, TX, RX and carrier updates use the
C KABI. The kernel build feature `narf-drivers-net/mlx4-module-only` leaves
PCI binding to the module. Network delivery uses `narf_netif_rx`; link
polling uses `narf_netif_set_link` with owner/device/ifindex validation.

The module advertises the usable FIFO transmit slots. A full queue
applies backpressure. Each send completion, including a hardware error,
returns one slot and its original frame length to the kernel. Each drain
publishes its CQ consumer and replenished RX credits in a batch. The socket
drain and budgeted poller share a single CQ consumer. After a productive
poll the driver requests another pass to service newly submitted work.

The HCR waits check GO and the posted toggle, with a 10-second command
budget capped by the 60-second overall bring-up deadline. Command timeout
is terminal. Required SET_PORT failures abort initialization. QUERY_PORT
runs at most once per second after bring-up. Its last successful carrier and
speed sample survives transient query errors. A terminal HCR timeout withdraws
carrier and ends link polling.
Completed mailboxes are freed; hardware-resident DMA and timed-out mailboxes
are pinned on every exit, including built-in failure. This trades retained
memory for avoiding DMA into freed pages. Reset/drain/rebind is open.

Host module tests execute 8193 firmware pages through 33 MAP_FA commands,
resolve EQ/CQ/QP translations from the actual mapped host MTT pages after 64 reserved entries,
exercise TX and RX with non-identity DMA addresses, and reject stuck GO,
stale toggle, reset/page-configuration refusal and required port-command failure.
Both legacy and `SYS_EQS` models verify the full physical EQ mapping and
the PF's usable EQ selection; the latter requires `QUERY_FUNC`.
CQ failure reads Linux's QUERY_FW error-buffer tuple at offsets 0x30/0x38/0x3c,
validates alignment and BAR bounds, and logs at most 64 big-endian dwords
only when the first word is nonzero. It performs no periodic hot-path reads
or recovery reset. Tests check that success never reads it and invalid bounds
cannot cause MMIO accesses. `modules/e2e/wired` checks
loading the compiled module image inside NARF. Neither substitutes for a
cold boot and bidirectional traffic on the physical card.
