# drivers/net — Specification

> Status: **v1.0** (Stage 4 design lock). v0.1 outlined the
> NIC driver shape; v1.0 locks the first real-hardware
> target, the RSS/multi-queue policy, and the zero-copy TX
> integration with `net/spec` §8.4 fast-path mechanism.

## 1. Purpose & scope

**Owns:** Receive/transmit paths for network adapters, per-device ring
management, offload negotiation (checksum, segmentation where supported).

**Does NOT own:** The IP/transport stack (outside this tree). NARF ships
a raw-frame Narf-Ring and nothing higher.

## 2. Assumptions

- `io/` supplies DMA buffers suitable for RX/TX rings.
- `interrupts/` delivers RX/TX IRQs into the driver's domain via UIPI
  where available. **If UIPI is unavailable, `interrupts/` delivers
  the same logical event via a kernel-mediated notification path
  with a documented worst-case latency budget set in `verification/`'s
  perf suite (initial target: ≤ 5 µs)**. The driver's async model
  is identical in both paths — it polls a Narf-Ring waker; only the
  wake-arrival latency differs. This makes UIPI an optimisation, not
  a correctness assumption.

## 3. Public interface

Every controller/queue retains its actual requester's `DmaDevice`, including
later RX refills and reset HMC allocations. i40e `LanHmc::alloc(&dma, ...)`
and `QueuePair::alloc(dma, ...)` require that context. Owned TX frames are
prepared for the destination requester before publishing addresses; pools
reject foreign mappings. CPU-only RX fanout copies use staging pages.
GENET `bring_up_for(dma, region, node, clk)` uses the firmware-resolved platform
context; its legacy `bring_up` cannot allocate under translated DMA.


The RTL8168/RTL8169 built-in driver configures its PCI requester's DMA domain
and 64-bit coherent mask before ring and packet-pool allocation. RX fan-out
copies use CPU staging; hardware descriptors use only device-mapped buffers.

RTL8125 built-in and module controls share `rtl8125::control`: station address,
receive filters, version-bounded MTU, advertisement/forced link settings,
pause/EEE/WoL, counters and register inspection. Controls are serialized with
firmware, recovery and PM and preserve configured policy across resume.
The module opts into metadata TX through `narf_netif_register_with_metadata`
and publishes controls with `narf_netif_set_control`; it supports jumbo frames
and checksum/TSO/VLAN metadata. The shared Realtek `TransportInfo` includes IP
protocol and network-header offset for validation and private IPv6 TSO header
preparation. TSO and checksum-only descriptor flags are mutually exclusive.

RTL8125's shared `receive` / `receive_with_meta` return Ethernet bytes
without FCS for both built-in and module callers. `Some` with an empty
buffer means an invalid descriptor was consumed and rearmed; pumps discard
it and continue within their budget. `None` means no descriptor is ready or
the datapath is stopped. Firmware-triggered PHY reset must clear before
post-firmware programming; expiry is `PhyError::ResetTimeout` and leaves
initialization incomplete. The [RTL8125 Linux audit](rtl8125.md) records the
qualified module revision, corrected register sequence and remaining gaps.

- Inbound, **batch-first**:
  - `submit_tx_batch(bufs: &[BufRef]) -> Future<BatchResult>`
  - `recv_rx_batch(max: usize) -> Future<Vec<Frame>>`
  Single-frame helpers (`submit_tx`, `recv_rx`) wrap the batch APIs
  with a length of 1; they exist for ergonomics, not as the canonical
  shape. Single-frame-as-the-canonical-API is a performance
  anti-pattern at any line rate ≥ 1 GbE — every modern NIC and stack
  does batching, and retrofitting it later forces a redesign.
- Outbound: per-queue frame Narf-Rings (RSS / multi-queue), plus a
  control plane (link up/down, stats).

Physical drivers publish link metadata separately from administrative
`IFF_UP`. E1000 samples `STATUS.LU`, `STATUS.SPEED`, and `STATUS.FD` after
bring-up and passes carrier, negotiated Mbps, and duplex to the central net
registry; sysfs and rtnetlink do not infer those values from the fact that an
administrator opened the interface.

Shared PHY/MDIO abstraction (issue #790, `narf_drivers_net_core::phy`):
one `Phy` trait over Clause-22 register access (`read_reg` /
`write_reg`, with provided paged access, Clause-45 MMD access via
the Clause-22 indirection registers, PHY identification, link
sampling, and the negotiated-status decode `read_status_c22`).
Realtek adopts it over the OCP window (`PhyAccess`: stateless
page-0/paged address arithmetic, never the latched `ocp_base`)
with the `rtlgen` override — Clause-22 resolution plus the page
0xa43 register 0x12 speed word (Linux `rtlgen_read_status` /
`rtlgen_decode_speed`) — so RTL8125/8126/8127 publish their exact
negotiated multigig rate (2500/5000/10000) instead of the in-band
1000 lower bound, and RTL8168 publishes 10/100/1000 + duplex from
its PHYStatus byte (exact at the 1G ceiling, no PHY read needed).
Intel adopts it over MDIC (e1000: `phy_id` / `phy_link_up` /
`autoneg_complete` delegate to the trait; igb/igc MDIC adoption
and ixgbe, which has no in-tree MDIO transport, are follow-ups —
ixgbe's LINKS speed decode rides with the #791 carrier lane).
The trait's MMD accessors are the transport the #794 EEE surface
rides: `eee_advertisement` / `eee_partner` /
`set_eee_advertisement` / `eee_status` over AN MMD 7.60–7.63,
decoded by the shared `eee_modes_from_mmd` /
`eee_mmd_adv_words` (100M/1G/2.5G — the same decode e1000, igb
and igc now delegate to). PHY-side `active` is the negotiated
intersection, ungated on link-up; `tx_lpi` is MAC-side and
reads `false` here. Realtek's internal PHYs keep the
paged-emulation advertisement path (`advertise_eee`).

Every wired PCIe family dual-publishes (issue #784). The capability-gated
frame-ring registration above is unchanged — stack-daemon and XDP consumers
depend on it — and alongside it each family's probe registers with
`narf_net::iface` through the shared helper in `narf_drivers_net_core::publish`
(`publish_netdev`, or `publish_netdev_with_context` for multi-instance
families — i40e, and since issue #795 e1000, igb, ixgbe, r8169,
forcedeth, and atheros, and since issue #1631 rtl8125, rtl8126,
rtl8127, rtl8139, tg3, and vmxnet3 — whose send path resolves its instance by
cookie). Each multi-instance family retains its probed controllers in
a `CONTROLLERS` vec (never shrunk, so cookies stay stable across
detaches), exposes indexed `controller(index)` /
`with_controller(index, f)` / `instance_count()` accessors, and
refuses a second probe of the same live PCI address while binding a
second function as a new instance. (The built-in mlx5, also #1631,
keeps its controllers in the same `CONTROLLERS` vec but publishes no
iface yet — its TX/RX datapath is still a stub — so it has no cookie
send path; the mlx5 module publishes through the module platform.) The iface
registration allocates a dynamic `eth%d` name from the central allocator;
hardcoded frame-ring names (`eth3`, `eth4`, per-chip labels) survive only as
pre-publication fallbacks. VMXNET3's `controller(index)` and `instance_count()`
address all instances; its existing `probed_controller()`, `with_controller(f)`
and `vmxnet3_ifname()` remain first-device diagnostic helpers. Each
`Vmxnet3Iface(Arc<Vmxnet3Nic>)` exposes that device's own rings, live carrier
and MAC. RX pumps, synchronous drains and link updates use the instance's
name; TX uses its stable registry cookie.

RX fan-out follows e1000's `dispatch_rx_frame`
contract, generalised in `publish::dispatch_rx`: each received frame is
dispatched to the kernel stack in place via `iface::on_rx_frame_from` — a
path whose XDP program may rewrite or resize the frame and whose classifier
may consume, drop or redirect it — and, only when a frame-ring consumer has
attached through the interface's `rx_ring()` (recorded via
`publish::note_rx_mirror_attached`), a pristine copy made *before* that
dispatch is mirrored to the ring. The mirror is an observer's copy: it
carries the raw hardware bytes regardless of the stack's verdict, a full
ring drops the mirror rather than the stack's packet, and no copy is made
while no consumer is attached. Each device runs exactly one RX/TX pump
pair, fed by the channel pair whose halves occupy the device's
`rx_ipc_ring`/`tx_ipc_ring` slots; a second pair draining the same
descriptor ring would mirror into a ring no consumer holds. Any future
detach path for a dual-published family (issue #789) must call
`publish::clear_rx_mirror_attached` for the interface's name when it
unregisters the interface: `eth%d` names are lowest-free-allocated and
reused, and a stale attach note would mirror frames into a re-probed
device's fresh ring before any consumer attaches. Scope note
(#789 USB-NIC remainder, resolved): this obligation covers
dual-published families only. The USB-NIC families (r8152, CDC-NCM,
CDC-ECM) are single-published — their pumps deliver via
`iface::on_rx_frame_from` directly and never call
`note_rx_mirror_attached`, and their `usb-rtl`/`usb-ncm`/`usb-ecm`
names cannot collide with the `eth%d` keys the mirror registry can
ever hold — so their detach paths owe no clear call. If a USB-NIC
family ever dual-publishes, the obligation attaches to its detach
paths at that point.

Carrier is a live signal, not a probe-time photograph (issue #791). A family
republishes its link sample on every transition it can observe, through the
observer that already runs: the LSC interrupt flags the RX pump on e1000 and
igb (the ISR records the cause and returns; the pump re-samples in task
context), i40e's admin-queue pump publishes each firmware link-status event,
and the polled datapaths (igc, ixgbe,
rtl8139, tg3, atheros, forcedeth, and the Realtek modules) re-read their
in-band link state in the RX pump and publish on change. Speed and duplex are
published only when the family's in-band state decodes them; a rate is never
guessed from the part number, and an in-band lower bound (e.g. Realtek's
≥1G bit) is published as that bound.

E1000 uses a 256-entry legacy TX ring with one slot reserved to distinguish
full from empty. Its zero-copy callback transfers DMA-buffer ownership into
the descriptor slot and returns after publication; ordered DD reclaim returns
completed buffers to the interface's shared pool. It honors `TxMeta::more` by
deferring TDT until the burst boundary, while a nearly-full ring forces a
doorbell. If the next multi-descriptor TSO packet cannot fit, e1000 publishes
the deferred partial batch before waiting for DD completions; it never waits
on descriptors hidden behind an unwritten TDT. RX has one hardware-ring
consumer path: both background and syscall-context drains run the same stack
dispatch and optional raw-frame mirror, so the frame-ring observer cannot
steal TCP packets. The background pump arms its IRQ waiter before the final DD
check, drains ready descriptors in bounded 64-frame batches without timer
pacing, and publishes all re-armed descriptors with one RDT doorbell per
batch. It retains a bounded polling fallback for lost or unavailable
interrupts. The shared completion vector starts with the legacy e1000 Linux
policy of 20,000 interrupts/second (ITR/EITR0 interval 195, about 50
microseconds) instead of generating an interrupt for every received frame.
Registering an e1000 opts that interface into the stack's bounded software GRO
path; the driver flushes held flows at RX-ring quiescence. GRO selection is
per-interface, so another NIC sharing the CPU bypasses GRO unless its own RX
poll loop also opts in and supplies a completion flush. The polled receive
pumps of vmxnet3, mlx4 and mlx5 opt in too and flush at the end of each pass,
before they sleep (`napi_complete_done`).

For Ethernet/IPv4/TCP, e1000 advertises a bounded 64 KiB TSO frame. The public
`TxContextDesc::ipv4_tso` constructor encodes the 8254x context descriptor;
the context is followed by extended data descriptors split at 4 KiB
boundaries. `DTYP_D` occupies lower-dword bit 20 (`TxDesc::cso` bit 4), and all
context/intermediate slots retain ownership through the final EOP/RS
descriptor's DD completion. IPv6 remains software-segmented, and e1000 does
not advertise standalone checksum offload.

The e1000 crate supports two mutually exclusive ownership profiles from the
same source. The default `e1000` facade feature registers the built-in probe at
`Stage::Subsys`; `e1000-module-only` keeps the implementation linked for shared
types/tests but suppresses that registration so an initramfs-loaded `e1000.ko`
can be the device's sole owner. The developer/CI-only `qemu-static-ipv4`
feature assigns the first registered NIC QEMU SLIRP's `10.0.2.15/24` lease and
`10.0.2.2` gateway at `Stage::Late`; production networking leaves address
selection to userspace.

IGC follows `~/git/linux` at `ecd997b0189a`, under
`drivers/net/ethernet/intel/igc/`. Each built-in I225/I226 function owns its
queues, interface, PHY/clock/control state, interrupt routes and PM/AER hooks.
Probe requires completed NVM auto-load, a valid unicast MAC, software/firmware
PHY ownership and acknowledged advanced queue enable. Blank-NVM IDs match,
but an invalid factory MAC fails probe; NVM programming is unsupported.
I220/I221 omit 2500 Mbps. Carrier, speed and duplex come from hardware.

Initial built-in and module IGC probes park inherited mastering/decode and
verify D0 before BAR sizing. Control MMIO is mapped before memory decode is
enabled; BME remains off through reset, allocation and ring programming.
Recovery/resume restores PCI state with BME masked before reset/reinitialization.
Only retained, programmed DMA rings precede the final BME grant. Activation
then enables global TCTL/RCTL before requesting individual TXDCTL/RXDCTL
queue enables, matching Linux's `igc_configure` ordering. Ring preparation
leaves heads/tails empty and never waits for an enable acknowledgement while
the engines are parked. Every active ring's length and empty indices are
checked before BME; receive tails are published only after all queues
acknowledge. Built-in probe, recovery/resume and the module share activation.
A failed probe parks the function; failed quiescence still retains uncertain DMA.
Queue preparation, activation and shutdown preserve TCTL reserved reset fields
through read-modify-write; preparing transmit clears the enable and SWXOFF
command bits while setting collision/padding policy. This applies to built-in
and module initialization and their recovery paths.
Shared queue initialization rejects invalid ring geometry or failed base,
length, SRRCTL and TX writeback-mode readbacks before queue enable. TX head
writeback is disabled: terminal descriptor DD remains the completion authority.
Advanced one-buffer RX programs a 2048-byte packet buffer, 256-byte header
size and SRRCTL drop enable at bit31, with reserved bit28 clear.

Built-in IGC registration opts the interface into the stack's software GRO
(Linux `NETIF_F_GRO`, `napi_gro_receive`). Each queue's receive task is pinned
to the CPU its MSI-X vector is steered to (Linux NAPI polls where the
interrupt landed), is classified `WorkKind::SoftIrq`, and flushes that CPU's
held flows when its ring is empty and its vector re-armed, the
`napi_complete_done` point. The receive task is `narf_net::napi`'s
softirq-context pump (net spec §3, "Receive pumps in softirq context"):
Interactive class, one bounded `softirq_run` per interrupt, the vector
re-enabled (ITR update, then EIMS) only when a poll leaves the ring empty,
and a Default-class deferral task on the same CPU for work left after the
softirq bound. The igb, e1000, e100, genet and Atlantic (its PTP queue too) receive
pumps follow the same model. The pump of a NIC with a vector but
without softirq bounds (i40e, r8169, rtl8125) is an irq thread of that vector;
the pumps of a NIC that polls (atheros, forcedeth, ixgbe, mlx4, mlx5, rtl8126,
rtl8127, rtl8139, tg3, vmxnet3) share one CPU for the device, picked when it
comes up. `narf_net::napi::PollGate` keeps a pump out while reset, suspend or
resume runs on another CPU. Transmit consumers, link, service and recovery
tasks run on any CPU. The frame-ring transmit consumer and the 10 ms
maintenance worker have no queue locality and are spawned with
`TaskSpec::kernel_any()`, never on the boot CPU by default.

IGC queue state is per queue, as each Linux `igc_q_vector` owns its `igc_ring`
pair: the poll and transmit paths reach queue `q` through its own slot in the
driver's `QueueSet` (the queue handle, re-read by a poll only after a
reconfiguration, its operation count, and its drop and refusal counters,
which `stats` sums), and select a frame's transmit queue from the RSS
function published as a seqlock of atomic words. No device-wide lock is taken
per packet; the whole queue set and its lock are for configuration paths,
which replace it only after `stop` has waited for every queue's operations
to end (`igc_down` disabling each queue's NAPI and transmit).

IGC buffers are per queue and sized from that queue's rings, never from a
link speed or a fixed count. Each `Queue` owns a TX pool of `MAX_TSO`-byte
buffers whose bound is the frames its ring can hold in flight
(`tx_count - 1`: one descriptor per frame at least, one slot reserved). It
starts with the ring's worth of worst-case frames (`tx_count / DESC_NEEDED`)
and grows one buffer at a time on the copy path only while the buffers it
owns (free plus posted) are below that bound, so demand sets the working set
and the steady state allocates nothing. Probe and every queue resize publish
these pools to the stack in queue order; completion and refusal return a
buffer to the pool of the ring that held it, with no interface lookup. When
`try_xmit_copy` finds the pool empty at its bound the ring is full of this
queue's frames: the queue is stopped (`TxQueue::refused`, `Busy`) and the
reclaim that returns a buffer wakes it. The ordinary send hook copies into
the same pool and drops at the bound, as it does on a full ring. Each queue
also owns an RX pool of one spare 2048-byte buffer per RX slot: `receive`
re-arms a slot from it (never from the page allocator under the RX lock), the
receive task returns each buffer after dispatch (Linux `igc_reuse_rx_page`),
and tops the pool back up in task context when consumers kept buffers. A
frame that finds no spare is dropped, its own buffer re-arms the slot, and it
counts in `rx_queue_N_alloc_failed`. `ethtool -S` reports
`tx_queue_N_pool_free`, `tx_queue_N_pool_limit`, `tx_queue_N_pool_misses`,
`rx_queue_N_pool_free` and `rx_queue_N_pool_misses`.

IGC interrupt moderation follows Linux `rx_itr_setting`: the default
`coalesce_us` is 3 (`IGC_DEFAULT_ITR`, dynamic conservative) and 1 is dynamic.
In those modes each queue vector starts at `IGC_START_ITR` (648) and its
receive task applies `igc_update_ring_itr` as it re-arms the vector: the
interval follows the larger mean frame of the RX and TX work since the last
re-arm, conservative mode never drops below `IGC_20K_ITR`, 10/100 Mb/s links
use `IGC_4K_ITR`, and EITR is written only when the interval changes. Any
other `coalesce_us` is a fixed interval.

### Transmit-queue contract (`narf_net::txq`)

A multi-queue driver that wants the stack to wait for transmit room, instead
of dropping what a full ring cannot take, implements
`narf_net::txq::TxBackpressure` and installs it with
`narf_net::iface::set_tx_backpressure(name, driver)`. A driver that does not
keeps today's behaviour: every frame goes through its send hook and a full
ring drops. The contract is per transmit queue; no device-wide or global
state is involved.

The driver supplies, per device:

| Method | Meaning |
| --- | --- |
| `tx_queue_count()` | number of transmit queues |
| `tx_queue(q)` | that queue's `Arc<TxQueue>` |
| `tx_select_queue(frame)` | the queue a flow maps to (`ndo_select_queue`); a pure function of the flow |
| `tx_link_speed_mbps()` | negotiated speed, 0 if unknown |
| `try_xmit(q, frame, meta)` / `try_xmit_copy(q, bytes, meta)` | offer a frame to queue `q`; `Err(Busy)` while the queue is stopped or the frame does not fit, `Err(Dropped)` if it can never be sent |
| `tx_select_queue_skb(frame, TxSkbInfo { priority, rx_queue })` | `netdev_core_pick_tx` with `skb->priority` and `skb_get_rx_queue`; default `tx_select_queue(frame)` |
| `try_xmit_requeue(q, frame, meta)` | the qdisc's `dev_hard_start_xmit`: as `try_xmit`, but `Err((Busy, Some(frame)))` hands the frame back to be requeued; default `try_xmit` (a busy frame is lost) |
| `tx_uses_picked_queue()` | `true`: a frame that finds its queue running goes to `try_xmit_requeue` / `try_xmit_copy` on the queue the stack picked (`skb->queue_mapping`); default `false`: the ordinary send hooks, which pick again |

and creates one `TxQueue::new(TxQueueGeometry { ring_len, max_frame_descs })`
per ring (`TxQueue::with_bql(..)` when its Linux original reports bytes to
byte queue limits, as igc does), from the ring's real length and the most descriptors one frame can
consume on that device (Linux `DESC_NEEDED`). The stop threshold is
`max_frame_descs` free descriptors and the wake threshold twice that
(`netif_txq_maybe_stop` / `netif_txq_completed_wake`, igc
`igc_maybe_stop_tx` / `TX_WAKE_THRESHOLD`), both bounded by `ring_len - 1`.
Nothing is sized for a particular link speed.

The driver then calls, on that `TxQueue`:

| Call | When | Linux |
| --- | --- | --- |
| `sent(bytes, free)` | after posting any frame; `free` re-reads the free descriptors | `netdev_tx_sent_queue` + `netif_txq_maybe_stop` |
| `refused()` | a `try_xmit` frame that fits an empty ring found no room; return `Busy` | `NETDEV_TX_BUSY` |
| `completed(pkts, bytes, free)` | once per reclaim batch | `netif_txq_completed_wake` |
| `run_wakeups()` | from the completion context after a reclaim batch and from a periodic task, holding no queue lock | `__netif_schedule` / `tcp_tsq_handler` |
| `reset()` | after a ring reset discarded its frames | `netdev_tx_reset_queue` |
| `netdev_tx_sent_queue(bytes)` | a frame posted outside `sent` that Linux reports to BQL (igc's XSK frames, the launch-time filler) | `netdev_tx_sent_queue` |

On a `with_bql` queue `sent` and `completed` also feed its `struct dql`
(`narf_net::dql::Dql`, `lib/dynamic_queue_limits.c`): a frame that leaves
`dql_avail` negative stops the queue for the stack
(`__QUEUE_STATE_STACK_XOFF`; `TxQueue::xmit_stopped()` is
`netif_xmit_stopped`, `is_stopped()` stays the driver's
`netif_tx_queue_stopped`), and the completion that gives room back clears it
and schedules the wake pass. `reset` clears it and `dql_reset`s. Every queue
exposes its `dql()` as `/sys/class/net/<dev>/queues/tx-<n>/byte_queue_limits/`
(`hold_time`, `inflight`, `limit`, `limit_max`, `limit_min`, `stall_cnt`,
`stall_max`, `stall_thrs`); the qdisc bulks up to `dql_avail` bytes.

A driver whose Linux original stops and wakes the queue itself, at its own
thresholds, calls `stop()` and `wake()` where Linux calls them instead of
`sent` / `completed` (the geometry's thresholds are then unused), and still
runs the wake pass:

| Call | When | Linux |
| --- | --- | --- |
| `stop()` | the driver's stop decision; idempotent, counts nothing | `netif_tx_stop_queue` |
| `wake() -> bool` | the driver's wake decision; `true` (and one `restarts` count, the wake pass scheduled) only when the queue was stopped | `netif_tx_wake_queue` (after `__netif_subqueue_stopped`) |

A frame larger than an empty ring (`!fits_empty_ring(descs)`) must be an
error, never `Busy`. A refused frame's buffer must be returned the way a
completed frame's is, not freed. `try_xmit_copy` carries the connection's
charge for the frame the driver builds.

Every frame that is not new TCP data goes through the queue's qdisc
(`TxQueue`, Linux's default `pfifo_fast` under `mq`): the stack picks the
queue (`tx_select_queue_skb`); an empty qdisc whose run the sender takes
sends at once (`TCQ_F_NOLOCK`: `nolock_qdisc_is_empty` + `qdisc_run_begin`,
`TCQ_F_CAN_BYPASS`); otherwise the frame is enqueued in band
`PRIO2BAND[priority & 15]` (three bands, `tx_queue_len` frames each, a full
band drops: `NET_XMIT_DROP`). A busy refusal, or a bypassing frame that
finds the queue stopped, is requeued at the head (`dev_requeue_skb`): a
`try_xmit_requeue` that hands it back, or an ordinary-hook refusal from a
driver that stopped its queue. `run_wakeups` runs the qdisc first
(`qdisc_run`, one runner at a time, stopping at a stopped queue or a busy
refusal) and then resumes waiting connections. What a run cannot finish —
a busy refusal on a queue the driver did not stop, a contended run, the
`dev_tx_weight` quota (`txq::DEV_TX_WEIGHT`, 64 frames) spent — sets
`__QDISC_STATE_MISSED`, and `qdisc_run_end` schedules the qdisc
(`TxQueue::netif_schedule`, `__netif_schedule`) on the CPU's output queue;
`txq::net_tx_action(cpu)`, a work on that CPU's `system_highpri_wq` pool
(NARF's `NET_TX_SOFTIRQ`), runs it again. A stopped queue is marked
draining instead (`qdisc_maybe_clear_missed`) and runs at the driver's
wake. A deactivated queue is never scheduled. No send path
offers a frame to a stopped queue (`netif_xmit_frozen_or_stopped`);
`PACKET_QDISC_BYPASS` frames skip the qdisc and are refused on a stopped
queue (`__dev_direct_xmit`). A queue the driver replaced has its qdisc reset
the next time it runs. `qdisc_len()`, `qdisc_drops()` and
`qdisc_requeues()` report `qlen`, `drops` and `requeues`. `deactivate()` /
`activate()` are `dev_deactivate` / `dev_activate` (`noop_qdisc` while
deactivated: a frame offered is dropped and counted in `tx_dropped`, and
the sender sees success, `NET_XMIT_CN`; what waited is dropped); a queue
starts active. The core's link watch drives them for every device with the
contract: a carrier change the driver reports (`iface::set_link_metadata*`)
on an up device is `linkwatch_do_dev` (`txq::dev_activate` with carrier,
`txq::dev_deactivate` without, before NETDEV_CHANGE), `dev_close`
deactivates after NETDEV_GOING_DOWN, `dev_open` activates if the device has
carrier, and `set_tx_backpressure` on an up device gives the new queues the
device's state. A driver that never reported carrier counts as having it
(`NetIfaceEntry::carrier_known`). A driver need not call them itself.

`tc qdisc` (rtnetlink `RTM_NEWQDISC` / `RTM_DELQDISC` / `RTM_GETQDISC` dumps,
`net/src/netlink_route/tc.rs`, `sch_api.c`'s `__tc_modify_qdisc` /
`__tc_get_qdisc` / `tc_fill_qdisc`) shows and changes these qdiscs: a
multi-queue device's root `mq` (handle 0 by default; `txq::root_qdisc`)
with each queue's qdisc in class `<mq>:<n + 1>`, a single-queue device's
queue qdisc at the root. Kinds: `pfifo_fast`, `pfifo` (`limit`, default
`tx_queue_len`), `noqueue` (root only; never queues: a stopped queue or a
down device drops), and `mq` (root of a multi-queue device). Deleting a
class's qdisc leaves `noop_qdisc` there; deleting the root restores the
default tree. A root `pfifo` / `pfifo_fast` on a multi-queue device (one
qdisc shared by every queue) is `-EOPNOTSUPP`. Each queue reports its kind,
handle, limit and `qdisc_stats()` (bytes / packets that left it, qlen,
backlog, drops, requeues). `IFLA_TXQLEN` in `RTM_SETLINK`
(`iface::change_tx_queue_len`, `netif_change_tx_queue_len`) resizes the
`pfifo_fast` bands; `IFLA_QDISC` is the root's kind.

`TxQueue::stopped_too_long(now, threshold)` lets the driver's periodic task
report a queue that stays stopped; igc logs one rate-limited line after a
second and exports `tx_queue_N_busy`, `tx_queue_N_stopped_long`,
`tcp_tx_refusal_storms`, `tcp_tx_long_waits` and `tcp_tx_pool_empty` in
`ethtool -S`. An owned `Frame` may carry a connection's byte charge; it is
released when the `Frame` is destroyed, so a driver must keep a posted frame
alive until its descriptors complete and must drop the frames of a reset
ring.

IGC is the first implementation: `MAX_FRAME_DESCS` is 20 (a 64 KiB frame
split at 4 KiB boundaries, one context descriptor, two for the launch-time
workaround), each `Queue` owns its `TxQueue`, reclaim reports once per batch
under the queue's transmit lock, the per-queue receive task runs the wake
pass after each poll and the 10 ms maintenance task runs it as well.
`tx_queue_N_restart` counts wakes. `IgcError::TxBusy` is never counted in
`tx_rejected`.

Atlantic (aqc1xx) uses `stop()` / `wake()`: one persistent `TxQueue` per
`netdev_queue` (32, `alloc_etherdev_mq`), bound to each TX ring
(`AQ_NIC_RING2QMAP`) when the queues start and replaced only when the ring
size changes; `aq_nic_xmit` stops it before the map once
`avail <= AQ_CFG_SKB_FRAGS_MAX` (32) and `aq_vec_poll` wakes it after the
clean once `avail > AQ_CFG_RESTART_DESC_THRES` (64), counting
`queue_restarts`; the vector's poll runs the wake pass. `try_xmit_copy`
copies into a frame that carries the charge until the clean. It sets
`tx_uses_picked_queue`, so every frame goes to the queue the stack picked
(`tx_select_queue_skb` is `netdev_pick_tx` → `skb_tx_hash` with
`skb->priority` and a recorded RX queue), and `try_xmit_requeue` hands a
`NETDEV_TX_BUSY` frame back. A registered device's queues each get a
zero-copy pool (`txds / (AQ_CFG_SKB_FRAGS_MAX + 1)` buffers of 64 KiB,
published with `enable_zero_copy_tx_context` when the queues start); the
clean returns a pool buffer to its ring's pool. Carrier on / off call
`TxQueue::activate` / `deactivate` (`dev_activate` / `dev_deactivate`).

Not implemented: the adaptive per-queue byte limit of
`lib/dynamic_queue_limits.c` (BQL). `sent`/`completed` already carry the
bytes and packets it needs.

TX watchdogs (igc, igb, ixgbe, e1000, forcedeth, r8169) compare ages as
Linux `time_after` does: a frame stamped after the watchdog sampled the clock
has age zero. The sample is taken before the queue lock, so a concurrent
sender's stamp can be the later of the two.

IGC completion writeback must progress for a single packet with hardware
interrupt timers unavailable. TX uses WTHRESH`0` with RS on each packet's
terminal descriptor; RX uses WTHRESH`1` (zero is not an immediate-writeback
mode). Software descriptor publication and receive draining remain batched.
This applies to built-in, module, reset/recovery and resume through shared
queue preparation. EITR still controls interrupt moderation. The first TX
timeout also records a read-only CPU page-table walk for both rings, the
physical and translated addresses, PAT selection and MTRR default register.
These are diagnostic evidence, never completion or safe-reuse authority.
The selected PAT entry alone does not establish the effective memory type
when variable MTRRs override it. No live cache flush or alternate RAM alias
is introduced. Hardware acceptance and throughput measurements remain open.
If that timeout enters recovery, a second snapshot counts descriptor DD bits
and samples retained RX-buffer prefixes after the existing device-wide DMA
drain succeeds, before reset clears the rings. UMEM leases are skipped. No
payload is read if the drain fails. Nonzero prefixes can include earlier
traffic in reused buffers; the paired software counters and pre-stop sample
are needed to interpret them. Neither snapshot authorizes buffer reuse.

Before enabling queues, the built-in driver clears PCIe Device Control's
No Snoop Enable bit and verifies the readback, including after recovery or
resume restores PCI state. Its cached coherent rings require snooped DMA.
Other Device Control fields are preserved; Device Status RW1C bits are not
acknowledged by this write. Missing/unresponsive configuration or a failed
readback prevents queue enable. This does not establish coherence for an
otherwise non-coherent platform interconnect.

Each function supports 1–4 queue pairs, initially bounded by online CPUs, with
independent 64–4096-entry TX/RX rings (multiples of eight). The initial size is
256 entries. MSI-X entry 0 handles other causes and entries 1–4 route queue
pairs independently; reduced vector availability shares routes or uses the
bounded poll fallback. RX workers are pinned to the selected online CPUs.
x86_64 MSI-X destinations follow their APIC IDs; aarch64 currently uses the
ITS's BSP collection while workers retain CPU affinity. Queue waiters arm
before DD inspection, rearm/recheck before parking, and have a 10-ms fallback.
A 40-byte Toeplitz key and 128-entry RETA steer RX and stable TX selection.
Owned-frame callbacks carry a device cookie, avoiding first-controller state.

`Igc::submit_frame(Frame, TxMeta)` transfers DMA ownership asynchronously.
It validates complete headers before publication, emits advanced contexts for
TCP/UDP checksums, SCTP CRC32c, IPv4/IPv6 TCP segmentation (up to 65535 bytes)
and VLAN insertion, and splits data descriptors at 4-KiB boundaries. Final
EOP/RS DD releases the entire packet. Batches flush on burst boundaries, ring
pressure or maintenance. IPv6 extension/fragment offloads and stacked VLAN
offloads are rejected. RX bounds DD/EOP chains, retains partial jumbo assembly
across budgets, reconstructs stripped VLANs, and reports queue/RSS/checksum
metadata. MTU is 68–9216; TSN and direct UMEM queues require MTU at most 1500.
Hardware waits never retain a queue or global spinlock.

`iface::DeviceControl::nic()` exposes the typed `net::nic::NicControl` API:
ring/channel/RSS/coalescing configuration, link advertising/forced 10/100,
pause negotiation, EEE, wake policy, cumulative hardware/per-queue counters,
register snapshots, read-only bounded NVM access, diagnostics and link restart.
The netdev counters follow Linux `igc_update_stats`: each queue's RQDPC and
MPC add to `rx_fifo_errors` (`iface::note_rx_fifo_errors`), MPC alone is
`rx_missed_errors` (`iface::note_rx_missed`), CRCERRS counts toward
`rx_errors` (`iface::note_rx_crc_error`), and `rx_over_errors` stays 0.
The Linux ethtool ioctl bridge supplies these controls, names/stats, channel
and ring queries, timestamp capabilities and Ethernet/VLAN-priority receive
flow rules. EtherType (eight), destination-MAC (available RARs) and VLAN
priority (eight) filters target live queues; unsupported combined/partial
matches are rejected. MAC/MTU/receive-mode updates reach hardware before
registry commit. Initial all-multicast acceptance is explicit because not all
IPv6 multicast joins have per-interface bookkeeping.

The adjustable I225/I226 PHC is registered as `/dev/ptpN`. Clock get/set,
frequency/offset adjustment, timestamp configuration, capability queries and
system/device sampling use checked interfaces. Driver reset and PM preserve
clock time and frequency. RX timestamp prefixes are stripped and corrected
for link latency; TX has four exclusive register slots, timeout quarantine and
completion/cancellation reports. Native `Frame::tx_timing()` and
`RxMeta::timestamp_ns` expose timing. AF_PACKET `SO_TIMESTAMPING` additionally
delivers RX raw hardware times and TX `MSG_ERRQUEUE` reports with Linux cmsg
layouts. Mutating PHC syscalls require a writable fd and `CAP_SYS_TIME`.
`SIOCSHWTSTAMP` requires `CAP_NET_ADMIN`; effective RX filtering is ALL.

`TrafficSchedule` programs Qbv gates, Qav credit shapers on queues 0/1 and
per-queue launch times. Only one contiguous gate window per queue is
representable; invalid schedules fail before MMIO. CBS sendSlope/lowCredit are
validated but not independently programmable by this silicon. Launch times
use PHC nanoseconds, support the current/next cycle and include Linux's empty
frame workaround; out-of-horizon and near-boundary requests fail explicitly.
MAC Merge sends/receives SMD verify/response frames, retries verification at
most three times, resets verification on link loss and only activates TX
preemption after verification or an explicit administrative override.
Clock steps are refused while a TSN schedule is active. These scheduling and
MAC Merge controls are exposed through both the native typed API and Linux
`NETLINK_ROUTE` `tc` (`taprio`, `cbs`, `etf`), `SO_TXTIME`/`SCM_TXTIME`, and
`NETLINK_GENERIC` `ethtool` MAC Merge (`ETHTOOL_MSG_MM_GET`/`SET`).
Reconfiguration drains the previous queues. Permanently closed queues reject
new TX, including during the transition to a future base time, so an impossible
completion cannot trigger a watchdog reset or retain submitted DMA indefinitely.

Native XDP runs on completed DMA packets before software claims/protocol
allocation; PASS is not executed a second time in the stack. TX reuses owned
frames, and redirect/broadcast actions finish after locks release. Both
`AF_BYPASS` (capability/ring API) and `AF_XDP` (user-page `XDP_UMEM_REG` +
shared `mmap` FILL/RX/TX/COMPLETION rings) can request direct UMEM queues with
`XDP_ZEROCOPY` (flag 4). Each UMEM frame has exclusive DMA ownership, and
duplicate FILL/TX indices cannot alias outstanding DMA. TX completion follows
final DD; reset and detach require a proven device-wide fence. Direct queues
exclude software claims on that interface, reject RX timestamp-prefix mode, and
retain their UMEM/socket and exclusive queue claim across failures. Failed
attachment closes the socket until recovery detaches it; RX backpressure
recycles unpublished buffers rather than losing their indices.

Admin up/down, multiple controllers, PCI removal, AER recovery, watchdog
reset, S3 and runtime D3hot are integrated. Suspend programs requested Linux
WAKE_PHY/UCAST/MCAST/BCAST/MAGIC policy and PME, retaining PHY power when wake
is armed. Failed drain/reset never releases DMA. Removal withdraws published
interfaces, clocks, PM/AER hooks and handlers; vectors and allocations release
only after successful drain. The `.ko` now shares the reset/PHY/queue protocol
and provides an advanced-descriptor copy datapath through the device C ABI,
with an exit drain and explicit DMA retention on failed teardown. Its current
C transmit callback receives its device token through
`narf_netif_register_with_context`; both e1000 and IGC modules keep separate
BAR/DMA handles, ring cursors, interface indices and TX serialization per
function. Each module image retains up to 32 states without an allocator.
Failed probes consume a state until unload; exhaustion returns `ENOSPC`
without changing an existing device. Module control/offload parity is not claimed.

Physical acceptance remains open on the host I225-V (`0000:0e:00.0`,
`8086:15f3`, revision 01): probe/IRQ routing; negotiated speeds and replug;
bidirectional IPv4/IPv6, checksum/TSO/SCTP verification at a peer; VLAN/jumbo
and queue pressure; PHC accuracy and packet timestamps; gate/shaper/preemption
behavior; direct UMEM traffic; WoL/runtime PM, AER/unplug and S3 under traffic.
Native Rust register/DMA/ABI tests establish software behavior, not electrical
link, timing accuracy or motherboard acceptance.

IGB is the sole owner of the I210/I211/82576/I350 PCI IDs listed by
`igb::SUPPORTED_DEVICE_IDS`; the legacy e1000 driver must not claim them. Its
single queue uses 256 advanced one-buffer RX descriptors and an 8-entry
advanced TX ring with one sentinel slot. `SRRCTL` selects `ADV_ONEBUF`, and
both `TXDCTL0` and `RXDCTL0` must reflect `QUEUE_ENABLE` before traffic starts.
Queue-0 RX, TX, and other causes share MSI-X entry 0 through the extended
`EIMS`/`EIMC`, `EIAC`/`EIAM`, `EITR0`, `IVAR0`, and `IVAR_MISC` registers;
interrupt causes are acknowledged through the low `ICR` at 0x00c0. TX posting
is serialized only through descriptor reservation and doorbell publication;
each slot owns a persistent copy buffer, so a timeout cannot free DMA memory
still referenced by hardware.
No `IrqSafeSpinLock` spans the responsive DD wait, because its sleep pump may
process RX and synchronously transmit an ARP-released packet. Per-slot
generations make such a waiter observe ordered reclaim and safe reuse. The
RX drain has a nonblocking reentrancy gate so a transmit wait's sleep pump
cannot recursively acquire the descriptor locks held by its outer RX callback.
The global controller guard is released before invoking that callback for the
same reason: ARP resolution may synchronously re-enter the transmit hook.
The driver does not advertise checksum or segmentation offloads until it emits
the required context-plus-data descriptor sequence.

IGB multi-queue, RSS, VLAN, WoL, ethtool, and PM surface: the per-queue
register windows are the Linux `E1000_RDBAL/TDBAL` family (0x100 stride for
queues 0..3, compact 0x40 stride for queues 4..7), with per-device queue caps
(I211 2, I210/82575 4, I350/82576 8) and the SR-IOV interaction (I350 with VFs
1, 82576 with VFs 2), queue pairing when queues exceed half the maximum, and
IVAR routing in both the 82576 column-major and 82580+ row-major schemes with
per-vector EITR. RSS programs the 40-byte key into RSSRK, the 128-entry
indirection table into RETA (4 little-endian entries per word, 82576+SR-IOV
shift 3), and MRQC hash fields plus the RSS-MQ / VMDq / VMDq+RSS-MQ modes;
the RX descriptor lower word then carries the hash (RXCSUM PCSD) for
hash-to-queue steering. VLAN RX filtering is the 128-word VFTA (VID/32 word,
VID%32 bit, VID 0 restored by default, promiscuous mode sets all words);
the RX descriptor VP bit gates the tag decode, software stripping deletes the
4 TPID/TCI bytes, and TX insertion pairs a context descriptor (tag in
bits[31:16] of `vlan_macip_lens`) with its data descriptor, whose reclaim
completes the context only once the data descriptor shows DD. WoL uses
WUC/WUFC/WUS with the port-A-or-NVM-APME support gates and the suspend
program (runtime suspend arms link-change only, system suspend arms the
caller's filters minus link-change when the link is up, an empty armed set
powers the link down). The ethtool surface is a driver-local read struct
(drvinfo, forced-link settings, ring parameters, EITR coalesce, pause
parameters, WoL, RSS sizes, live RX/TX counters). ethtool sets the WoL
filters that the suspend program arms (`igb_set_wol`); the port-A-or-APME
gate, the 82576 and I350 NVM words and the I350 boards that start with WoL
off are `igb/nvm.rs`. `sleep.rs` holds the filters and the suspend program;
`igb.ko` compiles both files too.
Suspend masks interrupts, disables queue 0, and arms WoL or stops DMA and
powers the PHY down; resume clears WUS, programs the station address, the
link settings, the VLAN filter and the rings again, for D3 may have reset
them, re-kicks the PHY, restores RCTL/TCTL, re-runs the ENABLE handshake, and
unmasks MSI-X. Detach masks and disables,
clears WoL, drops the ISR MMIO base, gates the datapath, publishes link down,
clears the RX-mirror attach note, and unregisters the interface. Live
bring-up still arms queue 0 only and programs neither MRQC nor VFTA: the
multi-queue activation and filter opt-in await a multi-queue test profile,
and the iface offload advertisement stays off. SR-IOV/VMDq is not in this
surface (VF mailbox, VMDq pools, and VF MAC filtering are a separate lane,
filed as a follow-up issue); the queue-cap interaction with VFs above is
encoded so that lane starts from the correct limits.

### 3.1 i40e runtime profile

Each X710/XL710/XXV710/X722 PF negotiates 1–8 64-entry TX/RX pairs.
The count is the largest power of two bounded by online CPUs, the PF's queue
allocation, HMC capacity, firmware RX/TX/RSS capabilities, available MSI-X table
entries and host IRQ vectors. Entry 0 delivers admin/fatal causes; entry N+1
links PF-relative RX queue N to TX queue N. A single contiguous TC0 VSI map,
52-byte Toeplitz key and balanced 128/512-entry RSS table describe the same
queue set. X710 uses PF key/LUT registers; X722 uses per-VSI AQ key/LUT commands.
RSS selects non-tunnel IPv4/IPv6 TCP/UDP traffic; other traffic uses queue 0.
TX selects a stable queue from packet addresses/ports, preserving flow ordering
across submitting CPUs; fragments use addresses only.

Each pair has its own lock, completion worker, MSI-X route and TX watchdog.
Workers prefer separate online CPUs. On x86, MSI-X targets the corresponding
APIC when addressable; the current aarch64 ITS exposes only collection 0,
so IRQs target the BSP while workers can run on other CPUs. The existing
single SPSC frame-ring ABI remains usable: RX workers serialize only delivery
into the shared IPC producer, and the TX worker steers frames to hardware
queues. `I40eNic::queue_count()` reports the negotiated hardware count.

Hard IRQs mask/record; bounded executor drains rearm after inspecting completions.
Waits snapshot interrupt counters before checking queues. Timers recover lost
interrupts (10 ms queue, 100 ms admin); 250 ms without TX progress fails the PF.
Link changes trigger an asynchronous AQ refresh with a retained retry intent.

`I40eNic::transmit_with_meta(bytes, TxMeta)` returns on descriptor publication,
with an owned DMA copy retained until EOP completion. `transmit` submits plain
frames with the same asynchronous completion semantics. Ring-full returns
without publishing a partial packet; the IPC TX task retains its frame while
waiting for credits. `dropped_frames()` returns rejected TX and dropped RX
counts. A full RX IPC ring drops incoming frames while completion handling
continues. Hardware checksum results travel in `Frame::rx_meta`.

`Interface::offloads` and `HwNic::caps` advertise TCP/UDP checksums for
unfragmented IPv4 and IPv6 without extension headers, RX checksum reporting,
and TCP TSO up to 65,535 Ethernet bytes. MSS is at least 64; each segment's
IP packet must fit the programmed MTU (1500 at probe, up to 9706). IPv4/TCP options and up to two in-band VLAN tags
are accepted. Offload packets use exact IP lengths without Ethernet padding.
The driver builds pseudoheader seeds and TSO contexts; the caller need not
produce Linux `CHECKSUM_PARTIAL` headers. Malformed lengths, IP fragments,
tunnels, IPv6 extensions, SYN/RST/URG TSO, and VLAN insertion requests are
rejected. Probe configures the existing VSI to retain VLAN headers and refuses
a preassigned port VLAN. RX checksum credit requires a known, non-tunnelled
TCP/UDP PTYPE and valid parser/checksum status. Multi-buffer RX packets are
dropped through EOF; checksum failures are delivered for software verification.

TX head writeback is checked against the submitted interval before returning
credits or freeing DMA. AQ cancellation/timeout, watchdog expiry and fatal
hardware causes stop new submissions and report link down. A supervisor
withdraws hardware publication, waits for every bounded worker lease, masks and
synchronizes interrupts, then waits asynchronously for PF/global reset and NVM
readiness. Only confirmed reset permits discarding outstanding TX DMA and
clearing descriptor/completion state. The same initialization path rediscovers
VSI IDs/queue-set handles and restores AQ, HMC, queue contexts, VLAN policy,
RSS, filters, MSI-X and link reporting before publishing a new generation.
Queue count, MAC, registered interface and IPC endpoints remain stable; resource
shrinkage or a changed MAC fails the rebuild instead of silently changing them.
A recovery rebuild re-applies the programmed MTU: the queue pairs survive the
rebuild, so their stored `rxmax` is what `configure` writes back.

`I40eNic::recovery_status()` reports recovery activity, generation (successful
rebuild count), failed attempts and the last rebuild error. Failed attempts
retain all DMA and retry with 100 ms–30 s capped exponential backoff. The TX
worker retains an unsubmitted IPC frame through recovery; packets already
submitted whose completion was lost are discarded and counted in
`dropped_frames().0`, never replayed. Completion watchdogs reset at generation
changes. Firmware setup commands use bounded responsive polling; reset waits
release the executor between samples. No IRQ-disabling guard crosses an await.

All DMA allocations are owned before publication. Final teardown
masks/disables MSI-X, removes and synchronizes handlers, then waits for PF reset
before freeing DMA; failed final reset quarantines those allocations.
Coherent DMA barriers include outer-shareable ordering on aarch64. Extra VSIs,
DCB, tunnels and VLAN insertion are outside this profile.

Memory-backed firmware tests exercise real AQ commands, multiqueue/RSS setup,
failed reset DMA retention, failed rebuild retry, stable publication/IPC and
post-recovery traffic without touching a physical NIC. Physical reset recovery
and packet distribution still require validation on a dedicated test adapter.

### 3.2 Realtek family feature surface

The `narf-drivers-net-realtek` crate (`r8169` + `rtl8125` + `rtl8126` +
`rtl8127`) implements the Linux compared feature set for the family, as
several driver-local pieces plus one shared model in `features.rs`. No
shared TX-path code is touched; each driver's `transmit` parses the
frame itself and builds its descriptors from the shared builders.

- **MAC version decode.** Each driver decodes its MAC version from
  the reset-default TxConfig XID (`(TxConfig >> 20) & 0xfcf`,
  first-match against Linux's `rtl_chip_infos` table order) before
  overwriting TCR. The version selects the TX offload layout
  (v1 on VER_02..06 and VER_10..17, v2 otherwise, including unknown
  XIDs per Linux's default arm), the jumbo maximum, the EEE LPI
  capabilities, and the WoL PME register.
- **TX offload.** `Interface::offloads` and `HwNic::caps` advertise
  TX checksum (TCP/UDP, IPv4/IPv6), RX checksum reporting, TSO up
  to the 16 KiB TX slot buffer, and VLAN insertion on all four
  drivers. The v2 checksum layout is IP/TCP/UDP checksum bits +
  TCPHO in word1; v2 TSO is GTSENV + GTTCPHO in word0 and, on r8169,
  the MSS alone in word1 (Linux `rtl8169_tso_csum_v2`, one shared
  builder for the whole family); the v1 layout carries LSO + MSS + csum
  bits in word0. r8169 finishes the L4 checksum in software for
  frames shorter than ETH_ZLEN, for TCPHO > 0x3ff and on VER_34
  (Linux `rtl8169_features_check` → `skb_checksum_help`). The transport offset comes from
  a driver-local frame parser (Ethernet + up to two VLAN tags,
  IPv4 IHL, IPv6 fixed header + Hop-by-Hop / Routing / Fragment /
  Destination Options / AH / Mobility headers); fragmented frames,
  non-IP frames, truncated frames, SCTP, and MSS/offset overflows
  are rejected as `UnsupportedOffload`, never programmed with a
  guessed offset.
- **RX checksum.** The RX pump decodes the chip-returned word0
  with Linux's PID/fail rule (checksum trusted only when exactly
  one protocol-ID bit is set and no fail bit is set) and reports
  it in `Frame::rx_meta` (`csum_l3` / `csum_l4` on `Ok`, clear
  otherwise so the stack re-checks).
- **VLAN.** TX insertion is always available via
  `TxMeta::vlan_tag`. RX stripping stays OFF: `Frame::rx_meta`
  has no VLAN-tag field, so stripping would discard tags the
  stack needs; tags stay in the frame for the stack to parse.
- **Jumbo.** RX buffers are 16 KiB − 1 and TX slots 16 KiB. On
  r8169, RxMaxSize is Linux's 16384 and MaxTxPacketSize is EarlySize
  0x27 on evl-up parts (TxPacketMax 0x3f before; VER_31..33 jumbo
  override), with TXCFG_AUTO_FIFO. RTL8125 programs RMS to 16384
  (buffer size + 1), matching Linux, and leaves the legacy MTPS
  register untouched; the other family paths program RMS to 16383 and
  size MTPS from the chip's jumbo tagged frame (with Linux's
  VER_31..33 override).
  Jumbo frames are therefore receivable and transmittable
  through the driver API. The runtime MTU switch (#1276) is
  wired for the r8169 family: `try_set_mtu` validates
  68..=version-max, programs the jumbo Config bits (+ MTPS
  override on VER_31..33; RMS and rings already cover the
  version max, so neither moves), and republishes the offload
  advertisement exactly where Linux's `rtl8169_fix_features`
  withdraws it (jumbo MTU on MAC > VER_06 drops CSUM + TSO;
  MTU > 2047 drops TSO on every version), so advertised caps
  always match the programmed hardware. The 8125/8126/8127
  drivers share the transition logic but are not wired yet.
- **WoL.** Each driver exposes `set_wol_opts` programming
  Linux's `__rtl8169_set_wol` shape: Config3 LinkUp/MagicPacket,
  Config5 UWF/BWF/MWF/LanWake, and the version-selected PME
  register (Config1 for VER_02..06, Config2 for VER_34/37/39..,
  none otherwise), under the 9346CR unlock. The 8125 family
  additionally programs the MAC-OCP steps (0xe0c6 LinkUp,
  0xc0b6 magic bit) through the shared OCP accessor, so nothing
  is left pending there. On every 8168 evl-up part (VER_34..52
  except 39) the magic bit lives in ERI space (`MagicPacket_v2`,
  bit 16 at ERI 0x0dc) and r8169 sets PME through Config2
  `PME_SIGNAL` (bit 5), as does the 8125 family (Linux
  `__rtl8169_set_wol`, VER_39..LAST). r8169 re-applies the saved
  options on resume, applies Linux's D3 PLL rule, and lets the function wake
  the system (`device_set_wakeup_enable`), so the bus arms PME in D3. The
  RTL8126 and RTL8127 resume from a full reset (MAC address, PHY, rings,
  receive filter, MTU). While a Realtek chip sleeps its pumps and its
  transmit watchdog keep off the registers. From the RTL8168G on, a chip
  that waits for a wake-up slows its link (`phy_speed_down`), receives what
  the filters need, and advertises its full speeds again on resume. The other
  wired families give ethtool the same get and set (`NicControl::wol`,
  `set_wol`), with Linux's default at probe:
  igb programs WUC/WUFC/WUS; `nvm.rs` asks the NVM and the board which ports
  can wake, and those start with the magic packet. ixgbe arms WUC/WUFC/WUS,
  gated by the board-cap word, magic packet at first; the E610 takes its
  filters at once and gives up the wake by APM for them. i40e programs
  `PFPM_APM`/`PFPM_WUFC` plus the two `mac_address_write` magic-wake steps
  for the controlling PF of a board whose NVM allows it, magic packet at
  first. forcedeth programs `WakeUpFlags` (`0x1111`) with the
  `PFF_ALWAYS|MYADDR` + RX-start suspend program, off at first. atl1c
  programs `WOL_CTRL` via `atl1c_power_saving` (magic + link-change, with the
  AR8161 rev 0xc1 pattern quirk), off at first, and its resume powers the PHY
  again. vmxnet3 hands the device a filter for its address, one for an ARP
  request, and the magic packet (`Vmxnet3_PMConf`), off at first. tg3 has
  the magic packet on a BCM5750, 5752, 5755 or 5787, as the board's
  configuration says at first. The other Tigon3 chips have no Wake-on-LAN: the
  driver brings them no further than their reset. The e1000e parts (82574L, I217, I218, I219) follow
  `e1000_sleep.rs`, see 3.3. On a classic 8254x `e1000_wol.rs` reads the
  serial EEPROM, whose wake bit chooses the magic packet at probe. It arms
  WUC/WUFC for unicast, multicast, broadcast and magic frames. ethtool cannot
  change it on the 82545EM (`e1000_wol_exclusion`).
- **EEE.** Each driver exposes its LPI capabilities
  (`eee_caps`, Linux's `rtl8169_get_lpi_caps` shape: 100/1000FD
  everywhere EEE is supported, +2500FD from VER_63, +5000FD
  from VER_70, +10000FD on VER_80 only). The 8125 family
  programs the TX LPI idle timer register (0x6048 =
  MTU + 14 + 0x20) at bring-up. EEE PHY advertisement is
  programmed on rtl8125/rtl8126/rtl8127 from the `Stage::Late`
  PHY pass through the OCP window: the emulated AN MMD advertisement registers
  (7.60 → page 0xa5d reg 0x10, 7.62 → page 0xa6d reg 0x12)
  carry the chip's LPI caps, written only when they differ
  and read back for verification, and auto-negotiation
  restarts when the advertisement changes so the link partner
  negotiates EEE; the PHY tables already contain the EEE
  PHY clears.
- **PHY configuration.** The shared OCP accessor
  (`phy_access.rs`: paged C22 access, MMD VEND2 parameters,
  firmware interpreter) serves the whole family. RTL8125 has
  per-variant tables (A/B/D/CP/BP, plus K/9151A sharing D's
  function with their own blobs) applied from a `Stage::Late`
  hook, firmware first except 8125A where Linux runs firmware
  mid-table, so its table splits into pre/post parts. RTL8126
  applies its existing 6-entry table from a `Stage::Late` hook
  (firmware first; unknown XIDs skip with a log line). RTL8127
  keeps its existing table and late hook. r8169 runs the per-revision
  8168 PHY tables (`rtl8168.rs`) during open; from VER_40 on every PHY
  access goes through GPHY_OCP only (register 0x1f is a software page,
  as in Linux's `r8168g_mdio_*`), and open powers the PHY up
  (BMCR.PDOWN clear + 20 ms), soft-resets it after the table and
  programs phylib's autoneg advertisement (10/100/1000 from
  BMSR/ESTATUS + Pause/AsymPause, withdrawn for good on a jumbo MTU;
  EEE 7.60 = abilities ∩ 100/1000).
- **r8169 (8168) bring-up and datapath.** Probe follows
  `rtl_init_one`: refuse an all-ones TxConfig or unknown XID, clear
  link ASPM L1 unless MAC-OCP 0xc0b2 flags it safe
  (`aspm_manageable` follows), detect DASH, `rtl_init_rxcfg`, mask
  interrupts — without bus mastering. The rest of probe and
  `rtl8169_up` run as an async open task (`RtlNic::open`): the OOB
  hand-over (`rtl8168ep_stop_cmac`, whose up-to-100 s wait sleeps on
  the timer, + `rtl_hw_init_8168g`), `rtl_hw_reset`, MAC from ERI
  0xe0/0xe4 → MAC0 → random (`rtl_rar_set`), D3 PLL, DASH
  DRIVER_START, bus master, PHY, MSI-X, then `rtl_reset_work`
  (`rtl8169_cleanup` + RX re-arm + the full `rtl_hw_start`, for
  VER_51 including `rtl_hw_start_8168ep_3`). The netdev is published
  once open completes. The datapath is interrupt-driven (one MSI-X
  vector, Linux's IRQ mask; a NAPI-style pump with budget 64 that
  sleeps on the interrupt), TX posts without waiting and completions
  are reaped asynchronously, RX follows `rtl_rx` (FCS stripped,
  RxRES / fragments dropped and counted, no panics). TX timeout runs
  `rtl_task` (dead-chip guard, ASPM L0s/L1 off, `rtl_reset_work`).
  Suspend/resume/shutdown are `rtl8169_down` / `rtl8169_resume` +
  `rtl8169_up` / `rtl_shutdown`. The `DeviceControl` hook programs
  MTU, the station address (`rtl_rar_set`) and the receive filter
  (`rtl_set_rx_mode`). LINUX-GAPs: all-multicast is forced because
  the stack does not register its own groups; interrupts try MSI-X
  then MSI (Linux order) but there is no INTx routing (polled at 1 ms
  without either); no ethtool WoL/stats/EEE surface; no runtime PM;
  no `pci_reset_bus`.
  The revision-specific MAC program follows `/usr/src/linux` (Linux
  7.3-rc4), `r8169_main.c::rtl_hw_config`, for all 26 gigabit entries:
  VER_17..26, 28, 31..36, 38, 40, 42..44, 46, 48, 51 and 52.
  B/C/CP/D/E/F/G/H, RTL8411/8411B, EP and RTL8117 retain their own
  EPHY, FIFO, pause, power and RX workarounds. CLKREQ changes go through
  the bound function's PCI Express Link Control (not MAC Config2);
  H/RTL8117 derive the MAC timer from the live PHY SAW counter, with
  zero handled without division. RTL8117 applies its optional MAC
  firmware after its MAC setup and before TX/RX enable. Unknown or
  non-gigabit revisions are refused rather than running a generic
  initialization. PCI/PHY setup failures leave TX/RX and interrupts
  disabled and configuration registers locked.
  `rtl8168::mac::hw_start` returns `Result<(), HwConfigError>` and
  receives device-scoped `PlatformOp::{ClockRequest, MacFirmware}`
  callbacks plus an optional MAC patch borrowed for the whole future.
  RTL8411B additionally requires `rtl_nic/rtl8411b-mac-fix.bin`, a
  222-byte, little-endian MAC instruction payload loaded through the
  firmware registry. Missing or wrong-sized payloads keep the NIC
  stopped, including on recovery/resume. Its upstream embedded
  `rtl8411b_fix_phy_down::fix_data` instructions are deployment data,
  never an in-tree array. `build/extract-rtl8411b.py --linux /usr/src/linux`
  extracts the reviewed 111-word program, checks its length and pinned
  SHA-256, and writes below `target/firmware-sources/`; normal firmware
  packing/signing and `--initramfs-firmware` stage it. Physical acceptance
  remains separate for every silicon revision.
- **RSS (RTL8127 only).** Linux enables RSS only on VER_80.
  Bring-up selects the RX queue count by Linux's rule
  (`rounddown_pow2(min(cpu_count, 8))`, minimum 1); when it
  is ≥ 2 it programs the steering registers (key /
  indirection / control / queue-count / descriptor-type, via
  `features::apply_rss`), allocates one RX descriptor ring +
  buffer pool per queue (queue 0 at `REG_RDSAR`, queues 1..N
  at `RDSAR_Q1_LOW + (q-1)*8`), switches every queue to the
  RSS descriptor format, spawns one RX pump per queue, and
  attempts up to 30 MSI-X vectors with a single-vector
  fallback. `Interface` reports the live queue count, the
  active `RssConfig`, and per-queue affinity, and `caps`
  gains `NicCaps::RSS` (RSS has no `OffloadCapabilities`
  field). On a 1-CPU boot bring-up keeps Linux's
  single-queue behavior (`RSS_CTRL` = 0) and RSS is not
  advertised. The pumps are polled, so per-queue vectors are
  device configuration for future IRQ use; live multi-queue
  validation is silicon-only (QEMU does not emulate an
  8127). The other three drivers hold RSS off, matching
  Linux.
- **Tests.** The shared model carries register-conversation
  fixtures (`RegLog`-backed smokes) for C+CR, VLAN, WoL, EEE,
  jumbo, RSS programming, XID decode, transport parsing, RX
  checksum decode, and offload word layout; each driver keeps
  its existing kernel-test smokes plus PHY-table/firmware
  coverage where it has tables. Portable RTL8168 register models
  check all 26 revision dispatch entries against
  fixed Linux-reference EPHY writes, PCI clock-request operations,
  FIFO/power differences, measured/zero SAW counts, RTL8117 firmware
  ordering, RTL8411B patch bounds/activation and failed PCI/PHY setup.
  RTL8127 adds multi-ring
  smokes (queue-count selection, per-queue bases, MSI-X
  count, RSS-format checksum decode, RSS fill/rearm words,
  indirection balance and routing properties). No silicon
  testing was possible; QEMU does not emulate these chips.

### 3.3 Intel wired MTU surface (issue #802)

Per-family MTU config + ring sizing on e1000, igb, ixgbe and
i40e (igc already delivers 9216; the Realtek runtime switch is
§3.2's Jumbo bullet). Every family validates 68..=max in a pure
policy module (`mtu.rs`, fixture-pinned), programs hardware,
then stores the MTU; a `DeviceControl` hook installed at probe
lets the stack switch MTU at runtime. Buffers are fixed at the
family max frame at probe, so an MTU change never reallocates.

| Family | Max MTU | Max frame | Register program | Buffers |
| ------ | ------: | --------: | ---------------- | ------: |
| e1000 classic (82540/82545/82544) | 16110 | 16128 | RCTL.BSIZE 16K + LPE; FC watermarks from the MTU frame | 16384 |
| e1000e (82574/PCH) | 9000 | 9022 | same RCTL program | 16384 |
| igb (82575/82576/82580/I350/I210/I211) | 9216 | 9234 | RCTL.BSIZE 16K + SRRCTL.BSIZEPKT + RLPML (0x5004) = MTU+22 | 10240 |
| ixgbe (82599/X540/X550/E610) | 9710 | 9728 | MAXFRS (0x04268) = MTU+18, per-queue SRRCTL.BSIZEPKT | 10240 |
| i40e (X710/XL710/XXV710/X722) | 9706 | 9728 | RX queue context `rxmax` = MTU+22 (disable → rewrite → enable per queue) | 9728 |

TX caps are the programmed MTU's wire size (MTU + 18) on
e1000/igb/ixgbe; on i40e the offload planner caps non-TSO frames
at the MTU (VLAN-aware) and TSO segments at the MTU, so a jumbo
MSS (~8960) no longer fails TX. RX acceptance is MTU + 22
except ixgbe, whose MAXFRS is MTU + 18 (the documented max
frame). Suspend/resume and i40e recovery rebuilds re-apply the
stored program, so neither shrinks the device back to 1500.
Limits are grounded in the kernel.org driver docs (e1000 16110 /
igb 9216 / ixgbe 9710) and the current i40e doc (9706 = 9728 − 22);
the firmware-reported link-status max frame (9728) corroborates
the i40e envelope. Only the silicon itself remains untested.
Remainders: rtl8125/8126/8127 are still unwired (§3.2), and
82574L may support a larger frame via e1000e's `DEFAULT_JUMBO`
path — uncited in-tree, so it stays capped at the 9000 family
envelope.

### 3.3a System sleep of the wired drivers

The bus puts a function into D3 after its driver's `suspend` and brings its
configuration header, MSI and MSI-X back before `resume`
(`narf_power::pci_bus_pm`). The registers behind the BARs may be at their
reset defaults by then. So every wired driver programs the whole chip again
on resume, with empty rings and from what it recorded: e1000, ixgbe and
forcedeth through their transmit recovery, igc through `reset_and_start`,
igb, the RTL8126 and RTL8127, r8169 and atl1c through their bring-up
program, i40e through its recovery pump when the Admin Queue base is gone,
the RTL8139 through `rtl8139_hw_start`, vmxnet3 by a reset and `ACTIVATE_DEV`,
mlx4 by a reset of the function and its whole bring-up, mlx5 by its whole
bring-up after a suspend that tore the HCA down. GENET is a platform device
without a bus state of its own: `genet/src/engine.rs` stops the MAC and its DMA
and powers the PHY down, and resume runs the bring-up program. After the
interrupts are off, a PHY inside the chip (`phy-mode = "internal"`) loses its power
down to `EXT_IDDQ_GLBL_PWR` (`internal_phy_power`, `GENET_POWER_PASSIVE`) and the
main clock `enet` stops, if the node has one. They come back in that order's
reverse before the first access to the MAC. It has no
Wake-on-LAN, as in Linux on the BCM2711, whose node lacks the interrupt for it.
Between the two callbacks the receive pumps, the link sampling and the
transmit watchdogs touch no register.

A driver that lets ethtool arm Wake-on-LAN also calls
`device_set_wakeup_enable`, as Linux's `set_wol` does: the bus arms PME only
with it. `core/src/wake.rs` holds that call (`WakeFunction`), the `WAKE_*`
bits, and the whole control of a driver that has no other ethtool setting
(`WolControl`, for atl1c, forcedeth and vmxnet3).

`e1000/src/e1000_sleep.rs` is what e1000e adds to a sleep. With a filter to
arm, the receiver stays on and the MAC or, where the NVM says so, the PHY
looks for the frame; the PHY then holds a copy of the addresses, the hash table
and the receive mode (`e1000_init_phy_wakeup`). With only the magic packet or
the link change armed, the PHY goes to its ultra low power state
(`e1000_enable_ulp_lpt_lp`). With no filter it is powered down. From the Cannon
Point on, the S0ix flow then lets the MAC's clocks go
(`e1000e_s0ix_entry_flow`); on an Alder Point or later with a management engine
the driver asks the engine for it. Resume undoes the flow, brings the PHY back
from ULP and from the SMBus, resets it together with the MAC, and loads its
settings from the NVM where the hardware does not. A step that fails is left
out: the function sleeps in any case, and the reset on resume builds the rest
again. A watchdog recovery still resets the MAC alone. After every reset a
Meteor Lake or later part gets its K1 settings
(`e1000_reconfigure_k1_params`), and in the two machines of `disable_k1_list`
K1 stays off.

A loadable driver on the shared platform (`module_platform.rs`) answers
`Nic::sleeps` and has `Nic::suspend` and `Nic::resume`. The platform registers
the callback, waits for the passes that run, stops the transmit queue, and keeps
polling, transmits and ethtool out until the device is back. A driver that
answers `Nic::wake_on_lan` gets the two ethtool operations and the wake flag of
its function (`module_wake.rs`). `atheros.ko`, `forcedeth.ko`, `genet.ko`
(without Wake-on-LAN), `i40e.ko`, `igb.ko`, `mlx4_en.ko`, `mlx5_core.ko`,
`rtl8139.ko`, `tg3.ko` and `vmxnet3.ko` do it. `aqc1xx.ko` registers the whole
`aq_pm_ops` with `narf_pci_pm_register`. A driver with a datapath of its own, `e1000.ko`, `igc.ko` or `ixgbe.ko`,
registers the callback itself (`module_sleep.rs`): it lets no new pass start,
asks to be called again while one runs, and holds them all for the time of the
call. When igc does not stop, both builds start the port again and refuse the
sleep. Both start with the magic packet on, as `igc_probe` does. A directed
packet that woke the system is not lost: the resume of both builds reads it from
the wake packet memory and gives it to the stack (`hardware::wake_packet`,
`igc_deliver_wake_packet`). `e1000.ko`
asks the EEPROM of its 82540EM, as the built-in driver does.

### 3.4 Receive mode (`ndo_set_rx_mode`)

`DeviceControl::configure` passes promiscuity, all-multicast and the address
lists on to the filters, and a reset (watchdog recovery, i40e rebuild) programs
them again. LINUX-GAP: not every group the stack listens to is on a device's
list (`iface::STACK_REGISTERS_MC_GROUPS`), so all multicast is received as long
as that is so. A new MAC address does not reach the hardware of these drivers,
except r8169.

- **r8169, rtl8126, rtl8127** (`rtl_set_rx_mode`): the accept bits of RxConfig
  and the 64-bit hash in MAR0.
- **e1000, e1000e** (`e1000_set_rx_mode`, `e1000e_set_rx_mode`): RCTL.UPE and
  MPE, further unicast addresses in the exact-match slots (14, or 11 on a PCH
  part, less what its management engine locks), groups in the hash table (4096
  bits, 1024 on a PCH part). More addresses than slots set UPE. A promiscuous
  device filters no VLANs.
- **i40e** (`i40e_sync_vsi_filters`): `add_macvlan` and `remove_macvlan` for what
  changed, and `set_vsi_promiscuous_modes`. An address the firmware has no filter
  for makes the VSI promiscuous until fewer than three quarters of the filters are
  left. A mode set while the Admin Queue is in use or the PF is rebuilt is not
  refused; the admin pump passes it on within 100 ms.

### Wired module bring-up (RTL8125 / RTL8127 / ConnectX-3 / vmxnet3)

`narf-drivers-net-realtek` and `narf-drivers-net-mlx4` expose
`register() -> i32`; module initialization propagates errors. Both compile
shared hardware engines in `--no-default-features --features module`, using
`drivers/net/module_platform.rs` for the device KABI. Their module-only
features include `rtl8125-module-only`, `rtl8127-module-only` and
`mlx4-module-only`. These suppress the corresponding built-in PCI
registrations while retaining shared code. Module packet contracts are Ethernet frames with software TX
checksums, MTU 1500, one polled queue per device, device-context TX callbacks
and copied RX delivery. Carrier uses `narf_netif_set_link`, independently of
administrative UP state.

The Realtek module supports the RTL8125-family matches and RTL8127A
(`10ec:8127`, XID `0x6c9`). RTL8127A uses the shared single-queue DMA rings
and its VER_80 MAC, PHY table, firmware and negotiation settings for
2.5/5/10GBASE-T. The driver programs rings before enabling TX/RX and bounds
reset and PHY waits. Firmware must successfully load and
execute before TX or carrier is enabled. Module registry lookup retries
for at most 60 seconds; reads span 64 KiB chunks without a fixed total-size
buffer. PHY bytecode parsing uses fallible allocation; execution validates
jumps and has both a 30-second deadline and a finite instruction budget.
Firmware failure stops setup and restores the software page selector.
The remove, shutdown and unload paths quiesce the datapath. DMA stays
retained if the controller reset cannot be confirmed.
The module logs carrier transitions and terminal poller failure. RTL8125 TX
failures report the driver error, PHYStatus and a cumulative count at powers
of two; successful packet traffic does not emit per-packet diagnostics.

RTL8125 `transmit` now means accepted into the DMA ring, not hardware
completion. The shared engine admits 255 outstanding frames, reclaims in
FIFO order and checks a five-second TX watchdog while carrier is up.
Both build modes register `TxBackpressure`; copied frames retain their TCP
charge until completion/reset. The module opts into `narf_netif_enable_tx_queue`
and reports ordered packet/byte completion batches. Recovery quiesces host
admissions before closing RX, gating RXDV, draining FIFOs and resetting the
MAC. Descriptor reuse requires a confirmed reset; failure leaves the
interface down and DMA retained. RX budgets of 64 request immediate repoll
when exhausted. Built-in and module RTL8125 use one MSI-X vector when
available, mask it in the hard handler, and rearm only after draining. The
module uses `narf_spawn_irq_poller`; both builds wait on IRQs with a 100-ms
fallback for missed events/watchdog/PHY work. Failed MSI-X setup retains
1-ms polling. Both register a packet-only synchronous RX drain with TX
completion, so a kernel network wait can progress without the main poller.
The Linux VER_63 mask is 0x2f; legacy SYSErr does not reset RTL8125B.
`RtlNic::enable_msix` now takes `&self`; its caller must retain the controller
for the handler lifetime. `irq_vector()` replaces the mutable public field.
`link_info()` returns `LinkInfo` with phase, speed, duplex, resolved pause and
TX-LPI state. The serialized PHY observer reads on LinkChg/MAC transitions
or once per second, handles latch-low BMSR/autoneg completion, and decodes
RTL_PHYSR speed and duplex. Failed PHY reads withdraw carrier. EEE requires
common advertisement for the actual negotiated speed/full duplex; MAC LPI
is disabled on down/error and reapplied after reset. Pause advertisements
follow IEEE symmetric/asymmetric resolution and the built-in jumbo MTU
switch clears pause advertisement. Modules publish speed and duplex with
`narf_netif_set_link_info`. The OCP control gate excludes firmware, PHY
observation, recovery, WoL, MTU and PM sequences without holding an
IRQ-disabling lock across hardware waits. CSI programs PCI byte 0x70f to
Linux's default 0x27 while preserving adjacent bytes. Chip ASPM follows the
existing endpoint/parent policy with Linux's unsafe-L1 workaround and LTR
programming. Firmware and PHY soft reset finish before the first DMA enable.
Both builds validate A/B/D/K/CP/BP/9151A/9151AS silicon and use its complete
MAC/EPHY/PHY sequence and firmware; unknown extended IDs fail closed.
`RtlNic::suspend/resume` now preserve PCI and MSI-X state, stop/reset DMA,
program PHY/PLL/WoL state, and rebuild hardware from cached firmware before
reopening networking. Registration uses `power::driver_pm` for coordinated
system/runtime PM, ten-second link-down autosuspend and PME wake polling.
The public PM coordinator's `set_wol` works with built-in and module drivers;
system wake requires the platform's verified route. See [RTL8125](rtl8125.md)
for revision details, failure semantics and hardware qualification limits.

The built-in ConnectX-3 driver advertises a 65,536-byte TSO limit when
`QUERY_DEV_CAP` reports Ethernet LSO support. TCP may submit either an
owned DMA frame or a borrowed byte slice with `TxMeta::tso_mss`. The driver
posts one LSO WQE with the TCP payload MSS, inlines the protocol headers,
and retains the payload buffer and socket byte charge until completion.
The loadable module uses ordinary SEND descriptors through the packet KABI.

ConnectX-3 retains per-port TX and RX error-completion totals in
`NicCachedState`. Each direction retains its first non-flush fault and
reports it even after earlier flushed requests. The kernel log includes
the CQ, WQE and firmware syndromes for that fault and for power-of-two error counts.
The single-queue PF uses B0 receive steering on hardware advertising both
VEP steering capabilities. Probe completes after the port MAC, broadcast
and multicast default rules are installed. Other hardware uses A0 steering.

ConnectX-3 uses onboard flash firmware plus paged host context memory,
not an external firmware file; see [mlx4](mlx4.md) for command and memory
lifetime limits. The built-in MT27500 driver has completed gateway ARP
and bidirectional TCP on a physical port with Ethernet LSO enabled.
Loadable-module qualification still requires cold boot, link negotiation,
ARP/DHCP and bidirectional TCP/UDP on hardware.

`narf-drivers-net-vmxnet3` also exposes `register() -> i32` and builds its
module datapath (`module_probe.rs`) over the same platform shim, reusing
the crate's register and shared-area layouts. Bring-up follows Linux
`vmxnet3_probe_device` / `vmxnet3_activate_dev`: revision and UPT
negotiation, one TX and one RX queue (ring 1 only, ring 2 unused), the
driver-shared area published through DSAL/DSAH and ACTIVATE_DEV, then
RXPROD and RXPROD2 written after activation. As in `vmxnet3_rq_init`,
ring 1 is armed to size-1 and every refill keeps one slot unarmed, so the
producer never catches the device's fill pointer. Completions must arrive
in ring order; an out-of-order TX or RX completion schedules a full reset.
ECR events follow `vmxnet3_process_events`: LINK re-reads `GET_LINK`, and
TQERR/RQERR read the queue status and reset the device (quiesce, reset,
reinitialise rings, re-activate) with host TX admissions quiesced. Device
commands are serialised; RX cleaning is serialised between the poller and
the synchronous RX drain. Interrupts use one MSI-X vector masked through
IMR0 while draining, with the polled path as fallback. The facade hatch is
`vmxnet3-module-only`. The module covers MTU 1500 copy-mode frames without
offloads, multicast filtering or RSS; it has been exercised against the
host device model only.

### Wired module bring-up (forcedeth)

`narf-drivers-net-forcedeth` exposes `register() -> i32` and, under
`--no-default-features --features module`, compiles
`src/module_probe.rs` over `drivers/net/module_platform.rs`; the built-in
`forcedeth.rs` path is unchanged. The facade feature
`forcedeth-module-only` suppresses the built-in PCI registration. The
module follows Linux `forcedeth.c`: it claims all 40 `pci_tbl` device ids
with their `driver_data` flags, maps the first memory BAR that covers the
flag-derived register window, and runs `nv_probe` (MAC decode, power-up,
management-unit semaphore, PHY scan, `phy_init` with the Marvell,
Realtek, Cicada and Vitesse errata) and `nv_open` (MAC reset on
`DEV_HAS_POWER_CNTRL` parts, ring setup, `nv_update_linkspeed`, engine
start). The descriptor format follows the id flags: `DEV_HAS_HIGH_DMA`
uses the 16-byte DESC_VER_3 descriptor with a 39-bit DMA mask, the others
the 8-byte DESC_VER_2 (`DEV_HAS_LARGEDESC`) or DESC_VER_1 descriptor,
whose single address word is 32 bits wide, so their rings and buffers
are allocated below 4 GiB. The MAC is decoded as `nv_probe` does:
`DEV_HAS_CORRECT_MACADDR` first, then the TransmitPoll `MAC_ADDR_REV`
bit, else the reversed BIOS order (setting the bit); unload restores the
original words (`nv_restore_mac_addr`). TX copies each frame into a
per-slot bounce buffer and writes one descriptor with `flaglen` =
`len - 1 | LASTPACKET | VALID`; `DEV_NEED_TX_LIMIT` parts keep at most 16
frames in flight. Retry-count errors reseed the backoff generator
(legacy or gear mode). RX keeps one descriptor unarmed (`nv_alloc_rx`),
drops descriptors without `DESCRIPTORVALID` or with a hard error, resolves
`ERROR4` through `nv_getlen` and framing errors through `SUBTRACT1`, and
re-arms every consumed slot, rewriting the DESC_VER_3 address that the
chip reuses for VLAN status. The receive filter is Linux's all-multicast
mode. `DEV_HAS_MSI` parts take one MSI vector whose hard-IRQ mask is
IrqMask (with the `nv_msi_workaround` toggle); the others are driven by
the budgeted poller. RX cleaning is serialised between the poller and
the stack's nested drain. Link comes from the MII link-change interrupt
and the 3-second link timer, with `nv_update_linkspeed`'s slot time,
deferral, watermark, half-duplex and pause programming. A TX descriptor
not completed in 5 s, or `NVREG_IRQ_RECOVER_ERROR`, rebuilds both rings
and restarts the engines (`nv_do_nic_poll` recovery) and resets the TX
queue instead of failing the device. Unload stops the engines, restores
the MAC and PHY, releases the semaphore, disables MSI and clears bus
mastering; the receiver is not restarted (unlike `nv_close`), and DMA is
released only when the engines are verifiably off and the management
unit does not share the MAC. `nv_suspend` stops the device but leaves the
receiver on with the station filter, saves the registers and `nv_resume`
writes them back before it opens the device again; `nv_set_wol` arms the
magic packet, with the words of `src/wol.rs`, which both builds compile. Not
covered: checksum/TSO/VLAN offloads, statistics, MSI-X, INTx, forced speed
and its ethtool paths, jumbo frames, the per-gear backoff seed tables and
dynamic interrupt moderation. Host KABI-model coverage is
`src/module_tests.rs`; the `modules/e2e/wired` kernel smoke loads the
real `.ko`, checks its 40 match rows and probe rejection, and unloads it.

### i40e loadable module

`narf-drivers-net-i40e --no-default-features --features module` builds a
single-queue `.ko` over `drivers/net/module_platform.rs`. It matches the
built-in PCI id table, waits up to GRSTDEL x 20 x 100 ms for a pending global
reset (skipping the PF software reset when one was in progress), then performs
the PF reset, admin queue bring-up (32-entry ASQ/ARQ in coherent DMA), HMC
direct-mode segment 0, main-VSI queue map, one TX/RX context pair, own-MAC
and broadcast filters and AQ link status. The VSI, IRQ and HMC object-size
helpers are compiled from the built-in sources; the AQ transport is a
module-only shim. One MSI-X vector (entry 0) carries admin, fatal and queue
causes; without MSI-X the module polls. TX frames are padded to
`I40E_MIN_TX_LEN` (17) and completed by head write-back; RX uses 2 KiB
single-buffer descriptors with MTU 1500 (1522-byte frames). RX cleaning is
serialized between the poller and the synchronous drain callback. A TX
timeout resets the TX queue in place; a fatal cause, AQ timeout or failed
queue reset rebuilds the PF, and only a failed rebuild marks the device
dead. A sleep tears the PF down as before a reset, arms the magic packet in
the firmware (X722) and in the PFPM registers (`i40e_io_suspend`), and resume
resets and rebuilds the PF; which port may wake comes from `i40e/nvm.rs`, the
rest from `i40e/wol.rs`, both compiled from the built-in sources.
RSS/multi-queue, offloads, VLAN, MTU changes, SR-IOV, DCB and PTP
are built-in only. The module is licensed GPL-2.0-only because it compiles
GPL-2.0-only built-in files.

### e100 (Intel 8255x)

`narf-drivers-net-e100` exposes `register()`; the facade registers it as the
`e100` initcall before `e1000`. It is a derived work of Linux v6.8 `e100.c`
and binds the 42 ids of its `e100_id_table`. Transmits, configuration,
station address and multicast lists are command blocks in one ring of 128;
the newest block carries the suspend bit. Receive uses 256 frame
descriptors with the buffer behind each; a receiver that ran out of them is
restarted from the first free one. Interrupts are INTx through
`narf_power::pci_intx`; receive runs from the network pumps, NAPI-style, with
the chip's interrupts masked while work remains, and a two-second watchdog
follows the PHY, collects the hardware counters, adapts the inter-frame
spacing, restarts the transmitter after a lost interrupt and starts the
device again when a restart failed. `NicControl`
gives `ethtool` link settings, registers, the EEPROM (read and write, magic
0x1234), 31 statistics, the self-test, LED blinking and Wake-on-LAN (magic
packet). A function that reads as all-ones is treated as gone. Suspend and
shutdown stop the device and arm wake-up; resume restores configuration
space and restarts what was running.

### ENA (Amazon Elastic Network Adapter)

`narf-drivers-net-ena` exposes `register()`; the facade registers it as the
`ena` initcall after `e1000`. It is a derived work of Linux v6.8
`drivers/net/ethernet/amazon/ena/` and binds the five ids of `ena_pci_tbl`.

- **Commands.** One admin queue of 32 commands and one event queue of 16
  entries. Commands complete by the management interrupt, or by polling until
  it is on. The driver negotiates the features the device lists and refuses a
  controller older than 0.0.1.
- **Queues.** A transmit and a receive queue per CPU, up to the device's
  limits and its MSI-X vectors; vector 0 is the management interrupt. With
  low-latency queues, descriptors and the first 96 (or 224) bytes of a frame
  are written to the device's memory, whose BAR is mapped write-combining.
- **Offloads.** TCP segmentation for IPv4 and IPv6 and IPv4 checksums as the
  device offers them; a checksum it cannot do is finished in software. The
  receive hash and its table follow `ethtool -X`.
- **Watch.** Once a second: keep-alives (six seconds), transmits that never
  completed (more than 128 of them, or a lost interrupt), empty receive rings
  and a stuck admin queue. Each ends in a reset with the reason the device is
  told; queues, table, moderation and counters outlive it.
- **XDP.** `XDP_TX` and `ndo_xdp_xmit` use a second set of transmit queues, so
  at most half of the device's queues can carry channels, and the MTU is
  limited to 3498 bytes while a program is attached.

`drivers/net/core/src/dim.rs` holds the adaptive interrupt moderation
(`net_dim`), for any driver that counts its interrupts, packets and bytes.

### Wired module bring-up (RTL8139)

`narf-drivers-net-rtl8139` exposes `register() -> i32` and, under
`--no-default-features --features module`, compiles
`src/module_probe.rs` over `drivers/net/module_platform.rs`; the built-in
`rtl8139.rs` path is unchanged. The facade feature
`rtl8139-module-only` suppresses the built-in PCI registration. The
module follows Linux `8139too.c`: it claims the 20 VID:DID rows of
`rtl8139_pci_tbl`, maps BAR1, and programs the chip as
`rtl8139_init_board`/`rtl8139_hw_start` do (RCR `0xff0e`: 64 KiB ring,
unlimited FIFO/DMA bursts, own MAC + broadcast + multicast with MAR all
ones; TCR `0x03000680`). The RX ring (64 KiB + 16 + 2048 bytes) and the
four 2 KiB TX buffers are allocated with a 32-bit DMA mask through
`alloc_dma_masked`, because RxBuf and TSAD0..3 are 32-bit registers.
RCR.WRAP stays clear and frames crossing the ring end are copied modulo
the ring size (`wrap_copy`). A bad RX header restarts the receiver as
`rtl8139_rx_err` does (RE off/on, RCR and RxBuf rewritten, CAPR reset);
an early-RX header whose copy does not finish within 20 ms is treated
the same way. Runt TX frames are zero-padded to 60 bytes; TX aborts
clear through `TxClearAbt` and underruns raise the early-TX threshold.
Interrupts arrive through `narf_pci_intx_bind` (task-context callback,
line masked until `narf_pci_intx_unmask`); RX is masked NAPI-style while
work remains and the budgeted poller finishes it. RX cleaning is
serialised between the interrupt callback and the poller, and a TX slot
stalled for 6 s triggers a full chip restart and a TX queue reset. If
INTx binding fails, the poller alone drives the device. Carrier comes
from MSR.LINKB and speed/duplex from MSR, BMCR and the auto-negotiation
result. Unload stops the chip, releases INTx and clears bus mastering;
DMA buffers are released only when the chip is verifiably stopped.
Host KABI-model coverage is `src/module_tests.rs`; the `modules/e2e/wired`
kernel smoke loads the real `.ko`, checks its match rows and probe
rejection, and unloads it.

### ixgbe module ownership split

`ixgbe.ko` binds only the 82599 and X540 ids (`module_hw::MODULE_DEV_IDS`).
The facade feature `ixgbe-module-only` enables the crate's `module-only`
feature, so the built-in driver registers only the X550, X550EM and E610
ids (`BUILTIN_ONLY_DEV_IDS`) and leaves the 82599/X540 ids to the module.
The two sets partition the built-in match table; the
`smoke_ixgbe_link_mac_family_table` kernel test checks that no id is in both and
none is in neither. The x86_64 release kernel selects the feature and
`packaging/release-modules.toml` autoloads `ixgbe.ko`. The module sleeps with
`ixgbe/pm.rs` and `ixgbe/wol.rs` of the built-in driver, the optics, link and
PHY included. As `ixgbe_down` does, both builds stop the queues
(`link::stop_queues`) and reset the MAC on the way into the sleep, before the
wake-up filters are armed. On resume the module resets the MAC again and runs
the program of its probe with empty rings.

### Wired module bring-up (atl1c)

`narf-drivers-net-atheros` exposes `register() -> i32` and, under
`--no-default-features --features module`, compiles
`src/module_probe.rs` over `drivers/net/module_platform.rs`; the built-in
`atheros.rs` path is unchanged. The facade feature `atheros-module-only`
suppresses the built-in PCI registration. The module follows Linux
`atl1c_main.c`/`atl1c_hw.c`: it claims the six rows of `atl1c_pci_tbl`
(vendor 0x1969: L1C, L2C, L2C_B, L2C_B2, L1D, L1D_2_0, the last also
covering the multi-queue `athr_mt` part, run single-queue) under the
match name `atl1c`, maps BAR0, and brings the chip up in Linux probe
order: `atl1c_reset_pcie` (WoL cleared, `atl1c_pcie_patch`, ASPM L0s/L1
off), `atl1c_phy_reset` (GPHY reset, debug-port defaults, link
interrupt), `atl1c_reset_mac`, `atl1c_phy_init` (all modes advertised,
autonegotiation restarted) and the station address (BIOS-loaded, then a
TWSI EEPROM/OTP reload, then a random locally administered address).
The PCI-command, AER and L2CB v2.1 configuration-space fix-ups Linux
makes stay with the kernel, and the DMA read block honours the BIOS
Max_Read_Request_Size instead of raising it. One coherent block holds
the TPD (two, the high-priority one unused), RFD and RRD rings, 128
entries each, and every RX/TX slot owns a 2 KiB copy buffer; all of it
is allocated with a 32-bit DMA mask because atl1c has one shared
high-address register per direction. `atl1c_configure` programs the
rings, moderation, TXQ/RXQ/DMA control and all-multicast with VLAN
stripping off. The MAC is started only once the PHY reports a resolved
link, at that speed and duplex; a link loss resets the MAC and rebuilds
the rings as `atl1c_check_link_status` does, and the PHY is re-read on
its interrupt and at least once a second. Interrupts arrive through
`narf_pci_intx_bind` with Linux's `ISR_DIS_INT` handshake; RX is masked
while work remains and the budgeted poller finishes it, and without an
INTx line the poller alone drives the device. `ISR_ERROR` causes and a
TX ring stalled for 5 s rebuild the chip with TX admissions quiesced
(`atl1c_common_task`). Unload disables interrupts, resets the MAC,
restores the address, powers the PHY down, releases INTx and clears bus
mastering; DMA retention is dropped only when the MAC and its queues are
verifiably stopped. A sleep follows `atl1c_suspend` and `atl1c_resume`, with the words of
`src/wol.rs`, which both builds compile: without a filter the PHY loses its
power; with the magic packet or the link change armed it takes the partner's
slowest mode, and the receiver stays on. Checksum/TSO/VLAN offloads, multicast
filter lists, jumbo frames, MSI and ASPM are built-in only or not covered.
Host KABI-model coverage is `src/module_tests.rs`; the
`modules/e2e/wired` kernel smoke loads the real `.ko`, checks its six
match rows and probe rejection, and unloads it.

### Wired module bring-up (tg3)

`narf-drivers-net-tg3` exposes `register() -> i32`. Both builds run the chip
code of `src/datapath.rs` and `src/power.rs`. What that needs of the system is
`src/host_module.rs` in `tg3.ko`, over `drivers/net/module_platform.rs`, and
`src/host_builtin.rs` in the kernel. `src/module_probe.rs` and `src/netdev.rs`
are the interface, the interrupt and the probe of each. The facade feature
`tg3-module-only` suppresses the built-in PCI registration. The code runs the 20
`tg3_pci_tbl` rows of the BCM5750, 5752, 5755 and 5787 families and
refuses, with `-ENODEV`, any other ASIC revision read from
`MISC_HOST_CTRL`, the 5750 A0, and boards whose SRAM configuration names
a SerDes PHY or APE firmware. The built-in driver has `Tg3Nic` for those, and
for the other chips of its table: it resets the chip and starts none of its
engines, so a sleep finds nothing to stop. In the module, vendor config dwords
(`MISC_HOST_CTRL`, `PCISTATE`) go through `narf_pci_config_read32`/`_write32`; PCI command
bits through `narf_pci_command`. The PCI Express device control and
status writes of `tg3_chip_reset` are not issued, because the kernel owns
that capability. NIC SRAM (bootcode mailboxes, ring control blocks) is
reached through the PCI memory window. Bring-up follows
`tg3_get_invariants`, `tg3_chip_reset`, `tg3_reset_hw` and
`tg3_rings_reset` for those parts. The status block, the 512-entry
standard, return and send rings, 200 RX buffers and 128 TX bounce
buffers are allocated with a 32-bit DMA mask, so every BDINFO high word
is zero. The chip runs in non-tagged status mode with INTx
(`tg3_interrupt` semantics: the interrupt mailbox masks the chip while
the pass runs) and the budgeted poller; without a line, the poller alone
drives it. RX copies frames out and recycles the buffer to the producer
slot (`tg3_recycle_rx`); VLAN tags stay in the frame
(`RX_MODE_KEEP_VLAN_TAG`) unless ASF firmware is enabled, in which case a
stripped tag is re-inserted. The copper PHY follows `tg3_phy_reset` and
`tg3_setup_copper_phy`, including autonegotiated pause; link attention
arrives in the status block, with a 1 s BMSR re-check. A 5 s TX stall, a
bogus RX or TX ring index, or a `tg3_process_error` condition halts the
chip and re-runs the bring-up with the KABI TX queue quiesced. ASF
firmware gets the `tg3_timer` heartbeat and the driver-state mailbox
signatures. Unload halts the chip, releases INTx and clears bus
mastering; DMA buffers are released only when the DMA engines and bus
mastering read back off.

A system sleep (`power.rs`) follows `tg3_suspend` and
`tg3_power_down_prepare`: the chip is halted, and the PHY offers no gigabit
unless the board can feed it from the auxiliary supply. With Wake-on-LAN the MAC
looks for a magic packet, the PHY stays on and an add-in card changes to the
auxiliary supply. Without it the PHY is powered down. `tg3_resume` is the
whole bring-up with empty rings. The board's `NIC_SRAM_DATA_CFG` says whether
Wake-on-LAN starts on, and ethtool changes it (`tg3_get_wol`,
`tg3_set_wol`). Offloads, jumbo frames, MSI, tagged status and runtime power
management are not covered. Host KABI-model coverage is
`src/module_tests.rs`; the `modules/e2e/wired` kernel smoke loads the
real `.ko`, checks its match rows and probe rejection, and unloads it.
`src/netdev_tests.rs` is a kernel test of the built-in driver over a register
model.

### Wired module bring-up (mlx5)

`narf-drivers-net-mlx5` exposes `register() -> i32` and, under
`--no-default-features --features module`, compiles `src/engine.rs`,
`src/engine/ifc.rs` and `src/module_probe.rs` over
`drivers/net/module_platform.rs`; the built-in `mlx5.rs` path is
unchanged. The facade feature `mlx5-module-only` suppresses the built-in
PCI registration. The module claims the six ConnectX-4, 4 Lx, 5, 5 Ex, 6
and 6 Dx physical-function ids of Linux `mlx5_core_pci_table` and follows
`mlx5_function_enable`, `mlx5_function_open`, `mlx5_load` and `mlx5e`:
command queue (entry 0 for regular commands, the last entry for
MANAGE_PAGES), ENABLE_HCA, ISSI 1, boot and init firmware pages,
`handle_hca_cap`, INIT_HCA, SET_DRIVER_VERSION when the capability
allows it, UAR, one polled async EQ (including page requests), PD,
transport domain, PA mkey, TIS, PAOS down, PMTU, one TX/RX channel, a
direct TIR and a NIC RX flow table that accepts own unicast, broadcast
and multicast, then PAOS up. Firmware page requests are answered from
the budgeted poller and from the wait of any outstanding command; TX
recovery after an error completion (QUERY_SQ, then ERR→RST→RDY only
for an SQ in ERR) and the 1 s carrier sample run from the poller. Commands have a 60 s deadline inside a 300 s
bring-up budget; a timeout is terminal and its mailboxes stay pinned,
and all device-visible memory stays pinned on every exit. Offloads, RSS,
interrupts, VFs and unload of a bound device are not covered. Details,
the Linux sources followed and the validation limits are in
[`mlx5.md`](./mlx5.md) §10. Host KABI-model coverage is
`src/module_tests.rs`; the `modules/e2e/wired` kernel smoke loads the
real `.ko`, checks its match rows and probe rejection, and unloads it.

### mlx5 kTLS offload (built-in, model-tested)

`narf_drivers_net_mlx5::mlx5::ktls` is the built-in driver's
`narf_net::ktls::device::TlsDevOps` (Linux `en_accel/ktls*.c`):
`KtlsCaps::decode(cmd_hca_cap, tls_cap)` (`tls_tx`, `tls_rx`,
`log_max_dek`, `general_obj_types`, `MLX5_CAP_TLS` cipher bits;
`is_ktls_device`, `type_check`), `Mlx5Ktls::new(hw, KtlsRes, caps)` and
`build_netdev(name)` (ops plus `tls-hw-tx-offload` on and
`tls-hw-rx-offload` offered off), `handle_rx_cqe(ctx, tls_offload, seq,
len)` and `get_psv_completion` for the RX completion path, `KtlsStats`
(`ethtool -S` names), and the command / WQE encoders (`create_dek_in`,
`create_tis_in`, `create_tir_in`, `static_params_wqe`,
`progress_params_wqe`, `get_psv_wqe`, `dump_wqe`, `send_wqe`,
`StaticParams`, `ProgressParams`, `Ctrl`). The device is reached through
the `KtlsHw` trait (`exec` a command, `post` a WQE on the TX SQ or async
ICOSQ); the live datapath does not implement it yet, so the offload is
**model-tested only** (`src/mlx5/ktls_model.rs`, tests in
`drivers/net/mlx5/ktls`). Details in [`mlx5.md`](./mlx5.md) §11.

## 4. Invariants & safety properties

- Received frames are placed into buffers the driver domain *owns*; no
  cross-domain view until the frame is moved via Narf-Ring ownership transfer.
- Descriptor rings validate every writable field before trusting.

## 5. Architecture notes

Bus transport differs per platform: PCIe on both primary archs; MMIO
only on embedded aarch64.

## 6. Dependencies

- **Consumes:** `drivers/` (framework), `io/`, `ipc/`, `interrupts/`,
  `capabilities/`, `bus/` (device discovery), `net/` (implements the
  frame-ring contract).
- **Provides to:** raw-frame Narf-Ring consumers (`net/` contract
  exposes them to the userspace stack).

## 7. Stage assignment

virtio-net in Stage 3 as a byproduct of `drivers/virtio/`; real-hardware
driver (candidate: Intel E1000 or IGC as the simplest starting point) in Stage 4.

## 8. Resolved decisions

### 8.1 First real-hardware target (resolved)

**Decision:** **E1000 (8086:100e) and IGC (8086:15f3 family)**
together. E1000 covers QEMU compat + ancient hardware test
beds; IGC is modern Intel client NICs (Tiger Lake+).

**iwlwifi and ath11k** are moved to `drivers/wireless` as of
Stage 3 bring-up.

MLX5 / ConnectX-class is deferred to Stage 5+ when fast-path
networking has a concrete consumer demanding RDMA / GPUDirect
features. The fast-path infrastructure (`net/spec` §8.4) is
ready when MLX5 is ready.

### 8.2 RSS / multi-queue policy (resolved)

**Decision:** mirrors `drivers/virtio/spec` §8.3 —
**CPU-count based, capped by device support**.

E1000 (single-queue legacy) → 1 queue, single-vector MSI-X.
IGC (four queues per direction on I225/I226) →
`min(cpu_count, 4)` initial queue pairs with MSI-X per pair.

RSS hash schemes follow `net/spec` §8.3 `RssScheme` enum;
drivers translate to hardware-specific RSS tables.

### 8.3 Zero-copy TX (resolved)

**Decision:** **shared TX-ring slot layout with embedded
DMA buffer cap** so Narf-Rings + the driver's TX descriptor
ring share the same packet-buffer phys addresses.

```rust
#[repr(C)]
pub struct TxSlot {
    pub buf:    Cap<DmaBuffer, Read>,    // packet payload (in user-space pool)
    pub len:    u16,
    pub flags:  u16,                     // CSUM_OFFLOAD | TSO | ...
    pub _pad:   [u8; 4],
}
```

When a stack daemon submits a TX slot, the driver reads the
buf cap, resolves to the underlying DMA buffer (the
fast-path huge-page pool), points the NIC's TX descriptor
directly at the buffer's phys addr, and rings the doorbell.
No copy.

For the IRQ-driven path (default, non-fast-path), the slot
can carry an inline payload or a DMA-buffer cap; drivers
support both. For fast-path (`dispatch = Polled`), only the
DMA-buffer-cap form is supported (consumer is expected to
manage its own pool).

## 8a. Realtek PHY / RX descriptor sub-module (`rtl_phy`)

References (public-only):
- **Realtek "RTL8125 Series 2.5 Gigabit Ethernet Controller —
  Registers Datasheet" Rev. 1.0** — Realtek. Public document.
  §2.10 PHYAR PHY Access Register layout (Flag bit 31; register
  address bits 26..21 with 5 valid bits for Clause 22; data bits
  15..0). §3.1.2 Receive Descriptor Format (16 bytes, OWN/EOR/FS/
  LS/MAR/PAM/BAR/RES/length packing).
- **Realtek "RTL8111B/RTL8168B Integrated Gigabit Ethernet
  Controller — Registers Datasheet" Rev. 1.0** (Jan 2006) — Realtek.
  Public. The "B" PHYAR + RX descriptor layouts that the RTL8125
  inherits unchanged.
- **IEEE 802.3 Clause 22** — public MII MDIO frame format. PHYAR
  is the MMIO-shaped wrapper around Clause 22 reads/writes.

Surfaced:
- `phyar_read_request` / `phyar_write_request` / `phyar_data` /
  `phyar_done` for the MMIO offset 0x60 register.
- `prepare_rx_desc` (host → chip) and `RxStatus::parse` (chip →
  host) for the 16-byte RX descriptor.
- MII Clause 22 register addresses (BMCR / BMSR / PHYSID1/2 /
  ADVERTISE / LPA / GBCR / GBSR) and the BMCR/BMSR bit constants
  for reset / autoneg / link-up / speed-100 / speed-1000 / full-
  duplex.

## 9. ABI versioning

Per-driver crates export the `BusDevice` match table; the
net-driver-trait surface (`NetIface`) is exported through
`net/`'s SDK at `@v0`.

`NET_DRIVER_ABI_MAJOR = 1`, `NET_DRIVER_ABI_MINOR = 0`.

## 10. Open questions

(none — all v0.1 questions resolved in §8)
