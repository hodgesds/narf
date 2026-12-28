# drivers/nvme — Specification

> Status: **v1.0** (Stage 4 design lock). v0.1 outlined the
> queue-pair model + identify flow; v1.0 locks the
> multi-queue policy, the CMB/HMB scope, and the data-protection
> posture.

## 1. Purpose & scope

**Owns:** NVMe controller init (admin queue), I/O queue pair
management, submission/completion entry marshalling, command set
support (read, write, flush, TRIM at minimum).

**Does NOT own:** Filesystem (later, out of scope of the kernel tree),
multipath / fabrics (defer).

## 2. Assumptions

- PCIe enumeration has found an NVMe class controller.
- `io/` DMA buffers + IOMMU context available.
- `interrupts/` can wire MSI-X vectors, one per I/O queue.

## 3. Public interface

Capability-resolved request buffers and scatter-gather lists get a private
view mapped into the submitting controller's requester domain. The view
retains the caller's backing through terminal completion or reset; it does
not mutate a shared caller's mappings. PRP lists use that controller's DMA
pool. Failed unmap invalidation pins the owner instead of recycling pages.


- Inbound (capability-gated):
  - `Cap<Namespace, Submit>` — submit on a **shared** I/O queue.
    `block/`'s multi-queue dispatcher (Stage 4) chooses the actual
    physical queue per-submission for load-balanced shared use.
  - `Cap<IoQueue, Own>` — exclusive use of one I/O queue pair, with
    sequential completion guarantees. Required for workloads that
    need strict per-submitter ordering (database WAL, journaled FS
    commit). This is how SPDK achieves determinism for storage
    engines.
- Outbound: **per-queue Narf-Ring handles** + a multiplexer ring
  exposed to `block/` for the shared-queue case. The driver owns N
  physical I/O queues and exposes them via N rings; `block/` selects
  per-submission queue affinity.

- Data pointers (`imp::prp`, mirroring Linux `nvme_pci_setup_data_prp`):
  `setup_prps(addr, len, lists, list_dma) -> Result<PrpPair, PrpError>` builds
  PRP1 / PRP2 / a chained PRP list for a physically contiguous buffer at any
  dword-aligned offset; `prp_list_pages_needed`, `max_transfer_bytes(mdts,
  mpsmin)` (MDTS in CAP.MPSMIN units, clamped to `NVME_HOST_MAX_TRANSFER` =
  2 MiB), `host_page_supported(mpsmin)` and `decode_namespace_format(id_ns)`
  (FLBAS index incl. bits 6:5, LBA size 512..=65536, metadata ⇒ unusable).
- `Controller::max_transfer_bytes()`, `Controller::is_dead()`,
  `Controller::nvm_io_at(opcode, lba, n_blocks, buf, offset)`;
  `read_lba` / `write_lba` accept any contiguous buffer up to the max
  transfer. `IdentifyController::mdts`, `NvmeCaps::to` +
  `ready_timeout_ms()` (Linux `(CAP.TO + 1) * 500 ms`, 5 s floor).
- New `NvmeError` variants: `UnsupportedPageSize` (CAP.MPSMIN > 4 KiB, bring-up
  refused as Linux `nvme_enable_ctrl` does), `BadTransfer`,
  `ExceedsMaxTransfer`, `ControllerDead` (an I/O command timed out; later I/O
  refused), `NamespaceUnusable`, `GateTimeout` (the controller's request gate
  never came free; see the gate paragraph below).
- `NvmeBlockSync` / `NvmeBlockDevice` split a request into commands of at
  most `min(max_transfer, 128 KiB scratch)` / `max_transfer` bytes, in units of
  the namespace's LBA size.

- **Multiple controllers** (Linux `nvme_probe` per PCI function). `probe` runs
  once per NVMe function and installs it as the next instance `nvme<C>` (probe
  order = PCI enumeration order); each instance owns its BAR mapping, admin and
  I/O queues, MSI-X vectors and 128 KiB DMA scratch behind its own
  request gate. Re-probing an installed function is a no-op.
  Failed controller or I/O-queue initialization logs the PCI address, phase
  and original `NvmeError` before returning `ProbeError::BadDevice`; failed
  controllers are still disabled before their resources are released.
  Bring-up enters PCI D0 and configures the requester's DMA domain before
  enabling mastering. All admin/I/O queues, Identify/namespace pages,
  command staging, synchronous scratch and queue-local PRP pools allocate
  through that `DmaDevice` with a 64-bit coherent mask; device addresses
  are IOVAs in translated mode. `mq::IoQueue::new` takes that DMA
  configuration for its PRP pool. `DomainId::DRIVER_0` remains the CPU
  memory label and never substitutes for the PCI requester's IOMMU domain.
- **Queued I/O submission** (`imp/mq.rs`, `imp/req.rs`; Linux blk-mq +
  `nvme_queue_rq` / `nvme_irq` / `nvme_process_cq`). Every I/O queue
  (`mq::IoQueue`) has its own command-id tag space — `depth - 1` tags, depth
  = `min(CAP.MQES + 1, 1024)` (Linux `io_queue_depth`), no fixed constant —
  a per-command slot (state, waker, owned DMA resources: the command's PRP
  list page from the queue's pool and a pin on the caller's payload), a
  submission lock held only to write one SQE and ring the doorbell, and a
  completion lock held only to walk fresh CQEs. Nothing is held across an
  await. The host asks for one queue pair per CPU (`host_io_queue_pairs()`,
  Linux `nvme_setup_io_queues`), bounded by the controller's grant (Set
  Features — Number of Queues), the MSI-X table and the IDT vector supply
  — each a *bound on the count*, as in Linux `nvme_setup_irqs`, never a
  reason to fall back to polling (a table with fewer entries than CPUs
  gives `size − 1` MSI-X queues); a CPU submits on the queue the
  controller's CPU → queue map names (`req::QueueMap`, built once per queue
  setup by `req::nvme_pci_map_queues` — Linux `nvme_pci_map_queues` →
  `blk_mq_map_hw_queues`: every CPU in a queue vector's managed affinity
  maps to that queue; `blk_mq_map_queues` when the I/O queue shares the
  admin vector).
  Completions are consumed as `nvme-pci` consumes them: on an IRQ-driven
  queue only the queue's MSI-X handler (installed with the queue as its
  cookie, Linux `nvme_irq` → `nvme_process_cq`) reaps the CQ, matching
  CQEs to their command id, publishing in the slot and waking the owner by
  reference; **a waiter on an IRQ-driven queue never looks at the CQ** (no
  poll slice, no phase check of its own), so a lost or undelivered
  interrupt is not a silent slowdown but surfaces at the command's
  timeout (below). On a queue created without a vector (the polled
  fallback, Linux `poll_queues`) the waiter reaps (`nvme_poll`) and asks to
  be polled again at once — a cooperative busy-poll, `blk_poll` with
  `cond_resched`. The owner reaps (frees) in process context either way.
  The gate-free data path is
  `req::NvmeRequest`: one future per block request, posted on the
  submitting CPU's queue from an immutable snapshot of the controller's
  queues + geometry (`req::IoPath`, republished whenever the gate holder
  changes either), awaiting its own completion while any number of other
  requests are at the device. `NvmeNamespaceBlock::queue()` /
  `NvmeBlockDevice::submit` expose it as a `narf_block::BlockQueue`
  (`req::NvmeQueue`), so `SyncBlock::submit` returns a *pending* future;
  the request gate is taken only on the slow paths (timeout → reset +
  replay, controller found dead or mid-reset at submission). Requests
  longer than MDTS are issued as a sequence of commands. Flush is queued
  too, and so are Dataset Management (`NvmeQueue::discard`,
  `BlockOp::Trim`) and Write Zeroes: each is posted like a read, takes no
  gate, and resolves from its completion interrupt. A queued discard builds
  its one-range list in a page of its own from the queue's PRP-list pool
  (Linux `nvme_setup_discard` allocates one per request), cleared first and
  held until the command's terminal completion; a range longer than the
  32-bit length field is a sequence of commands. The gate-held
  `dataset_mgmt_ns` / `write_zeroes_ns` and the controller's shared DSM page
  serve only the synchronous `BlockDeviceSync::trim`.
  Scatter-gather (`narf_block::SgRequest` over a `Cap<PageList, Read>`,
  `req::NvmeQueue::submit_sg`): the block layer splits to this queue's
  `QueueLimits` (MDTS, 513 pages per command, dword alignment) and the
  driver builds PRP1 + a per-command PRP-list page straight from the
  list's segments (`req::build_rw_sqe_segments`); the list is pinned in
  the command's slot until the terminal completion like a buffer.
  `BlockCompletion::tag` encodes `(instance, qid, cid, generation)`;
  `cancel(tag)` issues an NVMe Abort (admin opcode 0x08,
  `Controller::abort_command`) and reports `Cancelled` exactly when the
  controller says it aborted the command (completion dword 0 bit 0 clear),
  whose owner then completes with `BlockError::Cancelled`. Dropping a
  request future before completion *abandons* its command: the slot keeps
  the tag, PRP page and payload pin until the CQE lands (reclaimed by the
  next process-context visitor) or the queue is torn down — never freed
  under a possibly live command (AGENTS.md invariant 7).
  **Timeouts are per queue, not per waiter** (blk-mq
  `blk_rq_timed_out_timer`): each `IoQueue` owns one `narf_time::timer::TimerList`
  armed for the earliest outstanding deadline; its expiry marks every
  expired command and wakes its owner, who then does what Linux
  `nvme_timeout` does, in its order: terminal states first (queue torn
  down → `Reset`), then "did we miss an interrupt?" — **one** poll of the
  CQ (`nvme_poll_irqdisable`); a completion found there completes the
  command normally, logged `I/O tag <t> (<cid>) QID <q> timeout,
  completion polled` (rate-limited: the first 8, then every 64th) and
  counted in the queue's `irq_missed` (an IRQ-driven queue) as well as
  the global `late_completions()`; otherwise the reset + replay below.
  **Self-diagnosis of the completion path** (one boot answers "do this
  drive's interrupts arrive?"): `create_io_queues_preferred` logs
  `nvme: <bdf>: <n> I/O queue(s), <mode>, depth <d>, <cpus> CPU(s): q<i>
  vec <v> msix <e> cpu <c>; …` (`cpu`: where the interrupt core delivers
  the vector now) — `mode` is `msix` or `polled (<the step
  that gave MSI-X up>)` — and `/proc/narf/nvme_queues` lists, per queue,
  the same route with `isr_runs`, `reaped_isr`, `reaped_poll`,
  `irq_missed`, `slow_pickups` (ISR-published completions the waiter
  picked up more than 10 ms later: the interrupt arrived, the wake did
  not reach the waiter) and `pickup_max_us` (`IoQueue::stats()`). The
  sync wrappers (`NvmeNamespaceBlock::read` / `write` through `sync_io`)
  stay polled — the paths that run before interrupts work or may not
  sleep (early boot, panic, gate-held Flush/DSM): they post a tagged
  command on the same queues and spin responsively on the CQ for their
  own slot, bounded by the command's deadline — no `block_on` (they may
  be called from inside an executor poll), no IRQ wait, and no longer
  one-in-flight per controller: the gate they hold serialises the
  controller's scratch, not the device.
  `controller_count()`, `instance_of(PcieAddr)`, `with_controller_at(instance,
  f)`, `admin_passthrough_at(instance, ..)`, `remove_controller(instance, cap)
  -> Option<bool>` (refuse I/O, unregister its block devices and node, then
  `disable_after_failure`: CC.EN=0 confirmed before DMA is freed, leaked
  otherwise; re-probe brings it back under the same instance).
  `with_controller` / `admin_passthrough` / `NvmeBlockSync` /
  `NvmeBlockDevice` address instance 0.
  Controller access preserves the caller's interrupt state. A contended
  process-context caller with IRQs enabled cooperatively yields after a
  short spin, allowing a descheduled holder on the same CPU to release the
  gate. IRQ/masked and non-stackful callers service pending TLB-shootdown
  and membarrier acknowledgements while waiting; they never re-enable IRQs
  or invoke framebuffer/device pumps from the gate wait.
  **The gate wait is attributed and bounded.** Every acquisition records
  the holder (CPU, scheduler task id) and the TSC time alongside the gate
  — two relaxed atomic stores, nothing on release, nothing else on the
  uncontended path. A waiter that has waited `GATE_STALL_WARN_MS` (2 s)
  logs who holds the gate and for how long, the holder's last progress
  mark, and who is waiting (CPU, task, interrupt state, and whether the
  holder is on the waiter's own CPU), repeating every
  `GATE_STALL_REPORT_EVERY_MS` (10 s). Once the holder has shown no
  progress for `GATE_STALL_FAIL_MS` (60 s) of the waiter's wait, the
  waiter logs an error and fails with `NvmeError::GateTimeout`: block I/O
  returns `BlockIoError::DriverError` / `BlockError::IOError`,
  `with_controller*` / `admin_passthrough*` return `None`, the AER
  supervisor skips the round, `remove_controller` returns `Some(false)`
  without touching the controller. It is an error, not a panic: a waiter
  nested on its holder's stack (a wait loop that pumps the scheduler into
  a task wanting the same controller) releases the holder by returning.
  The reset + replay path marks progress after each reset, so a holder
  working through a timeout is not mistaken for a stalled one.
  `gate_stall_reports()` / `gate_timeouts()` count both events.
- **Reset / recovery + hot-remove** (Linux `nvme_reset_work` / `remove`).
  `Controller::reset_recover(cap) -> Result<RecoveryReport, NvmeError>`:
  snapshot identity (IDENTIFY + namespace set), `disable_after_failure`,
  full `bring_up`, I/O-queue recreation, then an identity gate —
  serial / model / vendor must match the snapshot (firmware revision is
  not identity); a mismatch stops the foreign device again and returns
  `NvmeError::IdentityChanged`, and a changed namespace set on the same
  controller is reported as `RecoveryReport::namespaces_changed` for
  re-publication. A controller that cannot be shown stopped stays dead
  and I/O keeps failing; the first submit / flush that finds a
  controller dead tries the recovery again before proceeding.
  Every re-publication (`republish`: rescan, recovery, AER) looks after it
  registered whether the controller was removed meanwhile, and withdraws
  what it registered if so: `remove_controller` marks the slot before it
  withdraws, so nothing of a removed controller stays registered.
- **Command timeout → reset → replay** (Linux `nvme_timeout`,
  `nvme_reset_work`, `nvme_retry_req`). Every I/O-queue command — Read,
  Write, Flush, Dataset Management, Write Zeroes — has `IO_TIMEOUT_MS` =
  30 s (Linux `nvme_io_timeout`); admin commands keep 5 s and are never
  replayed, so a broken controller still fails its probe in seconds.
  When the budget runs out the CQ is looked at once more before the
  command is declared lost (Linux `nvme_poll_irqdisable`, "timeout,
  completion polled"; counted by `late_completions()`). A lost command
  marks the controller dead, and the sync block entry points
  (`NvmeBlockSync` / `NvmeNamespaceBlock` read / write / write_fua /
  flush / trim, `NvmeBlockDevice` submit / flush / discard) then
  **reset the controller at the timeout site and replay the request**
  (`run_with_replay`), under the request gate held from the first
  attempt through the reset to the last replay, so no other command can
  run in between. The replay budget is `IO_MAX_RETRIES` = 5 (Linux
  `nvme_max_retries`) *consecutive timeouts on the controller* — reset
  by any completed command — so one request is attempted at most six
  times, and a controller that stopped answering altogether costs later
  requests one attempt each. The request fails (`CompletionTimeout` →
  `BlockIoError::DriverError` / `BlockError::IOError`) when the budget
  is spent, the reset fails, the namespace set changed across the reset
  (re-published, not replayed: the request's geometry is stale), or the
  final shutdown has begun (no reset then). Each replay restarts the
  request at its first block and re-stages every chunk from the caller's
  data; all five request kinds are idempotent under repetition with
  nothing in between. Deviation from Linux: no Abort command is sent
  first — the first expiry resets. `io_replays()` counts replays.
  `remove_controller` is also
  the driver's bus remove hook (bus §9.5): a `Detach` event for its
  function withdraws its block devices and node and disables it.
- **Namespace scan** (`imp::ns`, Linux `nvme_scan_work`): Active Namespace List
  (CNS 2) from NVMe 1.1, else `1..=NN`, capped at 1024; Identify Namespace per
  NSID, skipping NCAP=0 (inactive), NSZE=0 and unusable LBA formats; NGUID /
  EUI64 from Identify Namespace, overridden by the Namespace Identification
  Descriptor list (CNS 3, NVMe 1.3+). An error-status completion skips that
  namespace; a timeout aborts bring-up with the page parked for
  `disable_after_failure`. `Controller::namespaces()`,
  `Controller::nvm_io_nsid_at(nsid, ..)`, `IdentifyController::{ver, nn}`.
- **Block names and identity.** Namespace `k` (0-based, ascending NSID) of
  controller `C` registers as `nvme<C>n<k+1>` through
  `narf_block::register_block_device_with_identity` with a
  `narf_block::DiskIdentity` (`transport "nvme"`, controller PCI address,
  model/serial/firmware, vendor id, NSID, EUI64/NGUID/UUID), and is
  partition-scanned (`nvme<C>n<k+1>p<P>`). Every entry is behind the registry's
  `narf.disks` guard. `NvmeNamespaceBlock::new(instance, nsid)` is the
  registry device. **Names are not identity**: they shift when a controller is
  added, removed or fails to probe; consumers identify disks by filesystem
  UUID / PARTUUID or `DiskIdentity`.
- **Flush / FUA / shutdown** (`imp::shutdown`). `IdentifyController::{vwc,
  rtd3e}`; `Controller::has_volatile_write_cache()`, `flush_nsid(nsid)` (I/O
  opcode 0x00 when VWC bit 0 is set, else a no-op success; the 30 s I/O
  budget, a timeout marks the controller dead and the block entry points
  reset + replay), FUA = Write CDW12 bit 30 (native;
  `capabilities().fua = true`), `Controller::shutdown()` (flush every
  namespace, then CC.SHN = normal and wait for CSTS.SHST = complete within
  `clamp(RTD3E, 5 s, 60 s)`, Linux `nvme_disable_ctrl(shutdown)`; I/O refused
  afterwards). `shutdown_all_controllers()` is registered as the
  `narf_power::system` shutdown hook `"nvme"`, run on every reboot /
  power-off after the persistent-log flush (Linux `device_shutdown`; the
  filesystems were synced by userspace, or by the emergency sync of a forced
  orderly power-off, before the transition began). It
  refuses new requests, waits up to `SHUTDOWN_DRAIN_TIMEOUT_MS` (30 s, Linux
  `NVME_IO_TIMEOUT`) per controller for the in-flight command to release the
  request gate, then flushes + sends CC.SHN; a controller that never drains
  still gets CC.SHN written straight to the register (`SlotShutdown::Forced`,
  logged as an error). Never waits from interrupt context.
- **Dataset Management / Write Zeroes** (#927). `IdentifyController::oncs`
  (bytes 520..522); `Controller::supports_dataset_mgmt()` (ONCS bit 2),
  `supports_write_zeroes()` (ONCS bit 3, and not a controller Linux gives
  `NVME_QUIRK_DISABLE_WRITE_ZEROES`), `dataset_mgmt_ns(ns, ranges)`
  (I/O opcode 0x09 with CDW11 AD=1; at most 256 ranges per command; the
  range-definition length is the 1-based block count, NVM Command Set
  §3.2.3 Figures 39–41; the range list is staged in the controller's
  persistent DSM page) and `write_zeroes_ns(ns, lba, n_blocks)` (opcode
  0x08, CDW12 NLB 0-based, at most 65 536 blocks per command, no data
  transfer). Both return `NvmeError::NotImplemented` on a controller
  without the ONCS bit — never a silent success. The block surfaces
  advertise exactly what ONCS supports: `BlockDeviceSync::supports_trim`
  / `trim` on `NvmeBlockSync` / `NvmeNamespaceBlock`, and
  `NvmeBlockDevice::supports(Discard | WriteZeroes)` with
  `BlockOp::Trim` / `BlockOp::WriteZeroes` issuing the real opcodes
  (the request buffer is never written to the device). The advisory
  DMRL / DMRSL / DMSL processing limits are not yet parsed; commands
  stay within the architectural limits above.
- **System suspend / resume** (`DevicePmOps`, #926). `suspend` drains the
  request gate (30 s budget; `DeviceSuspendError::Busy` if it never frees —
  no forced quiesce, unlike final shutdown), then `Controller::suspend_pm`:
  Flush every namespace + CC.SHN (the shutdown path), queue teardown and
  CC.EN clear (Linux `nvme_suspend` = `nvme_dev_disable(shutdown = true)`).
  `resume` (`Controller::resume_pm`) is a full re-init — `bring_up` +
  `create_io_queues_preferred` (Linux `nvme_resume` = controller reset) — followed by
  an identity re-check against the pre-suspend snapshot (Identify
  serial/model/NN + the registered namespace set; the firmware revision is
  not compared). A mismatch leaves the controller torn down, removes the slot
  with its block devices, partitions and `/dev/nvme*` nodes, and fails the
  resume rather than serving a different disk under the old registrations; the
  new controller binds on the next probe.
  The PCI layer then puts the function into D3. In suspend-to-idle `suspend`
  can keep the controller on instead (`imp::sleep`, the host-managed half of
  Linux `nvme_suspend`): the queues stay, the controller goes to power state
  NPSS, and the PCI state saved through `PciDevPm` keeps the PCI layer from the
  function. That needs NPSS above 0, ASPM on both ends of the link and no
  `NVME_QUIRK_SIMPLE_SUSPEND`. The quirks (`imp::quirks`) come from the PCI ID,
  the machine, `acpi_storage_d3` (an AMD machine with low-power S0, or
  `StorageD3Enable` in `_DSD`; not with `nvme.noacpi`, nor with
  `NVME_QUIRK_FORCE_NO_SIMPLE_SUSPEND`), `nvme.quirks=VID:DID:name,^name-…` on
  the command line, and the model and firmware. `no_apst`, `no_deepest_ps` and
  `disable_write_zeroes` act too. A controller that refuses
  the state is shut down after all. `resume` sets the old power state again, or
  resets the controller when that fails. Hibernation always shuts down
  (`nvme_simple_suspend`).
  From the start of `suspend` new requests are held back (Linux
  `nvme_start_freeze` / `nvme_quiesce_io_queues`), and the commands at the
  device get up to 30 s to finish (`nvme_wait_freeze_timeout`); the teardown
  requeues what is left. A held request waits in its future, and a synchronous
  caller yields, until `resume` rebuilt the queues; then it is served. It fails
  only when the resume fails or the controller is removed. Two callers fail at
  once instead of waiting: a task that runs the device transition
  (`narf_power::device_pm::in_transition`), since the resume waits for it, and
  a synchronous caller that cannot sleep. A plain (non-stackful) kernel task
  that waits for a filesystem inside its own poll (`filesystem/src/sync_wait.rs`,
  which warns about each such caller) stays in that poll until the resume, so
  its CPU cannot be stopped: `cpu_park` gives up after 100 ms, and the suspend
  ends with `-EBUSY` and rolls back. A suspend that does not end with the
  controller suspended releases the requests again. The PCI function reset
  (`reset_prepare` .. `reset_done`) holds requests the same way.
- **Interrupt / multi-queue datapath + AER** (#928). Probe runs
  `Controller::create_io_queues_preferred`: Set Features — Number of
  Queues (FID 0x07, NVMe Base Spec 2.0c §5.27) + per-queue MSI-X pairs
  (`create_io_queues_msix`), falling back to the single polled pair
  (`create_io_queue`) only when MSI-X is unavailable or the negotiation
  is refused before any queue was created (`NvmeError::Msix` is the
  contract for "nothing created yet"; any other error stops the
  controller instead). MSI-X entry 0 stays the admin queue's (Linux
  `nvme_create_cq`: `vector = num_vecs == 1 ? 0 : qid`); I/O queues
  use entries `1..=granted` with `IV = qid`, `IEN = 1`, one IDT
  vector + installed handler each. The driver never picks a CPU: entries
  are activated (`MsixTable::activate_vector`) with Linux's placement and
  the interrupt core chooses the CPU. The admin entry is unmanaged
  (`nvme_pci_enable` → `pci_alloc_irq_vectors(pdev, 1, 1, ..)`,
  `irq_default_affinity`) and keeps that as `nvme_setup_irqs`' pre-vector;
  the I/O entries take `irq_create_affinity_masks(num_vecs, { pre_vectors:
  1, calc_sets: nvme_calc_irq_sets })` (NARF has no `write_queues` /
  `poll_queues`, so one set) — managed, spread over the CPUs — after
  `irq_calc_affinity_vectors` as `pci_alloc_irq_vectors_affinity` runs
  it. Completions are reaped in the vector's handler on the CPU it is
  delivered to (`nvme_irq`). An entry that
  cannot be programmed is never advertised as a vector: a failed admin
  entry leaves the admin queue vector-less (so a single I/O queue that
  would share entry 0 is created with IEN=0); a failed single-I/O-queue
  entry (programming or the global enable, which that path sets itself)
  creates that queue polled (IV=0, IEN=0);
  a failed multi-queue entry reports `Msix` (polled fallback). Each is
  logged. The admin queue's vector is tracked on its own
  (`Controller::admin_irq_vector()`; the public `irq_vector` field is
  repointed at the first I/O queue's vector by the multi-queue setup):
  it is the vector the AER supervisor parks on, and
  `disable_after_failure` releases it together with every I/O vector,
  each exactly once. Block-layer reads / writes go through the
  gate-free async path: `BlockDevice::submit` returns an
  `NvmeRequest` future (`imp/req.rs`), which posts its command on
  the submitting CPU's queue with a per-tag slot and awaits its own
  completion — no gate is held across the await, and any number of
  requests may be at the device at once (see §10.1). The sync
  wrappers (`submit_io_irq` → `nvm_io_dma` /
  `nvm_io_multipage` → `submit_io_sync`) post the same way and wait
  with `Cmd::wait_sync`, a responsive spin on the CQ bounded by the
  command's deadline (`IO_TIMEOUT_MS`, 30 s). Both forms complete
  through the per-tag slot: `IoQueue::process_cq` matches each CQE
  to its slot by `cqe.cid` (`mq::complete_one`) and wakes the
  owner; on an IRQ-driven queue the waiter never touches the CQ
  itself — the handler reaps and wakes it, and the queue's timeout
  timer wakes it at the deadline, where the one poll either finds
  the completion ("timeout, completion polled", `irq_missed`) or,
  finding nothing, returns `CompletionTimeout` and marks the
  controller dead. On a vector-less queue the waiter re-polls
  cooperatively (`Cmd::poll_outcome` reaps when the head is fresh).
  The waker is registered in the slot before the state re-check
  that follows it, which is what closes the lost-wakeup window.
  (`submit_io_finish`, the former single-shot drain, is gone; so
  are `submit_sqe_irq`, `reap_io_cqe`, `submit_io_begin` /
  `submit_io_poll` / `submit_io_finish` and `IoInFlight` — the
  `Cmd`-based form replaced them.) No `IrqSafeSpinLock` is ever
  held across a suspension point and no `block_on` appears on this
  path. The request gate is taken only on the slow paths (a command
  timeout, a controller found dead or mid-reset at submission, the
  AER drain + rescan); the request-gate → async-Mutex migration
  was bypassed, not completed — the data path runs on immutable
  `IoPath` snapshots published by the gate holder instead. Bring-up enables Async Event
  Configuration (SMART/health + namespace-attribute-changed, FID
  0x0B) and posts the controller's own AER limit, AERL + 1
  (Identify Controller byte 259), clamped to the depth-8 admin
  queue's cap of 7 — ≥4 on any controller at the recommended
  AERL ≥ 3 (§5.2; see §8.4). QEMU's emulated controller (1b36:0010)
  keeps 3, the count its smokes are written against. The admin
  submit path is CID-aware: a stray AER completion at the CQ head
  is stashed (`Queue::stray_aer`) for `drain_aer_events`, never
  mistaken for the awaited command's CQE. A Stage::Late supervisor
  task parks on each instance's admin vector (250 ms deadline) and
  drains AERs; a namespace-attribute-changed Notice triggers
  `Controller::rescan_namespaces` + withdraw/re-publish of the
  block devices, the same pair `recover_slot` uses after a reset.
- `/dev/nvme<C>`: one controller node per instance
  (`narf_filesystem::devfs::register_nvme_controller(instance, node,
  namespaces)`); `NVME_IOCTL_IO_CMD` / `NVME_IOCTL_IO64_CMD` are refused
  (EOPNOTSUPP: no I/O-queue passthrough yet); its admin passthrough and `write`
  are allowed only under `narf.disks=all` or when every namespace of that
  controller is the identified boot medium. Device PM registers `nvme<C>`
  per instance (`DevicePmOps`).
- **Who may send which command** (Linux `nvme_cmd_allowed`, `-EACCES`).
  Command flags, and on `/dev/nvme<C>n<N>` an nsid other than N's, are
  `EINVAL` first. `CAP_SYS_ADMIN` in the initial user namespace opens
  reset, rescan and, whatever the descriptor's access mode, every command
  but Set Features of what the driver manages itself: FID 07h, 0Ch, 0Dh,
  0Fh and 16h. Without it:
  - admin commands: Identify with CNS 00h, 01h, 05h, 06h or 08h only.
  - I/O commands on `/dev/nvme<C>n<N>` (`NVME_IOCTL_IO_CMD`,
    `NVME_IOCTL_IO64_CMD`): those the controller's Commands Supported and
    Effects log (LID 05h, read when first needed) lists as supported and
    without effects beyond the contents of blocks; one that sends data or
    changes blocks needs a descriptor open for writing. No vendor or
    fabrics command, and none at all on a controller without the log or
    whose log command timed out (asked again after a reset).
  - `NVME_IOCTL_SUBMIT_IO`: the same rule as `NVME_IOCTL_IO_CMD`.
  - Stricter than Linux: the buffer must be exactly as long as the
    command's transfer (`EINVAL`), and a command whose length the driver
    does not know, such as Copy, needs the capability.
- **Block size of a passthrough buffer.** A Format NVM, Namespace
  Management or Namespace Attachment sent through `admin_passthrough_at`
  is followed, whatever its outcome, by a namespace rescan under the same
  gate. A length worked out from a block size (SUBMIT_IO always, the other
  I/O ioctls without the capability) is checked again under the gate: the
  command fails with `EIO` if the namespace's block size differs by then,
  if no scan has succeeded since such a command, or, after one that timed
  out and may still be running, until the controller has been reset.
- Loadable module (`--no-default-features --features module`,
  `src/module_probe.rs`): a polled NVMe host written only against KSYMTAB
  exports. It matches PCI class `01:08:02`, prepares the function and resets
  the controller. It builds one admin and one I/O queue pair (depth 16,
  completions polled with `narf_dma_wait8`), identifies namespace 1, and
  registers the first free `nvme<N>n1` with `narf_blk_register` (block
  datapath ABI). Data moves through a 64 KiB module DMA buffer with a fixed
  PRP list, bounded by MDTS. The identify VWC bit sets the disk's
  volatile-cache flag (flush issues NVM Flush). Remove and unload disable
  the controller. Power-off and restart request normal shutdown before
  disabling it. Queue buffers stay retained until the controller
  acknowledges disable. The x86_64 `release` preset
  selects `nvme = "m"` so the module can publish the root device before root
  discovery. `cargo narf smoke nvme-module-block-smoke` exercises the polled
  datapath in QEMU with the built-in PCI matches suppressed.

## 4. Invariants & safety properties

- The AER supervisor always reaches an await point, including when no NVMe
  controller is installed. An empty controller registry parks for the normal
  supervisor poll interval, permitting peer executor tasks to make progress.

- PRP / SGL lists validated against the DMA buffer's bounds.
- **An IRQ-driven I/O queue's waiter never reaps the CQ** (`mq::Cmd`,
  Linux `nvme-pci`): the queue's handler publishes every completion and
  wakes the owner; the only other look at the CQ is the one poll the
  timeout path makes (`IoQueue::poll_cmd`, Linux `nvme_timeout`). A
  completion found only there is logged "timeout, completion polled" and
  counted (`IoQueue::stats().irq_missed`). No poll slice may be added to
  the IRQ-queue wait: it turned a missing interrupt into a per-request
  slowdown no gate noticed. Polled completion exists exactly where Linux
  has it — vector-less queues and the synchronous pre-interrupt paths.
- The MSI-X table size, the IDT vector supply and the controller's grant
  bound the I/O queue *count*; none of them selects the polled fallback
  while at least one I/O entry can be programmed.
- No DMA buffer a command may still reference is freed: every I/O command's
  PRP-list page and payload pin live in its queue slot until its terminal
  completion (a dropped future abandons, never frees); a timed-out I/O
  marks the controller dead and its slot keeps the pages until the reset's
  teardown frees them (controller confirmed stopped) or leaks them
  (`retained_io_buffers()`); a timed-out admin passthrough leaks its pages,
  and a timed-out Identify / Security Send / Security Receive parks its data
  buffer in `in_flight_dma` until `disable_after_failure` confirms the
  controller stopped.
- A queue is quiesced under its submission lock before it is torn down, so
  no command can be posted to a queue the device no longer has; every
  command in flight at teardown is marked reset and its owner requeues it
  on the rebuilt queues (Linux `nvme_cancel_request` → retry).
- A completion is matched to its command by id against the queue's slot
  table; a CQE for a free, already-completed or reset slot is a stray:
  counted (`stray_cqe_drops()`), reported, dropped. Tags rotate (a freed
  tag is the last to be reused) so a late completion for a timed-out
  command does not land on a new one.
- Interrupt context never frees: the ISR publishes status and wakes by
  reference; owners reap in process context.
- An admin command timeout (5 s) fails that command only: it does not mark
  the controller dead and is never replayed. (Linux resets on an admin
  timeout, but after 60 s; at 5 s a slow Format NVM or vendor passthrough
  would reset the controller under the root filesystem.) Its late completion
  cannot be mistaken for another command's (CID match) and cannot block AER
  delivery: `drain_aer_events` drops a head entry that is not an outstanding
  AER's completion as a stray — admin commands are synchronous under the
  gate, so such an entry has no waiter.
- A caller-owned data buffer (`NvmeBlockDevice::submit`'s cap-resolved
  `DmaBuffer`) is not released under a command that may still be live: a
  request that fails with a timeout returns only after the controller was
  reset at the timeout site, and if the controller is still dead without a
  confirmed stop (`Controller::may_still_dma()`: CSTS.RDY never dropped, the
  final shutdown had begun, or the gate could not be taken to find out) one
  reference to the buffer is leaked (`retained_io_buffers()`), as
  `disable_after_failure` leaks the queues.
- A timed-out request is replayed only after the controller was confirmed
  stopped (CC.EN=0, CSTS.RDY=0) and its queues rebuilt, with the request gate
  held throughout, and only if the namespace set is unchanged. Replays are
  bounded (`IO_MAX_RETRIES` consecutive timeouts per controller); nothing but
  the idempotent block requests (read, write, flush, deallocate, write zeroes)
  is ever replayed — no admin command, no passthrough.
- A completion cannot be processed before its submission entry is valid
  (paired ordering).
- The admin queue is never used on the I/O fast path.

## 5. Architecture notes

### x86_64
- MSI-X, `clwb` for PRP list flushes if platform requires it.
### aarch64
- MSI-X via GICv3 ITS; cache maintenance around buffers on non-coherent
  platforms.

## 6. Dependencies

- **Consumes:** `drivers/` (framework), `io/`, `ipc/`, `interrupts/`,
  `capabilities/`, `memory/`.
- **Provides to:** whatever storage stack sits above NARF (outside this
  kernel tree; via the block Narf-Ring).

## 7. Stage assignment

Stage 4.

## 7a. Admin command builders (`admin`)

`admin/` is a clean-room module producing 64-byte SQE byte arrays
the driver feeds into the admin Submission Queue. References
(public-only):

- **NVM Express Base Specification, Revision 2.0c** (Oct 2022) —
  NVM Express Inc. Public document. §3.3.3 (SQE layout, 64 bytes;
  CDW0 packs opcode | fuse | psdt | cid). §5 Admin Command Set
  table 27 (opcode list). §5.4 Format NVM (CDW10 carries LBAF in
  bits 3..0 and SES in bits 11..9). §5.21 Sanitize (CDW10 bits 2..0
  = SANACT, bit 3 = AUSE, bits 7..4 = OWPASS, bit 8 = OIPBP; CDW11
  = overwrite pattern). §5.16 Get Log Page (CDW10[7:0]=LID,
  CDW10[31:16]=NUMDL, CDW11[15:0]=NUMDU). §5.31 Set Features (CDW10
  carries the FID; FID 0x07 Number of Queues encodes NSQR/NCQR in
  CDW11; FID 0x1A Boot Partition Write Protection encodes BPID in
  CDW11 bit 31 and BPWPS in CDW11[2:0]).
- **NVM Command Set Specification, Revision 1.0c** — SMART/Health
  log page (LID 0x02) byte layout used by the SmartLog decoder
  (composite temperature in K at offset 1..3, percentage used at
  offset 5, power-on hours at offset 128, unsafe shutdowns at offset
  160, media errors at offset 176).

## 7b. NVMe-MI sub-module

`mi/` is a clean-room NVMe Management Interface codec. References
(public-only):

- **NVM Express Management Interface, Revision 1.2c** (NVM Express
  Inc., 2023). §3 (Message Format), §3.1 (NVMe-MI Message Header /
  NMH), §3.4 (Message Integrity Check / MIC, CRC-32 polynomial
  0xEDB88320 reflected, init/xor 0xFFFFFFFF — same as Ethernet),
  §5.1 Read NVMe-MI Data Structure (DTYPE table 124),
  §5.6 Controller Health Status Poll, §5.8 NVM Subsystem Health
  Status Poll.
- **DMTF DSP0236 v1.3.1** — MCTP base. NVMe-MI travels as MCTP
  message-type 0x04.

The codec is bus-agnostic — the same bytes flow over MCTP-over-SMBus,
MCTP-over-PCIe-VDM, or in-band tunneling via NVMe Admin opcodes. No
GPL Linux source consulted.

## 8. Resolved decisions

### 8.1 Multi-queue policy (resolved)

**Decision:** **one I/O queue per CPU**, capped at the
device's `MaxQueueCount`. The driver creates queues at
bring-up sized to `min(cpu_count, max_q_count_supported)`.
Each queue's MSI-X vector is managed and spread over a group of
CPUs (Linux `nvme_setup_irqs`); those CPUs submit on it.

Per-domain queues were considered but rejected: domains
multiplex onto CPUs (per `memory/spec` §8.1), so a
per-CPU queue serves all the domains running on that CPU
without per-domain bookkeeping.

I/O submissions choose a queue based on the submitting
CPU (the controller's CPU → queue map). Cross-CPU queue submissions are
permitted (with the obvious cache-locality cost).

### 8.2 CMB / HMB (resolved)

**Decision:** **out of scope for v1.0**.

CMB (Controller Memory Buffer): only useful for P2P DMA
between NVMe and other devices (e.g. RDMA NIC writing
directly into NVMe's SQ); requires `Cap<BusDevice, P2pDma>`
+ ACS-clean topology. Defer to Stage 5+ when there's a
concrete consumer.

HMB (Host Memory Buffer): primarily a power-savings
feature for consumer-class NVMe drives. Out of scope until
a workload makes it worth the implementation cost.

The driver advertises support flags for both via its
`IfaceStats`, so a future consumer can detect availability
without the driver code growing.

### 8.3 End-to-end data protection (resolved)

**Decision:** **DIF/DIX integration in Stage 5+**, not v1.0.

v1.0 NVMe driver does not negotiate DIF/DIX. The protection
information feature is unused; metadata fields are zero.

When `block/spec` §8.4's encryption-at-rest layer matures,
DIF/DIX becomes interesting (per-block integrity tags
that the device verifies). At that point the driver gains
a `Cap<NamespaceProtection, _>` cap, enabled per-namespace.

For v1.0, NVMe relies on the device's internal ECC for
end-to-end data integrity; software adds no further
protection.

### 8.4 Admin queue depth vs AER headroom (resolved, #1618)

**Decision:** **admin queue depth 8** (`ADMIN_Q_DEPTH = 8`).

NVMe Base Spec 2.0c §5.2 recommends hosts keep at least AERL+1 AER
requests outstanding, with a floor of ≥4. The old depth-4 admin queue
capped AER posting at `depth - 1 = 3`, below the floor. At depth 8
the SQ is 8 × 64 = 512 B and the CQ 8 × 16 = 128 B, so each queue
still fits in a single 4 KiB DMA page; the AER cap (`depth - 1` = 7)
covers the ≥4 floor while leaving one SQ slot free for a non-AER
admin command. AQA, the doorbell stride (CAP.DSTRD, depth-independent),
and the depth-1 drain bound all derive from the constant, so no other
arithmetic changes; the AER smoke asserts the queue holds 4 AERs at
once. The I/O queue depth stays 4 — only the admin queue needs the
AER headroom.

**Posted count.** Bring-up posts `aer_post_count(vendor, device,
AERL)` = min(AERL + 1, `AER_POST_COUNT`), where `AER_POST_COUNT` =
`depth - 1` = 7 and AERL is Identify Controller byte 259 (0's based):
exactly the controller's limit, so no AER completes with
"Asynchronous Event Request Limit Exceeded", and ≥4 whenever
AERL ≥ 3. QEMU's emulated controller (1b36:0010) is quirked to
`QEMU_AER_POST_COUNT` = 3 so the QEMU smokes stay deterministic.
`post_aer_commands` caps the AERs *owed* — CIDs tracked in
`aer_cids` plus completions stashed in `stray_aer`, which the drain
reposts — at `depth - 1`, not each call's count, so a later post on
top of a full bring-up can neither fill the admin queue nor overflow
either table (both sized `depth - 1`). The drain's per-pass bound of
`depth - 1` therefore covers every AER owed.

## 9. ABI versioning

`narf-drivers-nvme` exports its `Controller` type opaquely
through the block-device adapter (`NvmeBlockSync` /
`NvmeBlockAsync`) which implement `BlockDeviceSync` /
`BlockDeviceAsync` from `block/spec` §9. There is no
NVMe-specific public API beyond that.

`NVME_DRIVER_ABI_MAJOR = 1`, `NVME_DRIVER_ABI_MINOR = 0`.

## 10. Open questions

- **AER posted count vs §5.2 floor (#928 remainder) — resolved,
  see §8.4 (#1618).** Bring-up posts AERL + 1 clamped to
  `depth - 1` = 7 (≥4 at the recommended AERL ≥ 3); only QEMU's
  emulated controller keeps 3.
- **Concurrent async I/O (#928 remainder) — delivered, see §10.1.**
  The per-queue CID waiter table is the per-tag `CmdSlot` + waker
  (`imp/mq.rs`), `BlockDevice::submit` already routes through the
  gate-free `NvmeRequest` future (`imp/req.rs`), and the
  request-gate → async-Mutex migration was bypassed: the gate is
  taken only on the slow paths, while the data path runs on
  immutable `IoPath` snapshots. The multi-submitter smoke already
  exists (`tests_mq.rs`, §10.1).

### 10.1 CID-matched completion tracking (delivered, #1619)

**Delivered:** every completion consumer matches by CID (NVMe
base spec §4.6: the CQE's `cid` echoes the submission's CDW0
bits 16..31), never merely by taking the next entry at the CQ
head:

- `Queue::submit_raw_ms` (polled admin + I/O submit) loops on
  the CQ head until the CQE carrying its own CID arrives, within
  the caller's timeout budget. A stray whose CID is an
  outstanding AER is stashed (`stray_aer`, bounded by
  `ADMIN_Q_DEPTH - 1`) for `drain_aer`; any other stray is
  consumed and dropped.
- `Controller::drain_aer` consumes only CQEs whose CID is an
  outstanding AER (tracked per admin queue in `aer_cids`),
  drains the `stray_aer` stash first, and reposts one AER per
  drained completion. A head entry carrying another CID is the
  late completion of a timed-out admin command (no admin command
  can be mid-wait while the drain runs): it is consumed, counted
  and logged as a stray, so it cannot block the AERs behind it.
- `Controller::submit_io_irq` / `submit_io_irq_async` complete
  through the per-tag slot (`Cmd::poll_outcome` /
  `Cmd::wait_sync`): only the CQE carrying the submitted CID is
  accepted — `IoQueue::process_cq` matches each CQE to its slot
  by `cqe.cid` (`mq::complete_one`) and wakes the owner; strays
  are consumed, counted and dropped, and the wait repeats within
  the command deadline. The sync path is `submit_io_sync` (30 s
  budget, `IO_TIMEOUT_MS`); the async form is
  `submit_io_irq_async` (`Cmd` + `poll_fn`, no gate held) and,
  for production, the gate-free `NvmeRequest` future — see §3.
  (`try_take_io_cqe`, `reap_io_cqe` and `submit_sqe_irq` are gone;
  the timeout path now does `nvme_timeout`'s one poll via
  `poll_cmd`.)
- Diagnostics: `Controller::aer_outstanding()` (AER CIDs still
  tracked on the admin queue — a completion stashed by
  `submit_raw_ms` untracks its CID, so the count drops until
  `drain_aer` reposts) and `Controller::stray_aer_len()`.
- No stray is dropped silently. Every dropped stray (both
  matchers; a stashed AER completion is not a drop) is counted —
  `stray_cqe_drops()` — and the 1st, 10th, 100th, ... is logged
  with the queue, CQ head index and phase, the expected CID and
  the seen CQE's CID / SQ id / SQ head / status / result (Linux
  `nvme_handle_cqe`: "invalid id %d completed on queue %d").
- Every completion timeout is logged where it is declared and
  counted — `command_timeouts()`: opcode, CID, queue, elapsed
  time, CQ head index + phase and the head CQE (marked FRESH
  when its phase tag says a completion is sitting there
  unconsumed), SQ tail, CSTS, the queue's interrupt vector with
  its `fire_count` and the number of times it fired since the
  command was submitted, and whether this CPU has interrupts
  enabled / is in an interrupt handler (Linux `nvme_timeout`:
  "I/O tag %d (%04x) opcode %#x QID %d timeout"). The async
  finish path reports the same line without the elapsed time.

**Fixture:** `imp/tests_cid.rs` drives the real
`submit_raw_ms` loop against a RAM-backed fake controller
with spec-laid-out pre-posted CQEs (§4.6): a stray AER error
completion at the admin head is skipped (event word stashed,
then drained + reposted) and the submit returns its own CQE;
an I/O-queue stray is dropped, never stashed — and counted
by both matchers (`smoke_nvme_stray_drop_is_counted`); a
command against a silent CQ times out, is counted once and
consumes nothing (`smoke_nvme_timeout_is_counted`). A live AER
event cannot be synthesised on QEMU from the harness (no QMP
hot-attach), so the live event half is silicon-only — the
same carve-out as the AER supervisor.

**Rebase note:** #1617 (IRQ/multi-queue datapath + AER) landed
first, so this PR rebased onto it and dropped the duplicate
admin half #1617 already carried (`submit_raw_ms` CID loop,
`stray_aer`, the AER-supervisor wiring) — keeping the
`aer_cids` tracking, the CID-aware I/O drain, the
`tests_cid.rs` fixture, and the DSM model-controller CID
tagging (which #1617 also carried, so that commit was
skipped as already-applied). The CID-aware drain was wired
into #1617's async split at the time; that split
(`submit_io_begin` / `submit_io_finish`, `submit_sqe_irq`)
has since been replaced by the `Cmd`-based form
(`submit_io_irq_async` + `NvmeRequest`, see §3), so the
names above are history, not the current API.

**Remainders (not this change):**

- None of the above remains: the per-queue CID waiter table is
  the per-tag `CmdSlot` + waker, `BlockDevice::submit` already
  routes through the gate-free `NvmeRequest` future, and the
  multi-submitter smoke already exists —
  `smoke_nvme_mq_concurrent_requests_overlap_qemu` (16
  concurrent reads through the block path, peak in flight ≥ 2,
  batch faster than serial) and
  `smoke_nvme_mq_concurrent_integrity_qemu` (`tests_mq.rs`).
  The request-gate → async-Mutex migration was bypassed, not
  completed: the gate is still taken on the slow paths and by the
  synchronous entry points. Trim and Write Zeroes are queued like
  the data path (`smoke_nvme_mq_discard_needs_no_gate_qemu`).
  The one-at-a-time limit now applies only to the
  `&mut Controller` helper `submit_io_irq_async` (smokes), by
  its borrow — not to production I/O.
