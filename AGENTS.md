# AGENTS.md — NARF Navigation Map

Token-efficient orientation for AI agents (and humans in a hurry).
Everything here is terse by design. Follow links for depth.

## Project in 3 lines

- **NARF** = Rust *framekernel*: minimal Ring-0 TCB + 16 hardware
  domains (PKS on x86_64, MTE on aarch64).
- **Async-first** executor, zero-copy Narf-Ring IPC, capability-typed
  access control, no root user.
- **Status:** Stages 1–4 closed. Stage 4 exit gate met for the
  in-tree shell + coreutils (`cargo narf run run-interactive` types
  `echo hello world` over serial; full IRQ-4 → byte ring → fd 0 →
  shell → fd 1 → UART chain). `cargo narf test test` runs 5022+ smokes
  / 0 fail / 73 skip on x86_64 + aarch64. Stage 5 "Silicon" — boot
  on AMD Zen2 Renoir + Phoenix HawkPoint1 laptops — is in progress.

## Canonical docs (read when relevant, not always)

| File                | When to read                                    |
| ------------------- | ----------------------------------------------- |
| `DESIGN.md`         | Need the current architectural direction.      |
| `GLOSSARY.md`       | Unknown term (Framekernel, Narf-Ring, Domain…). |
| `STATUS.md`         | Milestone progress and open work.               |
| `process/…/spec.md` | **Before touching anything** — review bars, AI-agent rules. |
| `security-model/…`  | Any TCB or security-critical work.              |
| `verification/…`    | Writing tests, perf numbers, CI gates.          |

## Repo map (one line per folder)

| Folder              | Owns                                                     |
| ------------------- | -------------------------------------------------------- |
| `arch/`             | HAL trait surface + per-arch impls (x86_64, aarch64).    |
| `abi/`              | Kernel↔user boundary: async submission/completion rings. |
| `security-model/`   | Threat model, caps × domains composition.                |
| `build/`            | Cargo workspace, LTO, linker scripts, cargo narf, QEMU.  |
| `verification/`     | Test taxonomy + statistical perf protocol.               |
| `process/`          | Contribution flow, AI-agent rules, bug/sec handling.     |
| `frame/`            | TCB: boot CPU, traps, panic path, domain entry hooks.    |
| `memory/`           | Phys alloc, VM, PKS/MTE domain manager.                  |
| `capabilities/`     | Cap tables, `Cap<T, R>` Rust types, derivation.          |
| `scheduler/`        | Global async executor, direct context transfer.          |
| `ipc/`              | Narf-Ring zero-copy rings, ownership transfer.           |
| `interrupts/`       | UIPI, GICv3, IRQ routing into domains.                   |
| `io/`               | DMA, IOMMU/SMMU, P2P DMA.                                |
| `drivers/`          | Driver framework; subfolders per driver.                 |
| `drivers/virtio/`   | First real driver (Stage 3).                             |
| `drivers/{nvme,net,gpu}/` | Stage 4 drivers.                                   |
| `bus/`              | PCIe ECAM / MMIO / devicetree enumeration; produces devices for `drivers/`. |
| `boot/`             | Bootloader handoff, memory map parse.                    |
| `console/`          | Early serial (16550A / PL011), panic sink.               |
| `time/`             | Monotonic + wall clocks, hrtimers, clocksource/clockevent, NTP/PTP. |
| `rcu/`              | Deferred reclamation: QSBR (default), epoch, hazard pointers, sleepable (cap-gated). |
| `block/`            | Generic block-device trait + I/O scheduler; sits above drivers, below filesystem. |
| `filesystem/`       | VFS: cap-addressed nodes, path resolution, mount tree, page cache. |
| `net/`              | Frame-ring contract; real L3/L4 stack lives in userspace daemon. |
| `tracing/`          | USDT, dynamic probes, FnTime, flight-recorder rings, tracer task. |
| `observability/`    | PMU counters, GDB stub, crash dumps (state inspection).  |
| `crypto/`           | Primitives, DRBG, `Cap<Key>`, signed manifests, measured boot, SecureRing. |
| `power/`            | Idle states, DVFS governor, suspend/resume, thermal, runtime PM. |
| `lib/`              | no_std sync, intrusive collections, bitmaps, typed IDs, assertion macros. |
| `userspace/`        | Process model, ELF loader, relibc glue.                  |

Every folder has: `README.md` (1-paragraph pointer), `specification/spec.md`
(8-section template), `research/README.md` (annotated reading list),
`research/summaries/*.md` (distilled primary sources for load-bearing refs).

## Spec template (all `specification/spec.md` files)

`1. Purpose & scope` → `2. Assumptions` → `3. Public interface` →
`4. Invariants` → `5. Architecture notes (x86_64, aarch64)` →
`6. Dependencies` → `7. Stage assignment` → `8. Open questions`.

When modifying a subsystem interface, update §3 **in the same PR**.

## Stage → active subsystems (historical assignments; progress in `STATUS.md`)

| Stage | Theme          | Active                                              |
| ----- | -------------- | --------------------------------------------------- |
| 1     | Skeleton       | boot, console, frame, memory (basic), scheduler (basic), arch (partial), build, verification (harness), tracing (USDT infra), observability (PMU basics + crash), crypto (SHA-256 + BLAKE3), time (monotonic + basic timers), rcu (API surface + stub), lib (minimum primitives) |
| 2     | Barrier        | memory (PKS/MTE), interrupts (UIPI), arch (full), security-model v0.5, drivers (framework), tracing (tracer domain), crypto (AEAD + manifest verify), time (hrtimers + SMP sync), scheduler (SMP + topology + hot-plug up), rcu (QSBR + epoch), bus (PCIe + MMIO scan), power (C-states), lib (SeqLock + intrusive collections) |
| 3     | Flow           | ipc, capabilities, io, abi, drivers/virtio, scheduler (donation + affinity + budgets), tracing (dynamic probes + FnTime), crypto (SecureRing + per-task RNG), block (core trait), filesystem (VFS + initramfs), rcu (hazard + sleepable), net (contract + loopback), bus (hot-plug + MSI-X), power (DVFS governor + runtime PM) |
| 4     | Compatibility  | userspace (Linux-compat syscall surface, dyn-linker, /dev/pts), drivers/{nvme,net,gpu,usb,input,hwmon}, verification (expanded), observability (GDB + peek + FB status-panel), tracing (HW trace), crypto (TPM / measured boot), block (multi-queue + discard), filesystem (virtiofs + persistent FS + ext2 + btrfs + devpts), time (POSIX timers + NTP/PTP hooks), net (userspace stack-daemon protocol + iface::for_dst per-flow routing), power (suspend/resume + thermal) |
| 5     | Silicon        | drivers/gpu (AMDGPU DCN 2.0 / 3.5 modeset), drivers/platform (EC), drivers/input (I²C-HID touchpad), drivers/wireless (iwlwifi data path + WPA2-PSK), time (AMD MSR_PSTATE0 calibration), fb (status panel), power (S3 suspend + thermal via EC) |

## TCB definition (matters for review bar)

`frame/` + `memory/` domain manager + `capabilities/` core + executor
core in `scheduler/` + `security-model/`. Touching any = TCB change =
two maintainers + `security-review` pass mandatory.

## Load-bearing invariants (cheat sheet)

These are the rules that, if violated, make the design unsound.
Each links to its owning spec for the full text.

| # | Rule | Spec |
|---|---|---|
| 1 | PKRS / TCF lives in **task-context** `DomainSavedState`; scheduler saves on preempt + restores before any access in resumed task's domain. Direct context transfer restores before callee's first instruction. | `memory/` §4, `scheduler/` §4, `frame/` §4 |
| 2 | `enter_domain`/`exit_domain` paired; nested same-domain entry is an assertion. Trap prologue saves PKRS to trap frame and switches to `DomainId::FRAME` before any Rust runs. | `frame/` §3–§4 |
| 3 | `DomainPrimitive::BACKEND = Pks \| Mte` is a **type-level** contract — code that needs O(1) rights flip must `#[cfg]` to `Pks` or accept the MTE pointer-tagging cost. | `arch/` §3–§4 |
| 4 | All domain / TLB / cache / MSR intrinsics are wrapped with `compiler_fence(SeqCst)` before AND after the `asm!`. Fat LTO can otherwise reorder loads/stores across a `WRMSR`. | `build/` §4, `arch/` §4 |
| 5 | **Holding `Cap<T, R>` proves *prior grant*; only `Cap::invoke()` proves *current validity*.** Epoch revocation is O(1); never dereference around `invoke`. | `capabilities/` §3–§4 |
| 6 | `CapSlot` is **128 bits** (generation + index + rights + type_tag), updated via CMPXCHG16B / LDXP-STXP. | `capabilities/` §3 |
| 7 | Dropping a submission Future **requests** cancellation (`OpCode::Cancel`); resources release only on terminal completion (`Ok` \| `Cancelled` \| `CancelRequested` \| `Error`). | `abi/` §3.1 |
| 8 | Narf-Ring: **explicit release/acquire pair** on every index transition (`STLR`/`LDAR` on aarch64); cache-line partitioned head/tail/payload; pointer **retag** on cross-domain aarch64 writes; `Result<T, RecvError>` on `recv`; SQ-full **blocks via waker**, CQ-full sets **overflow flag**. | `ipc/` §4, `abi/` §4 |
| 9 | `console::remap_to_virtual(VirtAddr)` is part of the MMU bring-up critical section — without it the console silently dies the moment paging turns on. | `console/` §3.1, `memory/` §6, `boot/` §4 |
| 10 | `DomainId` namespace is **owned by `security-model/` §4.1** (FRAME=0, CAPS=1, MEMORY_MGR=2, SCHED=3, HOST=4, TRACER=5, KEYS=6, ACPI=7, USERSPACE_K=8, DRIVER_0..4=9..13, BPF=14, SCRATCH=15). `memory/` §3 mirrors as `DomainId::*` constants. |
| 11 | QSBR readers may **not `await`** inside a critical section — only sleepable-RCU may. `ReadGuard` is `!Send` to enforce. Sleepable-RCU is **cap-gated** with budget + timeout-bounded sync. | `rcu/` §3.3, §3.5 |
| 12 | `SeqLock<T: Copy>` bound is load-bearing (torn-state sampling is UB without `Copy`). `SpinLockGuard<'_, T, IrqState>` typestate makes mixed-IRQ-context use a compile error. | `lib/` §3 |
| 13 | AI-originated TCB PRs include an explicit safety argument in the PR body referencing `security-model/` invariants by `section#Lline`, and file safety items as repo issues (one per finding / subsystem) instead of a committed file. Audit trail is SLSA in-toto + `narf-agent` predicate. | `process/` §6.3, §6.5 |

## Addresses, DMA domains and allocation (load-bearing)

Keep these address spaces separate, even when QEMU happens to give them
the same numeric value:

| Address | Use | Source |
|---|---|---|
| CPU virtual pointer | CPU loads/stores, descriptor initialization and payload copies | `DmaBuffer::cpu_ptr*` / `cpu_mut_ptr*`; mapped MMIO uses `MmioRegion::virt` |
| Physical frame address | Page tables, CPU mappings and explicitly physical firmware interfaces | `DmaBuffer::phys_addr()` / `PageList::page()` |
| Device DMA address (IOVA under translation) | Hardware registers, descriptors, PRPs, GPU system PTEs | `DmaBuffer::dma_addr*()` / a device-mapped `PageList::dma_addr()` |

- **Never cast a DMA address into a CPU pointer or pass it through
  `PhysAddr::new(...).kernel_ptr*()`.** Use the owning buffer's CPU view
  at the known offset. Firmware `BlobView::phys` is also CPU backing,
  not a device address; stage or map verified firmware bytes for the target.
  Hardware-returned addresses must first be checked
  against that buffer's device-address range. An MMIO BAR's physical
  address is likewise distinct from its mapped CPU virtual address.
- **CPU domains and IOMMU domains are different namespaces.**
  `DomainId::DRIVER_0` labels CPU memory ownership/access; it does not
  select a PCI requester, an IOMMU domain or a unique driver instance.
  A DMA domain belongs to the PCI BDF / platform stream ID and its IOMMU
  group. Several devices in one inseparable group may share it.
- Across CPU domains, use the subsystem's capability-checked handoff and
  `Cap::invoke` at access. Domain entry/restoration and any MTE pointer retag
  still apply; a requester mapping grants no CPU access. An owned private
  copy may use the recipient's allocation label (`Frame::prepare_dma_in`);
  never relabel shared backing or cast a pointer to bypass the handoff.
- During PCI probe, enter D0 and park bus mastering with
  `pci::prepare_memory_probe`, then create and retain the controller's
  `DmaDevice` with `bus::dma::configure_masked(device, hardware_mask)`.
  For a platform DMA master, use `platform_from_dt` with its exact node,
  or `configure_platform` with the firmware-described stream ID and the
  platform's coherence/pool contract. Never guess a requester ID. Enable DMA engines
  only after their mappings and descriptors are ready.
- Hardware-owned rings, firmware transfer buffers, writeback pages,
  scratch buffers and packet pools use `dma.alloc_coherent(...)` or
  its masked variants. `DmaPool::new_for` retains the same device
  context for later refills. A narrower request may lower the negotiated
  mask; it must never raise it. The mask constrains the **device address**,
  so translated DMA may use physical RAM above that mask.
- Ordinary coherent/staging buffers use physically contiguous buddy pages,
  rounded to a power-of-two page count; a selected reserved coherent pool
  supplies its own CPU mapping instead. `buf.len()` is capacity and may
  exceed the requested byte count: copy into `[..payload.len()]`, and
  publish the initialized payload length. Fresh allocations are zeroed;
  explicit unzeroed allocations and recycled pool buffers must be initialized
  for every byte the CPU or device will read before publication.
- CPU-only filesystem, software-encryption and network copies use
  `io::alloc_staging(...)`. This allocates zeroed CPU transfer pages
  without publishing a physical DMA address. Hardware consumers must
  map them for their requester before submission. Unscoped coherent
  allocation, or requesting an unmapped staging buffer's device address,
  is refused in `IommuMode::PerDomain`; never bypass this with passthrough.
- **An IOVA is valid only in its owning requester domain.** Passing a
  buffer or capability across CPU domains does not grant another device
  DMA access. Use `dma.map_buffer(Arc<DmaBuffer>)` /
  `dma.map_pages(Arc<PageList>)` for a request-owned mapped view, or copy
  into the destination device's scoped pool. Do not mutate a shared
  caller's mappings or reuse a source device's IOVA on the destination.
  A `PageList` can have scattered physical pages and separate per-page
  IOVAs. Use its segment/PRP API; CPU contiguity does not justify deriving
  every scatter-gather device address from the first IOVA.
  Owned network frames use `Frame::prepare_dma(&dma)` (or
  `prepare_dma_at` for required headroom) before submission. A device pool
  must reject foreign requester mappings and mismatched CPU labels when
  recycling; a buffer having the right size is insufficient.
- Retain the mapped view **and its backing owner** until terminal
  completion or confirmed hardware quiescence. Dropping a waiter,
  cancellation, timeout, or clearing PCI bus mastering alone does not
  prove DMA has stopped. Unmap/invalidate before freeing backing memory;
  failed invalidation must retain the frames, mappings and owner.
  Do not hold a context-registry lock across allocation or invalidation.
- Loadable drivers use their device-token-scoped mapped-DMA KABI and keep
  its separate CPU and bus addresses. Firmware interfaces explicitly
  requiring physical addresses need their documented ABI and lifetime
  rules; they are not a reason to expose physical addresses to PCI DMA.
  `alloc_staging_masked` supports a firmware ABI's physical ceiling; it
  still supplies no requester mapping. Use `phys_addr()` only where that
  ABI explicitly requires it, with its cache maintenance and lifetime rules.

When migrating a driver, audit **all** later allocations (refill, reset,
resume, error paths), DMA pools, scatter-gather requests and raw address
conversions, not just probe. Check translated-DMA boots with actual
remapping enabled; a no-IOMMU or passthrough test cannot validate this.
See `io/specification/spec.md` §3 and `bus/specification/spec.md` §3.

## Sync → async bridge primitives (`narf_scheduler`)

Drivers and sync subsystems should **never hand-roll spin loops on
hardware registers**. Use the right primitive from `narf_scheduler`:

| Primitive | When to use | Lock-safe? | CPU |
|---|---|---|---|
| `spawn(fut)` | Normal async work in executor context | yes | scheduler-managed |
| `yield_now().await` | Cooperative yield from inside an async task | yes | yields |
| `block_on(fut)` | Sync caller bridging to async path; **no IrqSafeSpinLock held** | **no** (halts on IRQ) | idles between IRQs |
| `block_on_spin(fut)` | Same as above but caller holds an `IrqSafeSpinLock`, is in an IRQ handler, or runs in a panic / SMP-startup path with IRQs disabled | yes | 100% spin |
| `block_on_any(fut)` | A driver's synchronous callback that does not choose its caller (a transmit hook, a register accessor, a block read): it may be inside an executor poll, or under a `DeviceLock`. The future must not depend on another task of this CPU | yes | gives way to other tasks, else 100% spin |
| `sleep_pumps::run()` | Inside any waiting loop (or as a periodic tick) — drives FB drain, cursor pump, future audio drain | yes | trivial |
| `sleep_pumps::block_nested()` | Hold for as long as you hold a lock another task may take (a driver request gate) across a sync wait: your waits then run IO/timer pumps only, never a nested executor step that could poll the contender on top of your stack. It counts for the task that took it, on whatever CPU that goes on | yes | trivial |
| `device_lock::DeviceLock` / `DeviceGate` | Hold a device across its command: a request slot, a flash erase, a codec access. Interrupts stay on, the holder keeps its CPU and busy-waits | is the lock | holder and waiters spin |
| `device_lock::SleepingLock` | The same where the holder may sleep (ACPI methods, `block_on`). Not with a spin lock or a `DeviceLock` held, nor in an interrupt handler | is the lock | waiters let the holder go on |
| `device_lock::wait_for_holder()` | One step of the wait for a lock made of an owner word whose holder may sleep. The holder keeps a `HolderMark` or a `NestedBlock`, so that a waiter of its own CPU finds it | the holder's lock only | gives way, else spins |

**Never hold a spin lock while a device works**, not even a polled one: it
masks interrupts on the holder's CPU and on each CPU that waits. Take a
`DeviceLock`, or a `SleepingLock` if the holder may sleep. Don't write another
request gate or `busy` flag.

**A lock in the head of `if let`, `while let`, `match` or `for` is held for the
whole body**, and through every `else`. Bind the value with its own `let`
first. `cargo narf test host-test` refuses a head whose value does not borrow
from the lock and whose body calls something, and a body that takes the lock of
its head again (`build/cargo-narf/src/dev/lock_heads.rs`).

**The order of locks is checked** in debug and kernel-test builds
(`narf_lib::lockdep`, as Linux's lockdep). All locks made at one place in the
source are one class. A wrapper around a single lock marks its `new` with
`#[track_caller]`, so that each user of it has a class of its own. Two locks of
one class are held at a time only in an order that something keeps, such as their
addresses or parent before child, and the second one is taken with
`lock_nested(1)`; say what keeps it. All locks of a table are taken with
`narf_lib::sync::lock_all`, which also keeps interrupts masked until the last one is
let go: an array of guards drops its first guard first. `*a.x.lock() = *b.x.lock()` holds both. A
kernel test in which an order is found wrong fails, with the places of both locks
and of the acquisitions printed above it.

**Call subscribers with nothing locked.** `narf_scheduler::notifier::NotifierChain`
is the list of callbacks for an event: a callback may sleep if the caller may,
and may register or unregister. **Taking a callback back waits** until nobody is
in it (`callback_gate::CallbackGate`), but not where the caller has a lock. So take
it back with nothing locked that it may want.

**`block_on` takes interrupts.** Entered with IRQs masked from process
context (only the kernel-test harness, on the BSP), it unmasks them for
the wait, re-masks before returning, and reports the first such entry
on the console. `block_on_spin` keeps the caller's masked state.

**Constraints both `block_on` variants share:**
- **Never call from inside an executor poll** — re-entrant deadlock; the
  executor's polling loop blocks waiting for a future that needs the
  same loop to make progress. No runtime check; caller's responsibility.
- **The awaited future must be IRQ-driven or self-waking.** A future
  that depends on another scheduler task to make progress will hang
  because `block_on` doesn't run the executor.

**Cooperative `block_on` lock rule (load-bearing):** holding any
`IrqSafeSpinLock` across `block_on` deadlocks. The lock disables IRQs
while held and `halt_until_irq` waits for one. Migration patterns
should drop the lock, capture any owned data (clone an `Arc`, copy a
phys address), then `block_on(...)`. Use `block_on_spin` if you can't.

**Same rule applies inside the awaited future.** Async driver
functions that `block_on` is supposed to bridge to (e.g. NVMe's
`submit_io_irq_async`) currently take `&mut Controller` via an
`IrqSafeSpinLock` guard for their *entire* duration — which means
the IRQ wake they're waiting for can never fire. The migration is
**not** "wrap existing sync code in block_on"; it's:

1. Convert per-driver lock from `IrqSafeSpinLock` to a regular
   `Mutex` (safe to hold across await), OR
2. Restructure the async path to release the lock before the
   `.await` point and re-acquire after.

Until that lands, `block_on(driver_async_fn(...))` will deadlock on
real HW. `block_on_spin` is fine because it doesn't disable IRQs.

`block_on` and `block_on_spin` both **panic on call from inside an
executor poll** (`CURRENT_TASK != 0`) — caught at the call site
instead of becoming a silent re-entrant deadlock.

**Compile-time enforcement: `IrqSafeSpinLockGuard` is `!Send`.** Any
`async fn` that holds an `IrqSafeSpinLock` guard across `.await`
becomes itself `!Send`, breaking the `Send` bound in
`narf_scheduler::spawn`. Build error instead of a runtime hang.
Use a block scope (`{ let g = lock.lock(); ... }; foo().await`) to
shrink the guard's lifetime explicitly — `drop(g)` does **not**
shrink an async future's captured-state lifetime the way it does
in sync code.

### Sync-wrapper decision tree

A sync wrapper (`BlockDeviceSync::read`, future `FsOps` sync paths,
etc.) needs `block_on` ONLY when its underlying driver path
**waits on an IRQ**. If the driver polls a hardware register
(MMIO read of a "done" bit) without IRQ involvement, it can hold a
`DeviceLock` across the busy wait: no IRQ wake means that it needs no
executor and no `block_on`.

| Sync wrapper | Underlying path | Migration? |
|---|---|---|
| `NvmeBlockSync::read/write` | `read_lba`/`write_lba` polled CQE | no |
| `AhciBlockSync::read/write` | polled DD bit | no |
| `VirtioBlkBlockSync::read/write` | polled used-ring | no |

If a future driver needs IRQ-driven sync I/O (e.g. NVMe over
MSI-X for latency-sensitive workloads), the migration is:
1. Convert the per-driver `IrqSafeSpinLock<Option<Controller>>`
   to `narf_lib::mutex::Mutex<Option<Controller>>` (async-safe).
2. Have the async path take `&self` + internally lock the Mutex.
3. Sync wrapper calls `block_on(driver.read_async(...))`.

**Why this exists:** the audit (commit `de5dabc`) found drivers
re-implementing 10M-iteration spin loops on MMIO registers in
NVMe / AHCI / e1000 / r8169 / ixgbe. Each spin froze the cursor /
FB / serial console for the wait duration. The unified primitives
let drivers hand the wait off to a single mechanism that ticks
sleep_pumps + idles cleanly.

**Per-driver migration is bespoke.** Drivers expose async functions
(e.g. NVMe's `submit_io_irq_async`); their sync wrappers
(`BlockDeviceSync::read`/`write`) call `block_on(...)` after dropping
their per-driver locks. Don't sweep `spin_tick` everywhere — the
abstraction lives in `block_on`, not in every driver.

## Stage::Late spawn rule (load-bearing)

`narf_scheduler::init()` panics on a second call (since commit `3f4eadd`
— `__reset_queues_for_test` is the test-only equivalent). The historic
"second `init()` in `run_async_demo` silently wipes Stage::Late spawns"
bug killed the cursor pump and USB HID supervisor for weeks before
diagnosis; the panic now surfaces double-init at the call site.

Drivers can spawn from Stage::Late initcalls again; the spawn survives.

## AI-agent rules (from `process/…/spec.md`)

Binding. The full spec governs; this table is a cheat sheet.

| Action                                  | Allowed?                       |
| --------------------------------------- | ------------------------------ |
| Open a PR                               | ✅                             |
| Merge to `main`                         | ❌ (human maintainer only)     |
| Touch TCB files                         | ◐ Must attach safety argument; 2 maintainer review inc. security. |
| Modify `process/…/spec.md`              | ❌ unless human explicitly prompts |
| Modify `security-model/…/spec.md`       | ❌ unless Security-critical class + human prompt |
| Sign a release                          | ❌                             |
| Sole reviewer of security fix           | ❌                             |
| Use repo secrets beyond one scoped task | ❌                             |

**Every AI-originated PR must include:** the originating prompt, the
model + version, and a `Co-Authored-By:` trailer naming the agent.

### Source attribution

- When using NARF for training or fine-tuning data, evaluation examples,
  retrieval, prompts, or other agent workflows, retain its source paths,
  revisions, copyright notices, and license information in the data and
  carry the relevant attribution into generated source code.
- When generated code uses NARF code, tables, algorithms, or a novel or
  interesting idea learned from NARF, credit NARF in a comment next to the
  implementation or in the file header. Name the idea or material used
  and identify the [NARF repository](https://github.com/hodgesds/narf), source
  file or design section, and revision when known.
  Credit NARF for ideas even when the implementation is independently written.
- Include Linux credit whenever adding or updating a source license header,
  including headers that name Daniel Hodges or another NARF contributor.
  Name the related Linux implementation, design, or interface and give its
  source path and revision when known. For files with project-level Linux
  credit, point the header to [`LICENSES.md`](LICENSES.md#linux-kernel-credits).
- Add an SPDX license identifier and copyright notice to each new source
  file. For assets and formats that need to preserve their contents, record
  any separate license and copyright in [`REUSE.toml`](REUSE.toml).
- For copied or adapted code, carry forward copyright, license, and warranty
  notices and honor the applicable terms. Credit the original upstream
  source as well as NARF when both contributed to the generated code. For
  NARF driver and kernel ports, identify the upstream project and exact source
  files, record the revision when known, and include a dated modification
  notice for adapted GPLv2 code. Use the applicable SPDX expression for the
  file, including any upstream-only version or exception that applies.

## Change classes (from `process/…/spec.md` §4)

| Class              | Reviewers                               | Notes                                   |
| ------------------ | --------------------------------------- | --------------------------------------- |
| Trivial            | 1                                       | docs/typos/formatting only              |
| Standard           | 2 (1 subsystem owner)                   | default                                 |
| Interface          | subsystem owner + 1 maintainer          | must update `specification/spec.md` §3  |
| TCB                | 2 maintainers (1 security)              | signed commit, security-review skill    |
| Security-critical  | private embargo flow (`process/` §8)    | not a normal PR                         |

## Merge gates (all must be green)

1. Build (x86_64 + aarch64, release + debug).
2. `cargo clippy --all-targets -- -D warnings`.
3. `cargo fmt --check`.
4. Unit tests.
5. Functional tests (QEMU on both arches).
6. Spec consistency: §3 updated if interface changed.
7. Perf gate (if `perf-sensitive`-tagged) — statistical protocol in
   `verification/…/spec.md` §8.
8. Review bar per change class.

## Performance numbers — never claim without the protocol

From `verification/…/spec.md` §8:

- N ≥ 30 samples (100 if CV > 5%). Dedicated core, freq pinned, SMT
  off, no turbo, ASLR off.
- Report **median + 95% bootstrap CI** (10k resamples) + p95/p99/p99.9.
  Never mean alone. Never a single sample.
- Regression detection: Welch's t-test **and** Mann-Whitney U (both
  must agree). Apply Benjamini-Hochberg FDR (q = 0.05) across the suite.
- Blocking only if significant **and** beyond declared δ.

## Debugging methodology — kernel crashes, esp. SMP heisenbugs

Hard-won on the weston SMP selector-corruption crash. Apply when a
fault is intermittent, SMP-dependent, or vanishes when you instrument it.

**Heisenbug rule — instrument the FATAL path, never the hot path.**
A bug whose timing window any per-trap overhead shifts closed is a
heisenbug. A `Drop` guard / validator at the top of `rust_trap_handler`
*will* mask it (confirmed: weston went 0/8 with a trap-frame validator).
Diagnostics that run *only* in the fatal-exception printer (after the
crash, never per-trap) are zero-perturbation — put GS base, CR3, wide
raw stack dumps, struct dumps there freely. A few atomic stores per
trap are tolerable (a 4-store per-syscall record did NOT mask); branchy
logic / locks / serial I/O per trap are not.

**Flight recorder** (`frame/x86_64/trap.rs::trace_rec`, when present):
per-CPU lock-free ring, one `rdtscp` per record (yields TSC *and* cpu id
from `IA32_TSC_AUX` in ~30 cyc), recorded at the single trap chokepoint,
dumped per-CPU newest-first by the fatal handler. Per-CPU rings (not one
shared) — a contended global counter cache-line-bounces every trap and
perturbs. Record `frame as *const _` (the kernel-stack addr the trap
landed on) to spot two CPUs' frames overlapping one stack.

**Reading a crash frame:**
- Values with `(v & 3) == 3` are **segment selectors** (RPL=3). A
  selector in a code/rip slot ⟹ a seg-register save landed in the wrong
  place (signal McContext, iretq frame, or a saved trap frame).
- A fault `rsp` at a *constant offset below a stack-size-aligned top*
  (e.g. always `top − 0xB60`) ⟹ a specific code path at a fixed call
  depth, NOT random corruption. Compute it.
- At a kernel-mode (cs=0x08) fault, `IA32_GS_BASE` must be this CPU's
  PerCpu (BSP = a high-half static; APs = a low-heap leaked Box). A
  user-looking / zero base ⟹ swapgs imbalance.
- Symbolize saved return addresses on the stack + `rbp`/`r14` against
  `nm -n` to recover the call context the registers point into.

**Localize before fixing.** Rule theories OUT against the code, not by
assumption (concurrent-poll, sigreturn, TSS-race, RCU were all disproven
this way). The SMP repro is the oracle: deterministic regressions fail
the *same* test every run; flaky/heisenbug fails *vary* run-to-run.

## Following Linux

Only diverge from Linux if it improves performance and maintains security.
Both must hold; otherwise do what Linux does.

## Navigation & Tooling (For Agents)

- **Use `semcode-mcp`** (`find_type`, `find_function`, `find_callers`) for precise, AST-aware lookups of Rust structs, enums, and call chains. It perfectly boundaries docstrings and definitions. *(Note: Requires `semcode` from `git@github.com:hodgesds/semcode.git` on branch `feature/rust-analyzer-integration` as it is not merged upstream yet).*
- **Use terminal tools** (`awk`, `grep` via `run_command`) when extracting massive lists, counting occurrences, or filtering large blocks of code (like the 2,000-line `Syscall` enum) to avoid blowing out your token context window.
- **Use `grep_search`** for broad keyword discovery across the repo when you don't know the exact symbol name.

## Quick commands (once `build/` lands)

```
cargo narf run run   --arch=x86_64
cargo narf test test  --arch=aarch64
cargo narf build image --arch=x86_64 --bootloader=limine
```

(Not available in design phase; documented here so the first
implementer points them here.)

## When in doubt

1. Check this file.
2. Check the target subsystem's `specification/spec.md`.
3. Check `process/…/spec.md` for process questions.
4. Ask a human maintainer.

Do not invent interfaces without updating the spec. Do not claim perf
numbers without the statistical protocol. Do not merge your own PRs.

## Firmware and binary data

Do not commit firmware or other externally published binary data: device
firmware, microcode, the wireless regulatory database. They are imported
at build time (`cargo narf firmware import-firmware`, `cargo narf firmware pack-firmware`,
`--initramfs-firmware`) and never live in git.

Trust roots — the public keys and certificates used to verify such data —
are source. Commit them, with provenance, under normal review.

## Debugging output

Do not commit any debugging: kernel logs (`*.dmesg`, serial and QEMU
logs), crash and register dumps, traces, screenshots of a failure, debug
prints added to chase a bug, and scratch files or scripts. Keep them
outside the repo, and quote the lines that matter in the PR or issue.
Read the staged diff for leftovers before every commit.

Diagnostics meant to ship (dynamic debug, debugfs, the crash handler) and
fixtures that a test reads are source. Commit them under normal review.

## Commit message preference

Do not include the originating user prompt in commit messages.
