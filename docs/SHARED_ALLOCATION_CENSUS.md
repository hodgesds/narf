# Shared allocations keyed to the wrong domain — census

Lane A of the domain-enforcement breakage sweep (main `c92a2227`).
Companion to #5555, which fixes timer/hrtimer bases, workqueue
pools and domain-stack rights and adds the `alloc_shared` seam in
`memory`. This lane touches none of #5555's files and does not
duplicate its seam: the structures fixed here are bounded
registries, so they move to fixed static storage and allocate
nothing at registration time, whoever registers.

## Root cause

The global allocator routes by the *caller's* current domain:
FRAME and USERSPACE_K allocations come from the shared heap, every
other domain's from its own PKS/MTE-keyed slab pages (with a
past-quota quarantine in the domain's module-heap window for
driver domains). That is ownership by caller, not by object. Any
allocation whose lifetime or access crosses a domain boundary but
which happens — or *grows* — while a non-shared domain is current
is keyed to that domain:

- lazy first-touch allocation of a shared structure (the #5555
  timer-base shape);
- growth of a shared `Vec`/`BTreeMap`/`String` buffer by a foreign
  domain, which migrates the buffer into that domain even if it
  was born shared (`mem::take` + re-push is the same shape);
- an object allocated in a domain and then registered, returned,
  or queued for FRAME / another domain to touch.

The foreign reader then faults: a domain scope is FRAME + its own
domain, trap/IRQ dispatch is FRAME + TCB + the handler's declared
domain, and syscall neutralisation is FRAME + TCB + the stack
domain. None of those admit a neighbour domain's slab key.

Entry points that run with a non-shared domain current today:
built-in work/task scopes (block DRIVER_1, net DRIVER_0, GPU
DRIVER_2, audio/input DRIVER_3, crypto DRIVER_4, KEYS scopes,
keyring/vmgenid/csprng work), module init/callbacks in the module
domain, BPF program runs, and IRQ handlers declared in a domain.
The pre-slab audit comments on those dispatch sites ("FRAME-heap
queues", "no foreign tagged heap on the path") predate slab
keying and are stale wherever the path allocates shared state.

Safe shapes, for contrast: statics and fixed arrays; structures
allocated before domains are ready or only ever in FRAME /
USERSPACE_K and only *read* (or shrunk) in a domain; slab/domain
internals themselves (central lists, magazines, deferred-free
rings, quarantine registry are all static/intrusive — the
quarantine fallback only worsens an escaping allocation, it is
not itself mis-keyed); the reclaim shrinker registry (already a
fixed array).

## Fixed in this change

Bounded shared registries converted from heap buffers to fixed
static storage. Registration allocates nothing; caps and their
overflow behaviour are stated at each site.

| Structure | Mis-keying path | Bound / overflow |
|---|---|---|
| IRQ handler chains + waker lists (`interrupts/dispatch`) | installed/registered from driver/module domain; walked in trap context | 32 + 32 per vector; overflow panics (as OOM on the old push did) |
| Shared-INTx descriptors + actions (`interrupts/shared_intx`) | first sharer joins in its domain; FRAME/sysfs lookups | 128 lines, 32 actions; `NoVector` / `Busy` |
| MSI chip records (`interrupts/irq_desc`) | bus/driver probe records; sysfs reads | indexed by vector (256); name truncated to the `pci_name` shape |
| IRQ-thread registry (`interrupts/irq_thread`) | spawned from domain probe; hotplug follows from FRAME | 512; past cap only affinity-follow misses (per-poll check remains) |
| ITS collections (`interrupts/aarch64/its`) | first affinity move may come from a driver domain | one slot per CPU |
| Capability object table nodes (`capabilities/object_table`) | first registration in a domain keys a leaf/directory; `check_live` reads from every domain. This crate is below `narf-memory`, so no seam is reachable — static pools are the fix | 128 leaves (32,768 indices; released indices reuse) + 32 directories; exhaustion is the existing `CapTableFull` |
| ACPI fixed-event subscribers (`acpi/events`) | module button leaf subscribes via KABI in its domain; FRAME SCI drain delivers | existing cap of 16, now the array size |
| Net root-qdisc records + TX pool-grow list (`net/txq`) | `tc`/link-watch vs DRIVER_0 TX action; pool-dry caller vs DRIVER_0 grow work (`mem::take` re-growth) | 256 + 256; past cap the record/grow is dropped and re-queued/defaulted |
| GPU fence change waiters (`drivers/gpu/amdgpu_fence_navi22`) | waiter polls in USERSPACE_K or DRIVER_2; IH/recovery notifies | 128; past cap the waiter completes on its hard deadline |
| Page-cache registry (`filesystem/page_cache`) | mount (syscall or fs module) registers; shrinker walks from reclaim in the failing domain | 128 caches; past cap a cache is not shrinker-registered |
| Block stage list (`block/dispatch`) | submit path (syscall / KEYS layered queue) lists; DRIVER_1 kblockd walks | 256 stages; past cap a stage is not listed |

Static cost is roughly 1.4 MiB of BSS, dominated by the
capability leaf pool (~768 KiB) and the per-vector IRQ chains
(~460 KiB, beside the existing ~2 MiB of per-CPU fire counts).

Regression smokes: a handler registered inside DRIVER_3 is
readable/removable from FRAME (`interrupts/dispatch`), and a
capability registered with a driver domain current is readable
from FRAME (`capabilities`). Both fault on PKS hardware before
this change when the structure is first touched in the domain;
without a backend they assert the cross-domain contract.

## Remainder lane: scheduler / netdev / fs / AML / GPU — closed

The unbounded remainder above is fixed by ownership declaration at
the lock, not by fixed arrays, across every lock in the six
surfaces (`scheduler`, `net`, `filesystem`, `acpi`, `aml`,
`drivers/gpu`):

- `narf_lib::sync::SharedRegistryLock` is an `IrqSafeSpinLock`
  whose guard opens a shared-allocation window
  (`with_shared_alloc`): a per-CPU window depth in `arch` makes
  the allocator route to shared (FRAME-keyed) memory while depth
  is non-zero. Hardware rights and the reported domain byte are
  untouched, so capability checks see the true caller; only
  allocation routing is shared. Every allocation under the guard
  — registry buffer, `BTreeMap`/`String` interiors, elements
  constructed under the lock (including constructor arguments,
  evaluated after `lock()`) — lands shared whoever registered
  first.
- **All** `IrqSafeSpinLock`s in the six surfaces convert (456
  registry statics plus every per-object interior lock: fs
  inode/dentry/superblock, GPU GEM/VM/card, socket, AML
  namespace/method/region/GPE/WMI, ACPI, scheduler
  authority/cgroup/PSI/user-policy), except the typed scheduler
  queues below, the netdev frame-ring trait (driver-private
  rings, implementors outside the surface), and #5555's
  workqueue/stackful files. `IFACES` and per-namespace `PerNet`
  tables convert at their lock type; the per-frame IFACES
  counter path uses the documented no-allocation guard variant.
- `narf_lib::mutex::SharedMutex` is the sleepable counterpart:
  all sleep-mutex registries/interiors in the surfaces convert
  (GPU platform owners/controllers/SMU/display, boot log, fs
  device-mapper/cgroup transition locks, …). Window depth is
  per-task state the scheduler saves/restores beside the domain
  byte, so a guard held across `.await` neither leaks FRAME
  routing to the next task nor loses it on resume.
- Hot scheduler queues carry typed ownership instead of the
  window (no per-lock routing swap): `READY`/`WAKE_INBOX` are
  `SharedVecDeque`, `PARKED` slots/capped and `TASK_AFFINITY`
  are `SharedVec`, over the `alloc_shared`/`SharedAlloc` seam in
  `memory` (duplicated from #5555 verbatim in the three memory
  files, plus the `SharedVec`/`SharedVecDeque` aliases; rebase
  after #5555 drops the duplicated hunks).
- Spawn boxes the task future (all four `Box::pin` sites) and
  its wake cell in shared memory, so a domain-spawned task is
  not keyed to its spawner while the FRAME executor polls it.
  `TxQueue` builds shared. OnceLock registries (PSI system
  group, cgroup root/initial namespace, memcg id tables, shm
  superblock) construct inside the window.

Boundary, by design: an allocation made with no lock held and
no window open is caller-owned — that is the domain-private
heap working as intended (KEYS/module/BPF private state). The
moment such an object is published into a registry or grown
under any lock in these surfaces, its growth and interiors are
shared; constructors that publish directly mark ownership with
`with_shared_alloc`/`SharedAlloc` at the site (task futures,
wake cells, `TxQueue`, OnceLock registries above).

Regression smoke: owners registered inside `DRIVER_3` through
the authority registry are readable/removable from FRAME and
the reported domain is restored (`scheduler/authority`).
