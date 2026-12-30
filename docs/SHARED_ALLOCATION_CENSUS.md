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
- A window belongs to the code that opened it. A domain, module or
  BPF scope opened inside it allocates from its own domain and gives
  the window back when it ends; an interrupt, a page fault of the
  kernel and the foreign work of a waiter start without it. So a
  callback under a registry guard does not turn a driver's private
  memory into shared, uncharged memory.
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
  byte, on a direct handoff as well, so a guard held across `.await`
  neither leaks FRAME routing to the next task nor loses it on
  resume. A future that enters its domain per poll carries the
  windows of its inside itself (`CarriedWindows`).
- Hot scheduler queues carry typed ownership instead of the
  window (no per-lock routing swap): `READY`/`WAKE_INBOX` are
  `ArenaDeque`, `PARKED` slots/capped and `TASK_AFFINITY` are
  `TcbVec`, over the TCB arena below. Growth spares are still
  allocated outside the queue/parked locks and swapped in, so
  no allocation (shared, arena, or reclaim-entering) happens
  under those locks.
- Spawn boxes the task future (all four sites, `ArenaFuture`)
  and its wake cell (`WakeRef`) in the TCB arena, so a
  domain-spawned task is not keyed to its spawner while the
  FRAME executor polls it. OnceLock registries (PSI system
  group, cgroup root/initial namespace, memcg id tables, shm
  superblock) construct inside the window.

Boundary, by design: an allocation made with no lock held and
no window open is caller-owned — that is the domain-private
heap working as intended (KEYS/module/BPF private state). The
moment such an object is published into a registry or grown
under any lock in these surfaces, its growth and interiors are
shared or arena-backed; constructors that publish directly mark
ownership at the site (`ArenaFuture`/`WakeRef` task futures and
wake cells, `TxQueue`, OnceLock registries above).

Regression smoke: owners registered inside `DRIVER_3` through
the authority registry are readable/removable from FRAME and
the reported domain is restored (`scheduler/authority`).

## Dynamic TCB arena (cap tables + registries)

The bounded registries above moved to static storage; the
unbounded dynamic ones named in #5554's remainder — per-task
capability tables and registries that grow at registration
time — now allocate from a dynamic TCB arena instead of the
caller-routed heap:

- `narf_lib::tcb_arena::TcbVec` is the container (the seam
  lives in `narf-lib` because `narf-capabilities` is below
  `narf-memory`); `memory/src/tcb_arena.rs` is the provider.
  Chunks (64 KiB) and dedicated runs are keyed `FRAME_TCB`
  on every kernel alias before publication when frame
  confinement reclaims key 15, and pages are never returned
  to the frame allocator, so a keyed page is never reused
  under its key. Growth copies into a fresh arena buffer —
  it never reallocates through the caller's heap, so growing
  inside a domain cannot re-key a structure to that domain.
  With confinement off the pages stay FRAME-keyed dedicated
  pages, and so they do on an aarch64 CPU without MTE, where
  they are untagged. Both are stated
  degradations (`tcb_arena::stats`), not silent claims. With
  MTE they carry tag 14 (see the follow-up below).
  Buffers allocated before the provider installs, and those the
  provider refuses later, are flagged fallbacks on the shared heap,
  whatever domain asks, and migrate into the arena on first growth.
  The arena's own lock is a leaf: it is not held while pages are
  allocated, mapped and keyed, so a registry may grow under any lock
  that the frame allocator, the page-attribute code and, on aarch64,
  the kernel's page tables do not take.
- Migrated: `CapTable` slot buffers (birth and doubling
  growth), the scheduler authority `OWNERS` registry (heap
  `BTreeMap` → `narf_lib::tcb_map::TcbMap`, a tree in the arena), the
  module domain registry (buffer and name bytes), and the
  bus device registry (entries copied out of the transient
  enumeration `Vec`). The capability object-table pools and
  the pageattr keyed-page registry are static and now
  TCB-tagged by range; the keyed-page registry itself became
  a fixed static hash table so keying an arena chunk from
  inside a domain allocates nothing.

## Full remainder (same PR, follow-up)

`TcbBox`/`TcbArc`/`TcbWeak`/`TcbDeque`/`TcbString` added
beside `TcbVec` (with `IntoIterator` for
`TcbVec`/`&TcbVec`/`&mut TcbVec`, fixing the pageattr
E0277), and every remainder named in this census migrated:
scheduler runqueues/affinity/cgroup/authority/task+waker
payloads; net `IFACES`/families/TxQueue/qdisc/
`OUTPUT_QUEUES`/ARP/FDB; filesystem+block
caches/registries/`BDI_LIST`; ACPI/AML/WMI/GPE + IRQ remap;
GPU card/GEM/VM/submitter registries; modules/bus
KABI/driver registries and module/device payloads; core
memory/io/crypto/power/frame registries. Stored form is
arena-backed recursively; public snapshot types preserved,
converted at boundaries. Remaining heap shapes:
caller-owned transients/snapshots, test fixtures,
DMA/device-owned buffers, trait-object payloads that
cannot unsize into `TcbArc` (registry storage arena-backed).
The FRAME-close gate's trap-entry set (IDT, GDT/TSS, trap
stacks, BSP/AP GS blocks, entry-prefix statics, early page
tables, PT registry) is live-verified at bring-up and any
tagging failure clears that verification; PKS hardware
behaviour remains the verification fixture's verdict, not a
claim made here. Structures the closed work unit never
touches stay denied in the closed scope rather than being
made readable through the TCB key.

## Timers and waits

A task that sleeps, waits or defers a free enters something into a structure
that every CPU and every domain follows: the timer queues, a wait list, the RCU
retirement lists. What it enters is shared, whichever domain the task runs in:

| Structure | Entry | Where it comes from |
|---|---|---|
| hrtimer queue, timer wheel | the timer of a sleep or timeout (`SleepHandle`, `TimeoutHandle`) | `Box<_, SharedAlloc>` |
| timer wheel | a driver's own timer | `narf_time::device_timer::DeviceTimer` |
| timer wheel, workqueues | an object that embeds a timer or a delayed work (network, writeback, devfreq, Wi-Fi watchdog) | made in `with_shared_alloc` |
| `narf_lib::mutex::Mutex`, `Readiness`/`WaitQueue` | the waiters | the TCB arena, or a shared-allocation window for the map |
| a list of wakers of a driver | the wakers | `narf_lib::waker_list::WakerList`, or `TcbVec`/`TcbDeque` where the list has more in it |
| a registry, a list or a queue as long as programs make it | the rows | `narf_lib::tcb_map` (`TcbMap`, `TcbSet`, `TcbChunks`, `TcbQueue`) |
| RCU retirement lists | the header, with the object behind it | made in `with_shared_alloc` |
| block layer stage | the entry of a request, with its wakers | made in `with_shared_alloc` |

A timer callback runs in the round of whatever task is on the CPU, so what it
allocates is shared as well: both expiry paths open the window around it.

A new driver uses `DeviceTimer` and `WakerList` rather than a `TimerList` or a
`Vec<Waker>` of its own. Besides the allocation they settle the two ways in
which such code deadlocked: waiting for a timer callback inside that callback
(the last reference to the device went away there), and waking or dropping a
waker with the list locked.

## From a driver into the network stack

A receive pump, a transmit completion, a watchdog, a USB wake or an ioctl of
`/dev/net/tun` runs in the network drivers' domain and calls into the stack.
What the stack allocates there is not the driver's: a queued frame is read by a
system call, a neighbour entry by a timer, a link message by a daemon. So the
step is made once, at the entrance: `net::crossing::into_stack` opens a
shared-allocation window for as long as the stack runs. The driver's rights
stay in force, since the stack reads the frame that the driver owns.

| Entrance or state | How |
|---|---|
| receive: `iface::on_rx_frame*`, `on_native_rx*`, `RxBatch`, `rx_handler*`, `gro_flush`, `phy_rx_reinject`, backlog, monitor capture, `can::deliver_rx` | `into_stack` |
| transmit and its completions: `iface::send_on*`, `xmit_*`, `net_tx_action`, `complete_tx_timestamp` | `into_stack` |
| workers of the net domain: watchdog, neighbour and FDB ageing, IPv6 GC, CAN timer, qdisc change | `into_stack` |
| a driver's report: carrier, MTU, address, queues, registration and removal | `into_stack` and the guard of the interface registry |
| virtio-net's pumps, USB network wake, the Wi-Fi watchdog step, ethtool's port identification | `narf_lib::shared_alloc::SharedAllocFuture` around every poll |
| messages to netlink and mgmt sockets, wakes of I/O waiters | a window in the sink |
| rfkill, tun, vhost, wireless and Bluetooth registries | `SharedRegistryLock` |
| a Bluetooth controller's core | `CoreScope`: the input domain's rights and a window |
| what a BPF program's run grows (map storage, traces, rings) | a window in `bpf::domain::enter` and `enter_storage` |

A registry of objects that others call through checks its argument with
`narf_memory::debug_assert_shared`: network device operations (transmit,
control, open and stop, XDP, XFRM, TLS, MACsec, flow steering, MII time
stamps), CAN and Bluetooth controllers, wireless interfaces and hardware
clocks. The queues of packet, UDP, ping and CAN sockets and the backlog check
the bytes that they take.

A new entrance into the stack that can run in a driver's domain starts with
`into_stack`. A driver task that shares its state with system calls wraps its
future in `SharedAllocFuture`.

## No-gaps follow-up (same PR, redispatch)

## Device classes, block devices and algorithms

A class registry is filled by a driver from its own domain and used by system
calls, sysfs, workers and other drivers. What it takes in is shared memory, and
its publish function says so with `narf_memory::debug_assert_shared`: a driver
that builds the object with a plain `Arc::new` stops there, at its own call, and
not in some later reader.
| Registry | What is shared | Publish function |
|---|---|---|
| block devices, partitions, SCSI units | device, name, identity, metadata, statistics | `block::registry`, `partition`, `scsi_device::add` |
| requests of a block device | what the driver allocates in `submit`, in a poll and in the drop, and the future itself | `disk_policy::PolicyGuard`, `dispatch::Entry` |
| device-mapper tables | table, targets, devices, events | `dm::TableBuilder` |
| loop, zram, nbd, sg, mtdblock | device, backing file, name | their `add` |
| NVMe controllers | queues, namespaces and I/O path that a reset or rescan installs | `ControllerGuard` |
| inline-encryption profiles | profile and driver operations | `CryptoProfile::new` |
| crypto algorithms, templates, hardware random sources | implementation, description | `crypto::api::register`, `hwrng::register` |
| virtio-crypto engine | queues, requests, sessions | `register_algs`, `HwQueue::post` |
| clocks, PWM, regulators, DMA engines, TPMs, accelerators, I3C buses | provider, and the core's handles and names | their `register*` |
| hwmon, cooling, LEDs and triggers, watchdogs, extcon, Type-C, PTP clocks | device, class object, event queues | their `register*` |
| MTD devices, partitions, UBI, nvmem | device, operations, names | `MtdInfo::new_master`, `registry::add_device` |
| firmware blobs | name, version, backing | `firmware::registry::publish` |
| bound drivers | names, firmware records | `drivers::bound` |
| devfs, debugfs, procfs, cgroup, RTC nodes | the file or directory | their `register*` |
Key material is the opposite case. It is never shared, and whatever holds it
enters its owner's domain to read, use, wipe and free it: `KeyBytes`,
`CryptEngine` and the `KeyedTfm` of the blk-crypto fallback do that in KEYS.
`narf_memory::OwnAllocScope` closes the windows that callers have open. The
session cache of virtio-crypto recognises a key by a salted SHA-256 and keeps
none.
## Published attributes

- `TcbArc`/`TcbBox`/`TcbWeak` are `?Sized` with unsize
  coercion, so trait-object registry payloads
  (`TcbArc<dyn Fan/HotplugListener/Controller/Governor/
  PowerSource/SuspendStateHook>`) and concrete payloads
  behind the migrated registries (loop/zram/dm/scsi-generic/
  writeback BDI, coherent pools, kabi accel/module-pm, bond,
  raw-sock/fanout, devfreq/driver-pm) are arena-backed
  recursively — no plain `Arc` payload behind a `TcbVec`
  registry in acpi/bus/filesystem/io/modules/net/power.
  Remaining `TcbVec<Arc<..>>` shapes are interior queues/
  caches whose payload type is shared with non-registry
  owners (fence/job/dentry/Kobject families); those types
  migrate with their owning subsystem, not by registry
  storage alone.
- aarch64 partitions the tag space instead of giving the
  TCB up: confinement reclaims tag 14 (SCRATCH's; domains
  1..=15 map to tags 0..=14, FRAME is untagged 15), arena
  pages map Tagged Normal in a dedicated window (slot 282)
  and pointers carry tag 14. Confinement off / no MTE:
  dedicated untagged pages, stated in `stats`, never
  caller-tagged. x86_64 confinement off is the same shape
  with FRAME-keyed dedicated pages.
- Pre-install fallback buffers are censused
  (`fallback_stats`: total/live/at-install), flagged in
  their owner, and migrate on first growth or explicit
  `TcbVec::migrate_to_arena`; pre-install birth context is
  FRAME boot code (no domain scope exists before the MMU
  handoff install), and post-install fallback happens only
  on provider refusal. `TcbBox`/`TcbArc` fallbacks cannot
  move and stay FRAME-heap for life.
- PKS verification gains the `tcb-arena-keyed` step
  (WD-only key 15: arena read ok, write `PF_PK`), skipping
  honestly with the census when confinement is off.
- Census grep-audit (plain-heap `static` registries,
  `Vec`/`BTreeMap`/`Arc` storage): modules 0, bus 0,
  scheduler 0. Tree-wide remainder is concentrated in
  drivers/bluetooth/wireless device-private registries and
  test capture statics — device-private storage keyed to
  its owning domain is correct ownership; the cross-domain
  subset is the sibling shared-registry programme, not
  silently claimed here. `frame_tcb_tagged` stays false
  until FRAME closure + PKS hardware verification.

## No-gaps final closure (same PR, cap/registry)

- **Interior census zero.** Tree-wide `TcbVec<Arc<..>>` is 0
  (was 34). Every interior payload migrated to
  `TcbArc`/`TcbWeak` with its owning type: block dispatch
  `Entry` and `ScsiDevice`; bus `AerListener`; GPU
  `JobFence`, `DmaFence`, `DrmFence`; filesystem `Dentry`,
  `Kobject`, `FsInstance`, `SuperActive`, `HidrawList`,
  `SgFile`, firmware `TcbArc<[u8]>`; net `TxQueue`, `DmaPool`,
  netfilter `Live`, wireguard `Peer`, TCP `Tcb` cells; power
  `AcpiDevice`, `PowerSupplyExt`; device-private registries
  `Igc`, asix `Port`, ath11k `PciNetdev`.
- **NIC device objects are arena-backed, not PM wrappers
  only.** The controller objects themselves moved to
  `TcbArc` (atheros/e100/e1000/ena/forcedeth/i40e/igb/igc/
  ixgbe/realtek/tg3 NICs, ath11k/asix ports, iwlwifi
  devices); the PM wrapper now holds a `TcbArc` device, so
  no plain `Arc` device object sits behind the registry.
- **aarch64 alias-complete.** Arena frames are carved from
  2 MiB superchunks whose direct-map block descriptor is
  retyped Tagged Normal (break-before-make, whole block
  exclusively arena-owned) before publication, and the
  adopted early pool's image blocks get the same treatment.
  The direct-map alias is therefore tag-checked exactly
  like the window; `stats.alias_blocks` is the census. The
  earlier "direct-map alias remains Normal" remainder is
  closed, not documented around.
- **No for-life FRAME-heap fallback.** Pre-install
  allocations are bump-carved from a dedicated static early
  pool (4 MiB, 2 MiB aligned) with bucket free lists, never
  the global heap; provider refusal post-install fails the
  allocation instead of spilling to a caller-keyed heap. At
  install the provider tags the pool pages, drains its free
  lists into the arena, and carves its remainder as chunk
  space — live `TcbBox`/`TcbArc` payloads migrate into the
  arena by ownership transfer (bytes cannot move under live
  shared pointers; pages become TCB-tagged and frees recycle
  as arena blocks). `early_pool_stats` is the census;
  `stats.early_tagged` states whether tagging succeeded.
  aarch64 install moved after the MMU handoff and kernel-slot
  reservation so the provider can map/tag at install.
- **`frame_tcb_tagged` is census-backed, not asserted.**
  `narf_lib::boundary::frame_tcb_tagged()` reads the
  live-verified bit frame records only after every
  trap-table range tagged `FRAME_TCB` on every alias
  (x86_64 frame confinement); any tagging failure clears
  it. It stays false on aarch64, where FRAME is the untagged
  domain by design and the gate refuses closure, and with
  confinement off. The stale "stays false until FRAME
  closure + PKS hardware verification" line is superseded:
  tagging is implemented and live-verified in software;
  PKS silicon behaviour remains the verification fixture's
  verdict, not this bit's.
- **Fence/net/wireless seams.** `DrmFence`/`DmaFence`
  payloads are `TcbArc<dyn ..>`; `completion_hint` and
  `drm_leaves` take the fence's own `&TcbArc<dyn ..>`
  explicitly because a `TcbArc<Self>` receiver breaks dyn
  compatibility. Net `DeviceControl`/`TxBackpressure`
  payloads and `NetdevWatchdog` weaks, and the wireless
  `WirelessNetIface` registry payload, moved to
  `TcbArc`/`TcbWeak` with their device objects (ath11k
  netdevs, iwlwifi devices/children).
- **Inode seam closed.** Inode nodes are
  `TcbArc<dyn FileOps>`/`TcbArc<dyn DirOps>` tree-wide —
  creation, dentry/inode caches (ext2 icache and ordered
  list, FUSE inode table, memfs/overlay/bpffs trees, btrfs/
  fat/exfat/minix/iso9660/9p/jffs2/ubifs/squashfs/udf nodes),
  singleton devfs/procfs/sysfs/debugfs/cgroupfs roots, and
  every fd-table/epoll/fasync/mapped-file weak
  (`TcbWeak<dyn FileOps>`). Plain/qualified
  `Arc<dyn FileOps|DirOps>` and `Weak<dyn FileOps|DirOps>`
  greps over `*.rs` are 0, test and host code included — no
  exceptions. Clone/drop touches only the arena refcount
  block, so it is safe from any domain; that is also the
  installed-file header contract (`ioctl_domain::shared_file`
  is now just the explicit spelling, no FRAME crossing, and
  install refuses only a non-arena header). Writeback hosts
  are `WritebackOpsRef(TcbWeak<dyn InodeWritebackOps>)` —
  arena volumes and arena inode nodes (ext2/FUSE) alike, the
  plain-`Weak` variant deleted — and `WbInode` itself is
  `TcbArc` on the superblock dirty lists. Interior shared
  objects a node retains moved with it: the FUSE connection
  (with its handles, backing files, entry cache and reply
  slots), the page cache and its folios, the memfs
  superblock, and the `DirStream` state a directory open
  keeps (`TcbArc<dyn Any>`, recovered with
  `TcbArc::downcast`).
## Timers and waits

A task that sleeps, waits or defers a free enters something into a structure
that every CPU and every domain follows: the timer queues, a wait list, the RCU
retirement lists. What it enters is shared, whichever domain the task runs in:

| Structure | Entry | Where it comes from |
|---|---|---|
| hrtimer queue, timer wheel | the timer of a sleep or timeout (`SleepHandle`, `TimeoutHandle`) | `Box<_, SharedAlloc>` |
| timer wheel | a driver's own timer | `narf_time::device_timer::DeviceTimer` |
| timer wheel, workqueues | an object that embeds a timer or a delayed work (network, writeback, devfreq, Wi-Fi watchdog) | made in `with_shared_alloc` |
| `narf_lib::mutex::Mutex`, `Readiness`/`WaitQueue` | the waiters | the TCB arena, or a shared-allocation window for the map |
| a list of wakers of a driver | the wakers | `narf_lib::waker_list::WakerList`, or `TcbVec`/`TcbDeque` where the list has more in it |
| RCU retirement lists | the header, with the object behind it | made in `with_shared_alloc` |
| block layer stage | the entry of a request, with its wakers | made in `with_shared_alloc` |

A timer callback runs in the round of whatever task is on the CPU, so what it
allocates is shared as well: both expiry paths open the window around it.

A new driver uses `DeviceTimer` and `WakerList` rather than a `TimerList` or a
`Vec<Waker>` of its own. Besides the allocation they settle the two ways in
which such code deadlocked: waiting for a timer callback inside that callback
(the last reference to the device went away there), and waking or dropping a
waker with the list locked.
## Published attributes
A driver publishes sysfs and debugfs files from its own domain, and system
calls, uevents and other drivers use them.
| Structure | Memory | Used by |
| `Kobject`, `AttrEvents`, debugfs directory, file and link nodes | shared (`shared_arc`), their tables in the TCB arena | every reader, any domain |
| `show` / `store` / `read` / `write` / `mmap` callbacks | the box is shared; what it captured is the publisher's | run and dropped in the publisher's domain (`filesystem::published::Published`) |
| the text of a `show` | shared copy | the reader |
| an event that a socket hears (`uevent::Hearing`) | shared (`shared_arc`) | the socket's domain |
| USB device records, interface, port, bus and authorization tables | shared (`SharedRegistryLock`) | the enumeration (FRAME), the supervisor (HOST), usbfs and sysfs writes (DRIVER_3 or the caller) |
| Thunderbolt authorization and publication tables | shared (`SharedRegistryLock`) | the connection manager (HOST) and `authorized`, `key`, `boot_acl` writes |
| `drm_dp_aux_dev` file | the file is shared; its channel is the registering driver's | transfers and the last drop run in the driver's domain |
## Loadable modules
Every `kernel_abi!` export runs in a shared-allocation window
(`modules::kabi::KabiCrossing`), whoever calls it and on every backend. What it
registers (driver matches, netdevs, blocks, algorithms, clocks, PM layers,
their names and boxed callbacks) is read by system calls and by other drivers
long after the module's scope is left. The exports that hand memory to the
module itself take the domain from `caller_domain()`:
| Export | Memory |
|---|---|
| `narf_kmalloc` | the caller's `domain_heap` window |
| `narf_dma_alloc`, `narf_dma_alloc_mapped`, `narf_accel_dma_alloc` | pages labelled with the caller's domain |
| `narf_txpool_create`, `narf_txpool_create_for`, `narf_netif_set_tx_frame_callback`, `narf_netif_publish_rings` | the frame pools of the caller's domain |
A callback from an export into a module goes through the call gate. Its scope
sets the window aside, so the module's allocations there are its own.
Registries that built-in drivers use as well hold shared memory by type or at
the constructor: the clock providers and handles, the per-interface sysctl
values, the ends of an IPC ring, and the default IOMMU domain of a group.

## Display, video, sound, input, USB and power

These drivers run their files, pumps and service tasks in DRIVER_2 or DRIVER_3.
Three rules decide where an object goes:

- What another domain reads or clones is shared memory, and the function that
  takes it checks that with `narf_memory::debug_assert_shared`.
- What only the driver uses stays the driver's. Its tasks are spawned in its
  domain, and whoever else calls it crosses into that domain first.
- What the driver keeps in a file is dropped in its domain (`InstanceOwned`).

| Object | Memory | Who enters what |
|---|---|---|
| mapping of a DRM, OA, fbdev, V4L2 or PCM file | frame list and owner shared (`shared_mmap_backing`) | the owner's drop enters the file's domain |
| GPU jobs, fences, commits, presenter queues | the graphics domain's | tasks spawned there; power callbacks and last unmaps enter it |
| DRM device, connectors, hwmon and debugfs nodes of a GPU | shared | checked by `drm_registry`; callbacks run in the publisher's domain |
| GPU I2C buses | shared; the controller is the driver's | `GraphicsBus` enters DRIVER_2 for every transfer |
| audio component of a display driver, pin callback of the codec | shared | each half enters the other's domain (`display_audio`) |
| V4L2 nodes, their buffers and queued frames | shared | an ioctl's dispatch opens a window |
| sound card backends and streams | the driver's | `DomainCard` and `DomainStream` enter DRIVER_3 for every call and the drop |
| ALSA streams, PCM links, control clients, locks and user elements | shared (`SharedRegistryLock`, `SharedMutex`) | none |
| evdev, joydev, mousedev, hidraw nodes, routes and sinks | shared | none |
| HID transports; the driver on top | shared | the driver's probe, reports and drop run in DRIVER_3 (`hid_device`) |
| usbfs file, claims and URBs | the file's (DRIVER_3); pipes shared | the engine task runs in DRIVER_3 |
| xHCI endpoint tables, class driver bindings | shared | an input pump opens a window for them |
| input device that an interrupt discovers (ALPS bare PS/2) | shared | registered by the driver's task |
| power callbacks, subscribers, cooling devices, extensions | shared | the core enters the domain that the callback names |
| Thunderbolt routers, tunnels, authorizations | shared | the connection manager's polls open a window |
| backlight, I2C adapters and clients, platform event tables | shared | none |

A driver that spawns a task over memory that its ioctls or its probe filled
spawns it in that domain. A callback that the kernel makes under other rights
starts with the domain's `enter()` or `call()`.
