# io — Specification

> Status: **current implementation** (§§1-7), with the design
> material that never landed marked as such where it remains
> (§§8-13). Translated DMA is the boot default and passthrough
> is the opt-in (#4014); a backend that cannot come up leaves
> DMA identity, stated in the boot log and in
> `per_domain_opt_in()` — it does not panic and is never
> silently claimed translated. There is no per-driver quota
> charging and no `Cap<BusDevice, Dma>` gate on the allocation
> APIs below; the earlier v1.0 text claimed both.

## 1. Purpose & scope

**Owns:** `DmaBuffer` type and lifecycle, IOMMU/SMMU configuration,
per-requester (per IOMMU-group) default DMA domain setup, P2P DMA
topology discovery. P2P *mapping* is not implemented: `p2p_map`
refuses (`NotMapped`); only the topology oracle below exists.

**Does NOT own:** Per-device MMIO access (each driver owns its own),
ring-buffer message transport (`ipc/`), interrupt delivery (`interrupts/`).

## 2. Assumptions

- `memory/` provides physically-contiguous allocation for DMA buffers.
- Allocation authority is the `DmaDevice` a driver retains from
  `narf_bus::dma::configure` / `configure_masked` /
  `configure_platform` (which attaches the requester to its default
  IOMMU domain in per-domain mode), plus the capability registry
  for buffers handed across domains. No `Cap<BusDevice, Dma>`
  check runs inside the allocators.
- **Translated DMA is the default; entry failure is fail-closed,
  stated.** `iommu::init` (called by `frame/` before the driver
  initcalls) requests per-domain translation unless the command
  line opts into passthrough (`iommu=pt`, `iommu=off`,
  `iommu.passthrough=1`). If there is no IOMMU, no silicon
  backend, the backend fails to come up, or a physical DMA
  address was already handed out, the mode enters `Blocked` —
  bus mastering, DMA configuration, coherent allocation and
  mapping refuse — and `per_domain_opt_in()` records why
  (`NoBackend` / `Failed` / `VtdFailed` / `BlockingFailed` /
  `DmaAlreadyHandedOut`); the boot log names the `iommu=pt`
  escape. Boot does **not** panic, but drivers do not run DMA
  on systems that cannot enforce translation unless the operator
  opted into identity, where a device can DMA anywhere its bus
  mastering reaches and no document should claim otherwise. The
  fail-closed side continues inside per-domain mode once entered:
  unattached requesters are blocked first, and unscoped
  allocation refuses (`NotMapped`) instead of handing out a
  physical address.

## 3. Public interface

`GetBuffer` is a capability operation returning `Arc<DmaBuffer>` from the
registry during `Cap::invoke`. `resolve_cap` invokes it and returns `None`
for revoked/stale authority. The cloned owner pins CPU backing; device
submission additionally maps a requester-owned view and retains it until
completion.


```rust
pub struct DmaBuffer { /* phys backing, CPU label (DomainId), optional
                         requester mapping (domain + IOVA), pool */ }

/// Coherent buffer for a device with a limited coherent DMA mask (Linux
/// `dma_set_coherent_mask` + `dma_alloc_coherent`): every byte lies at a
/// bus address `<= dma_mask`; unsatisfiable mask → `Err(NoMemory)`, never
/// an above-mask buffer. `u64::MAX` = `alloc_coherent`.
pub fn alloc_coherent_masked(len: usize, domain: DomainId, dma_mask: u64)
    -> Result<DmaBuffer, IoError>;

/// `alloc_coherent_masked` without the zero-fill; contents are
/// unspecified stale bytes. Not Linux `dma_alloc_coherent` (which
/// zeroes) — for streaming buffers Linux DMA-maps instead (ath11k RX
/// refill skbs, TX bounce copies overwritten in full). The caller must
/// guarantee no stale byte is consumed: every device-read byte is
/// written first, every CPU-read byte was device/CPU-written under a
/// device-supplied length/terminator.
pub fn alloc_coherent_masked_unzeroed(len: usize, domain: DomainId,
                                      dma_mask: u64)
    -> Result<DmaBuffer, IoError>;

/// Device DMA coherence (Linux `dev_is_dma_coherent`) and reserved coherent
/// pools (Linux `kernel/dma/coherent.c`, `struct dma_coherent_mem`).
/// Module `coherent_pool`; see "Non-coherent devices" below.
pub enum DmaCoherence { Coherent, NonCoherent }
pub struct CoherentPool { /* reserved range + WC mapping + page bitmap */ }
impl CoherentPool {
    /// `rmem_dma_device_init` → `dma_init_coherent_memory`: map a no-map
    /// `shared-dma-pool` once, write-combining (aarch64 Normal-NC), shared
    /// by later callers, permanent. `PoolRejected` for empty/unaligned,
    /// overlapping or System-RAM ranges.
    pub unsafe fn reserved(phys: u64, size: u64) -> Result<TcbArc<Self>, IoError>;
    /// Pool over an existing caller-owned mapping (tests; not registered).
    pub unsafe fn from_mapping(phys: u64, virt: usize, size: u64)
        -> Result<TcbArc<Self>, IoError>;
    pub fn phys(&self) -> PhysAddr;
    pub fn virt(&self) -> usize;
    pub fn pages(&self) -> usize;
    pub fn free_pages(&self) -> usize;
    /// Whether `[phys, phys + len)` lies wholly inside the pool
    /// (restricted-pool containment; empty ranges refuse).
    pub fn contains(&self, phys: u64, len: u64) -> bool;
}
/// Labelled, time-boxed grant to DMA untranslated from one named
/// restricted pool (#5680): for a master firmware gives no IOMMU
/// unit to attach to. Bypass-risk hygiene, not isolation. Never
/// derived from Devicetree alone and never driver-selectable:
/// glue policy names the device, pool and sunset gate and logs
/// the grant at boot. Empty sunset refuses construction.
pub struct RestrictedPoolGrant { /* sunset: &'static str */ }
impl RestrictedPoolGrant {
    pub fn new(sunset: &'static str) -> Option<Self>;
    pub fn sunset(&self) -> &'static str;
}
/// `struct device` DMA facts, built by `narf_bus::dma::configure`.
pub struct DmaDevice { /* coherence + selected pool */ }
impl DmaDevice {
    // Domain, device-mask and coherent-pool compatibility; does not grant
    // capability authority or establish that a device has completed DMA.
    pub fn can_access_buffer(&self, buffer: &DmaBuffer) -> bool;
    pub fn alloc_coherent(&self, len: usize, domain: DomainId) -> Result<DmaBuffer, IoError>;
    // Extra masks only narrow the negotiated coherent mask.
    pub fn alloc_coherent_masked(&self, len: usize, domain: DomainId, mask: u64)
        -> Result<DmaBuffer, IoError>;
    pub fn alloc_coherent_masked_unzeroed(&self, len: usize, domain: DomainId, mask: u64)
        -> Result<DmaBuffer, IoError>;
    // Private requester view; keeps original backing pinned, leaving shared
    // caller mappings untouched. Strict-unmap failure retains the owner.
    pub fn map_buffer(&self, buffer: Arc<DmaBuffer>) -> Result<Arc<PageList>, IoError>;
    pub fn map_pages(&self, pages: Arc<PageList>) -> Result<Arc<PageList>, IoError>;
    pub const fn coherent() -> Self;
    /// Device pool wins; else a NonCoherent device takes the default
    /// (`linux,dma-default`) pool; a Coherent device never does.
    pub fn new(c: DmaCoherence, device_pool: Option<TcbArc<CoherentPool>>,
               default_pool: Option<TcbArc<CoherentPool>>) -> Self;
    pub fn coherence(&self) -> DmaCoherence;
    /// The device's NUMA node (Linux `dev_to_node`/`set_dev_node`):
    /// coherent allocations, IOMMU-mapped or direct, prefer frames
    /// on it with nearest-first fallback. Unrecorded is `None` and
    /// prefers the allocating CPU's node — never node 0 by default.
    pub fn with_node(self, node: usize) -> Self;
    pub fn node(&self) -> Option<usize>;
    pub fn pool(&self) -> Option<&TcbArc<CoherentPool>>;
    /// Device under a `RestrictedPoolGrant`: non-coherent,
    /// pool-only, untranslated. Allocation, `can_access_buffer`
    /// and streaming maps refuse anything outside the pool in
    /// every IOMMU mode (including PerDomain/Blocked, where an
    /// ungranted domain-less device fails closed).
    pub fn restricted_pool(pool: TcbArc<CoherentPool>,
                           grant: RestrictedPoolGrant) -> Self;
    pub fn restricted_pool_grant(&self) -> Option<RestrictedPoolGrant>;
    /// `*dev->dma_mask` / `dev->coherent_dma_mask`: all-ones from
    /// `coherent()` / `new()`; `with_pci_default_masks` sets both to
    /// `DMA_BIT_MASK(32)` (`pci_setup_device`).
    pub fn dma_mask(&self) -> u64;
    pub fn coherent_dma_mask(&self) -> u64;
    pub fn with_pci_default_masks(self) -> Self;
    /// `dma_supported`: any mask behind an IOMMU domain; for the direct
    /// mapping `dma_direct_supported(mask, phys_alloc_ceiling())`.
    pub fn dma_supported(&self, mask: u64) -> bool;
    /// `dma_set_mask` / `dma_set_coherent_mask` / `dma_set_mask_and_coherent`:
    /// `Err(MaskUnsupported)` (Linux -EIO), mask unchanged, for an
    /// unsupported mask; the coherent mask follows only a successful
    /// streaming one.
    pub fn dma_set_mask(&mut self, mask: u64) -> Result<(), IoError>;
    pub fn dma_set_coherent_mask(&mut self, mask: u64) -> Result<(), IoError>;
    pub fn dma_set_mask_and_coherent(&mut self, mask: u64) -> Result<(), IoError>;
}
pub const fn dma_bit_mask(n: u32) -> u64;              // DMA_BIT_MASK(n)
/// Linux dma_direct_supported with ram_end = max_pfn << PAGE_SHIFT: a 32-bit
/// or wider mask, else one >= min(ram_end - 1, zone limit: 24 bits x86_64,
/// 32 aarch64); ram_end 0 (unknown) uses the zone limit.
pub fn coherent_pool::dma_direct_supported(mask: u64, ram_end: u64) -> bool;
/// `dma_alloc_coherent(dev, …)` under the device's coherent mask.
pub fn dma_alloc_coherent(dev: &DmaDevice, len: usize, domain: DomainId)
    -> Result<DmaBuffer, IoError>;
/// `dma_alloc_coherent(dev, …)`: pool → `__dma_alloc_from_coherent`
/// (zeroed, naturally aligned power-of-two page run, `<= dma_mask`);
/// Coherent without pool → exactly `alloc_coherent_masked`; NonCoherent
/// without pool → `Err(NoCoherentPool)`.
pub fn alloc_coherent_for(dev: &DmaDevice, len: usize, domain: DomainId,
                          dma_mask: u64) -> Result<DmaBuffer, IoError>;
impl DmaBuffer {
    /// An unmapped buffer has no device address in PerDomain mode; calling
    /// dma_addr in that state panics rather than exposing a physical address.
    pub fn dma_addr(&self) -> DmaAddr;
    /// Pool buffers resolve `cpu_ptr*`/`as_slice` through the pool mapping.
    pub fn is_pool_backed(&self) -> bool;
    /// Streaming maintenance, Linux `arch_sync_dma_for_device` (clean,
    /// direction ignored) / `arch_sync_dma_for_cpu` (nothing for ToDevice,
    /// else `dcache_inval_poc`: civac partial edge lines, ivac whole lines).
    /// x86_64 flushes (CLFLUSH) in both. `sync` stays clean+invalidate.
    pub fn sync_for_device(&self, offset: usize, len: usize, dir: DmaDirection);
    pub fn sync_for_cpu(&self, offset: usize, len: usize, dir: DmaDirection);
}
/// `arch::barrier`: `dma_wmb`, `dma_rmb`, `dma_mb`. Coherent memory needs no
/// maintenance, but its accesses still need ordering against the device: the
/// descriptor before its ownership bit, the completion before its payload.
pub use narf_arch::barrier;
/// CPU-only staging for block requests (Linux bio pages), without exposing a
/// physical DMA address or preventing IOMMU initialization. Hardware consumers
/// map the pages into their requester's domain; software devices use CPU views.
pub fn alloc_staging(len: usize, domain: DomainId) -> Result<DmaBuffer, IoError>;
// An explicit firmware physical-address ABI may constrain CPU backing.
// This supplies no requester mapping or device address.
pub fn alloc_staging_masked(len: usize, domain: DomainId, physical_mask: u64)
    -> Result<DmaBuffer, IoError>;
pub enum DmaDirection { Bidirectional, ToDevice, FromDevice }
impl DmaDirection { pub const fn perms(self) -> iommu::IommuPerms; }
impl DmaDevice {
    /// Streaming maps carry only the direction's IOMMU permissions
    /// (ToDevice = READ, FromDevice = WRITE); the non-`_dir` forms
    /// are Bidirectional for payloads the device reads and writes.
    /// Coherent allocation stays read/write (Linux iommu_dma_alloc).
    pub fn map_sg_dir(&self, list: &mut sg::PageList, dir: DmaDirection)
        -> Result<(), IoError>;
    pub fn map_pages_dir(&self, list: Arc<sg::PageList>, dir: DmaDirection)
        -> Result<Arc<sg::PageList>, IoError>;
    pub fn map_buffer_dir(&self, buffer: Arc<DmaBuffer>, dir: DmaDirection)
        -> Result<Arc<sg::PageList>, IoError>;
}
pub mod smmuv3 {
    /// Firmware ranges only (DT iommu-map / ACPI IORT / explicit
    /// platform registration); None refuses attach, never SID == RID.
    pub fn sid_for(bdf: iommu::Bdf) -> Option<u32>;
    /// Register the ACPI IORT SMMUv3 unit + its ID mappings when no
    /// DT unit is registered (called by iommu::init on aarch64).
    pub fn register_iort_from_acpi() -> bool;
}
pub mod sysmmu {
    //! Samsung SysMMU (GS201) policy/domain model (#5735, design
    //! #5680): DmaPolicy default Deny, requester keys (group /
    //! pcie channel / GPU MMU / proven secure-side), GS201 unit
    //! inventory, software translation table, multi-unit domain
    //! attach over an abstract hw-ops seam (unprovided refuses;
    //! register/PTE semantics unestablished, never invented),
    //! fault = blocked, no retry into identity. Consumer lines:
    //! UFS/PCIe-Wi-Fi/DECON/GPU mandatory translation, DWC3 gadget
    //! restricted pool + simplefb carveout D0/D1 sunsetted only,
    //! DWC3 host translated-only with cited
    //! `Dwc3TranslationEvidence` + attached `Dwc3HostProven`
    //! domain (pool/identity never authorise host, #5682).
    //! DT discovery lives in `narf_bus::sysmmu_dt` (#5735
    //! remainder): whole-blob unit walk validated against the
    //! inventory (mismatch/duplicate/malformed fail closed,
    //! missing/unknown units reported), registry only from a
    //! complete discovery, consumer `iommus` phandle lists
    //! resolved to one group/channel (mixed refuses), fault
    //! SPIs routed to their unit (fault-vs-secure [unknown]).
    pub enum DmaPolicy { Deny, Translated,
        RestrictedPool(RestrictedPoolGrant),
        PinnedCarveout { sunset: &'static str } }
    pub fn authorize_consumer(consumer: Consumer, tier: Tier,
        policy: DmaPolicy, domain: Option<&Domain>,
        ufs: Option<UfsTranslationEvidence>)
        -> Result<Authorization, Error>;
}
pub mod iommu {
    pub enum IommuMode { Disabled, Identity, PerDomain, Blocked }
    impl IommuMode { pub const fn identity_dma_allowed(self) -> bool;
                     pub const fn dma_blocked(self) -> bool; }
    /// Fail-closed entry gate (Blocked or pre-init under the
    /// default policy): configure/alloc/map/mastering refuse.
    pub fn dma_blocked() -> bool;
    pub fn dma_blocked_for(bdf: Bdf) -> bool;
    pub fn bus_mastering_refused() -> bool;
    pub fn bus_mastering_refused_for(endpoint: Option<Bdf>) -> bool;
    pub fn pre_init_blocked() -> bool;
    pub fn log_dma_refusal_once(what: &str);
    /// Single-use claim, scoped to the claimant requester, letting
    /// a probed backend (virtio-iommu, not behind itself) lift
    /// Blocked by flipping to PerDomain; other requesters stay
    /// refused while the claim is held.
    pub fn claim_backend_bringup(bdf: Bdf) -> bool;
    pub fn release_backend_bringup();
    pub fn backend_bringup_claimant() -> Option<Bdf>;
    pub fn identity_dma_issued() -> bool;
    /// Per-domain entry for a probed backend (virtio-iommu) under
    /// the boot policy: iommu=pt stays identity, and a flip after
    /// another device holds a physical DMA address is refused.
    pub fn enable_per_domain_if_requested(hw: &'static dyn IommuHw,
        identity_issued_before: bool) -> PerDomainOptIn;
}
pub enum IoError { /* … */ NoCoherentPool, PoolRejected, MaskUnsupported }

/// Bounded recycler for one hardware RX or TX queue. Construct, `prepare`,
/// and `prefill` it before the queue is made live. `try_acquire` and
/// `release` are the packet/completion-path API: neither may allocate.
pub struct DmaPool { /* fixed-length coherent-buffer recycler */ }
pub struct DmaPoolStats {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub recycle_drops: u64,
}
impl DmaPool {
    pub const fn new(buf_len: usize, domain: DomainId, cap: usize) -> Self;
    /// Fresh buffers from dma_alloc_coherent(&dev, buf_len) (its coherent
    /// mask and pool) instead of alloc_coherent.
    pub fn new_for(dev: DmaDevice, buf_len: usize, domain: DomainId, cap: usize) -> Self;
    pub fn device(&self) -> Option<&DmaDevice>;
    // Recycle only compatible buffers: CPU label, capacity, requester,
    // negotiated masks and required coherent pool must match.
    pub fn prepare(&self) -> bool;
    pub fn prefill(&self, n: usize) -> usize;
    pub fn try_acquire(&self) -> Option<DmaBuffer>;
    pub fn try_acquire_batch(&self, out: &mut [Option<DmaBuffer>]) -> usize;
    pub fn release(&self, buf: DmaBuffer);
    pub fn release_batch(&self, bufs: &mut [Option<DmaBuffer>]) -> usize;
    /// Setup/recovery only: may allocate when the recycler is empty.
    pub fn acquire(&self) -> Option<DmaBuffer>;
    pub fn stats(&self) -> DmaPoolStats;
}

/// P2P mapping itself is NOT implemented: this always refuses.
pub fn p2p_map(src: &DmaBuffer, dst_device: DomainId) -> Result<u64, IoError>;

/// Implemented: the topology oracle a future `map_p2p` would consult (Linux
/// `drivers/pci/p2pdma.c` `calc_map_type_and_dist`, the host-bridge
/// whitelist and `cpu_supports_p2pdma`), pure over a `P2pTopology` the
/// caller supplies (`narf_bus::p2pdma::LiveTopology` for the registry).
/// `None` is Linux's -1: no client, a non-PCI client, or no peer path.
pub mod p2pdma {
    pub enum P2pMapType { NotSupported, BusAddr, ThruHostBridge }
    pub trait P2pTopology { type Node: Copy; /* upstream_bridge, acs_redirect,
        host_bridge, host_bridge_dev, cpu_supports_p2pdma */ }
    pub fn map_type_and_distance<T: P2pTopology>(t: &T, provider: T::Node,
        client: T::Node) -> (P2pMapType, u32);
    pub fn distance_many<T: P2pTopology>(t: &T, provider: T::Node,
        clients: &[Option<T::Node>]) -> Option<u32>;
    pub fn distance<T: P2pTopology>(t: &T, provider: T::Node,
        client: Option<T::Node>) -> Option<u32>;
}

```

IOMMU faults are drained and logged/counted by the backends
(AMD-Vi event log + `poll_events`, VT-d fault-record interrupt,
SMMUv3 event queue). There is no per-driver fault-handler
registry and no fault-rate escalation to driver termination;
§11 is design material, not an interface.

In per-domain mode each requester attaches to a default DMA
domain keyed by its IOMMU group (§10), so a device cannot DMA
outside the buffers mapped into that domain. In identity mode
(the passthrough opt-in) there is no such restriction; in
`Blocked` mode no device may DMA at all.

**Locking.** Per-domain map/unmap/attach/detach are claim/install:
the IOVA range (pending/live/tearing-down/quarantined) and the
requester attachment are claimed under the domain paging lock, and
page-table frame allocation, registry storage growth, and every
backend hardware wait (attach, detach, map publication, IOTLB
invalidation) run with that lock released; leaves are installed
from pre-allocated frames into pre-reserved storage. The DMA
buffer/page-list registry, coherent-pool registry, group/default
-domain registries, and dma-buf reservation/importer lists likewise
pre-reserve their `Vec` storage outside their IRQ-safe locks and
drop displaced entries unlocked. `alloc_coherent*` is a
sleepable-context operation (Linux `GFP_KERNEL`); debug builds
assert it is not called from IRQ/trap context — IRQ paths
pre-allocate through `DmaPool`.

**Non-coherent devices.** `alloc_coherent*` returns write-back RAM through
the direct map; that is coherent only on a snooping interconnect (all
x86_64, QEMU `virt`). Linux arm64 remaps RAM Normal-NC for a non-snooping
device (`DMA_DIRECT_REMAP`); NARF never aliases System RAM non-write-back
(`memory/src/memtype.rs`), so such a device allocates from a firmware
reserved `no-map` `shared-dma-pool` instead (its own `memory-region`, else
`linux,dma-default`), mapped through `narf_memory::ioremap` with
`MmioAttrs::WriteCombining`. No pool → `NoCoherentPool` (fail closed).
Pools are permanent (the ioremap cache shares identical mappings, so
tearing one down would revoke it from every user). On aarch64 the boot
linear window still maps the low RAM GiB write-back in 2 MiB blocks; a pool
inside it keeps that cacheable alias (the same residual Linux accepts for
`DMA_DIRECT_REMAP`), so pool creation cleans+invalidates the range by VA
(`arch_dma_prep_coherent`), and nothing in the kernel touches the alias.
Removing `no-map` ranges from the linear map is a `memory/` change.

**Scatter-gather page lists** (`io/src/sg.rs`, Linux `struct bio_vec` /
`sg_table` as a device sees it). `PageList::new(pages: Vec<PhysAddr>, len,
domain)` names order-0 frames the caller owns (page-cache pages, a
filesystem's node buffers) carrying `len` bytes; `segments()` /
`segments_in(offset, len)` return `(dma, len)` runs with physically adjacent
frames merged. `register_pages_with_cap(list) -> Cap<PageList, Write>` mints
a `CapKind::DmaPageList` capability in the same epoch-gated registry as
`DmaBuffer`; `resolve_pages_cap(&Cap<PageList, R>)` resolves it (a revoked
cap resolves to nothing) and `unregister_pages(cap)` revokes it — the list
lives until the last `Arc` drops, i.e. after every command in flight over it
completed. In per-domain IOMMU mode `PageList::map_into(&domain, pci)` maps
every frame read/write into the device's domain (`dma_addr(i)` becomes the
IOVA) and the mappings are torn down when the list drops; identity /
disabled modes use the frame address. The frames themselves are never freed
by `io/`: they are the caller's, kept allocated for the list's lifetime.
`unregister_pages` / `unregister` clear the registry slot and then
`object_table::release` the index, so a caller with a payload per block
request (a filesystem's every read and write) does not grow the object table
or this registry: the index is handed to a later registration under a greater
generation, and every copy of the old cap — a split child, a request a device
still owns after a timeout, a killed waiter's abandoned request — fails
`check_live` instead of resolving to the new payload
(`smoke_io_registry_bounded_by_live_objects`).
`PageList::with_owner(Box<dyn Any + Send + Sync>)` lets the caller park
what keeps them allocated in the list itself (a bio's page references): the
owner drops with the list, after the last command over it completed, so a
waiter that gives up early (a killable read) can drop its future without
freeing frames a device is still writing. Strict invalidation failure retains
both the domain and the owner; it never returns those frames to reuse.
`PageList::unmap(&mut self) -> Result<(), IoError>` permits an external
backing owner to tear down a quiesced list before freeing its pages. An
error requires retaining that backing, and the list must never be submitted
again: `dma_addr` yields `None` and `is_mapped` is false. A failed unmap is
terminal, including for Drop, so successfully released IOVAs are never retried
after another request reuses them. Partial mapping failures retain their
mappings for this same teardown. `iommu_model::ModelIommu` supports failing a
selected one-based flush call to exercise mixed successful/failed retirement.
A map timeout also poisons the list and retains its owner, even if no page
completed mapping; `ModelIommu::set_fail_sync_map` tests publication and
rollback timeouts on that first page.


**Per-domain IOMMU translation** (module `iommu`, `iova`; Linux
`iommu.c` + `dma-iommu.c` + `iova.c` + `generic_pt/fmt/{amdv1,vtdss}.h`).

```rust
pub enum PageTableFormat { AmdV1, VtdSecondStage }   // 4-level, 48-bit IOVA
pub trait IommuHw: Send + Sync {                      // one per unit type
    fn name(&self) -> &'static str;
    fn format(&self) -> PageTableFormat;
    fn coherent_walk(&self) -> bool;                  // else PTE stores are cleaned
    fn iova_bits(&self) -> u8;                        // defaults to the page-table width
    fn attach(&self, bdf: Bdf, domain_id: u16, root: u64, levels: u8) -> Result<(), IoError>;
    fn detach(&self, bdf: Bdf, domain_id: u16) -> Result<(), IoError>;
    /// Invalidate + completion wait; Ok = no cached translation survives.
    fn flush_iotlb(&self, domain_id: u16, iova: u64, len: u64) -> Result<(), IoError>;
    fn sync_map(&self, domain_id: u16, iova: u64, len: u64) -> Result<(), IoError>; // default Ok
    /// IVMD unity / RMRR / RMR ranges, and the interrupt doorbell where the
    /// unit translates it; attach maps them 1:1 first. Default empty.
    fn direct_mappings(&self, bdf: Bdf) -> Vec<DirectMapping>;
    /// What bdf cannot use for DMA (get_resv_regions). Default empty.
    fn reserved_ranges(&self, bdf: Bdf) -> Result<Vec<ReservedRange>, IoError>;
    /// A unit that is sent every mapping, and forgets a domain with its last
    /// requester (virtio-iommu). Default false: it walks the page table.
    fn holds_mappings(&self) -> bool;
    fn map_range(&self, domain_id: u16, iova: u64, phys: u64, len: u64, perms: IommuPerms)
        -> Result<(), IoError>;                       // default Ok
    fn map_range_again(/* the same */) -> Result<(), IoError>; // no error if it is there already
    fn unmap_range(&self, domain_id: u16, iova: u64, len: u64) -> Result<(), IoError>; // default Ok
}
pub struct DirectMapping { pub start: u64, pub end: u64, pub perms: IommuPerms } // [start, end)
pub struct ReservedRange { pub start: u64, pub last: u64, pub msi: bool }        // [start, last]
/// The ITS doorbell page, which arm-smmu-v3 and virtio-iommu put in
/// direct_mappings (Linux IOMMU_RESV_SW_MSI). None without an ITS and on x86_64.
pub fn msi_page() -> Option<DirectMapping>;       // perms WRITE | MMIO
pub enum IoError { /* … */ Timeout }              // invalidation did not complete
pub const PER_DOMAIN_CMDLINE_KEY: &str = "iommu.passthrough";
// Default true (translated, #4014). Last recognised token wins:
// iommu=pt | iommu=off | iommu.passthrough=1|y|Y|yes|on|true -> identity;
// iommu.passthrough=0|n|N|no|off|false -> translated.
pub fn per_domain_requested_in(cmdline: &str) -> bool;
pub enum PerDomainOptIn { Unknown, NotRequested /* passthrough opted in */,
                          Enabled, NoBackend, DmaAlreadyHandedOut,
                          AlreadyPerDomain, BlockingFailed(IoError),
                          Failed(amd_vi::EnableError),
                          VtdFailed(vtd::dma::EnableError) } // VT-d failure on x86_64
pub fn per_domain_opt_in() -> PerDomainOptIn;
pub fn enable_per_domain(hw: &'static dyn IommuHw) -> Result<(), IoError>; // → IommuMode::PerDomain
pub fn default_domain(bdf: Bdf) -> Result<Arc<IommuDomain>, IoError>;     // iommu_get_dma_domain
pub fn release_default_domain(bdf: Bdf) -> Result<(), IoError>;
pub enum DmaBlock { Untranslated, Blocked }
pub fn block_device_dma(bdf: Bdf) -> Result<DmaBlock, IoError>;  // pci_dev_reset_iommu_prepare
pub fn restore_device_dma(bdf: Bdf) -> Result<(), IoError>;       // pci_dev_reset_iommu_done
pub fn device_dma_blocked(bdf: Bdf) -> bool;
pub fn walk(format: PageTableFormat, root: u64, iova: u64) -> Option<u64>; // software walk
impl IommuDomain {
    pub fn attach(&self, bdf: Bdf) -> Result<(), IoError>;  // exclusive: DomainMismatch if attached elsewhere
    pub fn detach(&self, bdf: Bdf) -> Result<(), IoError>;
    pub fn map(&self, iova: u64, phys: u64, len: u64, perms: IommuPerms) -> Result<u64, IoError>;
    pub fn map_below(&self, phys: u64, len: u64, perms: IommuPerms, dma_mask: u64, pci: bool)
        -> Result<u64, IoError>;                              // iommu_dma_alloc_iova (PCI: 32-bit first)
    pub fn unmap(&self, iova: u64, len: u64) -> Result<(), IoError>;
    pub fn translate(&self, iova: u64) -> Option<(u64, IommuPerms)>;
    pub fn page_table_root(&self) -> Option<(PageTableFormat, u64)>;
    pub fn quarantined_pages(&self) -> u64;
}
pub struct IovaAllocator;  // new / reserve / try_reserve / alloc(pages, limit_pfn, size_aligned) /
                           // alloc_fixed / free / quarantine
impl DmaDevice { pub fn with_iommu_domain(self, d: Arc<IommuDomain>) -> Self;
                 pub fn iommu_domain(&self) -> Option<&Arc<IommuDomain>>; }
impl DmaBuffer { pub fn iommu_domain_id(&self) -> Option<u16>; }
```

The IOVA allocator stores disjoint ranges in an arena-backed B-tree keyed by
first PFN. A top-down stream of GPU page mappings can insert below its last
key without moving all higher ranges under the domain paging lock. The tree
holds pending, live, tearing-down, quarantined and reserved ranges. Only live
ranges are replayed when a requester attaches.

IOVA allocation uses separate cached downward-search positions for 32-bit and
wider windows (Linux `cached32_node` / `cached_node`). A missed fit below the
cursor retries the complete mask-bounded window, including upper alignment
gaps. Failed searches are cached by limit, size and alignment until a completed
free within that window; a quarantined range never advances reuse. Thus
page-by-page GPU mappings do not repeatedly scan the occupied prefix,
including an exhausted PCI 32-bit
window. A completed free moves the appropriate cursor up and invalidates failed
searches; reservation and invalidation ordering are unchanged.

In `PerDomain`, `alloc_coherent_for(dev, ..)` with a domain allocates frames
anywhere, maps them read/write at a size-aligned top-down IOVA `<= dma_mask`
(32-bit tried first: Linux PCI SAC behaviour) and `DmaBuffer::dma_addr()`
returns the IOVA; `phys_addr()` stays physical. A device without a domain is
`NotMapped`, as are device-less `map_phys` / `unmap_iova`.
`narf_bus::dma::configure` attaches a PCI function (segment 0) to its default
domain; functions in one registered IOMMU group (ACS-alias group,
`register_group_member`) share that domain, because separate tables
would advertise an isolation boundary the topology does not provide
(#4016). An unregistered requester is a singleton group. Platform
masters attach by stream ID via `configure_platform`. Domain IDs
start at 1 and are never recycled. Each domain reserves
the x86 interrupt window `0xfee0_0000..=0xfeef_ffff` (and, for AMD v1, the
HyperTransport window `0xfd_0000_0000..=0xff_ffff_ffff`). Intermediate
tables live until the domain is destroyed; a domain dropped with devices
still attached leaks its tables. `iommu_model::ModelIommu` is a recording
software backend for tests only (`set_fail_flush` / `set_fail_detach`
inject invalidation timeouts).

**Device DMA quiescence.** `block_device_dma` is the driver-neutral way to
stop a device's DMA before releasing memory it may still reach (Linux
blocking domain: `pci_dev_reset_iommu_prepare`, and the blocked release
domain on removal). Outside `PerDomain` it is `Untranslated` and touches no
hardware: DMA addresses are physical and the caller's device-side evidence
is the only proof. In `PerDomain` it detaches the device from its default
domain, which per the `IommuHw::detach` contract returns only after the
blocking DTE/context entry and the device-entry + domain IOTLB invalidation
completed; the default domain stays recorded, so buffers still mapped there
unmap with the usual strict invalidate → wait → free ordering. A device with
a default domain but no attachment is reported `Blocked` (idempotent; a
never-attached AMD-Vi requester passes through, so "no default domain" is
`NotMapped`, never blocked). A detach error (`Timeout`) means the device may
still translate. `restore_device_dma` re-attaches the retained default
domain (`pci_dev_reset_iommu_done`) and must only be called by the holder of
the device's own stop/reset proof. Users: brcmfmac PCIe
(`drivers/wireless/specification/brcmfmac.md` "IOMMU-backed quiescence").

**AMD-Vi silicon backend** (module `amd_vi`, Linux
`drivers/iommu/amd/{init.c,iommu.c,amd_iommu_types.h}`):

```rust
pub mod amd_vi {
    pub mod ivrs {                       // init_iommu_from_acpi / init_memory_definitions
        pub fn parse(table: &[u8]) -> Result<IvrsInfo, IvrsError>;
        pub struct IvrsInfo { iv_info, ivhd_type, units: Vec<IvhdUnit>, unity: Vec<UnityRange> }
        pub struct IvhdUnit { ivhd_type, flags, devid, cap_ptr, mmio_phys, pci_seg, info,
                              efr_attr, efr_reg, devices: Vec<DevRange>,
                              aliases: Vec<AliasRange>, specials: Vec<SpecialDevice>,
                              acpi_hids: Vec<AcpiHidDevice> }
    }
    pub trait AmdViRegs: Send + Sync { fn read64; fn write64; fn read32; fn write32; }
    pub struct MmioRegs;                 // ioremap(Device) of the 16 KiB register block
    pub fn bring_up(info: &IvrsInfo, map: &dyn Fn(&IvhdUnit) -> Option<Box<dyn AmdViRegs>>)
        -> Result<AmdVi, BringUpError>;
    pub fn bring_up_ir(info, map, ir_x2apic: Option<bool>) -> Result<AmdVi, BringUpError>;
    pub enum IrMode { Off, Legacy, Ga { xt: bool } }
    pub struct AmdVi;                    // impl IommuHw; poll_events / event_count /
                                         // recent_events / read_dte / unit_rings / alias_of
                                         // x86_64: ir_mode / special_devid / irq_alloc /
                                         // irq_write / irq_free / irq_table_phys /
                                         // read_irte / resume_units / disable_units /
                                         // set_event_interrupt / handle_event_interrupt /
                                         // event_interrupt; attach_identity
    pub struct EventIrq { route: EventIrqRoute, vector: u8, dest: u32 }  // x86_64
    pub enum EventIrqRoute { Msi, IntCapXt }
    pub const EVENT_IRQ_NAME: &str;      // "AMD-Vi"
    pub const fn intcapxt(vector: u8, dest: u32) -> u64;  // union intcapxt
    pub fn boot_enable() -> Result<&'static AmdVi, EnableError>; // used by iommu::init
    pub fn boot_enable_ir(ir_x2apic: Option<bool>) -> Result<&'static AmdVi, EnableError>;
    pub fn active() -> Option<&'static AmdVi>;
    pub fn poll_events() -> usize;
    // Linux-exact encoders: cmd_completion_wait, cmd_inv_dte, cmd_inv_iommu_pages,
    // cmd_inv_all, cmd_inv_irt, build_inv_address, dte_initial / dte_passthrough /
    // dte_blocked / dte_translated.
}
```

**Interrupt remapping** (module `irq_remap`, x86_64; Linux
`drivers/iommu/irq_remapping.c`, `intel/irq_remapping.c`, `amd/iommu.c`):

```rust
pub mod pci_cfg {                             // x86_64: configuration mechanism #1
    pub trait ConfigRead { fn read8(&self, bus: u8, devfn: u8, off: u8) -> u8; }
    pub trait ConfigSpace: ConfigRead + Sync { read16, read32, write16, write32 }
    pub struct PortConfig;                    // ports 0xCF8 / 0xCFC, serialized
}
pub mod irq_remap {
    pub fn enable(amd: bool) -> Outcome;      // from iommu::init, before any driver probes
    pub fn outcome() -> Outcome;
    pub fn disabled_in(cmdline: &str) -> bool; // `intremap=off` / `nointremap`
    pub const VTD_FAULT_IRQ_NAME: &str;       // "dmar"
    pub fn note_provoked_faults(n: u64);      // kernel tests
    pub fn provoked_faults() -> u64;
    pub enum Outcome { Unknown, DisabledByCmdline, NotAdvertised,
                       Vtd { units, x2apic }, AmdVi { units, x2apic },
                       VtdFailed(vtd::VtdError), AmdViFailed(amd::AmdIrError) }
    pub mod vtd {                             // VT-d 4.1 §5, §6.5.2, §9.10
        pub struct VtdIr;                     // impl narf_interrupts remap::IrChip
        impl VtdIr {
            pub fn set_fault_interrupt(&self, vector: u8, dest: u32) -> bool;
            pub fn handle_fault_interrupt(&self) -> u64;  // dmar_fault
            pub fn fault_count(&self) -> u64;             // without reading the units
            pub fn fault_event_regs(&self, unit: u32) -> Option<[u32; 4]>;
        }
        pub fn enable(x2apic: bool) -> Result<VtdIr, VtdError>;
        pub trait VtdRegs; pub struct MmioRegs; pub struct UnitDesc;
        pub fn resolve_scopes(..) -> ScopeMap; pub fn resolve_path(..);
        // encoders: irte, msi_message, ioapic_rte, qi_iec, qi_iec_global, qi_wait
    }
    pub mod amd {
        pub struct AmdIr;                     // impl IrChip over amd_vi::AmdVi
        pub fn enable(x2apic: bool) -> Result<AmdIr, AmdIrError>;
        // encoders: irte_legacy, irte_ga, msi_message, ioapic_rte
    }
}
```

- **Policy** (Linux parity): `iommu::init` calls `irq_remap::enable`
  whatever the DMA mode; remapping comes up whenever the firmware
  advertises it (DMAR `INTR_REMAP`; any AMD-Vi IVRS) unless the command
  line has `intremap=off` or `nointremap`. The chip is registered with
  `narf_interrupts::x86_64::remap`, which from then on composes every
  device MSI / MSI-X, HPET FSB message and IOAPIC redirection entry (see
  `interrupts/` §3), and converts the IOAPIC entries already routed.
  Refusals keep interrupts in compatibility format, as Linux does: a unit
  without IR or QI (VT-d), an MADT IOAPIC in no DRHD scope / no IVRS
  special entry.
- **VT-d.** Per DRHD a 64K-entry table (1 MiB), a one-page invalidation
  queue with a status page, and `intel_enable_irq_remapping`'s order:
  firmware-left `IRE` off, QI on, `IRTA` (`EIME` when the CPUs use x2APIC,
  every unit has `ECAP.EIM` and the DMAR has no x2APIC opt-out), `SIRTP`,
  global IEC flush, `IRE`, `CFI` cleared (compatibility-format interrupts
  blocked). `TE` is never touched. Entries are stored with one CMPXCHG16B
  and followed by a selective IEC flush + invalidation wait. Sources map to
  units through the DMAR device scopes (paths resolved through bridges by
  port-0xCF8 config reads, segment 0): IOAPIC and HPET scopes, endpoint and
  bridge scopes of device-specific units, else the segment's
  INCLUDE_PCI_ALL unit. Source validation: exact requester ID for IOAPICs,
  HPETs, PCIe functions and bus-0 functions; the function's bus for a
  conventional PCI function. Recorded faults raise the fault-event
  interrupt (`dmar_set_interrupt`): a vector of its own on the boot CPU,
  named `dmar`, whose handler logs and clears the fault records
  (`dmar_fault`). Fault events are not remapped, so the message is in
  compatibility format with bits 31:8 of an x2APIC destination in
  `FEUADDR`. `IrChip::faults` also reads the records.
- **AMD-Vi.** `boot_enable_ir` brings the units up (also in identity
  mode, with every DTE passing DMA through) with `IV` set in every DTE, so
  a requester without a table has its interrupts blocked. One 512-entry
  table per alias requester ID, hooked into the DTEs of the requester and
  its alias (`IntCtl = remapped`, `IntTabLen = 9`) on first use and never
  freed; DTE rewrites by attach/detach keep those bits. 128-bit entries
  with `GAEn` + `XTEn` (32-bit destinations) when every unit has
  `FEATURE_GA` and `FEATURE_X2APIC` and the CPUs use x2APIC, else 32-bit
  legacy entries (`GAEn` cleared). Each write is followed by
  `INVALIDATE_INTERRUPT_TABLE` for the requester and its alias and a
  completion wait. The MSI data is the entry index. IOAPIC pin `n`'s entry
  sits at index `n` (Linux `irq_remapping_alloc`), in the table of the
  IOAPIC's IVRS special-device requester, and the redirection entry's
  vector field carries `n`, so pins sharing a vector have entries of their
  own. A level-triggered line is EOIed at the IOAPIC
  (`narf_acpi::ioapic::eoi_vector`, Linux `ioapic_ir_ack_level`); other
  sources sharing that table allocate from index 32 up. IOAPICs and HPETs
  are found by IVHD special-device entries.
- **Resume.** `IrChip::resume` re-runs each vendor's enable sequence over
  the same tables (S3 hook and hibernation restore, before IOAPICs and
  devices are restored), VT-d's fault-event message included; AMD-Vi
  `resume_units` re-enables every unit.
- **Disable.** `IrChip::disable` (Linux `irq_remapping_disable`, which the
  restoring kernel's `lapic_suspend` runs after masking the IOAPICs, before
  it jumps into a hibernation image): VT-d masks fault events and clears
  `IRE`; AMD-Vi `disable_units` turns each unit off (`disable_iommus`).

- **Translated by default, fail-closed entry.** `init` selects
  per-domain translation unless the kernel command line opts into
  passthrough (`iommu=pt` / `iommu=off` / `iommu.passthrough=1`;
  `iommu.passthrough=0` is Linux's switch for DMA-translated
  default domains). Under the default policy every failure to
  bring a backend up — no tables, no units, dead MMIO, no
  backend, bring-up failure, a physical DMA address already
  handed out (`DmaAlreadyHandedOut`) — enters `Blocked`, never
  `Identity`: bus mastering, DMA configuration, coherent
  allocation and mapping refuse, and the boot log names the
  `iommu=pt` escape (bring-up, a root disk behind no working
  IOMMU). The one exit besides rebooting is a probed backend
  (virtio-iommu) claiming the single backend bring-up window and
  flipping to `PerDomain` (the claim exempts only that endpoint;
  its queue buffers keep physical DMA addresses after the flip).
  DMA entry before `init` runs is likewise refused under the
  default policy. Entering `Blocked` also attempts hardware
  blocking behind the software gate — AMD-Vi blocking DTEs, VT-d
  absent-context roots with translation on (directly programmed
  when no interrupt remapper came up), SMMUv3 abort stream tables
  on every described unit — and logs the result; a unit that
  cannot be programmed stays software-gated. Interrupt remapping
  is separate: on AMD-Vi it enables the units in identity mode
  too (every DTE pass-through), and the per-domain backend
  reuses it. VT-d DMA uses the live
  interrupt remapper's command registers and invalidation queue.
  `frame/` initializes IOMMU hardware before the driver initcalls.
  Under the passthrough opt-in it logs inherited AMD-Vi control and device-table-base
  registers for each IVRS unit before interrupt remapping touches them,
  without writes or firmware-table dereferences.
  Each diagnostic window uses the backend's checked Device mapping; it must
  not derive MMIO pointers from the RAM direct-map offset. An unavailable
  diagnostic mapping is logged and skipped without preventing normal boot.
  The software `Identity` mode alone does not prove firmware translation was
  disabled or programmed as passthrough.
- **VT-d DMA.** The legacy backend requires a complete DMAR topology
  for PCI segment 0 and DRHDs that support four-level second-stage tables
  and hardware passthrough. The explicit PCI scopes take precedence over
  the include-all unit. Requesters begin with passthrough contexts so
  drivers that still allocate physical DMA addresses can boot. Attach
  blocks and drains that requester before publishing the driver's
  second-stage table with any required firmware RMRRs. Detach leaves
  the requester blocked. The IOVA allocator uses the smallest guest
  address width reported by the units. Non-snooping table walkers see
  cache-cleaned writes. Context changes, detach and DMA unmap wait for
  queued invalidations with DMA drains where the hardware exposes them.
  A failed invalidation quarantines the IOVA and any backing memory the
  requester may still reach. Remapper resume reloads the DMA root tables
  before restoring drivers.
- **IVRS.** Linux `get_highest_supported_ivhd_type`: only IVHD blocks of
  the highest supported type are used. Device entries 01h/02h/03h/04h/
  42h/43h/46h/47h/48h(IOAPIC, HPET)/F0h give the requester-ID → unit
  lookup, aliases and the IVHD DTE setting flags (first range wins). IVMD
  20h/21h/22h with the unity or exclusion flag become direct mappings
  (exclusion = read/write unity, as Linux). Units outside PCI segment 0
  are ignored (`narf_bus::dma::configure` only attaches segment 0).
- **Device table.** One 2 MiB (65 536 × 32 B) order-9 block shared by the
  segment's units; base register = `phys | 0x1ff`. Every DTE starts as
  Linux's identity entry (`set_dte_passthrough`: `V|TV|IR|IW`, `Mode 0`,
  domain 0) plus IVHD flag bits (erratum 63: SysMgt = 01b ⇒ `IW`), so an
  unattached device DMAs untranslated. Attach writes the v1 entry
  (`TV`, `Mode = levels`, root[51:12], `IR|IW`, domain ID) for the device
  and its alias (`clone_aliases`); requesters sharing an alias must share
  a domain. Detach follows the trait contract and **blocks**
  (`V|TV`, `Mode 0`, no `IR`/`IW`) once the last user of a requester ID
  leaves. DTE updates go upper half → blocking low quadword → domain ID →
  new low quadword (Linux uses one `cmpxchg16b`). A requester no IVHD
  covers is refused (`NotMapped`).
- **Commands.** 512-entry ring, `COMPLETION_WAIT` storing a monotonic
  sequence number to a per-unit semaphore page, polled for 100 ms
  (Linux `LOOP_TIMEOUT`); failure is `IoError::Timeout`, which makes
  `IommuDomain` quarantine the IOVA and leak the frames. Attach =
  `INVALIDATE_DEVTAB_ENTRY`(+alias) + wait; detach = those +
  `INVALIDATE_IOMMU_PAGES` (domain, all, `PDE`) + wait; unmap =
  `INVALIDATE_IOMMU_PAGES` with Linux's `build_inv_address` size encoding +
  wait on every segment-0 unit. An attach whose wait fails leaves the
  device blocked. ATS is never enabled, so `INVALIDATE_IOTLB_PAGES` is
  never sent.
- **Enable sequence** per unit (`early_enable_iommu`): `iommu_disable`
  (CmdBufEn, EvtIntEn, EvtLogEn, GALogEn, GAIntEn, PPRLogEn, PPRIntEn,
  IommuEn, IRTCacheDis cleared) → `iommu_init_flags` (HtTunEn / PassPW /
  ResPassPW / Isoc from the IVHD flags, Coherent, InvTimeout = 1 s) →
  device-table base → command buffer + head/tail reset + CmdBufEn →
  IommuEn → `INVALIDATE_IOMMU_ALL` (EFR.IA) or per-DTE + per-domain
  invalidation → event log (512 entries) + EvtLogEn. A failure disables
  the units again before the tables are freed.
- **Event log** is drained after every command wait, by
  `amd_vi::poll_events`, and by the event-log interrupt: per-type counters
  (IO_PAGE_FAULT = type 2), the last 16 decoded events, the first 16
  written to the console (`iommu_print_event`), Linux's erratum-732
  zero-entry retry and overflow restart
  (`amd_iommu_restart_event_logging`).
- **Event-log interrupt** (x86_64; Linux `iommu_init_irq`): once a backend
  is active, a vector of its own on the boot CPU, named `AMD-Vi`, and
  `EVT_INT_EN`. Each unit signals it through its own PCI function's MSI
  (`iommu_setup_msi`, programmed through `pci_cfg::PortConfig`), in
  compatibility format because the IOMMU's own interrupts are not
  remapped. A destination above 255 takes the XT register
  (`MMIO_INTCAPXT_EVT`, `CONTROL_INTCAPXT_EN`) in x2APIC-mode remapping and
  is refused otherwise; Linux uses `intcapxt` for every unit in that mode,
  NARF only when the destination needs it (QEMU's amd-iommu has no XT
  registers). The handler acknowledges `EVT_INT`, drains and re-checks
  the status (`amd_iommu_handle_irq`, erratum ERBT1312). `resume_units`
  programs it again.
- **Not enabled:** 2K-IRTE mode, guest (vAPIC) interrupt posting, ATS,
  PPR/EPH, guest translation, SNP. Without interrupt
  remapping (`intremap=off`) DTE `IV`/`IntCtl` stay 0 and interrupts pass
  through untranslated.
  Linux's AMD-Vi errata code targets family 15h (746, ATS write check) or
  SNP systems; nothing applies to family 17h (Renoir) / 19h (Phoenix)
  beyond erratum 63 / 732 handling above.
- **Validation status.** The AMD-Vi, VT-d (context tables +
  queued invalidation) and SMMUv3 (stage-2 STE + CMDQ `CMD_SYNC`;
  stage-1 STE/CD encodings fixture-verified only) backends all
  exist and `frame/` calls `iommu::init` before the initcalls.
  Kernel-test smokes cover the register models and encodings;
  that is not silicon validation, and no claim of AMD-Vi/VT-d/
  SMMUv3 hardware execution is made here. QEMU's emulated AMD
  IOMMU (`-machine q35 -device amd-iommu,…`, device before the
  PCI endpoints so QEMU publishes the IVRS) is the native
  validation route.

`DmaPool` is deliberately per queue, rather than a global allocator cache:
that maintains NUMA/device affinity and prevents unrelated RX/TX completion
cores from contending on a shared recycler. The hot path treats an empty pool
as bounded backpressure; only queue setup or a refill/recovery worker may call
the allocating APIs.

## 4. Invariants & safety properties

- A `DmaBuffer<T>` is pinned in physical memory for its lifetime.
- **CPU domains and IOMMU domains are different namespaces.**
  The `DomainId` label on a `DmaBuffer` is CPU memory
  ownership/access; it does not select a requester or an IOMMU
  domain, and no check equates the two (they are not the same
  numbering). What is enforced: in per-domain mode an unscoped
  allocation refuses, a device without a domain is `NotMapped`,
  `IommuContext::map` refuses a buffer whose CPU label differs
  from the context's (`DomainMismatch`, a return value — not a
  panic), and a mapped view is valid only in its owning
  requester/group domain.
- Per-domain unmap is strict: PTEs cleared → `IommuHw::flush_iotlb`
  (invalidate + completion wait) → IOVA freed → frames freed. A failed
  flush quarantines the IOVA and leaks the frames (`DmaBuffer` drop);
  neither is reused while a stale translation may exist.
- `IommuDomain::attach` keeps the `reserved_ranges` of the requester out
  of the domain's DMA addresses. It refuses a requester whose unit does
  not say what they are, and one that would join a domain with a mapping
  in them.
- A unit that `holds_mappings` gets all live mappings of a domain with
  its first requester (Linux `viommu_replay_mappings`), sent with the
  domain locked, so that none of them is unmapped meanwhile. A mapping
  made while the domain has no requester is only recorded, and an unmap
  then has nothing to invalidate.
- Dropping a `DmaBuffer` tears down the IOMMU mapping before freeing
  physical storage. **IOTLB invalidation must complete before
  `PhysFrame` is returned to `memory/`.** Completion mechanism:
  VT-d uses `IOTLB_INVALIDATE` + poll `IOTLB_CTRL.IVT` bit;
  SMMUv3 uses a `CMD_TLBI_*` + `CMD_SYNC` polling
  `GERROR.SYNC_ERR`. Without explicit completion polling, a stale
  IOTLB entry could let a freed frame still be DMA-targeted.
- **Cross-domain DMA-buffer access goes through `Cap::invoke`**
  (see `capabilities/` §3): a revoked/stale cap resolves to
  nothing. There is no P2P binding and no `Cap<BusDevice, Dma>`
  revocation path; quiescence before freeing device-reachable
  memory is the driver's, with `block_device_dma` as the
  IOMMU-side stop where per-domain mode is active. Prior
  authorisation (holding the `Cap`) is not current validity.
- **`DmaBuffer` follows the `abi/` cancellation protocol.** A DMA
  buffer submitted as the target of an in-flight operation is
  conceptually borrowed by the device until the submission's
  terminal completion drains. The buffer is freed only on
  `Ok | Cancelled | Error`. Dropping the Future *requests*
  cancellation via `OpCode::Cancel(tag)`; the kernel then either
  (a) aborts the DMA (device-specific — NVMe Abort, virtio
  descriptor reclaim), or (b) waits for hardware completion, then
  returns `Cancelled` with any durable effect reported in `result`.
  Freeing a `DmaBuffer` whose device has not yielded a terminal
  completion is a UAF — the spec forbids it and debug builds
  assert. See `abi/` §3.1.
- A `DmaPool` receives a buffer only after that buffer's device ownership has
  ended at a validated RX/TX terminal completion. A driver never recycles a
  buffer still described by a live hardware descriptor.
- Queue setup calls `prepare` before enabling IRQ/NAPI-like poll work. The
  packet and completion path uses only `try_acquire` / `release` (or their
  batch forms): they do not allocate, resize metadata, or fall back to the
  buddy/slab allocator. A full or unprepared recycler drops its returned
  buffer only after releasing its queue-local lock; an empty recycler reports
  backpressure.

## 5. Architecture notes

### x86_64
- IOMMU: Intel VT-d or AMD-Vi; context/device-table entries are
  per requester, pointing at the requester's group default domain.
- P2P DMA: requires ACS on the PCIe root port(s) between peers, or
  explicit ATS/PRI.

### aarch64
- IOMMU: Arm SMMUv3 via the streaming model; StreamID per device.
- **StreamID discovery is via ACPI IORT** (on SystemReady boards) or
  devicetree `iommus` property; `bus/` exposes a StreamID lookup by
  BDF. NARF does not synthesize StreamIDs — they are device-tree
  facts.
  An IORT ID mapping names its SMMU by the offset of the node, covers one ID
  more than its count field says, and a range that ends where another begins is
  one shorter (`iort_id_map`).
- **An attached stream reaches, 1:1, the page of the ITS doorbell** (as
  registers, write only), since the SMMU translates interrupt messages too,
  **and the memory that an IORT RMR node reserves for it**. A stream that is
  not attached is blocked, reserved memory or not.
- DMA coherency: `narf_bus::dma::configure` reads `dma-coherent` /
  `dma-noncoherent` (host bridge node for PCI); non-coherent devices use
  `alloc_coherent_for` and a reserved Normal-NC pool (§3). Non-coherent
  paths require cache maintenance around buffer use. **Ownership of
  these `DC CIVAC` operations belongs to `DmaBuffer<T>` lifecycle
  methods** (one before device handoff, one after device completion).
  Drivers do not invoke cache maintenance directly.

## 6. Dependencies

- **Consumes:** `memory/`, `capabilities/`, `arch/`.
- **Provides to:** every device driver; `ipc/` for cross-domain shared
  buffers (in the P2P-on-same-host sense, not PCIe P2P).

## 7. Stage assignment

Stage 3 (historical). The subsystem has since grown the
per-domain backends above; stage numbers in older text are
provenance, not status.

## 8. Capability surface

```rust
pub struct DmaBuffer;        // CapKind::DmaBuffer
pub struct IommuContext;     // CPU-label-scoped map/unmap accounting;
                             // NOT a per-driver IOMMU domain handle and
                             // not capability-minted at BIND time
```

The driver framework mints `Cap<DmaBuffer, _>` at allocation
time, with the cap's badge encoding:

- The bound `BusDevice` (which device owns this DMA target).
- The mapped `DomainId` (CPU-side domain that may access the
  buffer).
- The IOVA range (which sub-range of the device's IOVA space).

Revocation (driver unload, fault-rate escalation, manual
revoke) bumps the cap's epoch; subsequent `read`/`write` to the
buffer fail with `Err(Revoked)`. The IOMMU teardown then
follows the §4 invariants — IOTLB invalidate before frame
return.

### 8.1 Allocation API (design — not the implemented surface)

The signatures below never landed: the implemented allocators
are §3's (`alloc_coherent(len, domain)`,
`DmaDevice::alloc_coherent(len, domain)`, …), take no quota cap,
and charge nothing. Kept only as the record of the quota design.

```rust
pub fn alloc_coherent(
    n:   usize,
    dev: &Cap<BusDevice, Dma>,
    quota: &Cap<Quota, Spend>,
) -> Result<Cap<DmaBuffer, Read | Write>, IoError>;

pub fn alloc_streaming(
    n:    usize,
    dev:  &Cap<BusDevice, Dma>,
    dir:  Direction,                // ToDevice | FromDevice | Bidirectional
    quota: &Cap<Quota, Spend>,
) -> Result<Cap<DmaBuffer, /* dir-tagged rights */>, IoError>;
```

`alloc_coherent` is for ring/control structures — coherent
across the CPU/device boundary, no cache maintenance needed.
`alloc_streaming` is for transient payload buffers — needs
explicit pre/post-DMA cache maintenance on aarch64
non-coherent paths (handled by `DmaBuffer` lifecycle, drivers
never call cache ops directly per §5 aarch64).

(Design only: both would charge the calling driver's
`Cap<Quota, Spend>` against `max_dma_bytes` / `max_dma_buffers`.
No such charging exists today.)

## 9. Resolved decisions

### 9.1 ATS mandate (resolved)

**Decision (was open):** ATS is **not mandated**. Drivers and
NARF run on platforms with or without ATS. The IOMMU is not
mandated either (see §2: translated by default, fail-closed
`Blocked` entry, passthrough opt-in); ATS is an optional optimization
and is not enabled by any backend today.

A driver that wants to use ATS does so via an opt-in cap
operation:

```rust
fn enable_ats(dev: &Cap<BusDevice, _>) -> Result<Cap<AtsContext, _>, IoError>;
```

ATS-enabled drivers see lower DMA latency on platforms that
support it; the same driver code falls back to non-ATS DMA
otherwise. The op queries the device's PCIe ATS capability
and the IOMMU's ATS support; missing either → `Err(NotSupported)`.

This avoids the platform-availability problem of mandating ATS
(many embedded aarch64 platforms don't have it) while still
letting hot-path drivers (NVMe, RDMA NICs) opt in for the
performance win where available.

### 9.2 Non-coherent cache flush ownership (resolved)

**Decision (was open):** **`DmaBuffer<T>` lifecycle methods
own all cache maintenance**, transparently to drivers. The
driver writes payload, calls `buf.before_device_use()` (or
`alloc_streaming`'s implicit handoff), the device DMAs, and on
completion the driver calls `buf.after_device_use()` (or the
implicit reclamation path).

Cost attribution: the cache-flush op runs in the **driver's
domain context**, not in `io/`. So the driver's `Cap<Quota,
Spend>` could in principle account it; in v1.0 we don't —
cache ops are too cheap to bother metering. Revisit if a
pathological non-coherent platform shows otherwise.

x86_64 is fully coherent for DMA; these methods are no-ops.
aarch64 with `dma-coherent` in DT is also no-op. Only legacy
or constrained aarch64 platforms (some embedded SoCs) pay the
cost.

### 9.3 NUMA locality (resolved)

**Decision (was open):** DMA buffers are NUMA-locality-aware
via the `BusDevice`'s `numa: Option<NumaNodeId>` field.
`alloc_coherent` and `alloc_streaming` allocate from the
device's home node when possible; if the home node is
exhausted, fall back round-robin to other nodes (with a
`tracing/` event noting the fallback for observability).

The fallback is per-allocation, not per-driver. A device
pinned to NUMA node 1 with node 1 exhausted gets node 0
buffers transparently; performance suffers but correctness
holds.

The `bus/` layer is responsible for populating
`BusDevice::numa` from ACPI SRAT (x86_64) or DT
`numa-node-id` (aarch64). Devices without NUMA metadata
default to "any node" allocation.

## 10. Per-requester / per-group IOMMU domain

There is no per-driver IOMMU domain and no
`Cap<IommuContext, Read>` minted at BIND time. The implemented
unit is the **requester**, grouped where the hardware cannot
distinguish functions:

- A PCI function (segment 0) attaches, via
  `narf_bus::dma::configure`, to the default DMA domain of its
  IOMMU group (ACS-alias group; an unregistered requester is a
  singleton). Group members share one page table — separate
  tables would advertise isolation the topology does not
  provide (#4016). Two functions of one driver in different
  groups get different domains; two drivers whose devices share
  a group share a domain.
- A platform master attaches by stream ID
  (`configure_platform`, DT `iommus` / IORT ID mapping); SMMUv3
  stream IDs map into the same default-domain machinery.
- CPU `DomainId` labels are a separate namespace (§4) and play
  no part in selecting the IOMMU domain.

In per-domain mode this bounds a device's DMA to the buffers
mapped into its group domain. In identity mode (the passthrough
opt-in, §2) it bounds nothing. It is
therefore a DMA-side layer only where translation actually
came up, not a third independent layer on every boot.

## 11. Fault handling (design — not implemented)

No `IoFault` type, fault-handler registry, or escalation policy
exists; backends drain and log/count faults (§3). The design
record follows.

`IoFault` is the unified type across VT-d / AMD-Vi / SMMUv3:

```rust
pub struct IoFault {
    pub kind:     FaultKind,        // PageFault | InvalidContext | TimeOut | ...
    pub iova:     u64,              // faulting IOVA
    pub stream:   u32,              // bus device id (BDF or StreamID)
    pub access:   AccessType,       // Read | Write | Execute (where applicable)
}
```

(Design only.) Per-driver fault handlers would be installed via
a `register_fault_handler` that does not exist. The designed
default policy:

```rust
fn default_io_fault_handler(dev: &BusDevice, fault: IoFault) {
    record_to_tracing_ring(dev, &fault);
    bump_per_instance_fault_counter(dev);
    if rate_exceeds_threshold(dev) {
        request_driver_unload(dev, UnloadReason::IoFaultStorm);
    }
}
```

The threshold is per-driver-instance (manifest-configurable
defaults: 100 faults/second sustained for 10 seconds → unload).

## 12. ABI versioning

`io/` exports are tagged at `@v0` in the SDK. The wire
contracts:

- `DmaBuffer` cap badge layout (BusDevice id + DomainId + IOVA
  range) is part of the cap-ABI; changes follow `CAP_ABI_MAJOR`.
- `IoFault` struct layout is part of the SDK ABI; field
  additions are minor bumps; renumbering kinds is a major.
- Allocation APIs (`alloc_coherent`, `alloc_streaming`) are
  versioned per-symbol; an `alloc_coherent@v1` adding a
  `flags: AllocFlags` argument would ship alongside `@v0`.

No `IO_ABI_MAJOR` / `IO_ABI_MINOR` constants exist in the tree;
the versioning scheme above is design material.

## 13. Open questions

(none — all v0.1 questions resolved in §9)
