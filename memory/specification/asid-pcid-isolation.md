# asid-pcid-isolation — Tagged page-table isolation

> Status: **v0.2** (Stage 5 land). Supplements
> `memory/specification/spec.md` §5 with the runtime surface for
> per-domain page-table roots tagged with PCID (x86_64) / ASID
> (aarch64), the rollover allocator, and the cross-CPU TLB
> shootdown protocol.

This spec covers four primitives:

  * **Per-domain page-table root** — each NARF driver domain owns
    a private user-half PML4 (x86_64) or TTBR0 root (aarch64) so
    address-space changes don't leak across domains.
  * **ASID / PCID allocator** — stable domain mappings, plus lifetime-scoped
    process PCIDs on x86_64 and process ASIDs that roll over on aarch64. PCIDs
    are invalidated before reuse; exhaustion or an incomplete x86 CPU feature
    set safely falls back to tag-0 flushing.
  * **Selective TLB invalidation** — `INVPCID` on x86_64 + `TLBI
    ASIDE1IS` on aarch64 to invalidate the entries for one tag
    without flushing the whole TLB.
  * **Cross-CPU TLB shootdown** — IPI-based fan-out to peer CPUs
    when an invalidation must be observable system-wide. Becomes
    real once SMP bring-up is wired (`arch/x86_64/smp.rs`); on
    a single-CPU boot it's a no-op.

It locks the API shape so `memory/`, `frame/`, and `scheduler/`
can be coded against a stable surface.

## 1. Per-domain page-table root

### 1.1 Layout

x86_64:

| half        | source              | per-domain? |
|-------------|---------------------|-------------|
| Lower (0..0x0000_8000_0000_0000) | PML4[0..255]  | yes — private subtree per domain |
| Upper (0xFFFF_8000_0000_0000..)  | PML4[256..511] | no — shared kernel half (cloned by `clone_kernel_half`) |

aarch64:

| half  | register   | per-domain? |
|-------|------------|-------------|
| Lower | TTBR0_EL1  | yes — full root per domain |
| Upper | TTBR1_EL1  | no — single shared kernel root |

### 1.2 Construction

```rust
pub struct PerDomainRoot {
    pub domain:     DomainId,
    /// Phys of the user-half root (PML4 on x86_64, TTBR0 on aarch64).
    pub root_phys:  u64,
    /// Generation counter — bumps when the ASID/PCID is reassigned
    /// after a rollover.
    pub generation: u64,
}

pub fn allocate_root(domain: DomainId) -> Result<PerDomainRoot, AllocError>;
pub fn free_root(root: PerDomainRoot);
```

`allocate_root` allocates a fresh 4 KiB root frame, copies the
upper-half kernel mappings (a `clone_kernel_half(into)` helper
on the existing paging crate), and registers the root in a
per-domain table.

### 1.3 Switching

```rust
pub unsafe fn switch_to(root: &PerDomainRoot);
```

x86_64: writes `CR3 = (root.root_phys & PML4_MASK) | (pcid_for(root) as u64) | NOFLUSH`.
aarch64: `context::activate_domain` writes
`(root.root_phys & BADDR_MASK) | ((asid_for(root) as u64) << 48)`: `DSB ISH`, the write, `ISB`.
It never sets CnP (§2.4).

`pcid_for(root)` / `asid_for(root)` consult the allocator
(§2). Both paths are non-flushing — TLB entries from the
destination tag stay live.

## 2. ASID / PCID allocator

### 2.1 Tag space

| arch    | width | reserved   | usable                          |
|---------|-------|------------|---------------------------------|
| x86_64  | 12 bits | 0 (flushing fallback), 1..16 (domain roots) | 17..4095 for process roots |
| aarch64 | 8 / 16 bits (per `ID_AA64MMFR0_EL1.ASIDBits`) | 0 (the kernel's low root), 1..16 (domain roots) | 17..(2^N - 1) for process roots |

### 2.2 Allocation policy

Both architectures assign the 16 domain roots stable tags 1..=16, matching the
x86 domain-enforcer encoding and keeping domain tags disjoint from processes.

#### x86_64 processes

Each `AddressSpace::new_for_user` reserves one lifetime tag from 17 through
4095. Boot enables CR4.PCIDE on
the BSP and every AP independently of the domain backend, then enables process
PCIDs only if every online CPU also advertises INVPCID. This all-CPU gate makes
a nonzero process PCID uniformly installable and retireable; otherwise every
new address space receives tag 0 and uses the prior flushing path. A CPU that
rejoins after the gate closes invalidates every local PCID context before it
publishes itself online; a CPU lacking either feature fails before publication.

The tag remains bound to its root for the complete `AddressSpace` lifetime.
Last-owner teardown issues a synchronous tag-wide invalidation before clearing
the allocator bit (`INVPCID` plus targeted IPI rendezvous), so no concurrent
allocation can reissue a tag while
stale translations remain. Pool exhaustion returns tag 0. A tag-0 root switch
does not use NOFLUSH and therefore retires the previous tag-0 context.

`allocator_init` is one-shot in production: allocation invokes it lazily, and
aarch64 boot calls it before it starts the other CPUs. So a later explicit call
cannot reset live tag ownership. The kernel-test reset
hook clears only the domain-generation cache; it deliberately preserves process
ownership so test ordering cannot reissue a still-live process tag.

#### aarch64 processes

`memory/src/aarch64/context.rs` is Linux `arch/arm64/mm/context.c`. An address
space has a context id, an ASID and the generation it was given out in, and gets
one when it is first activated. Activating it again costs one compare-exchange of
the CPU's active id while the generation lasts. When a generation has no free
ASID left, the next begins:

  * the ids that CPUs run on are taken from their active slots and reserved. The
    address space of a reserved id keeps its ASID. A CPU that has not loaded
    another root since the rollover before keeps its reservation;
  * all other ASIDs are free. An address space with an old id gets its old ASID
    back if nobody has taken it, else another one;
  * every CPU owes a local `VMALLE1` and pays it before it next loads a process
    root, which it cannot do without taking the allocator's lock.

A dead address space gives nothing back. Its ASID is invalidated (`ASIDE1IS`)
before its frames are freed, because table walks may be cached as well.

An executor that ran another task's address space goes back to the root it found
(`context::save`, `context::restore`). If a rollover has given that root's ASID away
meanwhile, the root gets a free one of the new generation. So a root may be cached
under two ASIDs, and an ASID never names two roots in one generation.

ASID 0 belongs to the kernel's low root and to `reserved_pg_dir`, which have no leaves,
so nothing is cached under it. `TTBR0_EL1` is loaded in `context.rs` only, except at boot,
at a resume from hibernation and while a CPU turns CnP on (§2.4), which invalidate
everything themselves.

Every CPU has `TCR_EL1.AS` set and so compares all 16 bits of an ASID where it has
them. The boot CPU's width decides which ASIDs are given out (`context::init`), and a
CPU with fewer bits does not come online (`context::verify_cpu`, Linux
`verify_cpu_asid_bits`). Neither does one for which no ASID would be left if all CPUs
ran an address space each, so an address space always finds one. A CPU invalidates its
TLB before it turns the MMU on.

### 2.3 API

```rust
pub fn allocator_init();
pub fn pcid_for(domain: DomainId) -> u16;     // x86_64 (1..=16)
pub fn asid_for(domain: DomainId) -> u16;     // aarch64 (1..=16)
pub fn current_generation() -> u64;
pub fn invalidate_tag(domain: DomainId);      // arch-dispatched
pub fn rollover_now();                         // generation += 1, full flush

pub mod aarch64::context {
    pub fn init();                             // on the boot CPU
    pub fn verify_cpu(cpu: usize) -> Result<(), &'static str>; // on each other CPU
    pub unsafe fn save() -> SavedRoot;
    pub unsafe fn restore(saved: SavedRoot);
}

pub mod aarch64::cnp {
    pub fn start_cpu() -> Result<(), &'static str>; // on each CPU, before it is online
    pub fn settle(kdump: bool) -> bool;        // once, when they are; whether CnP is used
    pub fn catch_up();                         // on a CPU that `settle` may not have reached
}
```

### 2.4 Common translations (aarch64 CnP)

`TTBRn_EL1.CnP` (FEAT_TTCNP) lets CPUs that have it set, in practice the threads of one
core, share what they have cached of the tables there. All of them must then find the same
tables under the same ASID. `memory/src/aarch64/cnp.rs` decides on it as Linux v7.4 does:

  * It is used if every CPU that is started at boot has it (`ID_AA64MMFR2_EL1.CnP`). NVIDIA
    Carmel and HiSilicon HIP09 count as having none (`ARM64_WORKAROUND_DISABLE_CNP`).
  * It is not used in a kernel that is started after a crash (`linux,elfcorehdr` in
    `/chosen`, or `elfcorehdr=`), since CPUs of the kernel before may still run.
  * A CPU that comes later and has none does not come online if the others use it.

Which roots have the bit:

| root | CnP | why |
|---|---|---|
| kernel, `TTBR1_EL1` | yes | one root for all CPUs, whose leaves are global |
| address space | yes | an ASID names one root in a generation (§2.2) |
| ASID 0: the kernel's low root, `reserved_pg_dir`, the identity map | no | several roots have this ASID |
| domain | no | its fixed ASID can get another root while a CPU runs on the old one |

`TTBR1_EL1` gets the bit on each CPU once the decision is made (`__cpu_replace_ttbr1`). For
that the CPU runs a few instructions at their physical address, with an empty kernel half
and a flushed TLB, so that no private translation is left beside a common one. The boot
CPU calls every other one for it. A CPU that comes online at that moment looks for itself
afterwards, and one that has interrupts masked for too long to answer does it in the
interrupt that it then takes (`catch_up`). Until then it goes on without the bit, which the
architecture allows.

Before a CPU takes another context id as its active one, it loads `reserved_pg_dir`
(`check_and_switch_context`). Otherwise it would still have the old ASID loaded with CnP
when a rollover on another CPU gives that ASID away. An address space that is active and
loaded already is left as it is.

`VMALLE1` also drops common translations that another CPU has made, for the CPU that issues
it, so the flush after a rollover is the same with CnP. No other invalidation is local.

The bit is no part of a root's address: reads of a root mask it. A resume from hibernation
loads both registers as they were saved, the bit included.

## 3. Selective TLB invalidation

### 3.1 x86_64 (`INVPCID`)

Per SDM Vol 2 INVPCID instruction:

| type | meaning                                |
|------|----------------------------------------|
| 0    | Single linear address invalidation     |
| 1    | Single PCID invalidation               |
| 2    | All-context (incl. globals) invalidation|
| 3    | All-context (excl. globals) invalidation|

Wrapper module `arch::x86_64::pcid::invpcid`:

```rust
pub unsafe fn invpcid_addr(pcid: u16, addr: u64);
pub unsafe fn invpcid_single(pcid: u16);
pub unsafe fn invpcid_all_with_globals();
pub unsafe fn invpcid_all_without_globals();
```

### 3.2 aarch64 (`TLBI ASIDE1IS`)

Per Arm ARM "TLB maintenance operations":

| op            | scope                           |
|---------------|--------------------------------|
| `TLBI VMALLE1` | full TLB this CPU              |
| `TLBI VMALLE1IS` | full TLB, all CPUs           |
| `TLBI VAE1IS`  | single VA + one encoded ASID, all CPUs in IS shareability |
| `TLBI VAAE1IS` | single VA + every ASID, all CPUs in IS shareability |
| `TLBI ASIDE1IS`| all entries with this ASID, all CPUs |
| `TLBI VAE1`    | single VA, this CPU            |

Wrapper module `arch::aarch64::sysreg::tlbi`:

```rust
pub unsafe fn tlbi_all_inner_shareable();
pub unsafe fn tlbi_all_local();
pub unsafe fn tlbi_asid_inner_shareable(asid: u16);
pub unsafe fn tlbi_va_asid_inner_shareable(asid: u16, va: u64);
```

Each ends with `arch::aarch64::cpu_errata::tlbi_sync_inner_shareable`, as every
broadcast `TLBI` does: `DSB ISH; ISB`, and between them `TLBI VALE1IS, XZR; DSB ISH`
once a CPU is up on which a `DSB` alone does not wait for the accesses that still
use the old translation (`ARM64_WORKAROUND_REPEAT_TLBI_SYNC` of Linux v7.4, by
`MIDR_EL1`: `needs_repeated_tlbi`).

Address-space page-table mutation uses `VAAE1IS` (or last-level
`VAALE1IS`) because the modified root may not be active on the issuing CPU, and
because it can have entries under more than one ASID.
Teardown uses `ASIDE1IS`; a context switch invalidates only after a rollover. Every leaf of the low half has nG, so its translations are cached
under the ASID, and `ASIDE1IS` and `VAE1IS` reach all of them. Kernel leaves are
global and are invalidated with `VAAE1IS`, `VAALE1IS` or `VMALLE1IS`.

A task may issue a `TLBI` or cache maintenance on one CPU and its `DSB` on another.
`kernel_switch` therefore runs a `DSB ISH`, as Linux `__switch_to`.

## 4. Cross-CPU TLB shootdown

### 4.1 Protocol

Writer (the CPU performing the unmap):

  1. Compute the invalidation set (per-tag or per-VA).
  2. Issue the local arch-specific `INVPCID` / `TLBI`.
  3. For each peer CPU running with a stale view: send a
     **TLB-shootdown IPI** with `(tag, va_range)`.
  4. Spin until each peer ACKs.

Steps 2 to 4 are one section with interrupts masked. Step 3 covers every CPU
but the one that runs it, so that CPU must be the one that ran step 2. A task
that moved to another CPU in between would leave the CPU it arrives on
unflushed. Linux `flush_tlb_kernel_range` disables preemption over the same
section. `flush_tlb_mm_range` and `arch_tlbbatch_flush` do not: when another
CPU needs the flush, `flush_tlb_multi` picks the CPUs and flushes them, the
sending one included, with preemption off inside `on_each_cpu_mask`. The
wait in step 4 masks interrupts in any case and serves other CPUs' requests
meanwhile, and a peer runs step 2's flush masked, so the mask adds only the
local flush. There is no request for the remote half alone. A page-table helper
that already flushed the CPU it ran on still asks for the whole invalidation.
The same holds for the untagged kernel-range flushes (`invlpg_global*`,
`unmap_kernel_pages`, `free_empty_pt`, `flush_user_tlb_all_cpus`).

Neither half goes page by page over a long range. The limit is
`paging::TLB_SINGLE_PAGE_FLUSH_CEILING`, 33 pages on x86_64 (Linux
`tlb_single_page_flush_ceiling`) and 511 on aarch64 (Linux `MAX_DVM_OPS`).
A tagged range past it becomes a flush of the whole tag before either half
runs. An untagged kernel range past it drops everything, GLOBAL entries
included, because sealed BPF text is GLOBAL. On x86_64 the sender and the
receiver run the same function for it, `flush_kernel_range_local`.

Peer CPU IPI handler:

  1. Apply the same arch-specific invalidation.
  2. ACK via a per-CPU shootdown counter.

Lazy targets (x86_64). "Running with a stale view" is narrowed the way Linux
narrows `mm_cpumask` with `tlb_gen`:

  * **Process tags.** A CPU whose residency history holds the tag's bucket but
    whose *current* bucket (published by `AddressSpace::activate` before the
    CR3 write, narrowed after it) differs is not interrupted. The writer
    publishes per-CPU flush debt for the bucket and re-reads the current
    bucket. The loader widens its current bucket, then reads its debt, and
    flushes every non-global entry before the CR3 write if any is owed. Both
    pairs are SeqCst, so either the IPI or the flush happens.
  * **Tag 0.** A tag-0 load flushes, so only CPUs whose live or announced root
    is the owner can hold its entries; `shootdown_owned` targets exactly
    those. It is used only while the entry assembly's PCIDE gate is clear,
    because with it set the trap entry and `kernel_switch` can restore a
    tag-0 root outside `activate`. A tag-wide request for a tag-0 owner has
    no single context to name, so every target receives a full non-global
    flush (INVPCID type 3, or a CR3 reload without PCIDE), as Linux
    `flush_tlb_func` runs `flush_tlb_local()` for an mm without a PCID. It
    is never dropped: the caller frees or reuses frames once it returns.
  * Domain tags are always interrupted, never deferred.

### 4.2 API

```rust
pub struct ShootdownRequest {
    pub tag:     Option<u16>,        // None = all-tags flush
    pub addr:    Option<u64>,        // None = full per-tag flush
    pub size:    Option<u64>,
}

pub fn shootdown(req: ShootdownRequest);
pub fn shootdown_range(tag: u16, va: u64, pages: u64);
pub fn shootdown_target_mask(req: ShootdownRequest) -> u64;
pub fn set_active_as(cpu: u32, tag: u16);
pub fn clear_active_as(cpu: u32, tag: u16);
pub fn mark_idle(cpu: u32);
pub fn mark_busy(cpu: u32);
pub fn set_ipi_fanout(
    fanout: fn(req: ShootdownRequest, target_cpus: u64),
);
pub fn shootdown_count() -> u64;     // per-CPU counter
```

`shootdown` applies the invalidation locally and then dispatches its remote
half, in one section (§4.1). A tracked lifetime tag publishes CPU residency before its
context-register load. Its bit is conservative history and remains set across
NOFLUSH context switches; tag retirement invalidates every CPU in that history
before reuse. Hash collisions and stale set bits can only add an IPI, never
omit one. An untracked bucket always retains bootstrap-safe all-peer dispatch.
x86 idle CPUs atomically
acquire full-flush debt instead of receiving an IPI, and `mark_busy` clears the
idle state and discharges that debt before the scheduler can load another task
root. The sender publishes debt and rechecks the idle mask, while the waking
CPU clears idle before claiming debt, so a concurrent wake is covered by either
the local full flush or the ordinary IPI rendezvous. The interrupt bridge must
publish, IPI, and await exactly the selected busy CPUs.

The pre-load residency publication is a sequentially consistent read-modify-
write. Remote dispatch executes a sequentially consistent fence after the
caller has completed its page-table writes and before it samples residency.
This forbids the store-buffer outcome where the loading CPU and invalidating
CPU each miss the other's publication. Address-space mutation and swap-out use
the tag-aware local-plus-remote surface because the edited root may be inactive
on the writer CPU; frame ownership is never released before completion.

On aarch64, every request uses an Inner Shareable TLBI operation
(`VMALLE1IS` for an untagged one, as Linux `flush_tlb_all`). The architecture
propagates it across the shareability domain, so the software SGI half is
omitted, and it does not matter which CPU issues it. The one local flush is the
`VMALLE1` that a CPU owes after a rollover (§2.2). It runs with interrupts masked
together with the TTBR0 write, so both stay on one CPU.

A new page table is filled before its descriptor is visible (`paging::link_table`,
Linux `pmd_install`), since another thread's CPU may walk through it at once.

## 5. Test surface

| smoke                              | what it asserts                |
|------------------------------------|--------------------------------|
| `pcid_alloc_per_domain_unique`     | distinct domains get distinct PCIDs |
| `asid_alloc_per_domain_unique`     | aarch64 mirror                 |
| `process_contexts_are_unique_and_retired_before_reuse` | x86_64: live process tags are disjoint; retirement clears ownership only after tag-wide invalidation; x86 fallback issues no tag before the all-CPU gate |
| `asid_rollover` | aarch64: what runs keeps its ASID, others get free ones, each CPU flushes once |
| `asid_resume_and_limit` | an old id is resumed with an ASID of its own; as many CPUs as may be online find one each |
| `translations_are_found_under_their_asid_alone` | switches between address spaces, and to the kernel's root |
| `rollover_keeps_address_spaces_apart` | the same on the live allocator, across generations |
| `saved_root_is_restored_with_an_asid` | save and restore, before and after a rollover |
| `cnp_is_used_if_all_cpus_have_it` | the decision of §2.4 with made-up registers, and late CPUs |
| `ttbr0_has_cnp_with_an_asid_only` | the value for `TTBR0_EL1`; root and ASID read the same with CnP |
| `cnp_goes_with_address_spaces` | both registers of this CPU, also after a second load and a restore |
| `cnp_is_made_up_for` | a CPU without CnP for the kernel's root turns it on and goes on with its address space |
| `asid_has_all_its_bits` | `TCR_EL1.AS`, and `verify_cpu` of a CPU that is online |
| `pcid_rollover_bumps_generation`   | rollover_now() bumps generation + invalidates |
| `invpcid_single_compiles`          | INVPCID type-1 wrapper assembles cleanly |
| `tlbi_aside1is_compiles`           | aarch64 ASIDE1IS wrapper assembles cleanly |
| `shootdown_local_only_when_up`     | shootdown() on UP exits without panic |
| `tlb_shootdown_target_mask_excludes_unselected_peer` | only selected peer ACKs a targeted request |
| `tlb_flush_cannot_move_between_its_halves` | every sender reaches its cross-CPU half with interrupts masked |
| `tlb_untagged_request_is_broadcast_in_hardware` | aarch64 `full()` needs no SGI |
| `tlb_long_tagged_range_becomes_tag_wide` | a range past the ceiling is one flush of its tag |
| `tlb_long_tagged_range_is_sent_tag_wide` | other CPUs get that one flush, not the range |
| `tlb_long_kernel_range_drops_global_entries` | an untagged range past the ceiling drops GLOBAL entries on both CPUs |
| `aarch64_long_range_is_one_tlbi` | a 512-page range is one `VMALLE1IS` |

## 6. Out of scope (v0.1)

- `INVLPGB` / `INVLPGA` (AMD / nested-virt invalidation
  instructions).
- Hardware-assisted shootdown (Intel "Linear Address Masking" /
  "Hyper-V eager TLB" hints).
- KASLR-aware domain root cloning — kernel-half clone is
  identity today.
