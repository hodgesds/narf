// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-memory — physical/virtual addresses + allocators + MMU.
//!
//! Spec: `memory/specification/spec.md`. Wave-1 scope: just the `PhysAddr`
//! and `VirtAddr` newtypes that other crates need to talk about memory.
//! Buddy frame allocator, page tables, folios, slab magazines — Wave 2.

#![no_std]
#![feature(allocator_api)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]
// KASAN callbacks + the slab (whose intrusive free-list/canary writes land in
// freed blocks) opt OUT of instrumentation via `#[sanitize(address = "off")]`.
#![cfg_attr(feature = "kasan", feature(sanitize))]

extern crate alloc;

pub mod active;
pub mod addr;
pub mod address_space;
mod alloc_lock;
pub mod asid_alloc;
pub mod atomic_pool;
mod creator;
// BPF memory: the executable-text allocator, the program heap, the recoverable
// -fault table, and the per-CPU BPF stack. `bpf_text::reserve_kernel_slots` is
// boot-order critical — see `bpf/specification/spec.md` §4.1.
pub mod allowlist_ratchet;
pub mod as_origin;
pub mod boot_stack_inventory;
pub mod bpf_arena;
pub mod bpf_extable;
pub mod bpf_map_store;
pub mod bpf_scope;
pub mod bpf_stack;
pub mod bpf_text;
pub mod buddy;
#[cfg(feature = "cgroup")]
pub mod cgroup_charge;
pub mod commit;
pub mod compress;
pub mod compressed_ramdisk;
pub mod context;
pub mod deferred_free;
pub mod diag;
pub mod direct_reclaim;
pub mod domain_heap;
pub mod domain_state;
pub mod edac;
pub mod frame;
pub mod frame_budget_analysis;
pub mod heap;
pub mod heap_backend;
pub mod hugepage;
pub mod hugetlb;
pub mod iomem;
pub mod ioport;
mod ioremap_cache;
pub mod ioremap_cap;
#[cfg(feature = "kasan")]
pub mod kasan;
pub mod kaslr;
pub mod kmem;
pub mod ksm;
pub mod kstack;
#[cfg(target_arch = "x86_64")]
pub mod kvm_pv;
mod leaf_lock;
pub mod memcg;
pub mod mempolicy;
pub mod memtype;
pub mod migrate;
pub mod mmu_notifier;
pub mod module_text;
pub mod numa_tier;
pub mod oom;
pub mod page_blocks;
pub mod pageattr;
pub mod pager;
pub mod panic_reserve;
pub mod per_domain_root;
pub mod pkeys;
pub mod reclaim;
pub mod region_backing;
pub mod rmap;
pub mod ro_after_init;
pub mod shmem;
pub mod shmem_object;
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
mod shmem_tests;
pub mod stack_highwater;
// The slab writes intrusive free-list links + per-block canaries INTO freed
// blocks; under KASAN those blocks are poisoned, so the slab's own accesses
// must not self-report. Exempt the whole module (the corruptor we hunt lives
// in the scheduler, not here). NOTE: the attribute must sit directly on
// `pub mod slab;` — attributes attach to the next item only, and this one
// previously landed on `kvm_pv` above, leaving the slab fully instrumented
// (its canary write into a poisoned block then self-reported at boot).
#[cfg_attr(feature = "kasan", sanitize(address = "off"))]
pub mod slab;
pub mod sock_memcg;
pub mod spd5;
pub mod swap;
pub mod swap_block;
pub mod swap_cache;
pub mod tcb_arena;
pub mod text_poke;
pub mod tlb_shootdown;
pub mod vmalloc;
pub mod vmstat;
pub mod workingset;
pub mod wx;
pub mod zpool;
pub mod zram;
mod zspages;
pub mod zswap;

#[cfg(feature = "kernel-test")]
mod commit_vma_tests;
mod device_revoke_tests;
mod dma_pin_tests;
mod guard_tests;
mod hugetlb_tests;
mod ksm_tests;
mod map_count_tests;
mod may_prot_tests;
mod memtype_tests;
mod mmu_notifier_tests;
mod nofault_tests;
mod page_monitor_tests;
mod pageattr_tests;
mod remote_access_tests;
mod shared_object_tests;
// Drives the swap-out kernel-test seam, which exists only with this feature.
#[cfg(feature = "kernel-test")]
mod swap_order_tests;
mod swap_vma_tests;
mod tests;

#[cfg(target_arch = "x86_64")]
pub use address_space::SharedSwapOut;
pub use address_space::{
    install_address_space_drop_hook, install_address_space_fork_hook,
    install_address_space_unused_hook, install_file_batch_fault_hook, install_file_fault_hook,
    install_shared_frame_hooks, install_shared_page_write_hooks, kernel_page_size,
    kernel_phys_addr, max_map_count, pagemap, put_last_users, set_last_user_hook,
    set_max_map_count, set_stack_guard_gap, stack_guard_gap,
    with_address_space_shared_mapping_transaction, with_shared_mapping_transaction, AddressSpace,
    AddressSpaceError, BrkUpdateResult, ClearRefs, Conform, FileFaultError, FixedRelocationError,
    FutureLockPolicy, HugeRegion, LateUser, LockedPage, MappingReceipt, MemSizeStats, MmUser,
    MmapPlacement, MoveShared, MremapLimits, NofaultReader, NumaRegionSnapshot, PageView,
    PlacePage, Region, RegionMetadata, RegionPerms, RemoteAccess, RemoteBuf, SharedMremapMode,
    StackGrowthLimits, VmaAdvice, ZapOutcome, DEFAULT_MAX_MAP_COUNT,
};
pub use memtype::{ram_alias_refusals, MemoryType};

#[cfg(target_arch = "x86_64")]
pub mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64::{domain, ioremap, mmu, paging};

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::{ioremap, mmu, paging};

#[cfg(target_arch = "x86_64")]
pub use addr::{
    direct_map_activate_at, direct_map_base, direct_map_live, direct_map_phys_end,
    EFI_RUNTIME_WINDOW_BASE, EFI_RUNTIME_WINDOW_SIZE, KERNEL_DIRECT_MAP_BASE,
    KERNEL_DIRECT_MAP_PML4_BASE, KERNEL_DIRECT_MAP_PML4_SLOTS,
};
#[cfg(target_arch = "aarch64")]
pub use addr::{
    direct_map_base, direct_map_live, direct_map_phys_end, EFI_RUNTIME_WINDOW_BASE,
    EFI_RUNTIME_WINDOW_SIZE,
};
pub use addr::{PhysAddr, VirtAddr};
pub use domain_state::{restore_domain_state, save_domain_state, DomainSavedState};

#[cfg(feature = "cgroup")]
pub use cgroup_charge::{
    __charge_pid_for_test, install_cgroup_charge_hook, install_cgroup_pid_provider,
    install_hugetlb_charge_hooks, install_page_charge_hooks, install_page_stat_hook,
    memcg_oom_requests, KernelCharge, MemcgId, MemcgPageKind,
};
pub use sock_memcg::SockMemcg;

/// Kernel memory charged to the memory cgroup of the task that had it
/// allocated, see `cgroup_charge`. Nothing is charged without memory cgroups.
#[cfg(not(feature = "cgroup"))]
#[derive(Debug, Default)]
pub struct KernelCharge(());

#[cfg(not(feature = "cgroup"))]
impl KernelCharge {
    #[must_use]
    pub fn current(_bytes: u64) -> Option<Self> {
        Some(Self(()))
    }

    #[must_use]
    pub fn current_anyway(_bytes: u64) -> Self {
        Self(())
    }
}

/// Per-arch offset that maps a physical RAM address to its
/// **kernel** virtual address. The kernel uses this to access
/// page-table memory + DMA buffers + the COW memcpy path through
/// the kernel's TTBR1 / high-half mapping, so accesses stay
/// valid across user-task TTBR0 swaps.
///
/// - x86_64: `0` — the kernel runs with a low-4-GiB identity map
///   in CR3 and every per-domain PML4 clones it; phys IS the
///   kernel virt for low RAM.
/// - aarch64: `0xFFFF_FF80_0000_0000` — matches `KERNEL_VIRT_BASE`
///   from `build/linker/aarch64.ld` and the TTBR1 high-half RAM
///   mapping that `boot.S` installs at L0[511]/L1[1].
#[cfg(target_arch = "x86_64")]
pub const KERNEL_PHYS_OFFSET: u64 = 0;
#[cfg(target_arch = "aarch64")]
pub const KERNEL_PHYS_OFFSET: u64 = 0xFFFF_FF80_0000_0000;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub const KERNEL_PHYS_OFFSET: u64 = 0;
pub use frame::alloc_frame_on_strict;
pub use frame::boot_memory_ranges;
pub use frame::{
    alloc_frame, alloc_frame_anywhere, alloc_frame_on, alloc_pages, alloc_pages_below,
    alloc_pages_below_on, alloc_pages_on, alloc_pages_on_zoned, alloc_pages_zoned,
    current_cpu_node, current_frame_alloc_name, drain_compaction_gated, firmware_node_count,
    free_frame, free_pages, hotplug_node_for_phys, init_from_map, install_frame_alloc,
    install_memory_hotplug_hook, is_numa_aware, mapped_window_end, masked_alloc_failures,
    memory_blocks, node_for_phys, node_free, node_free_blocks, node_free_blocks_zoned,
    node_free_blocks_zoned_mt, node_total, node_total_zoned, numa_node_stats, offline_memory_range,
    online_memory_range, online_node_count, online_node_mask, online_nodes, online_nodes_from_mask,
    phys_alloc_ceiling, rebalance_to_topology, release_early_ceiling, reserve_for_slab_promotion,
    stats as frame_stats, validate_no_overlap as frame_validate_no_overlap, zone_free, zone_total,
    BuddyFrameAlloc, BumpFrameAlloc, FrameAlloc, FrameAllocError, FrameStats, MemAlloc,
    MemoryBlock, MemoryHotplugError, NumaNodeStats, PhysFrame, UsableRegion, BUDDY_FRAME_ALLOC,
    BUDDY_ORDER_COUNT, MAX_NUMA_NODES as FRAME_MAX_NUMA_NODES, MEMORY_BLOCK_SIZE, PAGE_SHIFT,
    PAGE_SIZE,
};

/// The address zone a frame belongs to: `Dma32` below 4 GiB, `Normal` at or
/// above it. The zone is a property of the frame's address, not stored state
/// (see `buddy::Zone`).
pub use buddy::MigrateType;
pub use buddy::Zone;

/// Whether the complete physical range is reachable through the kernel's
/// canonical RAM accessor.
///
/// Hotplug drivers must check this before donating frames: allocator clients
/// dereference [`PhysAddr::kernel_mut_ptr`], so accepting RAM outside the
/// active linear map would turn a later allocation into a kernel fault.
pub fn kernel_ram_range_mapped(start: PhysAddr, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    let Some(last) = start.raw().checked_add(len - 1) else {
        return false;
    };

    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: CR3 is readable in ring 0 and names the active kernel root.
        let root = unsafe { x86_64::paging::read_cr3() };
        for phys in [start.raw(), last] {
            let addr = PhysAddr::new(phys);
            let virt = VirtAddr::new(addr.kernel_ptr::<u8>() as u64);
            // SAFETY: `root` is the active, valid page-table root.
            if unsafe { x86_64::paging::translate(root, virt) }.map(PhysAddr::raw) != Some(phys) {
                return false;
            }
        }
        true
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: TTBR1_EL1 is readable at EL1 and names the active kernel
        // translation tree.
        let root = unsafe { aarch64::paging::read_ttbr1_el1() };
        for phys in [start.raw(), last] {
            let addr = PhysAddr::new(phys);
            let virt = VirtAddr::new(addr.kernel_ptr::<u8>() as u64);
            // SAFETY: `root` is the active, valid kernel translation root.
            if unsafe { aarch64::paging::translate(root, virt) }.map(PhysAddr::raw) != Some(phys) {
                return false;
            }
        }
        true
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = last;
        false
    }
}
pub use heap::BumpAllocator;
pub use heap::{bootstrap_remaining, spill_stats as heap_spill_stats};
pub use heap_backend::{
    alloc_shared, allocation_domain, current_heap_backend_name, dealloc_shared,
    debug_assert_shared, install_heap_backend, is_shared, shared_vec, shared_vec_deque,
    BumpBackend, HeapAuthority, HeapBackend, HeapError, OwnAllocScope, SharedAlloc, SharedVec,
    SharedVecDeque, SlabBackend, BUMP_BACKEND, SLAB_BACKEND,
};
pub use mempolicy::{
    active as mempolicy_active, alloc_cache_frame, alloc_cache_pages, alloc_frame_policied,
    alloc_new_mapping_frame, alloc_private_file_frame, clear_active as mempolicy_clear,
    install_policy_hook, install_stack_growth_hook, interleave_auto, interleave_node_at,
    interleave_weight, nearest_node, request_cache_room, set_active as mempolicy_set,
    set_interleave_auto, set_interleave_bandwidth, set_interleave_weight, shared_policy_possible,
    Mempolicy, PolicyOf, RangePolicy, SharedPolicy, SharedPolicyFull, MPOL_BIND, MPOL_DEFAULT,
    MPOL_F_RELATIVE_NODES, MPOL_F_STATIC_NODES, MPOL_INTERLEAVE, MPOL_LOCAL, MPOL_PREFERRED,
    MPOL_PREFERRED_MANY, MPOL_WEIGHTED_INTERLEAVE,
};
pub use numa_tier::{demotion_target, node_tier, set_node_performance, tier_nodes};
pub use pager::{
    current_pager_name, discard_via_installed, install_pager, page_in_via_installed, NoopPager,
    Pager, PagerAuthority, PagerError, SwapSlot, ZpoolPager, ZpoolPagerStats,
};
pub use swap::{
    activate_swap_area, add_swap_area, add_swap_area_tiered, backend_name as swap_backend_name,
    flush_swap_discards, install_backend as install_swap_backend,
    install_default_if_unset as install_default_swap_if_unset, remove_swap_area,
    set_swap_area_writable, set_swap_batch_pages, swap_area_descs, swap_area_used,
    swap_batch_pages, swap_discard, swap_discard_batch, swap_stats, ActivateSwapError,
    RemoveSwapError, SwapAreaDesc, SwapAreaSpec, SwapBackend, SwapError, SwapPte, SwapStats,
    SwapTier, ZramBackend, MAX_SWAP_AREAS, SWAP_BATCH_PAGES_DEFAULT, SWAP_BATCH_PAGES_MAX,
};
#[cfg(target_arch = "x86_64")]
pub use swap::{
    move_swap_batch, move_swap_folio, swap_in_batch, swap_in_folio, swap_in_pte, swap_out_batch,
    swap_out_folio, swap_out_plan, SwapBatchReport, SwapFolio, SwapInRequest, SwapMoveRequest,
    SwapVictim,
};
pub use zswap::{ZswapBackend, ZswapConfig, ZswapStats};

/// Static TCB ranges (page tables, PT/keyed registries, and the
/// capability object-table pools) for tagging. The dynamic
/// counterpart is [`tcb_arena`]: cap-table slot buffers and
/// registry storage carved from keyed arena chunks at runtime.
#[cfg(target_arch = "x86_64")]
pub fn tcb_static_ranges() -> [(&'static str, u64, u64); 5] {
    let (a, b) = x86_64::mmu::early_page_tables_range();
    let (c, d) = frame::pt_registry_range();
    let (e, f) = pageattr::keyed_registry_range();
    let [(g, h), (i, j)] = narf_capabilities::object_table::tcb_pool_ranges();
    [
        ("early page tables", a, b),
        ("PT registry", c, d),
        ("keyed-page registry", e, f),
        ("capability leaf pool", g, h),
        ("capability directory pool", i, j),
    ]
}
#[cfg(not(target_arch = "x86_64"))]
pub fn tcb_static_ranges() -> [(&'static str, u64, u64); 0] {
    []
}
