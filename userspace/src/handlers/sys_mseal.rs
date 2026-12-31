// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

// `mseal(2)` — make a range of the address space permanently immune to the
// operations that could replace what is mapped there.
//
// Sealing is MONOTONIC: `unseal()` does not exist, by design. That is what
// makes a set of address ranges the right representation: no mapping under a
// seal goes away before the whole address space does, so the seal need not
// live in the VMA and survive every split and merge the memory subsystem
// performs. Linux keeps it in `vm_flags`, but Linux also enforces it from the
// syscall paths (`mm/mprotect.c`, `mm/mremap.c`, `mm/vma.c`, `mm/madvise.c`),
// which is where it is enforced here.

use crate::range_map::{RangeMap, RangeMapFull, RangeMaps};
use narf_lib::sync::IrqSafeSpinLock;

/// The sealed ranges of every address space that has sealed anything.
///
/// Keyed by the address-space identity `mapped_file` uses, and retired
/// through the same `drop_address_space` hook — an entry that outlived its
/// address space would seal whatever a later one happened to map at the same
/// addresses.
static SEALED: RangeMaps<()> = IrqSafeSpinLock::new(None);

/// Retire an address space's seals. Called from the same teardown that
/// retires its file-backed VMA ownership.
pub(crate) fn drop_address_space_seals(address_space_id: u64) {
    let mut g = SEALED.lock();
    if let Some(m) = g.as_mut() {
        m.remove(&address_space_id);
    }
}

/// `dup_mmap` copies `VM_SEALED` with the other flags of a VMA: a fork child's
/// mappings are sealed as the parent's are. `withheld` are those it does not
/// get.
pub(crate) fn fork_address_space_seals(
    parent_id: u64,
    child_id: u64,
    withheld: &[(u64, u64)],
) -> Result<(), RangeMapFull> {
    crate::range_map::fork(&SEALED, parent_id, child_id, withheld)
}

/// The VMA at `bottom` now starts at `new_bottom`: a sealed stack is sealed
/// where it grew too.
pub(crate) fn stack_seal_grew(address_space_id: u64, bottom: u64, new_bottom: u64) {
    if let Some(sealed) = SEALED
        .lock()
        .as_mut()
        .and_then(|m| m.get_mut(&address_space_id))
    {
        sealed.grow_down(bottom, new_bottom);
    }
}

/// Is any part of `[start, end)` sealed in this address space?
///
/// Any OVERLAP counts, not containment: `munmap` over a range that is half
/// sealed would still leave a hole where the sealed half was, which is the
/// whole thing sealing exists to prevent.
pub(crate) fn range_is_sealed(address_space_id: u64, start: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    let end = start.saturating_add(len);
    let g = SEALED.lock();
    g.as_ref()
        .and_then(|m| m.get(&address_space_id))
        .is_some_and(|sealed| !sealed.overlapping(start, end).is_empty())
}

/// Where the first sealed part of `[start, end)` begins, if there is one.
pub(crate) fn first_sealed(address_space_id: u64, start: u64, end: u64) -> Option<u64> {
    let g = SEALED.lock();
    let sealed = g.as_ref()?.get(&address_space_id)?;
    let first = sealed.overlapping(start, end).first()?;
    Some(first.0.max(start))
}

/// Where in `[start, end)` `mm/madvise.c::can_madvise_modify` first refuses to
/// discard pages: the first sealed part of an anonymous mapping that the
/// calling thread may not write to, by its protection or by its key.
pub(crate) fn first_undiscardable(
    space: &narf_memory::AddressSpace,
    start: u64,
    end: u64,
) -> Option<u64> {
    use narf_memory::RegionPerms;

    first_sealed(space.identity(), start, end)?;
    #[cfg(target_arch = "x86_64")]
    let pkru = narf_arch::x86_64::pku::enabled().then(|| {
        // SAFETY: CPL0 with CR4.PKE set; the PKRU is the calling thread's own.
        unsafe { narf_arch::x86_64::pku::read() }
    });
    let may_write = |perms: RegionPerms| {
        // `arch_vma_access_permitted`.
        #[cfg(target_arch = "x86_64")]
        if pkru.is_some_and(|pkru| !narf_arch::x86_64::pku::allows(pkru, perms.pkey(), true)) {
            return false;
        }
        perms.contains(RegionPerms::WRITE)
    };
    space
        .regions_metadata_intersecting(narf_memory::VirtAddr::new(start), end - start)
        .iter()
        .filter(|region| region.perms.is_anonymous() && !may_write(region.perms))
        .find_map(|region| {
            let base = region.base.as_u64();
            let end = base.saturating_add(region.len).min(end);
            first_sealed(space.identity(), base.max(start), end)
        })
}

/// Seal `[start, end)`.
fn add_sealed(address_space_id: u64, start: u64, end: u64) -> Result<(), RangeMapFull> {
    let mut g = SEALED.lock();
    let m = g.get_or_insert_with(alloc::collections::BTreeMap::new);
    m.entry(address_space_id)
        .or_insert_with(RangeMap::new)
        .set(start, end, ())
}

/// `mm/mseal.c::SYSCALL_DEFINE3(mseal)` — x86_64/arm64 462.
///
/// ```text
/// if (flags)                    return -EINVAL;   /* reserved */
/// if (!PAGE_ALIGNED(start))     return -EINVAL;
/// len = PAGE_ALIGN(len_in);
/// if (len_in && !len)           return -EINVAL;   /* rounded up to zero */
/// end = start + len;
/// ...
/// ```
///
/// -ENOMEM for an address that is not mapped, or a gap inside the range:
/// sealing half a range would leave the caller believing the whole of it is
/// protected.
///
/// "user can call mseal(2) multiple times, adding a seal on an already
/// sealed memory is a no-action (no error)" — and `unseal()` is not
/// supported, deliberately: a seal that could be lifted is not a seal.
pub(crate) fn sys_mseal(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let (start, len_in, flags) = (a.arg0, a.arg1, a.arg2);

    // `flags` is reserved and must be zero — the check comes first, before
    // the address is even looked at.
    if flags != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if start & 0xFFF != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let len = len_in.wrapping_add(0xFFF) & !0xFFF;
    // "Check to see whether len was rounded up from small -ve to zero."
    if len_in != 0 && len == 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if len == 0 {
        // Nothing to seal, and not an error.
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    let Some(end) = start.checked_add(len) else {
        ctx.set_return(errno_ret(EINVAL)); // range overflow
        return;
    };
    let as_ref = match current_address_space() {
        Some(a) => a,
        None => {
            ctx.set_return(no_address_space());
            return;
        }
    };
    // Every page of the range must be mapped — "a gap (unallocated memory)
    // between start and end" is -ENOMEM. Checked BEFORE anything is
    // recorded, so a partially-valid request seals nothing rather than
    // leaving the caller with half a seal it cannot inspect or undo.
    if !as_ref.range_fully_mapped(narf_memory::VirtAddr::new(start), len) {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    // `mseal_apply` seals the range's VMAs in address order, splitting the
    // first and last unless already sealed. A driver's `vm_ops->may_split`
    // can refuse (`perf_mmap_may_split` always does): that is EINVAL, with
    // the VMAs before it sealed. Such a mapping is only ever sealed whole.
    // Asked and sealed under the VMA transaction, as Linux does both under
    // `mmap_write_lock`, so a CLONE_VM sibling cannot map a ring into the
    // range's ends in between. `mprotect` looks for a seal and makes its change
    // under the lock around that, so it comes before the seal or finds it.
    let address_space_id = as_ref.identity();
    let seal = || {
        let refused = crate::mapped_file::unsplittable_cuts(address_space_id, start, end)
            .into_iter()
            .flatten()
            .find(|cut| !range_is_sealed(address_space_id, cut.base, cut.len));
        let sealed_end = refused.map_or(end, |cut| cut.base.max(start));
        if start < sealed_end {
            add_sealed(address_space_id, start, sealed_end)?;
        }
        Ok::<_, RangeMapFull>(refused)
    };
    let refused = with_shm_modify(&as_ref, start, end, || {
        crate::mapped_file::with_unsplittable_lock(address_space_id, || {
            as_ref.with_vma_transaction(seal)
        })
    });
    ctx.set_return(match refused {
        // A split at the range's ends that cannot be made.
        Err(RangeMapFull) => errno_ret(ENOMEM),
        Ok(Some(_)) => errno_ret(EINVAL),
        Ok(None) => SyscallReturn::ok(0),
    });
}
