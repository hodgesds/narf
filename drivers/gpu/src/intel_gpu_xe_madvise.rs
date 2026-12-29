// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `DRM_IOCTL_XE_MADVISE`. MIT Linux 7.4-rc4
//! `xe_vm_madvise.c` (`xe_vm_madvise_ioctl`, `madvise_args_are_sane`,
//! `madvise_preferred_mem_loc`, `madvise_atomic`, `madvise_pat_index`,
//! `check_bo_args_are_sane`, `xe_vm_invalidate_madvise_range`), `xe_vm.c`
//! (`xe_vm_alloc_madvise_vma`, `xe_vma_has_default_mem_attrs`) and
//! `include/uapi/drm/xe_drm.h` (`struct drm_xe_madvise`).
//!
//! The advice splits the VMAs at the range's edges and sets one attribute
//! on the parts inside it. A mirror VMA keeps all three (`MemAttr` and its
//! PAT index); a buffer, USERPTR or NULL VMA takes a new PAT index, and its
//! atomic advice is checked against the object's placements. Changed parts
//! are zapped: their SVM ranges drop their pages and mappings take the new
//! PAT, so the next job builds its tables, and refaults its ranges, under the
//! new attributes. NARF's GPU never takes the advice another way: without
//! `CONFIG_DRM_XE_PAGEMAP` a preferred location never migrates, and its PTEs
//! carry no `XE_USM_PPGTT_PTE_AE`, so atomic advice changes only the fault
//! service's `-EACCES` for `DRM_XE_ATOMIC_CPU` on a discrete device.
//!
//! Where NARF departs from Linux:
//! - `DRM_XE_VMA_ATTR_PURGEABLE_STATE` (`madvise_purgeable`) records
//!   WILLNEED/DONTNEED on each buffer object backing the range, on the
//!   same purgeable state and shrinker as i915 GEM_MADVISE
//!   (`GemObject::madvise_purgeable`), and reports retained storage
//!   through `purge_state_val.retained_ptr`: retained=0 exactly when an
//!   object in the range was already purged (`has_purged_bo`), never
//!   fabricated. NARF keeps no per-VMA purgeable state, so DONTNEED is
//!   recorded only when the range covers every mapping of the object
//!   (in this VM, and no other VM maps it) — a partial-range DONTNEED
//!   is declined, as the hint permits, rather than marking an object a
//!   WILLNEED VMA still names. Imported, exported (PRIME-attached) and
//!   USERPTR objects are likewise declined for DONTNEED. The shrinker
//!   itself stays narrow (see `intel_gpu_gem`): system write-back
//!   frames only, once unbound and solely handle-owned, under
//!   same-open allocation pressure — no global reclaim hook, no
//!   VRAM/WC purge — so
//!   `DRM_XE_QUERY_CONFIG_FLAG_HAS_PURGING_SUPPORT` stays unadvertised.
//! - A compressed PAT index is refused, as for a mirror bind: no flat-CCS
//!   state follows the advice. (`xe_device_is_l2_flush_optimized` needs
//!   graphics 35; no NARF platform reaches it.)
//! - Atomic advice on a buffer VMA is checked and not stored: no NARF path
//!   reads `bo->attr.atomic_access` (the BO migration on an atomic fault and
//!   the CPU-mapping zap of `madvise_atomic` have no counterpart).
//! - A running job keeps the tables it was built with, as for every other
//!   invalidation (see `intel_gpu_xe_svm`): Linux's TLB invalidation of the
//!   zapped range has no running table to apply to.
use super::{pat_entry, svm::MirrorVma, State, Vm, MAX_VA};
use crate::{intel_gpu_exec::VmMapping, intel_gpu_gt::GtPlatform, intel_gpu_uapi::u32_at};
use alloc::vec::Vec;
use narf_filesystem::FsError;

/// `DRM_XE_MEM_RANGE_ATTR_PREFERRED_LOC`.
pub(crate) const ATTR_PREFERRED_LOC: u32 = 0;
/// `DRM_XE_MEM_RANGE_ATTR_ATOMIC`.
pub(crate) const ATTR_ATOMIC: u32 = 1;
/// `DRM_XE_MEM_RANGE_ATTR_PAT`.
pub(crate) const ATTR_PAT: u32 = 2;
/// `DRM_XE_VMA_ATTR_PURGEABLE_STATE`.
pub(crate) const ATTR_PURGEABLE_STATE: u32 = 3;
/// `DRM_XE_ATOMIC_UNDEFINED` .. `DRM_XE_ATOMIC_CPU`.
#[cfg_attr(not(feature = "kernel-test"), allow(dead_code))]
pub(crate) const ATOMIC_UNDEFINED: u32 = 0;
pub(crate) const ATOMIC_DEVICE: u32 = 1;
pub(crate) const ATOMIC_GLOBAL: u32 = 2;
pub(crate) const ATOMIC_CPU: u32 = 3;
/// `DRM_XE_PREFERRED_LOC_DEFAULT_DEVICE`, `DRM_XE_PREFERRED_LOC_DEFAULT_SYSTEM`
/// (devmem_fd as an `int`).
pub(crate) const PREFERRED_LOC_DEFAULT_DEVICE: i32 = 0;
pub(crate) const PREFERRED_LOC_DEFAULT_SYSTEM: i32 = -1;
/// `DRM_XE_MIGRATE_ONLY_SYSTEM_PAGES`, the largest migration policy.
pub(crate) const MIGRATE_ONLY_SYSTEM_PAGES: u16 = 1;
/// `DRM_XE_VMA_PURGEABLE_STATE_DONTNEED`, the largest purgeable state.
const PURGEABLE_STATE_DONTNEED: u32 = 1;

/// One attribute to set (`args->type` and its union member).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Advice {
    PreferredLoc {
        devmem_fd: u32,
        migration_policy: u16,
    },
    Atomic(u32),
    Pat(u8),
    /// `DRM_XE_VMA_PURGEABLE_STATE_WILLNEED` (0) or `_DONTNEED` (1), and
    /// the user pointer the retained report is written through.
    Purgeable {
        state: u32,
        retained_ptr: u64,
    },
}

/// A parsed `struct drm_xe_madvise`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Madvise {
    pub vm_id: u32,
    pub start: u64,
    pub end: u64,
    pub advice: Advice,
}

fn u16_at(wire: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([wire[offset], wire[offset + 1]])
}

fn u64_at(wire: &[u8], offset: usize) -> u64 {
    crate::intel_gpu_uapi::u64_at(wire, offset)
}

impl Madvise {
    /// `madvise_args_are_sane` over the 64-byte `struct drm_xe_madvise`
    /// (extensions 0, start 8, range 16, vm_id 24, type 28, the union at 32,
    /// reserved 48): start and range 4 KiB aligned and at least 4 KiB, then
    /// each type's fields, then `reserved` zero; EINVAL otherwise. The start
    /// is uncanonicalized (`xe_device_uncanonicalize_addr`).
    pub(crate) fn parse(wire: &[u8], platform: GtPlatform) -> Result<Self, FsError> {
        if wire.len() != 64 {
            return Err(FsError::InvalidData);
        }
        let start = u64_at(wire, 8);
        let range = u64_at(wire, 16);
        if start % 4096 != 0 || range % 4096 != 0 || range < 4096 {
            return Err(FsError::InvalidData);
        }
        let (value, pad, reserved) = (u32_at(wire, 32), u32_at(wire, 36), u64_at(wire, 40));
        let advice: Result<Advice, FsError> = match u32_at(wire, 28) {
            ATTR_PREFERRED_LOC => {
                let fd = value as i32;
                let migration_policy = u16_at(wire, 36);
                if fd < PREFERRED_LOC_DEFAULT_SYSTEM
                    || (fd <= PREFERRED_LOC_DEFAULT_DEVICE && u16_at(wire, 38) != 0)
                    || migration_policy > MIGRATE_ONLY_SYSTEM_PAGES
                    || reserved != 0
                {
                    return Err(FsError::InvalidData);
                }
                Ok(Advice::PreferredLoc {
                    devmem_fd: value,
                    migration_policy,
                })
            }
            ATTR_ATOMIC => {
                if value > ATOMIC_CPU || pad != 0 || reserved != 0 {
                    return Err(FsError::InvalidData);
                }
                Ok(Advice::Atomic(value))
            }
            ATTR_PAT => {
                // xe_pat_index_get_coh_mode: a valid index with a coherency
                // mode; NARF also refuses a compressed one.
                let entry = u16::try_from(value)
                    .ok()
                    .and_then(|pat| pat_entry(platform, pat))
                    .ok_or(FsError::InvalidData)?;
                if !entry.coherent || entry.compressed || pad != 0 || reserved != 0 {
                    return Err(FsError::InvalidData);
                }
                Ok(Advice::Pat(value as u8))
            }
            ATTR_PURGEABLE_STATE => {
                // purge_state_val {val, pad, retained_ptr}: the qword at
                // 40 is the retained report's user pointer, not reserved.
                if value > PURGEABLE_STATE_DONTNEED || pad != 0 {
                    return Err(FsError::InvalidData);
                }
                Ok(Advice::Purgeable {
                    state: value,
                    retained_ptr: reserved,
                })
            }
            _ => return Err(FsError::InvalidData),
        };
        if u64_at(wire, 48) != 0 || u64_at(wire, 56) != 0 {
            return Err(FsError::InvalidData);
        }
        let advice = advice?;
        let start = start & (MAX_VA - 1);
        Ok(Self {
            vm_id: u32_at(wire, 24),
            start,
            end: start.checked_add(range).ok_or(FsError::InvalidData)?,
            advice,
        })
    }
}

/// `check_bo_args_are_sane` for one buffer VMA's object: CPU atomics need a
/// system placement, device atomics a VRAM placement or a system one (every
/// NARF platform has `has_device_atomics_on_smem`), and global atomics both.
fn bo_admits_atomic(object: &crate::intel_gpu_gem::GemObject, atomic: u32) -> bool {
    let system = object.can_migrate_to_system() || object.is_imported();
    let vram = object.is_vram() || object.preferred_vram();
    match atomic {
        ATOMIC_CPU => system,
        ATOMIC_DEVICE => vram || system,
        ATOMIC_GLOBAL => system && vram,
        _ => true,
    }
}

/// Split `mappings` at `start` and `end` (`xe_vm_alloc_madvise_vma`) and
/// give the parts inside a PAT index of `pat`. Returns whether any part
/// changed (`skip_invalidation` false).
fn advise_mappings(
    mappings: &mut narf_lib::tcb_arena::TcbVec<VmMapping>,
    start: u64,
    end: u64,
    pat: u8,
) -> Result<bool, FsError> {
    let mut changed = false;
    let mut next = narf_lib::tcb_arena::TcbVec::new();
    next.try_reserve(mappings.len() + 2)
        .map_err(|_| FsError::OutOfMemory)?;
    for mapping in mappings.drain(..) {
        let limit = mapping.va + mapping.length;
        if limit <= start || mapping.va >= end || mapping.pat == pat {
            next.push(mapping);
            continue;
        }
        changed = true;
        if mapping.va < start {
            let mut left = mapping.clone();
            left.length = start - mapping.va;
            next.push(left);
        }
        let mut inside = mapping.clone();
        let from = mapping.va.max(start);
        inside.offset += from - mapping.va;
        inside.va = from;
        inside.length = limit.min(end) - from;
        inside.pat = pat;
        next.push(inside);
        if limit > end {
            let mut right = mapping;
            right.offset += end - right.va;
            right.va = end;
            right.length = limit - end;
            next.push(right);
        }
    }
    *mappings = next;
    Ok(changed)
}

/// Split the mirror VMAs at `start` and `end` and apply `advice` to the parts
/// inside (`madvise_preferred_mem_loc`, `madvise_atomic`,
/// `madvise_pat_index`). Returns the changed parts.
fn advise_mirrors(
    vmas: &mut Vec<MirrorVma>,
    start: u64,
    end: u64,
    advice: Advice,
) -> Result<Vec<(u64, u64)>, FsError> {
    let mut changed = Vec::new();
    let mut next = Vec::new();
    next.try_reserve(vmas.len() + 2)
        .map_err(|_| FsError::OutOfMemory)?;
    for vma in vmas.drain(..) {
        if !vma.overlaps(start, end) {
            next.push(vma);
            continue;
        }
        let mut advised = vma;
        match advice {
            Advice::PreferredLoc {
                devmem_fd,
                migration_policy,
            } => {
                advised.attr.devmem_fd = devmem_fd;
                advised.attr.migration_policy = migration_policy;
            }
            Advice::Atomic(atomic) => advised.attr.atomic = atomic,
            Advice::Pat(pat) => advised.pat = pat,
            // Purgeable state names buffer objects; a mirror VMA is
            // unchanged advice and is skipped below.
            Advice::Purgeable { .. } => {}
        }
        // skip_invalidation: the attribute already holds.
        if advised == vma {
            next.push(vma);
            continue;
        }
        let inside = MirrorVma {
            start: vma.start.max(start),
            end: vma.end.min(end),
            ..advised
        };
        if vma.start < start {
            next.push(MirrorVma { end: start, ..vma });
        }
        changed.try_reserve(1).map_err(|_| FsError::OutOfMemory)?;
        changed.push((inside.start, inside.end));
        next.push(inside);
        if vma.end > end {
            next.push(MirrorVma { start: end, ..vma });
        }
    }
    *vmas = next;
    Ok(changed)
}

/// `madvise_purgeable`: record WILLNEED/DONTNEED on each distinct buffer
/// object backing `[start, end)` and return whether every such object's
/// storage is retained (`!has_purged_bo`). NULL and mirror VMAs name no
/// object and are skipped, as in Linux. A purged object stays purged and
/// reports retained=false for either state. WILLNEED always applies — it
/// is the promotion a recycle-from-cache caller relies on. DONTNEED is
/// recorded only where it cannot strand a WILLNEED holder NARF cannot
/// see per-VMA: the range must cover every mapping of the object in
/// this VM, no other VM may map it (`vm_bind_count`), and it must not
/// be imported, PRIME-attached or USERPTR (Linux blocks imported and
/// exported dma-bufs from purgeable state). Declined DONTNEED still
/// reports retained truthfully; the shrinker reclaims a recorded
/// DONTNEED object later, once unbound, under allocation pressure.
fn advise_purgeable(state: &State, start: u64, end: u64, dontneed: bool) -> bool {
    let mut objects: Vec<narf_lib::tcb_arena::TcbArc<crate::intel_gpu_gem::GemObject>> = Vec::new();
    for mapping in state
        .mappings
        .iter()
        .filter(|m| m.va < end && start < m.va + m.length)
    {
        if let Some(object) = &mapping.object {
            if !objects
                .iter()
                .any(|seen| narf_lib::tcb_arena::TcbArc::ptr_eq(seen, object))
            {
                objects.push(object.clone());
            }
        }
    }
    let mut retained = true;
    for object in &objects {
        if object.is_purged() {
            retained = false;
            continue;
        }
        if !dontneed {
            retained &= object.madvise_purgeable(false);
            continue;
        }
        if object.is_imported() || object.is_userptr() || object.has_prime_attachments() {
            continue;
        }
        let mut mine = 0usize;
        let mut covered = true;
        for mapping in state.mappings.iter().filter(|m| {
            m.object
                .as_ref()
                .is_some_and(|other| narf_lib::tcb_arena::TcbArc::ptr_eq(other, object))
        }) {
            mine += 1;
            covered &= mapping.va >= start
                && mapping
                    .va
                    .checked_add(mapping.length)
                    .is_some_and(|limit| limit <= end);
        }
        if covered && object.vm_bind_count() as usize == mine {
            retained &= object.madvise_purgeable(true);
        }
    }
    retained
}

/// `xe_vm_madvise_ioctl` once the VM is found, with its state held: a closed
/// VM is ENOENT; a preferred device other than the defaults is ENOENT
/// (`xe_drm_pagemap_from_fd` without `CONFIG_DRM_XE_PAGEMAP`); garbage is
/// collected first (`xe_svm_flush`); a range with no VMA does nothing; atomic
/// advice over a buffer VMA its placements refuse is EINVAL. Then the VMAs
/// split, the advice applies and changed parts are zapped. Returns the
/// retained report for purgeable advice (`!has_purged_bo`, true when no
/// object in the range was purged); true for every other advice.
pub(crate) fn apply(vm: &Vm, state: &mut State, advice: &Madvise) -> Result<bool, FsError> {
    vm.check()?;
    if let Advice::PreferredLoc { devmem_fd, .. } = advice.advice {
        if devmem_fd as i32 > PREFERRED_LOC_DEFAULT_DEVICE {
            return Err(FsError::NotFound);
        }
    }
    vm.svm_collect_garbage(state);
    let (start, end) = (advice.start, advice.end);
    let mut mirrors = vm.svm_vmas(state);
    let has_mapping = state
        .mappings
        .iter()
        .any(|m| m.va < end && start < m.va + m.length);
    if !has_mapping && !mirrors.iter().any(|vma| vma.overlaps(start, end)) {
        // No VMA in range: nothing advised, and no purged BO to report.
        return Ok(true);
    }
    if let Advice::Atomic(atomic) = advice.advice {
        let refused = state
            .mappings
            .iter()
            .filter(|m| m.va < end && start < m.va + m.length)
            .filter_map(|m| m.object.as_ref())
            .filter(|object| !object.is_userptr())
            .any(|object| !bo_admits_atomic(object, atomic));
        if refused {
            return Err(FsError::InvalidData);
        }
    }
    // madvise_purgeable records on the objects themselves; no mapping
    // changes and nothing is zapped (DONTNEED alone purges nothing).
    let retained = match advice.advice {
        Advice::Purgeable { state: value, .. } => {
            advise_purgeable(state, start, end, value == PURGEABLE_STATE_DONTNEED)
        }
        _ => true,
    };
    let mut mappings = state.mappings.clone();
    let mappings_changed = match advice.advice {
        // madvise_preferred_mem_loc: "TODO: Extend attributes to bo based
        // vmas"; madvise_atomic: nothing NARF stores for a buffer VMA.
        Advice::PreferredLoc { .. } | Advice::Atomic(_) | Advice::Purgeable { .. } => false,
        Advice::Pat(pat) => advise_mappings(&mut mappings, start, end, pat)?,
    };
    let changed = advise_mirrors(&mut mirrors, start, end, advice.advice)?;
    if mappings_changed {
        mappings.sort_unstable_by_key(|m| m.va);
        state.publish(mappings);
    }
    if let Some(svm) = &vm.svm {
        if !changed.is_empty() {
            svm.set_vmas(state, mirrors.into());
        }
        // xe_vm_invalidate_madvise_range: zap the changed mirror parts.
        for (start, end) in changed {
            svm.zap(state, start, end);
        }
    }
    Ok(retained)
}

/// Global-reclaim + advertisement decision (#3510 remainder): the
/// same-open shrinker is merged; `HAS_PURGING_SUPPORT` may be
/// advertised only when the xe path shrinks under global reclaim
/// (not just same-open pressure) and VRAM/WC purge is either
/// implemented or excluded from the advertised surface. Until
/// then the flag stays clear and retained reporting stays truthful.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PurgingSupport {
    pub same_open_shrinker: bool,
    pub global_reclaim_hook: bool,
    pub vram_wc_purge: bool,
}

#[cfg(test)]
pub(crate) const fn has_purging_support(s: PurgingSupport) -> bool {
    s.same_open_shrinker && s.global_reclaim_hook && s.vram_wc_purge
}

/// Whether a DONTNEED object is shrinker-eligible under global
/// reclaim: same eligibility as the same-open shrinker (unbound,
/// unpinned, sole owner, no CPU alias/import/userptr/VRAM/WC).
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PurgeEligibility {
    pub dontneed: bool,
    pub bound: bool,
    pub pinned: bool,
    pub sole_owner: bool,
    pub cpu_alias_or_import: bool,
    pub userptr: bool,
    pub vram_or_wc: bool,
}

#[cfg(test)]
pub(crate) const fn purge_eligible(e: PurgeEligibility) -> bool {
    e.dontneed
        && !e.bound
        && !e.pinned
        && e.sole_owner
        && !e.cpu_alias_or_import
        && !e.userptr
        && !e.vram_or_wc
}

/// Global-reclaim purge planner (#3510 remainder): under memory
/// pressure the shrinker walks DONTNEED objects and purges
/// eligible backing store until the target is met. Selection is
/// largest-first (fewest objects disturbed), ineligible objects
/// are never selected however large, and the plan stops as
/// soon as the target is covered -- purging more than asked
/// would destroy retained state for nothing. The caller frees
/// exactly the planned indices and reports retained=0 for them
/// on a later WILLNEED.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PurgeCandidate {
    pub bytes: u64,
    pub eligibility: PurgeEligibility,
}

/// Plan indices into `candidates` (at most `out.len()`), returns
/// (count, bytes covered). Allocation-free.
#[cfg(test)]
pub(crate) fn purge_plan(
    candidates: &[PurgeCandidate],
    target_bytes: u64,
    out: &mut [usize],
) -> (usize, u64) {
    let mut count = 0usize;
    let mut covered = 0u64;
    // Repeated largest-eligible selection; candidate sets are
    // per-open object lists, and `out` bounds the work.
    while covered < target_bytes && count < out.len() {
        let mut best: Option<usize> = None;
        for (i, c) in candidates.iter().enumerate() {
            if !purge_eligible(c.eligibility) || c.bytes == 0 {
                continue;
            }
            if out[..count].contains(&i) {
                continue;
            }
            if best.is_none_or(|b| c.bytes > candidates[b].bytes) {
                best = Some(i);
            }
        }
        let Some(i) = best else { break };
        out[count] = i;
        count += 1;
        covered = covered.saturating_add(candidates[i].bytes);
    }
    (count, covered)
}

#[cfg(test)]
mod purge_plan_tests {
    use super::*;
    fn cand(bytes: u64, eligible: bool) -> PurgeCandidate {
        PurgeCandidate {
            bytes,
            eligibility: PurgeEligibility {
                dontneed: eligible,
                sole_owner: true,
                ..PurgeEligibility::default()
            },
        }
    }
    #[test]
    fn largest_eligible_first_and_stops_at_target() {
        let cs = [
            cand(10, true),
            cand(100, false),
            cand(50, true),
            cand(30, true),
        ];
        let mut out = [0usize; 4];
        let (n, bytes) = purge_plan(&cs, 60, &mut out);
        assert_eq!(&out[..n], &[2, 3]);
        assert_eq!(bytes, 80);
        let (n, bytes) = purge_plan(&cs, 10_000, &mut out);
        assert_eq!(n, 3);
        assert_eq!(bytes, 90);
    }
}
