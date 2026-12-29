// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NUMA memory-policy steering for the frame allocator.
//!
//! Linux's `set_mempolicy(2)` / `mbind(2)` choose which NUMA node a
//! fresh page is allocated from. NARF resolves that policy here and
//! feeds a target node into the per-node buddy allocator
//! (`frame::alloc_frame_on`), so the policy is actually *enforced*,
//! not merely round-tripped.
//!
//! ## Model
//! The policy in force for a fault is a small value (mode + nodemask +
//! hard allowed-node mask)
//! published to a **per-CPU active slot** by the page-fault path right
//! before it demand-allocates. The allocator then resolves:
//!
//! - `MPOL_DEFAULT` / `MPOL_LOCAL` → the faulting CPU's local node
//!   (then nearest-by-distance fallback, the allocator's default).
//! - `MPOL_PREFERRED` → the first node in the nodemask (or local when
//!   the mask is empty), with nearest-by-distance fallback.
//! - `MPOL_PREFERRED_MANY` → the nearest node in the nodemask relative
//!   to the policy home node (or faulting CPU), then allowed fallbacks.
//! - `MPOL_BIND` → restrict strictly to the nodemask, nearest-first;
//!   only nodes in the mask are tried.
//! - `MPOL_INTERLEAVE` → the nodemask in turn, by the page's place in its
//!   mapping, with nearest-by-distance fallback to any allowed node.
//!
//! An allocation that is not a fault's own (page cache, tmpfs through a system
//! call, a copy-on-write break, `mlock` and `MAP_POPULATE`) asks the syscall
//! layer for the policy instead ([`install_policy_hook`]).
//!
//! The active slot is **per-CPU** rather than per-task so the memory
//! crate stays decoupled from the task/scheduler crates: the fault
//! path (which knows the current task's policy) installs it, the
//! allocator consumes it, and it is cleared after the fault. A task
//! that never sets a policy leaves the slot at `MPOL_DEFAULT`, which
//! reproduces today's local-first behavior exactly.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use crate::frame::{self, AllocContext, FrameAllocError, PhysFrame, MAX_NUMA_NODES};
use crate::reclaim::{Constraint, ReclaimTicket};
use crate::vmstat::PageKind;

// Every allocation in this module backs a userspace page — mempolicy is a
// userspace NUMA policy applied on the demand-fault / mlock path — so all of
// them honour the `min` watermark reserve (`AllocContext::User`). Routing
// through these thin wrappers keeps that guarantee in one place instead of
// tagging each of the many per-node attempts below.

/// Who charges the page to a memory cgroup.
#[derive(Copy, Clone)]
enum Charge {
    /// The allocator, to the current task's.
    CurrentTask,
    /// The caller, who knows whose page it is.
    ByCaller,
    /// The allocator, for a copy-on-write break, whose charge is forced.
    CowBreak,
    /// The caller, for a page allocated as the kernel's own.
    Kernel,
    /// The caller, for one that may come out of the kernel's reserve.
    KernelReserve,
}

impl Charge {
    fn context(self) -> AllocContext {
        match self {
            Charge::CurrentTask => AllocContext::User,
            Charge::ByCaller => AllocContext::UserUncharged,
            Charge::CowBreak => AllocContext::UserReserve,
            Charge::Kernel => AllocContext::KernelAboveMin,
            Charge::KernelReserve => AllocContext::Kernel,
        }
    }
}

#[inline]
fn u_alloc_on(node: usize, charge: Charge) -> Result<PhysFrame, FrameAllocError> {
    frame::alloc_frame_on_ctx(node, charge.context())
}
#[inline]
fn u_alloc_strict(
    node: usize,
    preferred: usize,
    charge: Charge,
) -> Result<PhysFrame, FrameAllocError> {
    frame::alloc_frame_on_strict_for_ctx(node, preferred, charge.context())
}
/// Linux `MPOL_*` mode values (the low bits of the mode word).
pub const MPOL_DEFAULT: u32 = 0;
pub const MPOL_PREFERRED: u32 = 1;
pub const MPOL_BIND: u32 = 2;
pub const MPOL_INTERLEAVE: u32 = 3;
pub const MPOL_LOCAL: u32 = 4;
pub const MPOL_PREFERRED_MANY: u32 = 5;
pub const MPOL_WEIGHTED_INTERLEAVE: u32 = 6;
/// Mode flags: the node mask names physical nodes, whatever the cpuset is, or
/// places in the cpuset's own set.
pub const MPOL_F_STATIC_NODES: u32 = 1 << 15;
pub const MPOL_F_RELATIVE_NODES: u32 = 1 << 14;

/// Max CPUs whose active policy we track. A CPU index at or above this
/// falls back to slot 0 (correctness-preserving).
const MAX_TRACKED_CPUS: usize = 256;

/// Per-CPU active policy: packed `(mode << 32) | nodemask_low`.
/// `u64::MAX` sentinel = "no policy installed" (treat as DEFAULT).
static ACTIVE: [AtomicU64; MAX_TRACKED_CPUS] =
    [const { AtomicU64::new(u64::MAX) }; MAX_TRACKED_CPUS];

/// Per-CPU hard node constraint, normally supplied by `cpuset.mems`.
static ACTIVE_ALLOWED: [AtomicU64; MAX_TRACKED_CPUS] =
    [const { AtomicU64::new(u64::MAX) }; MAX_TRACKED_CPUS];

/// Per-CPU BIND home node (`u32::MAX` means no override).
static ACTIVE_HOME: [AtomicU32; MAX_TRACKED_CPUS] =
    [const { AtomicU32::new(u32::MAX) }; MAX_TRACKED_CPUS];

/// Linux-compatible global weighted-interleave ratios. A weight is never
/// zero; the sysfs ABI accepts the inclusive range 1..=255.
static INTERLEAVE_WEIGHTS: [AtomicU8; MAX_NUMA_NODES] =
    [const { AtomicU8::new(1) }; MAX_NUMA_NODES];

/// HMAT-derived node bandwidth values used by automatic weighting.
static INTERLEAVE_BANDWIDTH: [AtomicU64; MAX_NUMA_NODES] =
    [const { AtomicU64::new(0) }; MAX_NUMA_NODES];

/// Linux defaults weighted interleave to automatic mode.
static INTERLEAVE_AUTO: AtomicBool = AtomicBool::new(true);

static INTERLEAVE_CONFIG_LOCK: narf_lib::sync::IrqSafeSpinLock<()> =
    narf_lib::sync::IrqSafeSpinLock::new(());

/// Interleave position published for the active fault: its page number.
static ACTIVE_INTERLEAVE_INDEX: [AtomicU64; MAX_TRACKED_CPUS] =
    [const { AtomicU64::new(0) }; MAX_TRACKED_CPUS];

#[inline]
fn cpu_slot() -> usize {
    let c = narf_lib::percpu::current_cpu();
    if c < MAX_TRACKED_CPUS {
        c
    } else {
        0
    }
}

/// A resolved NUMA policy: the low bits of `set_mempolicy`'s mode and
/// the first 64-bit word of the nodemask.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Mempolicy {
    pub mode: u32,
    pub nodemask: u64,
    /// Hard allocation boundary (for example `cpuset.mems.effective`).
    pub allowed: u64,
    /// Distance anchor for MPOL_BIND and MPOL_PREFERRED_MANY (`u32::MAX` = the
    /// CPU's own node).
    pub home_node: u32,
    /// Position in the cycle of ordinary and weighted interleave: the page's
    /// place in its mapping, or the task's sequence for a page without one.
    pub interleave_index: u64,
}

impl Mempolicy {
    pub const DEFAULT: Self = Self {
        mode: MPOL_DEFAULT,
        nodemask: 0,
        allowed: u64::MAX,
        home_node: u32::MAX,
        interleave_index: 0,
    };

    fn pack(self) -> u64 {
        ((self.mode as u64) << 32) | (self.nodemask & 0xFFFF_FFFF)
    }

    fn unpack(v: u64) -> Self {
        if v == u64::MAX {
            return Self::DEFAULT;
        }
        Self {
            mode: (v >> 32) as u32,
            nodemask: v & 0xFFFF_FFFF,
            allowed: u64::MAX,
            home_node: u32::MAX,
            interleave_index: 0,
        }
    }
}

/// Publish `policy` as the active mempolicy for the current CPU.
pub fn set_active(policy: Mempolicy) {
    let slot = cpu_slot();
    if policy == Mempolicy::DEFAULT {
        // The packed sentinel is the publication point for the default
        // policy. Side fields may retain an older custom policy because
        // `active` ignores them whenever it observes this value.
        ACTIVE[slot].store(u64::MAX, Ordering::Release);
        return;
    }
    ACTIVE_ALLOWED[slot].store(policy.allowed, Ordering::Release);
    ACTIVE_HOME[slot].store(policy.home_node, Ordering::Release);
    ACTIVE_INTERLEAVE_INDEX[slot].store(policy.interleave_index, Ordering::Release);
    ACTIVE[slot].store(policy.pack(), Ordering::Release);
}

/// Reset the current CPU's active policy to `MPOL_DEFAULT`.
pub fn clear_active() {
    let slot = cpu_slot();
    // `set_active` publishes side fields before the packed policy and
    // `active` consults them only after acquiring a non-sentinel value.
    // Retaining stale side fields is therefore safe and avoids three stores
    // on every ordinary demand-fault return.
    ACTIVE[slot].store(u64::MAX, Ordering::Release);
}

/// The current CPU's active policy (DEFAULT when none installed).
pub fn active() -> Mempolicy {
    let slot = cpu_slot();
    let packed = ACTIVE[slot].load(Ordering::Acquire);
    if packed == u64::MAX {
        return Mempolicy::DEFAULT;
    }
    let mut policy = Mempolicy::unpack(packed);
    policy.allowed = ACTIVE_ALLOWED[slot].load(Ordering::Acquire);
    policy.home_node = ACTIVE_HOME[slot].load(Ordering::Acquire);
    policy.interleave_index = ACTIVE_INTERLEAVE_INDEX[slot].load(Ordering::Acquire);
    policy
}

/// Lowest set node index in `mask`, or `None` for an empty mask.
fn first_node(mask: u64) -> Option<usize> {
    if mask == 0 {
        None
    } else {
        Some(mask.trailing_zeros() as usize)
    }
}

/// The node of `mask` nearest to `anchor`, `anchor` itself when it is in the
/// mask; `None` for an empty mask.
pub fn nearest_node(mask: u64, anchor: usize) -> Option<usize> {
    (0..MAX_NUMA_NODES)
        .filter(|node| (mask >> node) & 1 != 0)
        .min_by_key(|&node| distance_key(anchor, node))
}

/// What orders nodes by how near they are to `anchor`.
fn distance_key(anchor: usize, node: usize) -> (bool, u32, usize) {
    let from = anchor.min(MAX_NUMA_NODES - 1);
    (node != anchor, frame::node_distance(from, node), node)
}

/// Resolve an ordinary interleave sequence position.
fn interleave_pick(mask: u64, index: u64) -> usize {
    if mask == 0 {
        return 0;
    }
    let popcount = mask.count_ones();
    let idx = index % popcount as u64;
    let mut seen = 0u32;
    for bit in 0..MAX_NUMA_NODES as u32 {
        if (mask >> bit) & 1 != 0 {
            if seen as u64 == idx {
                return bit as usize;
            }
            seen += 1;
        }
    }
    0
}

pub(crate) fn next_interleave_node(mask: u64, index: u64) -> usize {
    interleave_pick(mask, index)
}

/// Return the configured global weighted-interleave weight for `node`.
pub fn interleave_weight(node: usize) -> Option<u8> {
    INTERLEAVE_WEIGHTS
        .get(node)
        .map(|weight| weight.load(Ordering::Acquire))
}

/// Set one node's global weighted-interleave weight.
pub fn set_interleave_weight(node: usize, weight: u8) -> Result<(), ()> {
    if weight == 0 {
        return Err(());
    }
    let Some(slot) = INTERLEAVE_WEIGHTS.get(node) else {
        return Err(());
    };
    let _guard = INTERLEAVE_CONFIG_LOCK.lock();
    slot.store(weight, Ordering::Release);
    INTERLEAVE_AUTO.store(false, Ordering::Release);
    Ok(())
}

/// Whether HMAT-derived automatic weighting is enabled.
pub fn interleave_auto() -> bool {
    INTERLEAVE_AUTO.load(Ordering::Acquire)
}

/// Publish a node's real HMAT bandwidth coordinate. Zero means unknown.
pub fn set_interleave_bandwidth(node: usize, bandwidth: u64) -> Result<(), ()> {
    let Some(slot) = INTERLEAVE_BANDWIDTH.get(node) else {
        return Err(());
    };
    let _guard = INTERLEAVE_CONFIG_LOCK.lock();
    slot.store(bandwidth, Ordering::Release);
    if interleave_auto() {
        recompute_auto_weights()?;
    }
    Ok(())
}

/// Enable or disable HMAT-derived weights. Enabling fails when no node has
/// a usable bandwidth coordinate; disabling preserves the current weights.
pub fn set_interleave_auto(enabled: bool) -> Result<(), ()> {
    let _guard = INTERLEAVE_CONFIG_LOCK.lock();
    if enabled {
        recompute_auto_weights()?;
    }
    INTERLEAVE_AUTO.store(enabled, Ordering::Release);
    Ok(())
}

fn recompute_auto_weights() -> Result<(), ()> {
    const WEIGHTINESS: u64 = 32;
    let mut bandwidth = [0u64; MAX_NUMA_NODES];
    let mut sum = 0u64;
    for (node, value) in INTERLEAVE_BANDWIDTH.iter().enumerate() {
        bandwidth[node] = value.load(Ordering::Acquire);
        sum = sum.saturating_add(bandwidth[node]);
    }
    if sum == 0 {
        return Err(());
    }

    let mut weights = [1u8; MAX_NUMA_NODES];
    let mut gcd = 0u8;
    for node in 0..MAX_NUMA_NODES {
        if bandwidth[node] == 0 {
            continue;
        }
        let scaled = WEIGHTINESS.saturating_mul(bandwidth[node]);
        let weight = scaled.checked_div(sum).unwrap_or(0).clamp(1, 255) as u8;
        weights[node] = weight;
        gcd = if gcd == 0 {
            weight
        } else {
            gcd_u8(gcd, weight)
        };
    }
    if gcd > 1 {
        for node in 0..MAX_NUMA_NODES {
            if bandwidth[node] != 0 {
                weights[node] /= gcd;
            }
        }
    }
    for (slot, weight) in INTERLEAVE_WEIGHTS.iter().zip(weights) {
        slot.store(weight, Ordering::Release);
    }
    Ok(())
}

fn gcd_u8(mut a: u8, mut b: u8) -> u8 {
    while b != 0 {
        let remainder = a % b;
        a = b;
        b = remainder;
    }
    a
}

fn weighted_interleave_pick(mask: u64, index: u64) -> usize {
    let mut total = 0u32;
    for (node, weight) in INTERLEAVE_WEIGHTS.iter().enumerate() {
        if (mask >> node) & 1 != 0 {
            total += weight.load(Ordering::Acquire) as u32;
        }
    }
    if total == 0 {
        return 0;
    }
    let mut target = (index % total as u64) as u32;
    for (node, weight) in INTERLEAVE_WEIGHTS.iter().enumerate() {
        if (mask >> node) & 1 == 0 {
            continue;
        }
        let weight = weight.load(Ordering::Acquire) as u32;
        if target < weight {
            return node;
        }
        target -= weight;
    }
    mask.trailing_zeros() as usize
}

pub(crate) fn next_weighted_interleave_node(mask: u64, index: u64) -> usize {
    weighted_interleave_pick(mask, index)
}

/// Resolve a task-owned interleave sequence position without mutation.
pub fn interleave_node_at(mask: u64, weighted: bool, index: u64) -> usize {
    if mask == 0 {
        return 0;
    }
    if !weighted {
        let idx = index % mask.count_ones() as u64;
        let mut seen = 0u32;
        for node in 0..MAX_NUMA_NODES {
            if (mask >> node) & 1 != 0 {
                if seen as u64 == idx {
                    return node;
                }
                seen += 1;
            }
        }
        return mask.trailing_zeros() as usize;
    }
    let total: u32 = INTERLEAVE_WEIGHTS
        .iter()
        .enumerate()
        .filter(|(node, _)| (mask >> node) & 1 != 0)
        .map(|(_, weight)| weight.load(Ordering::Acquire) as u32)
        .sum();
    let mut target = (index % total as u64) as u32;
    for (node, weight) in INTERLEAVE_WEIGHTS.iter().enumerate() {
        if (mask >> node) & 1 == 0 {
            continue;
        }
        let weight = weight.load(Ordering::Acquire) as u32;
        if target < weight {
            return node;
        }
        target -= weight;
    }
    mask.trailing_zeros() as usize
}

/// Allocate one frame honoring `policy`, with `local` as the faulting
/// CPU's node (used by DEFAULT/LOCAL/PREFERRED-empty).
///
/// `policy.allowed` is always a hard boundary. MPOL_BIND further narrows
/// it to the policy nodemask; the other modes choose their preferred order
/// within the allowed set.
pub fn alloc_frame_with(policy: Mempolicy, local: usize) -> Result<PhysFrame, FrameAllocError> {
    alloc_with(policy, local, Charge::CurrentTask)
}

fn alloc_with(
    policy: Mempolicy,
    local: usize,
    charge: Charge,
) -> Result<PhysFrame, FrameAllocError> {
    let unconstrained = policy.allowed == u64::MAX;
    let all_nodes = if MAX_NUMA_NODES == 64 {
        u64::MAX
    } else {
        (1u64 << MAX_NUMA_NODES) - 1
    };
    let allowed = policy.allowed & all_nodes;
    if allowed == 0 {
        return Err(FrameAllocError::Exhausted);
    }
    let anchor = match policy.home_node {
        u32::MAX => local,
        home => home as usize,
    };
    match policy.mode {
        MPOL_BIND => alloc_bind(policy.nodemask & allowed, anchor, charge),
        MPOL_INTERLEAVE | MPOL_WEIGHTED_INTERLEAVE => {
            let mask = if policy.nodemask == 0 {
                allowed
            } else {
                policy.nodemask & allowed
            };
            let node = if policy.mode == MPOL_WEIGHTED_INTERLEAVE {
                weighted_interleave_pick(mask, policy.interleave_index)
            } else {
                interleave_pick(mask, policy.interleave_index)
            };
            // The cycle only names the node to try first: `policy_nodemask`
            // leaves the mask empty for both interleave modes, so a full node
            // spills to the nearest one of the cpuset, in the policy or not.
            let result = if unconstrained {
                alloc_preferred(node, charge)
            } else {
                alloc_preferred_within(node, allowed, charge)
            };
            if let Ok(allocated) = result {
                // SAFETY: the topology hook is provided by the kernel and
                // allocation returned a valid physical frame.
                if unsafe { frame::narf_phys_node(allocated.start_address().raw()) } == node {
                    frame::account_interleave_hit(node, 1);
                }
            }
            result
        }
        MPOL_PREFERRED => {
            let preferred = policy.nodemask & allowed;
            let node = first_node(preferred).unwrap_or(local);
            if unconstrained {
                alloc_preferred(node, charge)
            } else {
                alloc_preferred_within(node, allowed, charge)
            }
        }
        MPOL_PREFERRED_MANY => {
            alloc_preferred_many(policy.nodemask & allowed, allowed, anchor, charge)
        }
        // DEFAULT and LOCAL mean local-first, but never outside cpuset.mems.
        MPOL_LOCAL if unconstrained => alloc_preferred(local, charge),
        _ if unconstrained => u_alloc_on(local, charge),
        _ => alloc_preferred_within(local, allowed, charge),
    }
}

/// The node of `nodes` with memory that is nearest to `anchor`.
fn node_to_reclaim(nodes: u64, anchor: usize) -> Option<usize> {
    nearest_node(nodes & frame::online_node_mask(), anchor)
}

/// None of `nodes` has a page left. Ask the reclaimer of the one nearest to
/// `anchor` for one: the error carries the ticket to wait for it with
/// ([`crate::reclaim::wait_to_retry`], or a page fault's own wait), where Linux
/// reclaims from the policy's nodes inside the allocation. Without memory on
/// any of them there is nothing to wait for. When the wait is in vain, a task that
/// can have memory on `nodes` is killed; `bound`: an `MPOL_BIND` policy names them.
fn nodes_full(nodes: u64, anchor: usize, bound: bool) -> FrameAllocError {
    node_to_reclaim(nodes, anchor)
        .and_then(|node| request_ticket(node, constraint(nodes, bound)))
        .map_or(FrameAllocError::Exhausted, FrameAllocError::ReservePressure)
}

/// What an allocation is limited to that may use `nodes` (`constrained_alloc`);
/// `bound`: by an `MPOL_BIND` policy, else by the cpuset.
fn constraint(nodes: u64, bound: bool) -> Constraint {
    let online = frame::online_node_mask();
    if online & !nodes == 0 {
        Constraint::None
    } else if bound {
        Constraint::MemoryPolicy(nodes & online)
    } else {
        Constraint::Cpuset(nodes & online)
    }
}

fn request_ticket(node: usize, constraint: Constraint) -> Option<ReclaimTicket> {
    crate::reclaim::request_reclaim_ticket(node, 1, true).map(|ticket| ReclaimTicket {
        constraint,
        ..ticket
    })
}

/// A page of a file was refused, and the error has come through a filesystem,
/// which does not say why. Ask for room in the task's memory cgroup if that is
/// full, or else on the nearest node of the policy that places the page, since a
/// page freed anywhere else would not help the next try.
fn request_room(of: PolicyOf) -> Option<ReclaimTicket> {
    crate::memcg::request_reclaim_if_full().or_else(|| {
        let (node, constraint) = pressure_node(of);
        request_ticket(node, constraint)
    })
}

/// Ask for room for the page at `va` of address space `space`, whose policy is
/// the mapping's: shared memory, and a private copy of a file's page.
pub(crate) fn request_mapping_room(space: u64, va: u64) -> Option<ReclaimTicket> {
    request_room(PolicyOf::Mapping { space, va })
}

/// Ask for room for a page of a regular file's cache, which only the task's own
/// policy places ([`alloc_cache_frame`]).
pub fn request_cache_room() -> Option<ReclaimTicket> {
    // The task's own policy, without taking a turn of its interleave cycle.
    request_room(PolicyOf::File {
        file: None,
        position: 0,
    })
}

/// Ask for room for the buffer of a device that a page fault found without its
/// pages. No process is killed for it: the fault is tried again after the cycle, as
/// one is that `__GFP_RETRY_MAYFAIL` failed (`VM_FAULT_OOM`).
pub fn request_device_room() -> Option<ReclaimTicket> {
    let (node, constraint) = pressure_node(PolicyOf::File {
        file: None,
        position: 0,
    });
    crate::reclaim::request_reclaim_ticket(node, 1, false).map(|ticket| ReclaimTicket {
        constraint,
        ..ticket
    })
}

/// The node that makes room for a page of `of`, and what limits it.
fn pressure_node(of: PolicyOf) -> (usize, Constraint) {
    let policy = policy_of(of);
    let local = frame::local_node();
    let bound = policy.mode == MPOL_BIND;
    let nodes = if bound {
        policy.nodemask & policy.allowed
    } else {
        policy.allowed
    };
    let anchor = match policy.home_node {
        u32::MAX => local,
        home => home as usize,
    };
    match node_to_reclaim(nodes, anchor) {
        Some(node) => (node, constraint(nodes, bound)),
        None => (frame::reclaim_node(local), Constraint::None),
    }
}

/// The nodes that a page of `of` may come from, and the one that is tried first.
pub(crate) fn zonelist_of(of: PolicyOf) -> (usize, u64) {
    let policy = policy_of(of);
    let named = policy.nodemask & policy.allowed;
    let anchor = match policy.home_node {
        u32::MAX => frame::local_node(),
        home => home as usize,
    };
    let every = (1u64 << MAX_NUMA_NODES) - 1;
    let cycle = every & if named == 0 { policy.allowed } else { named };
    match policy.mode {
        MPOL_BIND => (anchor, named),
        MPOL_INTERLEAVE => (
            interleave_node_at(cycle, false, policy.interleave_index),
            policy.allowed,
        ),
        MPOL_WEIGHTED_INTERLEAVE => (
            interleave_node_at(cycle, true, policy.interleave_index),
            policy.allowed,
        ),
        MPOL_PREFERRED => (first_node(named).unwrap_or(anchor), policy.allowed),
        _ => (anchor, policy.allowed),
    }
}

/// `nodes` in the order Linux's zonelist of `anchor` has them: `anchor` itself,
/// then by distance.
fn nodes_by_distance(nodes: u64, anchor: usize, order: &mut [usize; MAX_NUMA_NODES]) -> &[usize] {
    let mut count = 0usize;
    for node in 0..MAX_NUMA_NODES {
        if (nodes >> node) & 1 != 0 {
            order[count] = node;
            count += 1;
        }
    }
    let order = &mut order[..count];
    order.sort_unstable_by_key(|&node| distance_key(anchor, node));
    order
}

/// The first of `nodes` above its low mark, or that is so once the task has made room
/// there (`get_page_from_freelist` at that mark, with `vm.zone_reclaim_mode`).
fn above_low(mut nodes: impl Iterator<Item = usize>, charge: Charge) -> Option<usize> {
    use crate::reclaim::{has_room, Reach};
    // What may use the reserve does not reclaim.
    let reach = (!matches!(charge, Charge::KernelReserve)).then_some(Reach::Inside);
    let mut first = None;
    nodes.find(|&node| {
        let first = *first.get_or_insert(node);
        has_room(first, node, frame::strict_zone(node), 1, reach) || frame::dma32_is_above_low(node)
    })
}

/// Take a page from the first of `nodes` that has one: one above its low mark if there
/// is any, else one above `min`. Each is given with the
/// node a hit or a miss is counted against. `bound`: see [`nodes_full`].
fn alloc_first(
    nodes: impl Iterator<Item = (usize, usize)> + Clone,
    anchor: usize,
    charge: Charge,
    bound: bool,
) -> Result<PhysFrame, FrameAllocError> {
    if let Some(node) = above_low(nodes.clone().map(|(node, _)| node), charge) {
        let mut same = nodes.clone().filter(|&(other, _)| other == node);
        let preferred = same.next().map_or(node, |(_, preferred)| preferred);
        let result = u_alloc_strict(node, preferred, charge);
        if matches!(result, Ok(_) | Err(FrameAllocError::ReservePressure(_))) {
            return result;
        }
    }
    let mut full = 0u64;
    for (node, preferred) in nodes {
        match u_alloc_strict(node, preferred, charge) {
            Ok(frame) => return Ok(frame),
            // The task's memory cgroup has no room, which is so on every node.
            Err(FrameAllocError::ReservePressure(ticket)) => {
                return Err(FrameAllocError::ReservePressure(ticket));
            }
            // This node has nothing above its reserve.
            Err(_) => full |= 1 << node,
        }
    }
    Err(nodes_full(full, anchor, bound))
}

/// The nodes of `preferred` as long as one is above `min`, without reclaim, then all of
/// `allowed`, each nearest first (`alloc_pages_preferred_many`).
fn alloc_preferred_many(
    preferred: u64,
    allowed: u64,
    anchor: usize,
    charge: Charge,
) -> Result<PhysFrame, FrameAllocError> {
    let mut order = [0usize; MAX_NUMA_NODES];
    let first = nodes_by_distance(preferred, anchor, &mut order);
    let is_above_low = |node: usize| {
        crate::reclaim::is_above_low(node, frame::strict_zone(node), 1)
            || frame::dma32_is_above_low(node)
    };
    let above = first.iter().copied().find(|&node| is_above_low(node));
    for node in above.into_iter().chain(first.iter().copied()) {
        let result = u_alloc_strict(node, node, charge);
        // As in `alloc_first`.
        if matches!(result, Ok(_) | Err(FrameAllocError::ReservePressure(_))) {
            return result;
        }
    }
    let all = nodes_by_distance(allowed, anchor, &mut order);
    alloc_first(
        all.iter().map(|&node| (node, anchor)),
        anchor,
        charge,
        false,
    )
}

/// Allocate on `node`, or else on the nearest node with room, where no cpuset
/// limits the task. The default zone's own fallback passes over a node whose
/// memory is all below 4 GiB, which a policy can name all the same.
fn alloc_preferred(node: usize, charge: Charge) -> Result<PhysFrame, FrameAllocError> {
    let online = frame::online_node_mask();
    if online == 0 || frame::strict_zone(node) == frame::default_zone() {
        u_alloc_on(node, charge)
    } else {
        alloc_preferred_within(node, online, charge)
    }
}

/// Allocate on `preferred` when allowed, then try the remaining allowed
/// nodes. Every attempt is strict so a cgroup hard boundary cannot spill.
fn alloc_preferred_within(
    preferred: usize,
    allowed: u64,
    charge: Charge,
) -> Result<PhysFrame, FrameAllocError> {
    let mut order = [0usize; MAX_NUMA_NODES];
    let nodes = nodes_by_distance(allowed, preferred, &mut order);
    alloc_first(
        nodes.iter().map(|&node| (node, preferred)),
        preferred,
        charge,
        false,
    )
}

/// MPOL_BIND: only the nodes set in `mask`, the nearest to `anchor` first: the
/// home node, or the CPU's own (`policy_nodemask`). An empty mask allocates
/// nowhere; it must not degrade to anywhere (MPOL_F_STATIC_NODES relies on it).
fn alloc_bind(mask: u64, anchor: usize, charge: Charge) -> Result<PhysFrame, FrameAllocError> {
    let mut order = [0usize; MAX_NUMA_NODES];
    let nodes = nodes_by_distance(mask, anchor, &mut order);
    let preferred = nodes.first().copied().unwrap_or(anchor);
    let nodes = nodes.iter().map(|&node| (node, preferred));
    alloc_first(nodes, anchor, charge, true)
}

/// Allocate honoring the **current CPU's active policy**. This is the
/// entry point the demand-paging fault path uses.
pub fn alloc_frame_policied(local: usize) -> Result<PhysFrame, FrameAllocError> {
    alloc_policied(local, 0, Charge::CurrentTask)
}

/// [`alloc_frame_policied`] for a page whose memory-cgroup charge the caller
/// made, or makes, itself. `ahead` is the page's distance from the faulting
/// one: a page read ahead has its own place in an interleave cycle (Linux
/// `swap_vma_readahead` counts `ilx` on).
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn alloc_frame_policied_uncharged(
    local: usize,
    ahead: u64,
) -> Result<PhysFrame, FrameAllocError> {
    alloc_policied(local, ahead, Charge::ByCaller)
}

fn alloc_policied(local: usize, ahead: u64, charge: Charge) -> Result<PhysFrame, FrameAllocError> {
    let mut policy = active();
    if policy == Mempolicy::DEFAULT {
        return u_alloc_on(local, charge);
    }
    policy.interleave_index = policy.interleave_index.wrapping_add(ahead);
    alloc_with(policy, local, charge)
}

/// Whose policy an allocation follows that is not a page fault's with a
/// published one ([`set_active`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PolicyOf {
    /// The mapping at `va` of address space `space`, else the task's own
    /// (`get_vma_policy`).
    Mapping { space: u64, va: u64 },
    /// The policy `file` has for this page of a shared-memory file, else the
    /// task's own, at this interleave position (`shmem_get_pgoff_policy`).
    File {
        file: Option<RangePolicy>,
        position: u64,
    },
    /// The task's own, for a page without a mapping: it takes the task's
    /// running interleave position (`interleave_nodes`).
    Task,
}

/// A policy as `mbind(2)` was given it: the mode with its flags, the user's
/// node mask, and the home node (`u32::MAX` for none).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RangePolicy {
    pub mode: u32,
    pub nodemask: u64,
    pub home_node: u32,
}

/// Pages `[start, end)` of a shared-memory file and their policy.
#[derive(Copy, Clone, Debug)]
struct PolicyRange {
    start: u64,
    end: u64,
    policy: RangePolicy,
}

/// The policies of a shared-memory file (Linux `struct shared_policy`), by
/// page. `mbind` of a mapping of the file sets them, every mapping of it in
/// any process follows them, and they last as long as the file does.
#[derive(Debug)]
pub struct SharedPolicy {
    /// In file order, never overlapping, and neighbours differ. A change
    /// makes a new list with interrupts on and only puts it here under the lock.
    ranges: narf_lib::sync::IrqSafeSpinLock<Option<Arc<Vec<PolicyRange>>>>,
}

/// Some file has, or had, a policy. Raised before the first one is there, and
/// never lowered.
static SHARED_POLICY_POSSIBLE: AtomicBool = AtomicBool::new(false);

/// Whether any shared-memory file can have a policy of its own: from `mbind`, or
/// from the `mpol=` option of a tmpfs mount.
#[inline]
pub fn shared_policy_possible() -> bool {
    SHARED_POLICY_POSSIBLE.load(Ordering::Acquire)
}

/// A shared-memory file cannot take another policy: there is no memory for it,
/// or the file has [`SharedPolicy::MAX_RANGES`] (`-ENOMEM`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SharedPolicyFull;

impl SharedPolicy {
    /// How many ranges with a policy of their own a file can have. Linux takes
    /// what the kernel's memory holds, at one range for each mapping that
    /// `mbind` has split, of which a process has `vm.max_map_count` (65530).
    pub const MAX_RANGES: usize = 65536;

    pub const fn new() -> Self {
        Self {
            ranges: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }

    /// The policy of page `index` (`mpol_shared_policy_lookup`).
    pub fn at(&self, index: u64) -> Option<RangePolicy> {
        let guard = self.ranges.lock();
        let ranges = guard.as_ref()?;
        let found = ranges.partition_point(|range| range.end <= index);
        ranges
            .get(found)
            .filter(|range| range.start <= index)
            .map(|range| range.policy)
    }

    /// Give pages `[start, end)` the policy `policy`, or none
    /// (`mpol_set_shared_policy`).
    pub fn set(
        &self,
        start: u64,
        end: u64,
        policy: Option<RangePolicy>,
    ) -> Result<(), SharedPolicyFull> {
        if start >= end {
            return Ok(());
        }
        if policy.is_some() {
            SHARED_POLICY_POSSIBLE.store(true, Ordering::Release);
        }
        loop {
            let old = self.ranges.lock().clone();
            let next = match &old {
                Some(ranges) => Self::with_range(ranges, start, end, policy)?,
                None => Self::with_range(&[], start, end, policy)?,
            };
            let next = (!next.is_empty()).then(|| Arc::new(next));
            let mut current = self.ranges.lock();
            let unchanged = match (current.as_ref(), old.as_ref()) {
                (Some(current), Some(old)) => Arc::ptr_eq(current, old),
                (None, None) => true,
                _ => false,
            };
            if unchanged {
                let replaced = core::mem::replace(&mut *current, next);
                // The list is freed with the lock let go.
                drop(current);
                drop(replaced);
                return Ok(());
            }
            // Another `mbind` came first: apply this one to its result.
        }
    }

    /// How many ranges of pages have a policy.
    #[doc(hidden)]
    pub fn range_count(&self) -> usize {
        self.ranges.lock().as_ref().map_or(0, |ranges| ranges.len())
    }

    /// `ranges` with `[start, end)` given to `policy`: what it overlaps is cut
    /// (`shared_policy_replace`), and equal neighbours become one.
    fn with_range(
        ranges: &[PolicyRange],
        start: u64,
        end: u64,
        policy: Option<RangePolicy>,
    ) -> Result<Vec<PolicyRange>, SharedPolicyFull> {
        let first = ranges.partition_point(|range| range.end <= start);
        let last = ranges.partition_point(|range| range.start < end);
        let cut = &ranges[first..last];
        let left = cut
            .first()
            .filter(|range| range.start < start)
            .map(|range| PolicyRange {
                end: start,
                ..*range
            });
        let right = cut
            .last()
            .filter(|range| range.end > end)
            .map(|range| PolicyRange {
                start: end,
                ..*range
            });
        let own = policy.map(|policy| PolicyRange { start, end, policy });
        let mut next: Vec<PolicyRange> = Vec::new();
        next.try_reserve_exact(ranges.len() - cut.len() + 3)
            .map_err(|_| SharedPolicyFull)?;
        next.extend_from_slice(&ranges[..first]);
        let after = ranges.get(last).copied();
        for range in [left, own, right, after].into_iter().flatten() {
            match next.last_mut() {
                Some(before) if before.end == range.start && before.policy == range.policy => {
                    before.end = range.end;
                }
                _ => next.push(range),
            }
        }
        next.extend_from_slice(ranges.get(last + 1..).unwrap_or_default());
        if next.len() > Self::MAX_RANGES {
            return Err(SharedPolicyFull);
        }
        Ok(next)
    }
}

impl Default for SharedPolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// The syscall layer's policy tables, which know the current task.
static POLICY_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the lookup of the current task's policies. It answers
/// [`Mempolicy::DEFAULT`] when neither a policy nor a cpuset applies, may be
/// called under a file's lock, and must not allocate from this module.
pub fn install_policy_hook(f: fn(PolicyOf) -> Mempolicy) {
    POLICY_HOOK.store(f as usize, Ordering::Release);
}

/// `fn(space, bottom, new_bottom)`: the stack mapping of address space `space`
/// that began at `bottom` begins at `new_bottom` now.
pub type StackGrowthHook = fn(u64, u64, u64);

static STACK_GROWTH_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install what keeps a stack's memory policy and seal with it when it grows. It is called
/// under the address space's VMA transaction.
pub fn install_stack_growth_hook(hook: StackGrowthHook) {
    STACK_GROWTH_HOOK.store(hook as usize, Ordering::Release);
}

/// Tell the syscall layer about a stack that grew ([`StackGrowthHook`]).
pub(crate) fn stack_grew(space: u64, bottom: u64, new_bottom: u64) {
    let v = STACK_GROWTH_HOOK.load(Ordering::Acquire);
    if v != 0 {
        // SAFETY: only `install_stack_growth_hook` stores here, a
        // `StackGrowthHook`.
        let hook: StackGrowthHook = unsafe { core::mem::transmute(v) };
        hook(space, bottom, new_bottom);
    }
}

fn policy_of(of: PolicyOf) -> Mempolicy {
    let v = POLICY_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Mempolicy::DEFAULT;
    }
    // SAFETY: only `install_policy_hook` stores here, a
    // `fn(PolicyOf) -> Mempolicy`.
    let f: fn(PolicyOf) -> Mempolicy = unsafe { core::mem::transmute(v) };
    f(of)
}

fn alloc_by(policy: Mempolicy, charge: Charge) -> Result<PhysFrame, FrameAllocError> {
    let local = frame::local_node();
    if policy == Mempolicy::DEFAULT {
        u_alloc_on(local, charge)
    } else {
        alloc_with(policy, local, charge)
    }
}

/// A page-cache page (Linux `filemap_alloc_folio`). It follows the task's own
/// policy even in a page fault: a range policy does not reach the cache of a
/// regular file. It leaves the kernel its reserve, and is not charged.
pub fn alloc_cache_frame() -> Result<PhysFrame, FrameAllocError> {
    let frame = alloc_by(policy_of(PolicyOf::Task), Charge::Kernel)?;
    frame::count_uncharged(frame, 0, PageKind::File);
    Ok(frame)
}

/// `1 << order` contiguous pages of page cache, by the policy of
/// [`alloc_cache_frame`]. The memory cgroup of the current task is charged for them,
/// as file pages (Linux `filemap_add_folio`). They leave the kernel its reserve with
/// [`AllocContext::KernelAboveMin`]; `Kernel` is for what the flusher reads to write
/// dirty pages out, which is how memory comes back. The caller fills them.
pub fn alloc_cache_pages(order: u8, ctx: AllocContext) -> Result<PhysFrame, FrameAllocError> {
    let frame = if order != 0 {
        alloc_cache_block(order, ctx)?
    } else if ctx == AllocContext::Kernel {
        alloc_by(policy_of(PolicyOf::Task), Charge::KernelReserve)?
    } else {
        alloc_by(policy_of(PolicyOf::Task), Charge::Kernel)?
    };
    if let Err(error) = frame::charge_frame_to_current(frame, order) {
        if order == 0 {
            frame::free_frame(frame);
        } else {
            frame::free_pages(frame, order);
        }
        return Err(error);
    }
    Ok(frame)
}

/// More than one page for [`alloc_cache_pages`]. The policy's node is asked first,
/// and a block outside a binding or the cpuset is refused, as if there were none:
/// the caller goes on without a cached block.
fn alloc_cache_block(order: u8, ctx: AllocContext) -> Result<PhysFrame, FrameAllocError> {
    let policy = policy_of(PolicyOf::Task);
    let local = frame::local_node();
    if policy == Mempolicy::DEFAULT {
        return frame::alloc_pages_on_ctx(local, order, ctx);
    }
    let nodes = policy.nodemask & policy.allowed;
    let anchor = match policy.home_node {
        u32::MAX => local,
        home => home as usize,
    };
    let (first, bound) = match policy.mode {
        MPOL_BIND => (nearest_node(nodes, anchor), nodes),
        MPOL_PREFERRED_MANY => (nearest_node(nodes, anchor), policy.allowed),
        MPOL_PREFERRED => (first_node(nodes), policy.allowed),
        MPOL_INTERLEAVE | MPOL_WEIGHTED_INTERLEAVE if nodes != 0 => {
            let weighted = policy.mode == MPOL_WEIGHTED_INTERLEAVE;
            (
                Some(interleave_node_at(nodes, weighted, policy.interleave_index)),
                policy.allowed,
            )
        }
        _ => (nearest_node(policy.allowed, local), policy.allowed),
    };
    let first = first.unwrap_or(local);
    let zone = frame::strict_zone(first);
    let block = frame::alloc_pages_on_ctx_zoned(first, zone, order, ctx)?;
    // SAFETY: the kernel provides the topology hook, and the allocation
    // returned a valid physical frame.
    let node = unsafe { frame::narf_phys_node(block.start_address().raw()) };
    if (bound >> node) & 1 == 0 {
        frame::free_pages(block, order);
        return Err(FrameAllocError::Exhausted);
    }
    Ok(block)
}

/// The page at interleave position `position` of a tmpfs file or a memfd,
/// under the policy `file` the file has for it, else the task's. The caller
/// charges it.
pub(crate) fn alloc_shmem_frame(
    file: Option<RangePolicy>,
    position: u64,
) -> Result<PhysFrame, FrameAllocError> {
    alloc_by(
        policy_of(PolicyOf::File { file, position }),
        Charge::ByCaller,
    )
}

/// The copy a write to a shared private page at `va` makes (Linux
/// `folio_prealloc` → `vma_alloc_folio`). With nothing left on the nodes the policy
/// allows it fails with the ticket of a reclaim cycle there, for which the caller
/// waits before it asks again. A memory cgroup's limit does not refuse it.
pub(crate) fn alloc_cow_frame(space: u64, va: u64) -> Result<PhysFrame, FrameAllocError> {
    alloc_by(policy_of(PolicyOf::Mapping { space, va }), Charge::CowBreak)
}

/// The page a private mapping of a file keeps at `va` of address space `space`
/// (`do_cow_fault` → `vma_alloc_folio`), charged to the current task.
pub fn alloc_private_file_frame(space: u64, va: u64) -> Result<PhysFrame, FrameAllocError> {
    alloc_demand_frame(space, va)
}

/// The page of a mapping that `mmap` fills before it is there, at interleave
/// position `position`. A new VMA has no policy of its own, so it is `own`, the
/// one a shared-memory file has for the page (`vm_ops->get_policy`), or else the
/// task's, whatever was mapped at the address before. Charged to the current task,
/// a private copy of a file's page too.
pub fn alloc_new_mapping_frame(
    own: Option<RangePolicy>,
    position: u64,
) -> Result<PhysFrame, FrameAllocError> {
    alloc_by(
        policy_of(PolicyOf::File {
            file: own,
            position,
        }),
        Charge::CurrentTask,
    )
}

/// One page of a batch that fills a mapping ahead of its faults: each goes
/// where a fault at its own address `va` would put it.
pub(crate) fn alloc_demand_frame(space: u64, va: u64) -> Result<PhysFrame, FrameAllocError> {
    alloc_by(
        policy_of(PolicyOf::Mapping { space, va }),
        Charge::CurrentTask,
    )
}

/// The anonymous page at `va` of address space `space` that a system call fills
/// without a fault. It asks for the policy here: the published one belongs to
/// the CPU, and a system call can be moved to another one meanwhile.
pub(crate) fn alloc_filled_frame(space: u64, va: u64) -> Result<PhysFrame, FrameAllocError> {
    let policy = match policy_of(PolicyOf::Mapping { space, va }) {
        Mempolicy::DEFAULT => active(),
        policy => policy,
    };
    alloc_by(policy, Charge::CurrentTask)
}

/// Run `fault`, which demand-allocates the page at `va` of address space
/// `space`, under that mapping's policy, as the page-fault path does.
pub(crate) fn with_mapping_policy<R>(space: u64, va: u64, fault: impl FnOnce() -> R) -> R {
    set_active(policy_of(PolicyOf::Mapping { space, va }));
    let result = fault();
    clear_active();
    result
}

/// A binding with every node full names the node to wait for, so that a fault
/// waits for room there and tries again. Nodes without memory give nothing to
/// wait for.
#[cfg(feature = "kernel-test")]
fn smoke_mempolicy_full_binding_waits_for_its_node() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let node = frame::online_node_mask().trailing_zeros() as usize;
    // The request stays for the node's reclaimer: a task may have joined its own
    // to it. It is for one page, and lets nobody be killed without a waiter.
    let ticket = match nodes_full(1 << node, node, true) {
        FrameAllocError::ReservePressure(ticket) => ticket,
        _ => return TestResult::Fail("a full node with memory gave no ticket"),
    };
    if ticket.node != node || ticket.memcg {
        return TestResult::Fail("the ticket is for another node, or for a cgroup");
    }
    let empty = MAX_NUMA_NODES - 1;
    if frame::node_total(empty) == 0
        && nodes_full(1 << empty, node, true) != FrameAllocError::Exhausted
    {
        return TestResult::Fail("a node without memory was asked for some");
    }
    // An OOM kill for it goes by the nodes only where there are others.
    let online = frame::online_node_mask();
    let one = online & online.wrapping_neg();
    let limited = online != one;
    if constraint(online, true) != Constraint::None
        || constraint(u64::MAX, false) != Constraint::None
        || (limited && constraint(one, true) != Constraint::MemoryPolicy(one))
        || (limited && constraint(one, false) != Constraint::Cpuset(one))
        || ticket.constraint != constraint(1 << node, true)
    {
        return TestResult::Fail("a shortage was put down to the wrong nodes");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("memory", smoke_mempolicy_full_binding_waits_for_its_node);
