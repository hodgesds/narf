// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Width-two through four GuC placement groups. MIT Linux b90c984d
//! xe_guc_submit.c::{__register_mlrc_exec_queue,wq_item_append,submit_exec_queue}
//! and xe_guc_submit_types.h. Scratch is a separate owned coherent page,
//! leaving private PPHWSP breadcrumbs/restore batches undisturbed.
use super::*;

/// The ABI reserves a cache line for the driver's go semaphore immediately
/// after the128-byte WQ descriptor. This single-use owner instead publishes
/// a final GPU join witness there; GuC never consumes the go/join semaphores.
const JOIN_DONE: u64 = 128;

pub(super) struct Lane<B: GpuBacking> {
    pub engine: Engine,
    pub placements: EngineSet,
    pub image: B,
    pub ring: B,
    pub tail: u32,
    pub runtime: job_timeout::Runtime,
    pub finished: bool,
}
pub(super) struct Group<B: GpuBacking> {
    pub children: Vec<Lane<B>>,
    pub scratch: B,
    /// Bit0 is the parent. Keep independent observations for every lane:
    /// later reset messages must not rewrite earlier timeout attribution.
    pub timeout_lanes: u8,
    pub reset_lanes: u8,
    joined: bool,
    join_deadline: Option<u64>,
}
impl<B: GpuBacking> Group<B> {
    pub fn width(&self) -> usize {
        self.children.len() + 1
    }
    pub fn backings(&self) -> impl Iterator<Item = &B> {
        core::iter::once(&self.scratch).chain(
            self.children
                .iter()
                .flat_map(|lane| [&lane.image, &lane.ring]),
        )
    }
    pub fn free<A: BootAllocator<Backing = B>>(self, allocator: &mut A) {
        for lane in self.children.into_iter().rev() {
            allocator.free(lane.ring);
            allocator.free(lane.image);
        }
        allocator.free(self.scratch);
    }
    pub fn valid_wq(&self) -> bool {
        let tail = (self.width() as u32 + 3) * 4;
        self.scratch.read32(4) == tail
            && self.scratch.read32(8) == 0
            && matches!(self.scratch.read32(12), 1 | 2)
            // Single-use WQ head is diagnostic; firmware publication may lag
            // lane stores. Deregistration+final TLB ACK revoke all references;
            // every lane's saved head/breadcrumb proves actual completion.
            && (self.scratch.read32(0) == 0 || self.scratch.read32(0) == tail)
    }
    pub fn join_complete(&self, stamp: u32) -> Result<bool, SchedulingError> {
        if !self.joined {
            return Ok(true);
        }
        match self.scratch.read32(JOIN_DONE) {
            0 => Ok(false),
            value if value == stamp => Ok(true),
            _ => Err(protocol!()),
        }
    }
    /// All payloads may have completed while the parent is still switching
    /// back in to publish its GPU fence. Bound that final hardware phase,
    /// without charging a parent semaphore wait as guilty execution time.
    pub fn waiting_for_join(&mut self, now: u64, stamp: u32) -> Result<bool, SchedulingError> {
        if self.join_complete(stamp)? {
            return Ok(false);
        }
        let deadline = *self
            .join_deadline
            .get_or_insert(now.saturating_add(TIMEOUT));
        if now >= deadline {
            return Err(SchedulingError::Timeout);
        }
        Ok(true)
    }
}

pub(super) struct Spec<'a, B: GpuBacking> {
    pub platform: GtPlatform,
    pub parent: [&'a B; 2],
    pub parent_tail: u32,
    pub parent_words: &'a mut Vec<u32>,
    pub id: u16,
    pub stamp: u32,
    pub resident: &'a ResidentBatch,
    pub user: &'a crate::intel_gpu_user::ContextClaim,
}
pub(super) fn prepare<A: BootAllocator>(
    r: &mut Resources<A>,
    mut spec: Spec<'_, A::Backing>,
) -> Result<Group<A::Backing>, SchedulingError> {
    let placements = spec
        .user
        .parallel_placements()
        .ok_or(SchedulingError::State)?;
    let addresses = spec.resident.parallel().ok_or(SchedulingError::State)?;
    if !(2..=crate::intel_gpu_user::MAX_PARALLEL_WIDTH).contains(&placements.len())
        || addresses.len() + 1 != placements.len()
    {
        return Err(SchedulingError::State);
    }
    let mut children = Vec::new();
    children
        .try_reserve_exact(placements.len() - 1)
        .map_err(|_| SchedulingError::Full)?;
    let scratch = r.allocator.alloc(1).map_err(SchedulingError::Allocation)?;
    // Install the owner before fallible lane allocation. Every partial group
    // rolls back together; no identity, WQ or firmware reference exists yet.
    let mut group = Group {
        children,
        scratch,
        timeout_lanes: 0,
        reset_lanes: 0,
        joined: spec.resident.user_fence().is_some(),
        join_deadline: None,
    };
    let result = (|| {
        for &placements in &placements[1..] {
            let engine = placements.iter().next().ok_or(SchedulingError::State)?;
            let image = r
                .allocator
                .alloc(engine.lrc_pages(spec.platform))
                .map_err(SchedulingError::Allocation)?;
            let ring = match r.allocator.alloc(2) {
                Ok(ring) => ring,
                Err(e) => {
                    r.allocator.free(image);
                    return Err(SchedulingError::Allocation(e));
                }
            };
            group.children.push(Lane {
                engine,
                placements,
                image,
                ring,
                tail: 0,
                runtime: Default::default(),
                finished: false,
            });
        }
        if group.scratch.size_pages() != 1
            || group.children.iter().any(|lane| {
                lane.image.size_pages() != lane.engine.lrc_pages(spec.platform)
                    || lane.ring.size_pages() != 2
            })
        {
            return Err(SchedulingError::Address);
        }
        for (index, backing) in group.backings().enumerate() {
            if !valid(backing)
                || !backing.coherent_for_device()
                || spec.parent.iter().any(|old| overlap(*old, backing))
                || group
                    .backings()
                    .take(index)
                    .any(|old| overlap(old, backing))
                || r.contexts
                    .iter()
                    .flat_map(Context::backings)
                    .any(|old| overlap(old, backing))
                || r.engines
                    .iter()
                    .flat_map(|e| [&e.hwsp, &e.golden])
                    .any(|old| overlap(old, backing))
                || r.seed_image
                    .as_ref()
                    .is_some_and(|old| overlap(old, backing))
                || r.slpc.as_ref().is_some_and(|old| overlap(old, backing))
            {
                return Err(SchedulingError::Address);
            }
        }
        group.scratch.zero_fill();
        for (index, lane) in group.children.iter_mut().enumerate() {
            let image = &lane.image;
            let ring = &lane.ring;
            image.zero_fill();
            ring.zero_fill();
            let golden = &state_of(&r.engines, lane.engine).golden;
            image.copy_range_from(
                REGS,
                golden,
                REGS,
                u64::from(image.size_pages()) * 4096 - REGS,
            );
            spec.user.restore_lane(image, index + 1);
            image.write32(REGS + 3 * 4, 0x00090008);
            image.write32(REGS + 5 * 4, 0);
            image.write32(REGS + 9 * 4, ring.ggtt_offset());
            image.write32(REGS + 11 * 4, 0x1001);
            // Second LRI group values (see guc_sched.rs submit_inner):
            // the header sits at 0x23 on non-Gen12 render after #1821,
            // 0x21 elsewhere. Zero its nine value slots, never the header;
            // the resident root descriptor goes in the last two values.
            let second = if lane.engine == Engine::Rcs0 && !spec.platform.is_gen12() {
                0x23
            } else {
                0x21
            };
            for slot in ((second + 2)..=(second + 18)).step_by(2) {
                image.write32(REGS + slot * 4, 0);
            }
            let root = spec.resident.space().root_descriptor();
            image.write32(REGS + (second + 16) * 4, (root >> 32) as u32);
            image.write32(REGS + (second + 18) * 4, root as u32);
            // xe_lrc_init: CTX_ASID, two dwords before CTX_PDP0_UDW.
            if spec.resident.asid() != 0 {
                image.write32(REGS + (second + 14) * 4, spec.resident.asid());
            }
            let address = (!spec.resident.skip_batch()).then_some(addresses[index]);
            let mut words = if lane.engine.is_media() {
                crate::intel_gpu_engine::media_ring(
                    lane.engine,
                    address,
                    None,
                    image.ggtt_offset(),
                    spec.stamp,
                )
            } else if lane.engine.is_copy() {
                crate::intel_gpu_engine::copy_ring(address, None, image.ggtt_offset(), spec.stamp)
            } else {
                resident_ring(
                    spec.platform,
                    true,
                    address,
                    image.ggtt_offset(),
                    spec.stamp,
                )
            };
            if lane.placements.iter().count() > 1 {
                job_timeout::setup_virtual(image, lane.engine, spec.platform);
            } else {
                job_timeout::setup(image, lane.engine, spec.platform);
            }
            job_timeout::prefix(image.ggtt_offset(), spec.stamp, lane.engine, &mut words);
            if words.len() % 2 != 0 {
                words.push(0);
            }
            lane.tail = words.len() as u32 * 4;
            if lane.tail > ring.size_pages() * 4096 {
                return Err(SchedulingError::Address);
            }
            for (i, word) in words.into_iter().enumerate() {
                ring.write32(i as u64 * 4, word);
            }
            image.write32(REGS + 7 * 4, lane.tail);
            if r.allocator.sync_for_device(image).is_err()
                || r.allocator.sync_for_device(ring).is_err()
            {
                return Err(SchedulingError::Cache);
            }
        }
        let parent_tail = if let Some(user_fence) = spec.resident.user_fence() {
            append_join(&group, &mut spec, user_fence)?;
            let tail = spec.parent_words.len() as u32 * 4;
            if tail > spec.parent[1].size_pages() * 4096 {
                return Err(SchedulingError::Address);
            }
            for (i, word) in spec.parent_words.iter().copied().enumerate() {
                spec.parent[1].write32(i as u64 * 4, word);
            }
            spec.parent[0].write32(REGS + 7 * 4, tail);
            tail
        } else {
            spec.parent_tail
        };
        //128B descriptor; go/join cachelines start zero. WQ_OFFSET1024,
        // WQ_SIZE1024. Source WQI has width+3 DW, length excludes its header.
        group.scratch.write32(12, 1);
        let header = ((group.width() as u32 + 2) << 16) | 5;
        let item = [
            header,
            spec.parent[0].ggtt_offset() | 0x119,
            u32::from(spec.id) | (parent_tail / 8) << 18,
            0,
        ];
        for (i, word) in item.into_iter().enumerate() {
            group.scratch.write32(1024 + i as u64 * 4, word);
        }
        for (index, lane) in group.children.iter().enumerate() {
            group
                .scratch
                .write32(1040 + index as u64 * 4, lane.tail / 8);
        }
        r.allocator
            .sync_for_device(&group.scratch)
            .map_err(|_| SchedulingError::Cache)?;
        fence(Ordering::Release);
        group.scratch.write32(4, (group.width() as u32 + 3) * 4);
        r.allocator
            .sync_for_device(&group.scratch)
            .map_err(|_| SchedulingError::Cache)?;
        Ok(())
    })();
    match result {
        Ok(()) => Ok(group),
        Err(e) => {
            group.free(&mut r.allocator);
            Err(e)
        }
    }
}

/// Pinned i915 intel_guc_submission.c's GGTT EQ/poll semaphore waits supply
/// the GPU join primitive; xe_ring_ops.c supplies the posted PPGTT qword
/// store and class completion flush. Every lane's ordinary breadcrumb is
/// already a cache-flushed payload witness, outside all user page tables.
/// The parent emits exactly one user store after every child witness. Its
/// second private completion distinguishes payload completion from join.
fn append_join<B: GpuBacking>(
    group: &Group<B>,
    spec: &mut Spec<'_, B>,
    fence: (u64, u64),
) -> Result<(), SchedulingError> {
    let words = &mut *spec.parent_words;
    words
        .try_reserve(group.children.len() * 4 + 32)
        .map_err(|_| SchedulingError::Full)?;
    for child in &group.children {
        words.extend_from_slice(&[
            0x0e40c002,
            spec.stamp,
            child.image.ggtt_offset() + BREADCRUMB as u32,
            0,
        ]);
    }
    words.push(0x04000000); // ARB_DISABLE only after every semaphore wait
    let copy = group.children[0].engine.simple_ring();
    if copy {
        words.extend_from_slice(&[0x13000002, 0, 0, 0]);
    }
    let (address, value) = fence;
    words.extend_from_slice(&[
        0x10200003,
        address as u32,
        (address >> 32) as u32,
        value as u32,
        (value >> 32) as u32,
    ]);
    let done = group.scratch.ggtt_offset() + JOIN_DONE as u32;
    if copy {
        words.extend_from_slice(&[0x13004002, done | 4, 0, spec.stamp]);
    } else {
        words.push(0); // qword-store alignment
        words.extend_from_slice(&[0x7a000004, 0x01104080, done, 0, spec.stamp, 0]);
    }
    words.extend_from_slice(&[0x01000000, 0x04000001, 0x02800000]);
    if words.len() % 2 != 0 {
        words.push(0);
    }
    Ok(())
}
