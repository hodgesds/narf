// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `DRM_IOCTL_AMDGPU_CTX` — `amdgpu_ctx_ioctl` (`amdgpu_ctx.c`).
//!
//! A submission context. Mesa allocates one per GL/Vulkan context and names it
//! on every `AMDGPU_CS`, so this is the last ioctl between opening the device
//! and submitting work. A context carries a scheduling priority, a reset
//! history, and a stable-power-state request.
//!
//! Contexts are per-open, like GEM handles and the address space, because they
//! are per-`drm_file` in Linux — `fpriv->ctx_mgr`. A context id from one client
//! must not name another's.
//!
//! Native AMD queues schedule ready context heads and preserve FIFO on each
//! entity. Context priority is currently recorded and reported.
//!
//! `QUERY_STATE` / `QUERY_STATE2` report a GPU recovery completed since the
//! context was created ([`recoveries`]): QUERY_STATE answers `UNKNOWN_RESET`
//! once per reset, QUERY_STATE2 sets `RESET`. A mode 1 reset loses VRAM
//! ([`vram_losses`]): QUERY_STATE2 adds `VRAMLOST` and the context runs no
//! more jobs. Phoenix's mode 2 reset keeps VRAM, and a context that had no
//! unfinished job goes on, as in Linux.
//! LINUX-GAP: Raphael's mode 2 reset counts as a loss.
//!
//! A context's [`Health`] records whether one of its jobs hung on a ring (it
//! is guilty) or was abandoned behind another's hang. Linux reads that from
//! its entities' last errors (`drm_sched_entity_error`): `AMDGPU_CS` on such
//! a context fails with the error, QUERY_STATE answers `UNKNOWN_RESET` once
//! (Linux's ring reset bumps `gpu_reset_counter`), and QUERY_STATE2 reports
//! RESET, plus GUILTY for a hang of its own. A ring reset loses no VRAM.
//! Phoenix counts its ring resets like recoveries, as Linux does, so every
//! context sees RESET.
//! LINUX-GAP: the other owners do not. There a context with no job on the ring
//! that hung sees no RESET.
//!
//! While a reset of the whole GPU runs ([`InReset`]), QUERY_STATE2 adds
//! `RESET_IN_PROGRESS`, so that a client can wait before it starts again.
//!
//! LINUX-GAP: no hang count, and no RAS CE/UE counters.
//!
//! LINUX-GAP: `SET_STABLE_PSTATE` validates and records, but does not reach the
//! SMU. Pinning the shader clock is what `AMDGPU_CTX_STABLE_PSTATE_PEAK` asks
//! for and it needs an SMU message this driver does not send yet; a client
//! reading the state back sees what it set, which is what the GET op is for,
//! but the hardware clock does not change.

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use narf_filesystem::FsError;
use narf_lib::sync::SharedRegistryLock;

use crate::amdgpu_uapi as uapi;
use crate::drm_ioctl_bridge::{copy_in, copy_out};
use crate::drm_uapi;

/// `CAP_SYS_NICE` — raising a context above NORMAL priority is the same
/// authority as raising a thread's scheduling priority, which is what Linux
/// asks for.
const CAP_SYS_NICE: u32 = 23;

/// One submission context.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Context {
    /// The priority it was created with, after the UNSET/garbage fixup.
    pub priority: i32,
    /// `AMDGPU_CTX_STABLE_PSTATE_*` as last set.
    pub stable_pstate: u32,
    /// GPU recoveries completed when the context was created
    /// (`ctx->reset_counter`).
    pub reset_epoch: u64,
    /// Recoveries already reported by `QUERY_STATE` (`reset_counter_query`).
    pub reset_queried: u64,
    /// The context's own failed job was reported by `QUERY_STATE`: Linux
    /// resets that ring and bumps `gpu_reset_counter` (amdgpu_job.c,
    /// amdgpu_ring.c), which QUERY_STATE reports once, as for a recovery.
    pub hang_reported: bool,
}

/// GPU recoveries completed since boot (`gpu_reset_counter`), with Phoenix's
/// ring resets.
/// LINUX-GAP: this historical counter is global, not per DRM card.
pub fn recoveries() -> u64 {
    crate::amdgpu_navi22_recovery::recoveries()
        .wrapping_add(crate::amdgpu_navi48_platform::recoveries())
        .wrapping_add(crate::amdgpu_platform::recoveries())
}

/// The recoveries among [`recoveries`] after which clients start again
/// (`vram_lost_counter`).
pub fn vram_losses() -> u64 {
    crate::amdgpu_navi22_recovery::recoveries()
        .wrapping_add(crate::amdgpu_navi48_platform::recoveries())
        .wrapping_add(crate::amdgpu_platform::vram_losses())
}

static RESETS_RUNNING: AtomicU32 = AtomicU32::new(0);
/// `reset_domain->in_gpu_reset`: held from before the first job is given up
/// until the GPU is back or lost. A ring reset does not take it.
/// LINUX-GAP: like [`recoveries`] this is global, not per DRM card.
pub(crate) struct InReset(());
impl InReset {
    pub(crate) fn begin() -> Self {
        RESETS_RUNNING.fetch_add(1, Ordering::AcqRel);
        Self(())
    }
}
impl Drop for InReset {
    fn drop(&mut self) {
        RESETS_RUNNING.fetch_sub(1, Ordering::AcqRel);
    }
}
/// `amdgpu_in_reset`.
pub(crate) fn in_reset() -> bool {
    RESETS_RUNNING.load(Ordering::Acquire) != 0
}

/// What became of a context's jobs: the engine records a hang here, and
/// the context's later submissions and queries read it.
#[derive(Debug)]
pub struct Health {
    status: AtomicU8,
    /// [`vram_losses`] when the context was created.
    vram_losses: u64,
    timeline_base: u64,
    lanes: crate::amdgpu_cs::LaneTails,
}

// Virtio names a fence by (context << 32 | ring index). Reserve bit 31
// of the low word for AMD and leave bit 63 clear for sync_file contexts.
// Each allocation covers all 16 ring IDs in both the single and gang queues.
static NEXT_ENTITY: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
impl Default for Health {
    fn default() -> Self {
        let base = NEXT_ENTITY
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < 1 << 62).then_some(n + 32)
            })
            .expect("exhausted AMD fence contexts");
        Self {
            status: AtomicU8::new(HEALTHY),
            vram_losses: vram_losses(),
            timeline_base: ((base & !0x7fff_ffff) << 1) | (1 << 31) | (base & 0x7fff_ffff),
            lanes: Default::default(),
        }
    }
}

const HEALTHY: u8 = 0;
const CANCELED: u8 = 1;
const GUILTY: u8 = 2;

impl Health {
    pub(crate) fn timeline(&self, ring: u32, gang: bool) -> u64 {
        self.timeline_base + u64::from(ring & 15) + 16 * u64::from(gang)
    }
    pub(crate) fn lanes(&self) -> &crate::amdgpu_cs::LaneTails {
        &self.lanes
    }
    /// Whether a reset lost VRAM since the context was created
    /// (`amdgpu_vm_generation`). Checked again under the GPU owner lock so a
    /// submission waiting through reset cannot use lost VRAM.
    pub(crate) fn lost_vram(&self) -> bool {
        self.vram_losses != vram_losses()
    }
    /// A job of this context hung (`-ETIME`): it is guilty.
    pub fn mark_guilty(&self) {
        self.status.store(GUILTY, Ordering::Release);
    }

    /// A job of this context was abandoned behind another's hang
    /// (`-ECANCELED`); guilt, once recorded, stays.
    pub fn mark_canceled(&self) {
        let _ =
            self.status
                .compare_exchange(HEALTHY, CANCELED, Ordering::AcqRel, Ordering::Acquire);
    }

    /// The error the context's jobs ended with, which its next
    /// submission fails with.
    pub fn error(&self) -> Option<FsError> {
        match self.status.load(Ordering::Acquire) {
            GUILTY => Some(FsError::TimedOut),
            CANCELED => Some(FsError::Canceled),
            _ => None,
        }
    }
}

/// Contexts by id, each with its health.
type Contexts = crate::tcb_map::TcbSortedMap<u32, (Context, narf_lib::tcb_arena::TcbArc<Health>)>;

/// Per-open context table (`fpriv->ctx_mgr`).
#[derive(Debug)]
pub struct CtxState {
    contexts: SharedRegistryLock<Option<Contexts>>,
    next_id: AtomicU32,
    pub(crate) jobs: crate::amdgpu_cs::History,
}

impl Default for CtxState {
    fn default() -> Self {
        Self::new()
    }
}

impl CtxState {
    pub const fn new() -> Self {
        CtxState {
            contexts: SharedRegistryLock::new(None),
            jobs: crate::amdgpu_cs::History::new(),
            // Linux allocates from `xa_limit_32b`, which starts at 0. Start at
            // 1 so a zeroed `ctx_id` in a request cannot name a live context
            // by accident — a client that forgot to set it gets ENOENT rather
            // than someone's first context.
            next_id: AtomicU32::new(1),
        }
    }

    pub fn get(&self, id: u32) -> Option<Context> {
        self.contexts
            .lock()
            .as_ref()
            .and_then(|m| m.get(&id).map(|(c, _)| *c))
    }

    /// Context `id`'s health, which its jobs report to.
    pub fn health(&self, id: u32) -> Option<narf_lib::tcb_arena::TcbArc<Health>> {
        self.contexts
            .lock()
            .as_ref()
            .and_then(|m| m.get(&id).map(|(_, h)| h.clone()))
    }

    pub fn count(&self) -> usize {
        self.contexts.lock().as_ref().map_or(0, |m| m.len())
    }

    pub(crate) fn alloc(&self, priority: i32) -> Result<u32, FsError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            return Err(FsError::NoSpace);
        }
        let context = (
            Context {
                priority,
                stable_pstate: uapi::AMDGPU_CTX_STABLE_PSTATE_NONE,
                reset_epoch: recoveries(),
                reset_queried: recoveries(),
                hang_reported: false,
            },
            narf_lib::tcb_arena::TcbArc::new(Health::default()),
        );
        let mut g = self.contexts.lock();
        let contexts = g.get_or_insert_with(crate::tcb_map::TcbSortedMap::new);
        contexts.try_reserve(1).map_err(|()| FsError::OutOfMemory)?;
        contexts.insert(id, context);
        Ok(id)
    }

    fn free(&self, id: u32) -> Result<(), FsError> {
        let mut g = self.contexts.lock();
        let removed = g.as_mut().and_then(|m| m.remove(&id));
        drop(g);
        match removed {
            Some(_) => {
                self.jobs.forget(id);
                Ok(())
            }
            // amdgpu_ctx_free: `return ctx ? 0 : -EINVAL`.
            None => Err(FsError::InvalidData),
        }
    }

    fn query_reset(&self, id: u32) -> Result<u32, FsError> {
        let mut g = self.contexts.lock();
        let (ctx, health) = g
            .as_mut()
            .and_then(|m| m.get_mut(&id))
            // amdgpu_ctx_query: an unknown id is -EINVAL.
            .ok_or(FsError::InvalidData)?;
        // amdgpu_ctx_query: UNKNOWN_RESET exactly once per move of the
        // device reset counter since this context last asked, then
        // NO_RESET. A hang of one of its jobs is such a move (Linux resets
        // the ring and bumps gpu_reset_counter); it too reports once.
        let now = recoveries();
        let hang = health.error().is_some() && !ctx.hang_reported;
        let status = if ctx.reset_queried == now && !hang {
            uapi::AMDGPU_CTX_NO_RESET
        } else {
            uapi::AMDGPU_CTX_UNKNOWN_RESET
        };
        ctx.reset_queried = now;
        ctx.hang_reported |= health.error().is_some();
        Ok(status)
    }

    fn set_pstate(&self, id: u32, pstate: u32) -> Result<(), FsError> {
        let mut g = self.contexts.lock();
        // amdgpu_ctx_stable_pstate: an unknown id is -EINVAL.
        let map = g.as_mut().ok_or(FsError::InvalidData)?;
        let (ctx, _) = map.get_mut(&id).ok_or(FsError::InvalidData)?;
        ctx.stable_pstate = pstate;
        Ok(())
    }
}

/// `amdgpu_ctx_priority_is_valid` — the five defined levels.
///
/// Anything else, `AMDGPU_CTX_PRIORITY_UNSET` included, is NOT an error.
/// Linux's comment says why: "For backwards compatibility, we need to accept
/// ioctls with garbage in the priority field", and such a request is treated as
/// NORMAL. Rejecting it would break clients that never initialised the field.
fn priority_is_valid(priority: i32) -> bool {
    matches!(
        priority,
        uapi::AMDGPU_CTX_PRIORITY_VERY_LOW
            | uapi::AMDGPU_CTX_PRIORITY_LOW
            | uapi::AMDGPU_CTX_PRIORITY_NORMAL
            | uapi::AMDGPU_CTX_PRIORITY_HIGH
            | uapi::AMDGPU_CTX_PRIORITY_VERY_HIGH
    )
}

/// `amdgpu_ctx_priority_permit`.
///
/// NORMAL and below are open to everyone. Above it needs CAP_SYS_NICE, or for
/// the caller to be the current DRM master — a compositor may prioritise its
/// own work without holding a capability, which is the case the master arm
/// exists for.
fn priority_permitted(priority: i32, is_master: bool) -> bool {
    if priority <= uapi::AMDGPU_CTX_PRIORITY_NORMAL {
        return true;
    }
    if narf_filesystem::caller_capable(CAP_SYS_NICE) {
        return true;
    }
    is_master
}

/// `DRM_IOCTL_AMDGPU_CTX` for one open.
///
/// `is_master` is `drm_is_current_master(filp)` — whether THIS open holds DRM
/// master, not whether the device has one.
pub fn dispatch(cmd: u32, arg: usize, state: &CtxState, is_master: bool) -> Result<u64, FsError> {
    if drm_uapi::ioc_nr(cmd) != drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_CTX {
        return Err(FsError::Unsupported);
    }
    // `union drm_amdgpu_ctx`: in { op u32, flags u32, ctx_id u32, priority i32 }
    // overlaying `union drm_amdgpu_ctx_out`, whose own three arms — alloc (8),
    // state (16), pstate (8) — likewise overlap, making it 16. Both the in and
    // out arms are therefore 16 bytes, and so is the whole union: a conforming
    // client allocates exactly that much.
    let size = core::mem::size_of::<uapi::DrmAmdgpuCtx>();
    // SAFETY: `arg` is the ioctl pointer the trap layer validated (or
    // kernel-owned on the test path); `copy_in` bounds-checks and brackets it.
    let bytes = unsafe { copy_in(arg, size)? };
    let op = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let ctx_id = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let raw_priority = i32::from_le_bytes(bytes[12..16].try_into().unwrap());

    // The fixup happens BEFORE the op dispatch, so a garbage priority on a
    // FREE or QUERY is equally harmless.
    let priority = if priority_is_valid(raw_priority) {
        raw_priority
    } else {
        uapi::AMDGPU_CTX_PRIORITY_NORMAL
    };

    // Every op but SET_STABLE_PSTATE requires `flags` to be zero. That is the
    // forward-compatibility rule: a client setting an unknown flag must be
    // refused, not silently served without the behaviour it asked for.
    let mut out = [0u8; core::mem::size_of::<uapi::DrmAmdgpuCtxOut>()];
    match op {
        uapi::AMDGPU_CTX_OP_ALLOC_CTX => {
            if flags != 0 {
                return Err(FsError::InvalidData);
            }
            if !priority_permitted(priority, is_master) {
                return Err(FsError::PermissionDenied);
            }
            let id = state.alloc(priority)?;
            // `out.alloc.ctx_id` is the first word of the out arm.
            out[0..4].copy_from_slice(&id.to_le_bytes());
        }
        uapi::AMDGPU_CTX_OP_FREE_CTX => {
            if flags != 0 {
                return Err(FsError::InvalidData);
            }
            state.free(ctx_id)?;
            return Ok(0);
        }
        uapi::AMDGPU_CTX_OP_QUERY_STATE => {
            if flags != 0 {
                return Err(FsError::InvalidData);
            }
            // amdgpu_ctx_query: UNKNOWN_RESET once per new reset (a
            // recovery, or a hang of one of its jobs), then NO_RESET.
            let status = state.query_reset(ctx_id)?;
            // `out.state { flags u64, hangs u32, reset_status u32 }`.
            out[12..16].copy_from_slice(&status.to_le_bytes());
        }
        uapi::AMDGPU_CTX_OP_QUERY_STATE2 => {
            if flags != 0 {
                return Err(FsError::InvalidData);
            }
            // The context must exist: amdgpu_ctx_query2 returns -EINVAL for
            // an unknown id rather than a zeroed answer that reads healthy.
            let ctx = state.get(ctx_id).ok_or(FsError::InvalidData)?;
            let health = state.health(ctx_id);
            let error = health.as_ref().and_then(|h| h.error());
            // amdgpu_ctx_query2: a recovery since creation reset the GPU, and
            // may have lost VRAM; a hang of the context's own job on a ring
            // reset that ring, and made it guilty.
            let mut f = 0u64;
            if ctx.reset_epoch != recoveries() {
                f |= u64::from(uapi::AMDGPU_CTX_QUERY2_FLAGS_RESET);
            }
            if health.is_some_and(|h| h.lost_vram()) {
                f |= u64::from(uapi::AMDGPU_CTX_QUERY2_FLAGS_VRAMLOST);
            }
            if error.is_some() {
                f |= u64::from(uapi::AMDGPU_CTX_QUERY2_FLAGS_RESET);
            }
            if error == Some(FsError::TimedOut) {
                f |= u64::from(uapi::AMDGPU_CTX_QUERY2_FLAGS_GUILTY);
            }
            if in_reset() {
                f |= u64::from(uapi::AMDGPU_CTX_QUERY2_FLAGS_RESET_IN_PROGRESS);
            }
            out[0..8].copy_from_slice(&f.to_le_bytes());
        }
        uapi::AMDGPU_CTX_OP_GET_STABLE_PSTATE => {
            if flags != 0 {
                return Err(FsError::InvalidData);
            }
            // amdgpu_ctx_stable_pstate: an unknown id is -EINVAL.
            let ctx = state.get(ctx_id).ok_or(FsError::InvalidData)?;
            // `out.pstate.flags` is a u32 in the first word of the out arm.
            out[0..4].copy_from_slice(&ctx.stable_pstate.to_le_bytes());
        }
        uapi::AMDGPU_CTX_OP_SET_STABLE_PSTATE => {
            // This is the one op that takes flags, and it takes only the
            // pstate field of them.
            if flags & !uapi::AMDGPU_CTX_STABLE_PSTATE_FLAGS_MASK != 0 {
                return Err(FsError::InvalidData);
            }
            let pstate = flags & uapi::AMDGPU_CTX_STABLE_PSTATE_FLAGS_MASK;
            // The mask is 4 bits but only 0..=PEAK are defined, so the range
            // check is separate from the mask check.
            if pstate > uapi::AMDGPU_CTX_STABLE_PSTATE_PEAK {
                return Err(FsError::InvalidData);
            }
            state.set_pstate(ctx_id, pstate)?;
            return Ok(0);
        }
        _ => return Err(FsError::InvalidData),
    }
    // SAFETY: `arg` as above; the out arm overlays the in arm at offset zero
    // and is the same 16 bytes, so this writes within the buffer `copy_in`
    // already validated.
    unsafe { copy_out(arg, &out)? };
    Ok(0)
}
