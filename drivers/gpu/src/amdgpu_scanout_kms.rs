// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Exact amdgpu prepare_fb targets, decoded once before any async work.
//! Placement admission spans target resolution, migration and the commit's
//! pin handoff; the KMS spinlock is held only for snapshots and commit.
//! While a GPU reset holds that admission, pins stand in for it.
use super::*;
#[cfg(feature = "amdgpu")]
use crate::amdgpu_gem::{GemObject, GemState};
#[cfg(feature = "amdgpu")]
type ModeState =
    narf_lib::tcb_arena::TcbArc<narf_lib::sync::IrqSafeSpinLock<crate::drm::card::Card>>;
#[cfg(feature = "amdgpu")]
type Events = narf_lib::sync::IrqSafeSpinLock<crate::drm::card::DrmEventQueue>;
#[cfg(feature = "amdgpu")]
type OutFences = narf_lib::sync::IrqSafeSpinLock<Vec<(u64, u64)>>;

#[cfg(feature = "amdgpu")]
#[derive(Debug)]
struct OwnedAtomic {
    flags: u32,
    user_data: u64,
    objects: Vec<u32>,
    counts: Vec<u32>,
    props: Vec<u32>,
    values: Vec<u64>,
}
#[cfg(feature = "amdgpu")]
impl OwnedAtomic {
    fn request(&self) -> AtomicRequest<'_> {
        AtomicRequest {
            flags: self.flags,
            user_data: self.user_data,
            objects: &self.objects,
            prop_counts: &self.counts,
            props: &self.props,
            values: &self.values,
        }
    }
}

// User pointers are copied only here, before acquiring placement admission.
// All later target selection and commit use these owned bytes, never arg.
#[cfg(feature = "amdgpu")]
enum Request {
    Atomic(OwnedAtomic),
    SetCrtc(DrmModeCrtcUapi, Option<u32>),
    PageFlip(DrmModePageFlipUapi),
    SetPlane(Vec<u8>),
    Cursor(LegacyCursor, Option<narf_lib::tcb_arena::TcbArc<GemObject>>),
    Property {
        object: u32,
        kind: u32,
        prop: u32,
        value: u64,
    },
}

pub(super) fn copy_setcrtc(arg: usize) -> Result<(DrmModeCrtcUapi, Option<u32>), FsError> {
    // SAFETY: fixed integer/POD UAPI copied through bounded guarded access.
    let bytes = unsafe { copy_in(arg, core::mem::size_of::<DrmModeCrtcUapi>())? };
    // SAFETY: fully initialized bytes of exactly this repr(C) UAPI's size.
    let req = unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<DrmModeCrtcUapi>()) };
    let connector = if req.count_connectors == 1 && req.set_connectors_ptr != 0 {
        // SAFETY: the same one-connector input the synchronous handler uses.
        let ids = unsafe { copy_in(req.set_connectors_ptr as usize, 4)? };
        Some(u32::from_le_bytes(ids[..4].try_into().unwrap()))
    } else {
        None
    };
    Ok((req, connector))
}
pub(super) fn copy_page_flip(arg: usize) -> Result<DrmModePageFlipUapi, FsError> {
    // SAFETY: integer/POD UAPI; guarded access rejects invalid user memory.
    let bytes = unsafe { copy_in(arg, core::mem::size_of::<DrmModePageFlipUapi>())? };
    // SAFETY: exactly one initialized repr(C) UAPI, byte alignment allowed.
    Ok(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<DrmModePageFlipUapi>()) })
}
#[cfg(feature = "amdgpu")]
fn copy_atomic(arg: usize) -> Result<OwnedAtomic, FsError> {
    let mut req = DrmModeAtomicUapi::default();
    let len = core::mem::size_of::<DrmModeAtomicUapi>();
    if !access_ok(arg as u64, len) {
        return Err(FsError::BadAddress);
    }
    // SAFETY: the whole user header passed access_ok. The destination
    // is a live repr(C) object containing only integer fields.
    unsafe { guarded_copy(core::ptr::addr_of_mut!(req).cast(), arg as *const u8, len)? };

    // Copy directly into the owned arrays used by both TEST_ONLY and
    // commit. A short user copy leaves the vector empty and is discarded.
    //
    // SAFETY: T must be a UAPI integer accepting every bit pattern.
    unsafe fn words<T: Copy>(
        ptr: u64,
        count: usize,
        from_le: impl Fn(T) -> T,
    ) -> Result<Vec<T>, FsError> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let len = count
            .checked_mul(core::mem::size_of::<T>())
            .filter(|&n| n <= IOCTL_MAX_BUF)
            .ok_or(FsError::InvalidData)?;
        if !access_ok(ptr, len) {
            return Err(FsError::BadAddress);
        }
        let mut out = commit_vec::<T>(count)?;
        // SAFETY: capacity covers len bytes. Only a complete guarded
        // copy initializes all count integers, including unaligned input.
        unsafe {
            guarded_copy(out.as_mut_ptr().cast(), ptr as *const u8, len)?;
            out.set_len(count);
        }
        for word in &mut out {
            *word = from_le(*word);
        }
        Ok(out)
    }

    const FLAGS: u32 = 0x0001 | 0x0002 | 0x0100 | 0x0200 | 0x0400;
    if req.reserved != 0
        || req.flags & !FLAGS != 0
        || req.count_objs > 256
        || req.flags & 0x0101 == 0x0101
    {
        return Err(FsError::InvalidData);
    }
    let count = req.count_objs as usize;
    if count != 0
        && [
            req.objs_ptr,
            req.count_props_ptr,
            req.props_ptr,
            req.prop_values_ptr,
        ]
        .contains(&0)
    {
        return Err(FsError::BadAddress);
    }
    // SAFETY: object IDs and counts are u32 arrays, each bounded to 256.
    let objects = unsafe { words(req.objs_ptr, count, u32::from_le)? };
    // SAFETY: same length and integer layout as the object IDs.
    let counts = unsafe { words(req.count_props_ptr, count, u32::from_le)? };
    let total = counts
        .iter()
        .try_fold(0usize, |n, c| {
            n.checked_add(*c as usize).filter(|n| *n <= 4096)
        })
        .ok_or(FsError::OutOfMemory)?;
    // SAFETY: property IDs are u32, values are u64, both bounded to 4096.
    let (props, values) = unsafe {
        (
            words(req.props_ptr, total, u32::from_le)?,
            words(req.prop_values_ptr, total, u64::from_le)?,
        )
    };
    Ok(OwnedAtomic {
        flags: req.flags,
        user_data: req.user_data,
        objects,
        counts,
        props,
        values,
    })
}
#[cfg(feature = "amdgpu")]
impl Request {
    #[cfg(feature = "amdgpu")]
    fn copy(nr: u32, arg: usize, gem: &GemState) -> Result<Self, FsError> {
        match nr {
            0xa2 => {
                let (r, c) = copy_setcrtc(arg)?;
                Ok(Self::SetCrtc(r, c))
            }
            0xb0 => copy_page_flip(arg).map(Self::PageFlip),
            0xbc => copy_atomic(arg).map(Self::Atomic),
            0xb7 => {
                // SAFETY: fixed 48-byte SETPLANE request, guarded copy.
                Ok(Self::SetPlane(unsafe { copy_in(arg, 48)? }))
            }
            0xa3 | 0xbb => {
                // SAFETY: cursor/cursor2 fixed layouts; copy both hotspots too.
                let b = unsafe { copy_in(arg, if nr == 0xbb { 36 } else { 28 })? };
                let word = |i| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
                let r = LegacyCursor {
                    flags: word(0),
                    crtc_id: word(4),
                    position: (word(8) as i32, word(12) as i32),
                    size: (word(16), word(20)),
                    handle: word(24),
                };
                if r.flags == 0 || r.flags & !3 != 0 {
                    return Err(FsError::InvalidData);
                }
                let bo = (r.flags & 1 != 0 && r.handle != 0)
                    .then(|| gem.object_unvalidated(r.handle))
                    .flatten();
                // Native CREATE_DUMB aliases are in this same GemState.
                // An invalid own-open handle must not fall through to a
                // different open's global legacy dumb handle.
                if r.flags & 1 != 0 && r.handle != 0 && bo.is_none() {
                    return Err(FsError::NotFound);
                }
                Ok(Self::Cursor(r, bo))
            }
            0xab | 0xba => {
                // SAFETY: legacy property requests are 16 or 20 fixed bytes.
                let b = unsafe { copy_in(arg, if nr == 0xba { 20 } else { 16 })? };
                let word = |i| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
                Ok(Self::Property {
                    value: u64::from_le_bytes(b[..8].try_into().unwrap()),
                    prop: word(8),
                    object: word(12),
                    kind: if nr == 0xba {
                        word(16)
                    } else {
                        DRM_MODE_OBJECT_CONNECTOR
                    },
                })
            }
            _ => Err(FsError::Unsupported),
        }
    }
    /// `drm_atomic_crtc_set_property`: setting OUT_FENCE_PTR stores -1 there.
    /// Before the placement gate is taken, as the store may have to wait for
    /// its page.
    fn clear_out_fence(&self, mode: &ModeState, open: u64) -> Result<(), FsError> {
        let Self::Property {
            object,
            kind,
            prop: CRTC_OUT_FENCE_PTR_PROP_ID,
            value: value @ 1..,
        } = self
        else {
            return Ok(());
        };
        {
            let c = mode.lock();
            if !c.is_master(open) {
                return Err(FsError::PermissionDenied);
            }
            if set_property_object(&c, *object, *kind)? != DRM_MODE_OBJECT_CRTC {
                return Ok(());
            }
        }
        // SAFETY: original checked UAPI output; guarded copy faults cleanly.
        unsafe { copy_out(*value as usize, &(-1i32).to_le_bytes()) }
    }
    fn test_only(&self) -> bool {
        matches!(self,Self::Atomic(a) if a.flags & 0x0100 != 0)
    }
    // One final framebuffer per decoded object, including repeated IDs.
    // Allocate before taking the card lock, never during the second check.
    fn reserve_targets(&self) -> Result<Targets, FsError> {
        let count = match self {
            Self::Atomic(a) => a.objects.len(),
            Self::Cursor(r, _) if r.flags & 1 != 0 => 0,
            _ => 1,
        };
        let cursor = match self {
            Self::Cursor(_, bo) => bo.clone(),
            _ => None,
        };
        Ok(Targets {
            fbs: commit_vec(count)?,
            cursor,
        })
    }

    /// Both placement and final admission walk exactly the same inherited
    /// FB/CRTC state. No intermediate ID list is needed under the card lock.
    fn visit_fbs(
        &self,
        card: &crate::drm::card::Card,
        mut visit: impl FnMut(u32) -> Result<(), FsError>,
    ) -> Result<(), FsError> {
        let mut emit = |id| if id == 0 { Ok(()) } else { visit(id) };
        match self {
            Self::SetCrtc(r, _) => emit(r.fb_id),
            Self::PageFlip(r) => emit(r.fb_id),
            Self::SetPlane(b) => emit(u32::from_le_bytes(b[8..12].try_into().unwrap())),
            Self::Atomic(a) => atomic_fbs(card, a.request(), emit),
            Self::Property {
                object,
                kind,
                prop,
                value,
            } => {
                if set_property_object(card, *object, *kind)? != DRM_MODE_OBJECT_PLANE {
                    return Ok(());
                }
                atomic_fbs(
                    card,
                    AtomicRequest {
                        flags: 0x0400,
                        user_data: 0,
                        objects: &[*object],
                        prop_counts: &[1],
                        props: &[*prop],
                        values: &[*value],
                    },
                    emit,
                )
            }
            Self::Cursor(r, _) if r.flags & 1 == 0 => {
                if let Some(id) =
                    crate::drm_native_planes::cursor_of(card, r.crtc_id).and_then(|p| p.fb_id)
                {
                    emit(id)?;
                }
                Ok(())
            }
            Self::Cursor(_, _) => Ok(()),
        }
    }

    fn targets(
        &self,
        mut targets: Targets,
        card: &crate::drm::card::Card,
    ) -> Result<Targets, FsError> {
        self.visit_fbs(card, |id| {
            if !targets.fbs.iter().any(|(other, _)| *other == id) {
                let fb = card.framebuffer(id).map_err(|_| FsError::NotFound)?;
                let bo = fb.bo.as_ref().map(|bo| bo.object.clone());
                // Keep the capacity check adjacent to push, after the
                // atomic refcount update, so no growth path is emitted.
                if targets.fbs.len() == targets.fbs.capacity() {
                    return Err(FsError::OutOfMemory);
                }
                targets.fbs.push((id, bo));
            }
            Ok(())
        })?;
        Ok(targets)
    }
    #[cfg(feature = "amdgpu")]
    fn commit(
        &self,
        card: u32,
        mode: &ModeState,
        ctx: &DrmFileCtx,
        events: Option<&Events>,
        out: Option<&OutFences>,
        admission: Option<&CommitAdmission<'_>>,
    ) -> Result<u64, FsError> {
        match self {
            Self::Atomic(a) => {
                let result = atomic_commit(card, mode, a.request(), events, out, admission);
                if let Err(error) = &result {
                    let request = a.request();
                    note_atomic_rejection(
                        mode,
                        request.flags,
                        error,
                        request.objects,
                        request.prop_counts,
                        request.props,
                        request.values,
                    );
                }
                result
            }
            Self::SetCrtc(r, c) => handle_setcrtc_decoded(card, mode, *r, *c, admission, false),
            Self::PageFlip(r) => handle_page_flip_decoded(card, mode, *r, events, admission, false),
            Self::SetPlane(b) => handle_setplane_decoded(card, mode, b, admission, false),
            Self::Cursor(r, bo) => cursor_universal(
                card,
                mode,
                ctx,
                LegacyCursor {
                    flags: r.flags,
                    crtc_id: r.crtc_id,
                    position: r.position,
                    size: r.size,
                    handle: r.handle,
                },
                bo.clone(),
                admission,
            ),
            Self::Property {
                object,
                kind,
                prop,
                value,
            } => {
                {
                    let c = mode.lock();
                    if let Some(a) = admission {
                        a.check(&c)?;
                    }
                    set_property_object(&c, *object, *kind)?;
                }
                atomic_commit(
                    card,
                    mode,
                    AtomicRequest {
                        flags: 0x0400,
                        user_data: 0,
                        objects: &[*object],
                        prop_counts: &[1],
                        props: &[*prop],
                        values: &[*value],
                    },
                    None,
                    None,
                    admission,
                )
            }
        }
    }

    /// Reuse the commit's checks before any relocation. Atomic checks use
    /// a TEST_ONLY view of the same owned arrays; legacy paths stop at their
    /// own prepare_fb boundary. No pins, events or Card state are published.
    fn validate(
        &self,
        card: u32,
        mode: &ModeState,
        open: u64,
        events: Option<&Events>,
    ) -> Result<(), FsError> {
        let admission = CommitAdmission {
            open,
            request: self,
            targets: None,
        };
        {
            let c = mode.lock();
            admission.check(&c)?;
        }
        let test = |mut request: AtomicRequest<'_>| {
            request.flags = (request.flags | 0x100) & !1;
            atomic_commit(card, mode, request, None, None, Some(&admission)).map(|_| ())
        };
        match self {
            Self::Atomic(a) => {
                let result = test(a.request());
                // A real commit refused by its checks: name the request as
                // a refused TEST_ONLY probe is named (`commit`), with the
                // flags userspace sent. A compositor commits requests it
                // never probed (KWin's commit thread sends partial updates).
                if let Err(error) = &result {
                    let request = a.request();
                    note_atomic_rejection(
                        mode,
                        request.flags,
                        error,
                        request.objects,
                        request.prop_counts,
                        request.props,
                        request.values,
                    );
                }
                result
            }
            Self::SetCrtc(r, c) => {
                handle_setcrtc_decoded(card, mode, *r, *c, Some(&admission), true).map(|_| ())
            }
            Self::PageFlip(r) => {
                handle_page_flip_decoded(card, mode, *r, events, Some(&admission), true).map(|_| ())
            }
            Self::SetPlane(b) => {
                handle_setplane_decoded(card, mode, b, Some(&admission), true).map(|_| ())
            }
            Self::Property {
                object,
                kind,
                prop,
                value,
            } => {
                {
                    let c = mode.lock();
                    admission.check(&c)?;
                    set_property_object(&c, *object, *kind)?;
                }
                test(AtomicRequest {
                    flags: 0x400,
                    user_data: 0,
                    objects: &[*object],
                    prop_counts: &[1],
                    props: &[*prop],
                    values: &[*value],
                })
            }
            Self::Cursor(r, bo) => {
                let mut c = mode.lock();
                admission.check(&c)?;
                let crtc = c.crtc(r.crtc_id).map_err(|_| FsError::NotFound)?;
                let cursor = *crate::drm_native_planes::cursor_of(&c, r.crtc_id)
                    .ok_or(FsError::InvalidData)?;
                if r.flags == 0 || r.flags & !3 != 0 {
                    return Err(FsError::InvalidData);
                }
                if r.flags & 1 != 0 && r.handle != 0 {
                    let object = bo.as_ref().ok_or(FsError::NotFound)?;
                    let m = crate::amdgpu_dm_modifiers::FbCmd {
                        width: r.size.0,
                        height: r.size.1,
                        pixel_format: DRM_FORMAT_ARGB8888,
                        handles: [r.handle, 0, 0, 0],
                        pitches: [r.size.0.wrapping_mul(4), 0, 0, 0],
                        ..Default::default()
                    };
                    let info = crate::amdgpu_dm_modifiers::check_fb_cmd(&m)
                        .map_err(|_| FsError::InvalidData)?;
                    let modifier = crate::amdgpu_dm_modifiers::check_amdgpu_fb(
                        &m,
                        &info,
                        c.plane_formats.unwrap_or(&[]),
                        object.tiling_flags(),
                        object.flags & u64::from(crate::amdgpu_uapi::AMDGPU_GEM_CREATE_GFX12_DCC)
                            != 0,
                        object.byte_len,
                        if crate::amdgpu_native_kms::linear_gem_card(&c) {
                            let config = crate::amdgpu_info::navi22_gb_addr_config().unwrap_or(0);
                            crate::amdgpu_dm_modifiers::TilingFlags::Gfx10_3 {
                                pipes_log2: config & 0x7,
                                packers_log2: (config >> 8) & 0x7,
                            }
                        } else {
                            crate::amdgpu_dm_modifiers::TilingFlags::Gfx12
                        },
                    )
                    .map_err(|_| FsError::InvalidData)?;
                    crate::drm_native_planes::check_cursor(
                        crate::drm_native_planes::CursorFb {
                            width: r.size.0,
                            height: r.size.1,
                            pitch: m.pitches[0],
                            linear: modifier == 0,
                        },
                        (0, 0, r.size.0 << 16, r.size.1 << 16),
                        r.size,
                    )?;
                    if crtc.enabled && crtc.primary_fb.is_none() {
                        return Err(FsError::InvalidData);
                    }
                    Ok(())
                } else {
                    let fb = if r.flags & 1 == 0 { cursor.fb_id } else { None };
                    let (w, h) = fb
                        .and_then(|id| c.framebuffer(id).ok())
                        .map_or((0, 0), |f| (f.width, f.height));
                    let position = if r.flags & 2 != 0 {
                        r.position
                    } else {
                        cursor.legacy_position
                    };
                    let plane = crate::drm::atomic::PlaneState {
                        id: cursor.id,
                        crtc_id: fb.map(|_| r.crtc_id),
                        fb_id: fb,
                        crtc_x: position.0,
                        crtc_y: position.1,
                        crtc_w: w,
                        crtc_h: h,
                        src_w: w,
                        src_h: h,
                        props: Some(cursor.props),
                        ..Default::default()
                    };
                    commit_cursor_plane(card, &mut c, plane, true).map(|_| ())
                }
            }
        }
    }
}
/// The same plane state inheritance atomic_commit uses. Only FB/CRTC ids
/// affect prepare_fb's targets; the commit still checks every property.
#[cfg(feature = "amdgpu")]
fn atomic_fbs(
    card: &crate::drm::card::Card,
    req: AtomicRequest<'_>,
    mut emit: impl FnMut(u32) -> Result<(), FsError>,
) -> Result<(), FsError> {
    let mut at = 0usize;
    for (&object, &count) in req.objects.iter().zip(req.prop_counts) {
        let end = at
            .checked_add(count as usize)
            .filter(|n| *n <= req.props.len() && *n <= req.values.len())
            .ok_or(FsError::InvalidData)?;
        let primary = || {
            if !synthesized_primaries(card) {
                return None;
            }
            let index = object.checked_sub(crate::drm_native_planes::PRIMARY_PLANE_ID_BASE)?;
            let crtc = card.crtcs.get(index as usize)?;
            Some(crate::drm::atomic::PlaneState {
                id: object,
                crtc_id: Some(crtc.id),
                fb_id: crtc.primary_fb,
                ..Default::default()
            })
        };
        if let Some(mut p) = crate::drm_native_planes::plane_state(card, object).or_else(primary) {
            for (&prop, &value) in req.props[at..end].iter().zip(&req.values[at..end]) {
                if prop == PLANE_FB_ID_PROP_ID {
                    p.fb_id = (value != 0).then_some(value as u32)
                }
                if prop == PLANE_CRTC_ID_PROP_ID {
                    p.crtc_id = (value != 0).then_some(value as u32)
                }
            }
            if let (Some(fb), Some(_)) = (p.fb_id, p.crtc_id) {
                emit(fb)?;
            }
        }
        at = end;
    }
    Ok(())
}
#[cfg(feature = "amdgpu")]
struct Targets {
    fbs: Vec<(u32, Option<narf_lib::tcb_arena::TcbArc<GemObject>>)>,
    cursor: Option<narf_lib::tcb_arena::TcbArc<GemObject>>,
}
#[cfg(feature = "amdgpu")]
impl Targets {
    fn objects(&self) -> impl Iterator<Item = &narf_lib::tcb_arena::TcbArc<GemObject>> + Clone {
        self.fbs
            .iter()
            .filter_map(|(_, bo)| bo.as_ref())
            .chain(self.cursor.iter())
    }

    /// Compare the first occurrence of each ID in order, including dumb
    /// framebuffers. The card lock keeps each verified ID stable for the
    /// rest of the walk. Reuse of an ID for a different BO must still fail.
    fn recheck(&self, request: &Request, card: &crate::drm::card::Card) -> Result<(), FsError> {
        let same =
            |a: Option<&narf_lib::tcb_arena::TcbArc<GemObject>>,
             b: Option<&narf_lib::tcb_arena::TcbArc<GemObject>>| match (a, b) {
                (Some(a), Some(b)) => narf_lib::tcb_arena::TcbArc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            };
        let cursor = match request {
            Request::Cursor(_, bo) => bo.as_ref(),
            _ => None,
        };
        if !same(self.cursor.as_ref(), cursor) {
            return Err(FsError::Busy);
        }
        let mut matched = 0;
        request
            .visit_fbs(card, |id| {
                if self.fbs[..matched].iter().any(|(seen, _)| *seen == id) {
                    return Ok(());
                }
                let (expected, bo) = self.fbs.get(matched).ok_or(FsError::Busy)?;
                let fb = card.framebuffer(id).map_err(|_| FsError::Busy)?;
                if *expected != id || !same(bo.as_ref(), fb.bo.as_ref().map(|b| &b.object)) {
                    return Err(FsError::Busy);
                }
                matched += 1;
                Ok(())
            })
            .map_err(|_| FsError::Busy)?;
        if matched != self.fbs.len() {
            return Err(FsError::Busy);
        }
        Ok(())
    }
}
/// The targets of a commit, kept in VRAM until it has its own pins: by the
/// placement gate, or by pins while a GPU reset holds that gate.
#[cfg(feature = "amdgpu")]
struct Placed {
    targets: Targets,
    _gate: Option<crate::amdgpu_gem::ScanoutPreparation>,
    _pins: Vec<crate::amdgpu_gem::ScanoutPin>,
}
#[cfg(feature = "amdgpu")]
impl Request {
    /// Check the request and bring its targets into VRAM. As in Linux a GPU
    /// reset does not hold up a commit whose buffers are there already. One
    /// that has to move a buffer waits for the end of the reset.
    async fn place(
        &self,
        nr: u32,
        card: u32,
        mode: &ModeState,
        open: u64,
        events: Option<&Events>,
    ) -> Result<Placed, FsError> {
        use crate::amdgpu_cs::{lock_serving, resetting};
        let snapshot = || {
            let storage = self.reserve_targets()?;
            let c = mode.lock();
            if !c.is_master(open) {
                return Err(FsError::PermissionDenied);
            }
            self.targets(storage, &c)
        };
        let resolve = || {
            self.validate(card, mode, open, events)
                .map_err(|e| note_kms_step(nr, "validate", e))?;
            snapshot().map_err(|e| note_kms_step(nr, "targets", e))
        };
        loop {
            if resetting(card) {
                let targets = resolve()?;
                let mut pins = commit_vec(targets.objects().count())?;
                let pinned = targets.objects().try_for_each(|object| {
                    pins.push(GemObject::pin_scanout(object)?);
                    Ok::<_, FsError>(())
                });
                if pinned.is_ok() {
                    return Ok(Placed {
                        targets,
                        _gate: None,
                        _pins: pins,
                    });
                }
            }
            let mut gate = lock_serving(card)
                .await
                .map_err(|e| note_kms_step(nr, "placement-gate", e))?;
            // The extra TEST_ONLY pass protects against migrating on an
            // invalid request. If no move is needed, the real atomic commit
            // checks the complete state before reserving events or pinning.
            // On a miss, keep validation/error order and resolve again after
            // validation since another thread may have changed the planes.
            if matches!(self, Self::Atomic(_)) {
                if let Ok(targets) = snapshot() {
                    let resident = gate.try_resident_scanout(targets.objects());
                    match resident {
                        Ok(prepared) => {
                            return Ok(Placed {
                                targets,
                                _gate: Some(prepared),
                                _pins: Vec::new(),
                            })
                        }
                        Err(held) => gate = held,
                    }
                }
            }
            let targets = resolve()?;
            match crate::amdgpu_gem::prepare_scanout_locked(gate, targets.objects()).await {
                Ok(prepared) => {
                    return Ok(Placed {
                        targets,
                        _gate: Some(prepared),
                        _pins: Vec::new(),
                    });
                }
                // A reset began and stopped the move. Try again after it.
                Err(_) if resetting(card) => {}
                Err(e) => return Err(note_kms_step(nr, "prepare-scanout", e)),
            }
        }
    }
}
/// Rechecked under the actual synchronous commit's card lock, before any
/// state/event mutation. Framebuffer ownership controls close cleanup, not
/// lookup permission for an authorized DRM master.
pub(super) struct CommitAdmission<'a> {
    open: u64,
    #[cfg(feature = "amdgpu")]
    request: &'a Request,
    #[cfg(feature = "amdgpu")]
    targets: Option<&'a Targets>,
    /// No native placement admission can be constructed without its owner.
    #[cfg(not(feature = "amdgpu"))]
    _uninhabited: (core::convert::Infallible, core::marker::PhantomData<&'a ()>),
}
impl CommitAdmission<'_> {
    /// The open (DRM master) the commit is admitted for.
    pub(super) fn open(&self) -> u64 {
        self.open
    }
    pub(super) fn check(&self, card: &crate::drm::card::Card) -> Result<(), FsError> {
        if !card.is_master(self.open) {
            return Err(FsError::PermissionDenied);
        }
        #[cfg(feature = "amdgpu")]
        if let Some(targets) = self.targets {
            targets.recheck(self.request, card)?;
        }
        Ok(())
    }
}
/// Native amdgpu KMS on a user open. Unsupported cards/commands retain
/// the synchronous dispatcher. No user input is reread after migration.
#[cfg(feature = "amdgpu")]
pub(crate) async fn dispatch(
    card: u32,
    open: u64,
    cmd: u32,
    arg: usize,
    gem: &GemState,
    events: Option<&Events>,
    out: Option<&OutFences>,
) -> Option<Result<u64, FsError>> {
    let nr = drm_uapi::ioc_nr(cmd);
    if (cmd >> 8) & 0xff != u32::from(b'd')
        || !matches!(nr, 0xa2 | 0xa3 | 0xab | 0xb0 | 0xb7 | 0xba | 0xbb | 0xbc)
    {
        return None;
    }
    let mode = crate::drm_registry::mode_state(card)?;
    {
        let c = mode.lock();
        let linear = crate::amdgpu_native_kms::linear_gem_card(&c);
        if (!linear && (!c.gfx12_modifiers || c.native_planes.is_empty())) || !atomic_card(&c) {
            return None;
        }
        // The linear-primary card retains the generic legacy cursor path.
        if linear && matches!(nr, 0xa3 | 0xbb) {
            return None;
        }
        // DRM_MASTER failure precedes user-pointer validation and relocation.
        if !c.is_master(open) {
            return Some(Err(FsError::PermissionDenied));
        }
    }
    reset_invalid_line();
    let result = async {
        crate::amdgpu_gem::ensure_placement_live(card)
            .map_err(|e| note_kms_step(nr, "placement", e))?;
        let req = Request::copy(nr, arg, gem).map_err(|e| note_kms_step(nr, "copy", e))?;
        let ctx = DrmFileCtx::primary(true);
        if req.test_only() {
            // No placement admission or migration for a probe, but retain
            // the same actual-commit master check as a real request.
            let admission = CommitAdmission {
                open,
                request: &req,
                targets: None,
            };
            return req.commit(card, &mode, &ctx, events, out, Some(&admission));
        }
        req.clear_out_fence(&mode, open)
            .map_err(|e| note_kms_step(nr, "out-fence", e))?;
        let placed = req.place(nr, card, &mode, open, events).await?;
        let admission = CommitAdmission {
            open,
            request: &req,
            targets: Some(&placed.targets),
        };
        req.commit(card, &mode, &ctx, events, out, Some(&admission))
            .map_err(|e| note_kms_step(nr, "commit", e))
    }
    .await;
    Some(result)
}

/// Bring-up visibility: name the step of an amdgpu KMS request (real
/// commit, not a TEST_ONLY probe) that refused it, once per (ioctl, step,
/// error, rule), with the rule [`refused`] named and the last
/// [`invalid_at`] line. Returns the error unchanged.
#[cfg(feature = "amdgpu")]
fn note_kms_step(nr: u32, step: &'static str, error: FsError) -> FsError {
    // A refusal can itself mean allocation failed. Remember the key
    // directly instead of allocating the formatted text under a lock.
    type Key = (u32, &'static str, FsError, &'static str);
    static SEEN: narf_lib::sync::IrqSafeSpinLock<[Option<Key>; 32]> =
        narf_lib::sync::IrqSafeSpinLock::new([None; 32]);
    let why = last_refusal().unwrap_or("");
    let key = Some((nr, step, error, why));
    {
        let mut seen = SEEN.lock();
        if seen.contains(&key) {
            return error;
        }
        let Some(slot) = seen.iter_mut().find(|slot| slot.is_none()) else {
            return error;
        };
        *slot = key;
    }
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "  drm: amdgpu kms ioctl nr {nr:#x} refused at {step}: {error:?} why=\"{why}\" (last bridge line {})",
        last_invalid_line(),
    );
    error
}

#[cfg(all(feature = "kernel-test", feature = "amdgpu"))]
#[path = "amdgpu_scanout_kms_tests.rs"]
mod tests;
