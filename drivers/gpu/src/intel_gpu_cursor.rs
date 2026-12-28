// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Modified 2026-12-26: separate Intel CPU backing from requester DMA addresses.

//! Retained fixed64x64 ARGB cursor DMA. MIT Linux b90c984d intel_cursor.c:
//! i9xx_cursor_update_arm (CTL,POS,BASE ordering), intel_cursor_regs.h,
//! skl_watermark.c::skl_cursor_allocation. DSB terminal+next-vblank and live
//! cursor base/readbacks are independent of primary/GT retirement.
//!
//! Display 20 (Lunar Lake) runs the display-14 owner: intel_cursor.c has no
//! display-20 branch (`i9xx_cursor_ctl`'s ARB_SLOTS is display 13 only,
//! `CUR_FBC_CTL` ends at display 13, `HAS_HW_SAGV_WM` covers both). Its
//! private image pages take the IP's display GGTT profile
//! ([`crate::intel_gpu_scanout_io::display_pte`]: Xe2 PTEs at
//! `idx[XE_CACHE_NONE]` = PAT3, the index xe_fb_pin.c maps a cursor
//! framebuffer with) and its fault mask follows
//! `intel_display_irq.c::gen8_de_pipe_fault_mask` (display >= 20 drops both
//! PIPEDMC faults).
use crate::{
    intel_gpu::Generation,
    intel_gpu_display_resources::Profile,
    intel_gpu_dsb::Timing,
    intel_gpu_gem::{GemObject, GemState, Placement},
    intel_gpu_ggtt_ranges::{Lease, Ledger},
    intel_gpu_gtt::{PteFormat, GGTT_ARRAY_BASE},
    intel_gpu_scanout_io::{display_pat_programmed_for, display_pte_for, DisplayAccess},
};
use alloc::{sync::Arc, vec::Vec};
use narf_filesystem::FsError;
const SLOT: u64 = 64 * 64 * 4;
const BYTES: u64 = SLOT * 2;
#[derive(Clone, Copy, Debug)]
struct Target {
    slot: Option<usize>,
    x: i32,
    y: i32,
    enabled: bool,
    visible: bool,
    base: u32,
    pos: u32,
}
#[derive(Debug)]
pub(crate) struct Owner<M: DisplayAccess + Clone> {
    io: M,
    lease: Option<Lease>,
    object: Option<narf_lib::tcb_arena::TcbArc<GemObject>>,
    dma: Option<Arc<narf_io::sg::PageList>>,
    installed: bool,
    front: Option<usize>,
    x: i32,
    y: i32,
    enabled: bool,
    pending: Option<Target>,
    confirmed: Option<Target>,
    pub(crate) timing: Timing,
    gen12: bool,
    visible_control: u32,
    faults: u32,
    /// The GGTT PTE format and PAT index of the private image pages.
    pte: (PteFormat, u8),
}
impl<M: DisplayAccess + Clone> Owner<M> {
    /// The non-Gen12 owner of `generation`'s display: 14 (Meteor Lake) or
    /// 20 (Lunar Lake). Any other generation is refused before a read.
    pub(crate) fn new_for(
        io: M,
        bar_len: u64,
        timing: Timing,
        generation: Generation,
    ) -> Result<Self, FsError> {
        if !matches!(
            generation,
            Generation::MeteorLake | Generation::LunarLake | Generation::PantherLake
        ) {
            return Err(FsError::Unsupported);
        }
        Self::new_profile(io, bar_len, timing, None, generation)
    }
    pub(crate) fn new_gen12(
        io: M,
        bar_len: u64,
        timing: Timing,
        family: crate::intel_gpu_gt::Gen12Platform,
    ) -> Result<Self, FsError> {
        let generation = if family == crate::intel_gpu_gt::Gen12Platform::TigerLake {
            Generation::TigerLake
        } else {
            Generation::AlderLake
        };
        Self::new_profile(io, bar_len, timing, Some(family), generation)
    }
    fn new_profile(
        io: M,
        bar_len: u64,
        timing: Timing,
        family: Option<crate::intel_gpu_gt::Gen12Platform>,
        generation: Generation,
    ) -> Result<Self, FsError> {
        let pte = display_pte_for(generation, io.display_ip(), io.discrete_display())
            .ok_or(FsError::Unsupported)?;
        if !io.access_ok()
            || !display_pat_programmed_for(&io, generation, io.display_ip(), io.discrete_display())
        {
            return Err(FsError::NoDevice);
        }
        if io.read32(0x70080) != 0 || (family.is_some() && io.read32(0x700a0) != 0) {
            return Err(FsError::Unsupported);
        }
        let key = io.ggtt_key().ok_or(FsError::Unsupported)?;
        let lease = Ledger::reserve_cursor(&Ledger::for_bar(key, bar_len)?, BYTES)?;
        for page in 0..BYTES / 4096 {
            let r = GGTT_ARRAY_BASE + (lease.start / 4096 + page) * 8;
            if io.read32(r) != 0 || io.read32(r + 4) != 0 {
                return Err(FsError::Unsupported);
            }
        }
        let gem = GemState::new();
        let handle = gem.create_placed(BYTES, None, Placement::SystemWc, |_, _| Ok(()))?;
        let object = gem.object(handle)?;
        Ok(Self {
            io,
            lease: Some(lease),
            object: Some(object),
            dma: None,
            installed: false,
            front: None,
            x: 0,
            y: 0,
            enabled: false,
            pending: None,
            confirmed: None,
            timing,
            gen12: family.is_some(),
            visible_control: if matches!(
                family,
                Some(
                    crate::intel_gpu_gt::Gen12Platform::AlderLakeP
                        | crate::intel_gpu_gt::Gen12Platform::AlderLakeN
                )
            ) {
                0x10000027
            } else {
                0x27
            },
            // intel_display_regs.h: primary7, cursor11, DMC25, underrun31.
            // ATS primary/DMC status exists only on display14+; display 20
            // (gen8_de_pipe_fault_mask, DISPLAY_VER >= 20) keeps the plane
            // ATS fault and has neither PIPEDMC fault.
            faults: (1 << 7)
                | (1 << 11)
                | (1 << 31)
                | match generation {
                    Generation::MeteorLake => (1 << 25) | (1 << 18) | (1 << 24),
                    Generation::LunarLake | Generation::PantherLake => 1 << 18,
                    _ => 1 << 25,
                },
            pte,
        })
    }
    fn read(&self, r: u64) -> Result<u32, FsError> {
        if !self.io.access_ok() {
            return Err(FsError::NoDevice);
        }
        let v = self.io.read32(r);
        if v == u32::MAX || !self.io.access_ok() {
            Err(FsError::NoDevice)
        } else {
            Ok(v)
        }
    }
    fn checked(&self, r: u64, v: u32) -> Result<(), FsError> {
        self.read(r)?;
        self.io.write32(r, v);
        if self.read(r)? == v {
            Ok(())
        } else {
            Err(FsError::NoDevice)
        }
    }
    pub(crate) fn exposed(&self) -> bool {
        self.installed
    }
    pub(crate) fn active(&self) -> bool {
        self.enabled || self.pending.is_some()
    }
    pub(crate) fn resource_enabled(&self) -> bool {
        if self.gen12 {
            self.confirmed.is_some_and(|target| target.visible)
        } else {
            self.enabled
        }
    }
    pub(crate) fn pending(&self) -> bool {
        self.pending.is_some()
    }
    pub(crate) fn timing_matches(&self, timing: Timing) -> bool {
        let old = self.timing;
        (
            old.clock, old.width, old.height, old.htotal, old.vtotal, old.flags,
        ) == (
            timing.clock,
            timing.width,
            timing.height,
            timing.htotal,
            timing.vtotal,
            timing.flags,
        )
    }
    pub(crate) fn replace_io(&mut self, io: M) {
        self.io = io;
    }
    fn install(&mut self) -> Result<(), FsError> {
        let lease = self.lease.as_ref().ok_or(FsError::NoDevice)?;
        let object = self.object.as_ref().ok_or(FsError::NoDevice)?;
        if !object.publish_for_device() {
            return Err(FsError::NoDevice);
        }
        let (format, pat) = self.pte;
        let pages: Vec<u64> =
            crate::intel_gpu::dma::object_pages(self.io.ggtt_key(), object, &mut self.dma)?
                .into_iter()
                .map(|phys| {
                    crate::intel_gpu_gtt::encode_display_pte(format, phys, pat)
                        .map_err(|_| FsError::InvalidData)
                })
                .collect::<Result<_, _>>()?;
        // Before first exposure, any failure may drop an empty reservation.
        // Afterward this exact BO/VA is retained forever: no display/cursor
        // translation-cache invalidation or speculative reset is assumed.
        self.installed = true;
        for (i, pte) in pages.into_iter().enumerate() {
            let r = GGTT_ARRAY_BASE + (lease.start / 4096 + i as u64) * 8;
            let old = self.read(r)?;
            let high = self.read(r + 4)?;
            if (old != 0 && old != pte as u32) || (high != 0 && high != (pte >> 32) as u32) {
                return Err(FsError::NoDevice);
            }
            self.checked(r, pte as u32)?;
            self.checked(r + 4, (pte >> 32) as u32)?;
        }
        Ok(())
    }
    pub(crate) fn stage(
        &mut self,
        profile: Profile,
        image: Option<&narf_lib::tcb_arena::TcbArc<GemObject>>,
        replace: bool,
        position: Option<(i32, i32)>,
    ) -> Result<Vec<(u64, u32)>, FsError> {
        self.stage_with(
            |enabled| profile.cursor_registers(enabled),
            image,
            replace,
            position,
        )
    }
    pub(crate) fn stage_with(
        &mut self,
        registers: impl FnOnce(bool) -> Vec<(u64, u32)>,
        image: Option<&narf_lib::tcb_arena::TcbArc<GemObject>>,
        replace: bool,
        position: Option<(i32, i32)>,
    ) -> Result<Vec<(u64, u32)>, FsError> {
        if self.pending.is_some() {
            return Err(FsError::Busy);
        }
        if self.read(0x44408)? & self.faults != 0 {
            return Err(FsError::NoDevice);
        }
        let (x, y) = position.unwrap_or((self.x, self.y));
        if !(-32767..=32767).contains(&x) || !(-32767..=32767).contains(&y) {
            return Err(FsError::Unsupported);
        }
        let enabled = if replace {
            image.is_some()
        } else {
            self.enabled
        };
        let mut slot = self.front;
        if let Some(image) = image {
            if image.size() < SLOT
                || image.is_vram()
                || image.is_userptr()
                || !image.sync_for_cpu_read()
            {
                return Err(FsError::Unsupported);
            }
            slot = Some(self.front.map_or(0, |old| 1 - old));
            let mut bytes = alloc::vec![0;SLOT as usize];
            image.read(0, &mut bytes)?;
            self.object
                .as_ref()
                .ok_or(FsError::NoDevice)?
                .write(slot.unwrap() as u64 * SLOT, &bytes)?;
            self.install()?;
        }
        let visible = enabled
            && x < i32::from(self.timing.width)
            && y < i32::from(self.timing.height)
            && x + 64 > 0
            && y + 64 > 0;
        let base = if visible {
            (self.lease.as_ref().ok_or(FsError::NoDevice)?.start
                + slot.ok_or(FsError::InvalidData)? as u64 * SLOT) as u32
        } else {
            0
        };
        let encode = |v: i32| v.unsigned_abs() | if v < 0 { 1 << 15 } else { 0 };
        let pos = if visible {
            encode(x) | (encode(y) << 16)
        } else {
            0
        };
        // Gen12 WMs follow physical visibility; the fixed DDB reservation and
        // private image remain retained even when the position clips it out.
        let mut regs = registers(if self.gen12 { visible } else { enabled });
        if self.gen12 {
            regs.push((0x700a0, 0));
        }
        regs.extend([
            (0x70080, if visible { self.visible_control } else { 0 }),
            (0x70088, pos),
            (0x70084, base),
        ]);
        self.pending = Some(Target {
            slot,
            x,
            y,
            enabled,
            visible,
            base,
            pos,
        });
        Ok(regs)
    }
    /// Only a strict DSB refusal before exposure may roll back staged metadata.
    /// After independently stopping DSB0 then1, discard only its stale
    /// software target to stage an explicit cursor disable. This does not
    /// retire cursor fetches, free PTEs or authorize another image arm.
    pub(crate) fn begin_recovery_stop(&mut self) {
        self.pending = None;
    }
    pub(crate) fn cancel_unarmed(&mut self) {
        self.pending = None;
    }
    fn verify(&self, target: Target) -> Result<(), FsError> {
        if self.read(0x44408)? & self.faults != 0 {
            return Err(FsError::NoDevice);
        }
        if self.gen12 && self.read(0x700a0)? != 0 {
            return Err(FsError::NoDevice);
        }
        let before = self.read(0x70040)?;
        if self.read(0x70080)?
            != if target.visible {
                self.visible_control
            } else {
                0
            }
            || self.read(0x70084)? != target.base
            || self.read(0x70088)? != target.pos
            || self.read(0x700ac)? != target.base
            || self.read(0x70040)? != before
        {
            return Err(FsError::NoDevice);
        }
        Ok(())
    }
    pub(crate) fn current_valid(&self) -> Result<(), FsError> {
        self.verify(self.confirmed.unwrap_or(Target {
            slot: None,
            x: 0,
            y: 0,
            enabled: false,
            visible: false,
            base: 0,
            pos: 0,
        }))
    }
    pub(crate) fn complete(&mut self) -> Result<(), FsError> {
        let target = self.pending.ok_or(FsError::Busy)?;
        self.verify(target)?;
        self.confirmed = Some(target);
        self.front = target.slot;
        self.x = target.x;
        self.y = target.y;
        self.enabled = target.enabled;
        self.pending = None;
        Ok(())
    }
}
impl<M: DisplayAccess + Clone> Drop for Owner<M> {
    fn drop(&mut self) {
        if self.installed {
            // Installed cursor translations are never rebound/freed without an exact
            // platform invalidation owner. Stable BO+VA reuse avoids that requirement.
            if let Some(lease) = self.lease.take() {
                core::mem::forget(lease)
            }
            if let Some(object) = self.object.take() {
                core::mem::forget(object)
            }
            if let Some(mapping) = self.dma.take() {
                core::mem::forget(mapping);
            }
            core::mem::forget(self.io.clone());
        }
    }
}
