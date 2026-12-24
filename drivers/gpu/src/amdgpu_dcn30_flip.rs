// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DCN3.0 double-buffered page flip, scanout position and display interrupt
//! enables of one live pipe. Offsets and fields are `dcn_3_0_0_offset.h` /
//! `dcn_3_0_0_sh_mask.h` at DCN base index 2 (HUBPREQ stride 0xdc, OTG stride
//! 0x80). Linux:
//!
//! - `hubp3_program_surface_flip_and_addr`: the flip type (VSYNC, latched
//!   at the OTG's VUPDATE, or immediate, taken as the HUBP next fetches),
//!   VMID (VSYNC only), stereo off, TMZ off, then the high address and the
//!   low address last: writing the low half arms the flip. Before it,
//!   `commit_planes_for_stream`'s fast update sets the HUBP's
//!   SURFACE_GSL_ENABLE to the flip type (`hubp2_set_flip_control_surface_gsl`:
//!   "GSL has to be used for flip immediate").
//! - `hubp2_is_flip_pending`: a flip is pending while SURFACE_FLIP_PENDING is
//!   set or SURFACE_EARLIEST_INUSE still names another surface. Once it names
//!   the new one, no fetch of the old surface remains outstanding.
//! - `irq_service_dcn30.c`: HUBPn pflip (DCSURF_SURFACE_FLIP_INTERRUPT
//!   SURFACE_FLIP_INT_MASK / SURFACE_FLIP_CLEAR), OTGn VUPDATE_NO_LOCK and
//!   VSTARTUP (OTG_GLOBAL_SYNC_STATUS *_INT_EN / *_EVENT_CLEAR), set and acked
//!   by `dal_irq_service_set_generic` / `dal_irq_service_ack_generic`.
//! - `optc1_get_position` / `optc1_get_vblank_counter`: OTG_STATUS_POSITION
//!   and the 24-bit OTG_STATUS_FRAME_COUNT, sampled until the frame count is
//!   stable across the position read (as amdgpu_get_vblank_counter_kms).
//!
//! The owner of this block is the pipeline that programmed the surface:
//! these registers belong to the same HUBP/OTG instance and are only ever
//! written by one task under the display owner's lock.
use crate::{amdgpu::AmdGpu, amdgpu_dcn_clk::Error, amdgpu_dcn_profile::Profile};
use narf_bus::{BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

// linux-ctx: hdr=dcn seg=2
// HUBPREQ instance block, stride 0xdc.
pub(crate) const VMID_SETTINGS_0: u64 = 0x0609; // linux: mmHUBPREQ0_VMID_SETTINGS_0
                                                // linux: mmHUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS
pub(crate) const PRIMARY_SURFACE_ADDRESS: u64 = 0x060a;
// linux: mmHUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH
pub(crate) const PRIMARY_SURFACE_ADDRESS_HIGH: u64 = 0x060b;
pub(crate) const SURFACE_CONTROL: u64 = 0x061a; // linux: mmHUBPREQ0_DCSURF_SURFACE_CONTROL
pub(crate) const FLIP_CONTROL: u64 = 0x061b; // linux: mmHUBPREQ0_DCSURF_FLIP_CONTROL
pub(crate) const FLIP_CONTROL2: u64 = 0x061c; // linux: mmHUBPREQ0_DCSURF_FLIP_CONTROL2
pub(crate) const FLIP_INTERRUPT: u64 = 0x0620; // linux: mmHUBPREQ0_DCSURF_SURFACE_FLIP_INTERRUPT
pub(crate) const EARLIEST_INUSE: u64 = 0x0625; // linux: mmHUBPREQ0_DCSURF_SURFACE_EARLIEST_INUSE
                                               // linux: mmHUBPREQ0_DCSURF_SURFACE_EARLIEST_INUSE_HIGH
pub(crate) const EARLIEST_INUSE_HIGH: u64 = 0x0626;
// linux: mmHUBPREQ1_DCSURF_PRIMARY_SURFACE_ADDRESS - mmHUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS
pub(crate) const HUBP_STRIDE: u64 = 0xdc;
// OTG instance block, stride 0x80.
pub(crate) const OTG_V_BLANK_START_END: u64 = 0x1b36; // linux: mmOTG0_OTG_V_BLANK_START_END
pub(crate) const OTG_STATUS_POSITION: u64 = 0x1b4a; // linux: mmOTG0_OTG_STATUS_POSITION
pub(crate) const OTG_STATUS_FRAME_COUNT: u64 = 0x1b4c; // linux: mmOTG0_OTG_STATUS_FRAME_COUNT
pub(crate) const OTG_GLOBAL_SYNC_STATUS: u64 = 0x1b8a; // linux: mmOTG0_OTG_GLOBAL_SYNC_STATUS
pub(crate) const OTG_MASTER_UPDATE_LOCK: u64 = 0x1b8b; // linux: mmOTG0_OTG_MASTER_UPDATE_LOCK
pub(crate) const OTG_STRIDE: u64 = 0x80; // linux: mmOTG1_OTG_CONTROL - mmOTG0_OTG_CONTROL
#[cfg(feature = "kernel-test")]
// linux: n/a (NARF test bound)
pub(crate) const LAST_REG: u64 = 0x1b9b + 5 * OTG_STRIDE;
// linux-ctx: reset

const VMID_MASK: u32 = 0xf; // linux: HUBPREQ0_VMID_SETTINGS_0__VMID_MASK
                            // linux: HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH__PRIMARY_SURFACE_ADDRESS_HIGH_MASK
const ADDRESS_HIGH_MASK: u32 = 0xffff;
/// PRIMARY_SURFACE_TMZ | PRIMARY_META_SURFACE_TMZ.
// linux: HUBPREQ0_DCSURF_SURFACE_CONTROL__PRIMARY_SURFACE_TMZ_MASK | HUBPREQ0_DCSURF_SURFACE_CONTROL__PRIMARY_META_SURFACE_TMZ_MASK
const TMZ: u32 = 0x0001_0001;
const FLIP_TYPE: u32 = 1 << 1; // linux: HUBPREQ0_DCSURF_FLIP_CONTROL__SURFACE_FLIP_TYPE_MASK
const FLIP_PENDING: u32 = 1 << 8; // linux: HUBPREQ0_DCSURF_FLIP_CONTROL__SURFACE_FLIP_PENDING_MASK
const SURFACE_GSL_ENABLE: u32 = 1 << 8; // linux: HUBPREQ0_DCSURF_FLIP_CONTROL2__SURFACE_GSL_ENABLE_MASK
/// SURFACE_FLIP_MODE_FOR_STEREOSYNC | SURFACE_FLIP_IN_STEREOSYNC.
// linux: HUBPREQ0_DCSURF_FLIP_CONTROL__SURFACE_FLIP_MODE_FOR_STEREOSYNC_MASK | HUBPREQ0_DCSURF_FLIP_CONTROL__SURFACE_FLIP_IN_STEREOSYNC_MASK
const STEREO: u32 = 0x0000_3000 | 0x0001_0000;
// linux: HUBPREQ0_DCSURF_SURFACE_FLIP_INTERRUPT__SURFACE_FLIP_INT_MASK_MASK
const FLIP_INT_MASK: u32 = 1 << 0;
// linux: HUBPREQ0_DCSURF_SURFACE_FLIP_INTERRUPT__SURFACE_FLIP_CLEAR_MASK
const FLIP_CLEAR: u32 = 1 << 8;
const VSTARTUP_INT_EN: u32 = 1 << 0; // linux: OTG0_OTG_GLOBAL_SYNC_STATUS__VSTARTUP_INT_EN_MASK
                                     // linux: OTG0_OTG_GLOBAL_SYNC_STATUS__VSTARTUP_EVENT_CLEAR_MASK
const VSTARTUP_EVENT_CLEAR: u32 = 1 << 4;
// linux: OTG0_OTG_GLOBAL_SYNC_STATUS__VUPDATE_NO_LOCK_INT_EN_MASK
const VUPDATE_NO_LOCK_INT_EN: u32 = 1 << 12;
// linux: OTG0_OTG_GLOBAL_SYNC_STATUS__VUPDATE_NO_LOCK_EVENT_CLEAR_MASK
const VUPDATE_NO_LOCK_EVENT_CLEAR: u32 = 1 << 16;
// linux: OTG0_OTG_MASTER_UPDATE_LOCK__UPDATE_LOCK_STATUS_MASK
const UPDATE_LOCK_STATUS: u32 = 1 << 8;
/// `optc1_lock`'s REG_WAIT bound (10 polls).
const UPDATE_LOCK_POLLS: u32 = 10; // linux: n/a (optc1_lock REG_WAIT 1 us x 10)
const COUNT_MASK: u32 = 0x7fff; // linux: OTG0_OTG_STATUS_POSITION__OTG_VERT_COUNT_MASK
                                // linux: OTG0_OTG_STATUS_FRAME_COUNT__OTG_FRAME_COUNT_MASK
pub(crate) const FRAME_MASK: u32 = 0x00ff_ffff;
/// HUBP surface addresses are 48-bit and start on a 256-byte request.
const ADDRESS_BITS: u32 = 48; // linux: n/a (48-bit HUBP surface address space)
pub(crate) const ADDRESS_ALIGN: u64 = 256; // linux: n/a (NARF validation: 256-byte request alignment)

pub(crate) trait Io: Send {
    fn read(&mut self, reg: u64) -> u32;
    fn write(&mut self, reg: u64, value: u32);
}
#[derive(Debug)]
struct Mmio {
    regs: MmioRegion,
    base: u64,
    phoenix: bool,
}
// dcn_3_1_4_offset.h: GLOBAL_SYNC_STATUS 0x1b89,
// MASTER_UPDATE_LOCK 0x1b8a and DRR_CONTROL 0x1b9a. Position/blank,
// HUBPREQ registers and pipe strides retain their DCN30 offsets.
fn phoenix_reg(reg: u64) -> u64 {
    for pipe in 0..4 {
        if [0x1b8a, 0x1b8b, 0x1b9b]
            .into_iter()
            .any(|r| reg == r + pipe * OTG_STRIDE)
        {
            return reg - 1;
        }
    }
    reg
}
impl Io for Mmio {
    fn read(&mut self, reg: u64) -> u32 {
        // SAFETY: the constructor bounded the DCN bank for every pipe.
        unsafe {
            self.regs
                .read32(self.base + (if self.phoenix { phoenix_reg(reg) } else { reg }) * 4)
        }
    }
    fn write(&mut self, reg: u64, value: u32) {
        // SAFETY: same bounded bank; the pipe's owner serializes writers.
        unsafe {
            self.regs.write32(
                self.base + (if self.phoenix { phoenix_reg(reg) } else { reg }) * 4,
                value,
            )
        };
    }
}
struct Op<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for Op<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}

/// One display interrupt of a pipe, as `irq_service_dcn30` names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interrupt {
    /// DC_IRQ_SOURCE_PFLIPn: the HUBP accepted a flip.
    Flip,
    /// DC_IRQ_SOURCE_VUPDATEn (VUPDATE_NO_LOCK): double-buffered latch.
    Vupdate,
    /// DC_IRQ_SOURCE_VBLANKn (VSTARTUP), amdgpu_dm's vblank on DCN.
    Vblank,
}

/// A raw scanout position read: the frame count, the beam and the vertical
/// blank the OTG is programmed with (`vblank_start` through the wrap to
/// `vblank_end`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    pub frame: u32,
    pub vpos: u32,
    pub hpos: u32,
    pub vblank_start: u32,
    pub vblank_end: u32,
}

#[derive(Debug)]
pub(crate) struct Engine<I: Io> {
    pub(crate) io: I,
    pub(crate) authority: Cap<BusDeviceCap, Write>,
    pub(crate) pipe: u8,
    /// The ODM 2:1 secondary HUBP on the same OTG, fetching the same surface
    /// from its own viewport.
    pub(crate) odm: Option<u8>,
    /// The slave overlay HUBP on the same OTG, fetching its own surface.
    pub(crate) overlay: Option<u8>,
    /// The surface the last flip requested (`hubp->request_address`).
    pub(crate) requested: Option<u64>,
    /// The surface the last overlay flip requested, if one was armed.
    pub(crate) overlay_requested: Option<u64>,
}
impl<I: Io> Engine<I> {
    fn hubp(&self, reg: u64) -> u64 {
        Self::hubp_of(self.pipe, reg)
    }
    fn hubp_of(pipe: u8, reg: u64) -> u64 {
        reg + u64::from(pipe) * HUBP_STRIDE
    }

    fn otg(&self, reg: u64) -> u64 {
        reg + u64::from(self.pipe) * OTG_STRIDE
    }
    fn access<T>(&mut self, f: impl FnOnce(&mut I) -> T) -> Result<T, Error> {
        let io = &mut self.io;
        self.authority
            .invoke(Op(|| f(io)))
            .map_err(|_| Error::Revoked)
    }
    fn read(&mut self, reg: u64) -> Result<u32, Error> {
        let value = self.access(|io| io.read(reg))?;
        if value == u32::MAX {
            return Err(Error::DeviceGone);
        }
        Ok(value)
    }
    fn update(&mut self, reg: u64, mask: u32, value: u32) -> Result<(), Error> {
        let old = self.read(reg)?;
        self.access(|io| io.write(reg, (old & !mask) | (value & mask)))
    }
    /// `hubp3_program_surface_flip_and_addr` for a graphics surface with no
    /// meta and no TMZ, flipped at VSYNC (VUPDATE) rather than immediately.
    pub(crate) fn program_flip(&mut self, address: u64) -> Result<(), Error> {
        self.program_flip_as(address, false)
    }
    /// [`Engine::program_flip`], flipped immediately when `immediate` (an
    /// async commit's flip_immediate): every slice of an ODM pair the same
    /// way, under the one OTG lock.
    pub(crate) fn program_flip_as(&mut self, address: u64, immediate: bool) -> Result<(), Error> {
        if address == 0 || address >= 1 << ADDRESS_BITS || address % ADDRESS_ALIGN != 0 {
            return Err(Error::Invalid);
        }
        if self.odm.is_none() {
            self.program_hubp(self.pipe, address, immediate)?;
        } else {
            // commit_planes_for_stream's pipe_control_lock (optc1_lock): every
            // ODM slice's address latches at the same VUPDATE. The lock is
            // always released so a failure cannot freeze the OTG's updates.
            self.otg_lock(true)?;
            let pipes: [Option<u8>; 2] = [Some(self.pipe), self.odm];
            let mut result = Ok(());
            for pipe in pipes.into_iter().flatten() {
                result = result.and_then(|()| self.program_hubp(pipe, address, immediate));
            }
            result.and(self.otg_lock(false))?;
        }
        self.requested = Some(address);
        Ok(())
    }
    /// [`Engine::program_flip`] with the caller already holding the OTG's
    /// pipe-control lock (`commit_planes_for_stream`'s
    /// `pipe_control_lock` around a plane update and its address): every
    /// slice's address, no lock of its own.
    pub(crate) fn program_flip_locked(&mut self, address: u64) -> Result<(), Error> {
        if address == 0 || address >= 1 << ADDRESS_BITS || address % ADDRESS_ALIGN != 0 {
            return Err(Error::Invalid);
        }
        let pipes: [Option<u8>; 2] = [Some(self.pipe), self.odm];
        for pipe in pipes.into_iter().flatten() {
            self.program_hubp(pipe, address, false)?;
        }
        self.requested = Some(address);
        Ok(())
    }
    /// Arm a VSYNC flip of the overlay HUBP to `address`, taking the OTG's
    /// pipe-control lock around it: the overlay's half of
    /// `commit_planes_for_stream`, so the overlay address latches at the
    /// same VUPDATE as the primary's, on its own HUBP. The lock is always
    /// released so a failure cannot freeze the OTG's updates.
    pub(crate) fn program_overlay(&mut self, address: u64) -> Result<(), Error> {
        let overlay = self.overlay.ok_or(Error::Invalid)?;
        if address == 0 || address >= 1 << ADDRESS_BITS || address % ADDRESS_ALIGN != 0 {
            return Err(Error::Invalid);
        }
        self.otg_lock(true)?;
        let programmed = self.program_hubp(overlay, address, false);
        let unlocked = self.otg_lock(false);
        programmed.and(unlocked)?;
        self.overlay_requested = Some(address);
        Ok(())
    }
    /// [`Engine::program_overlay`] with the caller already holding the OTG's
    /// pipe-control lock: the overlay address, no lock of its own.
    pub(crate) fn program_overlay_locked(&mut self, address: u64) -> Result<(), Error> {
        let overlay = self.overlay.ok_or(Error::Invalid)?;
        if address == 0 || address >= 1 << ADDRESS_BITS || address % ADDRESS_ALIGN != 0 {
            return Err(Error::Invalid);
        }
        self.program_hubp(overlay, address, false)?;
        self.overlay_requested = Some(address);
        Ok(())
    }
    /// Forget the overlay HUBP: the overlay was released, so no flip
    /// completion waits on it. The HUBP itself is blanked by the pipeline.
    pub(crate) fn clear_overlay(&mut self) {
        self.overlay = None;
        self.overlay_requested = None;
    }
    /// `optc1_lock` / `optc1_unlock` for a caller sequencing a plane
    /// update inside the lock.
    pub(crate) fn pipe_control_lock(&mut self, lock: bool) -> Result<(), Error> {
        self.otg_lock(lock)
    }
    /// One HUBP's half of [`Engine::program_flip_as`]: GSL as the flip
    /// type (written only when it differs, so a VSYNC-only owner never
    /// touches it), the flip type, then VMID 0 for a VSYNC flip alone (an
    /// immediate flip leaves VMID as it is, as Linux does).
    fn program_hubp(&mut self, pipe: u8, address: u64, immediate: bool) -> Result<(), Error> {
        let gsl = if immediate { SURFACE_GSL_ENABLE } else { 0 };
        let control2 = Self::hubp_of(pipe, FLIP_CONTROL2);
        if self.read(control2)? & SURFACE_GSL_ENABLE != gsl {
            self.update(control2, SURFACE_GSL_ENABLE, gsl)?;
        }
        let flip = Self::hubp_of(pipe, FLIP_CONTROL);
        self.update(flip, FLIP_TYPE, if immediate { FLIP_TYPE } else { 0 })?;
        if !immediate {
            self.update(Self::hubp_of(pipe, VMID_SETTINGS_0), VMID_MASK, 0)?;
        }
        self.update(flip, STEREO, 0)?;
        self.update(Self::hubp_of(pipe, SURFACE_CONTROL), TMZ, 0)?;
        let high = Self::hubp_of(pipe, PRIMARY_SURFACE_ADDRESS_HIGH);
        let low = Self::hubp_of(pipe, PRIMARY_SURFACE_ADDRESS);
        self.access(|io| {
            io.write(high, (address >> 32) as u32 & ADDRESS_HIGH_MASK);
            // The low half last: it latches the high half and arms the flip.
            io.write(low, address as u32);
        })
    }
    /// `optc1_lock` / `optc1_unlock` of this OTG (its LOCK_SEL was set when
    /// the pipeline lit it). Linux's status wait only logs a timeout.
    fn otg_lock(&mut self, lock: bool) -> Result<(), Error> {
        let reg = self.otg(OTG_MASTER_UPDATE_LOCK);
        self.access(|io| io.write(reg, u32::from(lock)))?;
        if lock {
            for _ in 0..UPDATE_LOCK_POLLS {
                if self.read(reg)? & UPDATE_LOCK_STATUS != 0 {
                    break;
                }
            }
        }
        Ok(())
    }
    /// optc2_program_manual_trigger, after the new address is armed. This
    /// write strobe is never read back; the active DRR owner routes TRIGA.
    pub(crate) fn manual_trigger(&mut self) -> Result<(), Error> {
        // linux-lit: 0x1b3a=mmOTG0_OTG_TRIGA_MANUAL_TRIG
        let reg = self.otg(0x1b3a);
        self.access(|io| io.write(reg, 1))
    }
    /// `hubp2_is_flip_pending` against the last requested surface.
    /// With ODM, `dc_plane_get_status` ORs it over every slice's HUBP; an
    /// armed overlay HUBP holds the commit the same way, against its own
    /// requested surface.
    pub(crate) fn pending(&mut self) -> Result<bool, Error> {
        let requested = self.requested.ok_or(Error::Invalid)?;
        let pipes: [Option<u8>; 2] = [Some(self.pipe), self.odm];
        for pipe in pipes.into_iter().flatten() {
            if self.read(Self::hubp_of(pipe, FLIP_CONTROL))? & FLIP_PENDING != 0
                || self.in_use_of(pipe)? != requested
            {
                return Ok(true);
            }
        }
        if let (Some(overlay), Some(requested)) = (self.overlay, self.overlay_requested) {
            if self.read(Self::hubp_of(overlay, FLIP_CONTROL))? & FLIP_PENDING != 0
                || self.in_use_of(overlay)? != requested
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    /// SURFACE_EARLIEST_INUSE: the oldest surface fetch still references.
    pub(crate) fn in_use(&mut self) -> Result<u64, Error> {
        self.in_use_of(self.pipe)
    }
    fn in_use_of(&mut self, pipe: u8) -> Result<u64, Error> {
        let low = self.read(Self::hubp_of(pipe, EARLIEST_INUSE))?;
        let high = self.read(Self::hubp_of(pipe, EARLIEST_INUSE_HIGH))? & ADDRESS_HIGH_MASK;
        Ok(u64::from(high) << 32 | u64::from(low))
    }
    /// Adopt the surface the pipeline programmed at activation.
    pub(crate) fn adopt(&mut self, address: u64) {
        self.requested = Some(address);
    }
    fn interrupt(&self, which: Interrupt) -> (u64, u32, u32) {
        match which {
            Interrupt::Flip => (self.hubp(FLIP_INTERRUPT), FLIP_INT_MASK, FLIP_CLEAR),
            Interrupt::Vupdate => (
                self.otg(OTG_GLOBAL_SYNC_STATUS),
                VUPDATE_NO_LOCK_INT_EN,
                VUPDATE_NO_LOCK_EVENT_CLEAR,
            ),
            Interrupt::Vblank => (
                self.otg(OTG_GLOBAL_SYNC_STATUS),
                VSTARTUP_INT_EN,
                VSTARTUP_EVENT_CLEAR,
            ),
        }
    }
    /// `dal_irq_service_set_generic`: only the source's enable bit changes.
    /// The global-sync register's clear bits are written as zero so that an
    /// enable never acknowledges another source's pending event.
    pub(crate) fn set_interrupt(&mut self, which: Interrupt, enable: bool) -> Result<(), Error> {
        let (reg, en, _) = self.interrupt(which);
        let clears = if which == Interrupt::Flip {
            FLIP_CLEAR
        } else {
            VSTARTUP_EVENT_CLEAR | VUPDATE_NO_LOCK_EVENT_CLEAR
        };
        let old = self.read(reg)? & !clears;
        let value = if enable { old | en } else { old & !en };
        self.access(|io| io.write(reg, value))
    }
    /// `dal_irq_service_ack_generic`: write the source's clear bit.
    pub(crate) fn ack(&mut self, which: Interrupt) -> Result<(), Error> {
        let (reg, _, clear) = self.interrupt(which);
        let others = if which == Interrupt::Flip {
            0
        } else {
            (VSTARTUP_EVENT_CLEAR | VUPDATE_NO_LOCK_EVENT_CLEAR) & !clear
        };
        let old = self.read(reg)? & !others;
        self.access(|io| io.write(reg, old | clear))
    }
    /// One position sample whose frame count did not change across the
    /// position read (at most four tries, as a line wrap cannot repeat).
    pub(crate) fn position(&mut self) -> Result<Position, Error> {
        self.position_sample(false).map(|(position, _)| position)
    }
    pub(crate) fn position_drr(&mut self) -> Result<(Position, u32), Error> {
        self.position_sample(true)
    }
    fn position_sample(&mut self, drr: bool) -> Result<(Position, u32), Error> {
        let blank = self.read(self.otg(OTG_V_BLANK_START_END))?;
        for _ in 0..4 {
            let before = self.read(self.otg(OTG_STATUS_FRAME_COUNT))? & FRAME_MASK;
            let position = self.read(self.otg(OTG_STATUS_POSITION))?;
            // Sample the completed DRR total inside the frame-count check.
            // linux-lit: 0x1b9b=mmOTG0_OTG_DRR_CONTROL
            // linux-lit: 0x7fff0000=OTG0_OTG_DRR_CONTROL__OTG_V_TOTAL_LAST_USED_BY_DRR_MASK
            let total = if drr {
                // optc2_get_last_used_drr_vtotal returns this actual line
                // count verbatim; unlike MIN/MAX, it is not total minus one.
                self.read(self.otg(0x1b9b))? >> 16 & 0x7fff
            } else {
                0
            };
            let after = self.read(self.otg(OTG_STATUS_FRAME_COUNT))? & FRAME_MASK;
            if before == after {
                return Ok((
                    Position {
                        frame: after,
                        vpos: position & COUNT_MASK,
                        // linux-lit: 16=OTG0_OTG_STATUS_POSITION__OTG_HORZ_COUNT__SHIFT
                        hpos: position >> 16 & COUNT_MASK,
                        vblank_start: blank & COUNT_MASK,
                        // linux-lit: 16=OTG0_OTG_V_BLANK_START_END__OTG_V_BLANK_END__SHIFT
                        vblank_end: blank >> 16 & COUNT_MASK,
                    },
                    total,
                ));
            }
        }
        Err(Error::Busy)
    }
}

/// A flip-complete wake, normally the pipe's IH pflip/vupdate subscription.
/// The wait still checks the latch bits itself: a lost or late interrupt
/// only costs the poll interval, never the result.
pub trait Wake {
    /// Wait at most `us` microseconds for the next event.
    fn wait(&mut self, us: u64) -> impl core::future::Future<Output = ()> + Send;
}
/// Poll at the given interval when no interrupt is available.
#[derive(Debug)]
pub struct Poll;
impl Wake for Poll {
    async fn wait(&mut self, us: u64) {
        narf_time::SleepUntil::new(narf_time::Deadline::after_us(us).as_instant()).await;
    }
}

/// Poll period between latch reads while waiting for a flip.
pub const POLL_US: u64 = 500; // linux: n/a (NARF poll period)

impl<I: Io> Engine<I> {
    /// Wait until the requested surface is the earliest one in use, for at
    /// most `timeout_us`. A timeout leaves the flip programmed: which buffer
    /// the HUBP still fetches is then unknown, and the caller must retain
    /// both.
    pub(crate) async fn wait_flip(
        &mut self,
        timeout_us: u64,
        wake: &mut impl Wake,
    ) -> Result<(), Error> {
        let deadline = narf_time::Deadline::after_us(timeout_us);
        let mut poll_cap = crate::fixture_poll_budget::FixturePollCap::for_deadline_us(timeout_us);
        loop {
            if !self.pending()? {
                return Ok(());
            }
            if poll_cap.tripped() || deadline.expired() {
                return Err(Error::Timeout);
            }
            wake.wait(POLL_US).await;
        }
    }
}

/// The flip/position/interrupt registers of one owned DCN3.0 pipe.
#[derive(Debug)]
pub struct Flip(Engine<Mmio>);
impl Flip {
    /// # Safety
    /// Exclusive ownership of this verified inherited GC11.0.1/DCN3.1.4
    /// HUBP/OTG, permanent mappings and current matching PCI authority.
    pub(crate) unsafe fn new_phoenix(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pipe: u8,
    ) -> Result<Self, Error> {
        let profile = Profile::resolve(gpu)?;
        if profile != Profile::Dcn314 || pipe >= 4 {
            return Err(Error::Unsupported);
        }
        let base = profile.bank(gpu, 2, 0x1b9a + 3 * OTG_STRIDE as u32)?;
        Ok(Self(Engine {
            io: Mmio {
                regs: gpu.regs,
                base,
                phoenix: true,
            },
            authority,
            pipe,
            odm: None,
            overlay: None,
            requested: None,
            overlay_requested: None,
        }))
    }

    /// # Safety
    /// The caller owns `pipe`'s HUBP and OTG (the pipeline that programmed
    /// them) and serializes every access with that owner; permanent mapping
    /// and matching PCI authority.
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pipe: u8,
    ) -> Result<Self, Error> {
        let profile = Profile::resolve(gpu)?;
        if !profile.is_dcn30() || pipe >= profile.pipes() {
            return Err(Error::Unsupported);
        }
        let last = 0x1b9b + u64::from(profile.pipes() - 1) * OTG_STRIDE; // linux-lit: 0x1b9b=mmOTG0_OTG_DRR_CONTROL
        let base = profile.bank(gpu, 2, last as u32)?;
        Ok(Self(Engine {
            io: Mmio {
                regs: gpu.regs,
                base,
                phoenix: false,
            },
            authority,
            pipe,
            odm: None,
            overlay: None,
            requested: None,
            overlay_requested: None,
        }))
    }
    pub fn pipe(&self) -> u8 {
        self.0.pipe
    }
    /// Also flip ODM 2:1 secondary `pipe` (same OTG, same surface).
    ///
    /// # Safety
    /// As [`Flip::new`], for `pipe`'s HUBP too.
    pub unsafe fn with_odm(mut self, gpu: &AmdGpu, pipe: u8) -> Result<Self, Error> {
        if pipe == self.0.pipe || pipe >= Profile::resolve(gpu)?.pipes() {
            return Err(Error::Invalid);
        }
        self.0.odm = Some(pipe);
        Ok(self)
    }
    /// Also flip the slave overlay `pipe` (same OTG, its own surface).
    ///
    /// # Safety
    /// As [`Flip::new`], for `pipe`'s HUBP too. `pipe` must not be the
    /// primary's or the ODM secondary's.
    pub unsafe fn with_overlay(mut self, gpu: &AmdGpu, pipe: u8) -> Result<Self, Error> {
        // SAFETY: forwarded.
        unsafe { self.set_overlay(gpu, pipe)? };
        Ok(self)
    }
    /// [`Flip::with_overlay`] on an owned flip, for a pipeline that leased
    /// the slave pipe after this flip owner was created.
    ///
    /// # Safety
    /// As [`Flip::new`], for `pipe`'s HUBP too.
    pub unsafe fn set_overlay(&mut self, gpu: &AmdGpu, pipe: u8) -> Result<(), Error> {
        if pipe == self.0.pipe || self.0.odm == Some(pipe) || pipe >= Profile::resolve(gpu)?.pipes()
        {
            return Err(Error::Invalid);
        }
        self.0.overlay = Some(pipe);
        Ok(())
    }
    /// The slave overlay pipe, if one is flipped.
    pub fn overlay(&self) -> Option<u8> {
        self.0.overlay
    }
    /// Position and last completed DRR total sampled in the same frame.
    pub fn position_drr(&mut self) -> Result<(Position, u32), Error> {
        self.0.position_drr()
    }
    /// End a stretched blank after publishing a new surface. Only the
    /// display owner's VRR-enabled flip service calls this strobe.
    pub fn manual_trigger(&mut self) -> Result<(), Error> {
        self.0.manual_trigger()
    }
    /// The surface the activation programmed; flips compare against it.
    pub fn adopt(&mut self, address: u64) {
        self.0.adopt(address);
    }
    /// Arm a VSYNC flip to `address`; `wait` observes it latch.
    pub fn program(&mut self, address: u64) -> Result<(), Error> {
        self.0.program_flip(address)
    }
    /// Arm an immediate flip to `address` (an async commit's
    /// flip_immediate): taken as the HUBP next fetches, not at VUPDATE;
    /// `pending` observes it latch as for a VSYNC flip.
    pub fn program_immediate(&mut self, address: u64) -> Result<(), Error> {
        self.0.program_flip_as(address, true)
    }
    /// [`Flip::program`] inside a pipe-control lock the caller holds.
    pub fn program_locked(&mut self, address: u64) -> Result<(), Error> {
        self.0.program_flip_locked(address)
    }
    /// Arm a VSYNC flip of the overlay HUBP to `address`; `wait` observes
    /// it latch alongside the primary's.
    pub fn program_overlay(&mut self, address: u64) -> Result<(), Error> {
        self.0.program_overlay(address)
    }
    /// [`Flip::program_overlay`] inside a pipe-control lock the caller holds.
    pub fn program_overlay_locked(&mut self, address: u64) -> Result<(), Error> {
        self.0.program_overlay_locked(address)
    }
    /// Forget the overlay HUBP after the pipeline released it.
    pub fn clear_overlay(&mut self) {
        self.0.clear_overlay()
    }
    /// `optc1_lock` (true) / `optc1_unlock` (false) of this OTG.
    pub fn pipe_control_lock(&mut self, lock: bool) -> Result<(), Error> {
        self.0.pipe_control_lock(lock)
    }
    pub fn pending(&mut self) -> Result<bool, Error> {
        self.0.pending()
    }
    pub fn in_use(&mut self) -> Result<u64, Error> {
        self.0.in_use()
    }
    pub async fn wait(&mut self, timeout_us: u64, wake: &mut impl Wake) -> Result<(), Error> {
        self.0.wait_flip(timeout_us, wake).await
    }
    pub fn set_interrupt(&mut self, which: Interrupt, enable: bool) -> Result<(), Error> {
        self.0.set_interrupt(which, enable)
    }
    pub fn ack(&mut self, which: Interrupt) -> Result<(), Error> {
        self.0.ack(which)
    }
    pub fn position(&mut self) -> Result<Position, Error> {
        self.0.position()
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dcn30_flip_tests.rs"]
mod tests;
