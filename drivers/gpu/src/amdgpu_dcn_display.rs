// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Native APU DisplayPort/HDMI bring-up: choose a mode from the sink's
//! EDID, reserve a scanout, derive the mode math, and drive every block in the
//! order Linux's `dcn20_hwseq.c` enable-stream path uses.
//!
//! This module owns no registers of its own. It is the sequence, and the order
//! is the substance: clocks before timing, timing before the plane, a blanked
//! plane before the timing generator starts, a trained link before the stream
//! encoder describes it, and pixels released only once all of that holds.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_apu_blocks::{Clocks, Hubbub},
    amdgpu_dcn_clk as clk,
    amdgpu_dcn_dccg::{Dccg, Divider, SinglePipe},
    amdgpu_dcn_hubp::{Hubp, Surface},
    amdgpu_dcn_inventory as inventory,
    amdgpu_dcn_otg::{GlobalSync, Otg},
    amdgpu_dcn_plane::{Dpp, Encoding, Mpc, Opp},
    amdgpu_dcn_stream::{Depth, Stream},
    amdgpu_dio::{self, Route},
    amdgpu_dml::{self as dml, ClockState, Config, Format, Memory, Plane, Timing},
    amdgpu_dml_regs::Registers,
    amdgpu_dmub_boot::Loader,
    amdgpu_dp_training::Limits,
    amdgpu_vram::{Pool, Reservation},
};
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, Write};
use narf_edid::DetailedTiming;
use narf_graphics_driver::generic::GenericFb;
use narf_lib::sync::SharedRegistryLock;

/// Scanout surfaces are fetched in 256-byte requests, so the pitch is rounded
/// out to one; the base is page aligned because the pool allocates pages.
const PITCH_ALIGN: u32 = 256; // linux: n/a (DCN 3.1.4 path; NARF 256-byte request alignment policy)
/// The widest and tallest mode this single-pipe path will drive, taken from the
/// blocks that have to carry them rather than restated here.
///
/// Horizontally that is [`crate::amdgpu_dcn_otg::MAX_SEGMENT_WIDTH`] — 8191,
/// the `OPTC_SEGMENT_WIDTH` field, since this path bypasses ODM and so puts
/// the whole active width into one OPP segment. It used to be 8192, described
/// as "the DML linear swath ceiling", which is neither the right number nor the
/// right reason: the OTG then refused the one extra column, so a 8192-wide
/// sink was accepted here and rejected three steps later.
///
/// Vertically it is the 14-bit `RECOUT_HEIGHT` / `DPG_ACTIVE_HEIGHT` fields
/// `amdgpu_dcn_plane` programs, which bound the plane at 16383 lines.
const MAX_WIDTH: u32 = crate::amdgpu_dcn_otg::MAX_SEGMENT_WIDTH;
const MAX_HEIGHT: u32 = crate::amdgpu_dcn_plane::MAX_DIMENSION;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The sink asks for something this pipeline does not drive.
    Unsupported,
    Invalid,
    Allocation,
    /// The mode needs more than the clocks or buffers can give.
    Bandwidth,
    Mode(dml::Error),
    Hardware(clk::Error),
    Link(crate::amdgpu_dp_training::Error),
    /// The platform's own tables could not answer for something.
    Inventory(inventory::Error),
    /// The USB4 tunnel will not carry this mode.
    Tunnel(crate::amdgpu_dp_tunnel::Error),
    Hdmi(crate::amdgpu_navi22_modeset::Error),
}
impl From<dml::Error> for Error {
    fn from(error: dml::Error) -> Self {
        Error::Mode(error)
    }
}
impl From<clk::Error> for Error {
    fn from(error: clk::Error) -> Self {
        Error::Hardware(error)
    }
}
impl From<crate::amdgpu_dp_training::Error> for Error {
    fn from(error: crate::amdgpu_dp_training::Error) -> Self {
        Error::Link(error)
    }
}
impl From<crate::amdgpu_navi22_modeset::Error> for Error {
    fn from(error: crate::amdgpu_navi22_modeset::Error) -> Self {
        Self::Hdmi(error)
    }
}

/// Translate an EDID detailed timing into the pipeline's shared description.
/// Interlaced modes and anything whose blanking cannot hold its own sync are
/// refused here rather than part way through programming.
pub fn timing_from_edid(detailed: &DetailedTiming) -> Result<Timing, Error> {
    if detailed.interlaced {
        return Err(Error::Unsupported);
    }
    let h_active = detailed.h_active as u32;
    let v_active = detailed.v_active as u32;
    let h_total = h_active + detailed.h_blanking as u32;
    let v_total = v_active + detailed.v_blanking as u32;
    let timing = Timing {
        pixel_clock_khz: detailed.pixel_clock_khz,
        h_active,
        h_total,
        h_front_porch: detailed.h_sync_offset as u32,
        h_sync_width: detailed.h_sync_width as u32,
        v_active,
        v_total,
        v_front_porch: detailed.v_sync_offset as u32,
        v_sync_width: detailed.v_sync_width as u32,
        h_sync_positive: detailed.h_sync_positive,
        v_sync_positive: detailed.v_sync_positive,
    };
    if h_active == 0
        || v_active == 0
        || h_active > MAX_WIDTH
        || v_active > MAX_HEIGHT
        || timing.pixel_clock_khz == 0
        || h_total <= h_active
        || v_total <= v_active
    {
        return Err(Error::Unsupported);
    }
    // The front porch and sync have to fit the blanking they live in; an EDID
    // that says otherwise is malformed, not a mode to approximate.
    if detailed.h_sync_offset as u32 + detailed.h_sync_width as u32 >= h_total - h_active
        || detailed.v_sync_offset as u32 + detailed.v_sync_width as u32 >= v_total - v_active
    {
        return Err(Error::Invalid);
    }
    Ok(timing)
}

/// A scanout reserved from the display pool. Dropping it returns the memory to
/// the pool, so it must outlive every pipe that fetches from it.
#[derive(Debug)]
pub struct Scanout {
    reservation: Reservation,
    width: u32,
    height: u32,
    pitch: u32,
    format: Format,
}
impl Scanout {
    /// Reserve a linear surface for this mode. The pitch is rounded out to a
    /// whole 256-byte request so a line never straddles a partial one.
    pub fn reserve(pool: &Pool, timing: &Timing, format: Format) -> Result<Self, Error> {
        let bytes_per_pixel = format.bytes_per_pixel() as u32;
        let pitch_bytes = timing
            .h_active
            .checked_mul(bytes_per_pixel)
            .ok_or(Error::Invalid)?;
        let pitch_bytes = pitch_bytes.next_multiple_of(PITCH_ALIGN);
        let pitch = pitch_bytes / bytes_per_pixel;
        let size = (pitch_bytes as u64)
            .checked_mul(timing.v_active as u64)
            .ok_or(Error::Invalid)?;
        let reservation = pool.reserve(size).map_err(|_| Error::Allocation)?;
        Ok(Self {
            reservation,
            width: timing.h_active,
            height: timing.v_active,
            pitch,
            format,
        })
    }
    /// The GPU address a hub pixel pipe fetches from.
    pub fn gpu_address(&self) -> u64 {
        self.reservation.address()
    }
    /// Pitch in pixels.
    pub fn pitch(&self) -> u32 {
        self.pitch
    }
    pub fn size(&self) -> u64 {
        self.reservation.size()
    }
    /// Zero the surface. A reservation comes back holding whatever was in that
    /// VRAM, so without this a newly enabled stream shows garbage rather than
    /// black. Yields every page: a 4K surface is tens of megabytes.
    pub async fn clear(&mut self) {
        let mapping = self.reservation.mapping();
        let mut offset = 0;
        while offset + 4 <= mapping.len {
            // SAFETY: the pool holds a permanent CPU mapping of this range, and
            // the reservation is ours until it is dropped.
            unsafe { mapping.write32(offset, 0) };
            offset += 4;
            if offset % 4096 == 0 {
                narf_scheduler::yield_now().await;
            }
        }
        // The pipe must not fetch ahead of these writes.
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
    /// The surface as a generic framebuffer, addressed by the host-physical
    /// address of its mapping — the same convention the boot framebuffer uses.
    /// Publishing it is not the same as attaching it to a console.
    pub fn generic_fb(&self) -> GenericFb {
        let mapping = self.reservation.mapping();
        GenericFb::new(
            mapping.phys.raw(),
            self.width,
            self.height,
            self.pitch * self.format.bytes_per_pixel() as u32,
            self.format.bytes_per_pixel() as u8 * 8,
        )
    }
    pub(crate) fn surface(&self) -> Surface {
        Surface {
            address: self.gpu_address(),
            format: self.format,
            pitch: self.pitch,
            viewport_width: self.width,
            viewport_height: self.height,
        }
    }
}

/// `DMUB_CMD__CLK_MGR` (73) with `DMUB_CMD__CLK_MGR_NOTIFY_CLOCKS`: what DMCUB
/// bases its own waits on.
fn clock_notice(clocks: clk::Clocks) -> [u8; 64] {
    let mut command = [0; 64];
    command[0] = 73;
    for (at, khz) in [
        (4, clocks.dispclk_khz),
        (8, clocks.dppclk_khz),
        (12, clocks.dcfclk_khz),
        (16, clocks.deep_sleep_dcfclk_khz),
    ] {
        command[at..at + 4].copy_from_slice(&khz.to_le_bytes());
    }
    command
}
/// The active external scanout, and whoever wants to be told when it changes.
///
/// The framebuffer crate calls into this driver, so this driver cannot call back
/// into it. An observer is how the dependency stays one-way: that crate installs
/// a function pointer, the same way it installs the DRM fbdev hook, and this
/// module calls it when a stream comes up or goes down.
/// Told when the active external scanout appears or goes away.
pub type ScanoutObserver = fn(Option<GenericFb>);
static ACTIVE: SharedRegistryLock<Option<GenericFb>> = SharedRegistryLock::new(None);
static OBSERVER: SharedRegistryLock<Option<ScanoutObserver>> = SharedRegistryLock::new(None);
pub fn active_scanout() -> Option<GenericFb> {
    *ACTIVE.lock()
}
/// Install the observer. Called once during Late init, before any stream exists.
/// If a stream somehow already runs, the observer is told about it immediately so
/// it cannot miss the edge.
pub fn register_scanout_observer(observer: ScanoutObserver) {
    *OBSERVER.lock() = Some(observer);
    let current = *ACTIVE.lock();
    if current.is_some() {
        observer(current);
    }
}
/// Install an observer and recover the previous one, so a test can put the
/// running system's observer back when it is done.
#[cfg(feature = "kernel-test")]
pub(crate) fn swap_scanout_observer_for_test(
    observer: Option<ScanoutObserver>,
) -> Option<ScanoutObserver> {
    let previous = *OBSERVER.lock();
    *OBSERVER.lock() = observer;
    previous
}
/// Makes CPU writes to the active scanout visible to display fetch, for owners
/// whose CPU path is buffered (Navi48 BAR writes pass through HDP).
pub type ScanoutFlush = fn();
static FLUSH: SharedRegistryLock<Option<ScanoutFlush>> = SharedRegistryLock::new(None);
/// Best effort: the owner's flush may be skipped while it is busy, in which
/// case buffered writes still drain on their own, just not promptly.
pub fn flush_active_scanout() {
    let flush = *FLUSH.lock();
    if let Some(flush) = flush {
        // The text console calls this; the owner's state is the driver's.
        let _scope = crate::domain::enter();
        flush();
    }
}
/// Shows the pointer image at a screen position (None hides it) on the
/// active scanout's hardware cursor. Returns false only when the owner has no
/// hardware cursor for it; a busy owner skips the update and returns true, so
/// the caller never paints a software sprite into a hardware-cursor surface.
pub type ScanoutCursor = fn(image: (u32, u32, &[u32]), position: Option<(i32, i32)>) -> bool;
static CURSOR: SharedRegistryLock<Option<ScanoutCursor>> = SharedRegistryLock::new(None);
/// The active scanout's hardware cursor, if its owner published one.
pub fn active_scanout_cursor() -> Option<ScanoutCursor> {
    *CURSOR.lock()
}
/// Attach a hardware cursor to the currently published external scanout.
pub(crate) fn publish_external_cursor(cursor: Option<ScanoutCursor>) {
    if ACTIVE.lock().is_some() {
        *CURSOR.lock() = cursor;
    }
}
/// Publish a scanout owned outside this module, with its flush. Clearing the
/// flush (and cursor) first detaches the hooks before notifying the fb layer.
/// Callers still retain the backing and drain scanout_access's retired CPU
/// views before teardown or buffer reuse; notification alone is not a barrier.
pub(crate) fn publish_external(scanout: Option<GenericFb>, flush: Option<ScanoutFlush>) {
    if scanout.is_none() {
        *FLUSH.lock() = None;
        *CURSOR.lock() = None;
        publish(None);
    } else {
        publish(scanout);
        *FLUSH.lock() = flush;
    }
}
#[cfg(feature = "kernel-test")]
pub(crate) fn publish_for_test(scanout: Option<GenericFb>) {
    publish(scanout);
}
/// Publish a change and notify. The locks are released before the observer runs,
/// so an observer that reads `active_scanout` cannot deadlock against this.
fn publish(scanout: Option<GenericFb>) {
    *ACTIVE.lock() = scanout;
    let observer = *OBSERVER.lock();
    if let Some(observer) = observer {
        observer(scanout);
    }
}

/// Everything one external DisplayPort stream needs, on one pipe.
#[derive(Debug)]
pub struct Pipeline {
    clocks: Clocks,
    dccg: Dccg,
    hubbub: Hubbub,
    otg: Otg,
    hubp: Hubp,
    dpp: Dpp,
    mpc: Mpc,
    opp: Opp,
    output: Output,
    gb_addr_config: Option<u32>,
    /// The DML parameters and rules this pipe's DCN follows.
    dcn: crate::amdgpu_dml::Dcn,
    pipe: u8,
    route: Route,
    streaming: bool,
}

#[derive(Debug)]
enum Output {
    Dp {
        stream: Stream,
        source: amdgpu_dio::Source,
    },
    Hdmi(alloc::boxed::Box<crate::amdgpu_apu_hdmi::Output>),
    Edp(alloc::boxed::Box<Edp>),
}
/// The panel firmware lit, taken over as it runs.
#[derive(Debug)]
struct Edp {
    stream: Stream,
    source: amdgpu_dio::Source,
    panel: crate::amdgpu_edp::Panel,
    /// The phase and modulo of the pixel clock's DTO.
    dto: (u32, u32),
}
impl Edp {
    /// `enable_link_dp` for the panel: its power, then its link as it was. A
    /// link that does not train is reported and used, as Linux does: the panel
    /// may show the stream anyway.
    async fn enable_link(&mut self, loader: &mut Loader) -> Result<(), Error> {
        self.panel.power_on(loader).await?;
        self.panel.identify(loader).await;
        let trained = self.source.retrain(loader, self.panel.link()).await;
        self.panel.restore_level(loader).await;
        match trained {
            Err(
                error @ (crate::amdgpu_dp_training::Error::ClockRecovery
                | crate::amdgpu_dp_training::Error::Equalization),
            ) => {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: panel link not trained: {error:?}"
                );
                Ok(())
            }
            result => result.map_err(Error::Link),
        }
    }
}

impl Output {
    /// The DisplayPort stream encoder, on an output that has one.
    fn stream(&mut self) -> Option<&mut Stream> {
        match self {
            Self::Dp { stream, .. } => Some(stream),
            Self::Edp(edp) => Some(&mut edp.stream),
            Self::Hdmi(_) => None,
        }
    }
}

/// What the platform must tell the pipeline about itself. None of it can be
/// guessed: the memory configuration sets every watermark, the DCHUB reference
/// scales every latency register, and the VCO decides which clocks exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Platform {
    pub memory: Memory,
    pub dchub_refclk_khz: u32,
    pub dentist_vco_khz: u32,
    /// The DPREFCLK spread the DP DTO's reference is lowered by, when the
    /// SPLL spreads (DCN 3.1.4 only).
    pub dpref_spread: Option<clk::Spread>,
}

impl Pipeline {
    /// # Safety
    /// Caller exclusively owns every block this claims — the clock mailbox, the
    /// clock generator, and the OTG, HUBP, DPP, MPCC, OPP and stream frontend at
    /// `pipe` — plus the `route`'s physical transmitter, for the object's
    /// lifetime. `route` must come from this GPU's VBIOS or the DPIA allocator,
    /// never a UCSI connector number. PCI authority and all register and pool
    /// mappings must be permanent.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn new(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        pipe: u8,
        route: Route,
    ) -> Result<Self, Error> {
        // These are the previously qualified DP sequences. Additional APU
        // families enter through new_hdmi, with their TMDS-specific owners.
        if !matches!(
            crate::amdgpu_dcn_profile::Profile::resolve(gpu)?,
            crate::amdgpu_dcn_profile::Profile::Dcn314 | crate::amdgpu_dcn_profile::Profile::Dcn315
        ) {
            return Err(Error::Unsupported);
        }
        // SAFETY: the caller exclusively owns this route and its blocks.
        let output = unsafe {
            Output::Dp {
                stream: Stream::new(gpu, authority, route.frontend)?,
                source: amdgpu_dio::Source::new(gpu, authority, route).map_err(Error::Link)?,
            }
        };
        // SAFETY: forwarded unchanged.
        unsafe { Self::with_output(gpu, authority, pool, pipe, route, output) }
    }
    /// # Safety
    /// Same exclusive pipe/block ownership as `new`; the HDMI output also
    /// owns the route's idle frontend/backend and an unshared PHY PLL.
    #[allow(clippy::too_many_arguments)]
    pub(crate) unsafe fn new_hdmi(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        pipe: u8,
        route: Route,
        output: crate::amdgpu_apu_hdmi::Output,
        gb_addr_config: u32,
    ) -> Result<Self, Error> {
        // SAFETY: forwarded unchanged, with an exclusively owned HDMI route.
        unsafe {
            let mut pipeline = Self::with_output(
                gpu,
                authority,
                pool,
                pipe,
                route,
                Output::Hdmi(alloc::boxed::Box::new(output)),
            )?;
            pipeline.gb_addr_config = Some(gb_addr_config);
            Ok(pipeline)
        }
    }
    /// The pipeline of the panel firmware lit on `pipe`, as it runs. Nothing is
    /// written. [`Self::disable_panel`] turns it off.
    ///
    /// # Safety
    /// As [`Self::new`], for the pipe, frontend and backend of the inherited
    /// panel, whose plane no other owner programs while a call here runs.
    pub(crate) unsafe fn adopt_panel(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        pipe: u8,
        route: Route,
        panel: crate::amdgpu_edp::Panel,
        dto: (u32, u32),
    ) -> Result<Self, Error> {
        // SAFETY: the caller exclusively owns this route and its blocks.
        unsafe {
            let output = Output::Edp(alloc::boxed::Box::new(Edp {
                stream: Stream::new(gpu, authority, route.frontend)?,
                source: amdgpu_dio::Source::adopt_panel(gpu, authority, route)
                    .map_err(Error::Link)?,
                panel,
                dto,
            }));
            let mut pipeline = Self::with_output(gpu, authority, pool, pipe, route, output)?;
            pipeline.streaming = true;
            Ok(pipeline)
        }
    }
    /// What is known of the panel now, before it is turned off again.
    pub(crate) fn refresh_panel(
        &mut self,
        panel: crate::amdgpu_edp::Panel,
        dto: (u32, u32),
    ) -> Result<(), Error> {
        match &mut self.output {
            Output::Edp(edp) if self.streaming => {
                edp.panel = panel;
                edp.dto = dto;
                Ok(())
            }
            _ => Err(Error::Invalid),
        }
    }
    /// The panel's backlight, picture, link and power off, in that order, and
    /// its pipe with them. Every step runs even if one before it failed.
    pub(crate) async fn disable_panel(&mut self, loader: &mut Loader) -> Result<(), Error> {
        if !matches!(self.output, Output::Edp(_)) {
            return Err(Error::Invalid);
        }
        self.tear_down(loader).await
    }
    /// Light the panel again with `surface`, on the mode it had. With `show`
    /// off its plane stays dark, as it was.
    pub(crate) async fn enable_panel(
        &mut self,
        loader: &mut Loader,
        surface: &Surface,
        timing: &Timing,
        platform: &Platform,
        depth: Depth,
        show: bool,
    ) -> Result<(), Error> {
        if self.streaming {
            return Err(Error::Invalid);
        }
        let Output::Edp(edp) = &mut self.output else {
            return Err(Error::Invalid);
        };
        edp.panel.restore_pwm(loader).await?;
        let plan = self.plan(timing, surface, platform)?;
        match self
            .bring_up(
                loader, surface, timing, &plan, platform, depth, [0; 16], show,
            )
            .await
        {
            Ok(()) => {
                self.streaming = true;
                Ok(())
            }
            Err(error) => {
                let _ = self.tear_down(loader).await;
                Err(error)
            }
        }
    }
    /// The start of a mode set that writes the panel's old registers back: the
    /// level of the backlight, and clocks that carry any mode.
    pub(crate) async fn prepare_kept(&mut self, loader: &mut Loader) -> Result<(), Error> {
        let Output::Edp(edp) = &self.output else {
            return Err(Error::Invalid);
        };
        if self.streaming {
            return Err(Error::Invalid);
        }
        edp.panel.restore_pwm(loader).await?;
        let levels = self.clocks.levels().ok_or(Error::Invalid)?;
        let highest = clk::Clocks {
            dispclk_khz: levels.max_dispclk_khz(),
            dppclk_khz: levels.max_dppclk_khz(),
            dcfclk_khz: levels.max_dcfclk_khz(),
            deep_sleep_dcfclk_khz: levels.max_dcfclk_khz(),
            dtbclk_enabled: false,
        };
        let applied = self
            .clocks
            .update(highest, false, &mut clk::Unattached)
            .await?;
        self.notify_clocks(loader, applied).await?;
        Ok(self.clocks.enter_mission_mode().await?)
    }
    /// With the pipe and the timing written back: run the timing, then the panel
    /// and its link.
    pub(crate) async fn start_kept(&mut self, loader: &mut Loader) -> Result<(), Error> {
        self.otg.enable_kept()?;
        let Output::Edp(edp) = &mut self.output else {
            return Err(Error::Invalid);
        };
        edp.stream.connect_to_otg(self.pipe)?;
        edp.enable_link(loader).await?;
        Ok(edp.panel.start_compression(loader).await?)
    }
    /// With the stream described: send it, and light the panel.
    pub(crate) async fn show_kept(&mut self, loader: &mut Loader) -> Result<(), Error> {
        let Output::Edp(edp) = &mut self.output else {
            return Err(Error::Invalid);
        };
        edp.stream.unblank_kept().await?;
        edp.panel.backlight_on(loader).await?;
        self.streaming = true;
        Ok(())
    }
    /// Let PMFW power DCN off, with every pipe off, and tell DMCUB the clocks
    /// that are left.
    pub(crate) async fn enter_low_power(&mut self, loader: &mut Loader) -> Result<(), Error> {
        let left = self.clocks.enter_low_power().await?;
        self.notify_clocks(loader, left).await
    }
    /// The last step of `dcn314_update_clocks`.
    async fn notify_clocks(&self, loader: &mut Loader, clocks: clk::Clocks) -> Result<(), Error> {
        loader
            .command(clock_notice(clocks))
            .await
            .map(drop)
            .map_err(|_| Error::Hardware(clk::Error::Timeout))
    }
    /// Take that back. The clocks are set anew by the next mode set.
    pub(crate) async fn leave_low_power(&mut self) -> Result<(), Error> {
        Ok(self.clocks.leave_low_power().await?)
    }
    unsafe fn with_output(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        pipe: u8,
        route: Route,
        output: Output,
    ) -> Result<Self, Error> {
        let dcn = match crate::amdgpu_dcn_profile::Profile::resolve(gpu)? {
            crate::amdgpu_dcn_profile::Profile::Dcn21 => crate::amdgpu_dml::Dcn::Dcn21,
            crate::amdgpu_dcn_profile::Profile::Dcn312 => crate::amdgpu_dml::Dcn::Dcn312,
            crate::amdgpu_dcn_profile::Profile::Dcn35 => crate::amdgpu_dml::Dcn::Dcn35,
            crate::amdgpu_dcn_profile::Profile::Dcn314 => crate::amdgpu_dml::Dcn::Dcn314,
            crate::amdgpu_dcn_profile::Profile::Dcn315 => crate::amdgpu_dml::Dcn::Dcn315,
            _ => return Err(Error::Hardware(clk::Error::Unsupported)),
        };
        // SAFETY: every claim below is covered by this constructor's contract.
        unsafe {
            Ok(Self {
                clocks: Clocks::new(gpu, authority, pool)?,
                dccg: Dccg::new(gpu, authority)?,
                hubbub: Hubbub::new(gpu, authority)?,
                otg: Otg::new(gpu, authority, pipe)?,
                hubp: Hubp::new(gpu, authority, pipe)?,
                dpp: Dpp::new(gpu, authority, pipe)?,
                mpc: Mpc::new(gpu, authority, pipe)?,
                opp: Opp::new(gpu, authority, pipe)?,
                output,
                gb_addr_config: None,
                dcn,
                pipe,
                route,
                streaming: false,
            })
        }
    }
    /// Construct the pipeline for a discovered sink, deriving its route from the
    /// board's own display topology instead of leaving the caller to assemble
    /// one. The stream frontend is the route's, so the DIG that carries the
    /// stream is the one the board wired to that connector.
    ///
    /// # Safety
    /// Same contract as [`Pipeline::new`], except that the route is derived here
    /// rather than supplied, so the caller no longer has to guarantee it came
    /// from the VBIOS — only that `vbios` is this device's validated snapshot.
    pub unsafe fn for_sink(
        gpu: &AmdGpu,
        authority: Cap<BusDeviceCap, Write>,
        pool: &Pool,
        pipe: u8,
        vbios: &[u8],
        sink: &crate::amdgpu_usbc::Sink,
    ) -> Result<Self, Error> {
        let paths = inventory::display_paths(gpu, vbios).map_err(Error::Inventory)?;
        let routes =
            inventory::routes_for_sink(gpu, &paths, sink, pipe).map_err(Error::Inventory)?;
        // A native sink has exactly one route; a tunnelled one borrows a
        // transmitter, so the candidates are tried in preference order. The busy
        // probe comes first because building a pipeline reserves pool memory, and
        // a rejected candidate must not cost any.
        let mut refused = Error::Inventory(inventory::Error::Unsupported);
        for route in routes {
            // SAFETY: live PCI authority and a permanent register mapping.
            match unsafe { inventory::transmitter_busy(gpu, &authority, route.backend) } {
                Ok(false) => {}
                Ok(true) => continue,
                Err(error) => return Err(Error::Inventory(error)),
            }
            // SAFETY: forwarded unchanged; the route is now board-derived.
            match unsafe { Self::new(gpu, authority, pool, pipe, route) } {
                Ok(pipeline) => return Ok(pipeline),
                Err(error) => refused = error,
            }
        }
        Err(refused)
    }
    /// Read the platform constants this pipeline needs. Only valid after
    /// [`Pipeline::start`], since the memory data rate comes from the DPM table.
    ///
    /// # Safety
    /// Caller holds matching PCI authority and a permanent register mapping, and
    /// `vbios` must be this device's validated snapshot.
    pub unsafe fn platform(
        &self,
        gpu: &AmdGpu,
        authority: &Cap<BusDeviceCap, Write>,
        vbios: &[u8],
    ) -> Result<Platform, Error> {
        let levels = self.clocks.levels().ok_or(Error::Invalid)?;
        // SAFETY: forwarded unchanged from this function's contract.
        unsafe { inventory::platform(gpu, authority, vbios, &levels) }.map_err(Error::Inventory)
    }
    /// The pipe, and with it the timing generator, this pipeline drives.
    pub(crate) fn pipe(&self) -> u8 {
        self.pipe
    }
    pub fn streaming(&self) -> bool {
        self.streaming
    }
    pub(crate) fn select_hdmi(
        &mut self,
        stream: crate::amdgpu_dcn30_hdmi::Stream,
    ) -> Result<(), Error> {
        if self.streaming {
            return Err(Error::Invalid);
        }
        match &mut self.output {
            Output::Hdmi(output) => {
                output.select(stream);
                Ok(())
            }
            Output::Dp { .. } | Output::Edp(_) => Err(Error::Unsupported),
        }
    }
    /// Latch the firmware's clock levels. Nothing can be validated until this
    /// succeeds, so it is separate from construction.
    pub async fn start(&mut self) -> Result<(), Error> {
        self.clocks.start().await?;
        Ok(())
    }
    /// Everything a modeset needs, derived without touching any hardware. A
    /// mode that needs more than the firmware's own DPM ceiling is refused here
    /// rather than part way through programming.
    pub fn plan(
        &mut self,
        timing: &Timing,
        surface: &Surface,
        platform: &Platform,
    ) -> Result<Plan, Error> {
        let levels = self.clocks.levels().ok_or(Error::Invalid)?;
        // The DET this pipe will be given, beside any pipe already live; the
        // mode math has to be done against that, not the IP default.
        let crb = self.hubbub.plan(
            self.pipe,
            surface.viewport_width,
            timing.pixel_clock_khz,
            levels.max_dispclk_khz(),
        )?;
        let config = Config {
            dcn: self.dcn,
            timing: *timing,
            plane: Plane {
                format: surface.format,
                surface_width: surface.viewport_width,
                surface_height: surface.viewport_height,
                viewport_width: surface.viewport_width,
                viewport_height: surface.viewport_height,
                pitch: surface.pitch,
                // The scaler is bypassed, so one tap each.
                h_taps: 1,
                v_taps: 1,
            },
            dentist_vco_khz: platform.dentist_vco_khz,
            cursors: 0,
        };
        let geometry = config.geometry_with_det(u64::from(crb.det_kbytes))?;
        let requirements = config.requirements(&geometry, levels.max_dispclk_khz())?;
        // `requirements` reports the real need even when it exceeds the ceiling,
        // so the refusal is ours to make.
        if requirements.dispclk_khz > levels.max_dispclk_khz()
            || requirements.dppclk_khz > levels.max_dppclk_khz()
        {
            return Err(Error::Bandwidth);
        }
        // A firmware pipe's DTO is outside this owner's lifetime. Keep the
        // shared source at the firmware ceiling while another pipe consumes
        // it; a first update must not lower a clock merely because our cache
        // started at zero.
        let shared = self.hubbub.others_live(self.pipe)?;
        let clocks = ClockState {
            dcfclk_khz: levels.max_dcfclk_khz(),
            fclk_khz: levels.max_fclk_khz(),
            socclk_khz: levels.max_socclk_khz(),
            dispclk_khz: if shared {
                levels.max_dispclk_khz()
            } else {
                requirements.dispclk_khz
            },
            dppclk_khz: if shared {
                levels.max_dppclk_khz()
            } else {
                requirements.dppclk_khz
            },
            deep_sleep_dcfclk_khz: if shared {
                levels.max_dcfclk_khz()
            } else {
                requirements.deep_sleep_dcfclk_khz
            },
        };
        let watermarks = config.watermarks(&platform.memory, &clocks)?;
        let prefetch = config.prefetch(&geometry, &clocks, &watermarks)?;
        // "For 31x apu pstate change is only supported if possible in
        // vactive" (dcn31_calculate_wm_and_dlg_fp), on the DET and compressed
        // buffer this pipe is given.
        let dram_change = config.dram_clock_change(
            &geometry,
            &watermarks,
            &prefetch,
            crb.unbounded,
            u64::from(crb.compbuf_kbytes),
        );
        let pstate_supported = dram_change.support == crate::amdgpu_dml::DramClockChange::Vactive;
        // dcn315_update_soc_for_wm_a: otherwise DCN 3.1.5 computes with the
        // dummy p-state latency, and its clock manager locks p-state (see
        // `ClockManager::set_pstate_support`). DCN 3.1.4 keeps its latency.
        //
        // LINUX-GAP: Linux picks the latency from the previous validation's
        // result, so a mode that cannot hide 129 us alternates between commits.
        // This takes the pairing that comment describes, deterministically.
        let (watermarks, prefetch) =
            if self.dcn == crate::amdgpu_dml::Dcn::Dcn315 && !pstate_supported {
                let watermarks = config.watermarks_with_pstate_latency(
                    &platform.memory,
                    &clocks,
                    Some(crate::amdgpu_dml::Fx::int(
                        crate::amdgpu_dml::DUMMY_PSTATE_LATENCY_US,
                    )),
                )?;
                let prefetch = config.prefetch(&geometry, &clocks, &watermarks)?;
                (watermarks, prefetch)
            } else {
                (watermarks, prefetch)
            };
        // FractionOfUrgentBandwidth for one linear plane without VM, DCC,
        // cursor or chroma: the larger of the active read and the prefetch
        // pixel bandwidth, over the return bandwidth, in thousandths.
        let frac_urg_bw_nom = crate::amdgpu_dml::Fx::int(1000)
            .times(
                requirements
                    .read_bandwidth_bytes_per_us
                    .max(prefetch.required_prefetch_bandwidth_bytes_per_us),
            )
            .over(watermarks.return_bandwidth_bytes_per_us)
            .floor()
            .clamp(0, u32::MAX as i64) as u32;
        let arbiter = crate::amdgpu_dcn_hubbub::Watermarks::from_dml(
            match self.dcn {
                crate::amdgpu_dml::Dcn::Dcn21 => crate::amdgpu_dcn_profile::Profile::Dcn21,
                crate::amdgpu_dml::Dcn::Dcn312 => crate::amdgpu_dcn_profile::Profile::Dcn312,
                crate::amdgpu_dml::Dcn::Dcn35 => crate::amdgpu_dcn_profile::Profile::Dcn35,
                crate::amdgpu_dml::Dcn::Dcn314 => crate::amdgpu_dcn_profile::Profile::Dcn314,
                crate::amdgpu_dml::Dcn::Dcn315 => crate::amdgpu_dcn_profile::Profile::Dcn315,
                crate::amdgpu_dml::Dcn::Dcn320 => crate::amdgpu_dcn_profile::Profile::Dcn320,
                crate::amdgpu_dml::Dcn::Dcn321 => crate::amdgpu_dcn_profile::Profile::Dcn321,
            },
            &watermarks,
            frac_urg_bw_nom,
        );
        let registers = Registers::new(
            &config,
            &geometry,
            &clocks,
            &watermarks,
            &prefetch,
            platform.dchub_refclk_khz,
        )?;
        Ok(Plan {
            clocks,
            registers,
            crb,
            arbiter,
            pstate_supported,
            sync: GlobalSync {
                v_startup_lines: prefetch.v_startup,
                v_update_offset_pix: prefetch.v_update_offset_pix,
                v_update_width_pix: prefetch.v_update_width_pix,
                v_ready_offset_pix: prefetch.v_ready_offset_pix,
            },
        })
    }
    /// Bring the stream up. The order is the substance: clocks before timing,
    /// timing before the plane, a blanked plane before the generator starts, a
    /// trained link before the encoder describes it, and pixels released last.
    /// A failure part way through leaves the stream blanked, not half running.
    pub async fn enable(
        &mut self,
        loader: &mut Loader,
        scanout: &Scanout,
        timing: &Timing,
        platform: &Platform,
        depth: Depth,
        sink_caps: [u8; 16],
    ) -> Result<(), Error> {
        if self.streaming {
            return Err(Error::Invalid);
        }
        let surface = scanout.surface();
        let plan = self.plan(timing, &surface, platform)?;
        match self
            .bring_up(
                loader, &surface, timing, &plan, platform, depth, sink_caps, true,
            )
            .await
        {
            Ok(()) => {
                self.streaming = true;
                publish(Some(scanout.generic_fb()));
                Ok(())
            }
            Err(error) => {
                // Put the pipe back to blanked so no block is left fetching or
                // sending against a surface the caller is about to release.
                let _ = self.tear_down(loader).await;
                Err(error)
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    async fn bring_up(
        &mut self,
        loader: &mut Loader,
        surface: &Surface,
        timing: &Timing,
        plan: &Plan,
        platform: &Platform,
        depth: Depth,
        sink_caps: [u8; 16],
        show: bool,
    ) -> Result<(), Error> {
        // 1. Clocks, with the per-pipe dividers following the global change.
        self.dccg.prepare_dpp(self.pipe).await?;
        let mut consumers = SinglePipe {
            dccg: &mut self.dccg,
            pipe: self.pipe,
        };
        // The clock manager takes the subset it owns; DTBCLK is only needed to
        // source a tunnelled stream's clock.
        let requested = clk::Clocks {
            dispclk_khz: plan.clocks.dispclk_khz,
            dppclk_khz: plan.clocks.dppclk_khz,
            dcfclk_khz: plan.clocks.dcfclk_khz,
            deep_sleep_dcfclk_khz: plan.clocks.deep_sleep_dcfclk_khz,
            dtbclk_enabled: self.route.channel == crate::amdgpu_dmub::Channel::Dpia,
        };
        self.clocks.set_pstate_support(plan.pstate_supported);
        let applied = self.clocks.update(requested, false, &mut consumers).await?;
        if self.dcn == crate::amdgpu_dml::Dcn::Dcn314 {
            self.notify_clocks(loader, applied).await?;
        }
        self.clocks.enter_mission_mode().await?;
        // dcn20_prepare_bandwidth: raise the arbiter watermarks, and shrink
        // the compressed buffer so the DET below fits beside it.
        let refclk_mhz = platform.dchub_refclk_khz / 1000;
        self.hubbub.program_watermarks(
            &plan.arbiter,
            refclk_mhz,
            crate::amdgpu_dcn_hubbub::Mode::Raise,
        )?;
        self.hubbub
            .program_compbuf_size(plan.crb.prepare_compbuf_kbytes, false)
            .await?;
        if let Output::Hdmi(output) = &mut self.output {
            output.prepare(timing).await?;
            self.hubp.blank_strict().await?;
            self.hubp
                .initialize(self.gb_addr_config.ok_or(Error::Invalid)?)?;
            self.hubp.select_vtg(self.pipe)?;
        } else {
            // A DisplayPort stream with one pixel per container and no ODM combine.
            // dccg31 (DCN 3.1.5) has no K1/K2 dividers, and Linux skips the call.
            if self.dccg.has_pixel_rate_div() {
                self.dccg
                    .set_pixel_rate_div(self.pipe, Divider::By1, Divider::By4)?;
            }
            // dcn31_program_pix_clk: a DP stream's pixel clock is its OTG's DP
            // DTO, which nothing else sets for a pipe the boot firmware left idle.
            if let Output::Edp(edp) = &self.output {
                let (phase, modulo) = edp.dto;
                self.dccg.restore_dp_dto(self.pipe, phase, modulo)?;
                self.hubp.blank().await?;
                self.hubp.select_vtg(self.pipe)?;
            } else {
                let reference =
                    clk::dp_dto_reference_khz(self.clocks.dprefclk_khz(), platform.dpref_spread);
                self.dccg
                    .set_dp_dto(self.pipe, timing.pixel_clock_khz, reference)?;
            }
            if self.route.channel == crate::amdgpu_dmub::Channel::Dpia {
                self.dccg.set_dp_stream_clock(
                    self.route.aux,
                    self.pipe,
                    crate::amdgpu_dcn_dccg::StreamClock::Dtbclk,
                )?;
            }
        }

        // 2. Timing, with the global sync the prefetch schedule settled on.
        if matches!(self.output, Output::Hdmi(_)) {
            self.otg.program_tmds_timing(timing, &plan.sync)?;
        } else {
            self.otg.program_timing(timing, &plan.sync)?;
        }

        // 3. The plane, blanked. The pattern generator paints black until the
        // link is up, so nothing undefined is ever sent to the sink.
        self.dpp.program(
            surface.format,
            surface.viewport_width,
            surface.viewport_height,
        )?;
        self.mpc.mux_plane(self.pipe, self.pipe)?;
        self.opp.program(
            Encoding::Rgb,
            surface.viewport_width,
            surface.viewport_height,
        )?;
        self.opp.set_blank(true)?;

        // 4. The pipe, still blanked, with the deadlines this surface needs, on
        // the DET the mode math was done for (dcn20_program_pipe).
        self.hubbub
            .program_det_size(self.pipe, plan.crb.det_kbytes)?;
        self.hubp.set_unbounded_requesting(plan.crb.unbounded)?;
        self.hubp.program(surface, &plan.registers)?;
        self.hubp.blank().await?;

        // 5. Start the timing generator. It now sends blanked frames, which is
        // what the sink needs to see before and during training.
        self.otg.enable()?;
        // dce110_apply_single_controller_ctx_to_hw: the front end takes this
        // generator's pixels, whatever it took before.
        if self.dcn == crate::amdgpu_dml::Dcn::Dcn314 {
            if let Some(stream) = self.output.stream() {
                stream.connect_to_otg(self.pipe)?;
            }
        }

        // 6. On a tunnel, ask the host router for the bandwidth this mode needs
        // before the link comes up. A tunnel shares its router with USB data and
        // the other endpoints, so the bandwidth has to be asked for; an endpoint
        // that does no allocation keeps the fixed allocation it was created with,
        // which is not a failure. The endpoint's own non-reduced maxima then
        // bound training, independently of what the sink reports.
        let mut limits = Limits {
            rate: 30,
            lanes: 4,
            pixel_clock_khz: timing.pixel_clock_khz,
            bits_per_pixel: depth.bits_per_pixel() as u8,
            // `train` overwrites this from the route, which is the authority on
            // whether the link is tunnelled.
            dpia: false,
        };
        if self.route.channel == crate::amdgpu_dmub::Channel::Dpia {
            let required = timing
                .pixel_clock_khz
                .saturating_mul(depth.bits_per_pixel());
            match crate::amdgpu_dp_tunnel::allocate(loader, self.route.aux, required).await {
                Ok(allocation) => {
                    if allocation.max_link_rate != 0 {
                        limits.rate = limits.rate.min(allocation.max_link_rate);
                    }
                    if allocation.max_lanes != 0 {
                        limits.lanes = limits.lanes.min(allocation.max_lanes);
                    }
                }
                Err(crate::amdgpu_dp_tunnel::Error::Unsupported) => {}
                Err(error) => return Err(Error::Tunnel(error)),
            }
        }

        // 7. Train the link. The pixel clock and depth bound what rate and lane
        // count are acceptable, so an untrainable mode fails here.
        match &mut self.output {
            Output::Dp { source, stream } => {
                let settings = source.train(loader, sink_caps, limits).await?;
                // 8. Describe the stream at the rate training settled on.
                stream.program(timing, depth, settings.rate)?;
            }
            Output::Hdmi(output) => output.enable().await?,
            Output::Edp(edp) => {
                edp.enable_link(loader).await?;
                edp.stream
                    .program(timing, depth, edp.panel.link().settings.rate)?;
            }
        }

        // 9. Release pixels: the pipe first, then the encoder, then the
        // formatter. Unblanking the formatter last means the sink never sees a
        // frame the pipe was not yet fetching for.
        if show {
            self.hubp.unblank().await?;
        }
        if let Some(stream) = self.output.stream() {
            stream.unblank().await?;
        }
        self.opp.set_blank(false)?;
        if let Output::Edp(edp) = &mut self.output {
            edp.panel.backlight_on(loader).await?;
        }

        // 10. dcn20_optimize_bandwidth: grow the compressed buffer once every
        // DET has applied, and — when this is the hub's only live pipe, so the
        // values describe everything it serves — program the arbiter exactly.
        if !self.hubbub.others_live(self.pipe)? {
            self.hubbub.program_watermarks(
                &plan.arbiter,
                refclk_mhz,
                crate::amdgpu_dcn_hubbub::Mode::Exact,
            )?;
        }
        self.hubbub
            .program_compbuf_size(plan.crb.compbuf_kbytes, true)
            .await?;
        Ok(())
    }
    /// Take the stream down in the reverse order, and keep going past a failing
    /// step: a block left running would keep fetching from released memory.
    async fn tear_down(&mut self, loader: &mut Loader) -> Result<(), Error> {
        let mut first = Ok(());
        let mut record = |result: Result<(), Error>| {
            if first.is_ok() {
                first = result;
            }
        };
        if let Output::Edp(edp) = &mut self.output {
            edp.panel.stop_self_refresh(loader).await;
            record(edp.panel.backlight_off(loader).await.map_err(Error::Link));
        }
        record(self.opp.set_blank(true).map_err(Error::Hardware));
        if let Some(stream) = self.output.stream() {
            record(stream.blank().await.map_err(Error::Hardware));
        }
        let hubp_stopped = if matches!(self.output, Output::Hdmi(_)) {
            self.hubp.blank_strict().await
        } else {
            self.hubp.blank().await
        };
        record(hubp_stopped.map_err(Error::Hardware));
        match &mut self.output {
            Output::Dp { source, stream } => {
                record(source.disable(loader).await.map_err(Error::Link));
                record(stream.reset().map_err(Error::Hardware));
            }
            Output::Hdmi(output) => record(output.disable().await.map_err(Error::Hdmi)),
            // dcn31_reset_back_end_for_pipe: the timing stops first here.
            // dp_disable_link_phy and edp_power_control(false) follow.
            Output::Edp(edp) => {
                edp.panel.sink_off(loader).await;
                record(self.otg.disable().await.map_err(Error::Hardware));
                record(edp.source.disable(loader).await.map_err(Error::Link));
                record(edp.panel.power_off(loader).await.map_err(Error::Link));
                record(edp.stream.reset().map_err(Error::Hardware));
            }
        }
        // Linux's DP 8b/10b SST order: link down first so the sink never sees
        // TPS1, then `disable_stream` releases the front end's FIFO.
        if self.route.channel == crate::amdgpu_dmub::Channel::Dpia {
            // Hand the tunnel's bandwidth back, or the other endpoints on this
            // router never see it again.
            record(
                crate::amdgpu_dp_tunnel::release(loader, self.route.aux)
                    .await
                    .map_err(Error::Tunnel),
            );
        }
        if !matches!(self.output, Output::Edp(_)) {
            record(self.otg.disable().await.map_err(Error::Hardware));
        }
        if let Output::Hdmi(output) = &mut self.output {
            record(output.stop_clock().map_err(Error::Hdmi));
        }
        // A disabled pipe gives its DET back (dcn20_prepare_bandwidth's
        // program_det_size(.., 0)) and stops unbounded requesting.
        record(
            self.hubbub
                .program_det_size(self.pipe, 0)
                .map_err(Error::Hardware),
        );
        record(
            self.hubbub
                .wait_for_det_apply(self.pipe)
                .await
                .map_err(Error::Hardware),
        );
        record(
            self.hubp
                .set_unbounded_requesting(false)
                .map_err(Error::Hardware),
        );
        record(self.mpc.release(self.pipe).map_err(Error::Hardware));
        if self.route.channel == crate::amdgpu_dmub::Channel::Dpia {
            record(
                self.dccg
                    .set_dp_stream_clock(
                        self.route.aux,
                        self.pipe,
                        crate::amdgpu_dcn_dccg::StreamClock::Disabled,
                    )
                    .map_err(Error::Hardware),
            );
        }
        self.streaming = false;
        // The panel's surface is its KMS owner's, which keeps it.
        if !matches!(self.output, Output::Edp(_)) {
            publish(None);
            crate::scanout_access::wait_retired().await;
        }
        first
    }
    /// Take the stream down. Release the scanout only after `Ok(())`;
    /// on error the caller retains it until a later shutdown proves retirement.
    pub async fn disable(&mut self, loader: &mut Loader) -> Result<(), Error> {
        self.tear_down(loader).await
    }
}

/// A validated modeset, derived entirely from the mode math.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub clocks: ClockState,
    pub registers: Registers,
    /// This pipe's share of the return buffer, and the compressed buffer.
    pub crb: crate::amdgpu_dcn_hubbub::Plan,
    /// The DCHUBBUB arbiter watermarks for this plane.
    pub arbiter: crate::amdgpu_dcn_hubbub::Watermarks,
    /// Whether the DRAM clock may change: only when it fits in vactive.
    pub pstate_supported: bool,
    pub sync: GlobalSync,
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dcn_display_tests.rs"]
mod tests;
