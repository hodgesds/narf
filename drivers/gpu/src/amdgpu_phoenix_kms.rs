//! Phoenix inherited-mode KMS with native, fence-ordered linear page flips.
//!
//! The original panel timing/link/viewport remain owned and unchanged. Only
//! buffers with the inherited pitch/extent and linear 8888 layout are admitted.
//! Before a flip, wait on the BO's producer fences without a display lock.
//! Pins retire only when SURFACE_EARLIEST_INUSE proves the next address latched.
use crate::drm::card::{
    Card, Connector, ConnectorStatus, ConnectorType, Crtc, Encoder, EncoderType, FlipStamp,
    NativeOutput, PlaneFrame, ScanoutPin, VblankTime,
};
use crate::drm::ioctl::DrmModeModeInfo;
use crate::{
    amdgpu::AmdGpu,
    amdgpu_dcn30_flip::{Flip, Poll},
    amdgpu_dcn_hubp::Hubp,
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, Write};
use narf_filesystem::FsError;
use narf_graphics_driver::generic::GenericFb;
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};
const CRTC: u32 = 1;
const ENCODER: u32 = 2;
const CONNECTOR: u32 = 3;
const FORMATS: [u32; 2] = [0x34325258, 0x34325241];
const FLIP_US: u64 = 100_000;
static NEXT: AtomicU64 = AtomicU64::new(1);
static ENABLED: AtomicBool = AtomicBool::new(true);
static RUNNING: AtomicBool = AtomicBool::new(false);
static WORKING: AtomicBool = AtomicBool::new(false);
#[derive(Clone, Copy, Debug)]
struct Meta {
    generation: u64,
    card: u32,
    fb: GenericFb,
    boot_mc: u64,
}
static META: IrqSafeSpinLock<Option<Meta>> = IrqSafeSpinLock::new(None);
struct Display {
    meta: Meta,
    flip: Flip,
    hubp: Hubp,
    shown: Option<ScanoutPin>,
    pending: Option<ScanoutPin>,
}
impl Display {
    async fn present(
        &mut self,
        f: &PlaneFrame,
        ticket: Option<u64>,
    ) -> Result<(), crate::amdgpu_dcn_clk::Error> {
        // Retain the new pin BEFORE the first address write, even on failure
        // or cancellation. The previous shown pin is still retained as well.
        self.pending = f.bo.clone();
        let address = self.pending.as_ref().map(|p| p.address()).unwrap_or(0);
        let result = async {
            self.flip.program(address)?;
            self.flip.wait(FLIP_US, &mut Poll).await?;
            self.hubp.unblank().await
        }
        .await;
        if result.is_ok() {
            self.shown = self.pending.take();
            let pos = self.flip.position().ok();
            if let (Some(ticket), Some(pos)) = (ticket, pos) {
                crate::drm::card::flips(0).lock().complete(
                    ticket,
                    FlipStamp {
                        ns: narf_time::wall::monotonic_ns(),
                        sequence: pos.frame,
                    },
                );
            }
        }
        result
    }
}
struct Owners {
    current: Option<Display>,
    retired: Vec<Display>,
}
static OWNER: Mutex<Owners> = Mutex::new(Owners {
    current: None,
    retired: Vec::new(),
});
#[derive(Clone, Copy)]
struct Clock {
    last_frame: u32,
    last_ns: u64,
    period: u64,
    stamp: VblankTime,
}
static CLOCK: IrqSafeSpinLock<Option<Clock>> = IrqSafeSpinLock::new(None);
/// Prepared while the graphics owner holds this GPU. No queue is advertised.
pub(crate) struct Prepared(Display);
impl core::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PhoenixInheritedDisplay")
            .field("geometry", &self.0.meta.fb)
            .finish_non_exhaustive()
    }
}
#[derive(Clone)]
enum Command {
    Frame(PlaneFrame, Option<u64>),
    Restore,
    Active(bool),
}
struct Request {
    generation: u64,
    command: Command,
}
static MAILBOX: IrqSafeSpinLock<Option<Request>> = IrqSafeSpinLock::new(None);

fn mode(fb: GenericFb) -> crate::Mode {
    crate::Mode {
        width: fb.width,
        height: fb.height,
        bpp: 32,
        refresh_hz: 60,
    }
}
fn timing(fb: GenericFb) -> DrmModeModeInfo {
    // drm_sysfb_mode: inherited fixed timing has no programmable blanking.
    let mut t = crate::drm::ioctl::mode_to_wire(&mode(fb));
    t.clock = (u64::from(fb.width) * u64::from(fb.height) * 60 / 1000) as u32;
    t.hdisplay = fb.width as u16;
    t.hsync_start = t.hdisplay;
    t.hsync_end = t.hdisplay;
    t.htotal = t.hdisplay;
    t.vdisplay = fb.height as u16;
    t.vsync_start = t.vdisplay;
    t.vsync_end = t.vdisplay;
    t.vtotal = t.vdisplay;
    t.vrefresh = 60;
    t.r#type = (1 << 6) | (1 << 3);
    t
}
pub(crate) fn fixed_card(fb: GenericFb) -> Card {
    let mut c = Card::new(
        "amdgpu",
        "NARF Phoenix inherited-mode native scanout",
        (3, 64, 0),
    );
    c.native_atomic = true;
    c.plane_formats = Some(&FORMATS);
    c.vblank_source = Some(vblank);
    c.crtcs.push(Crtc {
        id: CRTC,
        mode: Some(mode(fb)),
        enabled: true,
        primary_fb: None,
        x: 0,
        y: 0,
    });
    c.encoders.push(Encoder {
        id: ENCODER,
        encoder_type: EncoderType::None,
        possible_crtcs: 1,
        possible_clones: 0,
        crtc_id: Some(CRTC),
    });
    c.connectors.push(Connector {
        id: CONNECTOR,
        connector_type: ConnectorType::Unknown,
        connector_type_id: 1,
        status: ConnectorStatus::Connected,
        encoder_id: Some(ENCODER),
        modes: alloc::vec![mode(fb)],
    });
    c.native.push(NativeOutput {
        connector: CONNECTOR,
        edid: None,
        timings: alloc::vec![timing(fb)],
        broadcast_rgb: None,
        vrr_capable: None,
        colorspace: None,
        hdr_output_metadata: None,
        max_bpc: None,
        color_format: None,
    });
    c
}
/// # Safety
/// Sole ownership of the matched live HUBP/OTG, its inherited scanout and
/// matching GPU mappings/authority through withdrawal and any failed flip.
pub(crate) async unsafe fn prepare(
    gpu: &AmdGpu,
    cap: Cap<BusDeviceCap, Write>,
    fb: GenericFb,
    fb_base: u64,
) -> Result<Prepared, FsError> {
    let (pipe, boot_mc) = crate::amdgpu_platform::inherited_pipe(gpu, cap, fb, fb_base)
        .map_err(|_| FsError::NoDevice)?;
    // SAFETY: exact live-pipe ownership was transferred by the caller, and
    // inherited_pipe checked linear RGB, VTG routing and both in-use addresses.
    let mut flip = unsafe { Flip::new_phoenix(gpu, cap, pipe) }.map_err(|_| FsError::NoDevice)?;
    // SAFETY: same inherited, verified live pipe; no other display owner uses it.
    let hubp = unsafe { Hubp::adopt_phoenix(gpu, cap, pipe) }.map_err(|_| FsError::NoDevice)?;
    flip.adopt(boot_mc);
    let start = flip.position().map_err(|_| FsError::NoDevice)?.frame;
    let deadline = narf_time::Deadline::after_ms(200);
    loop {
        if flip.position().map_err(|_| FsError::NoDevice)?.frame != start {
            break;
        }
        if deadline.expired() {
            return Err(FsError::NoDevice);
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
    }
    Ok(Prepared(Display {
        meta: Meta {
            generation: NEXT.fetch_add(1, Ordering::AcqRel),
            card: 0,
            fb,
            boot_mc,
        },
        flip,
        hubp,
        shown: None,
        pending: None,
    }))
}
pub(crate) async fn publish(mut prepared: Prepared, card: u32) -> Result<(), FsError> {
    let mut owner = OWNER.lock().await;
    if let Some(old) = owner.current.take() {
        owner.retired.push(old);
    }
    prepared.0.meta.card = card;
    let meta = prepared.0.meta;
    owner.current = Some(prepared.0);
    *META.lock() = Some(meta);
    *CLOCK.lock() = None;
    if !crate::drm_registry::attach_mode_state(card, fixed_card(meta.fb)) {
        return Err(FsError::NoDevice);
    }
    // The inherited pipe has been proven and its native KMS state attached.
    // Retire a late-published firmware card before accepting native flips.
    crate::sysfb::remove_conflicting_framebuffers(
        meta.fb.addr,
        u64::from(meta.fb.pitch) * u64::from(meta.fb.height),
        "amdgpu",
    );
    ENABLED.store(true, Ordering::Release);
    RUNNING.store(true, Ordering::Release);
    drop(owner);
    narf_scheduler::spawn(async move {
        while RUNNING.load(Ordering::Acquire)
            && META.lock().is_some_and(|m| m.generation == meta.generation)
        {
            let _ = vblank(CRTC);
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
    });
    Ok(())
}
/// Stop admission before the platform's reset. Keep the current owner and
/// every possibly fetched pin. The next publish quarantines this whole owner.
pub(crate) async fn quiesce() {
    RUNNING.store(false, Ordering::Release);
    let queued = MAILBOX.lock().take();
    if let Some(r) = queued {
        finish(&r.command);
    }
    let mut owner = OWNER.lock().await;
    if let Some(display) = owner.current.as_mut() {
        let restored = async {
            display.flip.program(display.meta.boot_mc)?;
            display.flip.wait(FLIP_US, &mut Poll).await?;
            display.hubp.unblank().await
        }
        .await;
        if restored.is_ok() {
            display.shown = None;
            display.pending = None;
        }
    }
    *CLOCK.lock() = None;
}
pub(crate) fn registered() -> bool {
    META.lock().is_some()
}
fn same_mode(a: &DrmModeModeInfo, b: &DrmModeModeInfo) -> bool {
    a.clock == b.clock
        && a.hdisplay == b.hdisplay
        && a.hsync_start == b.hsync_start
        && a.hsync_end == b.hsync_end
        && a.htotal == b.htotal
        && a.vdisplay == b.vdisplay
        && a.vsync_start == b.vsync_start
        && a.vsync_end == b.vsync_end
        && a.vtotal == b.vtotal
        && a.flags == b.flags
}
pub(crate) fn active() -> bool {
    RUNNING.load(Ordering::Acquire)
}
pub(crate) fn crtc_display(crtc: u32) -> Option<u8> {
    (active() && crtc == CRTC).then_some(0)
}
pub(crate) fn route(display: u8, connector: Option<u32>) -> bool {
    active() && display == 0 && connector.is_none_or(|c| c == CONNECTOR)
}
pub(crate) fn connector_crtc(connector: u32, display: Option<u8>) -> bool {
    active() && connector == CONNECTOR && display.is_none_or(|d| d == 0)
}
pub(crate) fn offers(display: u8, connector: Option<u32>, m: &DrmModeModeInfo) -> bool {
    route(display, connector) && META.lock().is_some_and(|s| same_mode(m, &timing(s.fb)))
}
pub(crate) fn request_mode(display: u8, m: Option<&DrmModeModeInfo>) -> bool {
    m.map_or_else(|| route(display, None), |m| offers(display, None, m))
}
pub(crate) fn format(display: u8, fourcc: u32) -> bool {
    active() && display == 0 && FORMATS.contains(&fourcc)
}
pub(crate) fn framebuffer_admitted(pitch: u32, width: u32, height: u32) -> bool {
    META.lock()
        .is_some_and(|m| pitch == m.fb.pitch && width == m.fb.width && height == m.fb.height)
}
pub(crate) fn placement(
    fb: (u32, u32, u32),
    size: (u32, u32),
    src: (u32, u32, u32, u32),
    dst: (i32, i32, u32, u32),
) -> bool {
    framebuffer_admitted(fb.0, fb.1, fb.2)
        && size == (fb.1, fb.2)
        && src == (0, 0, fb.1, fb.2)
        && dst == (0, 0, fb.1, fb.2)
}
pub(crate) fn planes(
    display: u8,
    connector: Option<u32>,
    m: Option<&DrmModeModeInfo>,
    size: Option<(u32, u32)>,
    p: &crate::drm_native_planes::DisplayPlanes,
) -> Result<(), &'static str> {
    if !route(display, connector)
        || !request_mode(display, m)
        || !format(display, p.primary_format)
        || p.overlays.iter().any(Option::is_some)
        || p.setup.primary.is_some()
        || p.setup.overlays.iter().any(Option::is_some)
        || !META.lock().is_some_and(|s| {
            size.is_none_or(|v| v == (s.fb.width, s.fb.height))
                && (p.pitches[0] == 0 || p.pitches[0] == s.fb.pitch)
        })
    {
        return Err("Phoenix inherited mode requires one full-screen linear 8888 primary at its original pitch");
    }
    Ok(())
}
fn valid_frame(meta: Meta, f: &PlaneFrame) -> bool {
    f.bo.as_ref().is_some_and(|pin| {
        pin.object().card() == Some(meta.card)
            && pin.placement().cpu_visible()
            && pin.byte_len() >= u64::from(f.pitch) * u64::from(f.height)
    }) && (f.pitch, f.width, f.height) == (meta.fb.pitch, meta.fb.width, meta.fb.height)
        && FORMATS.contains(&f.format)
        && f.modifier == 0
        && f.offsets == [0; 2]
        && f.chroma_pitch == 0
        && f.placement.is_none()
        && f.bo.as_ref().is_some_and(|p| {
            p.address() != 0
                && p.address() % (256) == 0
                && p.address()
                    .checked_add(p.byte_len())
                    .is_some_and(|end| end <= 1 << 48)
        })
}
fn finish(command: &Command) {
    if let Command::Frame(_, ticket) = command {
        crate::drm::card::complete_flip_ticket(0, *ticket);
    }
}
fn queue(meta: Meta, command: Command) -> bool {
    let current = META.lock();
    if !active() || !current.is_some_and(|m| m.generation == meta.generation) {
        return false;
    }
    match &command {
        Command::Active(on) => ENABLED.store(*on, Ordering::Release),
        Command::Restore => ENABLED.store(true, Ordering::Release),
        _ => {}
    }
    let replaced = MAILBOX.lock().replace(Request {
        generation: meta.generation,
        command,
    });
    drop(current);
    if let Some(old) = replaced {
        finish(&old.command);
    }
    if !WORKING.swap(true, Ordering::AcqRel) {
        narf_scheduler::spawn(worker());
    }
    true
}
pub(crate) fn present(display: u8, frame: PlaneFrame, ticket: Option<u64>) -> bool {
    if display != 0 || !active() || !ENABLED.load(Ordering::Acquire) {
        return false;
    }
    let Some(meta) = *META.lock() else {
        return false;
    };
    if !valid_frame(meta, &frame) || !crate::amdgpu_gfx11_submit::ready(meta.card) {
        return false;
    }
    queue(meta, Command::Frame(frame, ticket))
}
pub(crate) fn request_active(display: u8, on: bool) {
    if display == 0 {
        let meta = *META.lock();
        if let Some(meta) = meta {
            queue(meta, Command::Active(on));
        }
    }
}
pub(crate) fn restore() {
    let meta = *META.lock();
    if let Some(meta) = meta {
        queue(meta, Command::Restore);
    }
}
async fn wait_rendered(
    pin: &crate::amdgpu_gem::ScanoutPin,
    generation: u64,
) -> Result<(), FsError> {
    let deadline = narf_time::Deadline::after_ms(5000);
    loop {
        let fences = pin
            .object()
            .dma_buf()
            .resv
            .fences(narf_filesystem::dma_buf::DmaResvUsage::Write);
        let statuses: Vec<_> = fences.iter().map(|f| f.status()).collect();
        if statuses.iter().any(|&s| s < 0) {
            return Err(FsError::Canceled);
        }
        if statuses.iter().all(|&s| s > 0) {
            return Ok(());
        }
        if deadline.expired()
            || !active()
            || !META.lock().is_some_and(|m| m.generation == generation)
        {
            return Err(FsError::TimedOut);
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
    }
}
async fn worker() {
    loop {
        let request = MAILBOX.lock().take();
        let Some(request) = request else {
            WORKING.store(false, Ordering::Release);
            if MAILBOX.lock().is_some() && !WORKING.swap(true, Ordering::AcqRel) {
                continue;
            }
            return;
        };
        if let Command::Frame(f, _) = &request.command {
            if let Some(pin) = f.bo.as_ref() {
                if wait_rendered(pin, request.generation).await.is_err() {
                    finish(&request.command);
                    continue;
                }
            }
        }
        let mut owner = OWNER.lock().await;
        let Some(display) = owner
            .current
            .as_mut()
            .filter(|d| active() && d.meta.generation == request.generation)
        else {
            finish(&request.command);
            continue;
        };
        let result = match &request.command {
            Command::Frame(f, ticket) => {
                if !ENABLED.load(Ordering::Acquire) {
                    finish(&request.command);
                    continue;
                }
                display.present(f, *ticket).await
            }
            Command::Restore => {
                let result = async {
                    display.flip.program(display.meta.boot_mc)?;
                    display.flip.wait(FLIP_US, &mut Poll).await?;
                    display.hubp.unblank().await
                }
                .await;
                if result.is_ok() {
                    display.shown = None;
                    display.pending = None;
                }
                result
            }
            Command::Active(on) => {
                if *on {
                    display.hubp.unblank().await
                } else {
                    display.hubp.blank_strict().await
                }
            }
        };
        if let Err(error) = result {
            use core::fmt::Write as _;
            RUNNING.store(false, Ordering::Release);
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: phoenix scanout failed {error:?}; old and pending buffers retained"
            );
        }
        finish(&request.command);
    }
}
fn vblank(crtc: u32) -> Option<VblankTime> {
    if !active() || crtc != CRTC {
        return None;
    }
    if let Some(mut owner) = OWNER.try_lock() {
        if let Some(display) = owner.current.as_mut() {
            let pos = display.flip.position().ok()?;
            let now = narf_time::wall::monotonic_ns();
            let mut cache = CLOCK.lock();
            let mut clock = cache.unwrap_or(Clock {
                last_frame: pos.frame,
                last_ns: now,
                period: 0,
                stamp: VblankTime {
                    count: u64::from(pos.frame),
                    start_ns: now,
                    ns: now,
                    period_ns: 0,
                },
            });
            let delta = pos.frame.wrapping_sub(clock.last_frame) & 0xffffff;
            if delta != 0 {
                clock.period = now.saturating_sub(clock.last_ns) / u64::from(delta);
                clock.last_frame = pos.frame;
                clock.last_ns = now;
                clock.stamp = VblankTime {
                    count: clock.stamp.count.saturating_add(u64::from(delta)),
                    start_ns: now,
                    ns: now,
                    period_ns: clock.period,
                };
            }
            *cache = Some(clock);
            return Some(clock.stamp);
        }
    }
    CLOCK.lock().map(|c| c.stamp)
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_phoenix_kms_tests.rs"]
mod tests;
