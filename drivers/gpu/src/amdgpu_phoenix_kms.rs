//! Phoenix inherited-mode KMS with native, fence-ordered linear page flips.
//!
//! The original panel timing/link/viewport remain owned and unchanged. Only
//! buffers with the inherited pitch/extent and linear 8888 layout are admitted.
//! Before a flip, wait on the BO's producer fences without a display lock.
//! Pins retire only when SURFACE_EARLIEST_INUSE proves a later address latched.
//! A flip that is late or a blank that does not drain is logged and the next
//! commit goes on, as in Linux. Only a device that is gone ends the display.
use crate::drm::card::{
    Card, Connector, ConnectorStatus, ConnectorType, Crtc, Encoder, EncoderType, FlipStamp,
    NativeOutput, PlaneFrame, ScanoutPin, VblankTime,
};
use crate::drm::ioctl::DrmModeModeInfo;
use crate::{
    amdgpu::AmdGpu,
    amdgpu_dcn30_flip::{Flip, Poll},
    amdgpu_dcn_clk::Error,
    amdgpu_dcn_hubp::Hubp,
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, Write};
use narf_filesystem::FsError;
use narf_graphics_driver::generic::GenericFb;
use narf_lib::{mutex::SharedMutex, sync::SharedRegistryLock};
const CRTC: u32 = 1;
const ENCODER: u32 = 2;
const CONNECTOR: u32 = 3;
const FORMATS: [u32; 2] = [0x34325258, 0x34325241];
/// How long one commit waits for its flip before the worker looks for newer
/// work. The flip stays in flight.
const FLIP_US: u64 = 100_000;
/// `drm_atomic_helper_wait_for_flip_done`'s 10 s.
const FLIP_DONE_MS: u64 = 10_000;
/// How long a frame waits for its rendering, as `amdgpu_dm_commit_planes`.
const RENDER_MS: u64 = 5_000;
static NEXT: AtomicU64 = AtomicU64::new(1);
/// No display, or its device is gone.
const OFF: u8 = 0;
/// Commits reach the hardware.
const RUNNING: u8 = 1;
/// A GPU reset has the hardware. Commits are accepted and wait for its end.
const PAUSED: u8 = 2;
static STATE: AtomicU8 = AtomicU8::new(OFF);
/// A system suspend has the display. Kept apart from [`STATE`], since a reset
/// may begin behind the suspend, and neither may end the other's pause.
static SUSPENDED: AtomicBool = AtomicBool::new(false);
/// Whether commits reach the hardware.
fn running() -> bool {
    STATE.load(Ordering::Acquire) == RUNNING && !SUSPENDED.load(Ordering::Acquire)
}
#[derive(Clone, Copy, Debug)]
struct Meta {
    generation: u64,
    card: u32,
    fb: GenericFb,
    boot_mc: u64,
}
static META: SharedRegistryLock<Option<Meta>> = SharedRegistryLock::new(None);
/// Something the pipe can fetch: a client's pinned buffer, or the console's
/// inherited surface (None), and the flip-complete ticket that waits for it.
#[derive(Debug, Default)]
struct Surface {
    pin: Option<ScanoutPin>,
    ticket: Option<u64>,
    /// Counts the commits, so the newer of two surfaces is known.
    /// [`Mailbox::request`] sets it.
    number: u64,
}
/// A programmed flip that has not latched yet.
struct Flight {
    ticket: Option<u64>,
    /// When its event is given up.
    deadline: narf_time::Deadline,
}
struct Display {
    meta: Meta,
    flip: Flip,
    hubp: Hubp,
    /// What the last flip known to have latched shows (None: the console).
    shown: Option<ScanoutPin>,
    /// What was programmed after it, oldest first (None: the console). The
    /// pipe may fetch any of them until a later one is known to have latched.
    pending: Vec<Option<ScanoutPin>>,
    /// [`Surface::number`] of the surface programmed last.
    number: u64,
    flight: Option<Flight>,
}
impl Display {
    fn address(&self, pin: &Option<ScanoutPin>) -> u64 {
        pin.as_ref().map_or(self.meta.boot_mc, |pin| pin.address())
    }
    /// The surface programmed last.
    fn newest(&self) -> &Option<ScanoutPin> {
        self.pending.last().unwrap_or(&self.shown)
    }
    /// Release what the pipe no longer fetches. True once the newest surface
    /// has latched.
    fn settle(&mut self) -> Result<bool, Error> {
        let Some(last) = self.pending.len().checked_sub(1) else {
            return Ok(true);
        };
        let latched = !self.flip.pending()?;
        let used = if latched {
            Some(last)
        } else {
            // An earlier flip latched after its wait ended.
            let address = self.flip.in_use()?;
            if address == self.address(&self.shown) {
                None
            } else {
                self.pending[..last]
                    .iter()
                    .position(|pin| self.address(pin) == address)
            }
        };
        if let Some(used) = used {
            self.shown = self.pending.drain(..=used).next_back().flatten();
        }
        Ok(latched)
    }
    /// Look after the flip in flight: send its event once it latched, or
    /// after as long as Linux waits for one. A lost flip keeps its buffers
    /// until a later one latches.
    fn land(&mut self) -> Result<(), Error> {
        let latched = self.settle()?;
        let Some(flight) = self
            .flight
            .take_if(|flight| latched || flight.deadline.expired())
        else {
            return Ok(());
        };
        let position = if latched {
            self.flip.position().ok()
        } else {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: phoenix flip_done timed out; old and new buffers retained"
            );
            None
        };
        match (flight.ticket, position) {
            (Some(ticket), Some(position)) => crate::drm::card::flips(0).lock().complete(
                ticket,
                FlipStamp {
                    ns: narf_time::wall::monotonic_ns(),
                    sequence: position.frame,
                },
            ),
            (ticket, _) => complete(ticket),
        }
        Ok(())
    }
    /// Flip to `surface` and light the pipe, in the order of
    /// `dc_commit_state`: the address, the unblank, and only then the wait. A
    /// blanked pipe fetches nothing, so its flip cannot latch.
    async fn show(&mut self, surface: Surface) -> Result<(), Error> {
        // The event of a flip still in flight goes out with this one.
        let earlier = self.flight.take().and_then(|flight| flight.ticket);
        self.flight = Some(Flight {
            ticket: surface.ticket.or(earlier),
            deadline: narf_time::Deadline::after_ms(FLIP_DONE_MS),
        });
        // Retain the new pin BEFORE the first address write, even on failure
        // or cancellation. A buffer programmed again needs one place only.
        let address = self.address(&surface.pin);
        let boot = self.meta.boot_mc;
        self.pending
            .retain(|pin| pin.as_ref().map_or(boot, |pin| pin.address()) != address);
        self.pending.push(surface.pin);
        self.number = surface.number;
        self.flip.program(address)?;
        self.hubp.unblank().await?;
        match self.flip.wait(FLIP_US, &mut Poll).await {
            Ok(()) | Err(Error::Timeout) => self.land(),
            Err(error) => Err(error),
        }
    }
    /// Turn the pipe dark. As `hubp2_set_blank_regs`, requests that do not
    /// retire are logged and the pipe is blank anyway.
    async fn blank(&mut self) -> Result<(), Error> {
        // drm_crtc_vblank_off: a dark CRTC sends its pending events at once.
        self.give_up();
        match self.hubp.blank_strict().await {
            Err(Error::Timeout) => {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: phoenix blank: outstanding requests did not retire; blanked anyway"
                );
                Ok(())
            }
            result => result,
        }
    }
    /// Turn the pipe dark once the flip in flight has landed or was given up
    /// (`drm_atomic_helper_wait_for_flip_done`).
    async fn darken(&mut self) -> Result<(), Error> {
        while self.flight.is_some() {
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
            self.land()?;
        }
        self.blank().await
    }
    /// Send the event of the flip in flight without waiting for it.
    fn give_up(&mut self) {
        complete(self.flight.take().and_then(|flight| flight.ticket));
    }
    async fn apply(&mut self, work: Work) -> Result<(), Error> {
        match work {
            Work { on: false, .. } => self.blank().await,
            Work {
                surface: Some(surface),
                ..
            } => self.show(surface).await,
            Work { surface: None, .. } => self.hubp.unblank().await,
        }
    }
}
struct Owners {
    current: Option<Display>,
    retired: narf_lib::tcb_arena::TcbVec<Display>,
}
static OWNER: SharedMutex<Owners> = SharedMutex::new(Owners {
    current: None,
    retired: narf_lib::tcb_arena::TcbVec::new(),
});
#[derive(Clone, Copy)]
struct Clock {
    last_frame: u32,
    last_ns: u64,
    period: u64,
    stamp: VblankTime,
    /// The frame counter went on while nobody read it. The next reading is the
    /// new base, as after `drm_crtc_vblank_on`.
    stale: bool,
}
static CLOCK: SharedRegistryLock<Option<Clock>> = SharedRegistryLock::new(None);
/// Prepared while the graphics owner holds this GPU. No queue is advertised.
pub(crate) struct Prepared(Display);
impl core::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PhoenixInheritedDisplay")
            .field("geometry", &self.0.meta.fb)
            .finish_non_exhaustive()
    }
}
/// What the display owes its clients. The power state is kept apart from the
/// surface, so neither request can replace the other.
#[derive(Debug)]
struct Mailbox {
    /// The newest surface asked for. It waits here while the display is off,
    /// as a CRTC's plane state does.
    surface: Option<Surface>,
    /// The number of the last commit.
    commits: u64,
    on: bool,
    /// The worker has not applied `on` yet.
    power: bool,
    /// A worker runs.
    working: bool,
}
#[derive(Debug)]
struct Work {
    on: bool,
    surface: Option<Surface>,
}
impl Mailbox {
    const fn new() -> Self {
        Self {
            surface: None,
            commits: 0,
            on: true,
            power: false,
            working: false,
        }
    }
    /// Show `surface` next. Returns what to release, as [`Self::keep_newer`].
    #[must_use]
    fn request(&mut self, mut surface: Surface) -> Surface {
        self.commits += 1;
        surface.number = self.commits;
        self.keep_newer(surface)
    }
    /// Keep the newer of `surface` and the one that waits. Its event covers
    /// that of the older one. Returns what the caller lets go of without the
    /// lock ([`release`]): the older buffer, and the ticket of an event that
    /// is due now, since a dark display flips nothing.
    fn keep_newer(&mut self, surface: Surface) -> Surface {
        let (mut newer, mut older) = match self.surface.take() {
            Some(waiting) if waiting.number > surface.number => (waiting, surface),
            waiting => (surface, waiting.unwrap_or_default()),
        };
        newer.ticket = newer.ticket.max(older.ticket.take());
        if !self.on {
            older.ticket = newer.ticket.take();
        }
        self.surface = Some(newer);
        older
    }
    /// Turn the display on or off. Returns the ticket of an event that is
    /// due now.
    #[must_use]
    fn request_power(&mut self, on: bool) -> Option<u64> {
        self.on = on;
        self.power = true;
        let surface = self.surface.as_mut().filter(|_| !on)?;
        surface.ticket.take()
    }
    fn has_work(&self) -> bool {
        self.power || (self.on && self.surface.is_some())
    }
    fn take(&mut self) -> Option<Work> {
        self.has_work().then(|| {
            self.power = false;
            Work {
                on: self.on,
                surface: self.surface.take_if(|_| self.on),
            }
        })
    }
    /// `surface` still waits for a display that can show it, unless a newer
    /// one was asked for. Returns what to release, as [`Self::keep_newer`].
    #[must_use]
    fn put_back(&mut self, surface: Option<Surface>) -> Surface {
        self.power = true;
        surface.map_or_else(Surface::default, |surface| self.keep_newer(surface))
    }
}
static MAILBOX: SharedRegistryLock<Mailbox> = SharedRegistryLock::new(Mailbox::new());
/// Send the flip-complete event of `ticket` in the last known vblank.
fn complete(ticket: Option<u64>) {
    crate::drm::card::complete_flip_ticket(0, ticket);
}
/// Unpin a buffer that was never programmed, and send its event.
fn release(surface: Surface) {
    complete(surface.ticket);
}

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
        modes: [mode(fb)].into_iter().collect(),
    });
    c.native.push(NativeOutput {
        connector: CONNECTOR,
        edid: None,
        timings: [timing(fb)].into_iter().collect(),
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
        pending: Vec::new(),
        number: 0,
        flight: None,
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
    let previous = META.lock().replace(meta);
    *CLOCK.lock() = None;
    // A reset replaces the hardware owner, not the card: its clients keep
    // their framebuffers and the mode they set.
    let kept = previous.is_some_and(|old| {
        let extent = |fb: GenericFb| (fb.addr, fb.width, fb.height, fb.pitch);
        old.card == card && extent(old.fb) == extent(meta.fb)
    });
    if !kept {
        if !crate::drm_registry::attach_mode_state(card, fixed_card(meta.fb)) {
            return Err(FsError::NoDevice);
        }
        let stale = MAILBOX.lock().surface.take();
        release(stale.unwrap_or_default());
    }
    // The inherited pipe has been proven and its native KMS state attached.
    // Retire a late-published firmware card before accepting native flips.
    crate::sysfb::remove_conflicting_framebuffers(
        meta.fb.addr,
        u64::from(meta.fb.pitch) * u64::from(meta.fb.height),
        "amdgpu",
    );
    STATE.store(RUNNING, Ordering::Release);
    drop(owner);
    // What the clients last asked for, before or during a reset.
    kick();
    narf_scheduler::spawn(async move {
        while active() && META.lock().is_some_and(|m| m.generation == meta.generation) {
            let _ = vblank(CRTC);
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
        }
    });
    Ok(())
}
/// Hand the pipe back to the console before the platform's reset. Commits
/// made meanwhile wait for the next owner, or for [`resume`]. Keep every
/// possibly fetched pin: the next publish quarantines this whole owner.
pub(crate) async fn quiesce() {
    let _ = STATE.compare_exchange(RUNNING, PAUSED, Ordering::AcqRel, Ordering::Acquire);
    let mut owner = OWNER.lock().await;
    if let Some(display) = owner.current.as_mut() {
        // dm_suspend keeps the shown state for the end of the reset.
        let surface = Surface {
            pin: display.newest().clone(),
            ticket: display.flight.take().and_then(|flight| flight.ticket),
            number: display.number,
        };
        let released = MAILBOX.lock().put_back(Some(surface));
        release(released);
        if let Err(error) = display.show(Surface::default()).await {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: phoenix console not restored: {error:?}"
            );
        }
    }
    *CLOCK.lock() = None;
}
/// Go on with the owner [`quiesce`] paused, if no new one was published.
pub(crate) fn resume() {
    if STATE
        .compare_exchange(PAUSED, RUNNING, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        kick();
    }
}
/// The display, dark and left alone for a system suspend ([`suspend`]).
/// Dropping it brings the picture back.
#[derive(Debug)]
pub(crate) struct Suspended(());
impl Drop for Suspended {
    fn drop(&mut self) {
        if let Some(clock) = CLOCK.lock().as_mut() {
            clock.stale = true;
        }
        SUSPENDED.store(false, Ordering::Release);
        kick();
    }
}
/// `dm_suspend` for the inherited mode: the last flip has landed, no commit
/// reaches the hardware, and the pipe is blank. The link and the panel are the
/// platform's to turn off (`amdgpu_phoenix_panel`). `None` without a running
/// display. A pipe that does not go dark fails the suspend, and the display goes
/// on. A GPU reset that begins meanwhile keeps the pipe, and the caller finds
/// out by its rings.
pub(crate) async fn suspend() -> Result<Option<Suspended>, Error> {
    if !running() {
        return Ok(None);
    }
    SUSPENDED.store(true, Ordering::Release);
    let suspended = Suspended(());
    // The worker finishes the commit it has begun.
    let mut owner = OWNER.lock().await;
    let ours = STATE.load(Ordering::Acquire) == RUNNING;
    if let Some(display) = owner.current.as_mut().filter(|_| ours) {
        // The resume lights the pipe again, or leaves a dark display dark.
        let released = MAILBOX.lock().put_back(None);
        release(released);
        display.darken().await?;
    }
    drop(owner);
    Ok(Some(suspended))
}
/// The inherited mode with its newest picture.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Inherited {
    pub(crate) pipe: u8,
    /// The surface programmed last. Its pin stays with the display.
    pub(crate) surface: crate::amdgpu_dcn_hubp::Surface,
    /// Whether the clients want the display on.
    pub(crate) on: bool,
}
/// What the pipe shows, or shows again after a system suspend.
pub(crate) async fn inherited() -> Option<Inherited> {
    let owner = OWNER.lock().await;
    let display = owner.current.as_ref()?;
    let fb = display.meta.fb;
    Some(Inherited {
        pipe: display.hubp.instance(),
        surface: crate::amdgpu_dcn_hubp::Surface {
            address: display.address(display.newest()),
            format: crate::amdgpu_dml::Format::Rgb32,
            pitch: fb.pitch / 4,
            viewport_width: fb.width,
            viewport_height: fb.height,
        },
        on: MAILBOX.lock().on,
    })
}
/// Withdraw a display whose card could not be published.
pub(crate) async fn withdraw() {
    quiesce().await;
    stop();
}
/// End the display: no commit reaches the hardware any more.
fn stop() {
    STATE.store(OFF, Ordering::Release);
    let surface = MAILBOX.lock().surface.take();
    release(surface.unwrap_or_default());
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
/// Whether commits are accepted, a GPU reset under way included.
pub(crate) fn active() -> bool {
    STATE.load(Ordering::Acquire) != OFF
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
/// Run the worker if there is work and none runs.
fn kick() {
    if !running() {
        return;
    }
    let mut mailbox = MAILBOX.lock();
    if !mailbox.has_work() || core::mem::replace(&mut mailbox.working, true) {
        return;
    }
    drop(mailbox);
    narf_scheduler::spawn(worker());
}
/// Take `frame` for display. False when it can never be shown. The pipe
/// needs no graphics queue: frames are shown while the GPU resets or after
/// its queues were withdrawn.
pub(crate) fn present(display: u8, frame: PlaneFrame, ticket: Option<u64>) -> bool {
    if display != 0 || !active() {
        return false;
    }
    let Some(meta) = *META.lock() else {
        return false;
    };
    if !valid_frame(meta, &frame) {
        return false;
    }
    let released = {
        let mut mailbox = MAILBOX.lock();
        // `stop` empties the mailbox after it cleared the state.
        if !active() {
            return false;
        }
        mailbox.request(Surface {
            pin: frame.bo,
            ticket,
            ..Surface::default()
        })
    };
    release(released);
    kick();
    true
}
pub(crate) fn request_active(display: u8, on: bool) {
    if display == 0 && active() {
        let due = MAILBOX.lock().request_power(on);
        complete(due);
        kick();
    }
}
pub(crate) fn restore() {
    if !active() {
        return;
    }
    let released = {
        let mut mailbox = MAILBOX.lock();
        mailbox.on = true;
        mailbox.power = true;
        mailbox.request(Surface::default())
    };
    release(released);
    kick();
}
/// Wait for the producers' fences, as `amdgpu_dm_commit_planes` does before a
/// flip. A fence that ends with an error ends its wait like any other, and an
/// expired wait is logged and the frame shown.
async fn wait_rendered(pin: &crate::amdgpu_gem::ScanoutPin) {
    let deadline = narf_time::Deadline::after_ms(RENDER_MS);
    while running()
        && pin
            .object()
            .dma_buf()
            .resv
            .fences(narf_filesystem::dma_buf::DmaResvUsage::Write)
            .iter()
            .any(|fence| fence.status() == 0)
    {
        if deadline.expired() {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: phoenix waiting for the frame's fences timed out"
            );
            return;
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
    }
}
/// Give back work that found no running display. It waits for the end of a
/// reset, and is let go of when the display was stopped.
fn hand_back(work: Work) {
    let released = {
        let mut mailbox = MAILBOX.lock();
        // `stop` empties the mailbox after it cleared the state.
        if active() {
            mailbox.put_back(work.surface)
        } else {
            work.surface.unwrap_or_default()
        }
    };
    release(released);
}
async fn worker() {
    let mut late = false;
    loop {
        let work = {
            let mut mailbox = MAILBOX.lock();
            let work = if running() { mailbox.take() } else { None };
            if work.is_none() && !(late && running()) {
                mailbox.working = false;
                return;
            }
            work
        };
        match &work {
            Some(work) => {
                if let Some(pin) = work.surface.as_ref().and_then(|s| s.pin.as_ref()) {
                    wait_rendered(pin).await;
                }
            }
            // Only a late flip is left to look after.
            None => {
                narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await;
            }
        }
        let mut owner = OWNER.lock().await;
        let Some(display) = owner.current.as_mut().filter(|_| running()) else {
            if let Some(work) = work {
                hand_back(work);
            }
            continue;
        };
        let result = match work {
            Some(work) => display.apply(work).await,
            None => display.land(),
        };
        if let Err(error) = result {
            use core::fmt::Write as _;
            // The commit's event goes out in any case; its buffers stay.
            display.give_up();
            let gone = matches!(error, Error::DeviceGone | Error::Revoked);
            if gone {
                stop();
            }
            static LIMIT: crate::ratelimit::RateLimit = crate::ratelimit::RateLimit::new();
            if LIMIT.allow() {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: phoenix commit failed {error:?}; {}",
                    if gone {
                        "display stopped"
                    } else {
                        "the next one tries again"
                    }
                );
            }
        }
        late = display.flight.is_some();
    }
}
fn vblank(crtc: u32) -> Option<VblankTime> {
    if !running() || crtc != CRTC {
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
                stale: false,
            });
            if core::mem::take(&mut clock.stale) {
                (clock.last_frame, clock.last_ns) = (pos.frame, now);
            }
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
