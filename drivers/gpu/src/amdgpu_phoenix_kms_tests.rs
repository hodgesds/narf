use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
fn fixture() -> (AmdGpu, Vec<u32>, GenericFb, u64) {
    let mut gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let mut words = alloc::vec![0u32;0x40000];
    gpu.regs.virt = words.as_mut_ptr() as u64;
    gpu.regs.len = words.len() as u64 * 4;
    let dcn = gpu
        .ip_blocks
        .iter_mut()
        .find(|b| b.hw_id == crate::amdgpu_discovery::HW_ID_DCN)
        .unwrap();
    dcn.base_addrs[2] = 0x34c0;
    gpu.fb_bar.phys = narf_memory::PhysAddr::new(0x90000000);
    gpu.fb_bar.len = 64 << 20;
    gpu.vram.visible_size = 64 << 20;
    let fb = GenericFb::new(0x90002000, 1280, 800, 5120, 32);
    let fb_base = 0x8000000000;
    let mc = fb_base + 0x2000;
    let pipe = 2usize;
    let delta = pipe * 0xdc;
    let base = 0x34c0;
    words[base + 0x1b41 + pipe * 0x80] = 1;
    words[base + 0x5f3 + delta] = (pipe as u32) << 4;
    words[base + 0x5e5 + delta] = 8;
    words[base + 0x5ea + delta] = 1280 | (800 << 16);
    words[base + 0x607 + delta] = 1279;
    for at in [0x60a, 0x621, 0x625] {
        words[base + at + delta] = mc as u32;
        words[base + at + delta + 1] = (mc >> 32) as u32;
    }
    (gpu, words, fb, fb_base)
}
fn phoenix_inherited_scanout_requires_exact_live_linear_surface() -> TestResult {
    let (mut gpu, mut words, fb, base) = fixture();
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    assert_eq!(
        crate::amdgpu_platform::inherited_pipe(&gpu, cap, fb, base),
        Ok((2, 0x8000002000))
    );
    let b = 0x34c0 + 2 * 0xdc;
    for (reg, bad) in [
        (0x5e5, 10),
        (0x5e7, 1),
        (0x5e9, 1),
        (0x5ea, 1280 | (799 << 16)),
        (0x607, 1278),
        (0x609, 1),
        (0x61a, 1),
        (0x678, 1),
        (0x5f3, 0),
        (0x625, 0x3000),
    ] {
        let old = words[b + reg];
        words[b + reg] = bad;
        assert!(crate::amdgpu_platform::inherited_pipe(&gpu, cap, fb, base).is_err());
        words[b + reg] = old;
    }
    let mut wrong = fb;
    wrong.addr += 4096;
    assert!(crate::amdgpu_platform::inherited_pipe(&gpu, cap, wrong, base).is_err());
    let len = gpu.regs.len;
    gpu.regs.len = 0x100;
    assert!(crate::amdgpu_platform::inherited_pipe(&gpu, cap, fb, base).is_err());
    gpu.regs.len = len;
    cap.revoke();
    assert!(crate::amdgpu_platform::inherited_pipe(&gpu, cap, fb, base).is_err());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_inherited_scanout_requires_exact_live_linear_surface
);
fn phoenix_native_flip_uses_dcn314_offsets_and_latch_proof() -> TestResult {
    let (gpu, mut words, _, _) = fixture();
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // SAFETY: fixture exclusively owns bounded inert register memory.
    let mut flip = unsafe { Flip::new_phoenix(&gpu, cap, 2) }.unwrap();
    let base = 0x34c0;
    let h = base + 2 * 0xdc;
    let o = base + 2 * 0x80;
    words[o + 0x1b8b] = 0xdead0000;
    flip.pipe_control_lock(true).unwrap();
    assert_eq!(words[o + 0x1b8a], 1);
    assert_eq!(words[o + 0x1b8b], 0xdead0000);
    flip.pipe_control_lock(false).unwrap();
    flip.set_interrupt(crate::amdgpu_dcn30_flip::Interrupt::Vupdate, true)
        .unwrap();
    assert_ne!(words[o + 0x1b89] & 0x1000, 0);
    let address = 0x8000100000;
    flip.program(address).unwrap();
    assert_eq!(words[h + 0x60a], address as u32);
    assert_eq!(words[h + 0x60b], (address >> 32) as u32);
    assert!(flip.pending().unwrap()); // Old EARLIEST_INUSE still protects its buffer.
    words[h + 0x625] = address as u32;
    words[h + 0x626] = (address >> 32) as u32;
    assert!(!flip.pending().unwrap());
    cap.revoke();
    let before = words[h + 0x60a];
    assert!(flip.program(0x8000200000).is_err());
    assert_eq!(words[h + 0x60a], before);
    // SAFETY: constructors validate the inert fixture and perform no I/O.
    assert!(unsafe {
        Flip::new_phoenix(
            &gpu,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
            4,
        )
    }
    .is_err());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_native_flip_uses_dcn314_offsets_and_latch_proof
);
fn phoenix_fixed_kms_advertises_only_inherited_primary() -> TestResult {
    let fb = GenericFb::new(0x90000000, 1920, 1080, 7680, 32);
    let card = fixed_card(fb);
    assert_eq!(card.driver_name, "amdgpu");
    assert_eq!(card.version, (3, 64, 0));
    assert!(card.native_atomic);
    assert_eq!(card.crtcs.len(), 1);
    assert_eq!(card.connectors.len(), 1);
    assert_eq!(card.encoders.len(), 1);
    assert_eq!(card.plane_formats, Some(&FORMATS[..]));
    assert!(!card.gfx12_modifiers);
    assert!(card.native_planes.is_empty());
    assert!(card.crtc_color.is_empty());
    assert!(card.vrr_enabled.is_empty());
    assert!(card.native[0].edid.is_none());
    assert_eq!(card.native[0].timings.len(), 1);
    assert_eq!(card.native[0].timings[0].hdisplay, 1920);
    assert_eq!(card.native[0].timings[0].vdisplay, 1080);
    let mut other = timing(fb);
    assert!(same_mode(&other, &timing(fb)));
    other.htotal += 1;
    assert!(!same_mode(&other, &timing(fb)));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_fixed_kms_advertises_only_inherited_primary
);

fn phoenix_cursor_framebuffer_creation_is_independent_of_scanout() -> TestResult {
    use crate::amdgpu_gem::{self as gem, GemState};
    use crate::amdgpu_uapi as u;
    use crate::drm::fb_cmd::{FbCmd, FB_MODIFIERS};

    // Reproduce KWin's 24x24 and 32x32 AR24, pitch 256, 8KiB requests
    // from the HawkPoint desktop boot. The display still requires 1920x1200.
    let fb = GenericFb::new(0x9000_0000, 1920, 1200, 7680, 32);
    struct RestoreMeta(Option<Meta>);
    impl Drop for RestoreMeta {
        fn drop(&mut self) {
            *META.lock() = self.0;
        }
    }
    let _restore = RestoreMeta(META.lock().replace(Meta {
        generation: 0,
        card: u32::MAX,
        fb,
        boot_mc: 0,
    }));
    let mut card = fixed_card(fb);
    let state = GemState::new();
    let create_bo = |bytes: u64| {
        let mut create = [0u8; 32];
        create[..8].copy_from_slice(&bytes.to_le_bytes());
        create[8..16].copy_from_slice(&4096u64.to_le_bytes());
        create[16..24].copy_from_slice(&u64::from(u::AMDGPU_GEM_DOMAIN_GTT).to_le_bytes());
        gem::dispatch(0xc020_6440, create.as_mut_ptr() as usize, &state).unwrap();
        let handle = u32::from_le_bytes(create[..4].try_into().unwrap());
        (handle, state.object(handle).unwrap())
    };
    let (handle, object) = create_bo(8192);
    for size in [24, 32] {
        let cmd = FbCmd {
            width: size,
            height: size,
            pixel_format: 0x3432_5241,
            flags: FB_MODIFIERS,
            handles: [handle, 0, 0, 0],
            pitches: [256, 0, 0, 0],
            ..Default::default()
        };
        let id = card.addfb2_bo(&cmd, object.clone(), 42).unwrap();
        let created = card.framebuffer(id).unwrap();
        assert_eq!(
            (created.width, created.height, created.pitch),
            (size, size, 256)
        );
        assert!(!placement(
            (256, size, size),
            (size, size),
            (0, 0, size, size),
            (0, 0, size, size)
        ));
        assert!(crate::drm_ioctl_bridge::check_native_plane(
            &card,
            id,
            Some(mode(fb)),
            (0, 0),
            None,
        )
        .is_err());
        assert!(!object.pinned());
    }
    // A viewport fitting inside a larger framebuffer is insufficient on
    // the inherited pipe. Check both extent and pitch before legacy pins,
    // including the correct extent with a larger, otherwise valid stride.
    let (handle, object) = create_bo(10 << 20);
    for (width, height, pitch, admitted) in [
        (1920, 1200, 7680, true),
        (1920, 1200, 7936, false),
        (1984, 1200, 7936, false),
        (1920, 1208, 7680, false),
    ] {
        let cmd = FbCmd {
            width,
            height,
            pixel_format: 0x3432_5258,
            flags: FB_MODIFIERS,
            handles: [handle, 0, 0, 0],
            pitches: [pitch, 0, 0, 0],
            ..Default::default()
        };
        let id = card.addfb2_bo(&cmd, object.clone(), 42).unwrap();
        assert_eq!(
            crate::drm_ioctl_bridge::check_native_plane(&card, id, Some(mode(fb)), (0, 0), None,)
                .is_ok(),
            admitted
        );
        assert!(!object.pinned());
    }
    assert!(placement(
        (7680, 1920, 1200),
        (1920, 1200),
        (0, 0, 1920, 1200),
        (0, 0, 1920, 1200),
    ));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_cursor_framebuffer_creation_is_independent_of_scanout
);

/// The owner of the fixture's pipe 2, showing the console.
fn pipe(gpu: &AmdGpu, cap: Cap<BusDeviceCap, Write>, card: u32) -> Display {
    Display {
        meta: Meta {
            generation: 999,
            card,
            fb: GenericFb::new(0x90000000, 64, 16, 256, 32),
            boot_mc: 0x8000002000,
        },
        // SAFETY: exclusively owned inert register fixture, no hardware fetches it.
        flip: unsafe { Flip::new_phoenix(gpu, cap, 2) }.unwrap(),
        // SAFETY: same inert pipe, already modeled as enabled by fixture().
        hubp: unsafe { Hubp::adopt_phoenix(gpu, cap, 2) }.unwrap(),
        shown: None,
        pending: Vec::new(),
        number: 0,
        flight: None,
    }
}
/// Real pinned buffers and an owned pipe over inert registers. The pipe shows
/// `buffers[0]`.
struct Scanout {
    display: Display,
    words: Vec<u32>,
    cap: Cap<BusDeviceCap, Write>,
    buffers: Vec<narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>>,
    card: u32,
    _state: crate::amdgpu_gem::GemState,
    _memory: narf_driver_runtime::DmaBuffer,
}
impl Scanout {
    /// Registers of the fixture's pipe 2.
    const HUBP: usize = 0x34c0 + 2 * 0xdc;
    const CNTL: usize = Self::HUBP + 0x5f3;
    const IN_USE: usize = Self::HUBP + 0x625;
    const NO_OUTSTANDING: u32 = 2;
    fn new(card: u32) -> Self {
        use crate::amdgpu_gem::{self as gem, VramHeap};
        use narf_driver_runtime::{alloc_coherent, DomainId};
        let memory = alloc_coherent(16 * 4096, DomainId::DRIVER_2).unwrap();
        let map = narf_bus::MmioRegion {
            phys: narf_memory::PhysAddr::new(memory.dma_addr().raw()),
            virt: memory.cpu_mut_ptr_at::<u8>(0) as u64,
            len: 16 * 4096,
            kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
        };
        // SAFETY: coherent fixture backing remains alive beyond its BOs and heap.
        let pool =
            unsafe { crate::amdgpu_vram::Pool::from_owned_range(map, 0x8000100000) }.unwrap();
        gem::register_vram_heap(
            card,
            VramHeap {
                pool,
                fb_base: 0x8000100000,
                fb_offset: memory.dma_addr().raw(),
                unmapped: None,
            },
        );
        let state = gem::GemState::for_card(card);
        let buffers: Vec<_> = (0..3)
            .map(|_| {
                let mut b = [0u8; 32];
                b[..8].copy_from_slice(&4096u64.to_le_bytes());
                b[16..24].copy_from_slice(
                    &u64::from(crate::amdgpu_uapi::AMDGPU_GEM_DOMAIN_VRAM).to_le_bytes(),
                );
                gem::dispatch(0xc0206440, b.as_mut_ptr() as usize, &state).unwrap();
                state
                    .object(u32::from_le_bytes(b[..4].try_into().unwrap()))
                    .unwrap()
            })
            .collect();
        let (gpu, mut words, _, _) = fixture();
        words[Self::CNTL] |= Self::NO_OUTSTANDING;
        let cap =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        let mut scanout = Self {
            display: pipe(&gpu, cap, card),
            words,
            cap,
            buffers,
            card,
            _state: state,
            _memory: memory,
        };
        let shown = scanout.pin(0);
        scanout.latch(shown.address());
        scanout.display.shown = Some(shown);
        scanout
    }
    fn pin(&self, buffer: usize) -> ScanoutPin {
        narf_lib::tcb_arena::TcbArc::new(
            crate::amdgpu_gem::GemObject::pin_scanout(&self.buffers[buffer]).unwrap(),
        )
    }
    fn surface(&self, buffer: usize, ticket: Option<u64>) -> Surface {
        Surface {
            pin: Some(self.pin(buffer)),
            ticket,
            ..Surface::default()
        }
    }
    /// The pipe fetches only `address` from here on.
    fn latch(&mut self, address: u64) {
        self.words[Self::IN_USE] = address as u32;
        self.words[Self::IN_USE + 1] = (address >> 32) as u32;
    }
    fn blanked(&self) -> bool {
        self.words[Self::CNTL] & 1 != 0
    }
    fn pinned(&self) -> [bool; 3] {
        core::array::from_fn(|i| self.buffers[i].pinned())
    }
    /// Apply `work`; the pipe latches it only if it is lit by then and
    /// `latches` is set.
    fn apply(&mut self, work: Work, latches: bool) -> Result<(), Error> {
        use core::{
            future::Future,
            task::{Context, Poll as TaskPoll, Waker},
        };
        let address = work
            .surface
            .as_ref()
            .map(|surface| self.display.address(&surface.pin));
        let mut future = core::pin::pin!(self.display.apply(work));
        // The first poll programs the flip and arms its wait.
        if let TaskPoll::Ready(result) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            return result;
        }
        if let (true, Some(address), 0) = (latches, address, self.words[Self::CNTL] & 1) {
            self.words[Self::IN_USE] = address as u32;
            self.words[Self::IN_USE + 1] = (address >> 32) as u32;
        }
        narf_scheduler::block_on_spin(future)
    }
}
impl Drop for Scanout {
    fn drop(&mut self) {
        self.display.shown = None;
        self.display.pending.clear();
        self.buffers.clear();
        crate::amdgpu_gem::unregister_vram_heap(self.card);
    }
}
fn show(surface: Surface) -> Work {
    Work {
        on: true,
        surface: Some(surface),
    }
}
fn reserve() -> u64 {
    crate::drm::card::flips(0).lock().reserve()
}
fn completed(ticket: u64) -> bool {
    crate::drm::card::flips(0).lock().stamp(ticket).is_some()
}

fn phoenix_cancelled_flip_keeps_both_real_scanout_pins() -> TestResult {
    use core::{
        future::Future,
        task::{Context, Poll as TaskPoll, Waker},
    };
    let mut s = Scanout::new(0xfefe_1900);
    let mut frame = PlaneFrame::linear(0, 256, 64, 16, FORMATS[0]);
    frame.bo = Some(s.pin(1));
    assert!(valid_frame(s.display.meta, &frame));
    {
        let mut future = core::pin::pin!(s.display.show(Surface {
            pin: frame.bo,
            ..Surface::default()
        }));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(future.as_mut().poll(&mut cx), TaskPoll::Pending));
    }
    assert_eq!(s.pinned(), [true, true, false]);
    assert_eq!(
        s.display.shown.as_ref().unwrap().address(),
        s.pin(0).address()
    );
    assert_eq!(s.display.pending.len(), 1);
    // Revocation refuses the next MMIO; dropping that failed future also
    // cannot release either buffer that the first programming may have fetched.
    s.cap.revoke();
    assert!(s.display.flip.program(s.display.meta.boot_mc).is_err());
    assert_eq!(s.pinned(), [true, true, false]);
    s.display.shown = None;
    s.display.pending.clear();
    assert_eq!(s.pinned(), [false; 3]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_cancelled_flip_keeps_both_real_scanout_pins
);

/// `drm_atomic_helper_wait_for_flip_done` logs a flip that is late, and the
/// next commit goes on.
fn phoenix_late_flip_does_not_stop_the_next_one() -> TestResult {
    let mut s = Scanout::new(0xfefe_1901);
    let (late, next) = (reserve(), reserve());
    let work = show(s.surface(1, Some(late)));
    assert_eq!(s.apply(work, false), Ok(()));
    // Not shown yet, and not reported as shown. Either buffer may be fetched.
    assert!(!completed(late));
    assert_eq!(s.pinned(), [true, true, false]);
    let work = show(s.surface(2, Some(next)));
    assert_eq!(s.apply(work, true), Ok(()));
    assert!(completed(late) && completed(next));
    assert!(s.display.flight.is_none());
    assert_eq!(s.pinned(), [false, false, true]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_late_flip_does_not_stop_the_next_one
);

fn phoenix_flip_that_latches_late_sends_its_event_and_frees_older_buffers() -> TestResult {
    let mut s = Scanout::new(0xfefe_1902);
    let ticket = reserve();
    let work = show(s.surface(1, Some(ticket)));
    assert_eq!(s.apply(work, false), Ok(()));
    assert_eq!(s.display.land(), Ok(()));
    assert!(!completed(ticket) && s.pinned()[0]);
    let address = s.pin(1).address();
    s.latch(address);
    assert_eq!(s.display.land(), Ok(()));
    assert!(completed(ticket));
    assert_eq!(s.pinned(), [false, true, false]);
    // Two flips that did not latch in time: the first one did in the end, so
    // only what came before it is free.
    let work = show(s.surface(0, None));
    assert_eq!(s.apply(work, false), Ok(()));
    let work = show(s.surface(2, None));
    assert_eq!(s.apply(work, false), Ok(()));
    assert_eq!(s.pinned(), [true; 3]);
    let address = s.pin(0).address();
    s.latch(address);
    assert_eq!(s.display.land(), Ok(()));
    assert_eq!(s.pinned(), [true, false, true]);
    // The console takes the pipe back and frees every client buffer.
    let work = show(Surface::default());
    assert_eq!(s.apply(work, true), Ok(()));
    assert_eq!(s.pinned(), [false; 3]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_flip_that_latches_late_sends_its_event_and_frees_older_buffers
);

/// One commit turns the display on and brings a frame. Neither request
/// replaces the other, and the pipe is lit before its flip is waited for.
fn phoenix_power_on_followed_by_a_frame_lights_the_pipe() -> TestResult {
    let mut s = Scanout::new(0xfefe_1903);
    let mut mailbox = Mailbox::new();
    assert!(mailbox.take().is_none());
    assert_eq!(mailbox.request_power(false), None);
    let off = mailbox.take().unwrap();
    assert!(!off.on && off.surface.is_none());
    assert_eq!(s.apply(off, false), Ok(()));
    assert!(s.blanked());
    let ticket = reserve();
    assert_eq!(mailbox.request_power(true), None);
    let released = mailbox.request(s.surface(1, Some(ticket)));
    assert!(released.pin.is_none() && released.ticket.is_none());
    let work = mailbox.take().unwrap();
    assert!(work.on && mailbox.take().is_none());
    // The model latches nothing on a blanked pipe.
    assert_eq!(s.apply(work, true), Ok(()));
    assert!(!s.blanked() && completed(ticket));
    assert_eq!(s.pinned(), [false, true, false]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_power_on_followed_by_a_frame_lights_the_pipe
);

/// A frame committed while the display is off, or replaced before it was
/// shown, never strands its event, and turning the display off is not lost
/// to a later frame.
fn phoenix_mailbox_keeps_power_and_events_apart_from_frames() -> TestResult {
    let s = Scanout::new(0xfefe_1904);
    let mut mailbox = Mailbox::new();
    assert!(mailbox.request(s.surface(1, Some(7))).ticket.is_none());
    // Replaced: the newer frame's event covers both, the pin is let go.
    let released = mailbox.request(s.surface(2, None));
    assert!(released.pin.is_some() && released.ticket.is_none());
    drop(released);
    assert!(!s.buffers[1].pinned());
    // Off: the event is due, the frame waits, and later ones do not light it.
    assert_eq!(mailbox.request_power(false), Some(7));
    assert_eq!(mailbox.request(s.surface(1, Some(8))).ticket, Some(8));
    let work = mailbox.take().unwrap();
    assert!(!work.on && work.surface.is_none());
    assert!(!mailbox.has_work() && s.buffers[1].pinned());
    // On again: the frame that waited is shown.
    assert_eq!(mailbox.request_power(true), None);
    let mut work = mailbox.take().unwrap();
    assert_eq!(
        work.surface
            .as_ref()
            .unwrap()
            .pin
            .as_ref()
            .unwrap()
            .address(),
        s.pin(1).address()
    );
    // A reset takes the pipe before the worker got there. The frame waits,
    // and a newer one replaces it together with its event.
    work.surface.as_mut().unwrap().ticket = Some(9);
    let _ = mailbox.request(s.surface(2, None));
    let released = mailbox.put_back(work.surface);
    assert!(released.pin.is_some() && released.ticket.is_none());
    let work = mailbox.take().unwrap();
    let surface = work.surface.unwrap();
    assert_eq!(surface.ticket, Some(9));
    assert_eq!(surface.pin.unwrap().address(), s.pin(2).address());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_mailbox_keeps_power_and_events_apart_from_frames
);

/// `dm_resume` commits the last state after a reset. A reset that finds the
/// worker waiting for the newest frame gives back the shown frame first and
/// the newest one after it.
fn phoenix_reset_shows_the_newest_frame_and_keeps_its_event() -> TestResult {
    let mut s = Scanout::new(0xfefe_1906);
    let mut mailbox = Mailbox::new();
    let (late, newest) = (reserve(), reserve());
    let _ = mailbox.request(s.surface(1, Some(late)));
    assert_eq!(s.apply(mailbox.take().unwrap(), false), Ok(()));
    let _ = mailbox.request(s.surface(2, Some(newest)));
    let held = mailbox.take().unwrap();
    // What `quiesce` gives back: the late flip, with its event.
    let shown = Surface {
        pin: s.display.newest().clone(),
        ticket: s.display.flight.take().and_then(|flight| flight.ticket),
        number: s.display.number,
    };
    let released = mailbox.put_back(Some(shown));
    assert!(released.pin.is_none() && released.ticket.is_none());
    let released = mailbox.put_back(held.surface);
    assert_eq!(
        released.pin.as_ref().unwrap().address(),
        s.pin(1).address(),
        "the older frame is let go"
    );
    assert_eq!(released.ticket, None);
    let work = mailbox.take().unwrap();
    let surface = work.surface.as_ref().unwrap();
    assert_eq!(surface.pin.as_ref().unwrap().address(), s.pin(2).address());
    assert_eq!(surface.ticket, Some(newest));
    // One flip of the newest frame sends both events.
    assert_eq!(s.apply(work, true), Ok(()));
    assert!(completed(late) && completed(newest));
    // A frame that comes during the reset is newer than both.
    let _ = mailbox.request(s.surface(0, None));
    let older = Surface {
        number: s.display.number,
        ..s.surface(2, None)
    };
    let released = mailbox.put_back(Some(older));
    assert_eq!(released.pin.unwrap().address(), s.pin(2).address());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_reset_shows_the_newest_frame_and_keeps_its_event
);

/// The worker may hold a frame while the display is stopped. The frame then
/// ends: its event is sent and its buffer is unpinned.
fn phoenix_stopped_display_lets_go_of_the_workers_frame() -> TestResult {
    if active() || META.lock().is_some() {
        return TestResult::Skip("a native display runs");
    }
    let s = Scanout::new(0xfefe_1907);
    let paused = reserve();
    let work = show(s.surface(1, Some(paused)));
    // A reset under way keeps it, and `stop` lets it go.
    STATE.store(PAUSED, Ordering::Release);
    hand_back(work);
    assert!(s.buffers[1].pinned() && !completed(paused));
    stop();
    assert!(!s.buffers[1].pinned() && completed(paused));
    let stopped = reserve();
    let work = show(s.surface(2, Some(stopped)));
    hand_back(work);
    assert!(!s.buffers[2].pinned() && completed(stopped));
    assert!(MAILBOX.lock().surface.is_none());
    MAILBOX.lock().power = false;
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_stopped_display_lets_go_of_the_workers_frame
);

/// A system suspend turns the pipe dark only after the flip in flight has
/// landed, and its event is sent.
fn phoenix_suspend_waits_for_the_flip_in_flight() -> TestResult {
    use core::{
        future::Future,
        task::{Context, Waker},
    };
    let mut s = Scanout::new(0xfefe_1908);
    let ticket = reserve();
    let work = show(s.surface(1, Some(ticket)));
    assert_eq!(s.apply(work, false), Ok(()));
    let address = s.pin(1).address();
    {
        let mut dark = core::pin::pin!(s.display.darken());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(dark.as_mut().poll(&mut cx).is_pending());
        assert!(s.words[Scanout::CNTL] & 1 == 0 && !completed(ticket));
        s.words[Scanout::IN_USE] = address as u32;
        s.words[Scanout::IN_USE + 1] = (address >> 32) as u32;
        assert_eq!(narf_scheduler::block_on_spin(dark), Ok(()));
    }
    assert!(s.blanked() && completed(ticket));
    assert_eq!(s.pinned(), [false, true, false]);
    // The resume lights the same picture again.
    let on = Work {
        on: true,
        surface: None,
    };
    assert_eq!(s.apply(on, false), Ok(()));
    assert!(!s.blanked());
    assert_eq!(s.pinned(), [false, true, false]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-suspend",
    phoenix_suspend_waits_for_the_flip_in_flight
);

/// While the system sleeps no commit and no vblank query reaches the pipe. The
/// resume asks for the picture, and the vblank count goes on where it was.
fn phoenix_suspended_display_is_left_alone_until_the_resume() -> TestResult {
    if active() || META.lock().is_some() {
        return TestResult::Skip("a native display runs");
    }
    struct Stopped;
    impl Drop for Stopped {
        fn drop(&mut self) {
            STATE.store(OFF, Ordering::Release);
            SUSPENDED.store(false, Ordering::Release);
            narf_scheduler::block_on_spin(OWNER.lock()).current = None;
            *CLOCK.lock() = None;
            *MAILBOX.lock() = Mailbox::new();
        }
    }
    let run = |future| narf_scheduler::block_on_spin(future);
    assert!(matches!(run(suspend()), Ok(None)), "nothing to suspend");
    let (gpu, mut words, _, _) = fixture();
    words[Scanout::CNTL] |= Scanout::NO_OUTSTANDING;
    let frames = 0x34c0 + 0x1b4c + 2 * 0x80;
    let _stopped = Stopped;
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    narf_scheduler::block_on_spin(OWNER.lock()).current = Some(pipe(&gpu, cap, 0xfefe_1909));
    // Only the test applies work.
    MAILBOX.lock().working = true;
    STATE.store(RUNNING, Ordering::Release);
    words[frames] = 7;
    let before = vblank(CRTC).unwrap();

    let suspended = run(suspend()).unwrap().unwrap();
    assert!(!running() && active());
    assert_eq!(words[Scanout::CNTL] & 1, 1);
    assert!(vblank(CRTC).is_none());
    assert!(MAILBOX.lock().has_work());

    // The frame counter went on during the sleep.
    words[frames] = 50_007;
    drop(suspended);
    assert!(running());
    let work = MAILBOX.lock().take().unwrap();
    assert!(work.on && work.surface.is_none());
    assert_eq!(vblank(CRTC).unwrap().count, before.count);
    words[frames] = 50_008;
    assert_eq!(vblank(CRTC).unwrap().count, before.count + 1);

    // A GPU reset that begins behind the suspend keeps the pipe when the
    // suspend is undone, and its end does not end a suspend.
    let suspended = run(suspend()).unwrap().unwrap();
    STATE.store(PAUSED, Ordering::Release);
    drop(suspended);
    assert!(!running(), "the resume took the pipe from the reset");
    STATE.store(RUNNING, Ordering::Release);
    assert!(running());
    let suspended = run(suspend()).unwrap().unwrap();
    STATE.store(PAUSED, Ordering::Release);
    resume();
    assert!(!running(), "the reset lit a suspended display");
    drop(suspended);
    assert!(running());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-suspend",
    phoenix_suspended_display_is_left_alone_until_the_resume
);

/// `hubp2_set_blank_regs` logs requests that do not retire and blanks anyway.
fn phoenix_blank_that_does_not_drain_leaves_the_display_usable() -> TestResult {
    let mut s = Scanout::new(0xfefe_1905);
    s.words[Scanout::CNTL] &= !Scanout::NO_OUTSTANDING;
    let off = Work {
        on: false,
        surface: None,
    };
    assert_eq!(s.apply(off, false), Ok(()));
    assert!(s.blanked());
    let work = show(s.surface(1, None));
    assert_eq!(s.apply(work, true), Ok(()));
    assert!(!s.blanked());
    assert_eq!(s.pinned(), [false, true, false]);
    // A device that is gone is the one error that ends the display.
    s.words.fill(u32::MAX);
    let work = show(s.surface(2, None));
    assert_eq!(s.apply(work, true), Err(Error::DeviceGone));
    assert_eq!(s.pinned(), [false, true, true]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_blank_that_does_not_drain_leaves_the_display_usable
);
