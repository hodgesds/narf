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
    let cap = Cap::bootstrap();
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
    let cap = Cap::bootstrap();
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
    assert!(unsafe { Flip::new_phoenix(&gpu, Cap::bootstrap(), 4) }.is_err());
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

fn phoenix_cancelled_flip_keeps_both_real_scanout_pins() -> TestResult {
    use crate::amdgpu_gem::{self as gem, VramHeap};
    use alloc::sync::Arc;
    use core::{
        future::Future,
        task::{Context, Poll as TaskPoll, Waker},
    };
    use narf_driver_runtime::{alloc_coherent, DomainId};
    const CARD: u32 = 0xfefe_1900;
    let memory = alloc_coherent(4 * 4096, DomainId::DRIVER_0).unwrap();
    let map = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(memory.dma_addr().raw()),
        virt: memory.cpu_mut_ptr_at::<u8>(0) as u64,
        len: 4 * 4096,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: coherent fixture backing remains alive beyond its BOs and heap.
    let pool = unsafe { crate::amdgpu_vram::Pool::from_owned_range(map, 0x8000100000) }.unwrap();
    gem::register_vram_heap(
        CARD,
        VramHeap {
            pool,
            fb_base: 0x8000100000,
            fb_offset: memory.dma_addr().raw(),
            unmapped: None,
        },
    );
    let state = gem::GemState::for_card(CARD);
    let create = || {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&4096u64.to_le_bytes());
        b[16..24]
            .copy_from_slice(&u64::from(crate::amdgpu_uapi::AMDGPU_GEM_DOMAIN_VRAM).to_le_bytes());
        gem::dispatch(0xc0206440, b.as_mut_ptr() as usize, &state).unwrap();
        state
            .object(u32::from_le_bytes(b[..4].try_into().unwrap()))
            .unwrap()
    };
    let old = create();
    let new = create();
    let (gpu, _registers, _, _) = fixture();
    let cap = Cap::bootstrap();
    // SAFETY: exclusively owned inert register fixture, no hardware fetches it.
    let flip = unsafe { Flip::new_phoenix(&gpu, cap, 2) }.unwrap();
    // SAFETY: same inert pipe, already modeled as enabled by fixture().
    let hubp = unsafe { Hubp::adopt_phoenix(&gpu, cap, 2) }.unwrap();
    let mut display = Display {
        meta: Meta {
            generation: 999,
            card: CARD,
            fb: GenericFb::new(0x90000000, 64, 16, 256, 32),
            boot_mc: 0x8000002000,
        },
        flip,
        hubp,
        shown: Some(Arc::new(old.pin_scanout().unwrap())),
        pending: None,
    };
    let mut frame = PlaneFrame::linear(0, 256, 64, 16, FORMATS[0]);
    frame.bo = Some(Arc::new(new.pin_scanout().unwrap()));
    assert!(valid_frame(display.meta, &frame));
    {
        let mut future = core::pin::pin!(display.present(&frame, None));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(future.as_mut().poll(&mut cx), TaskPoll::Pending));
    }
    drop(frame);
    assert!(old.pinned() && new.pinned());
    assert_eq!(
        display.shown.as_ref().unwrap().address(),
        old.pin_scanout().unwrap().address()
    );
    assert!(display.pending.is_some());
    // Revocation refuses the next MMIO; dropping that failed future also
    // cannot release either buffer that the first programming may have fetched.
    cap.revoke();
    assert!(display.flip.program(display.meta.boot_mc).is_err());
    assert!(old.pinned() && new.pinned());
    drop(display);
    assert!(!old.pinned() && !new.pinned());
    drop((old, new, state));
    gem::unregister_vram_heap(CARD);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-kms",
    phoenix_cancelled_flip_keeps_both_real_scanout_pins
);
