// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Async (tearing) page flips as Linux's DRM core and amdgpu_dm take
//! them: DRM_CAP_ASYNC_PAGE_FLIP / DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP
//! (drm_getcap), DRM_MODE_PAGE_FLIP_ASYNC on DRM_IOCTL_MODE_ATOMIC
//! (drm_mode_atomic_ioctl, drm_atomic_set_property,
//! amdgpu_dm_plane_atomic_async_check, amdgpu_dm_atomic_check's fast-update
//! rule) and on DRM_IOCTL_MODE_PAGE_FLIP (drm_mode_page_flip_ioctl), and
//! the flip-complete event of an async flip.

use crate::drm::atomic::{AtomicState, PlaneState};
use crate::drm::card::{
    flips, Card, Connector, ConnectorStatus, ConnectorType, Crtc, DrmEventQueue, Encoder,
    EncoderType, FlipStamp,
};
use crate::drm::ioctl::drm_cap;
use crate::drm_devfs_bridge::BochsCard;
use crate::drm_uapi::{
    iowr, DrmModeAtomicUapi, DrmModePageFlipUapi, DRM_IOCTL_BASE, DRM_IOCTL_MODE_ATOMIC,
    DRM_IOCTL_MODE_PAGE_FLIP,
};
use alloc::sync::Arc;
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};

const MASTER: u64 = 1;
const CRTC: u32 = 11;
const CONNECTOR: u32 = 31;
/// The CRTC's synthesized primary plane (PLANE_ID_BASE + its index).
const PRIMARY: u32 = 0x40;
const XR24: u32 = 0x3432_5258;
const AR24: u32 = 0x3432_5241;
const FB_ID: u32 = 0x55;
const CRTC_ID: u32 = 0x56;
const CRTC_X: u32 = 0x5b;
const ACTIVE: u32 = 0x52;
const CONNECTOR_CRTC_ID: u32 = 0x54;
const TEST_ONLY: u32 = 0x0100;
const ASYNC: u32 = 0x0002;
const ALLOW_MODESET: u32 = 0x0400;

/// Framebuffers of [`card`]: the shown primary, another of its format,
/// one of another format, and a 64x64 cursor.
struct Fbs {
    shown: u32,
    next: u32,
    other_format: u32,
    cursor: u32,
}

/// A Navi22-shaped card (amdgpu, DCN 3.0: no GFX12 modifiers, cursor
/// planes beside synthesized primaries) with one lit CRTC, before it is
/// registered.
fn navi22_card(async_page_flip: bool) -> (Card, Fbs) {
    let mut card = Card::new("amdgpu", "AMD GPU", (3, 64, 0));
    card.crtcs.push(Crtc {
        id: CRTC,
        mode: Some(crate::Mode::FHD_60),
        enabled: true,
        primary_fb: None,
        x: 0,
        y: 0,
    });
    card.encoders.push(Encoder {
        id: 21,
        encoder_type: EncoderType::Tmds,
        possible_crtcs: 1,
        possible_clones: 0,
        crtc_id: Some(CRTC),
    });
    card.connectors.push(Connector {
        id: CONNECTOR,
        connector_type: ConnectorType::HdmiA,
        connector_type_id: 1,
        status: ConnectorStatus::Connected,
        encoder_id: Some(21),
        modes: [crate::Mode::FHD_60].into_iter().collect(),
    });
    card.native_atomic = true;
    card.async_page_flip = async_page_flip;
    card.native_planes = crate::drm_native_planes::cursor_planes_for(&[], &[CRTC]);
    let handle = card.gem.alloc(0x1000_0000, 1920 * 1080 * 4).unwrap();
    let fbs = Fbs {
        shown: card.addfb2(1920, 1080, XR24, 1920 * 4, handle).unwrap(),
        next: card.addfb2(1920, 1080, XR24, 1920 * 4, handle).unwrap(),
        other_format: card.addfb2(1920, 1080, AR24, 1920 * 4, handle).unwrap(),
        cursor: card.addfb2(64, 64, AR24, 256, handle).unwrap(),
    };
    card.crtcs[0].primary_fb = Some(fbs.shown);
    (card, fbs)
}

/// [`card`], registered with an open as its master.
fn registered(async_page_flip: bool) -> (u32, Fbs) {
    let (card, fbs) = navi22_card(async_page_flip);
    let name = alloc::format!("card{}", crate::drm_registry::count());
    let idx =
        crate::drm_registry::register_drm_card_with_state(Arc::new(BochsCard::new(name)), card);
    if let Some(ms) = crate::drm_registry::mode_state(idx) {
        ms.lock().master_open(MASTER);
    }
    (idx, fbs)
}

/// DRM_IOCTL_MODE_ATOMIC with `flags` setting `props` on `object`.
fn atomic(idx: u32, flags: u32, object: u32, props: &[(u32, u64)]) -> Result<u64, FsError> {
    let objects = [object];
    let counts = [props.len() as u32];
    let ids: alloc::vec::Vec<u32> = props.iter().map(|p| p.0).collect();
    let values: alloc::vec::Vec<u64> = props.iter().map(|p| p.1).collect();
    let mut req = DrmModeAtomicUapi {
        flags,
        count_objs: 1,
        objs_ptr: objects.as_ptr() as u64,
        count_props_ptr: counts.as_ptr() as u64,
        props_ptr: ids.as_ptr() as u64,
        prop_values_ptr: values.as_ptr() as u64,
        reserved: 0,
        user_data: 0,
    };
    crate::drm_ioctl_bridge::dispatch_card(
        idx,
        MASTER,
        DRM_IOCTL_MODE_ATOMIC,
        &mut req as *mut _ as usize,
        false,
    )
}

/// drm_getcap: DRM_CAP_ASYNC_PAGE_FLIP is mode_config.async_page_flip,
/// which amdgpu_dm_mode_config_init sets and the native cards set when
/// they publish; DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP also needs DRIVER_ATOMIC.
/// A card that publishes neither keeps answering 0.
fn smoke_drm_async_page_flip_caps_follow_mode_config() -> TestResult {
    let (idx, _) = registered(false);
    let get = |cap: u64| {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&cap.to_le_bytes());
        let r = crate::drm_ioctl_bridge::amdgpu_get_cap_for(
            Some(idx),
            iowr(DRM_IOCTL_BASE, 0x0C, 16),
            b.as_mut_ptr() as usize,
        );
        (r == Some(Ok(0))).then(|| u64::from_le_bytes(b[8..16].try_into().unwrap()))
    };
    let set = |async_page_flip: bool, native_atomic: bool| {
        let ms = crate::drm_registry::mode_state(idx).unwrap();
        let mut card = ms.lock();
        card.async_page_flip = async_page_flip;
        card.native_atomic = native_atomic;
    };
    if get(drm_cap::ASYNC_PAGE_FLIP) != Some(0) || get(drm_cap::ATOMIC_ASYNC_PAGE_FLIP) != Some(0) {
        return TestResult::Fail("async caps without mode_config.async_page_flip");
    }
    set(true, true);
    if get(drm_cap::ASYNC_PAGE_FLIP) != Some(1) || get(drm_cap::ATOMIC_ASYNC_PAGE_FLIP) != Some(1) {
        return TestResult::Fail("async caps of an atomic async card");
    }
    set(true, false);
    if get(drm_cap::ASYNC_PAGE_FLIP) != Some(1) || get(drm_cap::ATOMIC_ASYNC_PAGE_FLIP) != Some(0) {
        return TestResult::Fail("ATOMIC_ASYNC_PAGE_FLIP without DRIVER_ATOMIC");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_ioctl",
    smoke_drm_async_page_flip_caps_follow_mode_config
);

/// drm_mode_atomic_ioctl and drm_atomic_set_property on an async
/// TEST_ONLY probe, as KWin's tearing-presentation probe sends it: EINVAL
/// without mode_config.async_page_flip; a primary's FB_ID alone (or with
/// its other properties unchanged) is taken; any other change, a cursor
/// plane, a framebuffer of another format, or ALLOW_MODESET before DCN 3.2
/// with the primary lit is EINVAL. Each refused request is taken without
/// DRM_MODE_PAGE_FLIP_ASYNC.
fn smoke_drm_atomic_async_test_only_follows_linux() -> TestResult {
    let (plain, fbs) = registered(false);
    let flip = [(FB_ID, u64::from(fbs.next))];
    if atomic(plain, TEST_ONLY, PRIMARY, &flip) != Ok(0) {
        return TestResult::Fail("primary flip probe refused");
    }
    if atomic(plain, TEST_ONLY | ASYNC, PRIMARY, &flip) != Err(FsError::InvalidData) {
        return TestResult::Fail("async probe on a card without async flips");
    }
    let (idx, fbs) = registered(true);
    let flip = [(FB_ID, u64::from(fbs.next))];
    if atomic(idx, TEST_ONLY | ASYNC, PRIMARY, &flip) != Ok(0) {
        return TestResult::Fail("async primary FB_ID probe refused");
    }
    // No-op changes are always allowed.
    let same = [
        (FB_ID, u64::from(fbs.next)),
        (CRTC_ID, u64::from(CRTC)),
        (CRTC_X, 0),
    ];
    if atomic(idx, TEST_ONLY | ASYNC, PRIMARY, &same) != Ok(0)
        || atomic(idx, TEST_ONLY | ASYNC, CRTC, &[(ACTIVE, 1)]) != Ok(0)
    {
        return TestResult::Fail("async probe with unchanged properties refused");
    }
    let moved = [(FB_ID, u64::from(fbs.next)), (CRTC_X, 0), (CRTC_X, 8)];
    if atomic(idx, TEST_ONLY, PRIMARY, &moved[..2]) != Ok(0)
        || atomic(idx, TEST_ONLY | ASYNC, PRIMARY, &moved) != Err(FsError::InvalidData)
    {
        return TestResult::Fail("async probe moving the primary");
    }
    let other = [(FB_ID, u64::from(fbs.other_format))];
    if atomic(idx, TEST_ONLY, PRIMARY, &other) != Ok(0)
        || atomic(idx, TEST_ONLY | ASYNC, PRIMARY, &other) != Err(FsError::InvalidData)
    {
        return TestResult::Fail("async probe changing the primary's format");
    }
    if atomic(idx, TEST_ONLY | ALLOW_MODESET, PRIMARY, &flip) != Ok(0)
        || atomic(idx, TEST_ONLY | ASYNC | ALLOW_MODESET, PRIMARY, &flip)
            != Err(FsError::InvalidData)
    {
        return TestResult::Fail("async ALLOW_MODESET probe before DCN 3.2");
    }
    let ms = crate::drm_registry::mode_state(idx).unwrap();
    let cursor = crate::drm_native_planes::cursor_ids(&ms.lock())[0];
    let shown = [
        (FB_ID, u64::from(fbs.cursor)),
        (CRTC_ID, u64::from(CRTC)),
        (0x59, 64 << 16),
        (0x5a, 64 << 16),
        (0x5d, 64),
        (0x5e, 64),
    ];
    if atomic(idx, TEST_ONLY, cursor, &shown) != Ok(0)
        || atomic(idx, TEST_ONLY | ASYNC, cursor, &shown) != Err(FsError::InvalidData)
    {
        return TestResult::Fail("async cursor probe");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_ioctl",
    smoke_drm_atomic_async_test_only_follows_linux
);

/// The committed plane snapshot is bounded by the plane's properties,
/// independent of the number of times a request writes them. Exercise a
/// signed destination and 16.16 source across repeated object entries.
fn smoke_drm_async_repeated_plane_properties() -> TestResult {
    use crate::drm_ioctl_bridge::check_async_properties;
    let (mut card, fbs) = navi22_card(true);
    card.set_primary_placement(
        CRTC,
        Some(crate::drm::card::Placement {
            src: (7, 0, 1280, 720),
            dst: (-3, 0, 1280, 720),
        }),
    );
    let mut ids = [FB_ID; 32];
    let mut values = [u64::from(fbs.next); 32];
    ids[0] = CRTC_X;
    values[0] = (-3i64) as u64;
    ids[1] = 0x57; // SRC_X
    values[1] = 7 << 16;
    ids[16] = 0x5f; // IN_FENCE_FD
    values[16] = u64::MAX;
    values[17] = u64::from(fbs.shown);
    ids[31] = CRTC_X;
    values[31] = values[0];
    let check = |card: &mut Card, values: &[u64]| {
        check_async_properties(card, &[PRIMARY, PRIMARY], &[16, 16], &ids, values)
    };
    if check(&mut card, &values).is_err() {
        return TestResult::Fail("repeated async FB_ID and unchanged placement");
    }
    values[31] = 0;
    if check(&mut card, &values) != Err(FsError::InvalidData) {
        return TestResult::Fail("late async placement change accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_ioctl",
    smoke_drm_async_repeated_plane_properties
);

/// Which rule refuses an async request: drm_atomic_set_property's (the
/// properties, against the request's own earlier values), then
/// amdgpu_dm_plane_atomic_async_check's (an overlay may flip, a cursor may
/// not, a primary always may), then amdgpu_dm_atomic_check's fast-update
/// rule (another format or modifier; ALLOW_MODESET with a lit plane before
/// DCN 3.2 only).
fn smoke_drm_async_rules_name_linux_checks() -> TestResult {
    use crate::drm_ioctl_bridge::{check_async_fast_update, check_async_properties};
    let (mut card, fbs) = navi22_card(true);
    let one = |card: &mut Card, object: u32, props: &[(u32, u64)]| {
        let ids: alloc::vec::Vec<u32> = props.iter().map(|p| p.0).collect();
        let values: alloc::vec::Vec<u64> = props.iter().map(|p| p.1).collect();
        check_async_properties(card, &[object], &[props.len() as u32], &ids, &values)
    };
    if one(&mut card, CRTC, &[(ACTIVE, 0)]).is_ok()
        || one(&mut card, CONNECTOR, &[(CONNECTOR_CRTC_ID, 0)]).is_ok()
        || one(
            &mut card,
            CONNECTOR,
            &[(CONNECTOR_CRTC_ID, u64::from(CRTC))],
        )
        .is_err()
    {
        return TestResult::Fail("CRTC/connector property rule");
    }
    // A value is compared with the request's own earlier one.
    if one(&mut card, PRIMARY, &[(CRTC_X, 8), (CRTC_X, 8)]).is_ok()
        || one(
            &mut card,
            PRIMARY,
            &[(FB_ID, u64::from(fbs.next)), (FB_ID, u64::from(fbs.shown))],
        )
        .is_err()
    {
        return TestResult::Fail("property rule against the request's state");
    }
    // DCN 4.0.1's planes: an overlay may flip, a cursor may not.
    card.native_planes = crate::drm_native_planes::planes_for(&[], &[CRTC]);
    card.gfx12_modifiers = true;
    let overlay = crate::drm_native_planes::overlay_ids(&card)[0];
    let cursor = crate::drm_native_planes::cursor_ids(&card)[0];
    let primary = card
        .native_planes
        .iter()
        .find(|p| p.primary_of == Some(CRTC))
        .map(|p| p.id)
        .unwrap();
    let fb = [(FB_ID, u64::from(fbs.next))];
    if one(&mut card, primary, &fb).is_err()
        || one(&mut card, overlay, &fb).is_err()
        || one(&mut card, cursor, &fb).is_ok()
    {
        return TestResult::Fail("amdgpu_dm_plane_atomic_async_check");
    }
    let state = |plane: u32, fb_id: u32, allow_modeset: bool| AtomicState {
        planes: alloc::vec![PlaneState {
            id: plane,
            crtc_id: Some(CRTC),
            fb_id: Some(fb_id),
            ..Default::default()
        }],
        allow_modeset,
        ..Default::default()
    };
    let (card22, fbs) = navi22_card(true);
    let (mut card401, _) = navi22_card(true);
    card401.gfx12_modifiers = true;
    if check_async_fast_update(&card22, &state(PRIMARY, fbs.next, false)).is_err()
        || check_async_fast_update(&card22, &state(PRIMARY, fbs.other_format, false)).is_ok()
        || check_async_fast_update(&card22, &state(PRIMARY, fbs.next, true)).is_ok()
        || check_async_fast_update(&card401, &state(PRIMARY, fbs.next, true)).is_err()
    {
        return TestResult::Fail("fast-update rule");
    }
    let mut tiled = card401;
    if let Some(f) = tiled.framebuffers.iter_mut().find(|f| f.id == fbs.next) {
        f.modifier = 0x0b00_0000_0000_0003;
    }
    if check_async_fast_update(&tiled, &state(PRIMARY, fbs.next, false)).is_ok() {
        return TestResult::Fail("async flip to another tiling");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_ioctl",
    smoke_drm_async_rules_name_linux_checks
);

/// drm_mode_page_flip_ioctl's DRM_MODE_PAGE_FLIP_ASYNC: EINVAL on a card
/// without async flips (before the CRTC is looked up) and with a TARGET
/// flag (amdgpu_dm's CRTC has no page_flip_target); taken on an async card
/// for a framebuffer of the same format and tiling, which it then shows;
/// another tiling is EINVAL (amdgpu_dm_atomic_check's fast-update rule)
/// and leaves the primary as it was.
fn smoke_drm_page_flip_async_flag_follows_linux() -> TestResult {
    let flip = |idx: u32, crtc_id: u32, fb_id: u32, flags: u32| {
        let mut req = DrmModePageFlipUapi {
            crtc_id,
            fb_id,
            flags,
            reserved: 0,
            user_data: 0,
        };
        crate::drm_ioctl_bridge::dispatch_card(
            idx,
            MASTER,
            DRM_IOCTL_MODE_PAGE_FLIP,
            &mut req as *mut _ as usize,
            false,
        )
    };
    let shown = |idx: u32| {
        crate::drm_registry::mode_state(idx).and_then(|ms| ms.lock().crtc(CRTC).ok()?.primary_fb)
    };
    let (plain, fbs) = registered(false);
    if flip(plain, 0xFFFF_FFFF, fbs.next, ASYNC) != Err(FsError::InvalidData) {
        return TestResult::Fail("ASYNC on a card without async flips");
    }
    let (idx, fbs) = registered(true);
    if flip(idx, CRTC, fbs.next, ASYNC | 0x4) != Err(FsError::InvalidData) {
        return TestResult::Fail("ASYNC with a TARGET flag");
    }
    if flip(idx, 0xFFFF_FFFF, fbs.next, ASYNC) != Err(FsError::NotFound) {
        return TestResult::Fail("async flip of an unknown CRTC");
    }
    if flip(idx, CRTC, fbs.next, ASYNC) != Ok(0) || shown(idx) != Some(fbs.next) {
        return TestResult::Fail("async flip refused");
    }
    if let Some(ms) = crate::drm_registry::mode_state(idx) {
        let mut card = ms.lock();
        if let Some(f) = card.framebuffers.get_mut(fbs.shown) {
            f.modifier = 0x0b00_0000_0000_0003;
        }
    }
    if flip(idx, CRTC, fbs.shown, ASYNC) != Err(FsError::InvalidData)
        || shown(idx) != Some(fbs.next)
    {
        return TestResult::Fail("async flip to another tiling");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_ioctl",
    smoke_drm_page_flip_async_flag_follows_linux
);

/// An async flip's event waits for its hardware flip exactly as a VSYNC
/// one does (the presenter completes the ticket only after following the
/// flip and waiting for retired CPU views), then carries that flip's
/// stamp. Neither arms a timer: the presenter's completion wakes the
/// file's `event_wait`, so a poller sees an immediate flip that lands
/// mid-frame at once rather than at a vblank-paced recheck.
fn smoke_drm_async_flip_event_waits_for_its_ticket() -> TestResult {
    let (mut card, _) = navi22_card(true);
    // Display 3's log: nothing else in the test image presents there.
    let last = 1_000_000_000;
    {
        let mut log = flips(3).lock();
        let t = log.reserve();
        log.complete(
            t,
            FlipStamp {
                ns: last,
                sequence: 40,
            },
        );
    }
    let vsync = flips(3).lock().reserve();
    let immediate = flips(3).lock().reserve();
    let mut vsync_events = DrmEventQueue::new();
    let mut async_events = DrmEventQueue::new();
    if card
        .queue_hw_flip_event(&mut vsync_events, 1, CRTC, 3, vsync)
        .is_err()
        || card
            .queue_hw_flip_event(&mut async_events, 2, CRTC, 3, immediate)
            .is_err()
    {
        return TestResult::Fail("flip events not queued");
    }
    let now = last + 5_000_000;
    if vsync_events.next_event_deadline_ns(now).is_some()
        || async_events.next_event_deadline_ns(now).is_some()
    {
        return TestResult::Fail("a pending flip event armed a timer");
    }
    if async_events.has_deliverable_event(u64::MAX) {
        return TestResult::Fail("async flip event readable before its flip");
    }
    flips(3).lock().complete(
        immediate,
        FlipStamp {
            ns: 7_000_250_000,
            sequence: 41,
        },
    );
    let mut buf = [0u8; 32];
    if async_events.read_deliverable_event(0, &mut buf) != Some(32) {
        return TestResult::Fail("completed async flip's event not readable");
    }
    let rd32 = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
    if rd32(0) != 2 || rd32(16) != 7 || rd32(20) != 250 || rd32(24) != 41 || rd32(28) != CRTC {
        return TestResult::Fail("async flip event not stamped with its flip");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_drm_async_flip_event_waits_for_its_ticket
);
