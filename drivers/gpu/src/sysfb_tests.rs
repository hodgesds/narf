//! simpledrm / sysfb: the publication rule, the amdgpu Phoenix card rule,
//! the fixed-mode KMS surface through the real ioctl bridge, the CPU copy
//! into the boot surface (whole frames and DIRTYFB damage), master
//! arbitration, the missing render minor, the platform sysfs topology and
//! the native-driver takeover.

extern crate alloc;

use alloc::format;
#[cfg(target_arch = "x86_64")]
use alloc::sync::Arc;
use narf_graphics_driver::generic::GenericFb;
use narf_kernel_test::{kernel_test_in, TestResult};
#[cfg(target_arch = "x86_64")]
use narf_lib::tcb_arena::TcbArc;

use super::*;

fn fb(addr: u64, width: u32, height: u32, pitch: u32, bpp: u8) -> GenericFb {
    GenericFb::new(addr, width, height, pitch, bpp)
}

/// Publication: a usable boot framebuffer is published only while no DRM
/// card is registered and no native driver claimed it.
fn smoke_simpledrm_publication_rule() -> TestResult {
    let gop = fb(0x8000_0000, 1920, 1200, 7680, 32);
    // 24 bpp, a pitch that is no whole pixel count, a pitch short of a row,
    // and no address.
    let bad = |addr, pitch, bpp| Some(fb(addr, 1920, 1200, pitch, bpp));
    let table = [
        (None, false, 0, Decision::NoFramebuffer),
        (Some(gop), false, 0, Decision::Publish),
        (Some(gop), false, 1, Decision::NativeCard),
        (Some(gop), true, 0, Decision::Claimed),
        (bad(0x8000_0000, 5760, 24), false, 0, Decision::Unusable),
        (bad(0x8000_0000, 7678, 32), false, 0, Decision::Unusable),
        (bad(0x8000_0000, 4096, 32), false, 0, Decision::Unusable),
        (bad(0, 7680, 32), false, 0, Decision::Unusable),
    ];
    for (boot, claimed, cards, expected) in table {
        if decide(boot.as_ref(), claimed, false, cards) != expected {
            return TestResult::Fail("simpledrm publication decision");
        }
    }
    // The initcall itself: this VM's native card (bochs or virtio-gpu) keeps
    // the display, so a recorded framebuffer is not published over it.
    if present_cards() != 0 {
        let saved = __swap_state_for_test(Some(gop), false, None);
        let result = register();
        let card = card_index();
        __swap_state_for_test(saved.0, saved.1, saved.2);
        if !matches!(result, narf_init::InitResult::NotPresent) || card.is_some() {
            return TestResult::Fail("simpledrm published over a native DRM card");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/simpledrm", smoke_simpledrm_publication_rule);

/// amdgpu registers no card for Phoenix/HawkPoint, which has no KMS (so the
/// boot framebuffer's simpledrm card is published), and keeps registering
/// one for every family with a native display or render owner.
#[cfg(feature = "amdgpu")]
fn smoke_simpledrm_amdgpu_phoenix_registers_no_card() -> TestResult {
    use crate::amdgpu::Family;
    if crate::amdgpu::publishes_drm_card(Family::Phoenix) {
        return TestResult::Fail("Phoenix/HawkPoint published a DRM card without KMS");
    }
    for family in [
        Family::Vega,
        Family::Renoir,
        Family::Navi1,
        Family::Navi2,
        Family::Navi3,
        Family::Strix,
        Family::Navi4,
    ] {
        if !crate::amdgpu::publishes_drm_card(family) {
            return TestResult::Fail("a family with a DRM card lost it");
        }
    }
    // The two outcomes as the Stage::Late rule sees them: no amdgpu card
    // leaves the boot framebuffer to simpledrm; a registered one keeps it.
    let gop = fb(0xfc00_0000, 2880, 1800, 11520, 32);
    let cards = |family| usize::from(crate::amdgpu::publishes_drm_card(family));
    if decide(Some(&gop), false, false, cards(Family::Phoenix)) != Decision::Publish
        || decide(Some(&gop), false, false, cards(Family::Navi2)) != Decision::NativeCard
    {
        return TestResult::Fail("amdgpu card rule and simpledrm publication disagree");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/simpledrm",
    smoke_simpledrm_amdgpu_phoenix_registers_no_card
);

/// The fixed mode is Linux's DRM_MODE_INIT(60, w, h): no blanking, a
/// w*h*60 Hz clock, DRIVER|PREFERRED, and the only mode SETCRTC admits.
fn smoke_simpledrm_fixed_mode() -> TestResult {
    let gop = fb(0x8000_0000, 1920, 1200, 7680, 32);
    let card = fixed_mode_card(gop);
    let t = fixed_timing(&gop);
    if (t.clock, t.hdisplay, t.hsync_start, t.hsync_end, t.htotal)
        != (138_240, 1920, 1920, 1920, 1920)
        || (t.vdisplay, t.vsync_start, t.vsync_end, t.vtotal, t.vrefresh)
            != (1200, 1200, 1200, 1200, 60)
        || t.r#type != (1 << 6) | (1 << 3)
        || card.mode_wire(&card.connectors[0].modes[0]).clock != t.clock
        || !card.accepts_mode(&t)
        || card.accepts_mode(&crate::drm::ioctl::mode_to_wire(&crate::Mode::FHD_60))
        || card.driver_name != DRIVER_NAME
        || card.driver_desc != DRIVER_DESC
        || card.version != (1, 0, 0)
        || card.plane_formats != Some(&[PixelFormat::Xrgb8888 as u32][..])
        || card.native_atomic
    {
        return TestResult::Fail("simpledrm fixed mode");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/simpledrm", smoke_simpledrm_fixed_mode);

/// The Pixel 7 panel shape (#5683): 1080x2400 portrait, padded
/// stride. The card DECON KMS later replaces carries exactly one
/// CRTC/encoder/connector and the fixed mode as its only mode, so a
/// compositor's output configuration survives the swap; the mode
/// clock is the DRM_MODE_INIT(60) product, not a panel timing.
fn smoke_simpledrm_panther_1080x2400_mode() -> TestResult {
    // Stride padded to a 64-byte boundary past the 4320-byte row.
    let panel = fb(0x9000_0000, 1080, 2400, 4352, 32);
    if decide(Some(&panel), false, false, 0) != Decision::Publish || !usable(&panel) {
        return TestResult::Fail("1080x2400 panel not publishable");
    }
    let card = fixed_mode_card(panel);
    let t = fixed_timing(&panel);
    if (t.clock, t.hdisplay, t.htotal, t.vdisplay, t.vtotal, t.vrefresh)
        != (155_520, 1080, 1080, 2400, 2400, 60)
        || card.crtcs.len() != 1
        || card.encoders.len() != 1
        || card.connectors.len() != 1
        || (card.crtcs[0].id, card.encoders[0].id, card.connectors[0].id)
            != (CRTC_ID, ENCODER_ID, CONNECTOR_ID)
        || card.connectors[0].modes.len() != 1
        || !card.accepts_mode(&t)
        // The transposed mode and a 120 Hz guess are not the panel's:
        // simpledrm publishes the bootloader geometry at 60 Hz only.
        || card.accepts_mode(&fixed_timing(&fb(0x9000_0000, 2400, 1080, 9600, 32)))
        || card.firmware_scanout.map(|f| (f.width, f.height, f.pitch))
            != Some((1080, 2400, 4352))
    {
        return TestResult::Fail("1080x2400 fixed mode/card shape");
    }
    // A stride that is not a whole pixel count, or dimensions past
    // the mode fields, never publish.
    for bad in [
        fb(0x9000_0000, 1080, 2400, 4350, 32),
        fb(0x9000_0000, 1080, 2400, 4096, 32),
        fb(0x9000_0000, 70_000, 2400, 280_000, 32),
        fb(0x9000_0000, 1080, 70_000, 4352, 32),
        // Pixel-misaligned base: the CPU copy would misalign.
        fb(0x9000_0002, 1080, 2400, 4352, 32),
    ] {
        if decide(Some(&bad), false, false, 0) != Decision::Unusable {
            return TestResult::Fail("malformed panel geometry published");
        }
    }
    // The largest geometry the u16 mode fields hold is not
    // malformed: its DRM_MODE_INIT(60) clock is
    // 65535 * 65535 * 60 / 1000 = 257,690,173 kHz, well inside
    // the u32 kHz field, so it publishes rather than truncating.
    let largest = fb(0x9000_0000, 65_535, 65_535, 262_140, 32);
    if decide(Some(&largest), false, false, 0) != Decision::Publish
        || fixed_timing(&largest).clock != 257_690_173
    {
        return TestResult::Fail("largest panel geometry not publishable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/simpledrm",
    smoke_simpledrm_panther_1080x2400_mode
);

/// `resource` listings: only a memory resource holding the whole range is
/// the framebuffer's parent.
fn smoke_simpledrm_parent_resource_match() -> TestResult {
    let resource = "0x00000000fc000000 0x00000000fcffffff 0x0000000000040200\n\
                    0x000000000000f000 0x000000000000f0ff 0x0000000000040101\n\
                    0x0000000000000000 0x0000000000000000 0x0000000000000000\n";
    let cases = [
        (0xfc00_0000, 0xfc00_0000 + 0x40_0000, true),
        (0xfc00_0000, 0xfd00_0000, true),
        (0xfc80_0000, 0xfd00_0001, false),
        (0xfb00_0000, 0xfc00_1000, false),
        (0xf000, 0xf080, false), // an I/O resource is never a framebuffer
    ];
    for (start, end, expected) in cases {
        if resource_contains(resource, start, end) != expected {
            return TestResult::Fail("PCI resource containment");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/simpledrm",
    smoke_simpledrm_parent_resource_match
);

/// sysfs: `simple-framebuffer.0` under `/sys/devices/platform`, or under the
/// PCI function that holds the framebuffer, with its `drm/card<N>` minor,
/// the class and devnum links, and no render minor.
fn smoke_simpledrm_platform_sysfs_topology() -> TestResult {
    use narf_filesystem::sysfs::{class_register, get_root};
    let card = SimpleDrmCard::new(alloc::string::String::from("card7"));
    for parent in [None, Some(narf_bus::PcieAddr::new(0, 0xc4, 0, 0))] {
        narf_filesystem::sysfs::__reset_for_test();
        let class = class_register("drm");
        crate::drm_sysfs_bridge::populate_platform_card_node(
            &class,
            &card,
            7,
            PLATFORM_DEVICE,
            parent,
        );
        let (rel, depth) = match parent {
            None => ("platform", 3),
            Some(_) => ("pci0000:c4/0000:c4:00.0", 4),
        };
        let mut node = get_root().get_child("devices");
        for part in rel.split('/') {
            node = node.and_then(|n| n.get_child(part));
        }
        let Some(pdev) = node.and_then(|n| n.get_child("simple-framebuffer.0")) else {
            return TestResult::Fail("simple-framebuffer.0 missing");
        };
        let Some(minor) = pdev.get_child("drm").and_then(|d| d.get_child("card7")) else {
            return TestResult::Fail("card minor missing");
        };
        let up = |n: usize| "../".repeat(n);
        let path = format!("../../devices/{rel}/simple-framebuffer.0/drm/card7");
        if minor.path() != format!("/sys/devices/{rel}/simple-framebuffer.0/drm/card7")
            || minor.get_symlink("device").as_deref() != Some("../../../simple-framebuffer.0")
            || minor.get_symlink("subsystem") != Some(format!("{}class/drm", up(depth + 2)))
            || minor.attr_show("dev").as_deref() != Some("226:7\n")
            || !minor
                .attr_show("uevent")
                .is_some_and(|u| u.contains("DEVNAME=dri/card7") && u.contains("DRIVER=simpledrm"))
            || pdev.get_symlink("subsystem") != Some(format!("{}bus/platform", up(depth)))
            || pdev.attr_show("modalias").as_deref() != Some("platform:simple-framebuffer\n")
            || !pdev
                .attr_show("uevent")
                .is_some_and(|u| u.contains("DRIVER=simple-framebuffer"))
            || class.get_symlink("card7").as_deref() != Some(path.as_str())
            || class.get_symlink("renderD135").is_some()
            || pdev
                .get_child("drm")
                .is_some_and(|d| d.get_child("renderD135").is_some())
        {
            return TestResult::Fail("simpledrm platform minor topology");
        }
        // Unplug takes the minor out of every view.
        if !crate::drm_sysfs_bridge::remove_platform_card_node(7)
            || pdev
                .get_child("drm")
                .is_some_and(|d| d.get_child("card7").is_some())
            || class.get_symlink("card7").is_some()
            || crate::drm_sysfs_bridge::remove_platform_card_node(7)
        {
            return TestResult::Fail("simpledrm minor removal");
        }
    }
    narf_filesystem::sysfs::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/simpledrm",
    smoke_simpledrm_platform_sysfs_topology
);

#[cfg(target_arch = "x86_64")]
mod live {
    use super::*;
    use crate::drm_uapi::{
        ioc, iowr, DrmModeCardResUapi, DrmModeCreateDumbUapi, DrmModeCrtcUapi, DrmModeMapDumbUapi,
        DrmModePageFlipUapi, DrmVersionUapi, DRM_IOCTL_BASE, DRM_IOCTL_MODE_CREATE_DUMB,
        DRM_IOCTL_MODE_GETCRTC, DRM_IOCTL_MODE_GETENCODER, DRM_IOCTL_MODE_GETPLANE,
        DRM_IOCTL_MODE_GETPLANERESOURCES, DRM_IOCTL_MODE_GETRESOURCES, DRM_IOCTL_MODE_MAP_DUMB,
        DRM_IOCTL_MODE_PAGE_FLIP, DRM_IOCTL_MODE_SETCRTC, DRM_IOCTL_SET_CLIENT_CAP,
        DRM_IOCTL_VERSION,
    };
    use narf_filesystem::{DirOps, FileOps, FsError};

    const GETCONNECTOR: u32 = 0xc050_64a7;
    const ADDFB2: u32 = crate::drm_uapi::DRM_IOCTL_MODE_ADDFB2;
    const XR24: u32 = 0x3432_5258;
    /// The pixels of each frame the checks read back: the first `W` of the
    /// first `H` rows. Frames themselves cover the whole mode, as SETCRTC's
    /// viewport check requires.
    const W: u32 = 64;
    const H: u32 = 16;

    /// The live console surface, the one the boot framebuffer card targets
    /// on a machine whose firmware framebuffer is still scanned out. This VM
    /// boots without a GOP; its native card's surface stands in for it.
    fn live_surface() -> Option<GenericFb> {
        let geom = crate::drm_fb_hook::query_scanout()?;
        (geom.width >= W && geom.height >= H)
            .then(|| fb(geom.phys, geom.width, geom.height, geom.stride_bytes, 32))
    }

    /// Run `body` against a published simpledrm card over the live surface,
    /// then restore the console's ownership and sysfb's state.
    fn with_card(body: impl FnOnce(u32, GenericFb) -> TestResult) -> TestResult {
        let Some(surface) = live_surface() else {
            return TestResult::Skip("no live scanout to stand in for the boot framebuffer");
        };
        let owned = narf_console::fb_user_owned();
        let saved = __swap_state_for_test(None, false, None);
        let index = __publish_for_test(surface);
        let result = body(index, surface);
        // Never leave a fixture card behind as the display's card.
        crate::drm_registry::unplug(index);
        __swap_state_for_test(saved.0, saved.1, saved.2);
        if !owned {
            narf_console::fb_release_from_user();
        }
        result
    }

    /// The first `W` pixels of `rows` of the live surface.
    fn read_rows(rows: core::ops::Range<u32>) -> Option<alloc::vec::Vec<u32>> {
        // SAFETY: the view is held for every access below.
        let view = unsafe { crate::scanout_access::snapshot(crate::drm_fb_hook::query_scanout) };
        let geom = (*view)?;
        let mut out = alloc::vec::Vec::new();
        for row in rows {
            let offset = u64::from(row) * u64::from(geom.stride_bytes);
            let base = if geom.virt != 0 {
                (geom.virt + offset) as *const u32
            } else {
                narf_memory::PhysAddr::new(geom.phys + offset).kernel_ptr::<u32>()
            };
            for x in 0..W as usize {
                // SAFETY: row < H <= height, x < W <= width of the surface.
                out.push(unsafe { base.add(x).read_volatile() });
            }
        }
        drop(view);
        Some(out)
    }

    fn open(index: u32) -> Option<TcbArc<dyn FileOps>> {
        crate::drm_devfs_bridge::DriDir
            .lookup(&format!("card{index}"))
            .and_then(crate::drm_devfs_bridge::open_node)
    }

    fn ioctl<T>(file: &TcbArc<dyn FileOps>, cmd: u32, arg: &mut T) -> Result<u64, FsError> {
        // Dispatch as the syscall layer does: the handler runs in the
        // file's declared domain, where the objects it retained live.
        // Calling it under the test's own rights faults on the first
        // graphics-domain allocation the handler touches.
        let _scope = narf_filesystem::ioctl_domain::enter_instance(file.ioctl_domain());
        file.ioctl(cmd, arg as *mut T as usize)
    }

    fn ioctl_none(file: &TcbArc<dyn FileOps>, cmd: u32) -> Result<u64, FsError> {
        let _scope = narf_filesystem::ioctl_domain::enter_instance(file.ioctl_domain());
        file.ioctl(cmd, 0)
    }

    /// A dumb buffer the size of `surface`, its checked pixels set to
    /// `pixel`, framed as an XRGB8888 framebuffer. Returns (handle, fb id,
    /// buffer phys, pitch).
    fn dumb_fb(
        file: &TcbArc<dyn FileOps>,
        surface: GenericFb,
        pixel: u32,
    ) -> Option<(u32, u32, u64, u32)> {
        let mut create = DrmModeCreateDumbUapi {
            height: surface.height,
            width: surface.width,
            bpp: 32,
            ..Default::default()
        };
        ioctl(file, DRM_IOCTL_MODE_CREATE_DUMB, &mut create).ok()?;
        let mut map = DrmModeMapDumbUapi {
            handle: create.handle,
            ..Default::default()
        };
        ioctl(file, DRM_IOCTL_MODE_MAP_DUMB, &mut map).ok()?;
        // What a client's mmap of the MAP_DUMB offset maps.
        let frames = file.mmap_frames(map.offset, create.size as usize).ok()?;
        let phys = *frames.first()?;
        fill(phys, create.pitch, 0..H, pixel);
        let mut cmd = [0u8; 104];
        cmd[4..8].copy_from_slice(&surface.width.to_le_bytes());
        cmd[8..12].copy_from_slice(&surface.height.to_le_bytes());
        cmd[12..16].copy_from_slice(&XR24.to_le_bytes());
        cmd[20..24].copy_from_slice(&create.handle.to_le_bytes());
        cmd[36..40].copy_from_slice(&create.pitch.to_le_bytes());
        ioctl(file, ADDFB2, &mut cmd).ok()?;
        let fb_id = u32::from_le_bytes(cmd[0..4].try_into().ok()?);
        Some((create.handle, fb_id, phys, create.pitch))
    }

    fn fill(phys: u64, pitch: u32, rows: core::ops::Range<u32>, pixel: u32) {
        for row in rows {
            let line = narf_memory::PhysAddr::new(phys + u64::from(row) * u64::from(pitch))
                .kernel_mut_ptr::<u32>();
            for x in 0..W as usize {
                // SAFETY: the dumb buffer is `pitch` x the surface height
                // bytes, physically contiguous; row < H, x < W fit in it.
                unsafe { line.add(x).write(pixel) };
            }
        }
    }

    /// VERSION, GETRESOURCES, GETCONNECTOR, GETENCODER, GETCRTC and the
    /// primary plane as libdrm reads them.
    fn smoke_simpledrm_kms_resources() -> TestResult {
        with_card(|index, surface| {
            let Some(file) = open(index) else {
                return TestResult::Fail("card node did not open");
            };
            let (mut name, mut desc, mut date) = ([0u8; 32], [0u8; 64], [0u8; 16]);
            let mut version = DrmVersionUapi {
                name_len: 32,
                name: name.as_mut_ptr() as u64,
                date_len: 16,
                date: date.as_mut_ptr() as u64,
                desc_len: 64,
                desc: desc.as_mut_ptr() as u64,
                ..Default::default()
            };
            if ioctl(&file, DRM_IOCTL_VERSION, &mut version) != Ok(0)
                || name.get(..version.name_len as usize) != Some(&b"simpledrm"[..])
                || desc.get(..version.desc_len as usize) != Some(DRIVER_DESC.as_bytes())
                || (version.version_major, version.version_minor) != (1, 0)
            {
                return TestResult::Fail("VERSION is not simpledrm 1.0");
            }
            let (mut crtc, mut conn, mut enc) = (0u32, 0u32, 0u32);
            let mut res = DrmModeCardResUapi {
                crtc_id_ptr: &mut crtc as *mut u32 as u64,
                connector_id_ptr: &mut conn as *mut u32 as u64,
                encoder_id_ptr: &mut enc as *mut u32 as u64,
                count_crtcs: 1,
                count_connectors: 1,
                count_encoders: 1,
                ..Default::default()
            };
            if ioctl(&file, DRM_IOCTL_MODE_GETRESOURCES, &mut res) != Ok(0)
                || (res.count_crtcs, res.count_connectors, res.count_encoders) != (1, 1, 1)
                || (crtc, conn, enc) != (CRTC_ID, CONNECTOR_ID, ENCODER_ID)
            {
                return TestResult::Fail("GETRESOURCES is not one CRTC/connector/encoder");
            }
            let mut modes = [0u8; 68];
            let mut c = [0u8; 80];
            c[8..16].copy_from_slice(&(modes.as_mut_ptr() as u64).to_le_bytes());
            c[32..36].copy_from_slice(&1u32.to_le_bytes());
            c[48..52].copy_from_slice(&CONNECTOR_ID.to_le_bytes());
            let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
            if ioctl(&file, GETCONNECTOR, &mut c) != Ok(0)
                || word(&c, 32) != 1
                || word(&c, 44) != ENCODER_ID
                || word(&c, 52) != 0 // DRM_MODE_CONNECTOR_Unknown
                || word(&c, 60) != 1 // connected
                || !crate::drm::ioctl::DrmModeModeInfo::from_bytes(&modes).is_some_and(|m| {
                    (u32::from(m.hdisplay), u32::from(m.vdisplay), m.r#type)
                        == (surface.width, surface.height, (1 << 6) | (1 << 3))
                })
            {
                return TestResult::Fail("GETCONNECTOR is not one connected Unknown/fixed mode");
            }
            let mut e = [0u32; 5];
            e[0] = ENCODER_ID;
            if ioctl(&file, DRM_IOCTL_MODE_GETENCODER, &mut e) != Ok(0)
                || e[1] != 0 // DRM_MODE_ENCODER_NONE
                || e[2] != CRTC_ID
                || e[3] != 1
            {
                return TestResult::Fail("GETENCODER is not NONE on CRTC 1");
            }
            let mut get = DrmModeCrtcUapi {
                crtc_id: CRTC_ID,
                ..Default::default()
            };
            if ioctl(&file, DRM_IOCTL_MODE_GETCRTC, &mut get) != Ok(0)
                || get.mode_valid != 1
                || (u32::from(get.mode.hdisplay), u32::from(get.mode.vdisplay))
                    != (surface.width, surface.height)
            {
                return TestResult::Fail("GETCRTC does not show the fixed mode");
            }
            let mut planes = [0u32; 4];
            let mut pr = [0u8; 16];
            pr[0..8].copy_from_slice(&(planes.as_mut_ptr() as u64).to_le_bytes());
            pr[8..12].copy_from_slice(&4u32.to_le_bytes());
            let mut formats = [0u32; 8];
            let mut pl = [0u8; 32];
            if ioctl(&file, DRM_IOCTL_MODE_GETPLANERESOURCES, &mut pr) != Ok(0) || word(&pr, 8) < 1
            {
                return TestResult::Fail("GETPLANERESOURCES has no primary");
            }
            pl[0..4].copy_from_slice(&planes[0].to_le_bytes());
            pl[20..24].copy_from_slice(&8u32.to_le_bytes());
            pl[24..32].copy_from_slice(&(formats.as_mut_ptr() as u64).to_le_bytes());
            if ioctl(&file, DRM_IOCTL_MODE_GETPLANE, &mut pl) != Ok(0)
                || word(&pl, 12) != 1
                || word(&pl, 20) != 1
                || formats[0] != XR24
            {
                return TestResult::Fail("the primary plane does not take exactly XRGB8888");
            }
            // DRIVER_ATOMIC (#5683): DRM_CLIENT_CAP_ATOMIC is taken,
            // and the primary plane carries FB_DAMAGE_CLIPS (0x74)
            // for a software compositor's damage.
            let mut cap = [0u8; 16];
            cap[0..8].copy_from_slice(&3u64.to_le_bytes());
            cap[8..16].copy_from_slice(&1u64.to_le_bytes());
            if ioctl(&file, DRM_IOCTL_SET_CLIENT_CAP, &mut cap) != Ok(0) {
                return TestResult::Fail("simpledrm refused DRM_CLIENT_CAP_ATOMIC");
            }
            let mut prop_ids = [0u32; 16];
            let mut prop_values = [0u64; 16];
            let mut obj = [0u8; 28];
            obj[0..8].copy_from_slice(&(prop_ids.as_mut_ptr() as u64).to_le_bytes());
            obj[8..16].copy_from_slice(&(prop_values.as_mut_ptr() as u64).to_le_bytes());
            obj[16..20].copy_from_slice(&16u32.to_le_bytes());
            obj[20..24].copy_from_slice(&planes[0].to_le_bytes());
            obj[24..28].copy_from_slice(&0xeeee_eeeeu32.to_le_bytes());
            if ioctl(&file, iowr(DRM_IOCTL_BASE, 0xB9, 28), &mut obj) != Ok(0)
                || !prop_ids[..word(&obj, 16) as usize].contains(&0x74)
            {
                return TestResult::Fail("simpledrm primary has no FB_DAMAGE_CLIPS");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("drivers/gpu/simpledrm", smoke_simpledrm_kms_resources);

    /// CREATE_DUMB → MAP_DUMB → mmap → ADDFB2 → SETCRTC puts the client's
    /// pixels on the boot surface; DIRTYFB copies only the damaged rows; a
    /// PAGE_FLIP with an event shows the new frame and delivers the event.
    fn smoke_simpledrm_present_damage_and_flip() -> TestResult {
        with_card(|index, surface| {
            let Some(file) = open(index) else {
                return TestResult::Fail("card node did not open");
            };
            let Some((_, first, phys, pitch)) = dumb_fb(&file, surface, 0x00ff_0000) else {
                return TestResult::Fail("dumb framebuffer setup");
            };
            let mut connector = CONNECTOR_ID;
            let mut set = DrmModeCrtcUapi {
                crtc_id: CRTC_ID,
                fb_id: first,
                set_connectors_ptr: &mut connector as *mut u32 as u64,
                count_connectors: 1,
                mode_valid: 1,
                ..Default::default()
            };
            let card = crate::drm_registry::mode_state(index).unwrap();
            let timing = card.lock().native[0].timings[0];
            set.mode = crate::drm_uapi::DrmModeModeInfoUapi {
                clock: timing.clock,
                hdisplay: timing.hdisplay,
                hsync_start: timing.hsync_start,
                hsync_end: timing.hsync_end,
                htotal: timing.htotal,
                vdisplay: timing.vdisplay,
                vsync_start: timing.vsync_start,
                vsync_end: timing.vsync_end,
                vtotal: timing.vtotal,
                vrefresh: timing.vrefresh,
                r#type: timing.r#type,
                ..Default::default()
            };
            if ioctl(&file, DRM_IOCTL_MODE_SETCRTC, &mut set) != Ok(0) {
                return TestResult::Fail("SETCRTC with the fixed mode");
            }
            if read_rows(0..H).is_none_or(|p| p.iter().any(|&px| px & 0xff_ffff != 0xff_0000)) {
                return TestResult::Fail("SETCRTC did not copy the frame onto the surface");
            }
            if !narf_console::fb_user_owned() {
                return TestResult::Fail("the console kept the framebuffer under a DRM client");
            }
            // DIRTYFB: rows 4..8 change in the buffer, a clip names 4..8.
            fill(phys, pitch, 0..H, 0x0000_ff00);
            let clip: [u16; 4] = [0, 4, W as u16, 8];
            let mut dirty = [0u8; 24];
            dirty[0..4].copy_from_slice(&first.to_le_bytes());
            dirty[12..16].copy_from_slice(&1u32.to_le_bytes());
            dirty[16..24].copy_from_slice(&(clip.as_ptr() as u64).to_le_bytes());
            if ioctl(&file, iowr(DRM_IOCTL_BASE, 0xB1, 24), &mut dirty) != Ok(0) {
                return TestResult::Fail("DIRTYFB");
            }
            let Some(after) = read_rows(0..H) else {
                return TestResult::Fail("surface vanished");
            };
            for (row, line) in after.chunks_exact(W as usize).enumerate() {
                let want = if (4..8).contains(&row) {
                    0xff00
                } else {
                    0xff_0000
                };
                if line.iter().any(|&px| px & 0xff_ffff != want) {
                    return TestResult::Fail("DIRTYFB copied outside, or not inside, its clip");
                }
            }
            // PAGE_FLIP to a second buffer, with an event.
            let Some((_, second, _, _)) = dumb_fb(&file, surface, 0x0000_00ff) else {
                return TestResult::Fail("second dumb framebuffer");
            };
            let mut flip = DrmModePageFlipUapi {
                crtc_id: CRTC_ID,
                fb_id: second,
                flags: 1, // DRM_MODE_PAGE_FLIP_EVENT
                user_data: 0x5eed,
                ..Default::default()
            };
            if ioctl(&file, DRM_IOCTL_MODE_PAGE_FLIP, &mut flip) != Ok(0)
                || read_rows(0..H).is_none_or(|p| p.iter().any(|&px| px & 0xff_ffff != 0xff))
            {
                return TestResult::Fail("PAGE_FLIP did not show the new frame");
            }
            let deadline = narf_time::wall::monotonic_ns() + 500_000_000;
            while file.poll_readiness() & narf_filesystem::POLL_IN == 0 {
                if narf_time::wall::monotonic_ns() > deadline {
                    return TestResult::Fail("no flip-complete event within 500 ms");
                }
                core::hint::spin_loop();
            }
            let mut event = [0u8; 32];
            let read = narf_scheduler::block_on_spin(file.read(0, &mut event));
            let word = |at: usize| u32::from_le_bytes(event[at..at + 4].try_into().unwrap());
            if read != Ok(32)
                || word(0) != 2 // DRM_EVENT_FLIP_COMPLETE
                || word(4) != 32
                || u64::from_le_bytes(event[8..16].try_into().unwrap()) != 0x5eed
                || word(28) != CRTC_ID
            {
                return TestResult::Fail("flip-complete event contents");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/gpu/simpledrm",
        smoke_simpledrm_present_damage_and_flip
    );

    /// The real file-level import path must resolve a same-card dumb export
    /// and reject foreign, stale, and unplugged handles.
    fn smoke_simpledrm_prime_import_roundtrip() -> TestResult {
        with_card(|index, surface| {
            let (Some(file), Some(second)) = (open(index), open(index)) else {
                return TestResult::Fail("simpledrm did not open twice");
            };
            let mut create = DrmModeCreateDumbUapi {
                width: W,
                height: H,
                bpp: 32,
                ..Default::default()
            };
            if ioctl(&file, DRM_IOCTL_MODE_CREATE_DUMB, &mut create) != Ok(0) {
                return TestResult::Fail("dumb allocation failed");
            }
            let Ok(dmabuf) = file.drm_prime_export_file(create.handle) else {
                return TestResult::Fail("dumb export failed");
            };
            let foreign = crate::drm_registry::register_drm_card_with_state(
                Arc::new(SimpleDrmCard::new(format!(
                    "card{}",
                    crate::drm_registry::count()
                ))),
                fixed_mode_card(surface),
            );
            let result = (|| {
                for opener in [&file, &second] {
                    if opener.drm_prime_import_file(&dmabuf) != Ok(create.handle) {
                        return TestResult::Fail("same-card PRIME import took the VirtIO path");
                    }
                }
                let Some(other) = open(foreign) else {
                    return TestResult::Fail("foreign card did not open");
                };
                if other.drm_prime_import_file(&dmabuf) != Err(FsError::InvalidData) {
                    return TestResult::Fail("foreign card accepted a card-global dumb handle");
                }
                let Some(mode_state) = crate::drm_registry::mode_state(index) else {
                    return TestResult::Fail("source card lost its mode state");
                };
                let _ = mode_state.lock().gem.free(create.handle);
                if file.drm_prime_import_file(&dmabuf) != Err(FsError::InvalidData) {
                    return TestResult::Fail("stale dumb handle was imported");
                }
                crate::drm_registry::unplug(index);
                if file.drm_prime_import_file(&dmabuf) != Err(FsError::NoDevice) {
                    return TestResult::Fail("unplugged card accepted a PRIME import");
                }
                TestResult::Pass
            })();
            crate::drm_registry::unplug(foreign);
            drop(dmabuf);
            // Closing each open drops the handle it got, and the pages go
            // with the last of them, on an unplugged card too.
            drop(file);
            let one_left = crate::drm_registry::mode_state(index)
                .and_then(|m| m.lock().dumb_backing(create.handle).map(|b| b.refcount));
            drop(second);
            let gone = crate::drm_registry::mode_state(index)
                .is_some_and(|m| m.lock().dumb_backing(create.handle).is_none());
            if !matches!(result, TestResult::Pass) {
                return result;
            }
            if one_left != Some(1) || !gone {
                return TestResult::Fail("an import did not get a handle of its own");
            }
            result
        })
    }
    kernel_test_in!(
        "drivers/gpu/simpledrm",
        smoke_simpledrm_prime_import_roundtrip
    );

    /// The first open is master; a second cannot take master or modeset
    /// until the first drops it (drm_auth.c errnos).
    fn smoke_simpledrm_master_arbitration() -> TestResult {
        with_card(|index, _| {
            let (Some(first), Some(second)) = (open(index), open(index)) else {
                return TestResult::Fail("card node did not open twice");
            };
            let set_master = ioc(0, DRM_IOCTL_BASE, 0x1E, 0);
            let drop_master = ioc(0, DRM_IOCTL_BASE, 0x1F, 0);
            let mut crtc = DrmModeCrtcUapi {
                crtc_id: CRTC_ID,
                ..Default::default()
            };
            if ioctl_none(&second, set_master) != Err(FsError::Busy)
                || ioctl(&second, DRM_IOCTL_MODE_SETCRTC, &mut crtc)
                    != Err(FsError::PermissionDenied)
                || ioctl_none(&second, drop_master) != Err(FsError::InvalidData)
                || ioctl_none(&first, drop_master) != Ok(0)
                || ioctl_none(&second, set_master) != Ok(0)
                || ioctl(&first, DRM_IOCTL_MODE_SETCRTC, &mut crtc)
                    != Err(FsError::PermissionDenied)
            {
                return TestResult::Fail("simpledrm master arbitration");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("drivers/gpu/simpledrm", smoke_simpledrm_master_arbitration);

    /// No render minor exists, and a native driver's takeover unplugs the
    /// card: opens fail with ENODEV, the node is gone and it never returns.
    fn smoke_simpledrm_no_render_node_and_takeover() -> TestResult {
        with_card(|index, surface| {
            let dir = crate::drm_devfs_bridge::DriDir;
            let listed = dir.enumerate(0, 4096);
            if dir.lookup(&format!("renderD{}", index + 128)).is_some()
                || crate::drm_registry::has_render_node(index)
                || listed
                    .iter()
                    .any(|(n, _)| *n == format!("renderD{}", index + 128))
                || !listed.iter().any(|(n, _)| *n == format!("card{index}"))
            {
                return TestResult::Fail("simpledrm has a render minor");
            }
            let Some(file) = open(index) else {
                return TestResult::Fail("card node did not open");
            };
            let len = u64::from(surface.pitch) * u64::from(surface.height);
            // A range beside the framebuffer is not a conflict.
            if remove_conflicting_framebuffers(surface.addr + len, 0x1000, "test-native")
                || !crate::drm_registry::is_present(index)
                || card_index() != Some(index)
            {
                return TestResult::Fail("a disjoint aperture removed simpledrm");
            }
            let mut version = DrmVersionUapi::default();
            if !remove_conflicting_framebuffers(surface.addr + 0x1000, 0x1000, "test-native")
                || crate::drm_registry::is_present(index)
                || card_index().is_some()
                || ioctl(&file, DRM_IOCTL_VERSION, &mut version) != Err(FsError::NoDevice)
                || open(index).is_some()
                || dir
                    .enumerate(0, 4096)
                    .iter()
                    .any(|(n, _)| *n == format!("card{index}"))
                || !matches!(register(), narf_init::InitResult::NotPresent)
            {
                return TestResult::Fail("native takeover left simpledrm reachable");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!(
        "drivers/gpu/simpledrm",
        smoke_simpledrm_no_render_node_and_takeover
    );
}

/// Aperture/record exactness (#5683 remainder): an empty aperture
/// claims nothing and must not evict the card, a wrapping aperture
/// still takes the display, adjacency is not overlap, a
/// second registration is AlreadyPublished, not NativeCard.
fn smoke_simpledrm_aperture_and_record_exactness() -> TestResult {
    let panel = fb(0x9000_0000, 1080, 2400, 4352, 32);
    let len = u64::from(panel.pitch) * u64::from(panel.height);
    let cases = [
        (panel.addr, 0, false),
        (panel.addr + 0x1000, 0, false),
        (panel.addr + len, 0x1000, false),
        (panel.addr - 0x1000, 0x1000, false),
        (panel.addr - 0x1000, 0x1001, true),
        (panel.addr + len - 1, 0x1000, true),
        (panel.addr, len, true),
        (0, u64::MAX, true),
        (u64::MAX - 0xfff, 0x2000, false),
        (panel.addr - 0x1000, u64::MAX, true),
    ];
    for (base, size, expected) in cases {
        if aperture_overlaps(&panel, base, size) != expected {
            return TestResult::Fail("aperture overlap exactness");
        }
    }
    if decide(Some(&panel), false, true, 1) != Decision::AlreadyPublished
        || decide(Some(&panel), true, true, 1) != Decision::Claimed
    {
        return TestResult::Fail("already-published decision");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/simpledrm",
    smoke_simpledrm_aperture_and_record_exactness
);
