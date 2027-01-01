//! The firmware framebuffer as a DRM device: Linux's `sysfb`
//! (`drivers/firmware/sysfb.c`) turning the boot framebuffer into the
//! `simple-framebuffer.0` platform device, `simpledrm`
//! (`drivers/gpu/drm/sysfb/simpledrm.c`) binding it as a fixed-mode KMS card,
//! and the aperture hand-over (`drivers/video/aperture.c`) by which a native
//! display driver takes the display back.
//!
//! The card has one CRTC, one primary plane, one encoder (`NONE`) and one
//! connector (`Unknown`), the boot geometry at 60 Hz as its only mode and the
//! framebuffer's own format, XRGB8888, as its only plane format — the shape
//! a native driver (DECON KMS on panther, #5684) later replaces under the
//! same userspace ABI. A client's dumb buffer reaches the screen by a CPU
//! copy into the boot framebuffer (SETCRTC, PAGE_FLIP, DIRTYFB and atomic
//! commits limited to the merged FB_DAMAGE_CLIPS rectangle, #5683), through
//! the same scanout lease the console draws under (`drm_fb_hook`), so the
//! console hands the framebuffer over to a DRM client and gets it back when
//! the last open closes. There is no render minor: Mesa finds no hardware
//! driver for `simpledrm`, so userspace uses a software rendering path over
//! this card. The card is atomic (`DRIVER_ATOMIC`), as Linux's is.
//!
//! The card is published at `Stage::Late`, after every native display card,
//! and only when no DRM card was registered: a native driver for the boot
//! display (bochs, virtio-gpu, Intel's display or fixed-mode card, a native
//! AMD display) always wins, as Linux's native drivers remove simpledrm
//! through `aperture_remove_conflicting_pci_devices`. A native driver that
//! comes up later calls [`remove_conflicting_framebuffers`], which unplugs
//! the card before the native one takes the display.

use alloc::string::String;
use core::fmt::Write as _;

use narf_graphics_driver::generic::GenericFb;
use narf_lib::sync::SharedRegistryLock;

use crate::drm::card::{
    Card, Connector, ConnectorStatus, ConnectorType, Crtc, Encoder, EncoderType, NativeOutput,
    PixelFormat,
};
use crate::drm_registry::PlatformDevice;

/// `DRIVER_NAME`: the name DRM_IOCTL_VERSION reports. Mesa's loader has no
/// hardware driver of that name and falls back to `kms_swrast`.
pub const DRIVER_NAME: &str = "simpledrm";
/// `DRIVER_DESC`.
pub const DRIVER_DESC: &str = "DRM driver for simple-framebuffer platform devices";
/// `DRIVER_MAJOR`, `DRIVER_MINOR`.
pub const DRIVER_VERSION: (u32, u32, u32) = (1, 0, 0);
/// The platform device sysfb creates for the boot framebuffer
/// (`platform_device_alloc("simple-framebuffer", 0)`), and the platform
/// driver simpledrm registers under that name.
pub const PLATFORM_DEVICE: PlatformDevice = PlatformDevice {
    name: "simple-framebuffer.0",
    driver: "simple-framebuffer",
};

/// The CRTC, encoder and connector ids of the card.
pub const CRTC_ID: u32 = 1;
pub const ENCODER_ID: u32 = 2;
pub const CONNECTOR_ID: u32 = 3;

/// The primary plane's formats: the framebuffer's native XRGB8888 (GOP's
/// `PixelBlueGreenRedReserved8BitPerColor`), which is also the format
/// `drm_sysfb_build_fourcc_list` always adds.
static PLANE_FORMATS: [u32; 1] = [PixelFormat::Xrgb8888 as u32];

struct State {
    /// The framebuffer the bootloader handed over (`screen_info`).
    boot: Option<GenericFb>,
    /// A native display driver claimed the framebuffer's range.
    claimed: bool,
    /// The published card's index, while it is plugged in.
    card: Option<u32>,
}

static STATE: SharedRegistryLock<State> = SharedRegistryLock::new(State {
    boot: None,
    claimed: false,
    card: None,
});

/// Record the boot framebuffer. The first one is kept: later registrations
/// of the console's framebuffer (an adopted external scanout) are not the
/// firmware's.
pub fn record_boot_framebuffer(fb: GenericFb) -> bool {
    let mut state = STATE.lock();
    if state.boot.is_some() {
        return false;
    }
    state.boot = Some(fb);
    drop(state);
    // The VGA arbiter's firmware-default match (`screen_info_pci_dev`).
    // Only the first (firmware) framebuffer sets it: a later adopted
    // scanout must not move the firmware-default match to itself.
    narf_bus::vgaarb::set_firmware_framebuffer(fb.addr, u64::from(fb.pitch) * u64::from(fb.height));
    true
}

/// The recorded boot framebuffer, if any.
pub fn boot_framebuffer() -> Option<GenericFb> {
    STATE.lock().boot
}

/// The published card's index, while it is plugged in.
pub fn card_index() -> Option<u32> {
    STATE.lock().card
}

/// Whether this card can present into `fb`: a linear 32-bpp framebuffer with
/// whole-pixel rows, the only layout the CPU copy writes.
pub fn usable(fb: &GenericFb) -> bool {
    fb.addr != 0
        // The CPU copy writes whole 32-bit pixels; a base that is not
        // pixel-aligned would make every row a misaligned access.
        && fb.addr % 4 == 0
        && fb.bpp == 32
        && (1..=u32::from(u16::MAX)).contains(&fb.width)
        && (1..=u32::from(u16::MAX)).contains(&fb.height)
        && fb.pitch % 4 == 0
        && fb.width.checked_mul(4).is_some_and(|row| fb.pitch >= row)
        && fb
            .addr
            .checked_add(u64::from(fb.pitch) * u64::from(fb.height))
            .is_some()
        // `DRM_MODE_INIT(60)` clock is a u32 kHz field; a geometry
        // whose product does not fit would publish a truncated,
        // wrong clock rather than no card.
        && u64::from(fb.width) * u64::from(fb.height) * 60 / 1000 <= u64::from(u32::MAX)
}

/// Whether aperture `[base, base + size)` overlaps `fb`'s scanout
/// range. An empty aperture overlaps nothing (it claims no bytes, so
/// it must not evict simpledrm); an aperture whose end wraps past
/// the top of the address space is treated as extending to the top,
/// so a native driver describing one still takes its display back
/// instead of leaving simpledrm publishing over it.
pub fn aperture_overlaps(fb: &GenericFb, base: u64, size: u64) -> bool {
    if size == 0 {
        return false;
    }
    let fb_len = u64::from(fb.pitch) * u64::from(fb.height);
    if fb_len == 0 {
        return false;
    }
    let fb_end = fb.addr.checked_add(fb_len);
    let aperture_end = base.checked_add(size);
    // Start strictly inside the other range, on either side.
    let base_inside = base >= fb.addr && fb_end.is_none_or(|end| base < end);
    let fb_inside = fb.addr >= base && aperture_end.is_none_or(|end| fb.addr < end);
    base_inside || fb_inside
}

/// `drm_sysfb_mode`: `DRM_MODE_INIT(60, width, height, ...)`, a timing with
/// no blanking and a pixel clock of `width * height * 60` Hz, marked as the
/// driver's preferred mode (`drm_connector_helper_get_modes_fixed`).
pub fn fixed_timing(fb: &GenericFb) -> crate::drm::ioctl::DrmModeModeInfo {
    let mode = fixed_mode(fb);
    let mut timing = crate::drm::ioctl::mode_to_wire(&mode);
    let (w, h) = (fb.width as u16, fb.height as u16);
    timing.clock =
        (u64::from(fb.width) * u64::from(fb.height) * 60 / 1000).min(u64::from(u32::MAX)) as u32;
    timing.hdisplay = w;
    timing.hsync_start = w;
    timing.hsync_end = w;
    timing.htotal = w;
    timing.vdisplay = h;
    timing.vsync_start = h;
    timing.vsync_end = h;
    timing.vtotal = h;
    timing.vrefresh = 60;
    timing.r#type = (1 << 6) | (1 << 3); // DRM_MODE_TYPE_DRIVER | PREFERRED
    timing
}

fn fixed_mode(fb: &GenericFb) -> crate::Mode {
    crate::Mode {
        width: fb.width,
        height: fb.height,
        bpp: 32,
        refresh_hz: 60,
    }
}

/// The KMS state of the card for `fb` (`simpledrm_device_create`): the
/// CRTC already shows the firmware's picture, so it starts enabled in the
/// fixed mode, like the state `drm_mode_config_reset` reads back.
pub fn fixed_mode_card(fb: GenericFb) -> Card {
    let mode = fixed_mode(&fb);
    let mut card = Card::new(DRIVER_NAME, DRIVER_DESC, DRIVER_VERSION);
    card.firmware_scanout = Some(fb);
    card.plane_formats = Some(&PLANE_FORMATS);
    card.crtcs.push(Crtc {
        id: CRTC_ID,
        mode: Some(mode),
        enabled: true,
        primary_fb: None,
        x: 0,
        y: 0,
    });
    card.encoders.push(Encoder {
        id: ENCODER_ID,
        encoder_type: EncoderType::None,
        possible_crtcs: 1,
        possible_clones: 0,
        crtc_id: Some(CRTC_ID),
    });
    card.connectors.push(Connector {
        id: CONNECTOR_ID,
        connector_type: ConnectorType::Unknown,
        connector_type_id: 1,
        status: ConnectorStatus::Connected,
        encoder_id: Some(ENCODER_ID),
        modes: alloc::vec![mode],
    });
    card.native.push(NativeOutput {
        connector: CONNECTOR_ID,
        edid: None,
        timings: alloc::vec![fixed_timing(&fb)].into(),
        broadcast_rgb: None,
        vrr_capable: None,
        colorspace: None,
        hdr_output_metadata: None,
        max_bpc: None,
        color_format: None,
    });
    card
}

/// `DrmCard` for the simpledrm device: no PCI identity of its own, a
/// platform parent, and no render minor.
#[derive(Debug)]
pub struct SimpleDrmCard {
    name: String,
}

impl SimpleDrmCard {
    pub fn new(name: String) -> Self {
        Self { name }
    }
}

impl crate::drm_registry::DrmCard for SimpleDrmCard {
    fn name(&self) -> &str {
        &self.name
    }
    fn driver(&self) -> &str {
        DRIVER_NAME
    }
    fn vendor_id(&self) -> u16 {
        0
    }
    fn device_id(&self) -> u16 {
        0
    }
    fn subsystem_vendor(&self) -> u16 {
        0
    }
    fn subsystem_device(&self) -> u16 {
        0
    }
    fn vbios_version(&self) -> Option<&str> {
        None
    }
    fn gpu_busy_percent(&self) -> Option<u32> {
        None
    }
    fn power_state(&self) -> &str {
        "D0"
    }
    fn render_node(&self) -> bool {
        false
    }
    fn platform_device(&self) -> Option<PlatformDevice> {
        Some(PLATFORM_DEVICE)
    }
}

/// Why the card was or was not published.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Publish the card over the boot framebuffer.
    Publish,
    /// The bootloader handed over no framebuffer.
    NoFramebuffer,
    /// The framebuffer is not a linear 32-bpp one.
    Unusable,
    /// A native display driver claimed the framebuffer's range.
    Claimed,
    /// A DRM card is already registered: a native driver owns the display.
    NativeCard,
    /// This card is already published; registering again is a no-op,
    /// not a second card and not a native takeover.
    AlreadyPublished,
}

/// The publication rule, separate from the registry so it can be tested.
pub fn decide(
    boot: Option<&GenericFb>,
    claimed: bool,
    published: bool,
    present_cards: usize,
) -> Decision {
    match boot {
        None => Decision::NoFramebuffer,
        Some(fb) if !usable(fb) => Decision::Unusable,
        Some(_) if claimed => Decision::Claimed,
        Some(_) if published => Decision::AlreadyPublished,
        Some(_) if present_cards != 0 => Decision::NativeCard,
        Some(_) => Decision::Publish,
    }
}

fn present_cards() -> usize {
    (0..crate::drm_registry::count() as u32)
        .filter(|&index| crate::drm_registry::is_present(index))
        .count()
}

/// Publish `fb` as a simpledrm card and return its index.
fn publish(fb: GenericFb) -> u32 {
    let name = alloc::format!("card{}", crate::drm_registry::count());
    let card = narf_lib::sync::shared_arc(SimpleDrmCard::new(name));
    crate::drm_registry::register_drm_card_with_state(card, fixed_mode_card(fb))
}

/// `Stage::Late`: sysfb creates `simple-framebuffer.0` and simpledrm binds it,
/// unless a native display driver already registered a card.
pub fn register() -> narf_init::InitResult {
    let mut state = STATE.lock();
    let decision = decide(
        state.boot.as_ref(),
        state.claimed,
        state.card.is_some(),
        present_cards(),
    );
    let Some(fb) = state.boot.filter(|_| decision == Decision::Publish) else {
        drop(state);
        if decision != Decision::NoFramebuffer {
            let _ = writeln!(
                narf_console::Writer,
                "simpledrm: boot framebuffer not published ({decision:?})"
            );
        }
        return narf_init::InitResult::NotPresent;
    };
    let index = publish(fb);
    state.card = Some(index);
    drop(state);
    let _ = writeln!(
        narf_console::Writer,
        "simpledrm: card{index} on the boot framebuffer {}x{} pitch {} at {:#x}",
        fb.width,
        fb.height,
        fb.pitch,
        fb.addr
    );
    narf_init::InitResult::Ok
}

/// `aperture_remove_conflicting_devices(base, size, name)`: native display
/// driver `name` is about to drive `[base, base + size)`. A boot framebuffer
/// inside that range is the native driver's from now on: the simpledrm card
/// is unplugged if it was published (its opens fail with ENODEV, its minor
/// leaves sysfs with a `remove` uevent) and is never published afterwards.
/// Returns whether the boot framebuffer conflicted.
///
/// This is the hook a native DCN 3.1.4 KMS calls before it registers its own
/// card on Phoenix; Linux's amdgpu calls `aperture_remove_conflicting_pci_devices`
/// with each of its BARs at the same point.
pub fn remove_conflicting_framebuffers(base: u64, size: u64, name: &str) -> bool {
    let unplug = {
        let mut state = STATE.lock();
        let Some(fb) = state.boot else {
            return false;
        };
        if !aperture_overlaps(&fb, base, size) {
            return false;
        }
        state.claimed = true;
        state.card.take()
    };
    if let Some(index) = unplug {
        crate::drm_registry::unplug(index);
        crate::drm_sysfs_bridge::remove_platform_card_node(index);
        let _ = writeln!(
            narf_console::Writer,
            "simpledrm: card{index} removed, {name} takes the display"
        );
    }
    true
}

/// `sysfb_parent_dev` → `screen_info_pci_dev`: the PCI display function
/// (base class 0x03) one of whose memory resources holds the whole boot
/// framebuffer, read from the `resource` attribute the PCI projection sized.
/// `None` puts `simple-framebuffer.0` under `/sys/devices/platform`.
pub fn parent_pci() -> Option<narf_bus::PcieAddr> {
    let fb = boot_framebuffer()?;
    let end = fb
        .addr
        .checked_add(u64::from(fb.pitch) * u64::from(fb.height))?;
    let devices = narf_filesystem::sysfs::get_root().get_child("devices")?;
    narf_bus::snapshot().into_iter().find_map(|device| {
        let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
            return None;
        };
        if device.id.class >> 16 != 0x03 {
            return None;
        }
        let resource = devices
            .get_child(&alloc::format!("pci{:04x}:{:02x}", addr.segment, addr.bus))?
            .get_child(&alloc::format!(
                "{:04x}:{:02x}:{:02x}.{}",
                addr.segment,
                addr.bus,
                addr.device,
                addr.function
            ))?
            .attr_show("resource")?;
        resource_contains(&resource, fb.addr, end).then_some(addr)
    })
}

/// Whether a PCI `resource` listing (`start end flags` per line, inclusive
/// end) has a memory resource holding `[start, end)`.
pub fn resource_contains(resource: &str, start: u64, end: u64) -> bool {
    const IORESOURCE_MEM: u64 = 0x200;
    let hex = |field: &str| u64::from_str_radix(field.trim_start_matches("0x"), 16).ok();
    resource.lines().any(|line| {
        let mut fields = line.split_whitespace().map(hex);
        match (fields.next(), fields.next(), fields.next()) {
            (Some(Some(first)), Some(Some(last)), Some(Some(flags))) => {
                flags & IORESOURCE_MEM != 0
                    && last >= first
                    && first <= start
                    && end > start
                    && end - 1 <= last
            }
            _ => false,
        }
    })
}

/// Test-only: take over publication for a fixture framebuffer.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __publish_for_test(fb: GenericFb) -> u32 {
    let index = publish(fb);
    let mut state = STATE.lock();
    state.boot = Some(fb);
    state.claimed = false;
    state.card = Some(index);
    index
}

/// Test-only: swap the whole state, returning the previous one, so a test can
/// restore the boot record it found.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __swap_state_for_test(
    boot: Option<GenericFb>,
    claimed: bool,
    card: Option<u32>,
) -> (Option<GenericFb>, bool, Option<u32>) {
    let mut state = STATE.lock();
    let old = (state.boot, state.claimed, state.card);
    state.boot = boot;
    state.claimed = claimed;
    state.card = card;
    old
}

#[cfg(feature = "kernel-test")]
#[path = "sysfb_tests.rs"]
mod tests;
