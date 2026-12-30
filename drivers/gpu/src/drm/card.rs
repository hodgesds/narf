// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! DRM card — one logical GPU as seen by userspace.
//!
//! In Linux this lives in `drivers/gpu/drm/drm_drv.c` and
//! `drivers/gpu/drm/drm_mode_config.c`.  A `Card` groups:
//!
//! - **Connectors** — physical output ports (eDP, HDMI, DP, VGA).
//! - **Encoders** — signal conversion hardware (TMDS, LVDS, DAC).
//! - **CRTCs** — programmable display timing controllers.
//! - **GEM handle table** — per-card buffer-object registry.
//! - **Driver name** — reported back by DRM_IOCTL_VERSION.
//!
//! The `Card` struct is cheap to store in a `static` spin-lock because
//! it owns all state by value (no heap pointers from global statics).
//!
//! ## Linux references
//!
//! - `struct drm_device` in `include/drm/drm_device.h`.
//! - `struct drm_mode_config` in `include/drm/drm_mode_config.h`.
//! - `struct drm_connector` in `include/drm/drm_connector.h`.
//! - `struct drm_crtc` in `include/drm/drm_crtc.h`.

use super::gem::GemTable;
use super::objects::ObjectTable;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

// ── Connector ──────────────────────────────────────────────────────────

/// Physical connector type.
///
/// Linux: `DRM_MODE_CONNECTOR_*` defines in `include/uapi/drm/drm_mode.h`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ConnectorType {
    Unknown = 0,
    Vga = 1,
    Dvii = 2,
    Dvid = 3,
    Dvia = 4,
    Composite = 5,
    Svideo = 6,
    Lvds = 7,
    Component = 8,
    NinePinDin = 9,
    DisplayPort = 10,
    HdmiA = 11,
    HdmiB = 12,
    Tv = 13,
    Edp = 14,
    Virtual = 15,
    Dsi = 16,
    Dpi = 17,
    Writeback = 18,
    Spi = 19,
    Usb = 20,
}

/// Physical link status of a connector.
///
/// Linux: `DRM_MODE_CONNECTOR_Connected` etc.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ConnectorStatus {
    Connected = 1,
    Disconnected = 2,
    Unknown = 3,
}

/// A physical display output port.
///
/// Linux analogue: `struct drm_connector`.
#[derive(Clone, Debug)]
pub struct Connector {
    /// Connector index within the card (0-based).
    pub id: u32,
    /// Physical connector type.
    pub connector_type: ConnectorType,
    /// Type-within-type index (e.g. second HDMI port = 1).
    pub connector_type_id: u32,
    /// Current link status.
    pub status: ConnectorStatus,
    /// Encoder currently driving this connector (index into `Card::encoders`).
    pub encoder_id: Option<u32>,
    /// Supported display modes (populated by EDID read / driver probe).
    pub modes: Vec<crate::Mode>,
}

// ── Encoder ────────────────────────────────────────────────────────────

/// Encoder type.
///
/// Linux: `DRM_MODE_ENCODER_*` in `include/uapi/drm/drm_mode.h`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum EncoderType {
    None = 0,
    Dac = 1,
    Tmds = 2,
    Lvds = 3,
    Tvdac = 4,
    Virtual = 5,
    Dsi = 6,
    Dpmst = 7,
    Dpi = 8,
}

/// Signal-conversion block between a CRTC and a connector.
///
/// Linux analogue: `struct drm_encoder`.
#[derive(Clone, Debug)]
pub struct Encoder {
    /// Encoder index within the card (0-based).
    pub id: u32,
    /// Encoder type.
    pub encoder_type: EncoderType,
    /// Bitmask of CRTCs this encoder can be attached to.
    pub possible_crtcs: u32,
    /// Bitmask of other encoders this can clone with.
    pub possible_clones: u32,
    /// Currently attached CRTC index.
    pub crtc_id: Option<u32>,
}

// ── CRTC ───────────────────────────────────────────────────────────────

/// Programmable display timing controller.
///
/// Linux analogue: `struct drm_crtc`.
#[derive(Clone, Debug)]
pub struct Crtc {
    /// CRTC index within the card (0-based).
    pub id: u32,
    /// Currently programmed display mode (None = disabled).
    pub mode: Option<crate::Mode>,
    /// Whether the CRTC is currently active.
    pub enabled: bool,
    /// GEM handle of the framebuffer currently scanned out (None = blank).
    pub primary_fb: Option<u32>,
    /// X/Y offset of the primary plane within the framebuffer.
    pub x: u32,
    pub y: u32,
}

// ── Framebuffer ────────────────────────────────────────────────────────

/// Colour encoding (pixel format).
///
/// Subset of Linux's `DRM_FORMAT_*` (only what ADDFB2 needs): packed RGB
/// and the two-plane 4:2:0 NV12 / P010. A card's `plane_formats` narrows
/// what its ADDFB2 takes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PixelFormat {
    Xrgb8888 = 0x3432_5258,      // "XR24" little-endian
    Argb8888 = 0x3432_5241,      // "AR24"
    Xbgr8888 = 0x3432_4258,      // "XB24"
    Abgr8888 = 0x3432_4241,      // "AB24"
    Xrgb2101010 = 0x3033_5258,   // "XR30"
    Argb2101010 = 0x3033_5241,   // "AR30"
    Xbgr2101010 = 0x3033_4258,   // "XB30"
    Abgr2101010 = 0x3033_4241,   // "AB30"
    Rgb565 = 0x3631_4752,        // "RG16"
    Xrgb16161616f = 0x4834_5258, // "XR4H"
    Argb16161616f = 0x4834_5241, // "AR4H"
    Xbgr16161616f = 0x4834_4258, // "XB4H"
    Abgr16161616f = 0x4834_4241, // "AB4H"
    Xrgb16161616 = 0x3834_5258,  // "XR48"
    Argb16161616 = 0x3834_5241,  // "AR48"
    Xbgr16161616 = 0x3834_4258,  // "XB48"
    Abgr16161616 = 0x3834_4241,  // "AB48"
    Nv12 = 0x3231_564e,          // "NV12": Y plane, then interleaved CbCr
    P010 = 0x3031_3050,          // "P010": 10-bit (MSB-aligned 16-bit) NV12
}
impl PixelFormat {
    /// The format of a DRM fourcc, if ADDFB2 knows it.
    pub fn from_fourcc(fourcc: u32) -> Option<Self> {
        [
            Self::Xrgb8888,
            Self::Argb8888,
            Self::Xbgr8888,
            Self::Abgr8888,
            Self::Xrgb2101010,
            Self::Argb2101010,
            Self::Xbgr2101010,
            Self::Abgr2101010,
            Self::Rgb565,
            Self::Xrgb16161616f,
            Self::Argb16161616f,
            Self::Xbgr16161616f,
            Self::Abgr16161616f,
            Self::Xrgb16161616,
            Self::Argb16161616,
            Self::Xbgr16161616,
            Self::Abgr16161616,
            Self::Nv12,
            Self::P010,
        ]
        .into_iter()
        .find(|f| *f as u32 == fourcc)
    }
    /// Bytes per pixel (drm_format_info's cpp[0]; the luma plane's for
    /// NV12 and P010).
    pub const fn cpp(self) -> u32 {
        match self {
            Self::Nv12 => 1,
            Self::Rgb565 | Self::P010 => 2,
            Self::Xrgb16161616f
            | Self::Argb16161616f
            | Self::Xbgr16161616f
            | Self::Abgr16161616f
            | Self::Xrgb16161616
            | Self::Argb16161616
            | Self::Xbgr16161616
            | Self::Abgr16161616 => 8,
            _ => 4,
        }
    }
}

/// Kernel-side framebuffer descriptor (result of ADDFB2).
///
/// Linux analogue: `struct drm_framebuffer`.
#[derive(Clone, Debug)]
pub struct Framebuffer {
    /// Per-card framebuffer id (assigned by ADDFB2).
    pub id: u32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Pixel format.
    pub format: PixelFormat,
    /// Byte pitch of the primary plane.
    pub pitch: u32,
    /// GEM handle of the backing buffer object (every plane's: amdgpu
    /// refuses planes in different BOs).
    pub gem_handle: u32,
    /// Each plane's byte offset into the BO (plane 1 is NV12/P010's CbCr
    /// plane; 0 for single-plane formats).
    pub offsets: [u32; 2],
    /// Plane 1's byte pitch (0 for single-plane formats).
    pub chroma_pitch: u32,
    /// The format modifier: DRM_FORMAT_MOD_LINEAR, or a GFX12 one on the
    /// native amdgpu card (passed with DRM_MODE_FB_MODIFIERS or converted
    /// from the BO's tiling flags).
    pub modifier: u64,
    /// On the native amdgpu card, the amdgpu GEM buffer behind a
    /// framebuffer made from one of an open's GEM handles (none for a dumb
    /// or imported buffer): `drm_framebuffer.obj[0]`, which the
    /// framebuffer holds.
    pub bo: Option<FbBo>,
    /// The open that made a framebuffer without a per-open GEM buffer (a
    /// card-table dumb buffer or an import) through the generic ADDFB
    /// path: drm_framebuffer's place on that file's fb list, which RMFB and
    /// CLOSEFB check. `None` when made by the kernel.
    pub creator: Option<u64>,
    /// The Intel GEM buffer behind a framebuffer made from one of an open's
    /// Intel GEM handles (`drm_framebuffer.obj[0]`).
    #[cfg(feature = "intel")]
    pub intel: Option<IntelFb>,
    /// `drm_framebuffer::comm`: the name of the task that made it
    /// (drm_framebuffer_init copies `current->comm`).
    pub comm: narf_lib::tcb_arena::TcbString,
}

impl Framebuffer {
    /// The open that made this framebuffer from one of its GEM handles
    /// (drm_fb_release removes it with that open); `None` for a dumb or
    /// imported buffer.
    pub fn gem_owner(&self) -> Option<u64> {
        #[cfg(feature = "intel")]
        if let Some(intel) = &self.intel {
            return Some(intel.owner);
        }
        self.bo.as_ref().map(|bo| bo.owner)
    }
    /// The open whose fb list holds this framebuffer: its GEM owner, or the
    /// open that made it through the generic ADDFB path.
    pub fn owner(&self) -> Option<u64> {
        self.gem_owner().or(self.creator)
    }
}

/// An Intel GEM buffer a framebuffer holds, and the open that made it.
#[cfg(feature = "intel")]
#[derive(Clone, Debug)]
pub struct IntelFb {
    pub object: narf_lib::tcb_arena::TcbArc<crate::intel_gpu_gem::GemObject>,
    pub owner: u64,
    /// The compressed layout's AUX and clear-colour planes
    /// (`narf.intel.ccs=1`).
    pub ccs: Option<crate::intel_gpu_scanout::ccs::CcsPlanes>,
}

/// An amdgpu GEM buffer a framebuffer holds, and the open that made it:
/// [`FbBo::owner`] of a framebuffer CLOSEFB released while it was still
/// shown: no file owns it; it goes when nothing scans it.
pub const CLOSED_FB_OWNER: u64 = u64::MAX;

/// drm_fb_release removes an open's framebuffers when it closes.
#[derive(Clone, Debug)]
pub struct FbBo {
    /// The buffer itself. Only the amdgpu driver has GEM objects, so
    /// the field exists only with it; a framebuffer's `bo` is `None`
    /// in every other build, exactly as it is for a dumb or imported
    /// buffer here.
    #[cfg(feature = "amdgpu")]
    pub object: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
    pub owner: u64,
}

/// The scanout pin a presented frame holds on its GEM buffer, as
/// `amdgpu_dm_plane_helper_prepare_fb` took it. Only the amdgpu
/// driver pins buffers, so without it the pin type is uninhabited:
/// a frame's `bo` is `None` in every such build, exactly as it is
/// for a dumb buffer here.
#[cfg(feature = "amdgpu")]
pub type ScanoutPin = narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::ScanoutPin>;
#[cfg(not(feature = "amdgpu"))]
pub type ScanoutPin = Arc<core::convert::Infallible>;

/// One plane's DRM framebuffer: a kernel-mapped dumb buffer, or (`bo`)
/// an amdgpu GEM buffer pinned in VRAM for scanout; its pitch, size and
/// fourcc, each plane's offset (a 4:2:0 framebuffer's chroma plane at
/// `offsets[1]` with `chroma_pitch`) and its modifier. A pinned buffer is
/// scanned out in place (`external`), as amdgpu_dm hands DC the
/// framebuffer's address: no copy. Dumb buffers are such GEM buffers in
/// VRAM once the card's client heap is up (amdgpu_mode_dumb_create:
/// `drm_ioctl_bridge::amdgpu_dumb`). A dumb buffer of the card's own table
/// (`phys`, made while no heap was up) lives in system memory, which
/// display fetch on this dGPU never reads (amdgpu_display_supported_domains
/// is VRAM alone), so the presenter copies it into the plane's staged VRAM
/// back buffer, as amdgpu_bo_pin would migrate it: a linear RGB plane's
/// source rectangle, a tiled or 4:2:0 one whole.
///
/// The type is the DRM present layer's currency — every card's
/// presenter consumes it — so it lives in the DRM core; the AMD
/// platform module re-exports it and keeps the DC-specific methods.
#[derive(Clone, Debug)]
pub struct PlaneFrame {
    pub phys: u64,
    pub pitch: u32,
    pub width: u32,
    pub height: u32,
    pub format: u32,
    pub offsets: [u32; 2],
    pub chroma_pitch: u32,
    pub modifier: u64,
    /// The pin amdgpu_dm_plane_helper_prepare_fb took on the framebuffer's
    /// GEM buffer; it lasts until a flip latches past it.
    pub bo: Option<ScanoutPin>,
    /// Where a primary that is not full-screen and unscaled shows: its
    /// SRC and CRTC rectangles. None for the full-screen unscaled frame.
    pub placement: Option<Placement>,
    /// The DRM plane's blend state ("pixel blend mode", "alpha"): per-pixel
    /// alpha, pre-multiplied, and the plane alpha. The primary is always
    /// the bottom plane, so only an overlay's blend is programmed (the
    /// slave MPCC's blend config); a primary's is ignored.
    pub per_pixel_alpha: bool,
    pub premultiplied: bool,
    pub global_alpha: Option<u8>,
}
impl PlaneFrame {
    /// A linear single-plane framebuffer at `phys`.
    pub const fn linear(phys: u64, pitch: u32, width: u32, height: u32, format: u32) -> Self {
        Self {
            phys,
            pitch,
            width,
            height,
            format,
            offsets: [0; 2],
            chroma_pitch: 0,
            modifier: 0,
            bo: None,
            placement: None,
            per_pixel_alpha: false,
            premultiplied: false,
            global_alpha: None,
        }
    }
}

/// A positioned or scaled plane: the framebuffer rectangle it shows
/// (SRC_X/Y/W/H, whole pixels) and the CRTC rectangle it shows it in
/// (CRTC_X/Y/W/H, which may reach past the CRTC; DC clips it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub src: (u32, u32, u32, u32),
    pub dst: (i32, i32, u32, u32),
}

// ── Card ───────────────────────────────────────────────────────────────

/// Errors from card operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CardError {
    /// No CRTC with the given id.
    UnknownCrtc,
    /// No connector with the given id.
    UnknownConnector,
    /// No encoder with the given id.
    UnknownEncoder,
    /// No framebuffer with the given id.
    UnknownFb,
    /// Framebuffer ID already in use.
    FbIdCollision,
    /// The pixel format code is not recognised.
    UnknownFormat,
    /// GEM handle does not exist.
    BadGemHandle,
    /// Invalid dimensions (zero width or height).
    InvalidDimensions,
    /// No memory for one more object (ENOMEM).
    OutOfMemory,
}

/// `drm_framebuffer_init`'s copy of `current->comm`.
fn maker_comm() -> narf_lib::tcb_arena::TcbString {
    narf_lib::tcb_arena::TcbString::copy_from_str(&crate::drm_file::current_comm())
}

/// The table of a card's property blobs, which leaves out the number that the
/// Intel primary planes' `IN_FORMATS` blob has.
const fn blob_table() -> ObjectTable<PropertyBlob> {
    ObjectTable::with_reserved(0x4000_0040)
}

#[cfg(any(test, feature = "kernel-test"))]
impl ObjectTable<DumbBacking> {
    /// Add a buffer that no ioctl made.
    pub(crate) fn push(&mut self, backing: DumbBacking) {
        let handle = backing.gem_handle;
        assert!(self.insert(handle, backing).is_ok(), "a second buffer");
    }
}

/// The dumb buffer that the offset `mmap_offset` of `MAP_DUMB` names.
fn dumb_handle_of(mmap_offset: u64) -> Option<u32> {
    u32::try_from(mmap_offset >> 12).ok()
}

/// Dumb-buffer allocation: physical frames + size kept alive on the Card
/// so the memory is freed when the GEM handle is closed.
///
/// Stored as `(gem_handle, base_phys_addr, num_pages)`.
/// The physical memory is contiguous; `num_pages` is the buddy-allocator
/// order (number of pages = 2^order would be cleaner but we store raw
/// page count since alloc_pages_anywhere isn't yet wired; instead we
/// store the base phys + byte_len and free on GEM close).
#[derive(Debug)]
pub struct DumbBacking {
    /// GEM handle that owns this allocation.
    pub gem_handle: u32,
    /// Physical base address (page-aligned).
    pub phys: u64,
    /// Allocation size in bytes (page-rounded).
    pub byte_len: usize,
    /// Buddy order used for the allocation.
    pub order: u8,
    /// Fake mmap offset returned by MAP_DUMB (gem_handle << 12).
    pub mmap_offset: u64,
    /// Reference count — Linux GEM objects are refcounted so a buffer
    /// survives handle close while a framebuffer (ADDFB2) still points at
    /// it. Starts at 1 (the creator's GEM handle). Each open's handle
    /// ([`Card::open_dumb_handle`]), framebuffer, dma-buf file and mapping
    /// holds one and drops only its own; the frames are freed only when it
    /// reaches 0. Without this a compositor that closes its GEM handle
    /// right after ADDFB2 (kwin via Mesa GBM) loses its scanout buffer
    /// mid-flight and SETCRTC finds no source to blit.
    pub refcount: u32,
    /// The buffer's dma-buf reservation and name. Every PRIME export of
    /// this handle (and the handle an import resolves back to) shares it,
    /// as Linux shares one `dma_resv` per GEM object.
    pub dma_buf: Arc<narf_filesystem::dma_buf::DmaBufObject>,
    /// What the buffer holds of `vm_committed_as`, until its pages go.
    pub commit: narf_memory::commit::Committed,
}

/// A VirGL object imported through PRIME into the primary node's GEM
/// namespace. The GEM handle contributes one reference and every framebuffer
/// created from it contributes another, matching Linux GEM ownership.
#[derive(Debug)]
pub(crate) struct VirtGpuImport {
    pub(crate) resource: Arc<crate::drm_ioctl_bridge::VirtGpuResource>,
    /// The open that holds the handle; `None` once it closed it.
    pub(crate) open: Option<u64>,
    pub(crate) refcount: u32,
}

/// Userspace-created KMS property blob. Atomic modesets use these to pass a
/// `drm_mode_modeinfo` through the CRTC `MODE_ID` property.
#[derive(Debug)]
pub(crate) struct PropertyBlob {
    pub(crate) id: u32,
    /// Shared, so that a reader copies the bytes without the card's lock.
    data: narf_lib::tcb_arena::TcbArc<narf_lib::tcb_arena::TcbVec<u8>>,
    /// What the blob takes of its creator's memory cgroup (`GFP_KERNEL_ACCOUNT`
    /// in drm_property_create_blob).
    _memory: narf_memory::KernelCharge,
    /// The open that created it with CREATEPROPBLOB (drm_property_blob's
    /// file_priv); `None` for a kernel or fixture blob.
    pub(crate) owner: Option<u64>,
    /// Still owned by its creator: DESTROYPROPBLOB not yet called. A blob a
    /// committed property still names outlives its creator's reference, as
    /// a refcounted `drm_property_blob` does (`Card::collect_blobs`).
    pub(crate) user: bool,
}

/// `drm_crtc::gamma_size` of every color-managed CRTC: Intel and AMD both
/// initialize the legacy store with 256 entries, independently of native LUT size.
pub const LEGACY_GAMMA_SIZE: usize = 256;

/// A CRTC's color management as amdgpu_dm attaches it: on DCN 4.0.1
/// (`drm_crtc_enable_color_mgmt(crtc, 0, true, MAX_COLOR_LUT_ENTRIES)`:
/// CTM, GAMMA_LUT and GAMMA_LUT_SIZE, no degamma) and on DCN 3.0
/// (`drm_crtc_enable_color_mgmt(crtc, 4096, true, 4096)`: a DEGAMMA_LUT
/// and DEGAMMA_LUT_SIZE too), with the blobs DRM last committed (0 for
/// none) and the legacy gamma store GETGAMMA reads.
#[derive(Clone, Debug)]
pub struct CrtcColor {
    pub crtc: u32,
    pub ctm: u32,
    pub gamma_lut: u32,
    /// Intel's 129-entry pre-CSC LUT (absent on the AMD profile).
    pub degamma_lut: u32,
    /// The DEGAMMA_LUT's entry count (4096 on DCN 3.0); 0 where the CRTC
    /// publishes no DEGAMMA_LUT property at all.
    pub degamma_size: u16,
    /// `drm_crtc::gamma_store`: `LEGACY_GAMMA_SIZE` red, then green, then
    /// blue entries, initialised to the identity ramp (`i << 8`).
    pub gamma_store: narf_lib::tcb_arena::TcbVec<u16>,
}
impl CrtcColor {
    pub fn new(crtc: u32) -> Self {
        let ramp = (0..LEGACY_GAMMA_SIZE as u16).map(|i| i << 8);
        Self {
            crtc,
            ctm: 0,
            gamma_lut: 0,
            degamma_lut: 0,
            degamma_size: 0,
            gamma_store: ramp.clone().chain(ramp.clone()).chain(ramp).collect(),
        }
    }
}

/// The readiness `drm_poll` reports for a readable event.
pub(crate) const EVENT_READY: u32 = narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM;

/// No hardware flip watched on a display (see [`DrmEventWait::flip`]).
const NO_TICKET: u64 = u64::MAX;

/// A DRM file's `event_wait` (Linux `struct drm_file::event_wait`, which
/// `drm_poll` waits on) and what wakes it.
///
/// Linux moves an event onto `event_list` when the event is sent and wakes
/// `event_wait` there (`drm_send_event_helper`, drivers/gpu/drm/drm_file.c).
/// NARF queues an event when it is reserved and makes it readable once what it
/// waits for has happened, so each of those transitions wakes this queue:
///
/// - a hardware flip of the display the front event waits for:
///   [`FlipLog::complete`] wakes every file whose front event waits for a
///   ticket the flip completed, as amdgpu_dm's pageflip interrupt sends the
///   event (`dm_pflip_high_irq` → `drm_crtc_send_vblank_event`);
/// - a simulated vblank, or the vblank count a WAIT_VBLANK / QUEUE_SEQUENCE
///   event waits for: an hrtimer at that instant. That is how vkms drives its
///   vblanks (`vkms_vblank_simulate` → `drm_crtc_handle_vblank` →
///   `send_vblank_event`); NARF's vblank clocks are extrapolated from the
///   timing generator rather than raised by a vblank interrupt;
/// - an event queued already readable: woken as it is queued.
///
/// Only the front event is watched: `read` delivers events in queue order.
#[repr(C)]
pub(crate) struct DrmEventWait {
    /// First field: [`event_timer_fired`] recovers the owner from it.
    timer: narf_time::hrtimer::HrTimer,
    wait: narf_lib::readiness::WaitQueue,
    /// Per display, the flip ticket the front event waits for ([`NO_TICKET`]
    /// when none). Written under the event queue's lock; read by
    /// [`FlipLog::complete`] under that display's log lock.
    flip: [AtomicU64; FLIP_DISPLAYS],
}

impl core::fmt::Debug for DrmEventWait {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DrmEventWait")
            .field("waiters", &self.wait.waiter_count())
            .field("timer", &self.timer)
            .finish()
    }
}

/// The hrtimer of a [`DrmEventWait`] expired: the front event's simulated
/// vblank (or predicted vblank count) is due. Runs in hard-IRQ context and
/// only wakes the queue; the woken poller evaluates the event again.
fn event_timer_fired(timer: &narf_time::hrtimer::HrTimer) -> narf_time::hrtimer::HrtimerRestart {
    // SAFETY: only `DrmEventWait` uses this callback, and `timer` is the first
    // field of that `repr(C)` struct, which `Drop` keeps alive until the
    // timer is cancelled and its callback has returned.
    let wait = unsafe { &*(timer as *const narf_time::hrtimer::HrTimer).cast::<DrmEventWait>() };
    wait.wake();
    narf_time::hrtimer::HrtimerRestart::NoRestart
}

impl DrmEventWait {
    /// An idle `event_wait`. Flip completions reach it once it is
    /// [registered](DrmEventWait::register).
    pub(crate) fn new() -> narf_lib::tcb_arena::TcbArc<Self> {
        use narf_time::hrtimer::{ClockId, HrTimer, HrtimerMode};
        narf_lib::tcb_arena::TcbArc::new(Self {
            timer: HrTimer::new(event_timer_fired, ClockId::Monotonic, HrtimerMode::ABS_HARD),
            wait: narf_lib::readiness::WaitQueue::new(),
            flip: [const { AtomicU64::new(NO_TICKET) }; FLIP_DISPLAYS],
        })
    }

    /// Let the flip logs wake this queue until the registration drops (at the
    /// file's release, in task context).
    pub(crate) fn register(this: &narf_lib::tcb_arena::TcbArc<Self>) -> DrmEventWaitRegistration {
        crate::tcb_map::lock_with_room(&EVENT_WAITS, 1)
            .expect("list of event waits")
            .push(this.clone());
        DrmEventWaitRegistration(this.clone())
    }

    /// The wait queue `poll`, `epoll` and a blocking `read` wait on.
    pub(crate) fn queue(&self) -> &narf_lib::readiness::WaitQueue {
        &self.wait
    }

    /// `wake_up_interruptible_poll(&file->event_wait, EPOLLIN | EPOLLRDNORM)`.
    fn wake(&self) {
        self.wait.wake(EVENT_READY);
    }

    /// Watch `(display, ticket)` for the front event, or no flip at all.
    fn watch_flip(&self, front: Option<(u8, u64)>) {
        let front = front.map(|(display, ticket)| (flip_slot(display), ticket));
        for (slot, watched) in self.flip.iter().enumerate() {
            let ticket = match front {
                Some((display, ticket)) if display == slot => ticket,
                _ => NO_TICKET,
            };
            watched.store(ticket, Ordering::SeqCst);
        }
    }

    /// Wake at CLOCK_MONOTONIC `at` (at once if it has passed).
    fn wake_at(&self, at: u64) {
        use narf_time::hrtimer::{hrtimer_start_range_ns, HrtimerMode};
        // SAFETY: the wait is arena-allocated, never moves, and `Drop` cancels
        // the timer and waits out its callback before the memory is freed.
        unsafe { hrtimer_start_range_ns(&self.timer, at, 0, HrtimerMode::ABS) };
    }

    /// Stop the timer of an event that went away. A callback already running
    /// wakes the queue once more, which a poller takes as a spurious wake.
    fn cancel_timer(&self) {
        let _ = narf_time::hrtimer::hrtimer_try_to_cancel(&self.timer);
    }
}

impl Drop for DrmEventWait {
    fn drop(&mut self) {
        narf_time::hrtimer::hrtimer_cancel(&self.timer);
    }
}

/// A [`DrmEventWait`] on [`EVENT_WAITS`]; dropping it takes it off.
#[derive(Debug)]
pub(crate) struct DrmEventWaitRegistration(narf_lib::tcb_arena::TcbArc<DrmEventWait>);

impl Drop for DrmEventWaitRegistration {
    fn drop(&mut self) {
        let removed = {
            let mut waits = EVENT_WAITS.lock();
            waits
                .iter()
                .position(|w| narf_lib::tcb_arena::TcbArc::ptr_eq(w, &self.0))
                .map(|index| waits.swap_remove(index))
        };
        // Released outside the IRQ-safe list lock.
        drop(removed);
    }
}

/// Every open DRM file's `event_wait`, for the flip logs to wake. Linux
/// reaches the file through the pending event (`e->file_priv`); a NARF flip
/// log knows only its tickets, so it asks each file which ticket its front
/// event waits for. Entries are added and removed in task context only, so a
/// completion never drops one.
static EVENT_WAITS: narf_lib::sync::IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbArc<DrmEventWait>>,
> = narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Wake every file whose front event waits for a flip of `display` with a
/// ticket up to `upto`. [`FlipLog::complete`] calls it under that display's
/// log lock, as Linux sends flip events under `dev->event_lock`: a file that
/// starts watching a ticket afterwards finds it completed when it looks again
/// under the same lock ([`DrmEventQueue::arm_front`]).
fn wake_flip_waiters(display: u8, upto: u64) {
    let slot = flip_slot(display);
    for wait in EVENT_WAITS.lock().iter() {
        if wait.flip[slot].load(Ordering::SeqCst) <= upto {
            wait.wake();
        }
    }
}

/// Flip-complete events owned by one open DRM primary-node file.
///
/// Linux keeps `pending_event_list` and `event_list` on `struct drm_file`, not
/// on `struct drm_device`. Keeping the queue per open is load-bearing: the
/// event's `user_data` is an opaque pointer in the submitting process, so a
/// later compositor must never consume an event left by the greeter.
///
/// Every change of the front event re-arms the owning file's
/// [`DrmEventWait`] for it ([`DrmEventQueue::arm_front`]), so whatever queues
/// or consumes an event also arranges the wake that makes the next one
/// readable.
#[derive(Debug)]
pub(crate) struct DrmEventQueue {
    events: narf_lib::tcb_arena::TcbDeque<QueuedEvent>,
    event_space: usize,
    /// The owning file's `event_wait`; `None` for a queue no file polls.
    wait: Option<narf_lib::tcb_arena::TcbArc<DrmEventWait>>,
    #[cfg(feature = "intel")]
    closed: bool,
}

/// One queued `drm_event`, deliverable at `deliver_at_ns` or when what it
/// waits for has happened.
#[derive(Debug)]
struct QueuedEvent {
    deliver_at_ns: u64,
    wait: Wait,
    bytes: [u8; 32],
}

/// What a queued event waits for besides its delivery time.
#[derive(Debug)]
enum Wait {
    /// Only `deliver_at_ns` (a simulated vblank).
    Time,
    /// A hardware flip of a display: (display, ticket).
    Flip(u8, u64),
    /// A hardware vblank count on a CRTC (WAIT_VBLANK with an event, or
    /// CRTC_QUEUE_SEQUENCE when `sequence` is set).
    Vblank {
        source: VblankSource,
        crtc_id: u32,
        target: u64,
        sequence: bool,
    },
}

/// One CRTC's hardware vblank clock: `count` vblanks have begun, the last
/// at `start_ns`; it ends at `ns`, when the next frame's first pixel goes
/// out (DRM's vblank timestamp). CLOCK_MONOTONIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VblankTime {
    pub count: u64,
    pub start_ns: u64,
    pub ns: u64,
    pub period_ns: u64,
}

/// A driver's hardware vblank clock for a CRTC id; `None` while that CRTC
/// has no running timing. Cards without one have no vblank support, as
/// Linux drivers that never call drm_vblank_init.
pub type VblankSource = fn(u32) -> Option<VblankTime>;

/// `drm_vblank_passed`: whether vblank `seq` is at or past `target`.
pub fn vblank_passed(seq: u64, target: u64) -> bool {
    seq.wrapping_sub(target) <= 1 << 23
}

/// Look again this soon while a vblank count predicted reached is not: the
/// clock was read again in between, or a variable-refresh clock that is not
/// extrapolated. The vblank clocks raise no interrupt to wait for instead.
const VBLANK_RECHECK_NS: u64 = 250_000;

impl QueuedEvent {
    /// The event as `read` returns it at `now`, or `None` while it is not
    /// yet due. A hardware flip's event carries that flip's time and count.
    fn due(&self, now: u64) -> Option<[u8; 32]> {
        let mut bytes = self.bytes;
        match self.wait {
            Wait::Time => return (self.deliver_at_ns <= now).then_some(bytes),
            Wait::Flip(display, ticket) => {
                let stamp = flips(display).lock().stamp(ticket)?;
                patch_vblank_event(&mut bytes, stamp.ns, stamp.sequence);
            }
            Wait::Vblank {
                source,
                crtc_id,
                target,
                sequence,
            } => {
                // A CRTC turned off sends its pending events at once in the
                // vblank they asked for (drm_crtc_vblank_off).
                let t = match source(crtc_id) {
                    Some(t) if vblank_passed(t.count, target) => t,
                    Some(_) => return None,
                    None => VblankTime {
                        count: target,
                        start_ns: now,
                        ns: now,
                        period_ns: 0,
                    },
                };
                if sequence {
                    bytes[16..24].copy_from_slice(&t.ns.to_le_bytes());
                    bytes[24..32].copy_from_slice(&t.count.to_le_bytes());
                } else {
                    patch_vblank_event(&mut bytes, t.ns, t.count as u32);
                }
            }
        }
        Some(bytes)
    }

    /// When a timer must wake a poller for this event: its simulated vblank,
    /// or when the vblank count it waits for is predicted to begin. `None`
    /// for a hardware flip, whose completion wakes the poller itself.
    fn deadline(&self, now: u64) -> Option<u64> {
        Some(match self.wait {
            Wait::Time => self.deliver_at_ns,
            Wait::Flip(..) => return None,
            Wait::Vblank {
                source,
                crtc_id,
                target,
                ..
            } => match source(crtc_id) {
                Some(t) if !vblank_passed(t.count, target) => {
                    // When vblank `target` begins, predicted from the last.
                    let ahead = target.wrapping_sub(t.count).min(1 << 23);
                    let at = t.start_ns.saturating_add(ahead.saturating_mul(t.period_ns));
                    at.max(now.saturating_add(VBLANK_RECHECK_NS))
                }
                _ => now,
            },
        })
    }
}

/// `drm_event_vblank`'s time and sequence.
fn patch_vblank_event(bytes: &mut [u8; 32], ns: u64, sequence: u32) {
    bytes[16..20].copy_from_slice(&((ns / 1_000_000_000) as u32).to_le_bytes());
    bytes[20..24].copy_from_slice(&(((ns % 1_000_000_000) / 1_000) as u32).to_le_bytes());
    bytes[24..28].copy_from_slice(&sequence.to_le_bytes());
}

impl DrmEventQueue {
    const EVENT_SPACE_BYTES: usize = 4096;
    pub(crate) const FLIP_EVENT_BYTES: usize = 32;

    /// A queue no file polls.
    pub(crate) fn new() -> Self {
        Self {
            events: narf_lib::tcb_arena::TcbDeque::new(),
            event_space: Self::EVENT_SPACE_BYTES,
            wait: None,
            #[cfg(feature = "intel")]
            closed: false,
        }
    }

    /// A file's queue, whose events wake `wait` as they become readable.
    pub(crate) fn with_wait(wait: narf_lib::tcb_arena::TcbArc<DrmEventWait>) -> Self {
        Self {
            wait: Some(wait),
            ..Self::new()
        }
    }

    #[cfg(feature = "intel")]
    pub(crate) fn close(&mut self) {
        self.closed = true;
    }

    #[cfg(feature = "intel")]
    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }

    fn push(&mut self, event: QueuedEvent) -> Result<(), DrmEventQueueFull> {
        if event.bytes.len() > self.event_space {
            return Err(DrmEventQueueFull);
        }
        self.event_space -= event.bytes.len();
        self.push_charged(event);
        Ok(())
    }

    /// Queue an event whose space is already charged, and arrange the wake
    /// that makes it readable if it is the new front.
    fn push_charged(&mut self, event: QueuedEvent) {
        self.events.push_back(event);
        if self.events.len() == 1 {
            self.arm_front(narf_time::wall::monotonic_ns());
        }
    }

    /// Point the file's `event_wait` at the front event: wake it now if the
    /// event is readable, else arrange the wake that makes it so — the flip
    /// log of its hardware flip, or a timer at its (predicted) vblank.
    ///
    /// Runs under the queue lock on every change of the front event and on
    /// every poll that finds it not yet readable (a vblank count predicted
    /// from a clock read since may have moved). The flip watch is published
    /// before the log is looked at again under its own lock, so a completion
    /// either sees the watch or is seen here.
    fn arm_front(&self, now: u64) {
        let Some(wait) = self.wait.as_deref() else {
            return;
        };
        let Some(front) = self.events.front() else {
            wait.watch_flip(None);
            wait.cancel_timer();
            return;
        };
        if front.due(now).is_some() {
            wait.watch_flip(None);
            wait.cancel_timer();
            wait.wake();
            return;
        }
        match front.wait {
            Wait::Flip(display, ticket) => {
                wait.watch_flip(Some((display, ticket)));
                if flips(display).lock().stamp(ticket).is_some() {
                    wait.wake();
                }
                // Not a readiness source: a flip that never completes is
                // reported (`note_flip_stalls`) when this wakes the poller.
                wait.wake_at(now.saturating_add(FLIP_STALL_NS));
            }
            Wait::Time | Wait::Vblank { .. } => {
                wait.watch_flip(None);
                if let Some(at) = front.deadline(now) {
                    wait.wake_at(at);
                }
            }
        }
    }

    /// `drm_poll`'s mask at `now`, and whether the front event waits for a
    /// hardware flip still to come (the caller reports an overdue one, with
    /// [`note_flip_stalls`], outside this lock). A vblank-count event not yet
    /// readable has its timer re-armed from the clock as read now.
    pub(crate) fn poll(&self, now: u64) -> (u32, bool) {
        let Some(front) = self.events.front() else {
            return (0, false);
        };
        if front.due(now).is_some() {
            return (EVENT_READY, false);
        }
        match front.wait {
            Wait::Flip(..) => return (0, true),
            Wait::Vblank { .. } => self.arm_front(now),
            Wait::Time => {}
        }
        (0, false)
    }

    /// Ensure an accepted commit cannot fail growing the completion
    /// queue. Include reservations still owned by async display workers.
    pub(crate) fn prepare_flip_events(&mut self, count: usize) -> Result<(), DrmEventQueueFull> {
        self.ensure_flip_event_space(count)?;
        let charged = (Self::EVENT_SPACE_BYTES - self.event_space) / Self::FLIP_EVENT_BYTES;
        self.events
            .try_reserve(charged.saturating_sub(self.events.len()) + count)
            .map_err(|_| DrmEventQueueFull)
    }

    pub(crate) fn ensure_flip_event_space(
        &self,
        event_count: usize,
    ) -> Result<(), DrmEventQueueFull> {
        let needed = event_count
            .checked_mul(Self::FLIP_EVENT_BYTES)
            .ok_or(DrmEventQueueFull)?;
        if needed > self.event_space {
            Err(DrmEventQueueFull)
        } else {
            Ok(())
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn back_delivery_ns(&self) -> Option<u64> {
        self.events.back().map(|e| e.deliver_at_ns)
    }

    /// When the front event's timer wakes its pollers: its simulated vblank
    /// or predicted vblank count. `None` with nothing queued, or for a
    /// hardware flip, which wakes them as it completes.
    #[cfg(any(test, feature = "kernel-test", target_arch = "x86_64"))]
    pub(crate) fn next_event_deadline_ns(&self, now: u64) -> Option<u64> {
        self.events.front().and_then(|e| e.deadline(now))
    }

    /// Whether the front event is due: its simulated vblank has arrived, or
    /// its hardware flip has completed. (Files poll with [`Self::poll`].)
    #[cfg(any(test, feature = "kernel-test", target_arch = "x86_64"))]
    pub(crate) fn has_deliverable_event(&self, now: u64) -> bool {
        self.events.front().is_some_and(|e| e.due(now).is_some())
    }

    /// Pop the front event iff it is due.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn pop_deliverable_event(&mut self, now: u64) -> Option<[u8; 32]> {
        let bytes = self.events.front()?.due(now)?;
        self.events.pop_front();
        self.event_space += bytes.len();
        self.arm_front(now);
        Some(bytes)
    }

    /// Copy one complete deliverable event into `buf`.
    ///
    /// Linux `drm_read` never truncates an event. If the buffer is too small it
    /// returns zero and puts the event back at the head of this `drm_file`'s
    /// queue. `None` means no event is currently deliverable.
    pub(crate) fn read_deliverable_event(&mut self, now: u64, buf: &mut [u8]) -> Option<usize> {
        let bytes = self.events.front()?.due(now)?;
        if bytes.len() > buf.len() {
            return Some(0);
        }
        self.events.pop_front();
        self.event_space += bytes.len();
        self.arm_front(now);
        buf[..bytes.len()].copy_from_slice(&bytes);
        Some(bytes.len())
    }
}

impl Default for DrmEventQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Linux reports `ENOMEM` when one `drm_file` exhausts its 4 KiB event space.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct DrmEventQueueFull;

/// Event space reserved before an async Intel display transaction starts.
/// Waiting or cancellation neither exposes a success event nor lets another
/// ioctl consume the space this transaction needs after its hardware latch.
#[cfg(feature = "intel")]
#[derive(Debug)]
pub(crate) struct FlipEventReservation {
    queue: Arc<narf_lib::sync::IrqSafeSpinLock<DrmEventQueue>>,
    pending: bool,
}

#[cfg(feature = "intel")]
impl FlipEventReservation {
    pub(crate) fn reserve(
        queue: &Arc<narf_lib::sync::IrqSafeSpinLock<DrmEventQueue>>,
    ) -> Result<Self, DrmEventQueueFull> {
        {
            let mut events = queue.lock();
            if events.closed {
                return Err(DrmEventQueueFull);
            }
            events.prepare_flip_events(1)?;
            events.event_space -= DrmEventQueue::FLIP_EVENT_BYTES;
        }
        Ok(Self {
            queue: queue.clone(),
            pending: true,
        })
    }

    /// Publish only the actual completed latch, without simulated render
    /// slack or an additional event-space allocation.
    pub(crate) fn complete(mut self, user_data: u64, crtc_id: u32, stamp: FlipStamp) {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&2u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&32u32.to_le_bytes());
        bytes[8..16].copy_from_slice(&user_data.to_le_bytes());
        bytes[28..32].copy_from_slice(&crtc_id.to_le_bytes());
        patch_vblank_event(&mut bytes, stamp.ns, stamp.sequence);
        let mut queue = self.queue.lock();
        if queue.closed {
            queue.event_space += DrmEventQueue::FLIP_EVENT_BYTES;
            self.pending = false;
            return;
        }
        queue.push_charged(QueuedEvent {
            deliver_at_ns: stamp.ns,
            wait: Wait::Time,
            bytes,
        });
        self.pending = false;
    }
}

#[cfg(feature = "intel")]
impl Drop for FlipEventReservation {
    fn drop(&mut self) {
        if self.pending {
            self.queue.lock().event_space += DrmEventQueue::FLIP_EVENT_BYTES;
        }
    }
}

/// When and in which vblank a hardware flip completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlipStamp {
    /// CLOCK_MONOTONIC ns at which the new buffer was seen latched.
    pub ns: u64,
    /// The CRTC's vblank count then.
    pub sequence: u32,
}

const FLIP_HISTORY: usize = 16;

/// Flip-complete events of a display that flips in hardware wait for the
/// flip itself, as Linux sends them from the pageflip interrupt, rather than
/// for a simulated vblank. The presenter takes a ticket per submitted frame
/// and completes tickets in order as flips latch. A frame replaced before it
/// was shown completes with the flip that replaced it, as its buffer is then
/// free again too.
#[derive(Debug)]
pub struct FlipLog {
    /// The display whose files' `event_wait`s a completion wakes; `None` for
    /// a log no file's events wait on.
    display: Option<u8>,
    reserved: u64,
    completed: u64,
    /// Recent completions as (highest ticket covered, stamp), oldest first.
    recent: [(u64, FlipStamp); FLIP_HISTORY],
    len: usize,
    /// CLOCK_MONOTONIC ns at which the oldest ticket not yet completed
    /// became the oldest: when it was reserved with nothing pending, or
    /// when the tickets before it completed.
    pending_since_ns: u64,
    /// The ticket [`FlipLog::stalled`] last reported (0: none pending
    /// report), so each stall is reported once.
    stall_reported: u64,
    /// A reported ticket that completed since: (ticket, ns it waited).
    stall_recovered: Option<(u64, u64)>,
}

impl Default for FlipLog {
    fn default() -> Self {
        Self::new()
    }
}

impl FlipLog {
    /// A log no file's events wait on.
    pub const fn new() -> Self {
        Self {
            display: None,
            reserved: 0,
            completed: 0,
            recent: [(0, FlipStamp { ns: 0, sequence: 0 }); FLIP_HISTORY],
            len: 0,
            pending_since_ns: 0,
            stall_reported: 0,
            stall_recovered: None,
        }
    }

    /// The log of display `display`, whose completions wake the DRM files
    /// waiting on them.
    const fn for_display(display: u8) -> Self {
        let mut log = Self::new();
        log.display = Some(display);
        log
    }

    /// The ticket of the next submitted frame.
    pub fn reserve(&mut self) -> u64 {
        self.reserve_at(narf_time::wall::monotonic_ns())
    }

    /// [`FlipLog::reserve`] at CLOCK_MONOTONIC `now`.
    pub fn reserve_at(&mut self, now: u64) -> u64 {
        if self.reserved == self.completed {
            self.pending_since_ns = now;
        }
        self.reserved += 1;
        self.reserved
    }

    /// The oldest ticket still waiting for its flip and how long it has
    /// waited, once that is `after_ns` or more. Each ticket is reported
    /// once; [`FlipLog::take_recovered`] says when it completed after all.
    pub fn stalled(&mut self, now: u64, after_ns: u64) -> Option<(u64, u64)> {
        let oldest = self.completed + 1;
        if self.reserved < oldest || self.stall_reported == oldest {
            return None;
        }
        let waited = now.saturating_sub(self.pending_since_ns);
        if waited < after_ns {
            return None;
        }
        self.stall_reported = oldest;
        Some((oldest, waited))
    }

    /// A ticket [`FlipLog::stalled`] reported that has completed since,
    /// and how long it waited in all.
    pub fn take_recovered(&mut self) -> Option<(u64, u64)> {
        self.stall_recovered.take()
    }

    /// Every ticket up to `upto` completed at `stamp`.
    pub fn complete(&mut self, upto: u64, stamp: FlipStamp) {
        let upto = upto.min(self.reserved);
        if upto <= self.completed {
            return;
        }
        self.completed = upto;
        if self.stall_reported != 0 && upto >= self.stall_reported {
            self.stall_recovered = Some((
                self.stall_reported,
                stamp.ns.saturating_sub(self.pending_since_ns),
            ));
            self.stall_reported = 0;
        }
        // A ticket still pending is the oldest from now.
        self.pending_since_ns = stamp.ns;
        if self.len == FLIP_HISTORY {
            self.recent.copy_within(1.., 0);
            self.len -= 1;
        }
        self.recent[self.len] = (upto, stamp);
        self.len += 1;
        // drm_crtc_send_vblank_event: the flip-complete events of every
        // ticket up to `upto` are readable now.
        if let Some(display) = self.display {
            wake_flip_waiters(display, upto);
        }
    }

    /// Complete every reserved ticket at `ns` in the last known vblank: no
    /// flip is coming for them (presentation stopped or failed).
    pub fn complete_all(&mut self, ns: u64) {
        let sequence = self.last().map_or(0, |s| s.sequence);
        self.complete(self.reserved, FlipStamp { ns, sequence });
    }

    /// The completion of `ticket`, once it has completed. A ticket older than
    /// the retained history reports the oldest retained flip.
    pub fn stamp(&self, ticket: u64) -> Option<FlipStamp> {
        if ticket > self.completed {
            return None;
        }
        let recent = &self.recent[..self.len];
        recent
            .iter()
            .find(|(upto, _)| *upto >= ticket)
            .or(recent.first())
            .map(|(_, stamp)| *stamp)
    }

    pub fn last(&self) -> Option<FlipStamp> {
        self.len.checked_sub(1).map(|i| self.recent[i].1)
    }
}

/// Displays with a flip log.
const FLIP_DISPLAYS: usize = 4;

/// Hardware flips of the native displays, one log per display (pipe).
pub static FLIPS: [narf_lib::sync::IrqSafeSpinLock<FlipLog>; FLIP_DISPLAYS] = [
    narf_lib::sync::IrqSafeSpinLock::new(FlipLog::for_display(0)),
    narf_lib::sync::IrqSafeSpinLock::new(FlipLog::for_display(1)),
    narf_lib::sync::IrqSafeSpinLock::new(FlipLog::for_display(2)),
    narf_lib::sync::IrqSafeSpinLock::new(FlipLog::for_display(3)),
];

/// The index of display `display`'s flip log (the last one for an
/// out-of-range index).
fn flip_slot(display: u8) -> usize {
    usize::from(display).min(FLIP_DISPLAYS - 1)
}

/// Display `display`'s flip log (the last one for an out-of-range index).
pub fn flips(display: u8) -> &'static narf_lib::sync::IrqSafeSpinLock<FlipLog> {
    &FLIPS[flip_slot(display)]
}

/// How long after its commit a flip-complete event is overdue. A flip
/// latches within a frame or two; drm_atomic_helper_wait_for_flip_done
/// waits 10 s before its "flip_done timed out", a compositor about one
/// before it gives the frame up (KWin's "Pageflip timed out").
pub const FLIP_STALL_NS: u64 = 1_000_000_000;

/// The display driver's account of a stalled flip (its presenter's state),
/// logged after the stall line.
static FLIP_STALL_REPORTER: narf_lib::sync::IrqSafeSpinLock<Option<fn(u8)>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Have `report(display)` log the display driver's state when a flip of
/// one of its displays stalls. Returns the reporter it replaces.
pub fn set_flip_stall_reporter(report: Option<fn(u8)>) -> Option<fn(u8)> {
    core::mem::replace(&mut *FLIP_STALL_REPORTER.lock(), report)
}

/// Log a hardware flip whose completion is overdue, once per stalled
/// ticket, and its completion if it comes after all: Linux's "flip_done
/// timed out". Called where a poller waits on a flip event at `now`
/// (CLOCK_MONOTONIC), which is where a lost flip strands a compositor;
/// with nothing overdue it is one uncontended lock per display.
pub(crate) fn note_flip_stalls(now: u64) {
    use core::fmt::Write;
    for (display, log) in FLIPS.iter().enumerate() {
        let (stalled, recovered, reserved, completed) = {
            let mut log = log.lock();
            (
                log.stalled(now, FLIP_STALL_NS),
                log.take_recovered(),
                log.reserved,
                log.completed,
            )
        };
        if let Some((ticket, waited)) = recovered {
            let _ = writeln!(
                narf_console::Writer,
                "  drm: display {display} flip ticket {ticket} completed after all, {} ms after its commit",
                waited / 1_000_000
            );
        }
        if let Some((ticket, waited)) = stalled {
            let _ = writeln!(
                narf_console::Writer,
                "  drm: display {display} flip_done timed out: ticket {ticket} has no flip {} ms after its commit ({reserved} submitted, {completed} completed)",
                waited / 1_000_000
            );
            let reporter = *FLIP_STALL_REPORTER.lock();
            if let Some(report) = reporter {
                report(display as u8);
            }
        }
    }
}

/// Complete hardware flip tickets up to `ticket` on `display` immediately,
/// stamping them with the current monotonic timestamp.
pub fn complete_flip_ticket(display: u8, ticket: Option<u64>) {
    let Some(ticket) = ticket else {
        return;
    };
    let mut log = flips(display).lock();
    let sequence = log.last().map_or(0, |s| s.sequence);
    let ns = narf_time::wall::monotonic_ns();
    log.complete(ticket, FlipStamp { ns, sequence });
}

/// The full timing a CRTC was committed with, and the MODE_ID blob that
/// names it (Linux's `drm_crtc_state::mode` / `mode_blob`). `crate::Mode`
/// keeps only size and refresh, which cannot tell two timings of one
/// resolution apart (CTA 4K60 594 MHz vs a reduced-blanking 533.25 MHz).
#[derive(Clone, Copy, Debug)]
pub struct CommittedMode {
    pub crtc: u32,
    pub timing: crate::drm::ioctl::DrmModeModeInfo,
    /// The blob MODE_ID reads back; a kernel blob when the mode came from a
    /// legacy SETCRTC or the hardware rather than an atomic MODE_ID.
    pub blob: Option<u32>,
}

/// `drm_mode_equal`: the timings, hskew/vscan and the mode flags match
/// (type, name and the derived refresh are not compared).
pub fn mode_equal(
    a: &crate::drm::ioctl::DrmModeModeInfo,
    b: &crate::drm::ioctl::DrmModeModeInfo,
) -> bool {
    (
        a.clock,
        [a.hdisplay, a.hsync_start, a.hsync_end, a.htotal, a.hskew],
        [a.vdisplay, a.vsync_start, a.vsync_end, a.vtotal, a.vscan],
        a.flags,
    ) == (
        b.clock,
        [b.hdisplay, b.hsync_start, b.hsync_end, b.htotal, b.hskew],
        [b.vdisplay, b.vsync_start, b.vsync_end, b.vtotal, b.vscan],
        b.flags,
    )
}

/// A single GPU presented to userspace as `/dev/dri/card0` (or cardN).
///
/// Linux analogue: `struct drm_device` + `drm_mode_config`.
#[derive(Debug)]
pub struct Card {
    /// Human-readable driver name (e.g. `"narf-i915"` or `"narf-amdgpu"`).
    pub driver_name: &'static str,
    /// Driver version triple.
    pub version: (u32, u32, u32),
    /// Description string for DRM_IOCTL_VERSION.
    pub driver_desc: &'static str,
    /// The firmware handoff a fixed-mode card may target through the CPU
    /// copy path. A later, unrelated scanout never inherits this card's master.
    pub(crate) firmware_scanout: Option<narf_graphics_driver::generic::GenericFb>,
    /// Connectors — one entry per physical output port.
    pub connectors: narf_lib::tcb_arena::TcbVec<Connector>,
    /// Encoders.
    pub encoders: narf_lib::tcb_arena::TcbVec<Encoder>,
    /// CRTCs.
    pub crtcs: narf_lib::tcb_arena::TcbVec<Crtc>,
    /// Registered framebuffers (created by ADDFB2, removed by RMFB).
    pub framebuffers: ObjectTable<Framebuffer>,
    /// The framebuffers of [`CLOSED_FB_OWNER`], which
    /// [`Card::collect_closed_fbs`] looks at.
    closed_fbs: narf_lib::tcb_arena::TcbVec<u32>,
    /// Excludes synchronous KMS writes while an Intel async transaction has
    /// dropped the mode-state lock to wait for the real display latch.
    #[cfg(feature = "intel")]
    intel_transaction: bool,
    #[cfg(feature = "intel")]
    intel_deferred_owners: narf_lib::tcb_map::TcbChunks<u64>,
    /// Registered Intel native display owner; independent of color capability
    /// and of native_atomic, which other DRM vendors also use.
    #[cfg(feature = "intel")]
    pub(crate) intel_display: bool,
    /// Installed fixed-mode Intel color owner (native CTM, gamma1024/legacy256).
    #[cfg(feature = "intel")]
    pub(crate) intel_ctm: bool,
    /// Qualified Gen12 fixed CTM only; LUT capability remains separate.
    #[cfg(feature = "intel")]
    pub(crate) intel_ctm_only: bool,
    /// Source-qualified fixed hardware cursor, independent of LUT stages.
    #[cfg(feature = "intel")]
    pub(crate) intel_hw_cursor: bool,
    /// Exact Gen12 native color profile; independent of cursor and joint DSB.
    #[cfg(feature = "intel")]
    pub(crate) intel_gen12_lut: Option<crate::intel_gpu_color::Profile>,
    /// Qualified fixed linear Gen12 same-window primary/color DSB transaction.
    #[cfg(feature = "intel")]
    pub(crate) intel_gen12_joint: bool,
    /// Source-qualified bounded Gen12 panning; family also fixes SURF alignment.
    #[cfg(feature = "intel")]
    pub(crate) intel_gen12_views: Option<crate::intel_gpu_gt::Gen12Platform>,
    /// Fixed display14 primary with owned no-DPT + linear-equivalent X WMs.
    #[cfg(feature = "intel")]
    pub(crate) intel_x_tiled: bool,
    /// Fixed display14 Tile4 with retained primary WM/resource ownership.
    #[cfg(feature = "intel")]
    pub(crate) intel_tile4: bool,
    /// `narf.intel.ccs=1`: the display version whose compressed Tile4
    /// modifiers ADDFB2 takes (`crate::intel_gpu_scanout::ccs`).
    #[cfg(feature = "intel")]
    pub(crate) intel_ccs: Option<u16>,
    /// Fixed MTL/Arrow opaque XR30 LINEAR native input; no output-depth claim.
    #[cfg(feature = "intel")]
    pub(crate) intel_xr30: bool,
    /// Discrete Arc display (`DG2` / `BMG`) admitting local VRAM scanout BOs.
    #[cfg(feature = "intel")]
    pub(crate) intel_vram_scanout: bool,
    /// PXP is up on this MTL/Arrow card (`narf.intel.pxp=1`) and its planes
    /// decrypt protected framebuffers (or show them black once their key is
    /// stale): protected objects may become framebuffers.
    #[cfg(feature = "intel")]
    pub(crate) intel_pxp_planes: bool,
    #[cfg(feature = "intel")]
    intel_blob_pins: narf_lib::tcb_arena::TcbVec<(u32, usize)>,
    /// A released master still owns hardware until serialized restoration.
    #[cfg(feature = "intel")]
    intel_restore_pending: bool,
    /// GEM object table for this card.
    pub gem: GemTable,
    /// Dumb-buffer physical backings. Kept alive here so the memory
    /// is freed when the GEM handle is destroyed (DESTROY_DUMB / GEM_CLOSE).
    pub dumb_backings: ObjectTable<DumbBacking>,
    /// The dumb buffers' part of each open's handle table
    /// (`drm_file::object_idr`): `(open, gem_handle)` while that open holds
    /// the handle. A buffer has one number on the card, which names it only
    /// in the opens listed here. Each entry owns one reference of its
    /// [`DumbBacking`]. Sorted.
    dumb_handles: narf_lib::tcb_map::TcbChunks<(u64, u32)>,
    /// VirGL resources imported from a render-node dma-buf for KMS scanout.
    pub(crate) virtgpu_imports: ObjectTable<VirtGpuImport>,
    /// KMS property blobs created through MODE_CREATEPROPBLOB.
    /// Per-CRTC committed timing and MODE_ID blob ([`CommittedMode`]).
    pub committed_modes: narf_lib::tcb_arena::TcbVec<CommittedMode>,
    /// The kernel console's framebuffer (drm_fb_helper's fbdev fb): the
    /// primary of every CRTC the console lights while no client is master.
    /// No file owns it; RMFB/CLOSEFB refuse it.
    pub console_fb: Option<u32>,
    /// The rectangles an atomic commit last gave each synthesized primary
    /// plane (one the card keeps as its CRTC's `primary_fb` rather than as
    /// a native plane), by CRTC id: drm_plane_state's src_* and crtc_*,
    /// which a later commit that does not name the plane carries forward
    /// unchanged. No entry: the legacy full-screen primary at the CRTC's
    /// x/y (drm_atomic_helper_set_config). Read through
    /// [`Card::primary_placement`].
    pub(crate) primary_placements: narf_lib::tcb_arena::TcbVec<(u32, Placement)>,
    pub(crate) property_blobs: ObjectTable<PropertyBlob>,
    /// The blobs that their creator let go of and something still names, which
    /// [`Card::collect_blobs`] looks at.
    released_blobs: narf_lib::tcb_arena::TcbVec<u32>,
    /// Monotonic vblank sequence reported in flip-complete events.
    pub vblank_seq: u32,
    /// Monotonic-ns time of the next simulated vblank at/after which a queued
    /// flip event may be delivered. Advances one refresh interval per flip so
    /// back-to-back PAGE_FLIPs land on successive vblanks — the Linux/VKMS
    /// hrtimer-per-frame pacing, derived from the CRTC mode's refresh rate.
    pub next_vblank_ns: u64,
    /// The open-file that currently holds DRM master, if any. `None` means the
    /// device master is free — the next `SET_MASTER` (or first primary open, via
    /// [`Card::master_open`]) claims it. Each `/dev/dri/cardN` open is tagged
    /// with a unique `open_id` (see `drm_devfs_bridge::DriCardFile`); a primary
    /// fd is master iff its id equals this.
    ///
    /// Linux analogue: `struct drm_device::master` (guarded by `master_mutex`).
    /// Modeset ioctls (SETCRTC/PAGE_FLIP/ADDFB2/ATOMIC) require the caller be the
    /// current master; a second client's `SET_MASTER` fails with `EBUSY` while
    /// this is held. Replaces the old "every primary fd is implicitly master"
    /// model, which let a greeter and a user-session compositor both drive the
    /// same scanout with no handoff.
    pub(crate) current_master: AtomicU64,
    /// Opens whose master has its unique name (the bus id) filled in by
    /// SET_VERSION 1.1+ (drm_set_busid). GET_UNIQUE answers an empty name
    /// until then, which libdrm's drmOpenByName depends on.
    pub(crate) unique_masters: narf_lib::tcb_map::TcbChunks<u64>,
    /// Dumb-buffer backings [`Card::release_file_framebuffers`] and
    /// [`Card::release_file_dumb_handles`] removed, for the caller to free
    /// once the card lock is dropped.
    released_backing: narf_lib::tcb_map::TcbChunks<(u64, u8)>,
    /// Issued DRM magic tokens: `(magic, open_id, authenticated)`. One magic
    /// per open, allocated on its first `GET_MAGIC` and kept for the life of
    /// the fd (a repeat `GET_MAGIC` returns the same value). `AUTH_MAGIC`
    /// consumes an entry by setting `authenticated`, so the same magic cannot
    /// authenticate twice. Linux analogue: `drm_master::magic_map` (an idr
    /// based at 1) plus `drm_file::magic`.
    magics: narf_lib::tcb_map::TcbChunks<(u32, u64, bool)>,
    /// Next magic to hand out. Starts at 1: magic 0 is never valid, matching
    /// `idr_init_base(&master->magic_map, 1)`.
    next_magic: u32,
    /// Opens that have held master since they opened (`drm_file::was_master`,
    /// set by drm_set_master): such a file counts as authenticated and keeps
    /// the pid it opened with (drm_file_update_pid). Pruned at close.
    was_master: narf_lib::tcb_map::TcbChunks<u64>,
    /// Real sink data for native-driver connectors (see [`NativeOutput`]).
    pub native: narf_lib::tcb_arena::TcbVec<NativeOutput>,
    /// The hardware vblank clock of a driver that scans out natively;
    /// without one the vblank ioctls are unsupported.
    pub vblank_source: Option<VblankSource>,
    /// The fourccs a natively scanned-out card's primary planes take. With
    /// them, ADDFB2 refuses any other format (Linux's
    /// `drm_any_plane_has_format`) and its planes are checked against what
    /// the hardware scans (see `NativePlane`). `None` keeps the CPU-copy
    /// cards' formats.
    pub plane_formats: Option<&'static [u32]>,
    /// A native display backend that implements DRIVER_ATOMIC through the
    /// bridge's native atomic path (the Navi48 card sets it on publish).
    pub native_atomic: bool,
    /// `drm_mode_config::async_page_flip`: the card takes
    /// DRM_MODE_PAGE_FLIP_ASYNC on PAGE_FLIP and ATOMIC (amdgpu_dm sets it
    /// in amdgpu_dm_mode_config_init; the Navi22 and Navi48 cards set it on
    /// publish). GET_CAP reports it as DRM_CAP_ASYNC_PAGE_FLIP and, with
    /// `native_atomic`, DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP.
    pub async_page_flip: bool,
    /// The CRTCs (by id) carrying the "VRR_ENABLED" property, with the value
    /// DRM last committed. Empty on cards that do not expose it.
    pub vrr_enabled: narf_lib::tcb_arena::TcbVec<(u32, bool)>,
    /// The CRTCs carrying color management properties. Empty on cards that
    /// do not expose them.
    pub crtc_color: narf_lib::tcb_arena::TcbVec<CrtcColor>,
    /// A native card's planes with amdgpu_dm's plane properties: every
    /// CRTC's primary, the overlay planes and every CRTC's cursor plane.
    /// Empty on cards without them.
    pub native_planes: narf_lib::tcb_arena::TcbVec<NativePlane>,
    /// The fourccs the native overlay planes take.
    pub overlay_formats: Option<&'static [u32]>,
    /// The native amdgpu card: its planes list the GFX12 modifiers
    /// (`amdgpu_dm_modifiers::PLANE_MODIFIERS`) and ADDFB2 runs amdgpu's
    /// framebuffer checks (amdgpu_display_user_framebuffer_create).
    pub gfx12_modifiers: bool,
    /// Each dumb BO's GEM_METADATA tiling flags and GFX12_DCC creation flag
    /// (amdgpu_bo_get_tiling_flags), by handle; a BO not listed has none.
    pub bo_tiling: ObjectTable<(u64, bool)>,
    /// Connectors carrying "Content Protection" (and "HDCP Content Type")
    /// (`drm_connector_attach_content_protection_property`). Empty unless
    /// a driver attached them.
    pub content_protection: narf_lib::tcb_arena::TcbVec<ContentProtection>,
    /// The core's own per-connector state: force, DPMS, last probe
    /// (`crate::drm::connector_state`).
    pub(crate) connector_core:
        narf_lib::tcb_arena::TcbVec<crate::drm::connector_state::ConnectorCore>,
}

/// A connector's "Content Protection" uAPI value
/// (`DRM_MODE_CONTENT_PROTECTION_*`: 0 Undesired, 1 Desired, 2 Enabled)
/// and its "HDCP Content Type" (0 Type0, 1 Type1) when that property is
/// attached too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentProtection {
    pub connector: u32,
    pub value: u8,
    pub content_type: Option<u8>,
}

/// drm_plane_state's blending and orientation as amdgpu_dm attaches them:
/// "alpha" (overlays; 0xffff opaque), "pixel blend mode"
/// (DRM_MODE_BLEND_*), "zpos" and "rotation" (one DRM_MODE_ROTATE_* bit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaneProps {
    pub alpha: u16,
    pub blend: u8,
    pub zpos: u8,
    pub rotation: u8,
    /// "COLOR_ENCODING" (DRM_COLOR_YCBCR_BT601/709/2020) and "COLOR_RANGE"
    /// (DRM_COLOR_YCBCR_LIMITED/FULL_RANGE): only YCbCr formats use them.
    pub color_encoding: u8,
    pub color_range: u8,
}
impl PlaneProps {
    /// DRM_MODE_BLEND_PREMULTI, DRM_MODE_BLEND_COVERAGE, DRM_MODE_BLEND_PIXEL_NONE.
    pub const PREMULTI: u8 = 0;
    pub const COVERAGE: u8 = 1;
    pub const PIXEL_NONE: u8 = 2;
    /// enum drm_color_encoding and enum drm_color_range.
    pub const BT601: u8 = 0;
    pub const BT709: u8 = 1;
    pub const BT2020: u8 = 2;
    pub const LIMITED: u8 = 0;
    pub const FULL: u8 = 1;
    /// A plane's defaults: opaque, pre-multiplied, unrotated, at `zpos`.
    pub const fn new(zpos: u8) -> Self {
        Self {
            alpha: 0xffff,
            blend: Self::PREMULTI,
            zpos,
            rotation: 1,
            // amdgpu_dm_plane_init's defaults: BT.709, limited range.
            color_encoding: Self::BT709,
            color_range: Self::LIMITED,
        }
    }
}

/// One plane of a native card: its id, the CRTC whose primary or cursor
/// it is (an overlay has neither and may go on any), its committed CRTC and
/// framebuffer (a primary's mirror its CRTC's `primary_fb`), source
/// rectangle (whole pixels: amdgpu_dm ignores the 16.16 fraction) and CRTC
/// rectangle, and its properties. A primary whose rectangles no atomic
/// commit or SETPLANE set (`placed` false) shows the whole mode, as legacy
/// SETCRTC sets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativePlane {
    pub id: u32,
    pub primary_of: Option<u32>,
    /// The CRTC whose DRM_PLANE_TYPE_CURSOR plane this is
    /// (amdgpu_dm_crtc_init); None for a primary or an overlay.
    pub cursor_of: Option<u32>,
    pub crtc_id: Option<u32>,
    pub fb_id: Option<u32>,
    pub src: (u32, u32, u32, u32),
    pub dst: (i32, i32, u32, u32),
    pub placed: bool,
    pub props: PlaneProps,
    /// A cursor plane's framebuffer is one the legacy CURSOR ioctl wrapped
    /// around a BO (drm_internal_framebuffer_create): it goes away when the
    /// plane lets go of it.
    pub internal_fb: bool,
    /// A cursor plane's CRTC's legacy cursor position (drm_crtc's
    /// cursor_x/cursor_y), which a CURSOR ioctl without MOVE keeps.
    pub legacy_position: (i32, i32),
}
impl Card {
    /// Whether the card has a native primary or overlay plane
    /// (`drm_native_planes`). A card with cursor planes alone keeps the
    /// synthesized primary path. True for Navi22 too, whose native
    /// overlays sit over synthesized primaries: ask
    /// `drm_ioctl_bridge::synthesized_primaries` whether the primaries are
    /// native.
    pub fn has_native_kms_planes(&self) -> bool {
        self.native_planes.iter().any(|p| !p.is_cursor())
    }
}
impl NativePlane {
    /// An overlay: neither a primary nor a cursor plane.
    pub fn is_overlay(&self) -> bool {
        self.primary_of.is_none() && self.cursor_of.is_none()
    }
    pub fn is_cursor(&self) -> bool {
        self.cursor_of.is_some()
    }
}

/// DRM's connector "color format" values (drm_connector_color_format).
/// AUTO preserves the HDMI helper policy: RGB, then declared 4:2:0.
/// A vendor-neutral property value: it lives in the DRM core, and the
/// AMD display code maps it onto its DC pixel encoding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum ColorFormat {
    #[default]
    Auto = 0,
    Rgb = 1,
    Ycbcr444 = 2,
    Ycbcr422 = 3,
    Ycbcr420 = 4,
}
impl ColorFormat {
    pub const fn from_linux(value: u64) -> Option<Self> {
        Some(match value {
            0 => Self::Auto,
            1 => Self::Rgb,
            2 => Self::Ycbcr444,
            3 => Self::Ycbcr422,
            4 => Self::Ycbcr420,
            _ => return None,
        })
    }
}

/// A connector whose modes and EDID come from a real sink, published by a
/// native display driver. GETCONNECTOR reports these timings and this EDID
/// instead of synthesizing them from `Connector::modes`.
#[derive(Clone, Debug)]
pub struct NativeOutput {
    /// The connector (id) this describes.
    pub connector: u32,
    /// The sink's whole EDID (base block and every extension block, as
    /// drm_edid_read reads it), reported verbatim; None when unplugged.
    pub edid: Option<narf_lib::tcb_arena::TcbVec<u8>>,
    /// Exact driver-admitted timings, authoritative for GETCONNECTOR.
    /// Several may share a size and rounded refresh represented by only
    /// one entry in the connector's simplified `modes` list.
    pub timings: narf_lib::tcb_arena::TcbVec<crate::drm::ioctl::DrmModeModeInfo>,
    /// The connector's "Broadcast RGB" value (0 Automatic, 1 Full,
    /// 2 Limited 16:235), when it has the property.
    pub broadcast_rgb: Option<u8>,
    /// The connector's immutable "vrr_capable" value, when it has the
    /// property (drm_connector_attach_vrr_capable_property).
    pub vrr_capable: Option<bool>,
    /// The connector's "Colorspace" value (a DRM_MODE_COLORIMETRY_*), when
    /// it has the property. amdgpu_dm's supported set gives HDMI and DP
    /// connectors the same list.
    pub colorspace: Option<u32>,
    /// The connector's "HDR_OUTPUT_METADATA" blob id (0 for none), when it
    /// has the property (drm_connector_attach_hdr_output_metadata_property).
    pub hdr_output_metadata: Option<u32>,
    /// The connector's "max bpc" (max_requested_bpc, 8..=16), when it has
    /// the property (drm_connector_attach_max_bpc_property).
    pub max_bpc: Option<u8>,
    /// Standard HDMI connector "color format" (AUTO=0, RGB=1, YUV444=2,
    /// YUV422=3, YUV420=4). None on transports without this native path.
    pub color_format: Option<ColorFormat>,
}

/// System-wide vblank "slack" offset in nanoseconds. A flip-complete event is
/// made deliverable this many ns BEFORE its true simulated vblank, so the
/// compositor wakes a little early and has time to render + resubmit the next
/// frame before the scanout — absorbing scheduler wake latency and per-frame
/// overhead. Default 0 (deliver exactly at the vblank). Tunable at runtime via
/// `/sys/class/drm/card<N>/vblank_offset_ns`.
///
/// It shifts only the delivery PHASE, never the frame RATE: `queue_flip_event`
/// advances `next_vblank_ns` from the true vblank, and derives the (earlier)
/// delivery time from it — so successive flips stay exactly one refresh
/// interval apart regardless of the offset. It compensates for SCHEDULER
/// overhead (a system property), hence one global knob mirrored onto every
/// card node rather than per-card state.
static VBLANK_OFFSET_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Current vblank slack offset (ns). See [`VBLANK_OFFSET_NS`].
pub fn vblank_offset_ns() -> u64 {
    VBLANK_OFFSET_NS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Set the vblank slack offset (ns). See [`VBLANK_OFFSET_NS`]. Called from the
/// `/sys/class/drm/card<N>/vblank_offset_ns` store path.
pub fn set_vblank_offset_ns(ns: u64) {
    VBLANK_OFFSET_NS.store(ns, core::sync::atomic::Ordering::Relaxed);
}

/// `SET_MASTER` denied because another open already holds DRM master.
/// The bridge maps this to `EBUSY`, matching `drm_setmaster_ioctl`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MasterBusy;

/// `DROP_MASTER` denied because the caller was not the current master.
/// The bridge maps this to `EINVAL`, matching `drm_dropmaster_ioctl`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NotCurrentMaster;

impl Card {
    /// Construct a new card with the given driver identity.
    pub fn new(
        driver_name: &'static str,
        driver_desc: &'static str,
        version: (u32, u32, u32),
    ) -> Self {
        Card {
            driver_name,
            version,
            driver_desc,
            firmware_scanout: None,
            connectors: narf_lib::tcb_arena::TcbVec::new(),
            encoders: narf_lib::tcb_arena::TcbVec::new(),
            crtcs: narf_lib::tcb_arena::TcbVec::new(),
            framebuffers: ObjectTable::new(),
            closed_fbs: narf_lib::tcb_arena::TcbVec::new(),
            #[cfg(feature = "intel")]
            intel_transaction: false,
            #[cfg(feature = "intel")]
            intel_deferred_owners: narf_lib::tcb_map::TcbChunks::new(),
            #[cfg(feature = "intel")]
            intel_ctm: false,
            #[cfg(feature = "intel")]
            intel_ctm_only: false,
            #[cfg(feature = "intel")]
            intel_hw_cursor: false,
            #[cfg(feature = "intel")]
            intel_gen12_lut: None,
            #[cfg(feature = "intel")]
            intel_gen12_joint: false,
            #[cfg(feature = "intel")]
            intel_gen12_views: None,
            #[cfg(feature = "intel")]
            intel_x_tiled: false,
            #[cfg(feature = "intel")]
            intel_tile4: false,
            #[cfg(feature = "intel")]
            intel_ccs: None,
            #[cfg(feature = "intel")]
            intel_xr30: false,
            #[cfg(feature = "intel")]
            intel_vram_scanout: false,
            #[cfg(feature = "intel")]
            intel_pxp_planes: false,
            #[cfg(feature = "intel")]
            intel_display: false,
            #[cfg(feature = "intel")]
            intel_blob_pins: narf_lib::tcb_arena::TcbVec::new(),
            #[cfg(feature = "intel")]
            intel_restore_pending: false,
            gem: GemTable::new(),
            dumb_backings: ObjectTable::new(),
            dumb_handles: narf_lib::tcb_map::TcbChunks::new(),
            virtgpu_imports: ObjectTable::new(),
            property_blobs: blob_table(),
            released_blobs: narf_lib::tcb_arena::TcbVec::new(),
            committed_modes: narf_lib::tcb_arena::TcbVec::new(),
            console_fb: None,
            primary_placements: narf_lib::tcb_arena::TcbVec::new(),
            vblank_seq: 0,
            next_vblank_ns: 0,
            current_master: AtomicU64::new(0),
            unique_masters: narf_lib::tcb_map::TcbChunks::new(),
            released_backing: narf_lib::tcb_map::TcbChunks::new(),
            magics: narf_lib::tcb_map::TcbChunks::new(),
            next_magic: 1,
            was_master: narf_lib::tcb_map::TcbChunks::new(),
            native: narf_lib::tcb_arena::TcbVec::new(),
            vblank_source: None,
            plane_formats: None,
            native_atomic: false,
            async_page_flip: false,
            vrr_enabled: narf_lib::tcb_arena::TcbVec::new(),
            crtc_color: narf_lib::tcb_arena::TcbVec::new(),
            native_planes: narf_lib::tcb_arena::TcbVec::new(),
            overlay_formats: None,
            gfx12_modifiers: false,
            bo_tiling: ObjectTable::new(),
            content_protection: narf_lib::tcb_arena::TcbVec::new(),
            connector_core: narf_lib::tcb_arena::TcbVec::new(),
        }
    }
    /// The rectangles the last atomic commit of CRTC `crtc`'s synthesized
    /// primary plane gave it, while that primary is still enabled. None
    /// after a legacy SETCRTC (the framebuffer whole at the mode) or when
    /// the primary is off.
    pub fn primary_placement(&self, crtc: u32) -> Option<Placement> {
        self.crtcs
            .iter()
            .find(|c| c.id == crtc)?
            .primary_fb
            .and(self.primary_placements.iter().find(|(id, _)| *id == crtc))
            .map(|&(_, placement)| placement)
    }
    /// Record (or, with None, forget) the rectangles of CRTC `crtc`'s
    /// synthesized primary plane. Forgetting them also ends a native
    /// primary's own (`NativePlane::placed`): whoever gives the CRTC its
    /// next primary without a plane state of its own — a legacy SETCRTC,
    /// the console takeover, a CRTC that lost its sink — shows it whole at
    /// the mode (drm_atomic_helper_set_config, drm_client_modeset_commit),
    /// not where the last atomic commit had put another framebuffer.
    pub fn set_primary_placement(&mut self, crtc: u32, placement: Option<Placement>) {
        self.primary_placements.retain(|(id, _)| *id != crtc);
        match placement {
            Some(placement) => self.primary_placements.push((crtc, placement)),
            None => {
                for p in self
                    .native_planes
                    .iter_mut()
                    .filter(|p| p.primary_of == Some(crtc))
                {
                    p.placed = false;
                }
            }
        }
    }
    /// The native plane `id`, if this card has one.
    pub fn native_plane(&self, id: u32) -> Option<&NativePlane> {
        self.native_planes.iter().find(|p| p.id == id)
    }
    /// Wire form of a CRTC mode: the exact native timing when a published
    /// connector carries this mode, otherwise the synthesized one.
    pub fn mode_wire(&self, mode: &crate::Mode) -> crate::drm::ioctl::DrmModeModeInfo {
        self.native
            .iter()
            .flat_map(|n| n.timings.iter())
            .find(|t| {
                (u32::from(t.hdisplay), u32::from(t.vdisplay), t.vrefresh)
                    == (mode.width, mode.height, u32::from(mode.refresh_hz))
            })
            .copied()
            .unwrap_or_else(|| crate::drm::ioctl::mode_to_wire(mode))
    }
    /// Whether a SETCRTC mode may be applied. A card with native outputs can
    /// only show the exact timings its driver published (it cannot program
    /// an arbitrary mode yet); other cards accept any mode as before.
    pub fn accepts_mode(&self, m: &crate::drm::ioctl::DrmModeModeInfo) -> bool {
        let geometry = |t: &crate::drm::ioctl::DrmModeModeInfo| {
            (
                t.clock,
                [t.hdisplay, t.hsync_start, t.hsync_end, t.htotal],
                [t.vdisplay, t.vsync_start, t.vsync_end, t.vtotal],
            )
        };
        self.native.is_empty()
            || self
                .native
                .iter()
                .flat_map(|n| n.timings.iter())
                .any(|t| geometry(t) == geometry(m))
    }
    /// `accepts_mode` for an atomic MODE_ID blob: on a card with native
    /// outputs only a published timing (the driver cannot switch a live
    /// display to another), as SETCRTC already enforces.
    pub fn accepts_mode_blob(&self, blob: &[u8]) -> bool {
        crate::drm::ioctl::DrmModeModeInfo::from_bytes(blob).is_some_and(|m| self.accepts_mode(&m))
    }
    /// The native sink data of a connector, if a driver published it.
    pub fn native_output(&self, connector: u32) -> Option<&NativeOutput> {
        self.native.iter().find(|n| n.connector == connector)
    }

    /// The connector's content protection properties, when attached.
    pub fn content_protection(&self, connector: u32) -> Option<&ContentProtection> {
        self.content_protection
            .iter()
            .find(|c| c.connector == connector)
    }

    // ── DRM master arbitration ────────────────────────────────────────
    //
    // `open_id` uniquely identifies one open `/dev/dri/cardN` file. These
    // mirror `drivers/gpu/drm/drm_auth.c`: exactly one open holds master at
    // a time, the first opener auto-acquires it, and it is released on
    // DROP_MASTER or fd close so the next session can take over.

    /// `drm_master_open`: the first primary open of a master-free device
    /// becomes its master automatically. No-op if a master already exists —
    /// a later opener stays non-master until it runs `SET_MASTER`.
    pub fn master_open(&mut self, open_id: u64) {
        if open_id != 0
            && self
                .current_master
                .compare_exchange(0, open_id, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.note_was_master(open_id);
        }
    }

    /// drm_set_master's `fpriv->was_master = true`.
    fn note_was_master(&mut self, open_id: u64) {
        if !self.was_master.contains(&open_id) {
            self.was_master.push(open_id);
        }
    }

    /// Whether `open_id` has held master since it opened
    /// (`drm_file::was_master`).
    pub fn was_master(&self, open_id: u64) -> bool {
        open_id != 0 && self.was_master.contains(&open_id)
    }

    /// Whether any open currently holds DRM master.
    pub fn has_master(&self) -> bool {
        self.current_master.load(Ordering::Acquire) != 0
    }

    /// The current DRM master open ID, if any.
    pub fn current_master(&self) -> Option<u64> {
        let cur = self.current_master.load(Ordering::Acquire);
        if cur == 0 {
            None
        } else {
            Some(cur)
        }
    }

    /// Whether `open_id` is the current DRM master. Drives `DrmFileCtx`'s
    /// `is_master` for the per-ioctl permission gate.
    /// drm_set_busid: fill in the unique name of `open_id`'s master.
    pub fn set_unique(&mut self, open_id: u64) {
        if !self.unique_masters.contains(&open_id) {
            self.unique_masters.push(open_id);
        }
    }
    /// Whether GET_UNIQUE from `open_id` reports the bus id: its master's
    /// unique name was set (file_priv->master: the open's own master, or
    /// the current one it was opened under).
    pub fn has_unique(&self, open_id: u64) -> bool {
        let cur = self.current_master.load(Ordering::Acquire);
        self.unique_masters.contains(&open_id) || (cur != 0 && self.unique_masters.contains(&cur))
    }
    /// The master's unique name goes with its last open.
    pub fn release_unique(&mut self, open_id: u64) {
        self.unique_masters.retain(|&o| o != open_id);
    }
    pub fn is_master(&self, open_id: u64) -> bool {
        // Pure query. Master is acquired only by the first primary open
        // (`master_open`) or an explicit `SET_MASTER`; adopting here would let
        // any auxiliary open that merely asks steal master from the
        // compositor that is about to call SET_MASTER.
        open_id != 0 && self.current_master.load(Ordering::Acquire) == open_id
    }

    /// `DRM_IOCTL_SET_MASTER`. `Ok` if `open_id` already holds master or the
    /// device master was free (it now holds it); `Err` (→ `EBUSY`) if another
    /// open currently holds master. Mirrors `drm_setmaster_ioctl`.
    pub fn set_master(&mut self, open_id: u64) -> Result<(), MasterBusy> {
        if open_id == 0 {
            return Err(MasterBusy);
        }
        let cur = self.current_master.load(Ordering::Acquire);
        if cur == open_id {
            return Ok(());
        }
        if cur == 0
            && self
                .current_master
                .compare_exchange(0, open_id, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.note_was_master(open_id);
            return Ok(());
        }
        Err(MasterBusy)
    }

    /// `DRM_IOCTL_DROP_MASTER`. `Ok` if `open_id` held master (now released);
    /// `Err` (→ `EINVAL`) if it was not the current master. Mirrors
    /// `drm_dropmaster_ioctl`, which returns `-EINVAL` for a non-master caller.
    pub fn drop_master(&mut self, open_id: u64) -> Result<(), NotCurrentMaster> {
        if self
            .current_master
            .compare_exchange(open_id, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Ok(())
        } else {
            Err(NotCurrentMaster)
        }
    }

    /// `drm_master_release`: called when a card fd closes. Auto-drops master
    /// if this open held it, freeing the device for the next `SET_MASTER`
    /// (the greeter→user-session handoff path).
    pub fn master_release(&mut self, open_id: u64) {
        let _ =
            self.current_master
                .compare_exchange(open_id, 0, Ordering::AcqRel, Ordering::Acquire);
        self.was_master.retain(|&o| o != open_id);
        #[cfg(feature = "intel")]
        {
            self.intel_restore_pending |= self.intel_display;
            self.intel_clear_ctm();
        }
    }

    /// `DRM_IOCTL_GET_MAGIC`: this open's magic token, allocated on first use.
    /// Mirrors `drm_getmagic`, which reuses `file_priv->magic` once set.
    pub fn get_magic(&mut self, open_id: u64) -> u32 {
        if let Some(&(magic, _, _)) = self.magics.iter().find(|m| m.1 == open_id) {
            return magic;
        }
        let magic = self.next_magic;
        self.next_magic = self.next_magic.wrapping_add(1).max(1);
        self.magics.push((magic, open_id, false));
        magic
    }

    /// `DRM_IOCTL_AUTH_MAGIC` body, run only for the current master: marks the
    /// open holding `magic` authenticated. `false` (→ `EINVAL`) when no open
    /// holds it or it was already consumed. Mirrors `drm_authmagic`, whose
    /// `idr_replace(.., NULL, magic)` makes a second auth of one magic fail.
    pub fn auth_magic(&mut self, magic: u32) -> bool {
        match self.magics.iter_mut().find(|m| m.0 == magic && !m.2) {
            Some(entry) => {
                entry.2 = true;
                true
            }
            None => false,
        }
    }

    /// The magic `open_id` holds (`drm_file::magic`, 0 before its first
    /// GET_MAGIC) and whether AUTH_MAGIC authenticated it.
    pub fn magic_of(&self, open_id: u64) -> (u32, bool) {
        self.magics
            .iter()
            .find(|m| open_id != 0 && m.1 == open_id)
            .map_or((0, false), |m| (m.0, m.2))
    }

    /// `drm_file_free`: forget a closing open's magic.
    pub fn magic_release(&mut self, open_id: u64) {
        self.magics.retain(|m| m.1 != open_id);
    }

    /// Refresh rate (Hz) of a CRTC's currently programmed mode, for vblank
    /// pacing. Falls back to 60 Hz when the CRTC is unknown or has no mode set
    /// (or a bogus 0 Hz mode), so pacing degrades to a sane default rather than
    /// dividing by zero.
    pub fn crtc_refresh_hz(&self, crtc_id: u32) -> u32 {
        self.crtcs
            .iter()
            .find(|c| c.id == crtc_id)
            .and_then(|c| c.mode.as_ref())
            .map(|m| m.refresh_hz as u32)
            .filter(|hz| *hz > 0)
            .unwrap_or(60)
    }

    /// Queue a `drm_event_vblank` flip-complete event (32 bytes) carrying
    /// `user_data` + `crtc_id`, to be drained by `read(/dev/dri/cardN)`.
    /// Linux: `drivers/gpu/drm/drm_vblank.c::send_vblank_event`.
    ///
    /// The event is stamped with a simulated-vblank delivery time one refresh
    /// interval past the previous flip (`next_vblank_ns`) — so a compositor that
    /// PAGE_FLIPs, waits for completion, then repaints is throttled to the
    /// mode's refresh rate (60 Hz → 16.67 ms, 120 Hz → 8.33 ms, 144 Hz →
    /// 6.94 ms) instead of getting an instant completion and spinning its
    /// repaint loop at 100% CPU. This mirrors how Linux paces a *virtual* vblank
    /// (vkms arms an hrtimer at `drm_mode_vrefresh(mode)`); real hardware paces
    /// on the physical vblank IRQ.
    pub(crate) fn queue_flip_event(
        &mut self,
        events: &mut DrmEventQueue,
        user_data: u64,
        crtc_id: u32,
    ) -> Result<u64, DrmEventQueueFull> {
        let present_at = self.advance_vblank(crtc_id);
        self.queue_flip_event_at(events, user_data, crtc_id, present_at)?;
        Ok(present_at)
    }

    /// Advance the simulated vblank for `crtc_id` and return the TRUE
    /// vblank time this commit presents at. Split out of
    /// [`Card::queue_flip_event`] so a commit that carries `OUT_FENCE_PTR`
    /// but no PAGE_FLIP_EVENT (kmscube's atomic loop) paces on the same
    /// clock, and a commit carrying BOTH advances it exactly once.
    pub(crate) fn advance_vblank(&mut self, crtc_id: u32) -> u64 {
        let refresh_hz = self.crtc_refresh_hz(crtc_id);
        let interval_ns = 1_000_000_000u64 / refresh_hz as u64;
        let now = narf_time::wall::monotonic_ns();
        // The frame completes at the next simulated vblank, never sooner than
        // one interval after the previous flip. A long idle gap (next_vblank_ns
        // in the past) collapses to `now`, so the first flip after idle is not
        // delayed. `next_vblank_ns` advances from THIS true vblank so the rate
        // is exactly the refresh rate regardless of the slack offset below.
        let present_at = now.max(self.next_vblank_ns);
        self.next_vblank_ns = present_at.saturating_add(interval_ns);
        present_at
    }

    /// Queue the flip-complete event for a commit whose vblank was already
    /// advanced to `present_at` (see [`Card::advance_vblank`]).
    pub(crate) fn queue_flip_event_at(
        &mut self,
        events: &mut DrmEventQueue,
        user_data: u64,
        crtc_id: u32,
        present_at: u64,
    ) -> Result<(), DrmEventQueueFull> {
        const DRM_EVENT_FLIP_COMPLETE: u32 = 2;
        const EVENT_LEN: usize = DrmEventQueue::FLIP_EVENT_BYTES;
        if events.event_space < EVENT_LEN {
            return Err(DrmEventQueueFull);
        }
        // Render-slack: make the event deliverable up to `vblank_offset_ns`
        // before the true vblank so the compositor wakes early enough to render
        // and resubmit before scanout. Shifts phase only, not rate.
        let deliver_at = present_at.saturating_sub(vblank_offset_ns());

        self.vblank_seq = self.vblank_seq.wrapping_add(1);
        // CLOCK_MONOTONIC vblank timestamp = the TRUE vblank time (present_at),
        // not the possibly-earlier delivery time — the client schedules its next
        // repaint against the vblank it is rendering for. weston (and any DRM
        // client that sets DRM_CAP_TIMESTAMP_MONOTONIC) reads tv_sec/tv_usec off
        // the flip-complete event to pace its repaint loop and to stamp
        // wl_surface frame callbacks.
        let tv_sec = (present_at / 1_000_000_000) as u32;
        let tv_usec = ((present_at % 1_000_000_000) / 1_000) as u32;
        let mut e = [0u8; EVENT_LEN];
        e[0..4].copy_from_slice(&DRM_EVENT_FLIP_COMPLETE.to_le_bytes()); // base.type
        e[4..8].copy_from_slice(&(EVENT_LEN as u32).to_le_bytes()); // base.length
        e[8..16].copy_from_slice(&user_data.to_le_bytes());
        e[16..20].copy_from_slice(&tv_sec.to_le_bytes());
        e[20..24].copy_from_slice(&tv_usec.to_le_bytes());
        e[24..28].copy_from_slice(&self.vblank_seq.to_le_bytes());
        e[28..32].copy_from_slice(&crtc_id.to_le_bytes());
        events.push(QueuedEvent {
            deliver_at_ns: deliver_at,
            wait: Wait::Time,
            bytes: e,
        })
    }

    /// Queue the flip-complete event of a frame `display` flips in hardware
    /// under `ticket` (see [`FlipLog`]): it becomes readable when that flip
    /// completes and carries the flip's time and vblank count, as Linux's
    /// pageflip interrupt handler sends it.
    pub(crate) fn queue_hw_flip_event(
        &mut self,
        events: &mut DrmEventQueue,
        user_data: u64,
        crtc_id: u32,
        display: u8,
        ticket: u64,
    ) -> Result<(), DrmEventQueueFull> {
        const DRM_EVENT_FLIP_COMPLETE: u32 = 2;
        const EVENT_LEN: usize = DrmEventQueue::FLIP_EVENT_BYTES;
        let mut e = [0u8; EVENT_LEN];
        e[0..4].copy_from_slice(&DRM_EVENT_FLIP_COMPLETE.to_le_bytes());
        e[4..8].copy_from_slice(&(EVENT_LEN as u32).to_le_bytes());
        e[8..16].copy_from_slice(&user_data.to_le_bytes());
        e[28..32].copy_from_slice(&crtc_id.to_le_bytes());
        events.push(QueuedEvent {
            deliver_at_ns: 0,
            wait: Wait::Flip(display, ticket),
            bytes: e,
        })
    }

    /// The hardware vblank clock of `crtc_id`: `Err(None)` when this card
    /// has no vblank support, `Err(Some(()))` when the CRTC is unknown or
    /// off (its vblank cannot be enabled).
    pub fn vblank_time(&self, crtc_id: u32) -> Result<VblankTime, Option<()>> {
        let source = self.vblank_source.ok_or(None)?;
        let crtc = self.crtc(crtc_id).map_err(|_| Some(()))?;
        if !crtc.enabled {
            return Err(Some(()));
        }
        source(crtc_id).ok_or(Some(()))
    }

    /// Queue a vblank event for vblank `target` on `crtc_id`: a
    /// `drm_event_vblank` (WAIT_VBLANK) or, with `sequence`, a
    /// `drm_event_crtc_sequence` (CRTC_QUEUE_SEQUENCE). It is delivered once
    /// the CRTC's count reaches `target`, with that vblank's time and count.
    /// The card must have a vblank source.
    pub(crate) fn queue_vblank_event(
        &self,
        events: &mut DrmEventQueue,
        user_data: u64,
        crtc_id: u32,
        target: u64,
        sequence: bool,
    ) -> Result<(), DrmEventQueueFull> {
        const DRM_EVENT_VBLANK: u32 = 1;
        const DRM_EVENT_CRTC_SEQUENCE: u32 = 3;
        let Some(source) = self.vblank_source else {
            return Err(DrmEventQueueFull);
        };
        let mut e = [0u8; 32];
        let kind = if sequence {
            DRM_EVENT_CRTC_SEQUENCE
        } else {
            DRM_EVENT_VBLANK
        };
        e[0..4].copy_from_slice(&kind.to_le_bytes());
        e[4..8].copy_from_slice(&32u32.to_le_bytes());
        e[8..16].copy_from_slice(&user_data.to_le_bytes());
        if !sequence {
            e[28..32].copy_from_slice(&crtc_id.to_le_bytes());
        }
        events.push(QueuedEvent {
            deliver_at_ns: 0,
            wait: Wait::Vblank {
                source,
                crtc_id,
                target,
                sequence,
            },
            bytes: e,
        })
    }

    /// Queue the flip-complete event of an atomic commit that changed only
    /// `crtc_id`'s cursor plane, on a card whose CRTC has a hardware vblank
    /// clock: amdgpu_dm_commit_planes hands a cursor-only commit's event to
    /// the CRTC (`acrtc->event`) and amdgpu_dm_crtc_handle_vblank sends it
    /// at the next vblank with that vblank's time and count. Ok(false)
    /// (nothing queued) when the CRTC has no running vblank clock; the
    /// caller then completes the event as before.
    pub(crate) fn queue_cursor_flip_event(
        &self,
        events: &mut DrmEventQueue,
        user_data: u64,
        crtc_id: u32,
    ) -> Result<bool, DrmEventQueueFull> {
        const DRM_EVENT_FLIP_COMPLETE: u32 = 2;
        let (Some(source), Ok(now)) = (self.vblank_source, self.vblank_time(crtc_id)) else {
            return Ok(false);
        };
        let mut e = [0u8; DrmEventQueue::FLIP_EVENT_BYTES];
        e[0..4].copy_from_slice(&DRM_EVENT_FLIP_COMPLETE.to_le_bytes());
        e[4..8].copy_from_slice(&(DrmEventQueue::FLIP_EVENT_BYTES as u32).to_le_bytes());
        e[8..16].copy_from_slice(&user_data.to_le_bytes());
        e[28..32].copy_from_slice(&crtc_id.to_le_bytes());
        events.push(QueuedEvent {
            deliver_at_ns: 0,
            wait: Wait::Vblank {
                source,
                crtc_id,
                target: now.count.wrapping_add(1),
                sequence: false,
            },
            bytes: e,
        })?;
        Ok(true)
    }

    // ── Connector / CRTC getters ──────────────────────────────────────

    /// All CRTC ids on this card.
    pub fn crtc_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.crtcs.iter().map(|c| c.id)
    }

    /// All connector ids on this card.
    pub fn connector_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.connectors.iter().map(|c| c.id)
    }

    /// All encoder ids on this card.
    pub fn encoder_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.encoders.iter().map(|e| e.id)
    }

    /// Look up a connector by id.
    pub fn connector(&self, id: u32) -> Result<&Connector, CardError> {
        self.connectors
            .iter()
            .find(|c| c.id == id)
            .ok_or(CardError::UnknownConnector)
    }

    /// Look up a CRTC by id.
    pub fn crtc(&self, id: u32) -> Result<&Crtc, CardError> {
        self.crtcs
            .iter()
            .find(|c| c.id == id)
            .ok_or(CardError::UnknownCrtc)
    }

    /// Look up an encoder by id.
    pub fn encoder(&self, id: u32) -> Result<&Encoder, CardError> {
        self.encoders
            .iter()
            .find(|e| e.id == id)
            .ok_or(CardError::UnknownCrtc)
    }

    /// Look up a CRTC mutably by id.
    pub fn crtc_mut(&mut self, id: u32) -> Result<&mut Crtc, CardError> {
        self.crtcs
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or(CardError::UnknownCrtc)
    }

    /// Look up a dumb backing by GEM handle.
    pub fn dumb_backing(&self, gem_handle: u32) -> Option<&DumbBacking> {
        self.dumb_backings.get(gem_handle)
    }

    /// Look up a PRIME-imported VirGL resource by its local GEM handle.
    pub(crate) fn virtgpu_import(
        &self,
        gem_handle: u32,
    ) -> Option<&Arc<crate::drm_ioctl_bridge::VirtGpuResource>> {
        self.virtgpu_imports
            .get(gem_handle)
            .map(|entry| &entry.resource)
    }

    /// Whether `gem_handle` is a VirGL resource that `open` holds no handle to:
    /// it is another open's, or a framebuffer keeps it past its handle.
    pub(crate) fn virtgpu_import_unheld_by(&self, open: u64, gem_handle: u32) -> bool {
        self.virtgpu_imports
            .get(gem_handle)
            .is_some_and(|entry| entry.open != Some(open))
    }

    /// Register a shared VirGL object under an exact handle of `open`.
    pub(crate) fn register_virtgpu_import(
        &mut self,
        open: u64,
        handle: u32,
        resource: Arc<crate::drm_ioctl_bridge::VirtGpuResource>,
    ) -> Result<(), CardError> {
        self.gem
            .alloc_at(handle, 0, resource.len())
            .map_err(|_| CardError::BadGemHandle)?;
        let import = VirtGpuImport {
            resource,
            open: Some(open),
            refcount: 1,
        };
        self.virtgpu_imports.insert(handle, import).map_err(|()| {
            let _ = self.gem.free(handle);
            CardError::OutOfMemory
        })
    }

    /// `drm_gem_handle_delete`: the handle goes; a framebuffer may keep the
    /// object.
    pub(crate) fn close_virtgpu_handle(&mut self, handle: u32) -> bool {
        if let Some(entry) = self.virtgpu_imports.get_mut(handle) {
            entry.open = None;
        }
        self.remove_virtgpu_import(handle)
    }

    /// Drop one GEM/framebuffer reference to an imported VirGL object.
    pub(crate) fn remove_virtgpu_import(&mut self, handle: u32) -> bool {
        let Some(entry) = self.virtgpu_imports.get_mut(handle) else {
            return false;
        };
        entry.refcount = entry.refcount.saturating_sub(1);
        if entry.refcount != 0 {
            return true;
        }
        self.virtgpu_imports.remove(handle);
        let _ = self.gem.free(handle);
        true
    }

    /// Register a small KMS property blob of the kernel's own and return its
    /// object id.
    pub(crate) fn create_property_blob(&mut self, data: Vec<u8>) -> Result<u32, CardError> {
        self.create_kernel_blob(data)
    }

    fn create_kernel_blob(&mut self, data: impl IntoIterator<Item = u8>) -> Result<u32, CardError> {
        self.add_property_blob(
            narf_lib::tcb_arena::TcbArc::new(data.into_iter().collect()),
            narf_memory::KernelCharge::default(),
        )
    }

    /// Register a KMS property blob and return its object id. The bytes, as many
    /// as a program asks for, are allocated and charged as `memory` before the
    /// card is locked.
    pub(crate) fn add_property_blob(
        &mut self,
        data: narf_lib::tcb_arena::TcbArc<narf_lib::tcb_arena::TcbVec<u8>>,
        memory: narf_memory::KernelCharge,
    ) -> Result<u32, CardError> {
        if data.is_empty() {
            return Err(CardError::InvalidDimensions);
        }
        self.property_blobs
            .insert_with(|id| PropertyBlob {
                id,
                data,
                _memory: memory,
                owner: None,
                user: true,
            })
            .map_err(|()| CardError::OutOfMemory)
    }

    /// Free blob `id`.
    fn free_blob(&mut self, id: u32) {
        drop(self.property_blobs.remove(id));
    }

    /// Record that open `owner` created blob `id` (CREATEPROPBLOB).
    pub(crate) fn set_blob_owner(&mut self, id: u32, owner: u64) {
        if let Some(b) = self.property_blobs.get_mut(id) {
            b.owner = Some(owner);
        }
    }
    /// DESTROYPROPBLOB by open `owner` (drm_mode_destroyblob_ioctl):
    /// `Err(true)` → EPERM for another open's blob, `Err(false)` → ENOENT.
    pub(crate) fn destroy_owned_blob(&mut self, id: u32, owner: u64) -> Result<(), bool> {
        let blob = self
            .property_blobs
            .get(id)
            .filter(|b| b.user)
            .ok_or(false)?;
        if blob.owner.is_some_and(|o| o != owner) {
            return Err(true);
        }
        if self.destroy_property_blob(id) {
            Ok(())
        } else {
            Err(false)
        }
    }
    /// drm_property_destroy_user_blobs: up to `most` blobs of a closing open
    /// that come after blob `from` go (those a committed property still names
    /// stay until it lets them go). Returns the blob to go on from.
    pub(crate) fn release_file_blobs(&mut self, owner: u64, from: u32, most: usize) -> Option<u32> {
        let mut from = from;
        for _ in 0..most {
            let blob = |b: &PropertyBlob| b.user && b.owner == Some(owner);
            from = self.property_blobs.next_after(from, blob)?.id;
            self.destroy_property_blob(from);
        }
        Some(from)
    }

    /// Look up a KMS property blob by id.
    pub(crate) fn property_blob(&self, id: u32) -> Option<&[u8]> {
        self.property_blobs.get(id).map(|blob| blob.data.as_slice())
    }

    /// The bytes of a KMS property blob, to copy them without the card's lock.
    pub(crate) fn shared_property_blob(
        &self,
        id: u32,
    ) -> Option<narf_lib::tcb_arena::TcbArc<narf_lib::tcb_arena::TcbVec<u8>>> {
        self.property_blobs.get(id).map(|blob| blob.data.clone())
    }

    /// Destroy a KMS property blob. Returns false for an unknown id (or one
    /// already destroyed). A blob a committed property still names stays
    /// readable until that property lets it go, as Linux's reference does.
    pub(crate) fn destroy_property_blob(&mut self, id: u32) -> bool {
        let Some(blob) = self.property_blobs.get_mut(id).filter(|blob| blob.user) else {
            return false;
        };
        blob.user = false;
        if self.blob_referenced(id) {
            self.released_blobs.push(id);
        } else {
            self.free_blob(id);
        }
        true
    }

    /// The full timing CRTC `crtc` shows: its committed one, else the
    /// published timing matching its size and refresh.
    pub fn committed_timing(&self, crtc: u32) -> Option<crate::drm::ioctl::DrmModeModeInfo> {
        let c = self.crtcs.iter().find(|c| c.id == crtc)?;
        let mode = c.mode?;
        Some(
            self.committed_modes
                .iter()
                .find(|m| m.crtc == crtc)
                .map(|m| m.timing)
                .unwrap_or_else(|| self.mode_wire(&mode)),
        )
    }
    /// Record CRTC `crtc`'s committed timing (and the MODE_ID blob naming
    /// it, if any); `None` forgets it (the CRTC lost its mode).
    pub fn set_committed_mode(
        &mut self,
        crtc: u32,
        committed: Option<(crate::drm::ioctl::DrmModeModeInfo, Option<u32>)>,
    ) {
        self.committed_modes.retain(|m| m.crtc != crtc);
        if let Some((timing, blob)) = committed {
            self.committed_modes
                .push(CommittedMode { crtc, timing, blob });
        }
        self.collect_blobs();
    }
    /// What CRTC `crtc`'s MODE_ID reads back (`drm_atomic_crtc_get_property`:
    /// the state's mode blob, 0 without a mode). A mode set without an
    /// atomic MODE_ID (legacy SETCRTC, the published hardware state) gets a
    /// kernel blob, as drm_atomic_set_mode_for_crtc creates one.
    pub fn mode_blob(&mut self, crtc: u32) -> u32 {
        let Some(timing) = self.committed_timing(crtc) else {
            return 0;
        };
        if let Some(blob) = self
            .committed_modes
            .iter()
            .find(|m| m.crtc == crtc)
            .and_then(|m| m.blob)
            .filter(|&b| self.property_blob(b).is_some())
        {
            return blob;
        }
        // Copy the legacy timing straight into shared blob storage. A
        // temporary Vec here would draw on the atomic heap under the lock.
        let Ok(blob) = self.create_kernel_blob(crate::drm::ioctl::mode_info_bytes(&timing)) else {
            return 0;
        };
        // A kernel blob: no file owns or can destroy it; the committed mode
        // keeps it alive.
        if let Some(b) = self.property_blobs.get_mut(blob) {
            b.user = false;
            self.released_blobs.push(blob);
        }
        self.committed_modes.retain(|m| m.crtc != crtc);
        self.committed_modes.push(CommittedMode {
            crtc,
            timing,
            blob: Some(blob),
        });
        blob
    }

    /// Whether a committed color or HDR property names blob `id`.
    fn blob_referenced(&self, id: u32) -> bool {
        #[cfg(feature = "intel")]
        if self
            .intel_blob_pins
            .iter()
            .any(|&(blob, count)| blob == id && count != 0)
        {
            return true;
        }
        id != 0
            && (self.committed_modes.iter().any(|m| m.blob == Some(id))
                || self
                    .crtc_color
                    .iter()
                    .any(|c| c.ctm == id || c.gamma_lut == id || c.degamma_lut == id)
                || self
                    .native
                    .iter()
                    .any(|n| n.hdr_output_metadata == Some(id)))
    }

    /// CTM authority is independent of native/legacy LUT and cursor support.
    pub(crate) fn intel_ctm_supported(&self, crtc: u32) -> bool {
        #[cfg(feature = "intel")]
        {
            (self.intel_ctm || self.intel_ctm_only || self.intel_gen12_lut.is_some())
                && self.crtc_color(crtc).is_some()
        }
        #[cfg(not(feature = "intel"))]
        {
            let _ = crtc;
            false
        }
    }
    #[cfg(feature = "intel")]
    pub(crate) fn intel_cursor_supported(&self, crtc: u32) -> bool {
        (self.intel_hw_cursor || (self.intel_ctm && self.crtc_color(crtc).is_some()))
            && self.crtcs.iter().any(|c| c.id == crtc)
    }
    pub(crate) fn legacy_gamma_supported(&self, crtc: u32) -> bool {
        #[cfg(feature = "intel")]
        if self.intel_ctm_only && !self.intel_ctm && self.intel_gen12_lut.is_none() {
            return false;
        }
        self.crtc_color(crtc).is_some()
    }

    pub(crate) fn intel_color(&self, crtc: u32) -> bool {
        #[cfg(feature = "intel")]
        {
            (self.intel_ctm || self.intel_gen12_lut.is_some()) && self.crtc_color(crtc).is_some()
        }
        #[cfg(not(feature = "intel"))]
        {
            let _ = crtc;
            false
        }
    }
    pub(crate) fn intel_lut_sizes(&self, crtc: u32) -> Option<(usize, usize)> {
        #[cfg(feature = "intel")]
        if self.intel_color(crtc) {
            return Some(
                self.intel_gen12_lut
                    .unwrap_or(crate::intel_gpu_color::Profile::Mtl)
                    .sizes(),
            );
        }
        let _ = crtc;
        None
    }
    #[cfg(feature = "intel")]
    pub(crate) fn intel_lut_profile(&self) -> crate::intel_gpu_color::Profile {
        self.intel_gen12_lut
            .unwrap_or(crate::intel_gpu_color::Profile::Mtl)
    }
    #[cfg(feature = "intel")]
    pub(crate) fn intel_retain_blob(&mut self, id: u32) -> bool {
        if self.property_blob(id).is_none() {
            return false;
        }
        if let Some((_, count)) = self
            .intel_blob_pins
            .iter_mut()
            .find(|(blob, _)| *blob == id)
        {
            let Some(next) = count.checked_add(1) else {
                return false;
            };
            *count = next;
        } else {
            self.intel_blob_pins.push((id, 1));
        }
        true
    }
    #[cfg(feature = "intel")]
    pub(crate) fn intel_release_blob(&mut self, id: u32) {
        if let Some(at) = self
            .intel_blob_pins
            .iter()
            .position(|(blob, _)| *blob == id)
        {
            self.intel_blob_pins[at].1 -= 1;
            if self.intel_blob_pins[at].1 == 0 {
                self.intel_blob_pins.swap_remove(at);
            }
        }
        self.collect_blobs();
    }
    #[cfg(feature = "intel")]
    pub(crate) fn intel_master_restore_pending(&self) -> bool {
        self.intel_restore_pending
    }
    /// Called only under the display Session after original console/color
    /// restoration and current authority have been verified. A later stale
    /// close task must then leave a replacement master's new state untouched.
    #[cfg(feature = "intel")]
    pub(crate) fn intel_master_restored(&mut self) {
        self.intel_clear_ctm();
        self.intel_restore_pending = false;
    }
    #[cfg(feature = "intel")]
    pub(crate) fn intel_clear_ctm(&mut self) {
        if self.intel_ctm || self.intel_ctm_only || self.intel_gen12_lut.is_some() {
            for color in &mut self.crtc_color {
                color.ctm = 0;
                color.gamma_lut = 0;
                color.degamma_lut = 0;
            }
        }
        self.collect_blobs();
    }

    /// Free destroyed blobs no committed property names any more (the last
    /// `drm_property_blob_put`).
    pub(crate) fn collect_blobs(&mut self) {
        let mut at = 0;
        while let Some(&id) = self.released_blobs.get(at) {
            if self.blob_referenced(id) {
                at += 1;
            } else {
                self.released_blobs.swap_remove(at);
                self.free_blob(id);
            }
        }
    }

    /// The color management of CRTC `crtc`, when it has the properties.
    pub fn crtc_color(&self, crtc: u32) -> Option<&CrtcColor> {
        self.crtc_color.iter().find(|c| c.crtc == crtc)
    }

    /// Look up a dumb backing by mmap offset.
    pub fn dumb_backing_by_offset(&self, mmap_offset: u64) -> Option<&DumbBacking> {
        self.dumb_backing(dumb_handle_of(mmap_offset)?)
            .filter(|b| b.mmap_offset == mmap_offset)
    }

    /// The place of `(open, gem_handle)` among the handles, or where it belongs.
    fn dumb_handle_place(&self, open: u64, gem_handle: u32) -> Result<usize, usize> {
        let wanted = (open, gem_handle);
        let at = self.dumb_handles.partition_point(|held| *held < wanted);
        if self.dumb_handles.get(at) == Some(&wanted) {
            Ok(at)
        } else {
            Err(at)
        }
    }

    /// Whether open `open` holds the dumb buffer handle `gem_handle`.
    pub fn holds_dumb_handle(&self, open: u64, gem_handle: u32) -> bool {
        self.dumb_handle_place(open, gem_handle).is_ok()
    }

    /// Give a dumb buffer just made by [`Self::register_dumb_backing`] to
    /// `open`: the reference it was made with becomes that open's handle
    /// (`drm_gem_handle_create` in `drm_mode_create_dumb`). False where there
    /// is no memory for it.
    pub fn grant_dumb_handle(&mut self, open: u64, gem_handle: u32) -> bool {
        let Err(at) = self.dumb_handle_place(open, gem_handle) else {
            return true;
        };
        if self.dumb_handles.try_reserve_one().is_err() {
            return false;
        }
        self.dumb_handles.insert(at, (open, gem_handle));
        true
    }

    /// Open `open`'s handle for the dumb buffer `gem_handle`: the one it has,
    /// or a new one with a reference of its own (`drm_gem_prime_fd_to_handle`
    /// gives a file one handle per buffer). False when no such buffer lives.
    pub fn open_dumb_handle(&mut self, open: u64, gem_handle: u32) -> bool {
        if self.holds_dumb_handle(open, gem_handle) {
            return true;
        }
        if self.retain_dumb_backing(gem_handle).is_none() {
            return false;
        }
        let is_open = self.grant_dumb_handle(open, gem_handle);
        if !is_open {
            // Not the last reference: the caller has the buffer.
            let _ = self.remove_dumb_backing(gem_handle);
        }
        is_open
    }

    /// `drm_gem_handle_delete`: close `open`'s handle `gem_handle` and drop
    /// the reference it held. `None` when the open holds no such handle, a
    /// second close included; nothing is dropped then. Otherwise what
    /// [`Self::remove_dumb_backing`] returns.
    pub fn close_dumb_handle(&mut self, open: u64, gem_handle: u32) -> Option<Option<(u64, u8)>> {
        let at = self.dumb_handle_place(open, gem_handle).ok()?;
        self.dumb_handles.remove(at);
        Some(self.remove_dumb_backing(gem_handle))
    }

    /// `drm_gem_release` for open `open`: close up to `most` of the dumb buffer
    /// handles it still holds. A backing that goes with one waits in
    /// [`Card::take_released_backing`]. Returns whether more may be left.
    pub fn release_file_dumb_handles(&mut self, open: u64, most: usize) -> bool {
        let first = self.dumb_handles.partition_point(|held| held.0 < open);
        let end = self.dumb_handles.partition_point(|held| held.0 <= open);
        let end = end.min(first.saturating_add(most));
        for at in first..end {
            let (_, gem_handle) = self.dumb_handles[at];
            if let Some(backing) = self.remove_dumb_backing(gem_handle) {
                self.free_later(backing);
            }
        }
        self.dumb_handles.remove_range(first, end, |_| {});
        end - first == most
    }

    /// Have the caller free `backing` once the card lock is dropped, if there is
    /// memory to note it.
    fn free_later(&mut self, backing: (u64, u8)) {
        if self.released_backing.try_reserve_one().is_ok() {
            self.released_backing.push(backing);
        } else {
            crate::drm_ioctl_bridge::free_backing_pages(backing.0, backing.1);
        }
    }

    /// Retain the dumb backing named by `gem_handle` and return the physical
    /// snapshot needed to build a dma-buf file. The reference must later be
    /// balanced with [`Self::remove_dumb_backing`].
    pub fn retain_dumb_backing(
        &mut self,
        gem_handle: u32,
    ) -> Option<(u64, usize, Arc<narf_filesystem::dma_buf::DmaBufObject>)> {
        let backing = self.dumb_backings.get_mut(gem_handle)?;
        backing.refcount = backing.refcount.checked_add(1)?;
        Some((backing.phys, backing.byte_len, Arc::clone(&backing.dma_buf)))
    }

    /// Retain the dumb backing selected by a `MAP_DUMB` offset that `open`
    /// may map: it holds the buffer's handle (`drm_vma_node_is_allowed`).
    /// This is the atomic lookup-plus-pin used before exposing its raw
    /// physical frames to `mmap(2)`, so a concurrent `GEM_CLOSE` cannot
    /// recycle them between the lookup and mapping publication.
    pub fn retain_dumb_backing_by_offset(
        &mut self,
        open: u64,
        mmap_offset: u64,
        len: usize,
    ) -> Option<u32> {
        let gem_handle = dumb_handle_of(mmap_offset)?;
        let is_held = self.holds_dumb_handle(open, gem_handle);
        let backing = self.dumb_backings.get_mut(gem_handle)?;
        if len > backing.byte_len || backing.mmap_offset != mmap_offset || !is_held {
            return None;
        }
        backing.refcount = backing.refcount.checked_add(1)?;
        Some(backing.gem_handle)
    }

    /// Register a new dumb backing. Returns the gem handle, whose one
    /// reference is the caller's: CREATE_DUMB gives it to the calling open
    /// ([`Self::grant_dumb_handle`]).
    ///
    /// A card-table dumb buffer reaches a presenter as a bare physical
    /// address ([`PlaneFrame::phys`], no `bo`). Nothing keeps that address
    /// alive for a presenter that works after the commit returned: the
    /// backing goes back to the page allocator when the buffer's last
    /// reference does (DESTROY_DUMB and RMFB, or a closed framebuffer
    /// leaving the screen, `collect_closed_fbs`). The linear GEM card
    /// (Navi 22), whose presenter queues frames and keeps the committed
    /// one for a relight, must therefore never have one, and does not: its
    /// CREATE_DUMB makes a GEM buffer in the opener's table or fails
    /// (`drm_ioctl_bridge::amdgpu_dumb`), so every client frame that
    /// presenter holds carries a scanout pin.
    pub fn register_dumb_backing(
        &mut self,
        phys: u64,
        byte_len: usize,
        order: u8,
    ) -> Result<u32, CardError> {
        debug_assert!(
            !(self.driver_name == "amdgpu" && self.native_atomic && !self.gfx12_modifiers),
            "a card-table dumb buffer on the linear GEM card: its presenter would hold a bare address"
        );
        let handle = self
            .gem
            .alloc(phys, byte_len)
            .map_err(|_| CardError::OutOfMemory)?;
        // Fake mmap offset = handle << 12. Must not alias a real file offset.
        let mmap_offset = (handle as u64) << 12;
        let backing = DumbBacking {
            gem_handle: handle,
            phys,
            byte_len,
            order,
            mmap_offset,
            refcount: 1,
            dma_buf: Default::default(),
            commit: Default::default(),
        };
        if self.dumb_backings.insert(handle, backing).is_err() {
            let _ = self.gem.free(handle);
            return Err(CardError::OutOfMemory);
        }
        Ok(handle)
    }

    /// The dumb buffer `gem_handle` holds `commit` until its pages go.
    pub fn commit_dumb_backing(&mut self, gem_handle: u32, commit: narf_memory::commit::Committed) {
        if let Some(backing) = self.dumb_backings.get_mut(gem_handle) {
            backing.commit = commit;
        }
    }

    /// Drop one reference the caller owns on the dumb backing named by
    /// `gem_handle` (a handle's, through [`Self::close_dumb_handle`], a
    /// framebuffer's, an export's or a mapping's). Returns
    /// `Some((phys, order))` for the caller to buddy-free ONLY when the last
    /// reference is dropped; `None` while other references (a live
    /// framebuffer, another handle) keep the buffer alive. The GEM handle
    /// stays allocated until the buffer is truly freed so its number can't be
    /// reused for a different backing while lookups still key on it.
    pub fn remove_dumb_backing(&mut self, gem_handle: u32) -> Option<(u64, u8)> {
        let b = self.dumb_backings.get_mut(gem_handle)?;
        b.refcount = b.refcount.saturating_sub(1);
        if b.refcount > 0 {
            return None;
        }
        // The refcount reached zero, but the buffer's pages may still be mapped
        // into a userspace address space — an mmap-lifetime reference can be
        // dropped (GEM_CLOSE/DESTROY_DUMB/RMFB) before the mapping is torn down.
        // Returning still-mapped frames to the buddy is a use-after-free: they
        // recycle into unrelated allocations (a filesystem page cache was the
        // observed victim) while a live user PTE keeps writing to them. Match
        // Linux, which frees a folio only once its mapcount/refcount is zero: if
        // any backing page still has a reverse-map owner, DEFER — keep the
        // backing registered (refcount stays 0) and free nothing now. The mmap
        // teardown's lifetime drop calls back here after the mapping and its
        // rmap are gone, and the free then proceeds.
        let phys = b.phys;
        let order = b.order;
        let pages = 1u64 << order;
        let still_mapped = (0..pages).any(|i| {
            narf_memory::rmap::owner_count(narf_memory::PhysAddr::new(phys + i * 4096)) != 0
        });
        if still_mapped {
            return None;
        }
        let removed = self.dumb_backings.remove(gem_handle)?;
        self.bo_tiling.remove(gem_handle);
        let _ = self.gem.free(gem_handle);
        Some((removed.phys, removed.order))
    }

    // ── ADDFB2 / RMFB ────────────────────────────────────────────────

    /// Register a new framebuffer backed by an existing GEM handle.
    ///
    /// Returns the assigned framebuffer id.
    ///
    /// Linux equivalent: `drm_mode_addfb2` in
    /// `drivers/gpu/drm/drm_framebuffer.c`.
    pub fn addfb2(
        &mut self,
        width: u32,
        height: u32,
        format: u32,
        pitch: u32,
        gem_handle: u32,
    ) -> Result<u32, CardError> {
        let mut cmd = crate::drm::fb_cmd::FbCmd {
            width,
            height,
            pixel_format: format,
            ..Default::default()
        };
        cmd.handles[0] = gem_handle;
        cmd.pitches[0] = pitch;
        self.addfb2_cmd(&cmd)
    }

    /// Whether any plane takes `format` (drm_any_plane_has_format): a
    /// primary's or an overlay's. A card without native planes keeps the
    /// formats it always took.
    fn takes_format(&self, format: u32) -> bool {
        if self.plane_formats.is_some_and(|f| f.contains(&format))
            || self.overlay_formats.is_some_and(|f| f.contains(&format))
        {
            return true;
        }
        self.plane_formats.is_none()
            && self.overlay_formats.is_none()
            && matches!(format, 0x3432_5258 | 0x3432_5241 | 0x3631_4752)
    }

    /// ADDFB2 with the whole `drm_mode_fb_cmd2`: handles, pitches, offsets
    /// and modifiers. The native amdgpu card (`gfx12_modifiers`) runs
    /// drm_internal_framebuffer_create's and amdgpu's checks
    /// (`amdgpu_dm_modifiers::check_fb_cmd` / `check_amdgpu_fb`: format and
    /// modifier on a plane, one BO, tiling flags without modifiers, sizes);
    /// other cards take one plane, LINEAR only.
    pub fn addfb2_cmd(&mut self, cmd: &crate::drm::fb_cmd::FbCmd) -> Result<u32, CardError> {
        let (width, height, gem_handle) = (cmd.width, cmd.height, cmd.handles[0]);
        let pitch = cmd.pitches[0];
        let (offsets, chroma_pitch, modifier) = if self.gfx12_modifiers {
            #[cfg(feature = "amdgpu")]
            {
                use crate::amdgpu_dm_modifiers as m;
                let info = m::check_fb_cmd(cmd).map_err(|_| CardError::InvalidDimensions)?;
                let object = self.gem.lookup(gem_handle).ok_or(CardError::BadGemHandle)?;
                let bo_size = self
                    .dumb_backings
                    .get(gem_handle)
                    .map_or(object.size as u64, |b| b.byte_len as u64);
                let (tiling, dcc) = self
                    .bo_tiling
                    .get(gem_handle)
                    .copied()
                    .unwrap_or((0, false));
                let formats = self.plane_formats.unwrap_or(&[]);
                let modifier = m::check_amdgpu_fb(
                    cmd,
                    &info,
                    formats,
                    tiling,
                    dcc,
                    bo_size,
                    m::TilingFlags::Gfx12,
                )
                .map_err(|_| CardError::UnknownFormat)?;
                let two = info.num_planes == 2;
                (
                    [cmd.offsets[0], if two { cmd.offsets[1] } else { 0 }],
                    if two { cmd.pitches[1] } else { 0 },
                    modifier,
                )
            }
            #[cfg(not(feature = "amdgpu"))]
            {
                // Only the amdgpu native KMS sets `gfx12_modifiers`
                // (its cards are the ones with GFX12 modifier checks);
                // without the driver the flag is never set.
                return Err(CardError::UnknownFormat);
            }
        } else {
            // DRM_MODE_FB_MODIFIERS with anything but LINEAR, or an unknown
            // flag, is refused (framebuffer_check / drm_mode_addfb2).
            if cmd.flags & !3 != 0 || (cmd.flags & 2 != 0 && cmd.modifier[0] != 0) {
                return Err(CardError::UnknownFormat);
            }
            if width == 0 || height == 0 {
                return Err(CardError::InvalidDimensions);
            }
            // Validate GEM handle exists.
            if self.gem.lookup(gem_handle).is_none() {
                return Err(CardError::BadGemHandle);
            }
            let format = cmd.pixel_format;
            // Validate pixel format: a format no plane takes is refused
            // (drm_any_plane_has_format: a primary's or an overlay's).
            if !self.takes_format(format) {
                return Err(CardError::UnknownFormat);
            }
            let format = PixelFormat::from_fourcc(format).ok_or(CardError::UnknownFormat)?;
            // Two-plane formats need an overlay plane that takes them (the
            // native amdgpu card's checks otherwise); their second plane is
            // recorded from the command, as on the GFX12 path.
            let two = matches!(format, PixelFormat::Nv12 | PixelFormat::P010);
            if two
                && !self
                    .overlay_formats
                    .is_some_and(|formats| formats.contains(&cmd.pixel_format))
            {
                return Err(CardError::UnknownFormat);
            }
            // drm_framebuffer's framebuffer_check: the pitch holds a line of
            // the format's pixels; drm_gem_fb_init_with_funcs: a dumb-backed
            // object holds every line (EINVAL either way).
            let line = u64::from(width) * u64::from(format.cpp());
            if u64::from(pitch) < line {
                return Err(CardError::InvalidDimensions);
            }
            // A 4:2:0 chroma plane holds ceil(width / 2) interleaved
            // samples a row (2 bytes each for NV12, 4 for P010: twice the
            // luma bytes per pixel) over ceil(height / 2) rows.
            let chroma_line = u64::from(width.div_ceil(2)) * 2 * u64::from(format.cpp());
            let chroma_rows = u64::from(height.div_ceil(2));
            if two && u64::from(cmd.pitches[1]) < chroma_line {
                return Err(CardError::InvalidDimensions);
            }
            if let Some(b) = self.dumb_backings.get(gem_handle) {
                if (b.byte_len as u64) < u64::from(height - 1) * u64::from(pitch) + line {
                    return Err(CardError::InvalidDimensions);
                }
                if two
                    && (b.byte_len as u64)
                        < u64::from(cmd.offsets[1])
                            + chroma_rows.saturating_sub(1) * u64::from(cmd.pitches[1])
                            + chroma_line
                {
                    return Err(CardError::InvalidDimensions);
                }
            }
            (
                [cmd.offsets[0], if two { cmd.offsets[1] } else { 0 }],
                if two { cmd.pitches[1] } else { 0 },
                0,
            )
        };
        let format = PixelFormat::from_fourcc(cmd.pixel_format).ok_or(CardError::UnknownFormat)?;
        let id = self
            .framebuffers
            .insert_with(|id| Framebuffer {
                id,
                width,
                height,
                format,
                pitch,
                gem_handle,
                offsets,
                chroma_pitch,
                modifier,
                bo: None,
                creator: None,
                #[cfg(feature = "intel")]
                intel: None,
                comm: maker_comm(),
            })
            .map_err(|()| CardError::OutOfMemory)?;
        // The framebuffer takes a reference on its backing buffer so it
        // survives the client closing the GEM handle (Linux drm_framebuffer
        // holds a gem object ref). Non-dumb handles have no backing to pin.
        if let Some(b) = self.dumb_backings.get_mut(gem_handle) {
            b.refcount = b.refcount.saturating_add(1);
        } else if let Some(imported) = self.virtgpu_imports.get_mut(gem_handle) {
            imported.refcount = imported.refcount.saturating_add(1);
        }
        Ok(id)
    }

    /// ADDFB2 on the native amdgpu card naming one of open `owner`'s amdgpu
    /// GEM handles (amdgpu_display_user_framebuffer_create's
    /// drm_gem_object_lookup): amdgpu's checks as for a dumb buffer, with
    /// the buffer's own size, `GEM_METADATA` tiling flags and
    /// AMDGPU_GEM_CREATE_GFX12_DCC (amdgpu_display_get_fb_info). The
    /// framebuffer holds the buffer until it is removed. The DCN30 native
    /// atomic card accepts only LINEAR 8888 without DCC; other cards without
    /// a native amdgpu presenter have no GEM handles (`BadGemHandle`).
    #[cfg(feature = "amdgpu")]
    pub fn addfb2_bo(
        &mut self,
        cmd: &crate::drm::fb_cmd::FbCmd,
        object: narf_lib::tcb_arena::TcbArc<crate::amdgpu_gem::GemObject>,
        owner: u64,
    ) -> Result<u32, CardError> {
        use crate::amdgpu_dm_modifiers as m;
        let linear = crate::amdgpu_native_kms::linear_gem_card(self);
        if !self.gfx12_modifiers && !linear {
            return Err(CardError::BadGemHandle);
        }
        let info = m::check_fb_cmd(cmd).map_err(|_| CardError::InvalidDimensions)?;
        // Linux creates a framebuffer independently of the CRTC that may
        // eventually scan it out (amdgpu_display_user_framebuffer_create).
        // KWin also creates small cursor framebuffers on a fixed-mode card.
        // Phoenix's inherited pitch/extent are checked at plane admission,
        // before any scanout pin or hardware write, not at ADDFB2.
        let dcc = object.flags & u64::from(crate::amdgpu_uapi::AMDGPU_GEM_CREATE_GFX12_DCC) != 0;
        // check_amdgpu_fb only asks whether the requested fourcc is
        // advertised. Borrow a matching primary list or let it check the
        // overlays. Building the union here can grow a Vec under mode.lock().
        let formats = self
            .plane_formats
            .filter(|primary| primary.contains(&cmd.pixel_format))
            .or(self.overlay_formats)
            .unwrap_or(&[]);
        // The linear-primary card is GFX10.3 (Navi22): its BOs carry the
        // GFX9+ tiling-flag layout, not GFX12's.
        let layout = if linear {
            let config = crate::amdgpu_info::navi22_gb_addr_config().unwrap_or(0);
            m::TilingFlags::Gfx10_3 {
                pipes_log2: config & 0x7,
                packers_log2: (config >> 8) & 0x7,
            }
        } else {
            m::TilingFlags::Gfx12
        };
        let modifier = m::check_amdgpu_fb(
            cmd,
            &info,
            formats,
            object.tiling_flags(),
            dcc,
            object.byte_len,
            layout,
        )
        .map_err(|_| CardError::UnknownFormat)?;
        // The linear-primary card is GFX10.3 (Navi22): only LINEAR without
        // DCC reaches it — its primary takes 8888, its overlays the wider
        // list (already enforced by `check_amdgpu_fb` above).
        if linear && (modifier != 0 || dcc) {
            return Err(CardError::UnknownFormat);
        }
        let format = PixelFormat::from_fourcc(cmd.pixel_format).ok_or(CardError::UnknownFormat)?;
        let two = info.num_planes == 2;
        self.framebuffers
            .insert_with(|id| Framebuffer {
                id,
                width: cmd.width,
                height: cmd.height,
                format,
                pitch: cmd.pitches[0],
                gem_handle: cmd.handles[0],
                offsets: [cmd.offsets[0], if two { cmd.offsets[1] } else { 0 }],
                chroma_pitch: if two { cmd.pitches[1] } else { 0 },
                modifier,
                bo: Some(FbBo { object, owner }),
                creator: None,
                #[cfg(feature = "intel")]
                intel: None,
                comm: maker_comm(),
            })
            .map_err(|()| CardError::OutOfMemory)
    }

    /// Native Intel discovery is separate from the generic legacy-copy formats.
    #[cfg(feature = "intel")]
    pub(crate) fn intel_primary_formats(&self) -> Option<&'static [u32]> {
        self.intel_xr30.then_some(&[0x34325258, 0x30335258])
    }

    /// ADDFB2 naming one of open `owner`'s Intel GEM handles: drm core's
    /// framebuffer_check and Linux intel_framebuffer_init, in their order.
    /// LINEAR and qualified Gen12/13/display14 no-DPT X (MTL Tile4) are taken; plane0
    /// has no offset. Linear pitch is64-byte aligned (4KiB past the plane's
    /// 128 KiB native limit) and at most 256 KiB; the object holds every
    /// line. Tiling is XR24 only: X pitch512/rows8, Tile4 pitch128/rows32.
    /// On native Xe (`xe`), an object not created SCANOUT may not be
    /// VM-bound and becomes SCANOUT (intel_fb_bo_framebuffer_init).
    #[cfg(feature = "intel")]
    pub fn addfb2_intel(
        &mut self,
        cmd: &crate::drm::fb_cmd::FbCmd,
        object: narf_lib::tcb_arena::TcbArc<crate::intel_gpu_gem::GemObject>,
        owner: u64,
        xe: bool,
    ) -> Result<u32, CardError> {
        use crate::drm::fb_cmd::{FB_INTERLACED, FB_MODIFIERS};
        // framebuffer_check.
        let modifier = if cmd.flags & FB_MODIFIERS != 0 {
            cmd.modifier[0]
        } else {
            0
        };
        if crate::intel_gpu_scanout::ccs::Ccs::is_ccs_modifier(modifier) {
            return self.addfb2_intel_ccs(cmd, object, owner, xe, modifier);
        }
        let x_tiled = modifier == crate::intel_gpu_scanout::X_TILED_MODIFIER && self.intel_x_tiled;
        let tile4 = modifier == crate::intel_gpu_scanout::TILE4_MODIFIER && self.intel_tile4;
        let tiled = x_tiled || tile4;
        if cmd.flags & !(FB_INTERLACED | FB_MODIFIERS) != 0
            || (modifier != 0 && !tiled)
            || (tiled && (cmd.flags & FB_INTERLACED != 0 || cmd.pixel_format != 0x3432_5258))
        {
            return Err(CardError::UnknownFormat);
        }
        let legacy = matches!(cmd.pixel_format, 0x3432_5258 | 0x3432_5241 | 0x3631_4752);
        let xr30 = cmd.pixel_format == 0x30335258;
        if xr30
            && (!self.intel_xr30
                || modifier != 0
                || cmd.flags & FB_INTERLACED != 0
                || !object.is_wc()
                || object.is_userptr()
                || object.is_vram())
        {
            return Err(CardError::UnknownFormat);
        }
        let format = PixelFormat::from_fourcc(cmd.pixel_format)
            .filter(|_| legacy || xr30)
            .ok_or(CardError::UnknownFormat)?;
        if cmd.width == 0 || cmd.height == 0 {
            return Err(CardError::InvalidDimensions);
        }
        let line = u64::from(cmd.width) * u64::from(format.cpp());
        if u64::from(cmd.pitches[0]) < line {
            return Err(CardError::InvalidDimensions);
        }
        // Unused planes carry nothing (checked when FB_MODIFIERS is set,
        // as older userspace left them uncleared).
        for i in 1..4 {
            if cmd.modifier[i] != 0
                || (cmd.flags & FB_MODIFIERS != 0
                    && (cmd.handles[i] != 0 || cmd.pitches[i] != 0 || cmd.offsets[i] != 0))
            {
                return Err(CardError::InvalidDimensions);
            }
        }
        // On integrated GPUs VRAM pages have no display-DMA backing here;
        // discrete Arc display (`intel_vram_scanout`) scans directly from VRAM.
        // A foreign dma-buf import (another card's memory or BAR) is scanned
        // out only by an integrated display: a discrete one pins to VRAM0
        // (`__xe_pin_fb_vma` -> `xe_bo_migrate`), which an sg BO cannot.
        if (object.is_vram() && !self.intel_vram_scanout)
            || (object.is_imported() && self.intel_vram_scanout)
        {
            return Err(CardError::InvalidDimensions);
        }
        if xe && !xr30 && !object.scanout() {
            // xe_display_bo_framebuffer_init sets FORCE_WC only on a BO it
            // owns: an sg import keeps its caching, so binding is no bar.
            if object.vm_bound() && !object.is_imported() {
                return Err(CardError::InvalidDimensions);
            }
            object.mark_scanout();
        }
        let pitch = cmd.pitches[0];
        const MAX_STRIDE: u32 = 256 * 1024; // intel_fb_max_stride, remapped
        const PLANE_STRIDE: u32 = 128 * 1024; // adl_plane_max_stride bytes
        let alignment = if tile4 {
            128
        } else if tiled {
            512
        } else if pitch > PLANE_STRIDE {
            4096
        } else {
            64
        };
        let tiled_stride_limit = self
            .intel_gen12_views
            .map_or(PLANE_STRIDE, crate::intel_gpu_scanout::gen12_max_stride);
        if pitch
            > (if tiled {
                tiled_stride_limit
            } else {
                MAX_STRIDE
            })
            || cmd.offsets[0] != 0
            || pitch % alignment != 0
            || (tiled && (!(4..=5120).contains(&cmd.width) || cmd.height > 4320))
        {
            return Err(CardError::InvalidDimensions);
        }
        let height = if tile4 {
            cmd.height.div_ceil(32) * 32
        } else if tiled {
            cmd.height.div_ceil(8) * 8
        } else {
            cmd.height
        };
        if u64::from(pitch) * u64::from(height) > object.size() {
            return Err(CardError::InvalidDimensions);
        }
        // A PXP-protected object (xe_bo_is_protected; only with
        // narf.intel.pxp=1) becomes a framebuffer only where PXP published
        // plane decryption for this card: its planes decrypt it, or scan it
        // out black once its key is stale (check_protection), in any layout
        // and format the plane takes, as Linux allows.
        if object.pxp_key() != 0 && !self.intel_pxp_planes {
            return Err(CardError::InvalidDimensions);
        }
        // XR30 refusals precede even the Xe framebuffer storage attribute.
        if xr30 && !object.scanout() {
            if !xe || object.vm_bound() {
                return Err(CardError::InvalidDimensions);
            }
            object.mark_scanout();
        }
        self.framebuffers
            .insert_with(|id| Framebuffer {
                id,
                width: cmd.width,
                height: cmd.height,
                format,
                pitch,
                gem_handle: cmd.handles[0],
                offsets: [0, 0],
                chroma_pitch: 0,
                modifier,
                bo: None,
                creator: None,
                intel: Some(IntelFb {
                    object,
                    owner,
                    ccs: None,
                }),
                comm: maker_comm(),
            })
            .map_err(|()| CardError::OutOfMemory)
    }

    /// [`Self::addfb2_intel`] for a compressed Tile4 modifier
    /// (`narf.intel.ccs=1`): `intel_framebuffer_init` with the modifier's
    /// CCS plane rules ([`crate::intel_gpu_scanout::ccs::check_planes`]),
    /// the Tile4 stride and size limits, every used plane carrying the same
    /// modifier, and the VRAM, import, SCANOUT and PXP rules of the plain
    /// path. The AUX and clear-colour planes are kept on the framebuffer.
    #[cfg(feature = "intel")]
    fn addfb2_intel_ccs(
        &mut self,
        cmd: &crate::drm::fb_cmd::FbCmd,
        object: narf_lib::tcb_arena::TcbArc<crate::intel_gpu_gem::GemObject>,
        owner: u64,
        xe: bool,
        modifier: u64,
    ) -> Result<u32, CardError> {
        use crate::drm::fb_cmd::FB_MODIFIERS;
        use crate::intel_gpu_scanout::ccs::{check_planes, Ccs, CcsRefusal};
        let display_ver = self.intel_ccs.ok_or(CardError::UnknownFormat)?;
        let ccs =
            Ccs::from_modifier(modifier, display_ver, xe).map_err(|_| CardError::UnknownFormat)?;
        if cmd.flags != FB_MODIFIERS
            || (1..4).any(|i| cmd.modifier[i] != if i < ccs.planes() { modifier } else { 0 })
        {
            return Err(CardError::UnknownFormat);
        }
        if !(4..=5120).contains(&cmd.width) || cmd.height == 0 || cmd.height > 4320 {
            return Err(CardError::InvalidDimensions);
        }
        let stride_limit = self
            .intel_gen12_views
            .map_or(128 * 1024, crate::intel_gpu_scanout::gen12_max_stride);
        if cmd.pitches[0] > stride_limit || cmd.pitches[0] < cmd.width * 4 {
            return Err(CardError::InvalidDimensions);
        }
        let planes = check_planes(
            ccs,
            cmd.pixel_format,
            cmd.height,
            cmd.handles,
            cmd.pitches,
            cmd.offsets,
            object.size(),
        )
        .map_err(|e| match e {
            CcsRefusal::Format | CcsRefusal::Modifier | CcsRefusal::Disabled => {
                CardError::UnknownFormat
            }
            CcsRefusal::Planes | CcsRefusal::Bounds => CardError::InvalidDimensions,
        })?;
        let format = PixelFormat::from_fourcc(cmd.pixel_format).ok_or(CardError::UnknownFormat)?;
        if (object.is_vram() && !self.intel_vram_scanout)
            || (object.is_imported() && self.intel_vram_scanout)
            || object.pxp_key() != 0
        {
            return Err(CardError::InvalidDimensions);
        }
        if xe && !object.scanout() {
            if object.vm_bound() && !object.is_imported() {
                return Err(CardError::InvalidDimensions);
            }
            object.mark_scanout();
        }
        self.framebuffers
            .insert_with(|id| Framebuffer {
                id,
                width: cmd.width,
                height: cmd.height,
                format,
                pitch: cmd.pitches[0],
                gem_handle: cmd.handles[0],
                offsets: [0, planes.aux.map_or(0, |(offset, _)| offset)],
                chroma_pitch: planes.aux.map_or(0, |(_, pitch)| pitch),
                modifier,
                bo: None,
                creator: None,
                intel: Some(IntelFb {
                    object,
                    owner,
                    ccs: Some(planes),
                }),
                comm: maker_comm(),
            })
            .map_err(|()| CardError::OutOfMemory)
    }

    /// CRTCs whose primary is a framebuffer open `owner` made.
    pub fn crtcs_showing_owner(&self, owner: u64) -> Vec<u32> {
        self.showing_owner(owner).collect()
    }

    /// File teardown snapshots native displays without allocating under the card lock.
    pub(crate) fn showing_owner(&self, owner: u64) -> impl Iterator<Item = u32> + '_ {
        self.crtcs
            .iter()
            .filter(move |c| {
                c.primary_fb
                    .and_then(|id| self.framebuffer(id).ok())
                    .is_some_and(|fb| fb.owner() == Some(owner))
            })
            .map(|c| c.id)
    }
    /// drm_fb_release for open `owner`: remove every framebuffer on its fb
    /// list, made from one of its GEM handles or through the generic ADDFB
    /// path, as RMFB does (turning off what shows it). A removed dumb
    /// buffer's backing waits in [`Card::take_released_backing`]. Returns
    /// how many went.
    pub fn release_file_framebuffers(&mut self, owner: u64) -> usize {
        self.release_some_framebuffers(owner, 0, usize::MAX).0
    }
    /// [`Self::release_file_framebuffers`] for up to `most` framebuffers after
    /// number `from`: how many went, and the number to go on from.
    pub(crate) fn release_some_framebuffers(
        &mut self,
        owner: u64,
        from: u32,
        most: usize,
    ) -> (usize, Option<u32>) {
        #[cfg(feature = "intel")]
        if self.intel_transaction {
            if !self.intel_deferred_owners.contains(&owner) {
                self.intel_deferred_owners.push(owner);
            }
            return (0, None);
        }
        let mut from = from;
        for gone in 0..most {
            let own = |fb: &Framebuffer| fb.owner() == Some(owner);
            let Some(id) = self.framebuffers.next_after(from, own).map(|fb| fb.id) else {
                return (gone, None);
            };
            if let Ok(Some(backing)) = self.rmfb(id) {
                self.free_later(backing);
            }
            from = id;
        }
        (most, Some(from))
    }
    /// The `(phys, order)` backings released framebuffers and dumb buffer
    /// handles left to free.
    pub fn take_released_backing(&mut self) -> narf_lib::tcb_map::TcbChunks<(u64, u8)> {
        core::mem::take(&mut self.released_backing)
    }

    #[cfg(feature = "intel")]
    pub(crate) fn intel_transaction_busy(&self) -> bool {
        self.intel_transaction
    }

    #[cfg(feature = "intel")]
    pub(crate) fn intel_begin_transaction(
        &mut self,
        open: u64,
    ) -> Result<(), narf_filesystem::FsError> {
        if !self.is_master(open) {
            return Err(narf_filesystem::FsError::PermissionDenied);
        }
        if self.intel_transaction {
            return Err(narf_filesystem::FsError::Busy);
        }
        self.intel_transaction = true;
        Ok(())
    }

    #[cfg(feature = "intel")]
    pub(crate) fn intel_owner_closed(&self, owner: u64) -> bool {
        self.intel_deferred_owners.contains(&owner)
    }

    #[cfg(feature = "intel")]
    pub(crate) fn intel_finish_transaction(&mut self) {
        self.intel_transaction = false;
        let owners = core::mem::take(&mut self.intel_deferred_owners);
        for owner in owners {
            self.release_file_framebuffers(owner);
        }
    }

    /// `AMDGPU_GEM_METADATA` SET on a dumb BO of this card: record its
    /// tiling flags, which a later ADDFB2 without modifiers converts
    /// (amdgpu_bo_set_tiling_flags). False for a handle that is not one of
    /// this card's BOs.
    pub fn set_bo_tiling(&mut self, gem_handle: u32, tiling_flags: u64, gfx12_dcc: bool) -> bool {
        if self.gem.lookup(gem_handle).is_none() {
            return false;
        }
        self.bo_tiling.remove(gem_handle);
        (tiling_flags == 0 && !gfx12_dcc)
            || self
                .bo_tiling
                .insert(gem_handle, (tiling_flags, gfx12_dcc))
                .is_ok()
    }

    /// Remove a previously registered framebuffer (RMFB), turning off any
    /// CRTC that still shows it. Drops the
    /// framebuffer's reference on its backing buffer; returns
    /// `Some((phys, order))` for the caller to buddy-free if that was the
    /// buffer's last reference.
    ///
    /// Linux equivalent: `drm_mode_rmfb`.
    /// `DRM_IOCTL_MODE_CLOSEFB` for open `owner`: the framebuffer leaves
    /// the file without disabling the planes that scan it (drm_mode_closefb).
    /// One nothing shows is removed now; one still shown stays, owned by no
    /// file, until [`Card::collect_closed_fbs`] finds it off screen.
    /// `UnknownFb` (→ ENOENT) for an id this open does not own.
    pub fn closefb(&mut self, fb_id: u32, owner: u64) -> Result<Option<(u64, u8)>, CardError> {
        if self.console_fb == Some(fb_id) {
            return Err(CardError::UnknownFb);
        }
        let fb = self.framebuffers.get(fb_id).ok_or(CardError::UnknownFb)?;
        if fb.owner().is_some_and(|o| o != owner) {
            return Err(CardError::UnknownFb);
        }
        if !self.fb_shown(fb_id) {
            return self.rmfb(fb_id);
        }
        if fb.bo.is_none() && fb.creator.is_none() {
            return Ok(None);
        }
        // A failed CLOSEFB must leave ownership intact so the fd can retry.
        self.closed_fbs
            .try_reserve(1)
            .map_err(|_| CardError::OutOfMemory)?;
        if let Some(fb) = self.framebuffers.get_mut(fb_id) {
            match fb.bo.as_mut() {
                Some(bo) => bo.owner = CLOSED_FB_OWNER,
                None if fb.creator.is_some() => fb.creator = Some(CLOSED_FB_OWNER),
                None => return Ok(None),
            }
            self.closed_fbs.push(fb_id);
        }
        Ok(None)
    }
    /// Whether a CRTC or native plane still scans framebuffer `fb_id`. A
    /// primary's framebuffer is its CRTC's `primary_fb`, which every path
    /// that changes it writes (atomic, SETCRTC, PAGE_FLIP); a native
    /// primary's own `fb_id` only mirrors the last atomic commit and is
    /// not consulted, or a framebuffer flipped away by a legacy ioctl
    /// would count as shown until the next atomic commit. An overlay's or
    /// a cursor plane's framebuffer is the plane's.
    pub fn fb_shown(&self, fb_id: u32) -> bool {
        self.crtcs.iter().any(|c| c.primary_fb == Some(fb_id))
            || self
                .native_planes
                .iter()
                .any(|p| p.primary_of.is_none() && p.fb_id == Some(fb_id))
    }
    /// Free closed framebuffers (CLOSEFB'd while shown) nothing scans any
    /// more: drm_mode_closefb drops the file's reference and the plane's
    /// goes when it shows something else, whatever the framebuffer is made
    /// of (a GEM buffer, a card-table dumb buffer or an import). Returns
    /// dumb backings to buddy-free.
    pub fn collect_closed_fbs(&mut self) -> Vec<(u64, u8)> {
        let mut freed = Vec::new();
        self.reap_closed_fbs(|phys, order| freed.push((phys, order)));
        freed
    }

    /// Keep the list's storage and hand backing pages directly to the
    /// caller. Reaping an old scanout cannot depend on a new allocation.
    pub(crate) fn reap_closed_fbs(&mut self, mut free: impl FnMut(u64, u8)) {
        let mut i = 0;
        while i < self.closed_fbs.len() {
            let id = self.closed_fbs[i];
            if self.fb_shown(id) {
                i += 1;
                continue;
            }
            self.closed_fbs.swap_remove(i);
            if let Ok(Some((phys, order))) = self.rmfb(id) {
                free(phys, order);
            }
        }
    }

    /// drm_client_modeset_commit for the console (lastclose with no master):
    /// CRTC `crtc` shows the kernel console framebuffer, created on first
    /// use at the CRTC's size.
    pub fn show_console(&mut self, crtc: u32) {
        let Some(mode) = self
            .crtcs
            .iter()
            .find(|c| c.id == crtc && c.primary_fb.is_none())
            .and_then(|c| c.mode)
        else {
            return;
        };
        let fits = |fb: &Framebuffer| fb.width == mode.width && fb.height == mode.height;
        let id = match self
            .console_fb
            .filter(|&id| self.framebuffer(id).is_ok_and(fits))
        {
            Some(id) => id,
            None => {
                let Ok(id) = self.framebuffers.insert_with(|id| Framebuffer {
                    id,
                    width: mode.width,
                    height: mode.height,
                    format: PixelFormat::Xrgb8888,
                    pitch: mode.width * 4,
                    gem_handle: 0,
                    offsets: [0; 2],
                    chroma_pitch: 0,
                    modifier: 0,
                    bo: None,
                    creator: None,
                    #[cfg(feature = "intel")]
                    intel: None,
                    comm: maker_comm(),
                }) else {
                    return;
                };
                self.console_fb = Some(id);
                id
            }
        };
        if let Ok(c) = self.crtc_mut(crtc) {
            c.primary_fb = Some(id);
            // drm_client_modeset_commit: the console framebuffer whole at
            // the mode, from its origin.
            c.x = 0;
            c.y = 0;
        }
        self.set_primary_placement(crtc, None);
    }

    pub fn rmfb(&mut self, fb_id: u32) -> Result<Option<(u64, u8)>, CardError> {
        if self.console_fb == Some(fb_id) {
            return Err(CardError::UnknownFb);
        }
        let fb = self
            .framebuffers
            .remove(fb_id)
            .ok_or(CardError::UnknownFb)?;
        let mut disabled = Vec::new();
        // drm_framebuffer_remove: a plane still scanning this framebuffer is
        // disabled, and with the primary plane its CRTC (atomic_remove_fb
        // also clears the CRTC's mode).
        for crtc in self
            .crtcs
            .iter_mut()
            .filter(|c| c.primary_fb == Some(fb_id))
        {
            crtc.primary_fb = None;
            crtc.enabled = false;
            crtc.mode = None;
            disabled.push(crtc.id);
        }
        // atomic_remove_fb (amdgpu cannot keep an active CRTC without its
        // primary): the CRTC is disabled and its connectors detached.
        for e in self
            .encoders
            .iter_mut()
            .filter(|e| e.crtc_id.is_some_and(|c| disabled.contains(&c)))
        {
            e.crtc_id = None;
        }
        self.update_legacy_modeset_state();
        self.primary_placements
            .retain(|(id, _)| !disabled.contains(id));
        // A native primary's rectangles end with its framebuffer too: the
        // CRTC's next primary is not shown where the removed one sat.
        for p in self
            .native_planes
            .iter_mut()
            .filter(|p| p.primary_of.is_some_and(|c| disabled.contains(&c)))
        {
            p.placed = false;
        }
        for crtc in disabled {
            self.set_committed_mode(crtc, None);
        }
        for p in self
            .native_planes
            .iter_mut()
            .filter(|p| p.fb_id == Some(fb_id))
        {
            p.fb_id = None;
            p.crtc_id = None;
        }
        // A GEM buffer's reference goes with the framebuffer; a scanout pin
        // (amdgpu_dm_plane_helper_prepare_fb's) keeps it while fetched. Its
        // handle names no dumb buffer or import of this card.
        if fb.gem_owner().is_some() {
            return Ok(None);
        }
        let freed = self.remove_dumb_backing(fb.gem_handle);
        if freed.is_none() {
            self.remove_virtgpu_import(fb.gem_handle);
        }
        Ok(freed)
    }

    /// Record `open` as the maker of framebuffer `fb_id` (generic ADDFB).
    pub fn set_fb_creator(&mut self, fb_id: u32, open: u64) {
        if let Some(fb) = self.framebuffers.get_mut(fb_id) {
            fb.creator = Some(open);
        }
    }
    /// Look up a framebuffer by id.
    pub fn framebuffer(&self, fb_id: u32) -> Result<&Framebuffer, CardError> {
        self.framebuffers.get(fb_id).ok_or(CardError::UnknownFb)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A dumb buffer whose last GEM/fb reference is dropped (GEM_CLOSE /
    /// DESTROY_DUMB / RMFB) while a userspace mmap of it is STILL live must not
    /// return its frames to the buddy: `free_pages` bypasses the rmap check, so a
    /// still-mapped frame recycles into an unrelated allocation (a filesystem
    /// page cache was the observed victim) and corrupts the desktop. Freeing must
    /// be DEFERRED until no reverse-map owner remains.
    fn smoke_dumb_backing_defers_free_while_mapped() -> TestResult {
        narf_memory::rmap::__reset_for_test();
        let mut card = Card::new("test", "test", (1, 0, 0));
        let phys = 0x40_000u64; // synthetic, page-aligned, nonzero
        let order = 2u8; // 16 KiB — cursor-sized
        let byte_len = (1usize << order) * 4096;
        let handle = match card.register_dumb_backing(phys, byte_len, order) {
            Ok(h) => h,
            Err(_) => return TestResult::Fail("register_dumb_backing failed"),
        };
        // Simulate a live userspace mapping of the first backing page.
        let root = narf_memory::PhysAddr::new(0x1000);
        let va = narf_memory::VirtAddr::new(0x4000_0000);
        narf_memory::rmap::add(narf_memory::PhysAddr::new(phys), root, va);
        // GEM_CLOSE / DESTROY_DUMB while mapped: must DEFER (no frames returned).
        if card.remove_dumb_backing(handle).is_some() {
            narf_memory::rmap::remove(narf_memory::PhysAddr::new(phys), root, va);
            narf_memory::rmap::__reset_for_test();
            return TestResult::Fail("freed a dumb buffer while a user PTE still mapped it");
        }
        // The mapping is torn down (munmap): the deferred free must now proceed
        // on the next drop (the mmap lifetime's release calls back in here).
        narf_memory::rmap::remove(narf_memory::PhysAddr::new(phys), root, va);
        let out = card.remove_dumb_backing(handle);
        narf_memory::rmap::__reset_for_test();
        match out {
            Some((p, o)) if p == phys && o == order => TestResult::Pass,
            Some(_) => TestResult::Fail("deferred free returned the wrong phys/order"),
            None => TestResult::Fail("deferred free never proceeded after unmap"),
        }
    }
    kernel_test_in!(
        "drivers/gpu/drm/card",
        smoke_dumb_backing_defers_free_while_mapped
    );

    /// Baseline: an UNMAPPED dumb buffer frees immediately when its last
    /// reference drops — the defer guard must not withhold a genuinely free
    /// buffer.
    fn smoke_dumb_backing_frees_when_unmapped() -> TestResult {
        narf_memory::rmap::__reset_for_test();
        let mut card = Card::new("test", "test", (1, 0, 0));
        let phys = 0x50_000u64;
        let order = 0u8;
        let handle = match card.register_dumb_backing(phys, 4096, order) {
            Ok(h) => h,
            Err(_) => return TestResult::Fail("register_dumb_backing failed"),
        };
        // No rmap owner → the last-ref drop frees immediately.
        match card.remove_dumb_backing(handle) {
            Some((p, o)) if p == phys && o == order => TestResult::Pass,
            _ => TestResult::Fail("unmapped dumb buffer did not free on last ref"),
        }
    }
    kernel_test_in!(
        "drivers/gpu/drm/card",
        smoke_dumb_backing_frees_when_unmapped
    );

    /// A ticket whose flip has not completed `FLIP_STALL_NS` after it
    /// became the oldest pending one is reported once, however many
    /// commits queue behind it; when it completes after all, that is
    /// reported with its whole wait, and the next ticket's wait starts
    /// there.
    fn flip_log_reports_a_stalled_ticket_once_and_its_recovery() -> TestResult {
        const S: u64 = FLIP_STALL_NS;
        let mut log = FlipLog::new();
        if log.stalled(10 * S, S).is_some() {
            return TestResult::Fail("stall with nothing submitted");
        }
        let a = log.reserve_at(1_000);
        if log.stalled(1_000 + S - 1, S).is_some() {
            return TestResult::Fail("stall before the flip is overdue");
        }
        if log.stalled(1_000 + S, S) != Some((a, S)) {
            return TestResult::Fail("overdue flip not reported");
        }
        let b = log.reserve_at(1_000 + S);
        if log.stalled(1_000 + 2 * S, S).is_some() || log.take_recovered().is_some() {
            return TestResult::Fail("stall reported twice");
        }
        log.complete(
            a,
            FlipStamp {
                ns: 1_000 + 3 * S,
                sequence: 1,
            },
        );
        if log.take_recovered() != Some((a, 3 * S)) || log.take_recovered().is_some() {
            return TestResult::Fail("late completion not reported once");
        }
        // The ticket queued behind it has waited since that completion.
        if log.stalled(1_000 + 4 * S - 1, S).is_some()
            || log.stalled(1_000 + 4 * S, S) != Some((b, S))
        {
            return TestResult::Fail("next ticket's wait");
        }
        log.complete_all(1_000 + 5 * S);
        if log.take_recovered() != Some((b, 2 * S)) || log.stalled(u64::MAX, S).is_some() {
            return TestResult::Fail("completed log still stalled");
        }
        // A flip on time is never reported.
        let c = log.reserve_at(1_000 + 9 * S);
        log.complete(
            c,
            FlipStamp {
                ns: 1_000 + 9 * S + 16_000_000,
                sequence: 2,
            },
        );
        if log.take_recovered().is_some() || log.stalled(u64::MAX, S).is_some() {
            return TestResult::Fail("a flip on time was reported");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/drm/card",
        flip_log_reports_a_stalled_ticket_once_and_its_recovery
    );

    /// Where a poller waits on a flip event, an overdue flip is logged
    /// and the display driver's reporter is asked for its state, once.
    fn overdue_flip_is_reported_to_the_display_driver_once() -> TestResult {
        use core::sync::atomic::{AtomicU32, Ordering};
        static CALLS: AtomicU32 = AtomicU32::new(0);
        fn report(display: u8) {
            if display == 2 {
                CALLS.fetch_add(1, Ordering::AcqRel);
            }
        }
        CALLS.store(0, Ordering::Release);
        let previous = set_flip_stall_reporter(Some(report));
        let now = narf_time::wall::monotonic_ns().max(3 * FLIP_STALL_NS);
        // Display 2's log: nothing else in the test image presents there.
        let ticket = {
            let mut log = flips(2).lock();
            log.complete_all(now - 2 * FLIP_STALL_NS);
            let _ = log.take_recovered();
            log.reserve_at(now - 2 * FLIP_STALL_NS)
        };
        note_flip_stalls(now);
        note_flip_stalls(now + 1);
        let once = CALLS.load(Ordering::Acquire) == 1;
        complete_flip_ticket(2, Some(ticket));
        note_flip_stalls(now + 2);
        let recovered = flips(2).lock().take_recovered().is_none();
        set_flip_stall_reporter(previous);
        if !once {
            return TestResult::Fail("overdue flip not reported to the driver exactly once");
        }
        if !recovered || CALLS.load(Ordering::Acquire) != 1 {
            return TestResult::Fail("late completion not consumed, or reported as a stall");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/drm/card",
        overdue_flip_is_reported_to_the_display_driver_once
    );

    /// drm_mode_closefb on a framebuffer of a card-table dumb buffer (one
    /// made through the generic ADDFB path, which has no per-open GEM
    /// buffer): while a plane scans it, it stays, owned by no file; once
    /// the plane has moved on, it and its backing go, as the framebuffer's
    /// last reference drops in drm_framebuffer_put.
    fn closed_dumb_framebuffer_goes_once_off_screen() -> TestResult {
        narf_memory::rmap::__reset_for_test();
        const OPEN: u64 = 7;
        let mut card = Card::new("test", "test", (1, 0, 0));
        card.crtcs.push(Crtc {
            id: 11,
            mode: Some(crate::Mode {
                width: 64,
                height: 16,
                refresh_hz: 60,
                bpp: 32,
            }),
            enabled: true,
            primary_fb: None,
            x: 0,
            y: 0,
        });
        let phys = 0x60_000u64;
        let Ok(handle) = card.register_dumb_backing(phys, 4096, 0) else {
            return TestResult::Fail("register_dumb_backing failed");
        };
        let Ok(fb) = card.addfb2(64, 16, 0x3432_5258, 256, handle) else {
            return TestResult::Fail("ADDFB2 of a dumb buffer failed");
        };
        card.set_fb_creator(fb, OPEN);
        card.crtcs[0].primary_fb = Some(fb);
        // GEM_CLOSE: the framebuffer keeps the buffer.
        if card.remove_dumb_backing(handle).is_some() {
            return TestResult::Fail("GEM_CLOSE freed a buffer its framebuffer holds");
        }
        if card.closefb(fb, OPEN) != Ok(None) || card.framebuffer(fb).is_err() {
            return TestResult::Fail("CLOSEFB of a shown framebuffer removed it");
        }
        if !card.collect_closed_fbs().is_empty() || card.framebuffer(fb).is_err() {
            return TestResult::Fail("a closed framebuffer went while still on screen");
        }
        // The plane shows something else: nothing scans the closed one.
        card.crtcs[0].primary_fb = None;
        let freed = card.collect_closed_fbs();
        if card.framebuffer(fb).is_ok() {
            return TestResult::Fail("a closed dumb framebuffer stayed after leaving the screen");
        }
        if freed != [(phys, 0)] || card.dumb_backing(handle).is_some() {
            return TestResult::Fail("a closed dumb framebuffer's backing was not returned");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/drm/card",
        closed_dumb_framebuffer_goes_once_off_screen
    );

    /// ADDFB2 of an Intel GEM handle follows drm's framebuffer_check and
    /// Linux intel_framebuffer_init in order: LINEAR 8888/565 only, no
    /// plane-0 offset, a 64-byte aligned pitch (4 KiB past the plane's
    /// 128 KiB limit) of at most 256 KiB, every line inside the object, and
    /// unused planes empty. On native Xe a VM-bound object not created
    /// SCANOUT is refused (intel_fb_bo_framebuffer_init); otherwise it
    /// becomes SCANOUT. An open's framebuffers leave with it.
    #[cfg(feature = "intel")]
    fn smoke_intel_framebuffers_follow_intel_framebuffer_init() -> TestResult {
        use crate::drm::fb_cmd::{FbCmd, FB_MODIFIERS};
        use crate::intel_gpu_gem::GemState;
        let gem = GemState::new();
        let create = |size| {
            let mut handle = 0;
            gem.create(size, |h, _| {
                handle = h;
                Ok(())
            })
            .unwrap();
            handle
        };
        let (handle, other) = (create(1 << 20), create(1 << 20));
        let object = gem.object(handle).unwrap();
        let cmd = |width, height, pitch| {
            let mut cmd = FbCmd {
                width,
                height,
                pixel_format: 0x3432_5258, // XR24
                ..Default::default()
            };
            cmd.handles[0] = handle;
            cmd.pitches[0] = pitch;
            cmd
        };
        let mut card = Card::new("test", "test", (1, 0, 0));
        let mut refused = |cmd: FbCmd, error: CardError| {
            card.addfb2_intel(&cmd, object.clone(), 7, false) == Err(error)
        };
        let mut nv12 = cmd(256, 256, 1024);
        nv12.pixel_format = 0x3231_564e;
        let mut tiled = cmd(256, 256, 1024);
        tiled.flags = FB_MODIFIERS;
        tiled.modifier[0] = 0x0100_0000_0000_0001; // I915_FORMAT_MOD_X_TILED
        let mut offset = cmd(256, 256, 1024);
        offset.offsets[0] = 64;
        let mut stray = cmd(256, 256, 1024);
        stray.flags = FB_MODIFIERS;
        stray.handles[1] = handle;
        let checks = [
            refused(nv12, CardError::UnknownFormat),
            refused(tiled, CardError::UnknownFormat),
            refused(cmd(0, 256, 1024), CardError::InvalidDimensions),
            refused(cmd(256, 256, 512), CardError::InvalidDimensions), // < a line
            refused(cmd(256, 256, 1056), CardError::InvalidDimensions), // 64 B
            refused(offset, CardError::InvalidDimensions),
            refused(stray, CardError::InvalidDimensions),
            refused(cmd(256, 1, 256 * 1024 + 4096), CardError::InvalidDimensions),
            refused(cmd(256, 1, 128 * 1024 + 1024), CardError::InvalidDimensions), // 4 KiB
            refused(cmd(256, 1100, 1024), CardError::InvalidDimensions),           // > object
        ];
        if checks.contains(&false) {
            return TestResult::Fail("an Intel framebuffer Linux refuses was accepted");
        }
        // Pre-modifier userspace may leave unused plane fields uncleared.
        let mut legacy = cmd(256, 256, 1024);
        legacy.handles[1] = handle;
        let ids = [
            card.addfb2_intel(&legacy, object.clone(), 7, false),
            card.addfb2_intel(&cmd(256, 1, 128 * 1024 + 4096), object.clone(), 7, false),
            card.addfb2_intel(&cmd(256, 256, 1024), object.clone(), 8, false),
        ];
        let [Ok(a), Ok(_), Ok(c)] = ids else {
            return TestResult::Fail("a valid Intel framebuffer was refused");
        };
        let fb = card.framebuffer(a).unwrap();
        if fb.gem_owner() != Some(7) || fb.bo.is_some() || fb.modifier != 0 {
            return TestResult::Fail("Intel framebuffer recorded the wrong buffer");
        }
        // drm_fb_release: only the closing open's framebuffers go.
        if card.release_file_framebuffers(7) != 2 || card.framebuffer(c).is_err() {
            return TestResult::Fail("fb release removed the wrong framebuffers");
        }
        if card.rmfb(c) != Ok(None) {
            return TestResult::Fail("RMFB of an Intel framebuffer freed card backing");
        }

        // Xe: a VM-bound object not created SCANOUT cannot become one.
        let bound = gem.object(other).unwrap();
        let mut state = crate::intel_gpu_xe_vm::State {
            mappings: narf_lib::tcb_arena::TcbVec::new(),
            active: narf_lib::tcb_arena::TcbVec::new(),
        };
        state.publish(
            alloc::vec![crate::intel_gpu_exec::VmMapping {
                object: Some(bound.clone()),
                va: 0x10000,
                offset: 0,
                length: 4096,
                writable: true,
                dumpable: false,
                dontneed: false,
                pat: 3,
            }]
            .into(),
        );
        let mut bound_cmd = cmd(256, 256, 1024);
        bound_cmd.handles[0] = other;
        if card.addfb2_intel(&bound_cmd, bound.clone(), 7, true)
            != Err(CardError::InvalidDimensions)
            || bound.scanout()
        {
            return TestResult::Fail("Xe accepted a VM-bound non-scanout framebuffer");
        }
        // i915 has no such rule; once unbound, Xe makes it SCANOUT.
        if card
            .addfb2_intel(&bound_cmd, bound.clone(), 7, false)
            .is_err()
        {
            return TestResult::Fail("i915 refused a VM-bound framebuffer");
        }
        drop(state);
        if bound.vm_bound()
            || card
                .addfb2_intel(&bound_cmd, bound.clone(), 7, true)
                .is_err()
            || !bound.scanout()
        {
            return TestResult::Fail("an unbound object did not become a scanout");
        }
        // A SCANOUT object stays admissible while bound.
        let mut state = crate::intel_gpu_xe_vm::State {
            mappings: narf_lib::tcb_arena::TcbVec::new(),
            active: narf_lib::tcb_arena::TcbVec::new(),
        };
        state.publish(
            alloc::vec![crate::intel_gpu_exec::VmMapping {
                object: Some(bound.clone()),
                va: 0x10000,
                offset: 0,
                length: 4096,
                writable: true,
                dumpable: false,
                dontneed: false,
                pat: 3,
            }]
            .into(),
        );
        if card
            .addfb2_intel(&bound_cmd, bound.clone(), 7, true)
            .is_err()
        {
            return TestResult::Fail("Xe refused a bound SCANOUT framebuffer");
        }
        drop(state);
        TestResult::Pass
    }
    #[cfg(feature = "intel")]
    kernel_test_in!(
        "drivers/gpu/drm/card",
        smoke_intel_framebuffers_follow_intel_framebuffer_init
    );

    /// The scanout copy reads each line across the object's scattered pages
    /// and never past the object's end.
    #[cfg(feature = "intel")]
    fn smoke_intel_framebuffer_row_copy_spans_pages() -> TestResult {
        let gem = crate::intel_gpu_gem::GemState::new();
        let mut handle = 0;
        gem.create(3 * 4096, |h, _| {
            handle = h;
            Ok(())
        })
        .unwrap();
        let object = gem.object(handle).unwrap();
        let pattern: Vec<u8> = (0..3 * 4096u32).map(|i| (i * 7 + i / 4096) as u8).collect();
        if object.write(0, &pattern).is_err() {
            return TestResult::Fail("fixture write failed");
        }
        let pages: Vec<u64> = object.pages().collect();
        let pitch = 4160; // 64-byte aligned, crossing every page boundary
        let mut line = alloc::vec![0u8; pitch as usize];
        for (row, want) in [(0u32, 4160usize), (1, 4160), (2, 3 * 4096 - 2 * 4160)] {
            line.fill(0xee);
            // SAFETY: the object's frames are retained by `object`; `line`
            // holds `pitch` bytes.
            let copied = unsafe {
                crate::drm_ioctl_bridge::copy_object_row(
                    &pages,
                    object.size(),
                    pitch,
                    row,
                    line.as_mut_ptr(),
                    pitch as usize,
                )
            };
            let start = (row * pitch) as usize;
            if copied != want || line[..want] != pattern[start..start + want] {
                return TestResult::Fail("row copy lost bytes across a page boundary");
            }
            if line[want..].iter().any(|b| *b != 0xee) {
                return TestResult::Fail("row copy read past the object's end");
            }
        }
        TestResult::Pass
    }
    #[cfg(feature = "intel")]
    kernel_test_in!(
        "drivers/gpu/drm/card",
        smoke_intel_framebuffer_row_copy_spans_pages
    );

    #[derive(Default)]
    struct WakeCount(core::sync::atomic::AtomicUsize);

    impl alloc::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting_waker() -> (Arc<WakeCount>, core::task::Waker) {
        let count = Arc::new(WakeCount::default());
        (count.clone(), core::task::Waker::from(count))
    }

    /// Run due timers until `done`, as executor rounds do while a task
    /// parks; give up after `ns`.
    fn run_timers_until(mut done: impl FnMut() -> bool, ns: u64) -> bool {
        let deadline = narf_time::Deadline::after_ns(ns);
        loop {
            if done() {
                return true;
            }
            if deadline.expired() {
                return done();
            }
            let _ = narf_time::hrtimer::hrtimer_run_softirq();
            core::hint::spin_loop();
        }
    }

    const POLLER: u64 = 0xE7E7_0001;

    /// Run `attempt` until it gives a verdict. Its event is a few
    /// milliseconds ahead on the real clock, and a host that does not run
    /// this CPU for that long makes it due, rightly, before the poller
    /// arms. That says nothing about the wait, so `None` starts it over.
    fn until_armed_in_time(attempt: fn() -> Option<TestResult>) -> TestResult {
        for _ in 0..64 {
            if let Some(result) = attempt() {
                return result;
            }
        }
        TestResult::Fail("the event was due before every attempt to arm")
    }

    /// A simulated vblank's flip event (vkms: `vkms_vblank_simulate`, an
    /// hrtimer) wakes its poller when the vblank comes, and not before.
    fn event_wait_wakes_a_poller_at_the_simulated_vblank() -> TestResult {
        until_armed_in_time(simulated_vblank_wake)
    }

    fn simulated_vblank_wake() -> Option<TestResult> {
        let wait = DrmEventWait::new();
        let mut queue = DrmEventQueue::with_wait(wait.clone());
        let at = narf_time::wall::monotonic_ns() + 2_000_000;
        let queued = queue.push(QueuedEvent {
            deliver_at_ns: at,
            wait: Wait::Time,
            bytes: [0; 32],
        });
        if queued.is_err() {
            return Some(TestResult::Fail("simulated-vblank event not queued"));
        }
        let (count, waker) = counting_waker();
        let level = || queue.poll(narf_time::wall::monotonic_ns()).0;
        if wait
            .queue()
            .arm(POLLER, EVENT_READY, &waker, level)
            .is_ready()
        {
            wait.queue().disarm(POLLER);
            if narf_time::wall::monotonic_ns() >= at {
                return None;
            }
            return Some(TestResult::Fail("event readable before its vblank"));
        }
        let woke = run_timers_until(|| count.0.load(Ordering::SeqCst) != 0, 1_000_000_000);
        let now = narf_time::wall::monotonic_ns();
        wait.queue().disarm(POLLER);
        if !woke {
            return Some(TestResult::Fail("no wake at the simulated vblank"));
        }
        if now < at || queue.poll(now).0 != EVENT_READY {
            return Some(TestResult::Fail("woken before the event was readable"));
        }
        Some(TestResult::Pass)
    }
    kernel_test_in!(
        "drivers/gpu/drm/event_wait",
        event_wait_wakes_a_poller_at_the_simulated_vblank
    );

    /// Start of the fixture CRTC's timing, and its frame time.
    static VBLANK_BASE_NS: AtomicU64 = AtomicU64::new(0);
    const VBLANK_PERIOD_NS: u64 = 1_000_000;

    /// A driver vblank clock extrapolated from the timing generator, as
    /// amdgpu's is: the count at any instant follows from the frame time.
    fn extrapolated_vblank(_crtc: u32) -> Option<VblankTime> {
        let base = VBLANK_BASE_NS.load(Ordering::Acquire);
        let count = narf_time::wall::monotonic_ns().saturating_sub(base) / VBLANK_PERIOD_NS;
        let start_ns = base + count * VBLANK_PERIOD_NS;
        Some(VblankTime {
            count,
            start_ns,
            ns: start_ns + VBLANK_PERIOD_NS / 10,
            period_ns: VBLANK_PERIOD_NS,
        })
    }

    /// A WAIT_VBLANK / QUEUE_SEQUENCE event wakes its poller when the
    /// vblank count it waits for begins (`drm_handle_vblank` →
    /// `drm_handle_vblank_events`), with the event readable at that wake.
    fn event_wait_wakes_a_poller_at_the_vblank_count() -> TestResult {
        until_armed_in_time(vblank_count_wake)
    }

    fn vblank_count_wake() -> Option<TestResult> {
        VBLANK_BASE_NS.store(narf_time::wall::monotonic_ns(), Ordering::Release);
        let Some(clock) = extrapolated_vblank(0) else {
            return Some(TestResult::Fail("fixture vblank clock stopped"));
        };
        let target = clock.count + 3;
        let wait = DrmEventWait::new();
        let mut queue = DrmEventQueue::with_wait(wait.clone());
        let queued = queue.push(QueuedEvent {
            deliver_at_ns: 0,
            wait: Wait::Vblank {
                source: extrapolated_vblank,
                crtc_id: 7,
                target,
                sequence: false,
            },
            bytes: [0; 32],
        });
        if queued.is_err() {
            return Some(TestResult::Fail("vblank event not queued"));
        }
        let (count, waker) = counting_waker();
        let level = || queue.poll(narf_time::wall::monotonic_ns()).0;
        if wait
            .queue()
            .arm(POLLER, EVENT_READY, &waker, level)
            .is_ready()
        {
            wait.queue().disarm(POLLER);
            if extrapolated_vblank(0).is_some_and(|t| t.count >= target) {
                return None;
            }
            return Some(TestResult::Fail("event readable before its vblank count"));
        }
        let woke = run_timers_until(|| count.0.load(Ordering::SeqCst) != 0, 1_000_000_000);
        let now = narf_time::wall::monotonic_ns();
        wait.queue().disarm(POLLER);
        if !woke {
            return Some(TestResult::Fail("no wake at the vblank count"));
        }
        if queue.poll(now).0 != EVENT_READY {
            return Some(TestResult::Fail("woken before the vblank count began"));
        }
        Some(TestResult::Pass)
    }
    kernel_test_in!(
        "drivers/gpu/drm/event_wait",
        event_wait_wakes_a_poller_at_the_vblank_count
    );

    /// Only the flip the front event waits for wakes the file, and reading
    /// that event points the wait at the next one.
    fn event_wait_follows_the_front_flip_event() -> TestResult {
        let wait = DrmEventWait::new();
        let _registration = DrmEventWait::register(&wait);
        let mut queue = DrmEventQueue::with_wait(wait.clone());
        let mut card = Card::new("test", "test", (1, 0, 0));
        // Display 2's log: nothing else in the test image presents there.
        let (first, second) = {
            let mut log = flips(2).lock();
            (log.reserve(), log.reserve())
        };
        if card
            .queue_hw_flip_event(&mut queue, 1, 9, 2, first)
            .is_err()
            || card
                .queue_hw_flip_event(&mut queue, 2, 9, 2, second)
                .is_err()
        {
            return TestResult::Fail("flip events not queued");
        }
        let (count, waker) = counting_waker();
        let wakes = || count.0.load(Ordering::SeqCst);
        let _ = wait
            .queue()
            .arm_persistent(POLLER, EVENT_READY, &waker, || 0);
        let result = (|| {
            let other = flips(1).lock().reserve();
            complete_flip_ticket(1, Some(other));
            if wakes() != 0 {
                return TestResult::Fail("another display's flip woke the file");
            }
            complete_flip_ticket(2, Some(first));
            if wakes() != 1 {
                return TestResult::Fail("the front event's flip did not wake the file once");
            }
            let mut buf = [0u8; 32];
            if queue.read_deliverable_event(narf_time::wall::monotonic_ns(), &mut buf) != Some(32)
                || queue.poll(narf_time::wall::monotonic_ns()).0 != 0
                || wakes() != 1
            {
                return TestResult::Fail(
                    "reading the first event did not leave the second pending",
                );
            }
            complete_flip_ticket(2, Some(second));
            if wakes() != 2 {
                return TestResult::Fail("the next front event's flip did not wake the file");
            }
            TestResult::Pass
        })();
        wait.queue().disarm(POLLER);
        result
    }
    kernel_test_in!(
        "drivers/gpu/drm/event_wait",
        event_wait_follows_the_front_flip_event
    );

    /// A closed file's wait leaves the flip logs' wake list, and its
    /// registration releases the reference the list held.
    fn event_wait_leaves_the_flip_wake_list_on_close() -> TestResult {
        let wait = DrmEventWait::new();
        let registration = DrmEventWait::register(&wait);
        let listed = EVENT_WAITS
            .lock()
            .iter()
            .any(|w| narf_lib::tcb_arena::TcbArc::ptr_eq(w, &wait));
        drop(registration);
        let gone = !EVENT_WAITS
            .lock()
            .iter()
            .any(|w| narf_lib::tcb_arena::TcbArc::ptr_eq(w, &wait));
        if !listed || !gone || narf_lib::tcb_arena::TcbArc::strong_count(&wait) != 1 {
            return TestResult::Fail("event wait not added to and removed from the wake list");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/drm/event_wait",
        event_wait_leaves_the_flip_wake_list_on_close
    );

    /// An Intel flip latched by the display worker publishes its event
    /// readable, and the publication wakes the file's poller.
    #[cfg(feature = "intel")]
    fn intel_flip_reservation_completion_wakes_the_poller() -> TestResult {
        let wait = DrmEventWait::new();
        let queue = Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
            DrmEventQueue::with_wait(wait.clone()),
        ));
        let Ok(reservation) = FlipEventReservation::reserve(&queue) else {
            return TestResult::Fail("flip event space not reserved");
        };
        let (count, waker) = counting_waker();
        let level = || queue.lock().poll(narf_time::wall::monotonic_ns()).0;
        if wait
            .queue()
            .arm(POLLER, EVENT_READY, &waker, level)
            .is_ready()
        {
            wait.queue().disarm(POLLER);
            return TestResult::Fail("reserved event readable before its latch");
        }
        let now = narf_time::wall::monotonic_ns();
        reservation.complete(
            0x1A7C,
            9,
            FlipStamp {
                ns: now,
                sequence: 3,
            },
        );
        let woke = count.0.load(Ordering::SeqCst) != 0;
        wait.queue().disarm(POLLER);
        if !woke {
            return TestResult::Fail("latched flip's event did not wake the poller");
        }
        if queue.lock().poll(now).0 != EVENT_READY {
            return TestResult::Fail("latched flip's event not readable");
        }
        TestResult::Pass
    }
    #[cfg(feature = "intel")]
    kernel_test_in!(
        "drivers/gpu/drm/event_wait",
        intel_flip_reservation_completion_wakes_the_poller
    );
}
