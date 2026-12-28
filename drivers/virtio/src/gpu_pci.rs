// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! virtio-gpu over modern virtio-PCI transport (VirtIO 1.2 §5.7).
//!   <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>
//!
//! Modern virtio-gpu PCI device id: `0x1040 + 16 = 0x1050`. Two
//! virtqueues:
//!   * `queue 0` — controlQ: command submission (request +
//!     response chained descriptor pair).
//!   * `queue 1` — cursorQ: rare cursor updates. Reserved for a
//!     follow-up; this driver brings it up enough to pass DRIVER_OK
//!     but doesn't use it.
//!
//! M0 surface:
//!   * Bring-up + feature negotiation.
//!   * GET_DISPLAY_INFO → cache scanout 0's resolution.
//!   * RESOURCE_CREATE_2D + ATTACH_BACKING + SET_SCANOUT for one
//!     contiguous DMA-backed scanout buffer.
//!   * TRANSFER_TO_HOST_2D + RESOURCE_FLUSH after a draw.
//!   * Returns a `narf_graphics::Framebuffer` view over the DMA
//!     buffer so the same drawing primitives that ran on bochs
//!     work here without changes.
//!
//! Scanout setup remains synchronous, but fenced VirGL submissions use the
//! controlq MSI-X vector to park their userspace waiter until a completion is
//! available. The small 2D setup path can retain its straightforward polled
//! round trips without making a compositor's rendering thread busy-spin.

use core::sync::atomic::{compiler_fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_graphics::Framebuffer;
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::pci::{
    discover, map_cap, VirtioCaps, VirtioPciError, VirtioRegion, CC_DEVICE_STATUS, CC_QUEUE_SELECT,
    CC_QUEUE_SIZE,
};
use crate::queue::{VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};
use crate::req_gate::ReqGate;
use crate::sleep::{park, unpark, Calls, Parked, QueueSlot};
use crate::{
    VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
};

pub const VIRTIO_GPU_PCI_VENDOR: u16 = 0x1AF4;
/// Modern transitional virtio-gpu — `0x1040 + virtio_device_id` (16).
pub const VIRTIO_GPU_PCI_DEVICE: u16 = 0x1050;
/// Legacy (transitional) virtio-gpu (VirtIO 1.2 §4.1.2 transitional ids).
pub const VIRTIO_GPU_PCI_DEVICE_LEGACY: u16 = 0x1010;

/// Device feature bit advertising the VirGL 3D command set.
///
/// Negotiated when the host offers it. The render-node bridge exposes the
/// matching resource/context/execbuffer ABI; a 2D-only host remains fully
/// supported and simply keeps this bit clear.
pub const VIRTIO_GPU_F_VIRGL: u32 = 0;
/// VirtIO 1.2 §5.7.3: guest can allocate blob (opaque) resources via
/// `RESOURCE_CREATE_BLOB`. Required by the DRM native context (capset 6).
pub const VIRTIO_GPU_F_RESOURCE_BLOB: u32 = 3;
/// VirtIO 1.2 §5.7.3: `CTX_CREATE` carries a `context_init` capset selector and
/// `CONTEXT_INIT` is available, letting a client bind a specific capset (e.g.
/// the DRM native context) rather than only the host default.
pub const VIRTIO_GPU_F_CONTEXT_INIT: u32 = 4;

/// Blob memory types (VirtIO 1.2 §5.7.6). `GUEST` is guest-page backed only;
/// `HOST3D` is host-allocated (needs the host-visible window to map);
/// `HOST3D_GUEST` is a host 3D resource backed by guest pages.
pub const BLOB_MEM_GUEST: u32 = 0x0001;
pub const BLOB_MEM_HOST3D: u32 = 0x0002;
pub const BLOB_MEM_HOST3D_GUEST: u32 = 0x0003;

const fn features_offer_virgl(features: u64) -> bool {
    features & (1u64 << VIRTIO_GPU_F_VIRGL) != 0
}

// VirtIO 1.2 §5.7.2: virtio-gpu exposes two virtqueues —
// controlq (idx 0) for command/response, cursorq (idx 1) for
// cursor updates. Driver-side default depths.
pub const CTRL_Q_INDEX: u16 = 0;
pub const CURSOR_Q_INDEX: u16 = 1;
pub const CTRL_Q_DEPTH: u16 = 16;
pub const CURSOR_Q_DEPTH: u16 = 4;

pub mod cmd;
mod tests;

// Command codes (VirtIO 1.2 §5.7.6).
const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const CMD_RESOURCE_UNREF: u32 = 0x0102;
const CMD_SET_SCANOUT: u32 = 0x0103;
const CMD_RESOURCE_FLUSH: u32 = 0x0104;
const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;

// Response codes.
const RESP_OK_NODATA: u32 = 0x1100;
const RESP_OK_DISPLAY_INFO: u32 = 0x1101;
const RESP_OK_CAPSET_INFO: u32 = 0x1102;
const RESP_OK_CAPSET: u32 = 0x1103;
const RESP_OK_MAP_INFO: u32 = 0x1106;

/// Upper bound on capsets we enumerate. The virtio-gpu spec caps
/// `num_capsets`; a handful (VIRGL, VIRGL2, VENUS, CROSS_DOMAIN, DRM, …) is
/// all any host advertises, so 16 is generous and bounds the probe loop when
/// the host does not error a stale/out-of-range index.
const MAX_CAPSETS: u32 = 16;

// Pixel format. B8G8R8X8_UNORM matches our `Pixel32` (XRGB).
const FMT_B8G8R8X8_UNORM: u32 = 1;

const MAX_SCANOUTS: usize = 16;
const HDR_LEN: usize = 24;

/// DMA staging capacity for one VirtIO-GPU control request (headers, inline
/// mem-entry arrays). A VirGL command stream does not travel in it: it gets
/// its own data descriptor (see [`VirtioGpuPci::submit_virgl_fenced`]).
const CONTROL_REQUEST_BYTES: usize = 64 * 1024;
/// Largest VirGL command stream one SUBMIT_3D carries: one coherent DMA
/// segment, the I/O layer's largest contiguous allocation. Mesa flushes up to
/// VIRGL_MAX_CMDBUF_DWORDS = 64 Ki + 1024 dwords (~260 KiB) per EXECBUFFER.
// LINUX-GAP: Linux `vmemdup_user`s any size and sends it as a scatterlist;
// NARF sends one contiguous segment and answers a larger stream -ENOMEM, the
// errno Linux gives when that copy cannot be allocated.
pub const MAX_VIRGL_COMMAND_BYTES: usize = 4 * 1024 * 1024;

const fn virgl_command_fits(len: usize) -> bool {
    len <= MAX_VIRGL_COMMAND_BYTES
}

/// Concurrently in-flight fenced submissions. Each occupies a 2-descriptor
/// chain on the 16-deep controlq, so four slots leave headroom for the shared
/// synchronous request/response pair alongside a full async pipeline.
const FENCE_SLOT_COUNT: usize = 4;
/// Response DMA size for one fenced submission: SUBMIT_3D answers with a bare
/// `virtio_gpu_ctrl_hdr` (24 bytes, carrying the echoed flags + fence_id).
const FENCE_RESP_BYTES: usize = 64;

/// One asynchronous fenced-submission slot: a private request/response DMA
/// pair plus in-flight bookkeeping. Private buffers keep the shared
/// `req_buf`/`resp_buf` scratch exclusively synchronous, so a fenced submit
/// never has to wait for (or corrupt) a concurrent sync command's staging.
struct FenceSlot {
    req: DmaBuffer,
    resp: DmaBuffer,
    /// This submission's command stream, in its own DMA buffer for the
    /// device to read; held until the device retires the chain.
    data: Option<DmaBuffer>,
    in_flight: bool,
    /// Descriptor-chain head this in-flight submission occupies — how a
    /// consumed used-ring element is routed back to its slot.
    head: u16,
    /// Fence carried in the request header and shared with every consumer of
    /// this submission (BO reservation, sync_file, and syncobj).  Keeping the
    /// signal bit on the fence itself is important for native-context rings:
    /// responses may retire out of global id order, even though each ring is
    /// ordered in its own fence context.
    fence: Option<Arc<SubmittedFence>>,
}

/// One VirtIO-GPU fence shared by the transport and its DRM consumers.
///
/// Fence ids are device-global identifiers placed on the wire, but completion
/// ordering is only guaranteed within one fence context/ring.  A per-fence
/// signal bit therefore remains correct when native-context rings complete
/// out of order, unlike a device-global high-water mark.
#[derive(Debug)]
pub struct SubmittedFence {
    id: u64,
    signalled: AtomicBool,
}

impl SubmittedFence {
    fn new(id: u64) -> Arc<Self> {
        Arc::new(Self {
            id,
            signalled: AtomicBool::new(false),
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn is_signalled(&self) -> bool {
        self.signalled.load(Ordering::Acquire)
    }

    /// Mark this exact submission complete. Device completion uses this
    /// idempotent operation; the DRM adapter also exposes it through its
    /// dma-fence trait implementation.
    pub fn signal(&self) {
        self.signalled.store(true, Ordering::Release);
    }
}

/// Controlq completion is drained by the awakened task. The generic IRQ
/// dispatcher advances the vector fire count before it invokes this handler,
/// which is exactly what [`narf_interrupts::wait_for_irq_until`] observes.
fn virtio_gpu_irq_noop() {}

/// IRQ entry declared DRIVER_2 (#4011 S4), matching the queue DMA.
fn virtio_gpu_irq_entry(_cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    virtio_gpu_irq_noop();
    narf_interrupts::dispatch::IrqStatus::Handled
}

/// Maximum primary scanout size. A 4 MiB contiguous DMA allocation covers
/// QEMU GTK's normal 1280×800 mode; a larger host mode is safely capped to
/// this size rather than creating a resource whose backing cannot cover it.
const MAX_SCANOUT_BYTES: usize = 4 * 1024 * 1024;
const FALLBACK_SCANOUT_W: u32 = 1280;
const FALLBACK_SCANOUT_H: u32 = 800;
const _: () = assert!((FALLBACK_SCANOUT_W * FALLBACK_SCANOUT_H * 4) as usize <= MAX_SCANOUT_BYTES);

/// Whether a `flush()` on `cur_cpu` would re-enter a `submit()` that the same
/// CPU is already driving (holding `req_gate` while ticking `sleep_pumps`).
///
/// The FB cursor sleep-pump paints through `fb.flush()` → `gpu_pci::flush()`;
/// when that runs on the CPU spinning inside a submit, re-acquiring `req_gate`
/// deadlocks on the gate that CPU itself holds. `submit()` publishes its CPU in
/// `req_gate_submit_cpu` (else `usize::MAX`); a match here means skip the nested
/// paint. A different CPU legitimately flushing concurrently is NOT re-entrant.
#[inline]
pub(crate) fn flush_would_reenter(submit_cpu: usize, cur_cpu: usize) -> bool {
    submit_cpu == cur_cpu
}

#[derive(Copy, Clone, Debug, Default)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    pub enabled: bool,
}

/// The cached state after this driver has successfully bound its boot
/// resource to scanout 0. `GET_DISPLAY_INFO` precedes that operation and
/// describes the host's *previous* scanout state, so its enabled bit must not
/// be carried forward once `SET_SCANOUT` succeeds.
#[inline]
fn programmed_scanout_mode(width: u32, height: u32) -> DisplayMode {
    DisplayMode {
        width,
        height,
        enabled: true,
    }
}

#[doc(hidden)]
pub struct VirtioGpuPci {
    dma: DmaDevice,
    common: VirtioRegion,
    negotiated: u64,
    parked: IrqSafeSpinLock<Option<Parked>>,
    notify: VirtioRegion,
    notify_off_multiplier: u32,
    pub irq_vector: Option<u8>,
    /// MSI-X table handle held purely for ownership — Drop
    /// clears the global enable + restores INTx routing.
    #[allow(dead_code)]
    msix: Option<narf_bus::MsixTable>,
    /// Complete device feature bitmap observed before negotiation. Kept for
    /// capability diagnostics.
    offered_features: u64,
    /// Whether `VIRTIO_GPU_F_VIRGL` was accepted during the immutable feature
    /// negotiation at bring-up.
    virgl_enabled: bool,
    /// Whether `VIRTIO_GPU_F_RESOURCE_BLOB` was accepted — gates
    /// `RESOURCE_CREATE_BLOB` and the DRM `VIRTGPU_PARAM_RESOURCE_BLOB` param.
    resource_blob_enabled: bool,
    /// Whether `VIRTIO_GPU_F_CONTEXT_INIT` was accepted — gates binding a
    /// non-default capset (e.g. the DRM native context) via `CTX_CREATE`.
    context_init_enabled: bool,
    ctrl_q: IrqSafeSpinLock<Option<Virtqueue>>,
    _cursor_q: IrqSafeSpinLock<Option<Virtqueue>>,
    _ctrl_layout_buf: DmaBuffer,
    _cursor_layout_buf: DmaBuffer,
    /// Request DMA buffer (driver→device) — request body is written
    /// here, host reads it.
    req_buf: DmaBuffer,
    /// Response DMA buffer (device→driver).
    resp_buf: DmaBuffer,
    /// Scanout pixel buffer, one host-side resource id = 1. Allocated
    /// once at bring-up and never replaced — see the const assert next
    /// to `SCANOUT_W`.
    scanout_buf: DmaBuffer,
    ctrl_q_notify_off: u16,
    /// Cached scanout mode. Interior-mutable so `init_scanout` can run
    /// on `&self`; taken only for a copy in/out, never across a device
    /// round-trip.
    mode: IrqSafeSpinLock<DisplayMode>,
    /// Set once by `init_scanout` after the scanout is programmed.
    ready: AtomicBool,
    last_err: IrqSafeSpinLock<Option<VirtioPciError>>,
    /// Serialises users of the shared `req_buf`/`resp_buf` scratch and
    /// the multi-command sequences (`init_scanout`, `flush`) WITHOUT
    /// masking interrupts while waiting — see [`crate::req_gate`].
    req_gate: AtomicBool,
    /// CPU currently inside [`submit`]'s completion spin (which runs
    /// `sleep_pumps` while holding `req_gate`), or `usize::MAX` when none.
    /// The cursor sleep-pump paints through `fb.flush()` → [`flush`] → this
    /// same gate; on that CPU the acquire would spin forever on a gate it
    /// already holds. `flush` consults this to skip a re-entrant nested paint
    /// instead of deadlocking. See [`flush`].
    req_gate_submit_cpu: AtomicUsize,
    /// Capsets the host enumerated via `GET_CAPSET_INFO` at bring-up (empty
    /// when virgl is disabled or the host advertises none). Mirrors the Linux
    /// kernel's `vgdev->capsets[]`: the DRM `GET_CAPS` ioctl validates a
    /// client's `cap_set_id`/version against this list, so a capset the host
    /// does not really back (e.g. the DRM native-context id 6 without GPU
    /// passthrough) is reported unsupported and Mesa falls back to classic
    /// VirGL instead of committing to an empty native context.
    capsets: IrqSafeSpinLock<Vec<cmd::CapsetInfo>>,
    /// The host-visible blob window: `(guest_phys_base, length)` of virtio-gpu
    /// shared-memory region shmid 0, when the host exposes one. host3d
    /// mappable blobs are placed here and mapped into userspace directly.
    host_visible: Option<(u64, u64)>,
    /// Bump cursor (byte offset within `host_visible`) for the trivial window
    /// allocator. Blobs are never freed back to the window in this first cut, so
    /// a monotonic cursor is sufficient for the compositor's steady-state set.
    host_visible_cursor: AtomicU64,
    /// The raw shared-memory cap as discovered (before BAR resolution), for
    /// diagnostics: lets the DRM bridge distinguish "cap absent" from "BAR
    /// unprogrammed" when `host_visible` is None.
    shm_cap: Option<crate::pci::VirtioShmCap>,
    /// Diagnostic bitmask of all vendor-cap cfg_types seen at bring-up.
    cfg_type_mask: u32,
    /// Fenced-submission slot pool, allocated lazily on the first fenced
    /// submit (a 2D-only guest never pays the 4 × 64 KiB). Every access runs
    /// with `req_gate` held — the lock only provides interior mutability and
    /// keeps `Self: Sync`.
    fence_slots: IrqSafeSpinLock<Vec<FenceSlot>>,
    /// Next fence id to hand out. Starts at 1; fence 0 is never emitted.
    next_fence_id: AtomicU64,
}

impl core::fmt::Debug for VirtioGpuPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mode = self.mode();
        f.debug_struct("VirtioGpuPci")
            .field("ready", &self.is_ready())
            .field("mode", &mode)
            .field("host_offers_virgl", &self.host_offers_virgl())
            .field("virgl_enabled", &self.virgl_enabled())
            .finish_non_exhaustive()
    }
}

impl VirtioGpuPci {
    /// # Safety
    /// Caller owns the device exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Self, VirtioPciError> {
        let dma = crate::pci::configure_dma(device)?;
        // SAFETY: bounded walk.
        let caps: VirtioCaps = unsafe { discover(device) }?;
        // SAFETY: caller-owned.
        let common = unsafe { map_cap(device, &caps.common) }?;
        // SAFETY: same.
        let notify = unsafe { map_cap(device, &caps.notify) }?;
        let notify_off_multiplier = caps.notify.notify_off_multiplier;

        // Shared transport bring-up (#4102): reset+wait, ACK/DRIVER,
        // VERSION_1 + ACCESS_PLATFORM + EVENT_IDX when offered;
        // VirGL accepted precisely when offered, blob/context-init
        // only alongside VirGL; FEATURES_OK verified, FAILED on
        // rejection.
        // The complete offered bitmap is retained on the controller
        // for capability diagnostics (`host_offers_virgl`); capture it
        // from the select closure, as `bring_up_select` returns only
        // the negotiated mask.
        let mut offered_features = 0u64;
        // SAFETY: caller-owned device.
        let negotiated = unsafe {
            crate::pci::bring_up_select(&common, |feats| {
                offered_features = feats;
                let mut want = 0u64;
                if features_offer_virgl(feats) {
                    want |= 1u64 << VIRTIO_GPU_F_VIRGL;
                    if feats & (1u64 << VIRTIO_GPU_F_RESOURCE_BLOB) != 0 {
                        want |= 1u64 << VIRTIO_GPU_F_RESOURCE_BLOB;
                    }
                    if feats & (1u64 << VIRTIO_GPU_F_CONTEXT_INIT) != 0 {
                        want |= 1u64 << VIRTIO_GPU_F_CONTEXT_INIT;
                    }
                }
                want
            })
        }?;
        let virgl_enabled = negotiated & (1u64 << VIRTIO_GPU_F_VIRGL) != 0;
        let resource_blob_enabled =
            virgl_enabled && negotiated & (1u64 << VIRTIO_GPU_F_RESOURCE_BLOB) != 0;
        let context_init_enabled =
            virgl_enabled && negotiated & (1u64 << VIRTIO_GPU_F_CONTEXT_INIT) != 0;
        let event_idx = negotiated & (1u64 << crate::pci::VIRTIO_RING_F_EVENT_IDX) != 0;

        // Set up controlQ (queue 0) and cursorQ (queue 1).
        let (mut ctrl_q, ctrl_buf, ctrl_q_notify_off) =
            // SAFETY: identity-mapped MMIO.
            unsafe { setup_queue(&dma, &common, 0, 16)? };
        let (mut cursor_q, cursor_buf, _) =
            // SAFETY: same.
            unsafe { setup_queue(&dma, &common, 1, 4)? };

        ctrl_q.set_event_idx(event_idx);
        cursor_q.set_event_idx(event_idx);
        // DRIVER_OK.
        // SAFETY: same.
        unsafe {
            common.write8(
                CC_DEVICE_STATUS,
                (VIRTIO_STATUS_ACKNOWLEDGE
                    | VIRTIO_STATUS_DRIVER
                    | VIRTIO_STATUS_FEATURES_OK
                    | VIRTIO_STATUS_DRIVER_OK) as u8,
            );
        }

        // Buffers for the request/response pair. Mesa's opaque VirGL command
        // streams can span multiple pages; responses remain bounded to one
        // page (the largest enumerated capset currently fits in 1,408 bytes).
        let req_buf = narf_io::dma_alloc_coherent(&dma, CONTROL_REQUEST_BYTES, DomainId::DRIVER_2)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let resp_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_2)
            .map_err(|_| VirtioPciError::BarMapFailed)?;

        // Best-effort MSI-X for the controlq (queue 0).
        // SAFETY: caller-asserted exclusive ownership.
        let (irq_vector, msix) =
            // SAFETY: Valid MMIO bounds or trusted driver environment
            match unsafe { crate::pci::enable_msix_queue(&common, cap, device, 0) } {
                Ok((v, t)) => (Some(v), Some(t)),
                Err(_) => (None, None),
            };
        if let Some(vector) = irq_vector {
            // `wait_for_irq` observes the generic dispatch fire count. The
            // waiter drains controlq in task context after the wake, so the
            // IRQ body intentionally has no device-MMIO work to do.
            narf_interrupts::install_handler_named_domain(
                vector,
                "virtio-gpu",
                0,
                virtio_gpu_irq_entry,
                DomainId::DRIVER_2.raw(),
            );
        }

        // Resolve the host-visible blob window (shmid 0) if the host exposes
        // one and 3D is enabled. Failure is non-fatal: host3d mappable blobs
        // are simply unavailable (HOST_VISIBLE param reports 0).
        let host_visible = match caps.shm_host_visible {
            Some(shm) if virgl_enabled => {
                // SAFETY: `device` is the live PCIe device that produced `caps`.
                unsafe { crate::pci::shm_window_phys(device, &shm) }.ok()
            }
            _ => None,
        };

        // Allocated once here and retained for the controller lifetime;
        // this makes `/dev/fb0` aliases and the `&'static` accessor
        // stable. Four MiB covers the normal QEMU GTK desktop mode.
        let scanout_buf = narf_io::dma_alloc_coherent(&dma, MAX_SCANOUT_BYTES, DomainId::DRIVER_2)
            .map_err(|_| VirtioPciError::BarMapFailed)?;

        let me = Self {
            dma,
            common,
            negotiated,
            parked: IrqSafeSpinLock::new(None),
            notify,
            notify_off_multiplier,
            irq_vector,
            msix,
            offered_features,
            virgl_enabled,
            resource_blob_enabled,
            context_init_enabled,
            ctrl_q: IrqSafeSpinLock::new(Some(ctrl_q)),
            _cursor_q: IrqSafeSpinLock::new(Some(cursor_q)),
            _ctrl_layout_buf: ctrl_buf,
            _cursor_layout_buf: cursor_buf,
            req_buf,
            resp_buf,
            scanout_buf,
            ctrl_q_notify_off,
            mode: IrqSafeSpinLock::new(DisplayMode::default()),
            ready: AtomicBool::new(false),
            last_err: IrqSafeSpinLock::new(None),
            req_gate: AtomicBool::new(false),
            req_gate_submit_cpu: AtomicUsize::new(usize::MAX),
            capsets: IrqSafeSpinLock::new(Vec::new()),
            host_visible,
            host_visible_cursor: AtomicU64::new(0),
            shm_cap: caps.shm_host_visible,
            cfg_type_mask: caps.cfg_type_mask,
            fence_slots: IrqSafeSpinLock::new(Vec::new()),
            next_fence_id: AtomicU64::new(1),
        };

        // Enumerate the host's capsets now that the control queue is live, so
        // the DRM GET_CAPS surface can validate client requests against a real
        // list (Linux does this at probe in `virtio_gpu_init`).
        me.enumerate_capsets();

        Ok(me)
    }

    /// Query `GET_CAPSET_INFO` for each capset index until the host stops
    /// returning `RESP_OK_CAPSET_INFO` (an out-of-range index), recording the
    /// `{id, max_version, max_size}` triples. No-op unless virgl was
    /// negotiated. Runs once at bring-up under the request gate.
    fn enumerate_capsets(&self) {
        if !self.virgl_enabled() {
            return;
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        let mut list: Vec<cmd::CapsetInfo> = Vec::new();
        for index in 0..MAX_CAPSETS {
            let mut request = [0u8; cmd::GET_CAPSET_INFO_LEN];
            cmd::build_get_capset_info(&mut request, index);
            self.write_raw_request(&request);
            // SAFETY: response DMA lands in `resp_buf`, serialised by the gate;
            // RESP_CAPSET_INFO_LEN (40) is well within its 4 KiB.
            if unsafe { self.submit(request.len(), cmd::RESP_CAPSET_INFO_LEN) }.is_err() {
                break;
            }
            if self.response_type() != RESP_OK_CAPSET_INFO {
                break; // index >= num_capsets → enumeration complete
            }
            let mut buf = [0u8; cmd::RESP_CAPSET_INFO_LEN];
            // SAFETY: `resp_buf` is coherent kernel-mapped DMA >= 40 bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.resp_buf.cpu_ptr::<u8>(),
                    buf.as_mut_ptr(),
                    cmd::RESP_CAPSET_INFO_LEN,
                );
            }
            let info = cmd::read_capset_info(&buf);
            // A zero-id / zero-size entry is not a real capset; stop rather
            // than record noise.
            if info.capset_id == 0 || info.capset_max_size == 0 {
                continue;
            }
            list.push(info);
        }
        *self.capsets.lock() = list;
    }

    /// Most recent error encountered during `init_scanout`, for boot
    /// diagnostics. `None` until something fails.
    /// Requester context for guest backing exported by the DRM bridge.
    pub fn dma_device(&self) -> &DmaDevice {
        &self.dma
    }

    pub fn last_error(&self) -> Option<VirtioPciError> {
        *self.last_err.lock()
    }

    /// Complete feature bitmap the host offered before negotiation.
    pub fn offered_features(&self) -> u64 {
        self.offered_features
    }

    /// Whether the virtual GPU is backed by a VirGL-capable host renderer.
    pub fn host_offers_virgl(&self) -> bool {
        features_offer_virgl(self.offered_features)
    }

    /// True only when the host offered, and this driver accepted,
    /// `VIRTIO_GPU_F_VIRGL`. Callers must use this rather than the diagnostic
    /// [`Self::host_offers_virgl`] predicate before issuing 3D commands.
    pub fn virgl_enabled(&self) -> bool {
        self.virgl_enabled
    }

    /// Snapshot of the host's enumerated capsets (id, max_version, max_size),
    /// as collected by [`Self::enumerate_capsets`] at bring-up.
    pub fn capsets(&self) -> Vec<cmd::CapsetInfo> {
        self.capsets.lock().clone()
    }

    /// True if the host enumerated `capset_id` with a non-zero max size —
    /// i.e. it is a capset the host actually backs. Used by the DRM GET_CAPS
    /// surface to reject capsets the host merely mentions but cannot fill.
    pub fn capset_supported(&self, capset_id: u32) -> bool {
        self.capsets
            .lock()
            .iter()
            .any(|c| c.capset_id == capset_id && c.capset_max_size > 0)
    }

    /// The host's max supported version for `capset_id`, if enumerated.
    pub fn capset_max_version(&self, capset_id: u32) -> Option<u32> {
        self.capsets
            .lock()
            .iter()
            .find(|c| c.capset_id == capset_id)
            .map(|c| c.capset_max_version)
    }

    /// Whether `VIRTIO_GPU_F_RESOURCE_BLOB` was negotiated (blob resources).
    pub fn resource_blob_enabled(&self) -> bool {
        self.resource_blob_enabled
    }

    /// Whether `VIRTIO_GPU_F_CONTEXT_INIT` was negotiated (capset binding).
    pub fn context_init_enabled(&self) -> bool {
        self.context_init_enabled
    }

    /// Create a render context `ctx_id` bound to `context_init` (0 = host
    /// default / classic VirGL, or a capset id in the low byte — e.g. 6 for the
    /// DRM native context).
    ///
    /// Each render-node open owns a DISTINCT context id: the DRM native context
    /// allocates exactly one host shmem per context, so sharing one context id
    /// across opens makes the second client's shmem blob fail with
    /// "there can be only one". Per-open readiness is tracked by the DRM bridge,
    /// which calls this exactly once per open. The request gate serialises this
    /// control transfer with scanout flushes.
    pub fn create_context(&self, ctx_id: u32, context_init: u32) -> Result<(), VirtioPciError> {
        if !self.virgl_enabled() {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        let mut request = [0u8; cmd::CTX_CREATE_LEN];
        cmd::build_ctx_create(&mut request, ctx_id, context_init, b"narf-virgl");
        self.write_raw_request(&request);
        // SAFETY: request/response DMA and controlq were constructed at
        // bring-up; the gate protects the shared request buffer.
        unsafe { self.submit(request.len(), HDR_LEN)? };
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        Ok(())
    }

    /// Allocate a host-side blob resource id and create it with `blob_mem`
    /// backed by an ordered guest-physical scatter/gather list. Used by the DRM
    /// native context for guest / host3d-guest blob objects. The caller keeps
    /// every backing segment alive for the resource's lifetime.
    // The blob-create request genuinely carries this many independent fields.
    #[allow(clippy::too_many_arguments)]
    pub fn create_blob_resource(
        &self,
        ctx_id: u32,
        resource_id: u32,
        blob_mem: u32,
        blob_flags: u32,
        blob_id: u64,
        size: u64,
        entries: &[cmd::MemEntry],
    ) -> Result<(), VirtioPciError> {
        if !self.resource_blob_enabled {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        // host3d(_guest) blobs are owned by the render context; a pure guest
        // blob carries ctx_id 0. Both are guest-page backed here.
        let ctx_id = if blob_mem == BLOB_MEM_GUEST {
            0
        } else {
            ctx_id
        };
        if entries.is_empty()
            || entries
                .iter()
                .any(|entry| entry.addr == 0 || entry.length == 0)
            || cmd::RESOURCE_CREATE_BLOB_HDR_LEN + entries.len() * 16 > CONTROL_REQUEST_BYTES
        {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let mut request = alloc::vec![0u8; cmd::RESOURCE_CREATE_BLOB_HDR_LEN + entries.len() * 16];
        let n = cmd::build_resource_create_blob(
            &mut request,
            ctx_id,
            resource_id,
            blob_mem,
            blob_flags,
            blob_id,
            size,
            entries,
        );
        self.write_raw_request(&request[..n]);
        // SAFETY: gate held; req/resp DMA prepared at bring-up.
        unsafe { self.submit(n, HDR_LEN)? };
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::UnexpectedResponse(self.response_type()));
        }
        Ok(())
    }

    /// Whether the host-visible blob window (shmid 0) is available.
    pub fn host_visible_available(&self) -> bool {
        self.host_visible.is_some()
    }

    /// Diagnostic: the raw discovered shared-memory cap `(bar, offset, length)`,
    /// before BAR resolution. `None` means no cfg_type-8 cap was found.
    pub fn shm_cap_raw(&self) -> Option<(u8, u64, u64)> {
        self.shm_cap.map(|c| (c.bar, c.offset, c.length))
    }

    /// Diagnostic: bitmask of vendor-cap cfg_types seen at bring-up.
    pub fn cfg_type_mask(&self) -> u32 {
        self.cfg_type_mask
    }

    /// Guest-physical base of the host-visible blob window, if present.
    pub fn host_visible_base(&self) -> Option<u64> {
        self.host_visible.map(|(base, _)| base)
    }

    /// Reserve `size` bytes (page-rounded) in the host-visible window, returning
    /// the byte offset from its base. Bump allocation — never freed in this cut.
    pub fn alloc_host_visible(&self, size: u64) -> Option<u64> {
        let (_, len) = self.host_visible?;
        let size = (size + 0xfff) & !0xfff;
        loop {
            let cur = self.host_visible_cursor.load(Ordering::Relaxed);
            let next = cur.checked_add(size)?;
            if next > len {
                return None;
            }
            if self
                .host_visible_cursor
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Some(cur);
            }
        }
    }

    /// Create a host3d (host-allocated) blob resource — no guest backing pages.
    /// Used for host-visible mappable blobs (e.g. the vdrm shmem ring). The
    /// caller then `map_blob`s it into the host-visible window.
    pub fn create_blob_host3d(
        &self,
        ctx_id: u32,
        resource_id: u32,
        blob_flags: u32,
        blob_id: u64,
        size: u64,
    ) -> Result<(), VirtioPciError> {
        if !self.resource_blob_enabled {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        let mut request = [0u8; cmd::RESOURCE_CREATE_BLOB_HDR_LEN];
        let n = cmd::build_resource_create_blob(
            &mut request,
            ctx_id, // owning render context
            resource_id,
            BLOB_MEM_HOST3D,
            blob_flags,
            blob_id,
            size,
            &[],
        );
        self.write_raw_request(&request[..n]);
        // SAFETY: gate held; req/resp DMA prepared at bring-up.
        unsafe { self.submit(n, HDR_LEN)? };
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::UnexpectedResponse(self.response_type()));
        }
        Ok(())
    }

    /// Map a host3d blob into the host-visible window at byte `offset` (from
    /// [`alloc_host_visible`]). The device replies `RESP_OK_MAP_INFO`.
    pub fn map_blob(&self, resource_id: u32, offset: u64) -> Result<(), VirtioPciError> {
        if !self.resource_blob_enabled {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        let mut request = [0u8; cmd::RESOURCE_MAP_BLOB_LEN];
        cmd::build_resource_map_blob(&mut request, resource_id, offset);
        self.write_raw_request(&request);
        // SAFETY: gate held; req/resp DMA prepared at bring-up. The response is
        // virtio_gpu_resp_map_info (header + map_info + padding = 32 bytes).
        unsafe { self.submit(request.len(), HDR_LEN + 8)? };
        if self.response_type() != RESP_OK_MAP_INFO {
            return Err(VirtioPciError::UnexpectedResponse(self.response_type()));
        }
        Ok(())
    }

    /// Create and attach one 3D resource to the render context.
    ///
    /// Every `entries` range must remain allocated and DMA-owned by the caller
    /// until it has detached and unref'd the returned resource. The DRM render
    /// bridge enforces that lifetime with its per-open GEM table; this
    /// transport layer intentionally has no user pointer or handle-table
    /// policy.
    pub fn create_virgl_resource(
        &self,
        ctx_id: u32,
        resource: cmd::ResourceCreate3D,
        entries: &[cmd::MemEntry],
    ) -> Result<(), VirtioPciError> {
        if !self.virgl_enabled()
            || entries.is_empty()
            || entries
                .iter()
                .any(|entry| entry.addr == 0 || entry.length == 0)
        {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);

        let mut create = [0u8; cmd::RESOURCE_CREATE_3D_LEN];
        cmd::build_resource_create_3d(&mut create, resource);
        self.write_raw_request(&create);
        // SAFETY: the request gate serialises controlQ + request DMA use.
        unsafe { self.submit(create.len(), HDR_LEN)? };
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        // A 3D resource uses the normal, context-free backing attach
        // command, then becomes visible to the context through ATTACH.
        // SAFETY: the request gate remains held, every physical range is
        // non-zero and length-checked above, and the caller's documented GEM
        // ownership keeps all coherent backing alive until resource teardown.
        unsafe { self.resource_attach_backing_entries(resource.resource_id, entries)? };
        let mut attach = [0u8; cmd::CTX_RESOURCE_LEN];
        cmd::build_ctx_resource(
            &mut attach,
            cmd::VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE,
            ctx_id,
            resource.resource_id,
        );
        self.write_raw_request(&attach);
        // SAFETY: same gate and coherent request/response buffers.
        unsafe { self.submit(attach.len(), HDR_LEN)? };
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        Ok(())
    }

    /// Attach an existing host resource to another render context. PRIME
    /// import calls this from the target `drm_file`, mirroring Linux's
    /// `virtio_gpu_gem_object_open` callback.
    pub fn attach_virgl_resource(
        &self,
        ctx_id: u32,
        resource_id: u32,
    ) -> Result<(), VirtioPciError> {
        if !self.virgl_enabled() || ctx_id == 0 || resource_id == 0 {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        let mut request = [0u8; cmd::CTX_RESOURCE_LEN];
        cmd::build_ctx_resource(
            &mut request,
            cmd::VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE,
            ctx_id,
            resource_id,
        );
        self.write_raw_request(&request);
        // SAFETY: the request gate protects the shared controlQ buffers.
        unsafe { self.submit(request.len(), HDR_LEN)? };
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        Ok(())
    }

    /// Allocate the fenced-submission slot pool on first use. The caller
    /// holds `req_gate`, which serialises pool creation; the whole pool is
    /// built before publication so an allocation failure leaves it empty and
    /// a later submit retries cleanly.
    fn ensure_fence_slots(&self) -> Result<(), VirtioPciError> {
        if !self.fence_slots.lock().is_empty() {
            return Ok(());
        }
        let mut pool = Vec::with_capacity(FENCE_SLOT_COUNT);
        for _ in 0..FENCE_SLOT_COUNT {
            let req =
                narf_io::dma_alloc_coherent(&self.dma, CONTROL_REQUEST_BYTES, DomainId::DRIVER_2)
                    .map_err(|_| VirtioPciError::BarMapFailed)?;
            let resp = narf_io::dma_alloc_coherent(&self.dma, FENCE_RESP_BYTES, DomainId::DRIVER_2)
                .map_err(|_| VirtioPciError::BarMapFailed)?;
            pool.push(FenceSlot {
                req,
                resp,
                data: None,
                in_flight: false,
                head: 0,
                fence: None,
            });
        }
        *self.fence_slots.lock() = pool;
        Ok(())
    }

    /// Index of a free (not in-flight) fenced slot, if any.
    fn free_fence_slot(&self) -> Option<usize> {
        self.fence_slots
            .lock()
            .iter()
            .position(|slot| !slot.in_flight)
    }

    /// Retire one consumed used-ring element belonging to a fenced slot:
    /// signal that submission's exact fence, release the slot, and recycle
    /// its descriptor chain.
    ///
    /// Also reached from the SYNCHRONOUS [`submit`] poll loop when it
    /// consumes a used element that is not its own head — that entry is a
    /// fenced submission retiring mid-sync-command, and dropping it (the
    /// pre-fence behavior) would leak the chain AND lose the completion.
    fn complete_async_used(&self, id: u32) {
        let mut slots = self.fence_slots.lock();
        let Some(slot) = slots
            .iter_mut()
            .find(|slot| slot.in_flight && slot.head as u32 == id)
        else {
            // Not a fenced slot. Nothing else can be outstanding, but an
            // unreturned chain would shrink the 16-deep controlq forever, so
            // recycle it regardless.
            drop(slots);
            if let Some(q) = self.ctrl_q.lock().as_mut() {
                q.free_chain(id);
            }
            return;
        };
        // A used entry is the completion of this exact descriptor chain. The
        // host normally echoes flags + id in the response header, but the
        // chain identity remains authoritative even for an error response
        // that omits the echo.
        let fence = slot.fence.take();
        let data = slot.data.take();
        slot.in_flight = false;
        drop(slots);
        // The device has consumed the chain; its command buffer can go.
        drop(data);
        if let Some(fence) = fence {
            fence.signal();
        }
        if let Some(q) = self.ctrl_q.lock().as_mut() {
            q.free_chain(id);
        }
    }

    /// Drain every published used-ring entry into the fenced-slot
    /// bookkeeping. Caller holds `req_gate`; that excludes any mid-flight
    /// synchronous submit (which holds the gate across its whole round-trip),
    /// so every entry drained here belongs to a fenced slot.
    fn reap_fenced_locked(&self) {
        loop {
            let elem = {
                let mut g = self.ctrl_q.lock();
                match g.as_mut() {
                    Some(q) => q.poll_used(),
                    None => return,
                }
            };
            match elem {
                Some((id, _len)) => self.complete_async_used(id),
                None => return,
            }
        }
    }

    /// Poll the control queue for retired fenced submissions, signal their
    /// exact fences, and recycle their slots. Serialised with every other
    /// used-ring consumer by the request gate.
    pub fn reap_fenced_completions(&self) {
        let _gate = ReqGate::acquire(&self.req_gate);
        self.reap_fenced_locked();
    }

    /// Submit one opaque virgl command stream WITHOUT waiting for host
    /// completion, returning a shared fence for this exact submission (Linux
    /// `virtio_gpu_execbuffer_ioctl`). Completion is observed through
    /// [`Self::fence_signalled`] / [`Self::wait_fence`]. The stream is copied
    /// into a private slot buffer before notify, so callers may reuse their
    /// source buffer as soon as this returns.
    pub fn submit_virgl_fenced(
        &self,
        ctx_id: u32,
        ring_idx: Option<u8>,
        commands: &[u8],
    ) -> Result<Arc<SubmittedFence>, VirtioPciError> {
        if !self.virgl_enabled() {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        if !virgl_command_fits(commands.len()) {
            return Err(VirtioPciError::RequestTooLarge);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        self.ensure_fence_slots()?;
        // Recycle already-retired slots before looking for a free one.
        self.reap_fenced_locked();
        let slot_index = match self.free_fence_slot() {
            Some(index) => index,
            None => {
                // Full pipeline: wait for the device to retire a slot.
                // Publish this CPU as the gate-holding spinner so a nested
                // cursor `flush()` skips instead of deadlocking on the gate
                // this CPU already holds — see [`submit`] and [`flush`].
                let prev_submit_cpu = self
                    .req_gate_submit_cpu
                    .swap(narf_lib::percpu::current_cpu(), Ordering::Relaxed);
                let mut found = None;
                let done = narf_scheduler::responsive_spin_until(
                    || {
                        self.reap_fenced_locked();
                        found = self.free_fence_slot();
                        found.is_some()
                    },
                    narf_time::Deadline::after_ms(1_000),
                );
                self.req_gate_submit_cpu
                    .store(prev_submit_cpu, Ordering::Relaxed);
                if !done {
                    return Err(VirtioPciError::CompletionTimeout);
                }
                found.ok_or(VirtioPciError::CompletionTimeout)?
            }
        };
        let fence_id = self.next_fence_id.fetch_add(1, Ordering::Relaxed);
        // Reaching the reserved zero id would require 2^64 submissions, but
        // do not silently manufacture the sentinel if the counter wraps.
        if fence_id == 0 {
            return Err(VirtioPciError::AddBufferFailed);
        }
        let fence = SubmittedFence::new(fence_id);
        // The command stream travels in its own descriptor, as Linux
        // `virtio_gpu_cmd_submit` sends it: header + submit body in the slot's
        // request buffer, then the stream, then the response. The device reads
        // the device-readable descriptors as one concatenated request, so the
        // stream is not bounded by the control staging buffer.
        let data = if commands.is_empty() {
            None
        } else {
            let buf = narf_io::dma_alloc_coherent(&self.dma, commands.len(), DomainId::DRIVER_2)
                .map_err(|_| VirtioPciError::OutOfMemory)?;
            // SAFETY: `buf` is a fresh coherent kernel-mapped allocation of
            // exactly `commands.len()` bytes, owned here until it is parked
            // in the slot below.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    commands.as_ptr(),
                    buf.cpu_mut_ptr::<u8>(),
                    commands.len(),
                );
            }
            Some(buf)
        };
        let mut header = [0u8; cmd::SUBMIT_3D_PREFIX_LEN];
        cmd::build_submit_3d_header(
            &mut header,
            ctx_id,
            ring_idx,
            Some(fence_id),
            commands.len() as u32,
        );
        let mut descs: [VirtqDesc; 3] = [VirtqDesc::default(); 3];
        let ndesc;
        {
            let mut slots = self.fence_slots.lock();
            let slot = &mut slots[slot_index];
            // SAFETY: the slot's DMA pair is coherent kernel-mapped memory
            // sized for the header and response, and the gate plus
            // `in_flight == false` give exclusive slot access. The response
            // header is cleared so a stale prior completion cannot be misread
            // as this submission's echo.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    header.as_ptr(),
                    slot.req.cpu_mut_ptr::<u8>(),
                    header.len(),
                );
                core::ptr::write_bytes(slot.resp.cpu_mut_ptr::<u8>(), 0, HDR_LEN);
            }
            descs[0] = VirtqDesc {
                addr: slot.req.dma_addr().raw(),
                len: header.len() as u32,
                flags: VIRTQ_DESC_F_NEXT,
                next: 0, // patched by Virtqueue::add_buffer
            };
            let mut n = 1;
            if let Some(buf) = data.as_ref() {
                descs[n] = VirtqDesc {
                    addr: buf.dma_addr().raw(),
                    len: commands.len() as u32,
                    flags: VIRTQ_DESC_F_NEXT,
                    next: 0,
                };
                n += 1;
            }
            descs[n] = VirtqDesc {
                addr: slot.resp.dma_addr().raw(),
                len: HDR_LEN as u32,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            };
            ndesc = n + 1;
        }
        let (head, kick) = {
            let mut g = self.ctrl_q.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            let head = q
                .add_buffer(&descs[..ndesc])
                .ok_or(VirtioPciError::AddBufferFailed)?;
            (head, q.needs_kick())
        };
        {
            // Record the head before the gate drops: once it does, a
            // concurrent sync submit may consume this chain's used entry and
            // must be able to route it back to this slot.
            let mut slots = self.fence_slots.lock();
            let slot = &mut slots[slot_index];
            slot.head = head;
            slot.fence = Some(fence.clone());
            slot.data = data;
            slot.in_flight = true;
        }
        compiler_fence(Ordering::SeqCst);
        if kick {
            let off = (self.ctrl_q_notify_off as u64) * (self.notify_off_multiplier as u64);
            // SAFETY: identity-mapped notify region.
            unsafe {
                self.notify.write16(off, 0);
            }
        }
        Ok(fence)
    }

    /// Whether a fence from [`Self::submit_virgl_fenced`] has completed.
    pub fn fence_signalled(&self, fence: &SubmittedFence) -> bool {
        if fence.is_signalled() {
            return true;
        }
        self.reap_fenced_completions();
        fence.is_signalled()
    }

    /// Wait synchronously (responsively — sleep pumps keep running, and the
    /// request gate is only held for brief reap polls) until `fence` signals
    /// or `timeout_ms` expires. Returns whether it signalled.
    ///
    /// This is retained for synchronous kernel callers. Userspace fence waits
    /// must use [`Self::wait_fence_async`] so the calling task parks instead
    /// of consuming a CPU while the host renders.
    pub fn wait_fence(&self, fence: &SubmittedFence, timeout_ms: u64) -> bool {
        narf_scheduler::responsive_spin_until(
            || self.fence_signalled(fence),
            narf_time::Deadline::after_ms(timeout_ms),
        )
    }

    /// Asynchronously wait for a fenced VirGL submission.
    ///
    /// The control queue's MSI-X vector is armed before the second completion
    /// check, closing the check-to-sleep race: a completion before the waiter
    /// snapshot is caught by that check, and one afterwards advances the IRQ
    /// fire count and wakes this task. A 1 ms timer poll is only the fallback
    /// when MSI-X could not be configured, so an unavailable interrupt path
    /// degrades latency rather than turning a desktop compositor into a busy
    /// loop.
    pub async fn wait_fence_async(&self, fence: &SubmittedFence, timeout_ms: u64) -> bool {
        let deadline = narf_time::Deadline::after_ms(timeout_ms);
        loop {
            if self.fence_signalled(fence) {
                return true;
            }
            if deadline.expired() {
                return false;
            }

            match self.irq_vector {
                Some(vector) => {
                    // Create the future before the final completion probe so
                    // the IRQ-count baseline covers the whole sleep window.
                    let waiter = narf_interrupts::wait_for_irq_until(vector, deadline);
                    if self.fence_signalled(fence) {
                        return true;
                    }
                    // A timeout still falls through to the next loop's final
                    // reap, covering a completion that raced the timer.
                    let _ = waiter.await;
                }
                None => {
                    // Keep the fallback bounded to a millisecond so a missed
                    // or unsupported MSI-X binding costs latency, not a CPU.
                    let delay_cycles = deadline
                        .remaining_cycles()
                        .min(narf_time::wall::ns_to_cycles(1_000_000));
                    if delay_cycles == 0 {
                        return self.fence_signalled(fence);
                    }
                    narf_time::sleep_cycles(delay_cycles).await;
                }
            }
        }
    }

    /// Synchronise a resource's guest backing into the host VirGL context.
    pub fn transfer_to_host_virgl(
        &self,
        ctx_id: u32,
        transfer: cmd::Transfer3D,
    ) -> Result<(), VirtioPciError> {
        if !self.virgl_enabled() {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        let mut request = [0u8; cmd::TRANSFER_3D_LEN];
        cmd::build_transfer_3d(
            &mut request,
            cmd::VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D,
            ctx_id,
            transfer,
        );
        self.write_raw_request(&request);
        // SAFETY: gate protects the shared controlQ buffers.
        unsafe { self.submit(request.len(), HDR_LEN)? };
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        Ok(())
    }

    /// Synchronise a resource's host VirGL contents into its guest backing.
    pub fn transfer_from_host_virgl(
        &self,
        ctx_id: u32,
        transfer: cmd::Transfer3D,
    ) -> Result<(), VirtioPciError> {
        if !self.virgl_enabled() {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        let mut request = [0u8; cmd::TRANSFER_3D_LEN];
        cmd::build_transfer_3d(
            &mut request,
            cmd::VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D,
            ctx_id,
            transfer,
        );
        self.write_raw_request(&request);
        // SAFETY: gate protects the shared controlQ buffers.
        unsafe { self.submit(request.len(), HDR_LEN)? };
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        Ok(())
    }

    /// Detach an imported GEM handle from one render context. The resource
    /// itself remains alive until its final GEM/dma-buf reference is dropped.
    pub fn detach_virgl_resource(
        &self,
        ctx_id: u32,
        resource_id: u32,
    ) -> Result<(), VirtioPciError> {
        if !self.virgl_enabled() || ctx_id == 0 || resource_id == 0 {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        let mut request = [0u8; cmd::CTX_RESOURCE_LEN];
        cmd::build_ctx_resource(
            &mut request,
            cmd::VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE,
            ctx_id,
            resource_id,
        );
        self.write_raw_request(&request);
        // SAFETY: gate protects the shared controlQ buffers.
        unsafe { self.submit(request.len(), HDR_LEN)? };
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        Ok(())
    }

    /// Drop the host's final resource reference. Callers must keep every DMA
    /// backing segment alive if this command fails.
    pub fn unref_virgl_resource(&self, resource_id: u32) -> Result<(), VirtioPciError> {
        if resource_id == 0 {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        // struct virtio_gpu_resource_unref = { hdr, u32 resource_id, u32 pad }
        // — the body is 8 bytes (QEMU rejects a 4-byte body: "command size
        // incorrect 28 vs 32").
        let mut unref_body = [0u8; 8];
        unref_body[0..4].copy_from_slice(&resource_id.to_le_bytes());
        self.write_request(CMD_RESOURCE_UNREF, &unref_body);
        // SAFETY: same request gate and coherent buffers.
        unsafe { self.submit(HDR_LEN + unref_body.len(), HDR_LEN)? };
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        Ok(())
    }

    /// Compatibility helper for callers that still own one context-local
    /// handle and the final host reference.
    pub fn destroy_virgl_resource(
        &self,
        ctx_id: u32,
        resource_id: u32,
    ) -> Result<(), VirtioPciError> {
        if ctx_id != 0 {
            self.detach_virgl_resource(ctx_id, resource_id)?;
        }
        self.unref_virgl_resource(resource_id)
    }

    /// Put an existing VirGL resource directly on scanout 0 and flush it.
    /// This is Linux virtio-gpu's plane update path for a PRIME-imported GEM
    /// object; unlike the dumb-buffer path it performs no CPU copy.
    pub fn present_virgl_resource(
        &self,
        resource_id: u32,
        width: u32,
        height: u32,
    ) -> Result<(), VirtioPciError> {
        if !self.virgl_enabled() || resource_id == 0 || width == 0 || height == 0 {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        // SAFETY: the gate excludes every other controlQ user and the resource
        // id was created by this device.
        unsafe {
            self.set_scanout(0, resource_id, width, height)?;
            self.resource_flush(resource_id, 0, 0, width, height)?;
        }
        Ok(())
    }

    /// Fetch one opaque host capability set for Mesa's virtgpu probe.
    /// The response is bounded by the existing 4 KiB response DMA buffer.
    pub fn virgl_capset(
        &self,
        capset_id: u32,
        capset_version: u32,
    ) -> Result<Vec<u8>, VirtioPciError> {
        if !self.virgl_enabled() {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        let mut request = [0u8; cmd::GET_CAPSET_LEN];
        cmd::build_get_capset(&mut request, capset_id, capset_version);
        self.write_raw_request(&request);
        // SAFETY: response DMA is a 4 KiB buffer, serialised by the gate.
        unsafe { self.submit(request.len(), self.resp_buf.len())? };
        if self.response_type() != RESP_OK_CAPSET {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let payload_len = self.resp_buf.len() - HDR_LEN;
        let src = self.resp_buf.dma_addr().raw() + HDR_LEN as u64;
        let mut out = alloc::vec![0u8; payload_len];
        // SAFETY: the response descriptor covers `resp_buf.len()` bytes and
        // the vector owns exactly `payload_len` writable bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (self.resp_buf).cpu_ptr_at::<u8>((src) - (self.resp_buf).dma_addr().raw()),
                out.as_mut_ptr(),
                payload_len,
            )
        };
        Ok(out)
    }

    /// Cached scanout mode (a copy — the lock is released before
    /// returning).
    pub fn mode(&self) -> DisplayMode {
        *self.mode.lock()
    }

    /// Whether `init_scanout` has completed.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Set up scanout 0 over the bring-up-allocated DMA resource.
    /// Separated from `bring_up` so probe failures (out-of-memory,
    /// device rejecting a command) leave the device in the bound list
    /// with `ready = false` instead of being dropped silently.
    ///
    /// Serialised against every other submitter by the device's request
    /// gate, so it needs no external locking — and interrupts stay
    /// enabled on this CPU for the control round-trips.
    pub fn init_scanout(&self) -> Result<(), VirtioPciError> {
        let _gate = ReqGate::acquire(&self.req_gate);
        if self.is_ready() {
            return Ok(());
        }
        // Wrap the body so we can capture the failing step.
        // SAFETY: the device is only reachable after bring_up; the gate
        // excludes concurrent users of the request scratch.
        let r = unsafe { self.init_scanout_inner() };
        if let Err(e) = r {
            *self.last_err.lock() = Some(e);
        }
        r
    }

    /// `init_scanout_inner` so the public wrapper can capture the
    /// failure step into `last_err`.
    ///
    /// # Safety
    /// Caller holds the request gate.
    unsafe fn init_scanout_inner(&self) -> Result<(), VirtioPciError> {
        // Query GET_DISPLAY_INFO and choose a full desktop-sized resource.
        // Hosts may advertise a mode above our current contiguous scanout
        // allocation; cap that case to the known-good 1280×800 fallback.
        let mut display_info = [DisplayMode::default(); MAX_SCANOUTS];
        // SAFETY: req/resp buffers are 4 KiB.
        unsafe {
            self.fetch_display_info(&mut display_info)?;
        }
        let advertised = display_info[0];
        let (width, height) = if advertised.width != 0
            && advertised.height != 0
            && (advertised.width as usize)
                .saturating_mul(advertised.height as usize)
                .saturating_mul(4)
                <= self.scanout_buf.len()
        {
            (advertised.width, advertised.height)
        } else {
            (FALLBACK_SCANOUT_W, FALLBACK_SCANOUT_H)
        };
        // SAFETY: queues + buffers prepared.
        unsafe { self.program_scanout(width, height) }?;

        // A successful SET_SCANOUT activates scanout 0 with this resource.
        // Publish that fact only after the command completes: consumers such
        // as DRM must not treat the old GET_DISPLAY_INFO enabled bit as the
        // state of the scanout we have just programmed.
        *self.mode.lock() = programmed_scanout_mode(width, height);
        self.ready.store(true, Ordering::Release);
        Ok(())
    }

    /// Make resource 1 over the scanout buffer and show it.
    ///
    /// # Safety
    /// Caller holds the request gate; the size fits the scanout buffer.
    unsafe fn program_scanout(&self, width: u32, height: u32) -> Result<(), VirtioPciError> {
        // SAFETY: queues + buffers prepared.
        unsafe {
            self.resource_create_2d(1, FMT_B8G8R8X8_UNORM, width, height)?;
            self.resource_attach_backing(1, self.scanout_buf.dma_addr().raw(), width * height * 4)?;
            self.set_scanout(0, 1, width, height)
        }
    }

    fn queues(&self) -> [(u16, &QueueSlot); 2] {
        [(0, &self.ctrl_q), (1, &self._cursor_q)]
    }

    /// `virtgpu_freeze`, after the submissions in progress. A request gets
    /// `NoQueues` until the restore.
    pub(crate) fn freeze(&self) -> Result<(), VirtioPciError> {
        // virtio_gpu_wait_queue. The gate is free between two looks: the cursor
        // may paint meanwhile.
        let deadline = narf_time::Deadline::after_ms(5_000);
        narf_scheduler::responsive_spin_until(
            || {
                self.reap_fenced_completions();
                !self.has_fenced_in_flight()
            },
            deadline,
        );
        let _gate = ReqGate::acquire(&self.req_gate);
        self.reap_fenced_locked();
        if self.has_fenced_in_flight() {
            return Err(VirtioPciError::CompletionTimeout);
        }
        // SAFETY: the driver owns the device, and the gate keeps requests out.
        let parked = self.without_nested_flush(|| unsafe { park(&self.common, &self.queues()) })?;
        *self.parked.lock() = Some(parked);
        Ok(())
    }

    /// `virtgpu_restore`. The reset has cost the device its resources, so the
    /// scanout is made again and shows what it did.
    pub(crate) fn restore(&self) -> Result<(), VirtioPciError> {
        let _gate = ReqGate::acquire(&self.req_gate);
        let Some(parked) = self.parked.lock().take() else {
            return Ok(());
        };
        self.without_nested_flush(|| {
            // SAFETY: the driver owns the device and the queue memory.
            unsafe { unpark(&self.common, self.negotiated, parked, &self.queues()) }
        })?;
        if !self.is_ready() {
            return Ok(());
        }
        let mode = self.mode();
        // SAFETY: the gate is held, and the mode was checked against the buffer.
        unsafe {
            self.program_scanout(mode.width, mode.height)?;
            self.flush_inner()
        }
    }

    fn has_fenced_in_flight(&self) -> bool {
        self.fence_slots.lock().iter().any(|slot| slot.in_flight)
    }

    /// Run `f`, which may tick the sleep pumps, with the request gate held. A
    /// flush of the cursor pump skips, as in [`submit`](Self::submit).
    fn without_nested_flush<R>(&self, f: impl FnOnce() -> R) -> R {
        let cpu = &self.req_gate_submit_cpu;
        let before = cpu.swap(narf_lib::percpu::current_cpu(), Ordering::Relaxed);
        let result = f();
        cpu.store(before, Ordering::Relaxed);
        result
    }

    /// Physical base address of the scanout DMA buffer. On x86_64
    /// (`KERNEL_PHYS_OFFSET == 0`) this is also the kernel-virtual
    /// address. Exposed so `/dev/fb0` can alias the scanout's frames
    /// into a userspace `mmap`. Stable for the controller's lifetime
    /// once `init_scanout` has run.
    pub fn scanout_phys(&self) -> u64 {
        self.scanout_buf.phys_addr().raw()
    }

    /// Borrow a `Framebuffer` view over the scanout buffer.
    /// Caller-side updates land in DMA memory; call `flush` to push
    /// them to the host scanout via TRANSFER + FLUSH.
    ///
    /// # Safety
    /// Caller must ensure no concurrent draw is in flight; FB writes
    /// go directly through the DMA mapping without a lock.
    pub unsafe fn framebuffer(&self) -> Framebuffer {
        // SAFETY: scanout_buf is identity-mapped + sized for w*h*4.
        unsafe {
            Framebuffer::new(
                self.scanout_buf.cpu_mut_ptr::<u32>(),
                self.mode().width,
                self.mode().height,
                self.mode().width,
            )
        }
    }

    /// Paint a solid 32-bit BGRA color across the entire scanout
    /// buffer, then issue TRANSFER + FLUSH so it's visible. Test
    /// hook + sanity smoke. Serialised by the device's request gate.
    pub fn paint_solid(&self, bgra: u32) -> Result<(), VirtioPciError> {
        let _gate = ReqGate::acquire(&self.req_gate);
        // SAFETY: scanout_buf is identity-mapped + sized w*h*4.
        unsafe {
            let p = self.scanout_buf.cpu_mut_ptr::<u32>();
            let mode = self.mode();
            for i in 0..(mode.width * mode.height) as usize {
                core::ptr::write_volatile(p.add(i), bgra);
            }
            self.flush_inner()
        }
    }

    /// Paint a 32x32 BGRA test pattern centered in the scanout, on
    /// top of a contrasting fill — useful for visual confirmation
    /// that the TRANSFER + FLUSH path actually pushed pixels.
    /// Serialised by the device's request gate.
    pub fn paint_test_pattern(&self) -> Result<(), VirtioPciError> {
        let _gate = ReqGate::acquire(&self.req_gate);
        // Magenta background + cyan center square.
        // SAFETY: scanout_buf is identity-mapped + sized w*h*4.
        unsafe {
            let p = self.scanout_buf.cpu_mut_ptr::<u32>();
            let mode = self.mode();
            for y in 0..mode.height as usize {
                for x in 0..mode.width as usize {
                    let in_box = x >= (mode.width as usize / 2 - 16)
                        && x < (mode.width as usize / 2 + 16)
                        && y >= (mode.height as usize / 2 - 16)
                        && y < (mode.height as usize / 2 + 16);
                    let c = if in_box { 0xFF00FFFFu32 } else { 0xFFFF00FFu32 };
                    core::ptr::write_volatile(p.add(y * mode.width as usize + x), c);
                }
            }
            self.flush_inner()
        }
    }

    /// TRANSFER_TO_HOST_2D + RESOURCE_FLUSH for the entire scanout.
    /// Call after every batch of FB writes the user wants visible.
    ///
    /// This is the framebuffer hot path — it runs on every console
    /// scroll / cursor blink — so it must NOT be reached through the
    /// IRQ-masking global `CONTROLLER` lock. The request gate provides
    /// the same mutual exclusion while leaving interrupts enabled on
    /// the waiting CPU for the (up to two-second) device round-trips.
    pub fn flush(&self) -> Result<(), VirtioPciError> {
        // Re-entrancy guard. A GPU submit holds `req_gate` while it drives
        // `sleep_pumps` (to keep serial / cursor / FB alive across the up-to-
        // 2 s device round-trip). One of those pumps is the FB cursor, which
        // paints through `fb.flush()` → THIS `flush()`. On the CPU already
        // spinning in `submit()`, re-acquiring `req_gate` here spins forever on
        // a gate that CPU itself holds — the outer submit can never progress to
        // release it. That is a hard deadlock: it wedged kwin's very first
        // SETCRTC present inside `virtio.flush()` and left the compositor frozen
        // on a black screen (it never returned to accept wayland clients). A
        // nested cursor flush is best-effort, so skip it; the cursor repaints on
        // the next pump tick once the gate is free.
        if flush_would_reenter(
            self.req_gate_submit_cpu.load(Ordering::Relaxed),
            narf_lib::percpu::current_cpu(),
        ) {
            return Ok(());
        }
        let _gate = ReqGate::acquire(&self.req_gate);
        // SAFETY: the device is only reachable after bring_up; the gate
        // excludes concurrent users of the request scratch.
        unsafe { self.flush_inner() }
    }

    /// Gate-free body of [`flush`], shared with the paint helpers.
    ///
    /// # Safety
    /// Caller holds the request gate; `bring_up` must have completed.
    unsafe fn flush_inner(&self) -> Result<(), VirtioPciError> {
        // SAFETY: req/resp buffers + queue prepared.
        unsafe {
            let mode = self.mode();
            self.transfer_to_host_2d(1, 0, 0, mode.width, mode.height)?;
            self.resource_flush(1, 0, 0, mode.width, mode.height)?;
        }
        Ok(())
    }

    /// Internal: submit a request and wait for the response.
    ///
    /// `req_len` and `resp_len` are the byte counts of the
    /// request/response bodies (request copied into `req_buf`,
    /// response written into `resp_buf` by the device).
    ///
    /// # Safety
    /// `bring_up` complete; req body already written into req_buf;
    /// caller holds the request gate (the ctrl queue has its own lock,
    /// but the req/resp scratch does not).
    unsafe fn submit(&self, req_len: usize, resp_len: usize) -> Result<(), VirtioPciError> {
        let descs = [
            VirtqDesc {
                addr: self.req_buf.dma_addr().raw(),
                len: req_len as u32,
                flags: VIRTQ_DESC_F_NEXT,
                next: 0, // patched by Virtqueue::add_buffer
            },
            VirtqDesc {
                addr: self.resp_buf.dma_addr().raw(),
                len: resp_len as u32,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        ];
        let head = {
            let mut g = self.ctrl_q.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            q.add_buffer(&descs)
                .ok_or(VirtioPciError::AddBufferFailed)?
        };
        let off = (self.ctrl_q_notify_off as u64) * (self.notify_off_multiplier as u64);
        compiler_fence(Ordering::SeqCst);
        // SAFETY: identity-mapped notify region.
        unsafe {
            self.notify.write16(off, 0);
        }
        // responsive_spin_until ticks sleep_pumps so cursor/FB stay alive
        // while waiting for the device to publish a used-ring entry. Those
        // pumps run WHILE `req_gate` is held; the cursor pump re-enters this
        // device through `flush()`. Publish the CPU spinning here so that
        // nested `flush()` skips instead of deadlocking on the held gate.
        let prev_submit_cpu = self
            .req_gate_submit_cpu
            .swap(narf_lib::percpu::current_cpu(), Ordering::Relaxed);
        let mut q_err = false;
        let done = narf_scheduler::responsive_spin_until(
            || {
                let elem = {
                    let mut g = self.ctrl_q.lock();
                    match g.as_mut() {
                        Some(q) => q.poll_used(),
                        None => {
                            q_err = true;
                            return true;
                        }
                    }
                };
                match elem {
                    Some((id, _)) if id == head as u32 => true,
                    // A fenced async submission retired while this sync
                    // command was in flight; route it to its slot. Dropping
                    // it here would leak its descriptor chain and lose the
                    // fence completion.
                    Some((id, _)) => {
                        self.complete_async_used(id);
                        false
                    }
                    None => false,
                }
            },
            narf_time::Deadline::after_ms(1_000),
        );
        self.req_gate_submit_cpu
            .store(prev_submit_cpu, Ordering::Relaxed);
        if q_err {
            return Err(VirtioPciError::NoQueues);
        }
        if !done {
            return Err(VirtioPciError::CompletionTimeout);
        }
        let mut g = self.ctrl_q.lock();
        if let Some(q) = g.as_mut() {
            q.free_chain(head as u32);
        }
        Ok(())
    }

    /// Internal: write a 24-byte ctrl_hdr at offset 0 of req_buf,
    /// followed by `body_bytes` starting at offset 24.
    fn write_request(&self, cmd: u32, body: &[u8]) {
        // SAFETY: req_buf is 4 KiB; we write 24 + body.len() <= 4096.
        unsafe {
            // ctrl_hdr fields: type, flags, fence_id_lo, fence_id_hi,
            // ctx_id, padding (all little-endian).
            core::ptr::write_volatile(self.req_buf.cpu_mut_ptr::<u32>(), cmd);
            core::ptr::write_volatile(self.req_buf.cpu_mut_ptr_at::<u32>(4), 0); // flags
            core::ptr::write_volatile(self.req_buf.cpu_mut_ptr_at::<u64>(8), 0); // fence_id
            core::ptr::write_volatile(self.req_buf.cpu_mut_ptr_at::<u32>(16), 0); // ctx_id
            core::ptr::write_volatile(self.req_buf.cpu_mut_ptr_at::<u32>(20), 0); // padding
                                                                                  // Bulk copy the body — coherent DMA memory, not MMIO, so
                                                                                  // per-byte volatile buys nothing (see the virtio-blk DMA
                                                                                  // copy fix). Ordering vs. the device is provided by the
                                                                                  // SeqCst fence before the notify write in `submit`.
            core::ptr::copy_nonoverlapping(
                body.as_ptr(),
                self.req_buf.cpu_mut_ptr_at::<u8>(24),
                body.len(),
            );
        }
    }

    /// Copy a complete virtio-gpu wire request into the shared coherent
    /// request buffer. Used by typed 3D builders which carry a non-zero
    /// context id in the common header.
    fn write_raw_request(&self, request: &[u8]) {
        assert!(request.len() <= self.req_buf.len());
        // SAFETY: `req_buf` is coherent, kernel-mapped DMA memory and the
        // caller has bounded `request` to its allocation length. Ordering
        // against the device is provided by `submit`'s fence before notify.
        unsafe {
            core::ptr::copy_nonoverlapping(
                request.as_ptr(),
                self.req_buf.cpu_mut_ptr::<u8>(),
                request.len(),
            );
        }
    }

    /// Internal: read the response type word from the start of resp_buf.
    fn response_type(&self) -> u32 {
        // SAFETY: resp_buf is 4 KiB.
        unsafe { core::ptr::read_volatile(self.resp_buf.cpu_ptr::<u32>()) }
    }

    /// Submit GET_DISPLAY_INFO and parse the response into `out`.
    unsafe fn fetch_display_info(
        &self,
        out: &mut [DisplayMode; MAX_SCANOUTS],
    ) -> Result<(), VirtioPciError> {
        self.write_request(CMD_GET_DISPLAY_INFO, &[]);
        // SAFETY: req/resp buffers prepared.
        unsafe {
            self.submit(HDR_LEN, HDR_LEN + MAX_SCANOUTS * 24)?;
        }
        let response = self.response_type();
        if response != RESP_OK_DISPLAY_INFO {
            return Err(VirtioPciError::UnexpectedResponse(response));
        }
        let p = self.resp_buf.dma_addr().raw();
        for (i, slot) in out.iter_mut().enumerate().take(MAX_SCANOUTS) {
            let entry = p + HDR_LEN as u64 + (i as u64) * 24;
            // SAFETY: resp_buf is 4 KiB and we never read past 408.
            let _x = unsafe {
                core::ptr::read_volatile(
                    (self.resp_buf).cpu_ptr_at::<u32>((entry) - (self.resp_buf).dma_addr().raw()),
                )
            };
            // SAFETY: same.
            let _y = unsafe {
                core::ptr::read_volatile(
                    (self.resp_buf)
                        .cpu_ptr_at::<u32>((entry + 4) - (self.resp_buf).dma_addr().raw()),
                )
            };
            // SAFETY: same.
            let w = unsafe {
                core::ptr::read_volatile(
                    (self.resp_buf)
                        .cpu_ptr_at::<u32>((entry + 8) - (self.resp_buf).dma_addr().raw()),
                )
            };
            // SAFETY: same.
            let h = unsafe {
                core::ptr::read_volatile(
                    (self.resp_buf)
                        .cpu_ptr_at::<u32>((entry + 12) - (self.resp_buf).dma_addr().raw()),
                )
            };
            // SAFETY: same.
            let en = unsafe {
                core::ptr::read_volatile(
                    (self.resp_buf)
                        .cpu_ptr_at::<u32>((entry + 16) - (self.resp_buf).dma_addr().raw()),
                )
            };
            *slot = DisplayMode {
                width: w,
                height: h,
                enabled: en != 0,
            };
        }
        Ok(())
    }

    unsafe fn resource_create_2d(
        &self,
        resource_id: u32,
        format: u32,
        w: u32,
        h: u32,
    ) -> Result<(), VirtioPciError> {
        let mut body = [0u8; 16];
        body[0..4].copy_from_slice(&resource_id.to_le_bytes());
        body[4..8].copy_from_slice(&format.to_le_bytes());
        body[8..12].copy_from_slice(&w.to_le_bytes());
        body[12..16].copy_from_slice(&h.to_le_bytes());
        self.write_request(CMD_RESOURCE_CREATE_2D, &body);
        // SAFETY: req/resp prepared.
        unsafe {
            self.submit(HDR_LEN + 16, HDR_LEN)?;
        }
        let response = self.response_type();
        if response != RESP_OK_NODATA {
            return Err(VirtioPciError::UnexpectedResponse(response));
        }
        Ok(())
    }

    unsafe fn resource_attach_backing(
        &self,
        resource_id: u32,
        phys: u64,
        len: u32,
    ) -> Result<(), VirtioPciError> {
        let entries = [cmd::MemEntry {
            addr: phys,
            length: len,
        }];
        // SAFETY: caller holds the request gate and the one-entry slice is
        // valid for this synchronous submission.
        unsafe { self.resource_attach_backing_entries(resource_id, &entries) }
    }

    /// Attach one or more guest-physical backing segments to a resource.
    ///
    /// # Safety
    /// Caller holds `req_gate`; every entry remains DMA-owned until the
    /// resource is detached and unreferenced.
    unsafe fn resource_attach_backing_entries(
        &self,
        resource_id: u32,
        entries: &[cmd::MemEntry],
    ) -> Result<(), VirtioPciError> {
        let request_len = HDR_LEN + 8 + entries.len() * 16;
        if entries.is_empty()
            || request_len > CONTROL_REQUEST_BYTES
            || entries
                .iter()
                .any(|entry| entry.addr == 0 || entry.length == 0)
        {
            return Err(VirtioPciError::RequestTooLarge);
        }
        let mut request = alloc::vec![0u8; request_len];
        let written =
            cmd::build_resource_attach_backing_entries(&mut request, resource_id, entries);
        self.write_raw_request(&request);
        // SAFETY: req/resp prepared.
        unsafe {
            self.submit(written, HDR_LEN)?;
        }
        let response = self.response_type();
        if response != RESP_OK_NODATA {
            return Err(VirtioPciError::UnexpectedResponse(response));
        }
        Ok(())
    }

    unsafe fn set_scanout(
        &self,
        scanout_id: u32,
        resource_id: u32,
        w: u32,
        h: u32,
    ) -> Result<(), VirtioPciError> {
        // body: rect (16 bytes: x, y, w, h) + scanout_id (u32) + resource_id (u32).
        let mut body = [0u8; 16 + 8];
        body[0..4].copy_from_slice(&0u32.to_le_bytes()); // x
        body[4..8].copy_from_slice(&0u32.to_le_bytes()); // y
        body[8..12].copy_from_slice(&w.to_le_bytes());
        body[12..16].copy_from_slice(&h.to_le_bytes());
        body[16..20].copy_from_slice(&scanout_id.to_le_bytes());
        body[20..24].copy_from_slice(&resource_id.to_le_bytes());
        self.write_request(CMD_SET_SCANOUT, &body);
        // SAFETY: req/resp prepared.
        unsafe {
            self.submit(HDR_LEN + body.len(), HDR_LEN)?;
        }
        let response = self.response_type();
        if response != RESP_OK_NODATA {
            return Err(VirtioPciError::UnexpectedResponse(response));
        }
        Ok(())
    }

    unsafe fn transfer_to_host_2d(
        &self,
        resource_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) -> Result<(), VirtioPciError> {
        // body: rect (16 bytes) + offset (u64) + resource_id (u32) + padding (u32).
        let mut body = [0u8; 16 + 16];
        body[0..4].copy_from_slice(&x.to_le_bytes());
        body[4..8].copy_from_slice(&y.to_le_bytes());
        body[8..12].copy_from_slice(&w.to_le_bytes());
        body[12..16].copy_from_slice(&h.to_le_bytes());
        body[16..24].copy_from_slice(&0u64.to_le_bytes()); // offset
        body[24..28].copy_from_slice(&resource_id.to_le_bytes());
        // padding zeroed
        self.write_request(CMD_TRANSFER_TO_HOST_2D, &body);
        // SAFETY: req/resp prepared.
        unsafe {
            self.submit(HDR_LEN + body.len(), HDR_LEN)?;
        }
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        Ok(())
    }

    unsafe fn resource_flush(
        &self,
        resource_id: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    ) -> Result<(), VirtioPciError> {
        let mut body = [0u8; 16 + 8];
        body[0..4].copy_from_slice(&x.to_le_bytes());
        body[4..8].copy_from_slice(&y.to_le_bytes());
        body[8..12].copy_from_slice(&w.to_le_bytes());
        body[12..16].copy_from_slice(&h.to_le_bytes());
        body[16..20].copy_from_slice(&resource_id.to_le_bytes());
        // padding zeroed
        self.write_request(CMD_RESOURCE_FLUSH, &body);
        // SAFETY: req/resp prepared.
        unsafe {
            self.submit(HDR_LEN + body.len(), HDR_LEN)?;
        }
        if self.response_type() != RESP_OK_NODATA {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        Ok(())
    }
}

/// Internal: bring up one virtqueue with the given default depth,
/// returning the queue, its layout backing buffer, and the
/// notify-off slot.
unsafe fn setup_queue(
    dma: &DmaDevice,
    common: &VirtioRegion,
    idx: u16,
    default_depth: u16,
) -> Result<(Virtqueue, DmaBuffer, u16), VirtioPciError> {
    // SAFETY: identity-mapped MMIO.
    let qmax = unsafe {
        common.write16(CC_QUEUE_SELECT, idx);
        common.read16(CC_QUEUE_SIZE)
    };
    if qmax == 0 {
        return Err(VirtioPciError::QueueTooSmall);
    }
    let mut qsize = default_depth.min(qmax);
    if !qsize.is_power_of_two() {
        qsize = 1u16 << (15 - qsize.leading_zeros() as u16);
    }
    if qsize == 0 {
        qsize = 1;
    }
    let buf = narf_io::dma_alloc_coherent(dma, 4096, DomainId::DRIVER_2)
        .map_err(|_| VirtioPciError::BarMapFailed)?;
    let layout =
        VirtqueueLayout::new(qsize, buf.dma_addr().raw()).ok_or(VirtioPciError::QueueTooSmall)?;
    // Shared queue-setup helper (#4102): size clamp already done
    // above; programming, NO_VECTOR and enable are the core's.
    // SAFETY: identity-mapped MMIO; layout over buf.
    let notify_off = unsafe { crate::pci::setup_queue(common, idx, &layout, 0xFFFF) }?;
    // SAFETY: zero-initialised coherent DMA.
    let q = unsafe { Virtqueue::new(layout) };
    Ok((q, buf, notify_off))
}

static CONTROLLER: IrqSafeSpinLock<Option<VirtioGpuPci>> = IrqSafeSpinLock::new(None);

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLER.lock().is_some() {
        return Ok(());
    }
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // SAFETY: caller-authority.
    let dev = match unsafe { VirtioGpuPci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    *CONTROLLER.lock() = Some(dev);
    let sleep = Calls {
        freeze: || probed_device().map_or(Ok(()), VirtioGpuPci::freeze),
        restore: || probed_device().map_or(Ok(()), VirtioGpuPci::restore),
    };
    crate::sleep::register("virtio-gpu", cap, device, sleep);
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("vgpu0"),
        kind: narf_drivers::BoundKind::Graphics,
        pci_vid: Some(VIRTIO_GPU_PCI_VENDOR),
        pci_did: Some(VIRTIO_GPU_PCI_DEVICE),
        domain: narf_drivers::BoundKind::Graphics.default_domain(),
    });
    Ok(())
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-gpu-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_GPU_PCI_VENDOR,
            device: VIRTIO_GPU_PCI_DEVICE,
        },
        probe,
    });
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-gpu-pci-legacy",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_GPU_PCI_VENDOR,
            device: VIRTIO_GPU_PCI_DEVICE_LEGACY,
        },
        probe,
    });
}

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

/// Brief-hold accessor for cheap reads (mode, phys addresses). The
/// closure runs under the IRQ-masking `CONTROLLER` lock, so it must
/// NOT perform a device round-trip — use [`probed_device`] for those —
/// nor block.
pub fn with_controller<R>(f: impl FnOnce(&VirtioGpuPci) -> R) -> Option<R> {
    CONTROLLER.lock().as_ref().map(f)
}

/// The probed controller, WITHOUT holding `CONTROLLER` for the
/// caller's use of it.
///
/// `CONTROLLER` is an `IrqSafeSpinLock`; holding it across `flush`'s
/// TRANSFER + FLUSH round-trips (each busy-polled for up to a second)
/// masks interrupts on the waiting CPU for the whole transfer and makes
/// every other CPU touching the GPU spin interrupts-masked too — the
/// same livelock class fixed for virtio-blk. So the lock is taken only
/// long enough to read the installed device's address, then released.
///
/// # Why the reference stays valid
///
/// The `Option` is written exactly once: [`probe`] returns early when a
/// controller is already installed, and nothing ever stores `None`
/// back. The `VirtioGpuPci` therefore is never moved, replaced or
/// dropped after its single install, so a shared reference to it stays
/// valid for the rest of the boot. Unlike virtio-blk there is no `&mut`
/// path at all — every mutation is interior (`mode`/`ready`/`last_err`
/// locks + the request gate) — so aliasing is a non-issue.
/// `smoke_virtio_gpu_device_address_is_stable` pins the install-once
/// invariant, because a later hot-unplug / re-probe change would break
/// it silently.
pub fn probed_device() -> Option<&'static VirtioGpuPci> {
    let ptr: *const VirtioGpuPci = {
        let g = CONTROLLER.lock();
        match g.as_ref() {
            Some(d) => d as *const VirtioGpuPci,
            None => return None,
        }
    };
    // SAFETY: install-once, never-moved, never-dropped — see above.
    Some(unsafe { &*ptr })
}

/// The installed controller's address, or `None` before probe. Test
/// hook for the install-once invariant `probed_device` relies on.
#[doc(hidden)]
pub fn dbg_device_addr() -> Option<usize> {
    CONTROLLER
        .lock()
        .as_ref()
        .map(|d| d as *const VirtioGpuPci as usize)
}

extern crate alloc;

// Unused-but-reserved: CMD_RESOURCE_UNREF is defined for future
// teardown work (not used in M0 since the scanout resource lives
// for the lifetime of the kernel).
const _UNUSED: u32 = CMD_RESOURCE_UNREF;
