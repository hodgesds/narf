// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
//
// Live EHCI/OHCI/UHCI operation follows the host-controller
// programming models of Linux drivers/usb/host/ehci-hcd.c,
// ohci-hcd.c and uhci-hcd.c (GPL-2.0-or-later) at the level of
// register sequences and schedule shapes; the implementation here
// is written against the public EHCI 1.0, OpenHCI 1.0a and UHCI
// 1.1 specifications cited in ehci.rs / ohci.rs / uhci.rs.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

/*! Live EHCI / OHCI / UHCI host controllers (issue #749).
//!
//! The register/descriptor codecs and schedule builders in
//! [`crate::ehci`], [`crate::ohci`], [`crate::uhci`] and the
//! `*_schedule` modules describe the wire formats; this module is
//! the live driver behind them: PCI probe and bring-up (legacy
//! ownership hand-off, controller reset, schedule bases, run),
//! root-hub port power/reset and companion-port routing, device
//! enumeration (address assignment, descriptors, configuration),
//! hub downstream enumeration, and control / bulk / interrupt /
//! isochronous transfers, all surfaced to class drivers through
//! the same [`crate::device::USBDevice`] handle xHCI devices use.
//!
//! ## Schedule shape
//!
//! One persistent queue head per configured endpoint, allocated
//! from a per-controller DMA arena (32-bit masked coherent
//! memory; all three controllers are 32-bit DMA masters on the
//! data structures used here — EHCI `CTRLDSSEGMENT` is programmed
//! to zero and the arena is allocated below 4 GiB):
//!
//! - **EHCI**: async endpoints (control/bulk) sit in the async
//!   ring behind a reclaim-head dummy QH; interrupt endpoints sit
//!   in a QH chain reachable from every periodic frame-list entry
//!   (polled each 1 ms frame, one microframe S-mask; a device
//!   whose interval is longer simply NAKs the extra polls);
//!   isochronous transfers are single iTDs (high-speed) or siTDs
//!   (full/low-speed behind a hub TT) linked into the frame-list
//!   entry two frames ahead. Low/full-speed devices behind a
//!   high-speed hub go through split transactions (QH hub
//!   address/port + S/C masks).
//! - **OHCI**: control and bulk ED lists (`HcControlHeadED` /
//!   `HcBulkHeadED`, list-filled bits rung on submit), interrupt
//!   and isochronous EDs chained from every HCCA interrupt-table
//!   entry (1 ms poll, as above).
//! - **UHCI**: every frame-list entry points at the isochronous
//!   TD chain (when one is posted), then the interrupt QH, then
//!   the async (control/bulk) QH chain, depth-first.
//!
//! A transfer is a chain of TDs built in arena slots plus one
//! coherent bounce buffer; completion is observed from the TD
//! status words (the INTx handler acknowledges the controller
//! status registers and wakes the supervisor — it never touches
//! schedule memory). One transfer may be outstanding per
//! endpoint, matching the retained-TD contract of the xHCI bulk
//! owner; a second submit on a busy endpoint is refused.
//!
//! ## Enumeration and dispatch
//!
//! A per-controller supervisor task polls root-hub ports (and
//! hub downstream ports), debounces connects, resets, assigns
//! addresses, reads descriptors, sets the configuration and
//! dispatches: hubs are walked by the supervisor itself, HID
//! interfaces bind through usbhid ([`crate::hid::raw`]) as they do
//! on xHCI, and everything else is offered to the USB class-driver
//! registry with a [`crate::device::USBDevice`], exactly as the
//! xHCI cascade offers it. Each device is registered with
//! [`crate::usbdev`] first, and stays unconfigured until
//! [`crate::usb_authorization`] allows it. Disconnect detaches class bindings
//! (`dispatch_unbind`), tears the endpoint queues out of the
//! schedules and frees the address for reuse under a fresh
//! generation, so stale `USBDevice` handles fail closed.
//!
//! EHCI root ports that train full/low-speed are released to the
//! companion controller (`PORTSC.PortOwner`) when the EHCI
//! reports companion controllers or a companion is bound; the
//! companion's supervisor then enumerates the device. With no
//! companion the port cannot be driven (EHCI has no transaction
//! translator of its own) and the device is logged and left.
// */

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{compiler_fence, AtomicBool, AtomicU64, Ordering};

use narf_bus::{BusAddr, BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, Write};
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::attach::AttachOutcome;
use crate::device::UsbError;
use crate::hub::{clear_tt_buffer_request, HubDescriptor, PortWalk, TtEndpointType, TtRequest};
use crate::usb_authorization::{self, Job};
use crate::usb_port::{may_attempt, note_attempt, HubId};
use crate::usbdev::{Owner, UsbDev};
use crate::xhci::{EndpointConfig, EndpointKind, PortSpeed, Route, Topology};

#[path = "legacy_persist.rs"]
mod persist;
#[path = "legacy_sleep.rs"]
pub(crate) mod sleep;

/// Which legacy controller flavour a [`LegacyController`] drives.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Ehci,
    Ohci,
    Uhci,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Ehci => "ehci",
            Kind::Ohci => "ohci",
            Kind::Uhci => "uhci",
        }
    }
    /// PCI prog-if under class 0x0C / subclass 0x03.
    pub fn prog_if(self) -> u8 {
        match self {
            Kind::Ehci => 0x20,
            Kind::Ohci => 0x10,
            Kind::Uhci => 0x00,
        }
    }
}

/// Controller ids for legacy controllers start above the xHCI id
/// space so `(controller, slot)` keys in the class registry and
/// module datapath never alias an xHCI device.
pub const LEGACY_ID_BASE: u8 = crate::xhci::MAX_CONTROLLERS as u8;
pub(crate) const MAX_LEGACY_CONTROLLERS: usize = 16;
// USB addresses are 1..=127; slot id == USB address on legacy
// controllers (there is no slot context indirection).

// ── Register access ─────────────────────────────────────────────

/// Register window: MMIO BAR (EHCI/OHCI) or I/O-port BAR (UHCI,
/// x86_64 only — aarch64 has no I/O-port space to drive it with).
#[derive(Debug)]
enum Window {
    Mmio(MmioRegion),
    // I/O-port base is only read on x86_64; aarch64 has no I/O
    // space, so the field is intentionally unread there.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    Io(u16),
}

impl Window {
    fn read32(&self, off: u64) -> u32 {
        match self {
            // SAFETY: BAR mapped by probe; offsets are the
            // controller's own register map, bounds-checked by
            // the callers against the BAR length at bring-up.
            Window::Mmio(m) => unsafe { m.read32(off) },
            #[cfg(target_arch = "x86_64")]
            // SAFETY: I/O BAR base from the PCI function we own.
            Window::Io(base) => unsafe { narf_arch::x86_64::io_port::inl(base + off as u16) },
            #[cfg(not(target_arch = "x86_64"))]
            Window::Io(_) => u32::MAX,
        }
    }
    fn write32(&self, off: u64, v: u32) {
        match self {
            // SAFETY: as read32; exclusive ownership from probe.
            Window::Mmio(m) => unsafe { m.write32(off, v) },
            #[cfg(target_arch = "x86_64")]
            // SAFETY: as read32.
            Window::Io(base) => unsafe { narf_arch::x86_64::io_port::outl(base + off as u16, v) },
            #[cfg(not(target_arch = "x86_64"))]
            Window::Io(_) => {}
        }
    }
    fn read16(&self, off: u64) -> u16 {
        match self {
            // SAFETY: as read32.
            Window::Mmio(m) => unsafe { m.read16(off) },
            #[cfg(target_arch = "x86_64")]
            // SAFETY: as read32.
            Window::Io(base) => unsafe { narf_arch::x86_64::io_port::inw(base + off as u16) },
            #[cfg(not(target_arch = "x86_64"))]
            Window::Io(_) => u16::MAX,
        }
    }
    fn write16(&self, off: u64, v: u16) {
        match self {
            // SAFETY: as read32.
            Window::Mmio(m) => unsafe { m.write16(off, v) },
            #[cfg(target_arch = "x86_64")]
            // SAFETY: as read32.
            Window::Io(base) => unsafe { narf_arch::x86_64::io_port::outw(base + off as u16, v) },
            #[cfg(not(target_arch = "x86_64"))]
            Window::Io(_) => {}
        }
    }
    fn write8(&self, off: u64, v: u8) {
        match self {
            // SAFETY: as read32.
            Window::Mmio(m) => unsafe { m.write8(off, v) },
            #[cfg(target_arch = "x86_64")]
            // SAFETY: as read32.
            Window::Io(base) => unsafe { narf_arch::x86_64::io_port::outb(base + off as u16, v) },
            #[cfg(not(target_arch = "x86_64"))]
            Window::Io(_) => {}
        }
    }
}

/// The registers of a controller. In a sleep of the system they are out of
/// reach (`HCD_FLAG_HW_ACCESSIBLE`): reads give all ones, and writes go nowhere.
#[derive(Debug)]
struct Regs {
    window: Window,
    asleep: AtomicBool,
}

impl Regs {
    fn new(window: Window) -> Self {
        Self {
            window,
            asleep: AtomicBool::new(false),
        }
    }
    fn asleep(&self) -> bool {
        self.asleep.load(Ordering::SeqCst)
    }
    fn read32(&self, off: u64) -> u32 {
        if self.asleep() {
            return u32::MAX;
        }
        self.window.read32(off)
    }
    fn write32(&self, off: u64, v: u32) {
        if !self.asleep() {
            self.window.write32(off, v);
        }
    }
    fn read16(&self, off: u64) -> u16 {
        if self.asleep() {
            return u16::MAX;
        }
        self.window.read16(off)
    }
    fn write16(&self, off: u64, v: u16) {
        if !self.asleep() {
            self.window.write16(off, v);
        }
    }
    fn write8(&self, off: u64, v: u8) {
        if !self.asleep() {
            self.window.write8(off, v);
        }
    }
}

// ── DMA arena ───────────────────────────────────────────────────

/// Fixed-size descriptor slot. 64 bytes covers an EHCI QH (48),
/// iTD (64), siTD (32), qTD (32), OHCI ED/TD (16/32) and UHCI
/// QH/TD (8/32) with the alignment every flavour requires.
const SLOT_SIZE: usize = 64;
const ARENA_SLOTS: usize = 1024;
/// Frame list (EHCI periodic / UHCI) lives at the arena head:
/// 1024 entries. The OHCI HCCA (256 B) shares the same space.
const SCHEDULE_BYTES: usize = 4096;

/// Free-list allocator over coherent, 32-bit-masked memory. It starts with
/// one chunk of [`ARENA_SLOTS`] slots, whose first SCHEDULE_BYTES are the
/// frame list / HCCA, and gets more ([`LegacyController::reserve`]) when long
/// transfers need them, as Linux's DMA pools do.
#[derive(Debug)]
struct Arena {
    buf: DmaBuffer,
    more: Vec<DmaBuffer>,
    free: Vec<u32>,
}

fn arena_chunk(dma: &narf_io::DmaDevice) -> Option<DmaBuffer> {
    dma.alloc_coherent_masked(SLOT_SIZE * ARENA_SLOTS, DomainId::HOST, 0xFFFF_FFFF)
        .ok()
}

impl Arena {
    fn new(dma: &narf_io::DmaDevice) -> Option<Self> {
        let buf = arena_chunk(dma)?;
        // The frame list must be 4 KiB aligned (EHCI
        // PERIODICLISTBASE / UHCI FRBASEADD) and the HCCA 256 B
        // aligned; a coherent allocation is page-aligned, but
        // verify rather than assume — a misaligned base would
        // make the controller walk the wrong memory.
        if buf.dma_addr().raw() & 0xFFF != 0 {
            return None;
        }
        let first = (SCHEDULE_BYTES / SLOT_SIZE) as u32;
        Some(Self {
            buf,
            more: Vec::new(),
            free: (first..ARENA_SLOTS as u32).rev().collect(),
        })
    }
    fn grow(&mut self, chunk: DmaBuffer) {
        self.more.push(chunk);
        let first = (self.more.len() * ARENA_SLOTS) as u32;
        self.free.extend((first..first + ARENA_SLOTS as u32).rev());
    }
    fn base(&self) -> u32 {
        self.buf.dma_addr().raw() as u32
    }
    /// The chunk of `slot` and its offset there.
    fn slot_place(&self, slot: u32) -> (&DmaBuffer, u32) {
        let chunk = match slot as usize / ARENA_SLOTS {
            0 => &self.buf,
            n => &self.more[n - 1],
        };
        (chunk, slot % ARENA_SLOTS as u32 * SLOT_SIZE as u32)
    }
    fn slot_phys(&self, slot: u32) -> u32 {
        let (chunk, off) = self.slot_place(slot);
        chunk.dma_addr().raw() as u32 + off
    }
    fn alloc(&mut self) -> Option<u32> {
        let slot = self.free.pop()?;
        self.zero_slot(slot);
        Some(slot)
    }
    fn free_slot(&mut self, slot: u32) {
        self.zero_slot(slot);
        self.free.push(slot);
    }
    fn zero_slot(&self, slot: u32) {
        let (chunk, off) = self.slot_place(slot);
        // SAFETY: the slot is inside its chunk; the caller guarantees the
        // controller no longer walks it (fresh slot, or unlinked + frame
        // boundary passed).
        unsafe {
            core::ptr::write_bytes(chunk.cpu_mut_ptr_at::<u8>(u64::from(off)), 0, SLOT_SIZE);
        }
    }
    /// Where the arena has the `len` bytes at bus address `phys`.
    fn place(&self, phys: u32, len: usize) -> Option<(&DmaBuffer, u64)> {
        let found = core::iter::once(&self.buf)
            .chain(&self.more)
            .find_map(|chunk| {
                let off = phys.wrapping_sub(chunk.dma_addr().raw() as u32) as usize;
                (off < SLOT_SIZE * ARENA_SLOTS && off + len <= SLOT_SIZE * ARENA_SLOTS)
                    .then_some((chunk, off as u64))
            });
        debug_assert!(found.is_some());
        found
    }
    fn write32(&self, phys: u32, v: u32) {
        let Some((chunk, off)) = self.place(phys, 4) else {
            return;
        };
        compiler_fence(Ordering::SeqCst);
        // SAFETY: descriptor memory inside the arena; volatile
        // because the controller reads it asynchronously.
        unsafe {
            core::ptr::write_volatile(chunk.cpu_mut_ptr_at::<u32>(off), v);
        }
        compiler_fence(Ordering::SeqCst);
    }
    fn read32(&self, phys: u32) -> u32 {
        let Some((chunk, off)) = self.place(phys, 4) else {
            return 0;
        };
        compiler_fence(Ordering::SeqCst);
        // SAFETY: as write32.
        let v = unsafe { core::ptr::read_volatile(chunk.cpu_ptr_at::<u32>(off)) };
        compiler_fence(Ordering::SeqCst);
        v
    }
    fn write_bytes(&self, phys: u32, bytes: &[u8]) {
        let Some((chunk, off)) = self.place(phys, bytes.len()) else {
            return;
        };
        // SAFETY: as write32.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                chunk.cpu_mut_ptr_at::<u8>(off),
                bytes.len(),
            );
        }
        compiler_fence(Ordering::SeqCst);
    }
}

// ── Device / endpoint state ─────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Sched {
    /// EHCI async ring / OHCI control+bulk lists / UHCI async chain.
    Async,
    /// Periodic chain (interrupt).
    Periodic,
    /// Isochronous: no persistent queue head on EHCI/UHCI; an
    /// OHCI isochronous ED joins the periodic chain.
    Isoch,
}

#[derive(Debug)]
struct Pending {
    serial: u64,
    kind: EndpointKind,
    /// TD arena slots in chain order.
    tds: Vec<u32>,
    /// Bounce buffer (setup+data for control; data otherwise).
    buf: DmaBuffer,
    /// Offset of the data stage inside `buf` (8 for control).
    data_off: usize,
    /// Requested data length.
    len: usize,
    is_in: bool,
    /// EHCI frame-list index an iTD/siTD was linked into.
    frame: Option<usize>,
    /// Per-stage lengths in TD order (isoch: one entry).
    stage_lens: Vec<usize>,
    control: bool,
    speed: PortSpeed,
    /// Terminal result once observed: Ok(bytes) / Err.
    done: Option<Result<usize, UsbError>>,
}

#[derive(Debug)]
struct Endpoint {
    cfg: EndpointConfig,
    sched: Sched,
    /// Queue-head arena slot (0 = none; isoch EHCI/UHCI).
    qh: u32,
    /// OHCI dummy TD slot (ED tail sentinel); 0 otherwise.
    dummy: u32,
    /// Data toggle for the next TD (bulk/interrupt).
    toggle: bool,
    halted: bool,
    pending: Option<Pending>,
    /// Out of the schedule after a cancel, until [`LegacyController::reap`]
    /// links it again.
    stopping: bool,
}

impl Endpoint {
    /// A transfer is posted, or the controller may still be using a
    /// cancelled one.
    fn busy(&self) -> bool {
        self.pending.is_some() || self.stopping
    }
}

#[derive(Debug)]
struct Device {
    generation: u64,
    /// Root-hub port (1-based) this device's path starts at.
    root_port: u8,
    /// Parent hub slot + downstream port, when behind a hub.
    parent: Option<(u8, u8)>,
    speed: PortSpeed,
    ep0_mps: u16,
    endpoints: BTreeMap<u8, Endpoint>,
    /// The hub descriptor when a hub is bound here.
    hub: Option<HubDescriptor>,
    /// EHCI split-transaction parent: (hub address, hub port)
    /// for a low/full-speed device behind a high-speed hub.
    tt: Option<(u8, u8)>,
}

#[derive(Debug)]
struct Inner {
    arena: Arena,
    devices: BTreeMap<u8, Device>,
    next_generation: u64,
    next_serial: u64,
    /// EHCI async reclaim-head dummy QH slot.
    async_head: u32,
    /// EHCI qTD that stops a queue: a short read goes there (`dummy` in
    /// Linux).
    stop_qtd: u32,
    /// UHCI skeleton QHs.
    uhci_intr_qh: u32,
    uhci_async_qh: u32,
    /// Isochronous TDs currently linked (EHCI frame entries /
    /// UHCI frame-list head chain), by arena slot.
    iso_linked: Vec<(u32, usize, u32)>,
    /// Unlinked memory that the controller may still be using.
    retired: Vec<Retired>,
    next_retired: u64,
    /// EHCI async-advance cycles started and ended.
    advance_rung: u64,
    advance_done: u64,
    /// When the running cycle was started.
    advance_at: u64,
    /// Translator buffers of split transfers that ended badly
    /// (`usb_hub_clear_tt_buffer`): hub address and request.
    tt_clears: Vec<(u8, TtRequest)>,
}

/// Descriptors and transfer buffers taken out of the schedules, which the
/// controller may still be using (Linux `QH_STATE_UNLINK`, `ED_UNLINK`,
/// `QH_STATE_UNLINKING`). [`LegacyController::reap`] releases them.
#[derive(Debug, Default)]
struct Retired {
    id: u64,
    /// Arena slots to free: descriptors, and queue heads that go away.
    slots: Vec<u32>,
    bufs: Vec<DmaBuffer>,
    /// Every queue head that was unlinked.
    qhs: Vec<RetiredQh>,
    /// EHCI: the async-advance cycle that must have ended.
    advance: u64,
    /// EHCI: the overlays were seen at rest, the last cycle is running.
    rested: bool,
    /// Frame number at the unlink.
    frame: u32,
    /// The endpoint to link again afterwards (a cancelled transfer).
    restart: Option<(u8, u64, u8)>,
}

#[derive(Debug)]
struct RetiredQh {
    slot: u32,
    /// EHCI: current qTD and token of the overlay, and when they were read.
    seen: Option<(u32, u32, u64)>,
}

impl Retired {
    fn transfer(&mut self, pending: Pending) {
        self.slots.extend(pending.tds);
        self.bufs.push(pending.buf);
    }
    /// A queue head (0 = none) that goes away with its dummy TD.
    fn queue(&mut self, qh: u32, dummy: u32) {
        if qh != 0 {
            self.slots.push(qh);
            self.qhs.push(RetiredQh {
                slot: qh,
                seen: None,
            });
        }
        if dummy != 0 {
            self.slots.push(dummy);
        }
    }
}

/// Frame boundaries that must pass after an unlink. The controller may
/// have read the old links up to a frame ahead.
const QUIET_FRAMES: u32 = 3;
/// Frame counter bits that EHCI, OHCI and UHCI have in common.
const FRAME_MASK: u32 = 0x7FF;
/// OHCI ED dword 0: skip this endpoint.
const OHCI_ED_SKIP: u32 = 1 << 14;
/// How long an EHCI overlay must have stayed the same (Linux
/// `EHCI_HRTIMER_ACTIVE_UNLINK`).
const QUIET_OVERLAY_NS: u64 = 2_000_000;
/// When a cycle counts as ended although the doorbell is still set (Linux
/// `EHCI_HRTIMER_IAA_WATCHDOG`).
const IAA_WATCHDOG_NS: u64 = 10_000_000;
/// How long a caller waits for the controller to let go.
const SETTLE_MS: u64 = 500;

/// One bound legacy host controller.
pub struct LegacyController {
    dma: narf_io::DmaDevice,
    id: u8,
    kind: Kind,
    bus_addr: BusAddr,
    regs: Regs,
    /// EHCI operational-register offset (CAPLENGTH); 0 otherwise.
    op_off: u64,
    n_ports: u8,
    /// EHCI companion-controller count from HCSPARAMS.
    n_companions: u8,
    inner: IrqSafeSpinLock<Inner>,
    /// Supervisor waker, poked by the INTx handler.
    waker: IrqSafeSpinLock<Option<core::task::Waker>>,
    irq_pending: AtomicBool,
    irq_count: AtomicU64,
    running: AtomicBool,
    /// The PCI function, for what is in its configuration space.
    function: Option<(BusDevice, Cap<BusDeviceCap, Write>)>,
    sleep: sleep::Sleep,
}

impl core::fmt::Debug for LegacyController {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LegacyController")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("n_ports", &self.n_ports)
            .finish_non_exhaustive()
    }
}

static CONTROLLERS: IrqSafeSpinLock<Vec<Arc<LegacyController>>> = IrqSafeSpinLock::new(Vec::new());
type OnBound = fn(Arc<LegacyController>);
static ON_BOUND: IrqSafeSpinLock<Option<OnBound>> = IrqSafeSpinLock::new(None);

/// Every bound legacy controller, in probe order.
pub fn controllers() -> Vec<Arc<LegacyController>> {
    CONTROLLERS.lock().clone()
}

/// The legacy controller with id `id`, if bound.
pub fn controller_by_id(id: u8) -> Option<Arc<LegacyController>> {
    CONTROLLERS.lock().iter().find(|c| c.id == id).cloned()
}

/// Install the supervisor-start hook; returns already-bound
/// controllers for the caller to start itself.
pub(crate) fn on_controller_bound(hook: fn(Arc<LegacyController>)) -> Vec<Arc<LegacyController>> {
    let controllers = CONTROLLERS.lock();
    *ON_BOUND.lock() = Some(hook);
    controllers.clone()
}

fn log_line(args: core::fmt::Arguments<'_>) {
    use core::fmt::Write as _;
    let _ = narf_console::Writer.write_fmt(args);
    let _ = narf_console::Writer.write_str("\n");
}

/// Bounded register wait using the scheduler's responsive spin
/// (keeps sleep pumps ticking during bring-up waits).
fn wait_until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    narf_scheduler::responsive_spin_until(&mut done, narf_time::Deadline::after_ms(ms))
}

fn delay_ms(ms: u64) {
    let _ = wait_until(ms, || false);
}

impl LegacyController {
    pub fn id(&self) -> u8 {
        self.id
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn max_ports(&self) -> u8 {
        self.n_ports
    }
    pub fn bus_addr(&self) -> BusAddr {
        self.bus_addr
    }
    pub fn device_generation(&self, slot: u8) -> Option<u64> {
        self.inner.lock().devices.get(&slot).map(|d| d.generation)
    }
    pub fn slot_for_port(&self, port: u8) -> Option<u8> {
        let inner = self.inner.lock();
        inner
            .devices
            .iter()
            .find(|(slot, d)| **slot != 0 && d.root_port == port && d.parent.is_none())
            .map(|(slot, _)| *slot)
    }
    pub fn device_info(&self, slot: u8) -> Option<(u8, PortSpeed)> {
        self.inner
            .lock()
            .devices
            .get(&slot)
            .map(|d| (d.root_port, d.speed))
    }
    fn kick(&self) {
        if let Some(w) = self.waker.lock().as_ref() {
            w.wake_by_ref();
        }
    }
    fn register_waker(&self, w: core::task::Waker) {
        *self.waker.lock() = Some(w);
    }
}

// ── Probe / bring-up ────────────────────────────────────────────

/// PCI probe entry shared by the three class registrations.
/// Binds the controller, programs its schedules and starts it;
/// the supervisor task (started from the Late initcall, or the
/// bound hook for a late probe) enumerates its ports.
pub fn probe(
    kind: Kind,
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
) -> Result<(), narf_bus::ProbeError> {
    let class = ((device.id.class >> 16) & 0xFF) as u8;
    let subclass = ((device.id.class >> 8) & 0xFF) as u8;
    let prog_if = (device.id.class & 0xFF) as u8;
    if class != 0x0C || subclass != 0x03 || prog_if != kind.prog_if() {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    if CONTROLLERS.lock().iter().any(|c| c.bus_addr == device.addr) {
        return Ok(());
    }
    // Refused before it runs: its schedules would go with it.
    if CONTROLLERS.lock().len() >= MAX_LEGACY_CONTROLLERS {
        return Err(narf_bus::ProbeError::BadDevice);
    }
    if kind == Kind::Uhci && cfg!(not(target_arch = "x86_64")) {
        // UHCI registers live in PCI I/O space, which aarch64
        // cannot address; decline so another claimant (a
        // platform translation driver) can take it.
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    narf_bus::pci::prepare_memory_probe(&cap, &device)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let controller = bring_up(kind, &device, &cap).map_err(|e| {
        log_line(format_args!(
            "  {}: {:04x}:{:04x} at {:?} bring-up failed: {}",
            kind.name(),
            device.id.vendor,
            device.id.device,
            device.addr,
            e
        ));
        narf_bus::ProbeError::BadDevice
    })?;
    let (controller, hook) = {
        let mut controllers = CONTROLLERS.lock();
        if controllers.len() >= MAX_LEGACY_CONTROLLERS {
            return Err(narf_bus::ProbeError::BadDevice);
        }
        let mut controller = controller;
        controller.id = LEGACY_ID_BASE + controllers.len() as u8;
        let controller = Arc::new(controller);
        controllers.push(controller.clone());
        (controller, *ON_BOUND.lock())
    };
    // INTx after publication: the handler walks CONTROLLERS.
    install_intx(&controller, &device, &cap);
    sleep::register_pm(&controller, &device, &cap);
    log_line(format_args!(
        "  {}{}: {:04x}:{:04x} at {:?} ports={} companions={}",
        kind.name(),
        controller.id,
        device.id.vendor,
        device.id.device,
        device.addr,
        controller.n_ports,
        controller.n_companions
    ));
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::format!("{}{}", kind.name(), controller.id),
        kind: narf_drivers::BoundKind::UsbHost,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::UsbHost.default_domain(),
    });
    if let Some(hook) = hook {
        hook(controller);
    }
    Ok(())
}

fn bring_up(
    kind: Kind,
    device: &BusDevice,
    cap: &Cap<BusDeviceCap, Write>,
) -> Result<LegacyController, &'static str> {
    use narf_bus::pci::cmd;
    let dma = narf_bus::dma::configure_masked(device, u32::MAX.into())
        .map_err(|_| "DMA configuration")?;
    let (regs, op_off, n_ports, n_companions) = match kind {
        Kind::Ehci => {
            // SAFETY: probe owns the function; BAR0 is the EHCI
            // MMIO window per the EHCI spec §2.1.
            let mmio = unsafe { narf_bus::map_bar(device, 0) }.map_err(|_| "bar0 map")?;
            if mmio.len < 0x100 {
                return Err("bar0 too small");
            }
            narf_bus::pci::set_command(cap, device, cmd::MEM_SPACE | cmd::BUS_MASTER)
                .map_err(|_| "pci command")?;
            let regs = Regs::new(Window::Mmio(mmio));
            let cap_word = regs.read32(0);
            let cap_length = (cap_word & 0xFF) as u64;
            if cap_word == u32::MAX || !(0x10..=0x80).contains(&cap_length) {
                return Err("bad CAPLENGTH");
            }
            let hcs = crate::ehci::HcsParams(regs.read32(0x04));
            let hcc = crate::ehci::HccParams(regs.read32(0x08));
            let n_ports = hcs.n_ports();
            if n_ports == 0 || n_ports > 15 {
                return Err("bad N_PORTS");
            }
            if cap_length + 0x44 + u64::from(n_ports) * 4 > regs_len(&regs) {
                return Err("bar0 too small for ports");
            }
            ehci_claim_ownership(device, cap, hcc.eecp());
            (regs, cap_length, n_ports, hcs.n_cc())
        }
        Kind::Ohci => {
            // SAFETY: as EHCI; BAR0 is the OHCI register window.
            let mmio = unsafe { narf_bus::map_bar(device, 0) }.map_err(|_| "bar0 map")?;
            if mmio.len < 0x54 {
                return Err("bar0 too small");
            }
            narf_bus::pci::set_command(cap, device, cmd::MEM_SPACE | cmd::BUS_MASTER)
                .map_err(|_| "pci command")?;
            let regs = Regs::new(Window::Mmio(mmio));
            let revision = regs.read32(crate::ohci::regs::HC_REVISION as u64);
            if revision & 0xFF != 0x10 {
                return Err("bad HcRevision");
            }
            let desc_a = crate::ohci::HcRhDescriptorA(
                regs.read32(crate::ohci::regs::HC_RH_DESCRIPTOR_A as u64),
            );
            let n_ports = desc_a.ndp();
            if n_ports == 0 || n_ports > 15 {
                return Err("bad NDP");
            }
            if 0x54 + u64::from(n_ports) * 4 > regs_len(&regs) {
                return Err("bar0 too small for ports");
            }
            (regs, 0, n_ports, 0)
        }
        Kind::Uhci => {
            // BAR4 is the I/O window (UHCI design guide §2).
            // SAFETY: probe owns the function.
            let bar = unsafe { narf_bus::read_bar(device, 4) }.map_err(|_| "bar4 read")?;
            if !matches!(bar.kind, narf_bus::BarKind::Io) || bar.phys.raw() == 0 {
                return Err("bar4 not io");
            }
            narf_bus::pci::set_command(cap, device, cmd::IO_SPACE | cmd::BUS_MASTER)
                .map_err(|_| "pci command")?;
            // Release legacy SMI ownership (USBLEGSUP at cfg
            // 0xC0): clear the SMI-enable bits, keep the rest.
            if let Ok(v) = narf_bus::pci::read_config32(cap, device, 0xC0) {
                let _ = narf_bus::pci::write_config32(
                    cap,
                    device,
                    0xC0,
                    (v & !0xFFFF) | u32::from(crate::uhci::pci_legacy::RELEASE_SMI),
                );
            }
            (Regs::new(Window::Io(bar.phys.raw() as u16)), 0, 2, 0)
        }
    };

    let inner = Inner {
        arena: Arena::new(&dma).ok_or("dma arena")?,
        devices: BTreeMap::new(),
        next_generation: 1,
        next_serial: 1,
        async_head: 0,
        stop_qtd: 0,
        uhci_intr_qh: 0,
        uhci_async_qh: 0,
        iso_linked: Vec::new(),
        retired: Vec::new(),
        next_retired: 1,
        advance_rung: 0,
        advance_done: 0,
        advance_at: 0,
        tt_clears: Vec::new(),
    };
    let controller = LegacyController {
        dma,
        id: 0,
        kind,
        bus_addr: device.addr,
        regs,
        op_off,
        n_ports,
        n_companions,
        inner: IrqSafeSpinLock::new(inner),
        waker: IrqSafeSpinLock::new(None),
        irq_pending: AtomicBool::new(false),
        irq_count: AtomicU64::new(0),
        running: AtomicBool::new(false),
        function: Some((*device, *cap)),
        sleep: sleep::Sleep::new(),
    };
    let started = match kind {
        Kind::Ehci => controller.ehci_start(),
        Kind::Ohci => controller.ohci_start(),
        Kind::Uhci => controller.uhci_start(),
    };
    if let Err(why) = started {
        controller.stop();
        // OHCI ends its lists with the frame.
        delay_ms(2);
        return Err(why);
    }
    controller.running.store(true, Ordering::Release);
    Ok(controller)
}

fn regs_len(regs: &Regs) -> u64 {
    match &regs.window {
        Window::Mmio(m) => m.len,
        Window::Io(_) => 0x20,
    }
}

/// EHCI legacy-support ownership hand-off (EHCI §5.1): set
/// HC OS Owned, wait for HC BIOS Owned to clear, then mask the
/// legacy SMI sources in USBLEGCTLSTS.
fn ehci_claim_ownership(device: &BusDevice, cap: &Cap<BusDeviceCap, Write>, eecp: u8) {
    if eecp < 0x40 {
        return;
    }
    let off = u16::from(eecp) & !3;
    let Ok(v) = narf_bus::pci::read_config32(cap, device, off) else {
        return;
    };
    if v & 0xFF != crate::ehci::legacy::CAP_ID as u32 {
        return;
    }
    let _ = narf_bus::pci::write_config32(cap, device, off, v | crate::ehci::legacy::HC_OS_OWNED);
    let _ = wait_until(1000, || {
        narf_bus::pci::read_config32(cap, device, off)
            .map(|v| v & crate::ehci::legacy::HC_BIOS_OWNED == 0)
            .unwrap_or(true)
    });
    // USBLEGCTLSTS: clear every SMI enable (bits 0..=15 enable,
    // 16..=31 status W1C — write status back to clear latches).
    if let Ok(v) = narf_bus::pci::read_config32(cap, device, off + 4) {
        let _ = narf_bus::pci::write_config32(cap, device, off + 4, v & 0xFFFF_0000);
    }
}

/// `INTR_MASK` of the EHCI driver.
const EHCI_INTERRUPTS: u32 = crate::ehci::UsbSts::USB_INTERRUPT
    | crate::ehci::UsbSts::ERROR_INTERRUPT
    | crate::ehci::UsbSts::PORT_CHANGE_DETECT
    | crate::ehci::UsbSts::HOST_SYSTEM_ERROR
    | crate::ehci::UsbSts::INTERRUPT_ON_ASYNC_ADVANCE;
/// `USBCMD` of a running EHCI controller. An interrupt comes at most one
/// microframe late.
const EHCI_COMMAND: u32 = crate::ehci::UsbCmd::RUN_STOP
    | crate::ehci::UsbCmd::PERIODIC_SCHEDULE_ENABLE
    | crate::ehci::UsbCmd::ASYNC_SCHEDULE_ENABLE
    | 1 << 16;
/// The interrupts of a running OHCI controller.
const OHCI_INTERRUPTS: u32 = crate::ohci::intr::MASTER_INTERRUPT_ENABLE
    | crate::ohci::intr::WRITEBACK_DONE_HEAD
    | crate::ohci::intr::ROOT_HUB_STATUS_CHANGE
    | crate::ohci::intr::UNRECOVERABLE_ERROR
    | crate::ohci::intr::SCHEDULING_OVERRUN;
/// The lists that an OHCI controller works on.
const OHCI_LISTS: u32 = crate::ohci::HcControl::PERIODIC_LIST_ENABLE
    | crate::ohci::HcControl::CONTROL_LIST_ENABLE
    | crate::ohci::HcControl::BULK_LIST_ENABLE;
/// `USBINTR` of a running UHCI controller: timeout and CRC, resume, interrupt
/// on complete, short packet.
const UHCI_INTERRUPTS: u16 = 0xF;
/// `USBCMD` of a running UHCI controller.
const UHCI_COMMAND: u16 = crate::uhci::UsbCmd::RUN_STOP
    | crate::uhci::UsbCmd::CONFIGURE_FLAG
    | crate::uhci::UsbCmd::MAX_PACKET;

/// A qTD that is not active and leads nowhere.
fn write_stop_qtd(arena: &Arena, slot: u32) {
    let phys = arena.slot_phys(slot);
    arena.write32(phys, 0x1);
    arena.write32(phys + 4, 0x1);
    arena.write32(phys + 8, 0x40);
}

impl LegacyController {
    fn op(&self, off: usize) -> u64 {
        self.op_off + off as u64
    }

    /// Where the schedules are.
    fn ehci_set_schedules(&self) {
        use crate::ehci::op_regs;
        let (base, head) = {
            let inner = self.inner.lock();
            (inner.arena.base(), inner.arena.slot_phys(inner.async_head))
        };
        self.regs.write32(self.op(op_regs::CTRLDSSEGMENT), 0);
        self.regs.write32(self.op(op_regs::PERIODICLISTBASE), base);
        self.regs.write32(self.op(op_regs::ASYNCLISTADDR), head);
    }

    fn ehci_start(&self) -> Result<(), &'static str> {
        use crate::ehci::{op_regs, PortSc, UsbCmd, UsbSts};
        // Halt, then reset (EHCI §4.1).
        let cmd = self.regs.read32(self.op(op_regs::USBCMD));
        self.regs
            .write32(self.op(op_regs::USBCMD), cmd & !UsbCmd::RUN_STOP);
        if !wait_until(100, || {
            self.regs.read32(self.op(op_regs::USBSTS)) & UsbSts::HC_HALTED != 0
        }) {
            return Err("ehci halt timeout");
        }
        self.regs.write32(self.op(op_regs::USBCMD), UsbCmd::HCRESET);
        if !wait_until(250, || {
            self.regs.read32(self.op(op_regs::USBCMD)) & UsbCmd::HCRESET == 0
        }) {
            return Err("ehci reset timeout");
        }
        // Schedule memory: periodic frame list of terminated
        // entries; async ring with one reclaim-head dummy QH
        // whose overlay qTD is terminated/inactive.
        // A controller that starts again after a sleep has them already.
        if self.inner.lock().async_head == 0 {
            let mut inner = self.inner.lock();
            let base = inner.arena.base();
            for i in 0..1024u32 {
                inner.arena.write32(base + i * 4, 0x1);
            }
            let head = inner.arena.alloc().ok_or("arena")?;
            inner.async_head = head;
            let head_phys = inner.arena.slot_phys(head);
            // Horizontal link -> itself, type QH; H=1; overlay
            // next-qTD terminate, status inactive.
            inner.arena.write32(head_phys, head_phys | 0b10);
            inner.arena.write32(head_phys + 4, 1 << 15);
            inner.arena.write32(head_phys + 16, 0x1);
            inner.arena.write32(head_phys + 20, 0x1);
            let stop = inner.arena.alloc().ok_or("arena")?;
            inner.stop_qtd = stop;
            write_stop_qtd(&inner.arena, stop);
        }
        self.ehci_set_schedules();
        self.regs.write32(self.op(op_regs::FRINDEX), 0);
        // Clear latched status, enable interrupts.
        self.regs.write32(self.op(op_regs::USBSTS), 0x3F);
        self.regs
            .write32(self.op(op_regs::USBINTR), EHCI_INTERRUPTS);
        // Run with both schedules.
        self.regs.write32(self.op(op_regs::USBCMD), EHCI_COMMAND);
        if !wait_until(100, || {
            self.regs.read32(self.op(op_regs::USBSTS)) & UsbSts::HC_HALTED == 0
        }) {
            return Err("ehci run timeout");
        }
        // Route every port to EHCI, then power ports.
        self.regs.write32(self.op(op_regs::CONFIGFLAG), 1);
        delay_ms(20);
        for port in 0..self.n_ports {
            let off = self.op(op_regs::PORTSC_BASE + usize::from(port) * 4);
            let v = self.regs.read32(off);
            self.regs.write32(
                off,
                (v & !PortSc::RWC_MASK & !PortSc::PORT_OWNER) | PortSc::PORT_POWER,
            );
        }
        delay_ms(20);
        Ok(())
    }

    fn ohci_start(&self) -> Result<(), &'static str> {
        use crate::ohci::{intr, regs, HcControl, Hcfs};
        // Ownership: if InterruptRouting is set the SMM driver
        // owns the controller; request ownership and wait.
        let control = self.regs.read32(regs::HC_CONTROL as u64);
        if control & HcControl::INTERRUPT_ROUTING != 0 {
            self.regs
                .write32(regs::HC_INTERRUPT_ENABLE as u64, intr::OWNERSHIP_CHANGE);
            self.regs.write32(regs::HC_COMMAND_STATUS as u64, 1 << 3);
            let _ = wait_until(500, || {
                self.regs.read32(regs::HC_CONTROL as u64) & HcControl::INTERRUPT_ROUTING == 0
            });
        }
        // Host controller reset; the spec requires programming
        // the operational state within 2 ms of reset completion
        // or the controller drops to suspend — do the register
        // setup first, reset, then flip state immediately.
        let fm_interval = self.regs.read32(regs::HC_FM_INTERVAL as u64) & 0x3FFF;
        let fi = if fm_interval == 0 { 11999 } else { fm_interval };
        let fsmps = ((fi - 210) * 6) / 7;
        {
            let inner = self.inner.lock();
            let base = inner.arena.base();
            // HCCA: interrupt table + frame number + done head,
            // all zero (no periodic EDs yet).
            for i in 0..64u32 {
                inner.arena.write32(base + i * 4, 0);
            }
        }
        let hcca = self.inner.lock().arena.base();
        self.regs.write32(regs::HC_COMMAND_STATUS as u64, 1);
        if !wait_until(100, || {
            self.regs.read32(regs::HC_COMMAND_STATUS as u64) & 1 == 0
        }) {
            return Err("ohci reset timeout");
        }
        self.regs.write32(regs::HC_HCCA as u64, hcca);
        self.regs.write32(regs::HC_CONTROL_HEAD_ED as u64, 0);
        self.regs.write32(regs::HC_BULK_HEAD_ED as u64, 0);
        self.regs
            .write32(regs::HC_FM_INTERVAL as u64, fi | (fsmps << 16));
        self.regs
            .write32(regs::HC_PERIODIC_START as u64, (fi * 9) / 10);
        self.regs.write32(regs::HC_LS_THRESHOLD as u64, 0x628);
        self.regs.write32(
            regs::HC_INTERRUPT_STATUS as u64,
            intr::SCHEDULING_OVERRUN
                | intr::WRITEBACK_DONE_HEAD
                | intr::RESUME_DETECTED
                | intr::UNRECOVERABLE_ERROR
                | intr::ROOT_HUB_STATUS_CHANGE
                | intr::OWNERSHIP_CHANGE,
        );
        self.regs
            .write32(regs::HC_INTERRUPT_ENABLE as u64, OHCI_INTERRUPTS);
        // Operational with periodic/control/bulk lists enabled,
        // CBSR 1:1. The firmware said whether the wakeup is wired up.
        let wired = control & HcControl::REMOTE_WAKEUP_CONNECTED;
        let control = HcControl(OHCI_LISTS | wired).with_hcfs(Hcfs::Operational);
        self.regs.write32(regs::HC_CONTROL as u64, control.0);
        // DeviceRemoteWakeupEnable: a connect ends a suspend of the bus.
        self.regs.write32(regs::HC_RH_STATUS as u64, 1 << 15);
        // Root-hub global power, then per-port power.
        self.regs.write32(regs::HC_RH_STATUS as u64, 1 << 16);
        for port in 0..self.n_ports {
            self.regs.write32(
                (regs::HC_RH_PORT_STATUS_BASE + usize::from(port) * 4) as u64,
                1 << 8,
            );
        }
        delay_ms(20);
        Ok(())
    }

    fn uhci_start(&self) -> Result<(), &'static str> {
        use crate::uhci::{regs, UsbCmd};
        // Global reset (asserted >= 10 ms), then HC reset.
        self.regs.write16(regs::USBCMD as u64, UsbCmd::GLOBAL_RESET);
        delay_ms(50);
        self.regs.write16(regs::USBCMD as u64, 0);
        delay_ms(10);
        self.regs
            .write16(regs::USBCMD as u64, UsbCmd::HOST_CONTROLLER_RESET);
        if !wait_until(100, || {
            self.regs.read16(regs::USBCMD as u64) & UsbCmd::HOST_CONTROLLER_RESET == 0
        }) {
            return Err("uhci reset timeout");
        }
        // Skeleton: frame list -> interrupt QH -> async QH ->
        // terminate. Both QHs start with terminated elements. A controller
        // that starts again after a sleep has them already.
        if self.inner.lock().uhci_intr_qh == 0 {
            let mut inner = self.inner.lock();
            let intr_qh = inner.arena.alloc().ok_or("arena")?;
            let async_qh = inner.arena.alloc().ok_or("arena")?;
            inner.uhci_intr_qh = intr_qh;
            inner.uhci_async_qh = async_qh;
            let intr_phys = inner.arena.slot_phys(intr_qh);
            let async_phys = inner.arena.slot_phys(async_qh);
            inner.arena.write32(intr_phys, async_phys | 0b110);
            inner.arena.write32(intr_phys + 4, 0x1);
            inner.arena.write32(async_phys, 0x1);
            inner.arena.write32(async_phys + 4, 0x1);
            let base = inner.arena.base();
            for i in 0..1024u32 {
                inner.arena.write32(base + i * 4, intr_phys | 0b110);
            }
        }
        self.uhci_configure();
        self.uhci_run();
        delay_ms(20);
        Ok(())
    }

    /// `configure_hc`: frames of 1 ms, from the start of the frame list.
    fn uhci_configure(&self) {
        use crate::uhci::regs;
        let base = self.inner.lock().arena.base();
        self.regs.write8(regs::SOFMOD as u64, 0x40);
        self.regs.write32(regs::FRBASEADD as u64, base);
        self.regs.write16(regs::FRNUM as u64, 0);
    }

    /// `start_rh`.
    fn uhci_run(&self) {
        use crate::uhci::regs;
        self.regs.write16(regs::USBSTS as u64, 0x3F);
        self.regs.write16(regs::USBINTR as u64, UHCI_INTERRUPTS);
        self.regs.write16(regs::USBCMD as u64, UHCI_COMMAND);
    }

    /// Stop the controller (detach / fatal error): schedules
    /// off, run bit clear. DMA memory is retained by the
    /// registry entry; nothing walks it once halted.
    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
        match self.kind {
            Kind::Ehci => {
                use crate::ehci::op_regs;
                self.regs.write32(self.op(op_regs::USBINTR), 0);
                let cmd = self.regs.read32(self.op(op_regs::USBCMD));
                self.regs.write32(
                    self.op(op_regs::USBCMD),
                    cmd & !(crate::ehci::UsbCmd::RUN_STOP
                        | crate::ehci::UsbCmd::PERIODIC_SCHEDULE_ENABLE
                        | crate::ehci::UsbCmd::ASYNC_SCHEDULE_ENABLE),
                );
                let _ = wait_until(100, || {
                    self.regs.read32(self.op(op_regs::USBSTS)) & crate::ehci::UsbSts::HC_HALTED != 0
                });
            }
            Kind::Ohci => {
                use crate::ohci::{regs, HcControl, Hcfs};
                self.regs.write32(
                    regs::HC_INTERRUPT_DISABLE as u64,
                    crate::ohci::intr::MASTER_INTERRUPT_ENABLE,
                );
                let control =
                    HcControl(self.regs.read32(regs::HC_CONTROL as u64)).with_hcfs(Hcfs::Suspend);
                self.regs
                    .write32(regs::HC_CONTROL as u64, control.0 & !0x3C);
            }
            Kind::Uhci => {
                use crate::uhci::regs;
                self.regs.write16(regs::USBINTR as u64, 0);
                let cmd = self.regs.read16(regs::USBCMD as u64);
                self.regs
                    .write16(regs::USBCMD as u64, cmd & !crate::uhci::UsbCmd::RUN_STOP);
            }
        }
    }
}

// ── Interrupts ──────────────────────────────────────────────────

/// INTx handler: acknowledge every legacy controller with a
/// latched status (shared line) and wake its supervisor.
/// Completion itself is read from TD status words by the
/// waiter, so the handler never touches schedule memory.
/// IRQ entry declared HOST (#4011 S4): the ISR acks controllers
/// whose descriptor arena labels HOST.
fn legacy_isr_entry(_cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    legacy_isr();
    narf_interrupts::dispatch::IrqStatus::Handled
}

fn legacy_isr() {
    let controllers = CONTROLLERS.lock();
    for c in controllers.iter() {
        if c.ack_interrupt() {
            c.irq_count.fetch_add(1, Ordering::Relaxed);
            c.irq_pending.store(true, Ordering::Release);
            c.kick();
        }
    }
}

impl LegacyController {
    fn ack_interrupt(&self) -> bool {
        // The line is shared with controllers that are awake.
        if self.regs.asleep() {
            return false;
        }
        match self.kind {
            Kind::Ehci => {
                use crate::ehci::{op_regs, UsbSts};
                let sts = self.regs.read32(self.op(op_regs::USBSTS));
                let pending = sts
                    & (UsbSts::USB_INTERRUPT
                        | UsbSts::ERROR_INTERRUPT
                        | UsbSts::PORT_CHANGE_DETECT
                        | UsbSts::HOST_SYSTEM_ERROR
                        | UsbSts::INTERRUPT_ON_ASYNC_ADVANCE);
                if pending == 0 {
                    return false;
                }
                self.regs.write32(self.op(op_regs::USBSTS), pending);
                true
            }
            Kind::Ohci => {
                use crate::ohci::{intr, regs};
                let sts = self.regs.read32(regs::HC_INTERRUPT_STATUS as u64);
                let pending = sts
                    & (intr::SCHEDULING_OVERRUN
                        | intr::WRITEBACK_DONE_HEAD
                        | intr::RESUME_DETECTED
                        | intr::UNRECOVERABLE_ERROR
                        | intr::ROOT_HUB_STATUS_CHANGE
                        | intr::OWNERSHIP_CHANGE);
                if pending == 0 {
                    return false;
                }
                self.regs.write32(regs::HC_INTERRUPT_STATUS as u64, pending);
                true
            }
            Kind::Uhci => {
                use crate::uhci::{regs, UsbSts};
                let sts = self.regs.read16(regs::USBSTS as u64);
                let pending = sts
                    & (UsbSts::USB_INTERRUPT
                        | UsbSts::ERROR_INTERRUPT
                        | UsbSts::RESUME_DETECT
                        | UsbSts::HOST_SYSTEM_ERROR
                        | UsbSts::HOST_CONTROLLER_PROCESS_ERROR);
                if pending == 0 {
                    return false;
                }
                self.regs.write16(regs::USBSTS as u64, pending);
                true
            }
        }
    }
}

/// Route the function's INTx pin (PCI _PRT on x86_64, DT
/// interrupt-map via brcmstb on aarch64) to `legacy_isr`.
/// Failure leaves the controller polling — the supervisor and
/// transfer waits poll status regardless, so this is a latency
/// optimisation, never a correctness requirement.
fn install_intx(controller: &LegacyController, device: &BusDevice, cap: &Cap<BusDeviceCap, Write>) {
    let _ = controller;
    #[cfg(target_arch = "x86_64")]
    {
        let Some(vector) = route_intx_x86(device, cap) else {
            return;
        };
        let _ = vector;
        let _ = narf_bus::pci::clear_command(cap, device, narf_bus::pci::cmd::INTX_DISABLE);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        static LINES: IrqSafeSpinLock<Vec<narf_interrupts::shared_intx::SharedLine>> =
            IrqSafeSpinLock::new(Vec::new());
        let Ok(pin) = narf_bus::pci::read_intx_pin(cap, device) else {
            return;
        };
        if pin == 0 || pin > 4 {
            return;
        }
        let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
            return;
        };
        let devfn = (addr.device << 3) | addr.function;
        // SAFETY: GIC init precedes PCI probes; isr services
        // every registered legacy controller and acks status.
        let requested =
            // SAFETY: as above; registration is one-shot per function.
            unsafe { narf_bus::brcmstb::request_intx(addr.bus, devfn, pin, "usb-legacy", 0, legacy_isr_entry) };
        if let Ok(line) = requested {
            LINES.lock().push(line);
            let _ = narf_bus::pci::clear_command(cap, device, narf_bus::pci::cmd::INTX_DISABLE);
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn route_intx_x86(device: &BusDevice, cap: &Cap<BusDeviceCap, Write>) -> Option<u8> {
    let pin = narf_bus::pci::read_intx_pin(cap, device).ok()?;
    if pin == 0 || pin > 4 {
        return None;
    }
    let slot = match device.kind {
        narf_bus::BusKind::Pcie { addr, .. } => addr.device,
        _ => return None,
    };
    let prt_pin = pin - 1;
    let route = narf_aml::irq_routing::route_for("\\_SB.PCI0", slot, prt_pin)
        .or_else(|| narf_aml::irq_routing::route_for("\\_SB_.PC00", slot, prt_pin))
        .or_else(|| {
            let mut found = None;
            narf_aml::irq_routing::for_each_route(|r| {
                if found.is_none() {
                    let r_slot = ((r.entry.address >> 16) & 0xFFFF) as u32;
                    if r_slot as u8 == slot && r.entry.pin == prt_pin {
                        found = Some(r.clone());
                    }
                }
            });
            found
        })?;
    if route.entry.source.is_some() {
        return None;
    }
    let gsi = route.entry.source_index;
    let vector = narf_interrupts::vector::alloc().ok()?;
    narf_interrupts::install_handler_named_domain_once(
        vector,
        "usb-legacy",
        legacy_isr_entry,
        DomainId::HOST.raw(),
    );
    // SAFETY: vector + handler installed above before routing;
    // PCI INTx is level-triggered, active-low.
    let ok = unsafe {
        narf_acpi::ioapic::route_gsi_to_vector(
            gsi,
            vector,
            0,
            narf_acpi::ioapic::POLARITY_LOW | narf_acpi::ioapic::TRIGGER_LEVEL,
        )
    };
    ok.then_some(vector)
}

// ── Schedule linking ────────────────────────────────────────────

fn sched_of(kind: EndpointKind) -> Sched {
    match kind {
        EndpointKind::BulkIn | EndpointKind::BulkOut => Sched::Async,
        EndpointKind::InterruptIn | EndpointKind::InterruptOut => Sched::Periodic,
        EndpointKind::IsochIn | EndpointKind::IsochOut => Sched::Isoch,
    }
}

impl LegacyController {
    /// Rebuild every schedule link from the endpoint map.
    /// Link dwords are single aligned writes; a queue head the
    /// controller is currently walking keeps a valid next
    /// pointer throughout (an unlinked one is freed by
    /// [`Self::reap`] only).
    fn rebuild_schedules(&self, inner: &mut Inner) {
        match self.kind {
            Kind::Ehci => self.ehci_rebuild(inner),
            Kind::Ohci => self.ohci_rebuild(inner),
            Kind::Uhci => self.uhci_rebuild(inner),
        }
    }

    fn qhs(&self, inner: &Inner, sched: Sched) -> Vec<u32> {
        let mut out = Vec::new();
        for dev in inner.devices.values() {
            for ep in dev.endpoints.values() {
                if ep.sched == sched && ep.qh != 0 && !ep.stopping {
                    out.push(inner.arena.slot_phys(ep.qh));
                }
            }
        }
        out
    }

    fn ehci_rebuild(&self, inner: &mut Inner) {
        // Async ring: head dummy -> async QHs -> head dummy.
        let head = inner.arena.slot_phys(inner.async_head);
        let async_qhs = self.qhs(inner, Sched::Async);
        for (i, qh) in async_qhs.iter().enumerate() {
            let next = async_qhs.get(i + 1).copied().unwrap_or(head);
            inner.arena.write32(*qh, next | 0b10);
        }
        let first = async_qhs.first().copied().unwrap_or(head);
        inner.arena.write32(head, first | 0b10);
        // Periodic chain from every frame entry; an isochronous
        // iTD/siTD linked into a frame heads that frame's chain.
        let periodic = self.qhs(inner, Sched::Periodic);
        for (i, qh) in periodic.iter().enumerate() {
            let next = periodic.get(i + 1).map(|n| n | 0b10).unwrap_or(0x1);
            inner.arena.write32(*qh, next);
        }
        let chain_head = periodic.first().map(|n| n | 0b10).unwrap_or(0x1);
        let base = inner.arena.base();
        // Iso TD horiz link points at the periodic chain.
        let iso: Vec<(u32, usize, u32)> = inner.iso_linked.clone();
        for (slot, _, _) in &iso {
            let phys = inner.arena.slot_phys(*slot);
            inner.arena.write32(phys, chain_head);
        }
        for frame in 0..1024usize {
            let entry = iso
                .iter()
                .find(|(_, f, _)| *f == frame)
                .map(|(slot, _, typ)| inner.arena.slot_phys(*slot) | typ)
                .unwrap_or(chain_head);
            inner.arena.write32(base + frame as u32 * 4, entry);
        }
    }

    fn ohci_rebuild(&self, inner: &mut Inner) {
        use crate::ohci::regs;
        let mut control = Vec::new();
        let mut bulk = Vec::new();
        let mut periodic = Vec::new();
        for dev in inner.devices.values() {
            for (dci, ep) in &dev.endpoints {
                if ep.qh == 0 || ep.stopping {
                    continue;
                }
                let phys = inner.arena.slot_phys(ep.qh);
                match ep.sched {
                    Sched::Async if *dci == 1 => control.push(phys),
                    Sched::Async => bulk.push(phys),
                    Sched::Periodic | Sched::Isoch => periodic.push(phys),
                }
            }
        }
        for list in [&control, &bulk, &periodic] {
            for (i, ed) in list.iter().enumerate() {
                let next = list.get(i + 1).copied().unwrap_or(0);
                inner.arena.write32(ed + 12, next);
            }
        }
        self.regs.write32(
            regs::HC_CONTROL_HEAD_ED as u64,
            control.first().copied().unwrap_or(0),
        );
        self.regs.write32(
            regs::HC_BULK_HEAD_ED as u64,
            bulk.first().copied().unwrap_or(0),
        );
        let base = inner.arena.base();
        let head = periodic.first().copied().unwrap_or(0);
        for i in 0..32u32 {
            inner.arena.write32(base + i * 4, head);
        }
    }

    fn uhci_rebuild(&self, inner: &mut Inner) {
        let async_qhs = self.qhs(inner, Sched::Async);
        let periodic = self.qhs(inner, Sched::Periodic);
        for list in [&async_qhs, &periodic] {
            for (i, qh) in list.iter().enumerate() {
                let next = list.get(i + 1).map(|n| n | 0b110).unwrap_or(0x1);
                inner.arena.write32(*qh, next);
            }
        }
        let async_head = inner.arena.slot_phys(inner.uhci_async_qh);
        let intr_head = inner.arena.slot_phys(inner.uhci_intr_qh);
        inner.arena.write32(
            async_head + 4,
            async_qhs.first().map(|n| n | 0b110).unwrap_or(0x1),
        );
        inner.arena.write32(
            intr_head + 4,
            periodic.first().map(|n| n | 0b110).unwrap_or(0x1),
        );
        // Frame list: isochronous TD chain (when posted) ->
        // interrupt skeleton -> async skeleton (via link).
        for (i, (slot, _, _)) in inner.iso_linked.iter().enumerate() {
            let next = inner
                .iso_linked
                .get(i + 1)
                .map(|(n, _, _)| inner.arena.slot_phys(*n) | 0b100)
                .unwrap_or(intr_head | 0b110);
            inner.arena.write32(inner.arena.slot_phys(*slot), next);
        }
        let iso_head = inner
            .iso_linked
            .first()
            .map(|(slot, _, _)| inner.arena.slot_phys(*slot) | 0b100);
        let base = inner.arena.base();
        for i in 0..1024u32 {
            inner
                .arena
                .write32(base + i * 4, iso_head.unwrap_or(intr_head | 0b110));
        }
    }

    /// Encode a queue head's static fields for `ep` of `dev`.
    fn encode_qh(&self, inner: &Inner, addr: u8, dev: &Device, dci: u8, ep: &Endpoint) {
        if ep.qh == 0 {
            return;
        }
        let phys = inner.arena.slot_phys(ep.qh);
        let ep_num = if dci == 1 { 0 } else { ep.cfg.ep_addr & 0xF };
        let mps = if dci == 1 {
            dev.ep0_mps
        } else {
            ep.cfg.max_packet
        };
        match self.kind {
            Kind::Ehci => {
                let speed = match dev.speed {
                    PortSpeed::High => crate::ehci::Speed::High,
                    PortSpeed::Low => crate::ehci::Speed::Low,
                    _ => crate::ehci::Speed::Full,
                };
                let info = crate::ehci::QhEndpointInfo {
                    device_addr: addr,
                    inactivate: false,
                    endpoint: ep_num,
                    speed,
                    // qTD toggle rules for every endpoint;
                    // control stages carry explicit toggles.
                    data_toggle_ctrl: true,
                    head_of_list: false,
                    max_packet: mps.min(1024),
                    control_ep: dci == 1 && dev.speed != PortSpeed::High,
                    nak_count_reload: if ep.sched == Sched::Periodic { 0 } else { 4 },
                };
                inner.arena.write32(phys + 4, info.pack());
                // Endpoint capabilities: S/C masks, hub
                // address/port for splits, mult.
                // mult = 1.
                let mut caps = 1u32 << 30;
                if ep.sched == Sched::Periodic {
                    caps |= 0x01; // S-mask: microframe 0
                    if dev.tt.is_some() {
                        caps |= 0x1C << 8; // C-mask: microframes 2,3,4
                    }
                }
                if let Some((hub_addr, hub_port)) = dev.tt {
                    caps |= u32::from(hub_addr & 0x7F) << 16;
                    caps |= u32::from(hub_port & 0x7F) << 23;
                }
                inner.arena.write32(phys + 8, caps);
                inner.arena.write32(phys + 12, 0);
                // Overlay: terminated next/alt, inactive token.
                if ep.pending.is_none() {
                    inner.arena.write32(phys + 16, 0x1);
                    inner.arena.write32(phys + 20, 0x1);
                    inner.arena.write32(phys + 24, 0);
                }
            }
            Kind::Ohci => {
                let dir = if dci == 1 {
                    crate::ohci::EdDir::FromTd
                } else if ep.cfg.ep_addr & 0x80 != 0 {
                    crate::ohci::EdDir::In
                } else {
                    crate::ohci::EdDir::Out
                };
                let ed = crate::ohci::Ed {
                    fa: addr,
                    en: ep_num,
                    dir,
                    speed: if dev.speed == PortSpeed::Low {
                        crate::ohci::EdSpeed::Low
                    } else {
                        crate::ohci::EdSpeed::Full
                    },
                    skip: false,
                    format_iso: ep.sched == Sched::Isoch,
                    max_packet: mps.min(1023),
                    tail_pointer: inner.arena.slot_phys(ep.dummy),
                    head_pointer: inner.arena.slot_phys(ep.dummy),
                    head_halted: false,
                    head_toggle_carry: ep.toggle,
                    next_ed: inner.arena.read32(phys + 12),
                };
                inner.arena.write_bytes(phys, &ed.pack());
            }
            Kind::Uhci => {
                // Link/element are owned by rebuild/submit.
                if ep.pending.is_none() {
                    inner.arena.write32(phys + 4, 0x1);
                }
            }
        }
    }

    fn make_endpoint(
        &self,
        inner: &mut Inner,
        addr: u8,
        dev: &Device,
        dci: u8,
        cfg: EndpointConfig,
    ) -> Option<Endpoint> {
        let sched = if dci == 1 {
            Sched::Async
        } else {
            sched_of(cfg.kind)
        };
        let needs_qh = !(sched == Sched::Isoch && self.kind != Kind::Ohci);
        let qh = if needs_qh { inner.arena.alloc()? } else { 0 };
        let dummy = if self.kind == Kind::Ohci && needs_qh {
            match inner.arena.alloc() {
                Some(d) => d,
                None => {
                    inner.arena.free_slot(qh);
                    return None;
                }
            }
        } else {
            0
        };
        let ep = Endpoint {
            cfg,
            sched,
            qh,
            dummy,
            toggle: false,
            halted: false,
            pending: None,
            stopping: false,
        };
        self.encode_qh(inner, addr, dev, dci, &ep);
        Some(ep)
    }

    /// Allocate a device slot at USB address `addr` (the caller
    /// has reset the port; address 0 is used transiently during
    /// enumeration before SET_ADDRESS). Returns the generation.
    fn alloc_device(
        &self,
        addr: u8,
        root_port: u8,
        parent: Option<(u8, u8)>,
        speed: PortSpeed,
        tt: Option<(u8, u8)>,
    ) -> Option<u64> {
        let mut inner = self.inner.lock();
        if inner.devices.contains_key(&addr) {
            return None;
        }
        let ep0_mps = match speed {
            PortSpeed::Low | PortSpeed::Full => 8,
            _ => 64,
        };
        let generation = inner.next_generation;
        inner.next_generation += 1;
        let mut dev = Device {
            generation,
            root_port,
            parent,
            speed,
            ep0_mps,
            endpoints: BTreeMap::new(),
            hub: None,
            tt,
        };
        let ep0_cfg = EndpointConfig {
            ep_addr: 0,
            max_packet: ep0_mps,
            kind: EndpointKind::BulkOut,
            interval: 0,
            companion: None,
        };
        let ep0 = self.make_endpoint(&mut inner, addr, &dev, 1, ep0_cfg)?;
        dev.endpoints.insert(1, ep0);
        inner.devices.insert(addr, dev);
        self.rebuild_schedules(&mut inner);
        Some(generation)
    }

    fn set_ep0_mps(&self, addr: u8, mps: u16) {
        let mut inner = self.inner.lock();
        let Some(dev) = inner.devices.get_mut(&addr) else {
            return;
        };
        dev.ep0_mps = mps;
        // Re-encode EP0 static fields (queue is idle here).
        let (dev_snapshot, ep_snapshot) = {
            let dev = inner.devices.get(&addr).unwrap();
            let ep = dev.endpoints.get(&1).unwrap();
            (
                Device {
                    generation: dev.generation,
                    root_port: dev.root_port,
                    parent: dev.parent,
                    speed: dev.speed,
                    ep0_mps: dev.ep0_mps,
                    endpoints: BTreeMap::new(),
                    hub: dev.hub,
                    tt: dev.tt,
                },
                Endpoint {
                    cfg: ep.cfg,
                    sched: ep.sched,
                    qh: ep.qh,
                    dummy: ep.dummy,
                    toggle: ep.toggle,
                    halted: ep.halted,
                    pending: None,
                    stopping: false,
                },
            )
        };
        self.encode_qh(&inner, addr, &dev_snapshot, 1, &ep_snapshot);
    }

    /// Configure (or replace) endpoints. Idle endpoints only;
    /// a busy endpoint keeps its queue and the call fails for
    /// that endpoint without disturbing the rest.
    pub async fn configure_endpoints(
        &self,
        slot: u8,
        generation: u64,
        eps: &[EndpointConfig],
    ) -> Result<(), UsbError> {
        let mut result = Ok(());
        let id = {
            let mut inner = self.inner.lock();
            let mut retired = Retired::default();
            let dev = inner
                .devices
                .get(&slot)
                .filter(|d| d.generation == generation)
                .ok_or(UsbError::StaleSlot)?;
            let dev_snapshot = Device {
                generation: dev.generation,
                root_port: dev.root_port,
                parent: dev.parent,
                speed: dev.speed,
                ep0_mps: dev.ep0_mps,
                endpoints: BTreeMap::new(),
                hub: dev.hub,
                tt: dev.tt,
            };
            for cfg in eps {
                // Without the multiplier bits (`usb_endpoint_maxp`).
                let cfg = &EndpointConfig {
                    max_packet: cfg.max_packet & 0x7FF,
                    ..*cfg
                };
                let dci = cfg.dci();
                if !(2..=31).contains(&dci) || cfg.max_packet == 0 {
                    result = Err(UsbError::NotConfigured);
                    break;
                }
                if let Some(old) = inner.devices.get(&slot).and_then(|d| d.endpoints.get(&dci)) {
                    if old.busy() {
                        result = Err(UsbError::HardwareError(0xF0));
                        break;
                    }
                    if old.cfg.ep_addr == cfg.ep_addr
                        && old.cfg.kind == cfg.kind
                        && old.cfg.max_packet == cfg.max_packet
                    {
                        continue;
                    }
                }
                let Some(ep) = self.make_endpoint(&mut inner, slot, &dev_snapshot, dci, *cfg)
                else {
                    result = Err(UsbError::HardwareError(0xFB));
                    break;
                };
                if let Some(old) = inner
                    .devices
                    .get_mut(&slot)
                    .and_then(|d| d.endpoints.insert(dci, ep))
                {
                    retired.queue(old.qh, old.dummy);
                }
            }
            self.retire(&mut inner, retired)
        };
        self.settle(id).await;
        result
    }

    pub async fn drop_endpoints(
        &self,
        slot: u8,
        generation: u64,
        dcis: &[u8],
    ) -> Result<(), UsbError> {
        let id = {
            let mut inner = self.inner.lock();
            let mut retired = Retired::default();
            let dev = inner
                .devices
                .get_mut(&slot)
                .filter(|d| d.generation == generation)
                .ok_or(UsbError::StaleSlot)?;
            for dci in dcis {
                if let Some(ep) = dev.endpoints.get(dci) {
                    if ep.busy() {
                        return Err(UsbError::HardwareError(0xF0));
                    }
                }
            }
            for dci in dcis {
                if let Some(ep) = dev.endpoints.remove(dci) {
                    retired.queue(ep.qh, ep.dummy);
                }
            }
            self.retire(&mut inner, retired)
        };
        self.settle(id).await;
        Ok(())
    }

    pub fn endpoint_kind(&self, slot: u8, generation: u64, dci: u8) -> Option<EndpointKind> {
        let inner = self.inner.lock();
        let dev = inner.devices.get(&slot)?;
        if dev.generation != generation {
            return None;
        }
        dev.endpoints.get(&dci).map(|ep| ep.cfg.kind)
    }

    pub fn endpoint_halted(&self, slot: u8, generation: u64, dci: u8) -> bool {
        let inner = self.inner.lock();
        inner
            .devices
            .get(&slot)
            .filter(|d| d.generation == generation)
            .and_then(|d| d.endpoints.get(&dci))
            .map(|ep| ep.halted)
            .unwrap_or(false)
    }

    /// Remove a device and every endpoint queue from the schedules.
    async fn remove_device(&self, slot: u8) {
        if let Some(id) = self.unlink_device(slot) {
            self.settle(id).await;
        }
    }

    /// Take a device out of the schedules. Its queue heads, descriptors and
    /// transfer buffers go to [`Inner::retired`]. Returns the entry's id.
    fn unlink_device(&self, slot: u8) -> Option<u64> {
        let mut inner = self.inner.lock();
        let dev = inner.devices.remove(&slot)?;
        let mut retired = Retired::default();
        for (_, ep) in dev.endpoints {
            if let Some(pending) = ep.pending {
                inner
                    .iso_linked
                    .retain(|(td, _, _)| !pending.tds.contains(td));
                retired.transfer(pending);
            }
            retired.queue(ep.qh, ep.dummy);
        }
        Some(self.retire(&mut inner, retired))
    }

    /// Rebuild the schedules without what `retired` holds, and keep it until
    /// [`Self::reap`] finds that the controller has let go of it.
    fn retire(&self, inner: &mut Inner, retired: Retired) -> u64 {
        if self.kind == Kind::Ohci {
            // The controller finishes the packet it is on and passes the
            // ED from then on (Linux `ed_deschedule`).
            for qh in &retired.qhs {
                let phys = inner.arena.slot_phys(qh.slot);
                let d0 = inner.arena.read32(phys);
                inner.arena.write32(phys, d0 | OHCI_ED_SKIP);
            }
        }
        self.rebuild_schedules(inner);
        self.hold(inner, retired)
    }

    /// Keep what is out of the schedules already. Returns the entry's id.
    fn hold(&self, inner: &mut Inner, mut retired: Retired) -> u64 {
        let id = inner.next_retired;
        inner.next_retired += 1;
        if retired.slots.is_empty() && retired.qhs.is_empty() {
            return id;
        }
        retired.id = id;
        retired.frame = self.frame_number(inner);
        if self.kind == Kind::Ehci && !retired.qhs.is_empty() {
            // One whole cycle from here on; a cycle that is running already
            // does not count. The second starts once the overlays are at
            // rest ([`Self::quiet`]).
            retired.advance = inner.advance_rung + 1;
        }
        inner.retired.push(retired);
        self.advance_async(inner);
        id
    }

    /// Clear the status bit of an async-advance cycle that has ended
    /// (`ehci_irq`, `ehci_iaa_watchdog`). Without an interrupt line nobody
    /// else does, and a controller may hold the schedule until then.
    fn ack_advance(&self) {
        use crate::ehci::{op_regs, UsbSts};
        if self.kind != Kind::Ehci {
            return;
        }
        let status = self.op(op_regs::USBSTS);
        if self.regs.read32(status) & UsbSts::INTERRUPT_ON_ASYNC_ADVANCE != 0 {
            self.regs
                .write32(status, UsbSts::INTERRUPT_ON_ASYNC_ADVANCE);
        }
    }

    /// Start the next EHCI async-advance cycle if one is wanted and none is
    /// running (Linux `start_iaa_cycle`, `ehci_iaa_watchdog`).
    fn advance_async(&self, inner: &mut Inner) {
        use crate::ehci::{op_regs, UsbCmd};
        if self.kind != Kind::Ehci {
            return;
        }
        let wanted = inner.retired.iter().map(|r| r.advance).max().unwrap_or(0);
        if inner.advance_done >= wanted {
            return;
        }
        let now = narf_time::monotonic_ns();
        let command = self.regs.read32(self.op(op_regs::USBCMD));
        if command & UsbCmd::INTERRUPT_ON_ASYNC_ADVANCE_DOORBELL != 0
            && now.saturating_sub(inner.advance_at) < IAA_WATCHDOG_NS
        {
            return;
        }
        // The cycle has ended.
        self.ack_advance();
        inner.advance_done = inner.advance_rung;
        if inner.advance_done < wanted {
            inner.advance_rung += 1;
            inner.advance_at = now;
            self.regs.write32(
                self.op(op_regs::USBCMD),
                command | UsbCmd::INTERRUPT_ON_ASYNC_ADVANCE_DOORBELL,
            );
        }
    }

    /// The controller's frame counter, the 11 bits that all three have.
    fn frame_number(&self, inner: &Inner) -> u32 {
        let frame = match self.kind {
            Kind::Ehci => self.regs.read32(self.op(crate::ehci::op_regs::FRINDEX)) >> 3,
            Kind::Ohci => inner
                .arena
                .read32(inner.arena.base() + crate::ohci::hcca::FRAME_NUMBER_OFFSET as u32),
            Kind::Uhci => u32::from(self.regs.read16(crate::uhci::regs::FRNUM as u64)),
        };
        frame & FRAME_MASK
    }

    /// The controller does not run (or is gone, and reads as all ones), so
    /// it uses no memory.
    fn halted(&self) -> bool {
        match self.kind {
            Kind::Ehci => {
                self.regs.read32(self.op(crate::ehci::op_regs::USBSTS))
                    & crate::ehci::UsbSts::HC_HALTED
                    != 0
            }
            Kind::Ohci => {
                crate::ohci::HcControl(self.regs.read32(crate::ohci::regs::HC_CONTROL as u64))
                    .hcfs()
                    != crate::ohci::Hcfs::Operational
            }
            Kind::Uhci => {
                self.regs.read16(crate::uhci::regs::USBSTS as u64) & crate::uhci::UsbSts::HC_HALTED
                    != 0
            }
        }
    }

    /// Whether a running controller has let go of `retired`.
    fn quiet(&self, inner: &Inner, retired: &mut Retired, frame: u32) -> bool {
        if (frame.wrapping_sub(retired.frame) & FRAME_MASK) < QUIET_FRAMES
            || inner.advance_done < retired.advance
        {
            return false;
        }
        match self.kind {
            Kind::Ehci => {
                if retired.qhs.is_empty() || retired.rested {
                    return true;
                }
                // A controller may go on with a queue head that was active
                // past the async-advance cycle. Its overlay stops changing
                // when that ends (Linux `end_unlink_async`).
                let now = narf_time::monotonic_ns();
                let mut same = true;
                for qh in &mut retired.qhs {
                    let phys = inner.arena.slot_phys(qh.slot);
                    let current = inner.arena.read32(phys + 12);
                    let token = inner.arena.read32(phys + 24);
                    match qh.seen {
                        Some((c, t, at)) if c == current && t == token => {
                            same &= now.saturating_sub(at) >= QUIET_OVERLAY_NS;
                        }
                        _ => {
                            qh.seen = Some((current, token, now));
                            same = false;
                        }
                    }
                }
                if same {
                    // It may still write an overlay back after the first
                    // cycle, so a second one ends the wait.
                    retired.rested = true;
                    retired.advance = inner.advance_rung + 1;
                }
                false
            }
            Kind::Ohci => {
                use crate::ohci::regs;
                // These two keep the place in their list between frames.
                let places = [regs::HC_CONTROL_CURRENT_ED, regs::HC_BULK_CURRENT_ED]
                    .map(|reg| self.regs.read32(reg as u64) & !0xF);
                !retired
                    .qhs
                    .iter()
                    .any(|qh| places.contains(&inner.arena.slot_phys(qh.slot)))
            }
            Kind::Uhci => true,
        }
    }

    /// Release the unlinked memory that the controller has let go of, and
    /// link the endpoints of cancelled transfers again.
    fn reap(&self) {
        // The buffers are dropped after the lock.
        let mut done: Vec<Retired> = Vec::new();
        let mut inner = self.inner.lock();
        if inner.retired.is_empty() {
            return;
        }
        let halted = self.halted();
        if !halted {
            self.advance_async(&mut inner);
        }
        let frame = self.frame_number(&inner);
        let mut waiting = core::mem::take(&mut inner.retired);
        // In the order of the unlinks: a queue head that waits may still
        // lead the controller to one that was unlinked after it.
        let mut behind = false;
        let mut i = 0;
        while i < waiting.len() {
            let ready = halted
                || ((!behind || waiting[i].qhs.is_empty())
                    && self.quiet(&inner, &mut waiting[i], frame));
            if ready {
                done.push(waiting.remove(i));
            } else {
                behind |= !waiting[i].qhs.is_empty();
                i += 1;
            }
        }
        inner.retired = waiting;
        // An overlay that was found at rest asks for its last cycle.
        self.advance_async(&mut inner);
        let mut relink = false;
        for retired in &done {
            if let Some(at) = retired.restart {
                relink |= self.restart_endpoint(&mut inner, at, &retired.slots);
            }
            for slot in &retired.slots {
                inner.arena.free_slot(*slot);
            }
        }
        if relink {
            self.rebuild_schedules(&mut inner);
        }
    }

    /// The data toggle that the next packet carries after a finished or
    /// cancelled transfer with descriptors `tds` (Linux `qh_completions`,
    /// `finish_unlinks`, `uhci_fixup_toggles`).
    fn next_toggle(&self, inner: &Inner, ep: &Endpoint, tds: &[u32]) -> bool {
        if ep.qh == 0 {
            return ep.toggle;
        }
        let arena = &inner.arena;
        let qh = arena.slot_phys(ep.qh);
        match self.kind {
            // The overlay is what the controller works on. It names no qTD
            // until one was read.
            Kind::Ehci if arena.read32(qh + 12) == 0 => ep.toggle,
            Kind::Ehci => arena.read32(qh + 24) & (1 << 31) != 0,
            // A TD that was begun and not retired holds the toggle itself
            // (bit 25), otherwise the ED does.
            Kind::Ohci => tds
                .iter()
                .rev()
                .map(|td| arena.read32(arena.slot_phys(*td)))
                .find(|d0| *d0 >> 28 == 0xE && *d0 & (1 << 25) != 0)
                .map_or(arena.read32(qh + 8) & 0b10 != 0, |d0| d0 & (1 << 24) != 0),
            // One packet for every descriptor carried out without an error.
            Kind::Uhci => tds.iter().fold(ep.toggle, |toggle, td| {
                toggle ^ (arena.read32(arena.slot_phys(*td) + 4) & 0x00F6_0000 == 0)
            }),
        }
    }

    /// Give a cancelled transfer's queue head its idle state back.
    fn restart_endpoint(
        &self,
        inner: &mut Inner,
        (slot, generation, dci): (u8, u64, u8),
        tds: &[u32],
    ) -> bool {
        let Some(toggle) = inner
            .devices
            .get(&slot)
            .filter(|dev| dev.generation == generation)
            .and_then(|dev| dev.endpoints.get(&dci))
            .filter(|ep| ep.stopping)
            .map(|ep| self.next_toggle(inner, ep, tds))
        else {
            return false;
        };
        if let Some(ep) = inner
            .devices
            .get_mut(&slot)
            .and_then(|dev| dev.endpoints.get_mut(&dci))
        {
            ep.toggle = toggle;
            ep.stopping = false;
            ep.halted = false;
        }
        let Some(dev) = inner.devices.get(&slot) else {
            return false;
        };
        let Some(ep) = dev.endpoints.get(&dci) else {
            return false;
        };
        self.encode_qh(inner, slot, dev, dci, ep);
        true
    }

    /// Wait until [`Self::reap`] has released entry `id`. `false` if the
    /// controller keeps it longer; it stays retired then.
    async fn settle(&self, id: u64) -> bool {
        let deadline = narf_time::Deadline::after_ms(SETTLE_MS);
        loop {
            self.reap();
            if !self.inner.lock().retired.iter().any(|r| r.id == id) {
                return true;
            }
            if deadline.expired() {
                return false;
            }
            narf_time::sleep_ms(1).await;
        }
    }
}

// ── Transfers ───────────────────────────────────────────────────

/// Receipt for one posted legacy transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyToken {
    slot: u8,
    generation: u64,
    dci: u8,
    serial: u64,
}

impl LegacyToken {
    pub fn slot(&self) -> u8 {
        self.slot
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn dci(&self) -> u8 {
        self.dci
    }
    pub fn serial(&self) -> u64 {
        self.serial
    }
}

/// One stage of a transfer chain.
#[derive(Copy, Clone, Debug)]
struct Stage {
    pid: Pid,
    off: usize,
    len: usize,
    toggle: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Pid {
    Setup,
    In,
    Out,
}

const MAX_TRANSFER: usize = 1 << 20;

/// `ehci_clear_tt_buffer`: the request that empties the translator's buffer
/// for control or bulk endpoint `ep` of `dev`, whose split transfer failed
/// or was cancelled. Hubs here run with one translator, port 1.
fn tt_clear(dev: &Device, addr: u8, ep: &Endpoint, is_in: bool) -> Option<(u8, TtRequest)> {
    let (hub, _) = dev.tt?;
    if ep.sched != Sched::Async {
        return None;
    }
    let number = ep.cfg.ep_addr & 0xF;
    let kind = if number == 0 {
        TtEndpointType::Control
    } else {
        TtEndpointType::Bulk
    };
    let request = clear_tt_buffer_request(addr, number, kind, is_in, 1)?;
    Some((hub, request))
}

/// Whether a data descriptor follows descriptor `i` of the `count` in a
/// chain. The last one of a control transfer is its status stage.
fn more_data(i: usize, count: usize, control: bool) -> bool {
    i + 1 + usize::from(control) < count
}

impl LegacyController {
    fn stages(
        &self,
        setup: Option<[u8; 8]>,
        is_in: bool,
        len: usize,
        toggle: bool,
        mps: u16,
    ) -> Vec<Stage> {
        Self::stages_for(self.kind, setup, is_in, len, toggle, mps)
    }

    fn stages_for(
        kind: Kind,
        setup: Option<[u8; 8]>,
        is_in: bool,
        len: usize,
        toggle: bool,
        mps: u16,
    ) -> Vec<Stage> {
        // One qTD spans five pages, one OHCI TD two, a UHCI TD is one
        // packet. Only the last descriptor may end with a short packet
        // (`qtd_fill`).
        let mps_len = usize::from(mps.max(1));
        let chunk_max = match kind {
            Kind::Ehci => (16384 / mps_len).max(1) * mps_len,
            Kind::Ohci => (4096 / mps_len).max(1) * mps_len,
            Kind::Uhci => mps_len,
        };
        let mut stages = Vec::new();
        if setup.is_some() {
            stages.push(Stage {
                pid: Pid::Setup,
                off: 0,
                len: 8,
                toggle: false,
            });
            let mut done = 0;
            let mut t = true;
            if len == 0 {
                // No data stage.
            } else {
                while done < len {
                    let n = chunk_max.min(len - done);
                    stages.push(Stage {
                        pid: if is_in { Pid::In } else { Pid::Out },
                        off: 8 + done,
                        len: n,
                        toggle: t,
                    });
                    // Toggle flips per packet, not per TD.
                    let packets = n.div_ceil(usize::from(mps.max(1)));
                    if packets % 2 == 1 {
                        t = !t;
                    }
                    done += n;
                }
            }
            stages.push(Stage {
                pid: if is_in { Pid::Out } else { Pid::In },
                off: 8 + len,
                len: 0,
                toggle: true,
            });
        } else {
            let mut done = 0;
            let mut t = toggle;
            if len == 0 {
                stages.push(Stage {
                    pid: if is_in { Pid::In } else { Pid::Out },
                    off: 0,
                    len: 0,
                    toggle: t,
                });
            }
            while done < len {
                let n = chunk_max.min(len - done);
                stages.push(Stage {
                    pid: if is_in { Pid::In } else { Pid::Out },
                    off: done,
                    len: n,
                    toggle: t,
                });
                let packets = n.div_ceil(usize::from(mps.max(1)));
                if packets % 2 == 1 {
                    t = !t;
                }
                done += n;
            }
        }
        stages
    }

    /// Make room for `count` descriptors.
    fn reserve(&self, count: usize) -> Result<(), UsbError> {
        while self.inner.lock().arena.free.len() < count {
            let chunk = arena_chunk(&self.dma).ok_or(UsbError::HardwareError(0xFB))?;
            self.inner.lock().arena.grow(chunk);
        }
        Ok(())
    }

    /// [`Self::submit`] of a transfer that counts as a URB of the device's
    /// (`urbnum`).
    #[allow(clippy::too_many_arguments)]
    pub fn post(
        &self,
        slot: u8,
        generation: u64,
        dci: u8,
        setup: Option<[u8; 8]>,
        is_in: bool,
        len: usize,
        out_data: &[u8],
    ) -> Result<LegacyToken, UsbError> {
        let token = self.submit(slot, generation, dci, setup, is_in, len, out_data)?;
        crate::usb_sysfs_ext::count_urb(self.id, slot);
        Ok(token)
    }

    /// Post a control transfer on endpoint 0, after the one that is there:
    /// the supervisor, class drivers and usbfs share it.
    pub async fn submit_control(
        &self,
        slot: u8,
        generation: u64,
        setup: [u8; 8],
        is_in: bool,
        len: usize,
        out_data: &[u8],
    ) -> Result<LegacyToken, UsbError> {
        let deadline = narf_time::Deadline::after_ms(5000);
        loop {
            match self.post(slot, generation, 1, Some(setup), is_in, len, out_data) {
                Err(UsbError::HardwareError(0xF0)) if !deadline.expired() => {
                    narf_time::sleep_ms(1).await;
                }
                result => return result,
            }
        }
    }

    /// Post one transfer. `setup` makes it a control transfer
    /// on EP0 (dci 1); otherwise the endpoint kind at `dci`
    /// decides direction. `out_data` is copied into the bounce
    /// buffer for OUT stages.
    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        &self,
        slot: u8,
        generation: u64,
        dci: u8,
        setup: Option<[u8; 8]>,
        is_in: bool,
        len: usize,
        out_data: &[u8],
    ) -> Result<LegacyToken, UsbError> {
        if len > MAX_TRANSFER || (!is_in && out_data.len() < len) {
            return Err(UsbError::BufferTooSmall);
        }
        self.reap();
        // Snapshot endpoint/device facts, then allocate outside
        // the lock.
        let (cfg, toggle, speed, tt, ep0_mps) = {
            let inner = self.inner.lock();
            let dev = inner
                .devices
                .get(&slot)
                .filter(|d| d.generation == generation)
                .ok_or(UsbError::StaleSlot)?;
            let ep = dev.endpoints.get(&dci).ok_or(UsbError::NotConfigured)?;
            if ep.busy() {
                return Err(UsbError::HardwareError(0xF0));
            }
            if ep.halted && setup.is_none() {
                return Err(UsbError::Stall);
            }
            (ep.cfg, ep.toggle, dev.speed, dev.tt, dev.ep0_mps)
        };
        let is_isoch =
            matches!(cfg.kind, EndpointKind::IsochIn | EndpointKind::IsochOut) && setup.is_none();
        // Up to three packets in a microframe at high speed, one in a frame
        // otherwise.
        let burst = if speed == PortSpeed::High { 3 } else { 1 };
        if is_isoch && len > usize::from((cfg.max_packet & 0x7FF).max(1)) * burst {
            return Err(UsbError::BufferTooSmall);
        }
        let mps = if dci == 1 { ep0_mps } else { cfg.max_packet };
        let stages = self.stages(setup, is_in, len, toggle, mps);
        let td_count = if is_isoch { 1 } else { stages.len() };
        self.reserve(td_count)?;
        let data_off = if setup.is_some() { 8 } else { 0 };
        let buf_len = (data_off + len).max(64);
        let buf = self
            .dma
            .alloc_coherent_masked(buf_len, DomainId::HOST, 0xFFFF_FFFF)
            .map_err(|_| UsbError::HardwareError(0xFB))?;
        // SAFETY: fresh coherent buffer, not yet device-visible.
        unsafe {
            if let Some(setup) = setup {
                core::ptr::copy_nonoverlapping(setup.as_ptr(), buf.cpu_mut_ptr::<u8>(), 8);
            }
            if !is_in && len > 0 {
                core::ptr::copy_nonoverlapping(
                    out_data.as_ptr(),
                    buf.cpu_mut_ptr_at::<u8>(data_off as u64),
                    len,
                );
            }
        }
        compiler_fence(Ordering::SeqCst);

        let mut inner = self.inner.lock();
        // Re-validate under the lock; another submit may have
        // raced the allocation window.
        let (qh, dummy) = {
            let dev = inner
                .devices
                .get(&slot)
                .filter(|d| d.generation == generation)
                .ok_or(UsbError::StaleSlot)?;
            let ep = dev.endpoints.get(&dci).ok_or(UsbError::NotConfigured)?;
            if ep.busy() {
                return Err(UsbError::HardwareError(0xF0));
            }
            (ep.qh, ep.dummy)
        };
        let serial = inner.next_serial;
        inner.next_serial += 1;
        let buf_phys = buf.dma_addr().raw() as u32;
        let mut tds: Vec<u32> = Vec::new();
        for _ in 0..td_count {
            match inner.arena.alloc() {
                Some(slot_id) => tds.push(slot_id),
                None => {
                    for td in tds {
                        inner.arena.free_slot(td);
                    }
                    return Err(UsbError::HardwareError(0xFB));
                }
            }
        }
        let mut frame = None;
        if is_isoch {
            frame = self.build_isoch(
                &mut inner, slot, &cfg, speed, tt, qh, dummy, tds[0], buf_phys, len, is_in,
            );
            if frame.is_none() && self.kind == Kind::Ehci {
                for td in tds {
                    inner.arena.free_slot(td);
                }
                return Err(UsbError::HardwareError(0xF1));
            }
        } else {
            self.build_chain(
                &mut inner,
                slot,
                dci,
                &cfg,
                speed,
                qh,
                dummy,
                &tds,
                &stages,
                buf_phys,
                setup.is_some(),
            );
        }
        let pending = Pending {
            serial,
            kind: cfg.kind,
            tds,
            buf,
            data_off,
            len,
            is_in,
            frame,
            stage_lens: if is_isoch {
                alloc::vec![len]
            } else {
                stages.iter().map(|s| s.len).collect()
            },
            control: setup.is_some(),
            speed,
            done: None,
        };
        if let Some(ep) = inner
            .devices
            .get_mut(&slot)
            .and_then(|d| d.endpoints.get_mut(&dci))
        {
            ep.pending = Some(pending);
            ep.halted = false;
        }
        if is_isoch {
            self.rebuild_schedules(&mut inner);
        }
        // Ring the list-filled doorbells (OHCI) / async advance
        // is implicit on EHCI/UHCI schedule walks.
        if self.kind == Kind::Ohci && !is_isoch {
            use crate::ohci::regs;
            let bit = if dci == 1 { 1 << 1 } else { 1 << 2 };
            if sched_of(cfg.kind) == Sched::Async || dci == 1 {
                self.regs.write32(regs::HC_COMMAND_STATUS as u64, bit);
            }
        }
        Ok(LegacyToken {
            slot,
            generation,
            dci,
            serial,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_chain(
        &self,
        inner: &mut Inner,
        addr: u8,
        dci: u8,
        cfg: &EndpointConfig,
        speed: PortSpeed,
        qh: u32,
        dummy: u32,
        tds: &[u32],
        stages: &[Stage],
        buf_phys: u32,
        control: bool,
    ) {
        let ep_num = if dci == 1 { 0 } else { cfg.ep_addr & 0xF };
        let qh_phys = inner.arena.slot_phys(qh);
        match self.kind {
            Kind::Ehci => {
                for (i, (td, stage)) in tds.iter().zip(stages).enumerate() {
                    let phys = inner.arena.slot_phys(*td);
                    let next = tds
                        .get(i + 1)
                        .map(|n| inner.arena.slot_phys(*n))
                        .unwrap_or(0x1);
                    // Alternate-next: on a short IN data packet
                    // jump straight to the status stage, or stop when
                    // there is none.
                    let alt = if stage.pid != Pid::In || i + 1 == tds.len() {
                        0x1
                    } else if control {
                        tds.last().map(|n| inner.arena.slot_phys(*n)).unwrap_or(0x1)
                    } else {
                        inner.arena.slot_phys(inner.stop_qtd)
                    };
                    let pid = match stage.pid {
                        Pid::Out => 0u32,
                        Pid::In => 1,
                        Pid::Setup => 2,
                    };
                    let mut token = 0x80u32; // ACTIVE
                    token |= pid << 8;
                    token |= 3 << 10; // CErr
                    if i + 1 == tds.len() {
                        token |= 1 << 15; // IOC
                    }
                    token |= (stage.len as u32 & 0x7FFF) << 16;
                    if stage.toggle {
                        token |= 1 << 31;
                    }
                    inner.arena.write32(phys, next);
                    inner.arena.write32(phys + 4, alt);
                    inner.arena.write32(phys + 8, token);
                    let chunk = buf_phys + stage.off as u32;
                    for page in 0..5u32 {
                        let mut p = (chunk & !0xFFF) + page * 0x1000;
                        if page == 0 {
                            p |= chunk & 0xFFF;
                        }
                        inner.arena.write32(phys + 12 + page * 4, p);
                    }
                }
                // Publish through the QH overlay: next-qTD
                // pointer, halted bit cleared.
                let first = inner.arena.slot_phys(tds[0]);
                inner.arena.write32(qh_phys + 20, 0x1);
                let token = inner.arena.read32(qh_phys + 24);
                inner.arena.write32(qh_phys + 16, first);
                if token & 0x40 != 0 {
                    // A halted queue head follows no pointer, so it gets
                    // the new chain before the halt is cleared.
                    inner.arena.write32(qh_phys + 24, token & !0x40);
                }
            }
            Kind::Ohci => {
                let dummy_phys = inner.arena.slot_phys(dummy);
                for (i, (td, stage)) in tds.iter().zip(stages).enumerate() {
                    let phys = inner.arena.slot_phys(*td);
                    let next = tds
                        .get(i + 1)
                        .map(|n| inner.arena.slot_phys(*n))
                        .unwrap_or(dummy_phys);
                    let pid = match stage.pid {
                        Pid::Setup => 0u32,
                        Pid::Out => 1,
                        Pid::In => 2,
                    };
                    let mut d0 = 0xE000_0000u32; // CC = not accessed
                    if stage.pid == Pid::In && !more_data(i, tds.len(), control) {
                        // Buffer rounding: a short packet is no error. One
                        // before the last data TD halts the ED, and
                        // `check_pending` goes on from there.
                        d0 |= 1 << 18;
                    }
                    d0 |= pid << 19;
                    // DelayInterrupt 0 = interrupt next frame.
                    let toggle_field = if control {
                        if stage.toggle {
                            3
                        } else {
                            2
                        }
                    } else {
                        0 // from ED toggle carry
                    };
                    d0 |= toggle_field << 24;
                    let cbp = if stage.len == 0 {
                        0
                    } else {
                        buf_phys + stage.off as u32
                    };
                    let be = if stage.len == 0 {
                        0
                    } else {
                        cbp + stage.len as u32 - 1
                    };
                    inner.arena.write32(phys, d0);
                    inner.arena.write32(phys + 4, cbp);
                    inner.arena.write32(phys + 8, next);
                    inner.arena.write32(phys + 12, be);
                }
                // ED head -> first TD, preserving toggle carry;
                // tail stays the dummy.
                let head = inner.arena.read32(qh_phys + 8);
                let first = inner.arena.slot_phys(tds[0]);
                inner.arena.write32(qh_phys + 8, first | (head & 0b10));
                inner.arena.write32(qh_phys + 4, dummy_phys);
            }
            Kind::Uhci => {
                for (i, (td, stage)) in tds.iter().zip(stages).enumerate() {
                    let phys = inner.arena.slot_phys(*td);
                    let next = tds
                        .get(i + 1)
                        .map(|n| inner.arena.slot_phys(*n) | 0b100)
                        .unwrap_or(0x1);
                    let mut ctrl = 0x0080_0000u32; // ACTIVE
                    if i + 1 == tds.len() {
                        ctrl |= 1 << 24; // IOC
                    }
                    if speed == PortSpeed::Low {
                        ctrl |= 1 << 26;
                    }
                    ctrl |= 3 << 27; // error count
                    if stage.pid == Pid::In && more_data(i, tds.len(), control) {
                        // Short packet detect: the queue stops there, and
                        // `check_pending` goes on.
                        ctrl |= 1 << 29;
                    }
                    let pid = match stage.pid {
                        Pid::In => 0x69u32,
                        Pid::Out => 0xE1,
                        Pid::Setup => 0x2D,
                    };
                    let max_len = if stage.len == 0 {
                        0x7FF
                    } else {
                        stage.len as u32 - 1
                    };
                    let mut token = pid;
                    token |= u32::from(addr & 0x7F) << 8;
                    token |= u32::from(ep_num) << 15;
                    if stage.toggle {
                        token |= 1 << 19;
                    }
                    token |= max_len << 21;
                    inner.arena.write32(phys, next);
                    inner.arena.write32(phys + 4, ctrl);
                    inner.arena.write32(phys + 8, token);
                    inner.arena.write32(phys + 12, buf_phys + stage.off as u32);
                }
                let first = inner.arena.slot_phys(tds[0]);
                inner.arena.write32(qh_phys + 4, first | 0b100);
            }
        }
    }

    /// Build one isochronous TD. Returns the EHCI frame index
    /// for iTD/siTD (linked by rebuild), `None` for OHCI/UHCI
    /// (ED/frame-chain linked) or on EHCI scheduling failure
    /// distinguished by the caller via kind.
    #[allow(clippy::too_many_arguments)]
    fn build_isoch(
        &self,
        inner: &mut Inner,
        addr: u8,
        cfg: &EndpointConfig,
        speed: PortSpeed,
        tt: Option<(u8, u8)>,
        qh: u32,
        dummy: u32,
        td: u32,
        buf_phys: u32,
        len: usize,
        is_in: bool,
    ) -> Option<usize> {
        let phys = inner.arena.slot_phys(td);
        let ep_num = cfg.ep_addr & 0xF;
        match self.kind {
            Kind::Ehci => {
                // Link two frames ahead, skipping frames that
                // already carry an iso TD.
                let frindex = self.regs.read32(self.op(crate::ehci::op_regs::FRINDEX));
                let now = ((frindex >> 3) & 0x3FF) as usize;
                let mut frame = None;
                for ahead in 2..64usize {
                    let f = (now + ahead) & 0x3FF;
                    if !inner.iso_linked.iter().any(|(_, used, _)| *used == f) {
                        frame = Some(f);
                        break;
                    }
                }
                let frame = frame?;
                if speed == PortSpeed::High {
                    // iTD: transaction 0 active.
                    let mut trans = 0x8000_0000u32;
                    trans |= 1 << 15; // IOC
                    trans |= ((len as u32) & 0xFFF) << 16;
                    trans |= buf_phys & 0xFFF;
                    inner.arena.write32(phys + 4, trans);
                    for i in 1..8u32 {
                        inner.arena.write32(phys + 4 + i * 4, 0);
                    }
                    // Buffer page pointers at +36.
                    let page0 =
                        (buf_phys & !0xFFF) | (u32::from(ep_num) << 8) | u32::from(addr & 0x7F);
                    inner.arena.write32(phys + 36, page0);
                    // Page 1 has the direction and the packet size, page 2
                    // the packets in a microframe (`iso_stream_init`).
                    let packet = u32::from(cfg.max_packet & 0x7FF).max(1);
                    let page1 = ((buf_phys + 0x1000) & !0xFFF) | (u32::from(is_in) << 11) | packet;
                    inner.arena.write32(phys + 40, page1);
                    let page2 =
                        ((buf_phys + 0x2000) & !0xFFF) | (len as u32).div_ceil(packet).clamp(1, 3);
                    inner.arena.write32(phys + 44, page2);
                    for i in 3..7u32 {
                        inner
                            .arena
                            .write32(phys + 36 + i * 4, (buf_phys + i * 0x1000) & !0xFFF);
                    }
                } else {
                    // siTD through the hub TT.
                    let (hub_addr, hub_port) = tt?;
                    let mut ep_caps = u32::from(addr & 0x7F)
                        | (u32::from(ep_num) << 8)
                        | (u32::from(hub_addr & 0x7F) << 16)
                        | (u32::from(hub_port & 0x7F) << 24);
                    if is_in {
                        ep_caps |= 1 << 31;
                    }
                    inner.arena.write32(phys + 4, ep_caps);
                    // IN: S-mask microframe 0, complete-splits from
                    // microframe 2 on, two more than the packet takes
                    // (`iso_stream_init`). OUT: one start-split for every
                    // 188 bytes (`sitd_sched_init`).
                    let starts = (len as u32).div_ceil(188).clamp(1, 6);
                    let masks = if is_in {
                        0x01 | ((((1 << (starts + 2)) - 1) << 10) & 0xFF00)
                    } else {
                        (1 << starts) - 1
                    };
                    inner.arena.write32(phys + 8, masks);
                    let results = (1u32 << 31) // IOC
                        | ((len as u32 & 0x3FF) << 16)
                        | 0x80; // ACTIVE
                    inner.arena.write32(phys + 12, results);
                    inner.arena.write32(phys + 16, buf_phys);
                    // The number of start-splits, and whether the first one
                    // has all of the data or begins it.
                    let splits = match (is_in, starts) {
                        (true, _) => 0,
                        (false, 1) => 1,
                        (false, n) => n | (1 << 3),
                    };
                    inner
                        .arena
                        .write32(phys + 20, ((buf_phys + 0x1000) & !0xFFF) | splits);
                    inner.arena.write32(phys + 24, 0x1);
                }
                let typ = if speed == PortSpeed::High { 0 } else { 0b100 };
                inner.iso_linked.push((td, frame, typ));
                Some(frame)
            }
            Kind::Ohci => {
                // Isochronous TD on the endpoint's ED.
                let frame = {
                    let base = inner.arena.base();
                    inner.arena.read32(base + 0x80) & 0xFFFF
                };
                let mut d0 = 0xE000_0000u32;
                d0 |= (frame + 2) & 0xFFFF; // starting frame
                                            // DelayInterrupt 0, FrameCount 0 (one packet).
                let cbp = buf_phys;
                let be = if len == 0 { 0 } else { cbp + len as u32 - 1 };
                let dummy_phys = inner.arena.slot_phys(dummy);
                inner.arena.write32(phys, d0);
                inner.arena.write32(phys + 4, cbp);
                inner.arena.write32(phys + 8, dummy_phys);
                inner.arena.write32(phys + 12, be);
                // PSW[0]: offset 0, CC not-accessed.
                inner.arena.write32(phys + 16, 0xE000);
                for i in 1..8u32 {
                    inner.arena.write32(phys + 16 + i * 4, 0);
                }
                // Publish on the ED.
                let ed = inner.arena.slot_phys(qh);
                inner.arena.write32(ed + 8, phys);
                inner.arena.write32(ed + 4, dummy_phys);
                None
            }
            Kind::Uhci => {
                let intr_qh = inner.arena.slot_phys(inner.uhci_intr_qh);
                let mut ctrl = 0x0080_0000u32;
                ctrl |= 1 << 24; // IOC
                ctrl |= 1 << 25; // isochronous
                if speed == PortSpeed::Low {
                    ctrl |= 1 << 26;
                }
                ctrl |= 3 << 27;
                let pid = if is_in { 0x69u32 } else { 0xE1 };
                let max_len = if len == 0 { 0x7FF } else { len as u32 - 1 };
                let token = pid
                    | (u32::from(addr & 0x7F) << 8)
                    | (u32::from(ep_num) << 15)
                    | (max_len << 21);
                inner.arena.write32(phys, intr_qh | 0b110);
                inner.arena.write32(phys + 4, ctrl);
                inner.arena.write32(phys + 8, token);
                inner.arena.write32(phys + 12, buf_phys);
                // Append to the iso chain: previous tail now
                // links here instead of the interrupt skeleton.
                if let Some((prev, _, _)) = inner.iso_linked.last().copied() {
                    let prev_phys = inner.arena.slot_phys(prev);
                    inner.arena.write32(prev_phys, phys | 0b100);
                }
                inner.iso_linked.push((td, 0, 0));
                None
            }
        }
    }
}

impl LegacyController {
    /// Inspect a pending transfer's TDs. `Some(result)` when
    /// terminal. Caller holds the inner lock.
    fn check_pending(
        &self,
        inner: &Inner,
        ep: &Endpoint,
        pending: &Pending,
    ) -> Option<Result<usize, UsbError>> {
        let arena = &inner.arena;
        let is_isoch = matches!(pending.kind, EndpointKind::IsochIn | EndpointKind::IsochOut)
            && !pending.control;
        match self.kind {
            Kind::Ehci if is_isoch => {
                let phys = arena.slot_phys(pending.tds[0]);
                // iTD transaction 0 at +4; siTD results at +12.
                // Distinguish by the frame link type we built:
                // high-speed devices got iTDs. The endpoint
                // max packet >1024 only occurs on HS iso.
                let hs = pending.speed == PortSpeed::High;
                if hs {
                    let trans = arena.read32(phys + 4);
                    if trans & 0x8000_0000 != 0 {
                        return None;
                    }
                    if trans & 0x7000_0000 != 0 {
                        return Some(Err(if trans & 0x2000_0000 != 0 {
                            UsbError::Babble
                        } else {
                            UsbError::TransactionError
                        }));
                    }
                    // After an IN the field has the bytes that came
                    // (`itd_complete`).
                    let received = ((trans >> 16) & 0xFFF) as usize;
                    Some(Ok(if pending.is_in {
                        received.min(pending.len)
                    } else {
                        pending.len
                    }))
                } else {
                    let results = arena.read32(phys + 12);
                    if results & 0x80 != 0 {
                        return None;
                    }
                    if results & 0x7C != 0 {
                        return Some(Err(if results & 0x10 != 0 {
                            UsbError::Babble
                        } else {
                            UsbError::TransactionError
                        }));
                    }
                    let remaining = ((results >> 16) & 0x3FF) as usize;
                    Some(Ok(pending.len.saturating_sub(remaining.min(pending.len))))
                }
            }
            Kind::Ehci => {
                let qh_phys = arena.slot_phys(ep.qh);
                let overlay_token = arena.read32(qh_phys + 24);
                // Read first: once the last qTD has ended, the ones before
                // it have too.
                let last = arena.read32(arena.slot_phys(*pending.tds.last()?) + 8);
                let mut actual = 0usize;
                let mut all_inactive = true;
                for (i, td) in pending.tds.iter().enumerate() {
                    let token = arena.read32(arena.slot_phys(*td) + 8);
                    let status = token as u8;
                    if status & 0x80 != 0 {
                        all_inactive = false;
                        if !pending.control {
                            // What is behind it ended after this was read.
                            break;
                        }
                    }
                    if status & 0x40 != 0 {
                        return Some(Err(if status & 0x10 != 0 {
                            UsbError::Babble
                        } else if status & 0x08 != 0 {
                            UsbError::TransactionError
                        } else {
                            // Halted with no transaction error:
                            // the device STALLed.
                            UsbError::Stall
                        }));
                    }
                    let is_data = !pending.control || (i > 0 && i + 1 < pending.tds.len());
                    if is_data {
                        let remaining = ((token >> 16) & 0x7FFF) as usize;
                        actual += pending.stage_lens[i].saturating_sub(remaining);
                        if pending.is_in && !pending.control && remaining != 0 {
                            // A short packet ends the transfer: the queue
                            // stands at the stop qTD.
                            return Some(Ok(actual.min(pending.len)));
                        }
                    }
                }
                if overlay_token & 0x40 != 0 && !all_inactive {
                    // QH halted mid-chain (error on a TD the
                    // overlay copied); the TD check above
                    // normally catches it first.
                    return Some(Err(UsbError::Stall));
                }
                // Terminal when the last TD executed. Earlier
                // data TDs may stay "active" after a short
                // packet jump to the status stage; their
                // remaining count already reflects reality.
                if last & 0x80 != 0 {
                    return None;
                }
                Some(Ok(actual.min(pending.len)))
            }
            Kind::Ohci => {
                let qh_phys = arena.slot_phys(ep.qh);
                let head = arena.read32(qh_phys + 8);
                let last = pending.tds.len() - 1;
                let mut actual = 0usize;
                let mut start = pending.buf.dma_addr().raw() as u32 + pending.data_off as u32;
                let mut i = 0;
                while i <= last {
                    let phys = arena.slot_phys(pending.tds[i]);
                    let d0 = arena.read32(phys);
                    let cc = (d0 >> 28) & 0xF;
                    if cc == 0xE {
                        // Not yet completed; terminal only if
                        // the ED halted before reaching it.
                        if head & 1 != 0 {
                            return Some(Err(UsbError::Stall));
                        }
                        return None;
                    }
                    // Data underrun before the last data TD: a short reply.
                    let short = cc == 9 && pending.is_in && more_data(i, last + 1, pending.control);
                    if cc != 0 && !short {
                        return Some(Err(match cc {
                            4 => UsbError::Stall,
                            8 | 9 => UsbError::Babble,
                            _ => UsbError::TransactionError,
                        }));
                    }
                    let is_data = !pending.control || (i > 0 && i < last);
                    if is_data {
                        if is_isoch {
                            let psw = arena.read32(phys + 16);
                            actual += if pending.is_in {
                                ((psw & 0x7FF) as usize).min(pending.len)
                            } else {
                                pending.len
                            };
                        } else {
                            let cbp = arena.read32(phys + 4);
                            if cbp == 0 {
                                actual += pending.stage_lens[i];
                            } else {
                                actual +=
                                    (cbp.wrapping_sub(start) as usize).min(pending.stage_lens[i]);
                            }
                            start = start.wrapping_add(pending.stage_lens[i] as u32);
                        }
                    }
                    if short && !pending.control {
                        break;
                    }
                    if short {
                        // Go on at the status stage. The halted ED stands at
                        // the data TD that nothing is left for (`ed_halted`).
                        let skipped = arena.slot_phys(pending.tds[i + 1]);
                        if head & 1 != 0 && head & !0xF == skipped {
                            let status = arena.slot_phys(pending.tds[last]);
                            arena.write32(qh_phys + 8, status | (head & 0b10));
                            self.regs
                                .write32(crate::ohci::regs::HC_COMMAND_STATUS as u64, 1 << 1);
                            return None;
                        }
                        i = last;
                        continue;
                    }
                    i += 1;
                }
                Some(Ok(actual.min(pending.len)))
            }
            Kind::Uhci => {
                let last = pending.tds.len() - 1;
                let mut actual = 0usize;
                let mut i = 0;
                while i <= last {
                    let phys = arena.slot_phys(pending.tds[i]);
                    let ctrl = arena.read32(phys + 4);
                    let status = ((ctrl >> 16) & 0xFF) as u8;
                    if status & 0x80 != 0 {
                        return None;
                    }
                    // Error bits excluding NAK (bit 3), which
                    // is informational once inactive.
                    if status & 0x76 != 0 {
                        return Some(Err(if status & 0x40 != 0 {
                            UsbError::Stall
                        } else if status & 0x10 != 0 {
                            UsbError::Babble
                        } else {
                            UsbError::TransactionError
                        }));
                    }
                    let mut short = false;
                    if !pending.control || (i > 0 && i < last) {
                        let got = (ctrl.wrapping_add(1) & 0x7FF) as usize;
                        actual += got;
                        short = pending.is_in
                            && got < pending.stage_lens[i]
                            && more_data(i, last + 1, pending.control);
                    }
                    if short && !pending.control {
                        break;
                    }
                    if short {
                        // The queue stands at this descriptor. Go on at the
                        // status stage (`uhci_fixup_short_transfer`).
                        let element = arena.slot_phys(ep.qh) + 4;
                        if arena.read32(element) & !0xF == phys {
                            arena.write32(element, arena.slot_phys(pending.tds[last]) | 0b100);
                            return None;
                        }
                        i = last;
                        continue;
                    }
                    i += 1;
                }
                Some(Ok(actual.min(pending.len)))
            }
        }
    }

    /// Poll a posted transfer. `Ok(None)` while in flight;
    /// `Ok(Some(n))` terminal (IN data copied to `out` when
    /// supplied). The endpoint is freed for reuse on terminal.
    pub fn poll_token(
        &self,
        token: &LegacyToken,
        out: Option<&mut [u8]>,
    ) -> Result<Option<usize>, UsbError> {
        let finished = {
            let mut inner = self.inner.lock();
            let dev = inner
                .devices
                .get(&token.slot)
                .filter(|d| d.generation == token.generation)
                .ok_or(UsbError::StaleSlot)?;
            let ep = dev
                .endpoints
                .get(&token.dci)
                .ok_or(UsbError::NotConfigured)?;
            let pending = ep.pending.as_ref().ok_or(UsbError::StaleSlot)?;
            if pending.serial != token.serial {
                return Err(UsbError::StaleSlot);
            }
            let Some(result) = self.check_pending(&inner, ep, pending) else {
                return Ok(None);
            };
            // Terminal: take the pending out and update toggle.
            let next = self.next_toggle(&inner, ep, &pending.tds);
            let clear = tt_clear(dev, token.slot, ep, pending.is_in)
                .filter(|_| matches!(result, Err(e) if e != UsbError::Stall));
            let qh = ep.qh;
            let dummy = ep.dummy;
            let Some(ep) = inner
                .devices
                .get_mut(&token.slot)
                .and_then(|d| d.endpoints.get_mut(&token.dci))
            else {
                return Err(UsbError::StaleSlot);
            };
            let Some(mut pending) = ep.pending.take() else {
                return Err(UsbError::StaleSlot);
            };
            pending.done = Some(result);
            if !pending.control {
                ep.toggle = next;
            }
            if result == Err(UsbError::Stall) {
                ep.halted = true;
            }
            inner.tt_clears.extend(clear);
            inner
                .iso_linked
                .retain(|(td, _, _)| !pending.tds.contains(td));
            if qh != 0 && !pending.control {
                self.end_short(&inner, qh, dummy);
            }
            if self.kind == Kind::Uhci && qh != 0 {
                // An error or a short packet leaves the queue head at a
                // descriptor that is freed below.
                inner.arena.write32(inner.arena.slot_phys(qh) + 4, 0x1);
            }
            self.rebuild_schedules(&mut inner);
            pending
        };
        let result = finished.done.unwrap();
        if let (Ok(n), Some(out)) = (result, out) {
            if out.len() < n {
                self.free_pending(finished);
                return Err(UsbError::BufferTooSmall);
            }
            // SAFETY: bounce buffer holds n device-written
            // bytes at data_off; transfer is terminal.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    finished.buf.cpu_ptr_at::<u8>(finished.data_off as u64),
                    out.as_mut_ptr(),
                    n,
                );
            }
        }
        self.free_pending(finished);
        result.map(Some)
    }

    /// Take the descriptors that a short packet left over off the queue head
    /// `qh`, before they are freed.
    fn end_short(&self, inner: &Inner, qh: u32, dummy: u32) {
        let arena = &inner.arena;
        let phys = arena.slot_phys(qh);
        match self.kind {
            // The controller looks at the alternate pointer, which leads to
            // the stop qTD, until that ends too.
            Kind::Ehci if arena.read32(phys + 24) & 0x40 == 0 => {
                arena.write32(phys + 16, 0x1);
                arena.write32(phys + 20, 0x1);
            }
            // The underrun halted the ED.
            Kind::Ohci => {
                let head = arena.read32(phys + 8);
                if head & 1 != 0 {
                    arena.write32(phys + 8, arena.slot_phys(dummy) | (head & 0b10));
                }
            }
            Kind::Ehci | Kind::Uhci => {}
        }
    }

    fn free_pending(&self, pending: Pending) {
        let is_isoch = pending.frame.is_some()
            || (self.kind == Kind::Uhci
                && matches!(pending.kind, EndpointKind::IsochIn | EndpointKind::IsochOut));
        let mut inner = self.inner.lock();
        if is_isoch {
            // The controller walks through the descriptor of an
            // isochronous transfer, so it stays past the unlink.
            let mut retired = Retired::default();
            retired.transfer(pending);
            self.hold(&mut inner, retired);
            return;
        }
        for td in pending.tds {
            inner.arena.free_slot(td);
        }
    }

    /// Cancel a posted transfer and quiesce its endpoint.
    pub async fn stop_token(&self, token: &LegacyToken) -> Result<(), UsbError> {
        let id = self.unlink_transfer(token, false)?;
        self.stopped(id).await
    }

    /// [`Self::stop_token`], but a transfer that has completed stays and is
    /// an error: the caller polls its result.
    pub async fn stop_unfinished(&self, token: &LegacyToken) -> Result<(), UsbError> {
        let id = self.unlink_transfer(token, true)?;
        self.stopped(id).await
    }

    async fn stopped(&self, id: u64) -> Result<(), UsbError> {
        if self.settle(id).await {
            Ok(())
        } else {
            Err(UsbError::Timeout)
        }
    }

    /// Take a posted transfer out of the schedules, with its queue head:
    /// writing to the overlay of a linked one is unsafe (Linux `qh_update`).
    /// [`Self::reap`] links the endpoint again. With `unfinished` a transfer
    /// that has completed is left alone.
    fn unlink_transfer(&self, token: &LegacyToken, unfinished: bool) -> Result<u64, UsbError> {
        let mut inner = self.inner.lock();
        let clear = inner
            .devices
            .get(&token.slot)
            .filter(|d| d.generation == token.generation)
            .and_then(|d| {
                let ep = d.endpoints.get(&token.dci)?;
                tt_clear(d, token.slot, ep, ep.pending.as_ref()?.is_in)
            });
        if unfinished {
            let done = inner
                .devices
                .get(&token.slot)
                .filter(|d| d.generation == token.generation)
                .and_then(|d| d.endpoints.get(&token.dci))
                .and_then(|ep| {
                    let pending = ep.pending.as_ref()?;
                    self.check_pending(&inner, ep, pending)
                });
            if done.is_some() {
                return Err(UsbError::HardwareError(0xF2));
            }
        }
        let ep = inner
            .devices
            .get_mut(&token.slot)
            .filter(|d| d.generation == token.generation)
            .ok_or(UsbError::StaleSlot)?
            .endpoints
            .get_mut(&token.dci)
            .ok_or(UsbError::NotConfigured)?;
        let Some(pending) = ep.pending.take_if(|p| p.serial == token.serial) else {
            return Err(UsbError::StaleSlot);
        };
        ep.stopping = true;
        let mut retired = Retired {
            restart: Some((token.slot, token.generation, token.dci)),
            ..Retired::default()
        };
        if ep.qh != 0 {
            retired.qhs.push(RetiredQh {
                slot: ep.qh,
                seen: None,
            });
        }
        inner
            .iso_linked
            .retain(|(td, _, _)| !pending.tds.contains(td));
        retired.transfer(pending);
        inner.tt_clears.extend(clear);
        Ok(self.retire(&mut inner, retired))
    }

    /// Wait for a posted transfer, cancelling on timeout.
    pub async fn wait_token(
        &self,
        token: &LegacyToken,
        out: Option<&mut [u8]>,
        timeout_ms: u64,
    ) -> Result<usize, UsbError> {
        let deadline = narf_time::Deadline::after_ms(timeout_ms);
        let mut out = out;
        loop {
            // Poll without the copy first when a buffer is
            // supplied: poll_token copies only on terminal.
            match self.poll_token(token, out.as_deref_mut()) {
                Ok(Some(n)) => return Ok(n),
                Ok(None) => {}
                Err(e) => return Err(e),
            }
            if deadline.expired() {
                let _ = self.stop_token(token).await;
                return Err(UsbError::Timeout);
            }
            narf_time::sleep_ms(1).await;
        }
    }

    /// Token of the transfer currently posted on an endpoint,
    /// if any. Lets arm/poll callers (HID pump, module
    /// datapath) recover the receipt without retaining it.
    pub fn pending_token(&self, slot: u8, generation: u64, dci: u8) -> Option<LegacyToken> {
        let inner = self.inner.lock();
        let dev = inner
            .devices
            .get(&slot)
            .filter(|d| d.generation == generation)?;
        dev.endpoints
            .get(&dci)?
            .pending
            .as_ref()
            .map(|p| LegacyToken {
                slot,
                generation,
                dci,
                serial: p.serial,
            })
    }

    /// Arm one interrupt-IN transfer; returns its serial.
    /// Re-arming an already-armed endpoint is a no-op success
    /// returning the live serial (xHCI arm semantics).
    pub fn arm_interrupt_in(
        &self,
        slot: u8,
        generation: u64,
        dci: u8,
        len: usize,
    ) -> Result<u64, UsbError> {
        if let Some(token) = self.pending_token(slot, generation, dci) {
            return Ok(token.serial);
        }
        let token = self.post(slot, generation, dci, None, true, len, &[])?;
        Ok(token.serial)
    }

    /// Poll an armed interrupt-IN transfer.
    pub fn poll_interrupt_in(
        &self,
        slot: u8,
        generation: u64,
        dci: u8,
        out: &mut [u8],
    ) -> Result<Option<usize>, UsbError> {
        let Some(token) = self.pending_token(slot, generation, dci) else {
            return Ok(None);
        };
        self.poll_token(&token, Some(out))
    }

    /// Arm one interrupt-OUT transfer.
    pub fn arm_interrupt_out(
        &self,
        slot: u8,
        generation: u64,
        dci: u8,
        data: &[u8],
    ) -> Result<(), UsbError> {
        if self.pending_token(slot, generation, dci).is_some() {
            return Err(UsbError::HardwareError(0xF0));
        }
        self.post(slot, generation, dci, None, false, data.len(), data)?;
        Ok(())
    }

    /// Poll an armed interrupt-OUT transfer.
    pub fn poll_interrupt_out(
        &self,
        slot: u8,
        generation: u64,
        dci: u8,
    ) -> Result<Option<usize>, UsbError> {
        let Some(token) = self.pending_token(slot, generation, dci) else {
            return Ok(None);
        };
        self.poll_token(&token, None)
    }

    /// Host-side halt recovery: reset toggle + queue head.
    pub async fn reset_endpoint(&self, slot: u8, generation: u64, dci: u8) -> Result<(), UsbError> {
        // Cancel anything posted first.
        let token = {
            let inner = self.inner.lock();
            let dev = inner
                .devices
                .get(&slot)
                .filter(|d| d.generation == generation)
                .ok_or(UsbError::StaleSlot)?;
            dev.endpoints
                .get(&dci)
                .and_then(|ep| ep.pending.as_ref())
                .map(|p| LegacyToken {
                    slot,
                    generation,
                    dci,
                    serial: p.serial,
                })
        };
        if let Some(token) = token {
            self.stop_token(&token).await?;
        }
        let mut inner = self.inner.lock();
        if inner
            .devices
            .get(&slot)
            .and_then(|d| d.endpoints.get(&dci))
            .is_some_and(Endpoint::busy)
        {
            return Err(UsbError::HardwareError(0xF0));
        }
        let (dev_snapshot, ep_snapshot) = {
            let dev = inner
                .devices
                .get(&slot)
                .filter(|d| d.generation == generation)
                .ok_or(UsbError::StaleSlot)?;
            let ep = dev.endpoints.get(&dci).ok_or(UsbError::NotConfigured)?;
            (
                Device {
                    generation: dev.generation,
                    root_port: dev.root_port,
                    parent: dev.parent,
                    speed: dev.speed,
                    ep0_mps: dev.ep0_mps,
                    endpoints: BTreeMap::new(),
                    hub: dev.hub,
                    tt: dev.tt,
                },
                Endpoint {
                    cfg: ep.cfg,
                    sched: ep.sched,
                    qh: ep.qh,
                    dummy: ep.dummy,
                    toggle: false,
                    halted: false,
                    pending: None,
                    stopping: false,
                },
            )
        };
        self.encode_qh(&inner, slot, &dev_snapshot, dci, &ep_snapshot);
        if let Some(ep) = inner
            .devices
            .get_mut(&slot)
            .and_then(|d| d.endpoints.get_mut(&dci))
        {
            ep.toggle = false;
            ep.halted = false;
        }
        self.rebuild_schedules(&mut inner);
        Ok(())
    }
}

// ── Root-hub ports ──────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PortOutcome {
    Speed(PortSpeed),
    /// Released to the companion controller (EHCI full/low).
    Companion,
    Gone,
}

impl LegacyController {
    /// The status register of root port `port`, UHCI's 16 bits widened.
    fn port_status(&self, port: u8) -> (u64, u32) {
        let index = usize::from(port - 1);
        match self.kind {
            Kind::Ehci => {
                let off = self.op(crate::ehci::op_regs::PORTSC_BASE + index * 4);
                (off, self.regs.read32(off))
            }
            Kind::Ohci => {
                let off = (crate::ohci::regs::HC_RH_PORT_STATUS_BASE + index * 4) as u64;
                (off, self.regs.read32(off))
            }
            Kind::Uhci => {
                let off = (crate::uhci::regs::PORTSC1 + index * 2) as u64;
                (off, u32::from(self.regs.read16(off)))
            }
        }
    }

    fn port_connected(&self, port: u8) -> bool {
        let bit = match self.kind {
            Kind::Ehci => crate::ehci::PortSc::CURRENT_CONNECT_STATUS,
            Kind::Ohci => crate::ohci::HcRhPortStatus::CURRENT_CONNECT_STATUS,
            Kind::Uhci => u32::from(crate::uhci::PortSc::CURRENT_CONNECT_STATUS),
        };
        self.port_status(port).1 & bit != 0
    }

    /// Whether root port `port` is enabled. A reset enables it, and it is
    /// disabled when its device goes.
    fn port_enabled(&self, port: u8) -> bool {
        let bit = match self.kind {
            Kind::Ehci => crate::ehci::PortSc::PORT_ENABLED,
            Kind::Ohci => crate::ohci::HcRhPortStatus::PORT_ENABLE_STATUS,
            Kind::Uhci => u32::from(crate::uhci::PortSc::PORT_ENABLE),
        };
        self.port_status(port).1 & bit != 0
    }

    /// `usb_port_is_power_on` for root port `port`, `None` if there is no
    /// such port. UHCI ports are always powered.
    pub(crate) fn port_powered(&self, port: u8) -> Option<bool> {
        if !(1..=self.n_ports).contains(&port) {
            return None;
        }
        Some(match self.kind {
            Kind::Ehci => self.port_status(port).1 & crate::ehci::PortSc::PORT_POWER != 0,
            Kind::Ohci => {
                self.port_status(port).1 & crate::ohci::HcRhPortStatus::PORT_POWER_STATUS != 0
            }
            Kind::Uhci => true,
        })
    }

    /// Switch the power of root port `port` (`ehci_port_power`,
    /// `ohci_hub_control`). An EHCI without port power control and UHCI have
    /// no switch.
    pub(crate) fn set_port_power(&self, port: u8, on: bool) {
        use crate::ehci::PortSc;
        if self.port_powered(port).is_none() {
            return;
        }
        let (off, status) = self.port_status(port);
        match self.kind {
            Kind::Ehci if crate::ehci::HcsParams(self.regs.read32(0x04)).ppc() => {
                let keep = status & !PortSc::RWC_MASK & !PortSc::PORT_POWER;
                let power = if on { PortSc::PORT_POWER } else { 0 };
                self.regs.write32(off, keep | power);
            }
            // SetPortPower and ClearPortPower.
            Kind::Ohci => self.regs.write32(off, if on { 1 << 8 } else { 1 << 9 }),
            Kind::Ehci | Kind::Uhci => {}
        }
    }

    async fn port_reset(&self, port: u8) -> PortOutcome {
        match self.kind {
            Kind::Ehci => self.ehci_port_reset(port).await,
            Kind::Ohci => self.ohci_port_reset(port).await,
            Kind::Uhci => self.uhci_port_reset(port).await,
        }
    }

    async fn ehci_port_reset(&self, port: u8) -> PortOutcome {
        use crate::ehci::{op_regs, PortSc};
        let off = self.op(op_regs::PORTSC_BASE + usize::from(port - 1) * 4);
        let v = self.regs.read32(off);
        if v & PortSc::CURRENT_CONNECT_STATUS == 0 {
            return PortOutcome::Gone;
        }
        // Low-speed devices show K-state line status before
        // reset; hand the port to the companion immediately
        // (EHCI §4.2) instead of resetting it here.
        if PortSc(v).is_low_speed_at_reset() && self.has_companion() {
            self.ehci_release_port(port);
            return PortOutcome::Companion;
        }
        // Clear change bits, power on, assert reset 50 ms.
        let base = (v & !PortSc::RWC_MASK & !PortSc::PORT_OWNER) | PortSc::PORT_POWER;
        self.regs.write32(off, base | PortSc::RWC_MASK);
        self.regs.write32(off, base | PortSc::PORT_RESET);
        narf_time::sleep_ms(50).await;
        self.regs.write32(off, base & !PortSc::PORT_RESET);
        // Port enable settles within a few ms for HS chirp.
        for _ in 0..20 {
            narf_time::sleep_ms(2).await;
            let v = self.regs.read32(off);
            if v & PortSc::CURRENT_CONNECT_STATUS == 0 {
                return PortOutcome::Gone;
            }
            if v & PortSc::PORT_ENABLED != 0 {
                self.regs
                    .write32(off, (v & !PortSc::RWC_MASK) | PortSc::RWC_MASK);
                return PortOutcome::Speed(PortSpeed::High);
            }
        }
        // Not high-speed: full/low-speed device. EHCI has no
        // TT of its own — release to the companion.
        if self.has_companion() {
            self.ehci_release_port(port);
            PortOutcome::Companion
        } else {
            log_line(format_args!(
                "  ehci{}: port {} full/low-speed device with no companion controller; cannot drive",
                self.id, port
            ));
            PortOutcome::Gone
        }
    }

    fn has_companion(&self) -> bool {
        self.n_companions > 0 || CONTROLLERS.lock().iter().any(|c| c.kind != Kind::Ehci)
    }

    fn ehci_release_port(&self, port: u8) {
        use crate::ehci::{op_regs, PortSc};
        let off = self.op(op_regs::PORTSC_BASE + usize::from(port - 1) * 4);
        let v = self.regs.read32(off);
        self.regs.write32(
            off,
            (v & !PortSc::RWC_MASK) | PortSc::PORT_OWNER | PortSc::PORT_POWER,
        );
    }

    /// Whether a companion has the EHCI port `port`. The hardware gives it
    /// back when its device goes (EHCI §4.2.2), or with a reset.
    fn companion_owns(&self, port: u8) -> bool {
        self.port_status(port).1 & crate::ehci::PortSc::PORT_OWNER != 0
    }

    async fn ohci_port_reset(&self, port: u8) -> PortOutcome {
        use crate::ohci::{regs, HcRhPortStatus};
        let off = (regs::HC_RH_PORT_STATUS_BASE + usize::from(port - 1) * 4) as u64;
        let v = self.regs.read32(off);
        if v & HcRhPortStatus::CURRENT_CONNECT_STATUS == 0 {
            return PortOutcome::Gone;
        }
        // Clear change bits (write 1s in the change field),
        // power on, set port reset. The HC clears reset after
        // ~10 ms and sets the reset-change bit.
        self.regs.write32(off, 0x1F_0000 | (1 << 8));
        self.regs.write32(off, 1 << 4);
        for _ in 0..50 {
            narf_time::sleep_ms(2).await;
            let v = self.regs.read32(off);
            if v & HcRhPortStatus::CURRENT_CONNECT_STATUS == 0 {
                return PortOutcome::Gone;
            }
            if v & HcRhPortStatus::PORT_RESET_STATUS == 0
                && v & HcRhPortStatus::PORT_RESET_STATUS_CHANGE != 0
            {
                self.regs.write32(off, 0x1F_0000);
                let speed = if v & HcRhPortStatus::LOW_SPEED_DEVICE != 0 {
                    PortSpeed::Low
                } else {
                    PortSpeed::Full
                };
                return PortOutcome::Speed(speed);
            }
        }
        PortOutcome::Gone
    }

    async fn uhci_port_reset(&self, port: u8) -> PortOutcome {
        use crate::uhci::{regs, PortSc};
        let off = if port == 1 {
            regs::PORTSC1
        } else {
            regs::PORTSC2
        } as u64;
        let v = self.regs.read16(off);
        if v & PortSc::CURRENT_CONNECT_STATUS == 0 {
            return PortOutcome::Gone;
        }
        // Assert reset 50 ms, release, enable, clear changes.
        self.regs.write16(off, PortSc::PORT_RESET);
        narf_time::sleep_ms(50).await;
        self.regs.write16(off, 0);
        narf_time::sleep_ms(10).await;
        self.regs.write16(
            off,
            PortSc::PORT_ENABLE | PortSc::CONNECT_STATUS_CHANGE | PortSc::PORT_ENABLE_CHANGE,
        );
        for _ in 0..20 {
            narf_time::sleep_ms(2).await;
            let v = self.regs.read16(off);
            if v & PortSc::CURRENT_CONNECT_STATUS == 0 {
                return PortOutcome::Gone;
            }
            if v & PortSc::PORT_ENABLE != 0 {
                let speed = if v & PortSc::LOW_SPEED_DEVICE != 0 {
                    PortSpeed::Low
                } else {
                    PortSpeed::Full
                };
                return PortOutcome::Speed(speed);
            }
            // Re-assert enable; some devices need a second try
            // after reset recovery.
            self.regs.write16(off, PortSc::PORT_ENABLE);
        }
        PortOutcome::Gone
    }

    fn rename_device(&self, from: u8, to: u8) -> bool {
        let mut inner = self.inner.lock();
        if inner.devices.contains_key(&to) {
            return false;
        }
        let Some(dev) = inner.devices.remove(&from) else {
            return false;
        };
        // Re-encode queue heads with the new address (only EP0
        // exists at rename time, but do every endpoint).
        let snapshots: Vec<(u8, Endpoint)> = dev
            .endpoints
            .iter()
            .map(|(dci, ep)| {
                (
                    *dci,
                    Endpoint {
                        cfg: ep.cfg,
                        sched: ep.sched,
                        qh: ep.qh,
                        dummy: ep.dummy,
                        toggle: ep.toggle,
                        halted: ep.halted,
                        pending: None,
                        stopping: false,
                    },
                )
            })
            .collect();
        let dev_snapshot = Device {
            generation: dev.generation,
            root_port: dev.root_port,
            parent: dev.parent,
            speed: dev.speed,
            ep0_mps: dev.ep0_mps,
            endpoints: BTreeMap::new(),
            hub: dev.hub,
            tt: dev.tt,
        };
        for (dci, ep) in &snapshots {
            self.encode_qh(&inner, to, &dev_snapshot, *dci, ep);
        }
        inner.devices.insert(to, dev);
        self.rebuild_schedules(&mut inner);
        true
    }

    /// The descriptor of the hub in `slot`, `None` if none is bound there.
    pub(crate) fn hub_descriptor(&self, slot: u8) -> Option<HubDescriptor> {
        self.inner.lock().devices.get(&slot)?.hub
    }

    fn set_hub(&self, slot: u8, hub: Option<HubDescriptor>) {
        if let Some(dev) = self.inner.lock().devices.get_mut(&slot) {
            dev.hub = hub;
        }
    }

    /// Cancel what is posted on the endpoints of `slot` and drop them, for a
    /// device that loses its configuration.
    async fn drop_configuration(&self, slot: u8, generation: u64) {
        let dcis: Vec<u8> = {
            let inner = self.inner.lock();
            inner
                .devices
                .get(&slot)
                .filter(|d| d.generation == generation)
                .map(|d| d.endpoints.keys().copied().filter(|dci| *dci > 1).collect())
                .unwrap_or_default()
        };
        for dci in &dcis {
            if let Some(token) = self.pending_token(slot, generation, *dci) {
                let _ = self.stop_token(&token).await;
            }
        }
        let _ = self.drop_endpoints(slot, generation, &dcis).await;
    }

    /// The route of the device in `slot`.
    fn route(&self, slot: u8) -> Route {
        route_in(&self.inner.lock().devices, slot)
    }

    /// The hub and port whose transaction translator the device in `slot` needs.
    fn translator(&self, slot: u8) -> Option<(u8, u8)> {
        self.inner.lock().devices.get(&slot)?.tt
    }

    /// `udev->level` of the device in `slot`.
    fn topo_level(&self, slot: u8) -> u32 {
        level_in(&self.inner.lock().devices, slot)
    }

    fn free_address(&self) -> Option<u8> {
        let inner = self.inner.lock();
        (1..=127u8).find(|addr| !inner.devices.contains_key(addr))
    }
}

// ── Enumeration + supervisor ────────────────────────────────────

/// The level of `slot` among `devices`: 1 on a root port, one more for
/// each hub above it.
fn level_in(devices: &BTreeMap<u8, Device>, slot: u8) -> u32 {
    let mut level = 1;
    let mut at = slot;
    while let Some((hub, _)) = devices.get(&at).and_then(|d| d.parent) {
        level += 1;
        // There are 127 addresses, so a longer path does not exist.
        if level > 127 {
            break;
        }
        at = hub;
    }
    level
}

/// The hub ports on the way from the root port to `slot` among `devices`.
fn route_in(devices: &BTreeMap<u8, Device>, slot: u8) -> Route {
    let mut ports = Vec::new();
    let mut at = slot;
    while let Some((hub, port)) = devices.get(&at).and_then(|d| d.parent) {
        ports.push(port);
        // There are 127 addresses, so a longer path does not exist.
        if ports.len() > 127 {
            break;
        }
        at = hub;
    }
    let mut route = 0;
    // MAX_TOPO_LEVEL leaves at most five.
    for (tier, port) in (0u32..5).zip(ports.iter().rev()) {
        route = Topology::for_downstream(route, tier, *port).route_string;
    }
    route
}

struct Bound {
    usb: crate::device::USBDevice,
    root_port: u8,
    #[allow(dead_code)]
    parent: Option<(u8, u8)>,
    hub_ports: Option<u8>,
    /// Downstream slots by hub port.
    children: BTreeMap<u8, u8>,
    /// Hub ports released/failed, with retry tick (ms).
    hub_retry: BTreeMap<u8, u64>,
    descriptor: [u8; 18],
    configs: Vec<Vec<u8>>,
    route: Route,
    /// The device's registry record, which backs sysfs and usbfs.
    rec: Option<Arc<UsbDev>>,
}

impl Bound {
    /// Whether a driver may bind interface `iface`.
    fn may_bind(&self, iface: u8) -> bool {
        self.rec
            .as_deref()
            .is_none_or(|rec| usb_authorization::interface_authorized(rec, iface))
    }

    /// Record the interfaces of `cfg` that the driver of `outcome` holds.
    fn claim(&self, cfg: &[u8], outcome: &AttachOutcome) {
        if let Some(rec) = &self.rec {
            for (iface, driver) in crate::attach::claims_for(outcome, cfg, false) {
                let _ = rec.claim(iface, Owner::Driver(driver));
            }
        }
    }

    /// Whether a kernel driver holds the device.
    fn driven(&self) -> bool {
        self.hub_ports.is_some()
            || self.rec.as_ref().is_some_and(|rec| {
                rec.claims()
                    .iter()
                    .any(|(_, owner)| matches!(owner, Owner::Driver(_)))
            })
    }
}

fn now_ms() -> u64 {
    narf_time::monotonic_ns() / 1_000_000
}

/// Parse alt-0 endpoints out of a configuration descriptor.
fn config_endpoints(cfg: &[u8]) -> Vec<EndpointConfig> {
    let mut out = Vec::new();
    let mut alt0 = false;
    let mut i = 0usize;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let d = &cfg[i..i + len];
        match d[1] {
            4 if len >= 9 => alt0 = d[3] == 0,
            5 if len >= 7 && alt0 => {
                let addr = d[2];
                let kind = match (d[3] & 3, addr & 0x80 != 0) {
                    (2, true) => EndpointKind::BulkIn,
                    (2, false) => EndpointKind::BulkOut,
                    (3, true) => EndpointKind::InterruptIn,
                    (3, false) => EndpointKind::InterruptOut,
                    (1, true) => EndpointKind::IsochIn,
                    (1, false) => EndpointKind::IsochOut,
                    _ => {
                        i += len;
                        continue;
                    }
                };
                out.push(EndpointConfig {
                    ep_addr: addr,
                    max_packet: u16::from_le_bytes([d[4], d[5]]) & 0x7FF,
                    kind,
                    interval: d[6],
                    companion: None,
                });
            }
            _ => {}
        }
        i += len;
    }
    out
}

/// Enumerate one reset device. The caller has reset the port
/// once and learned `speed`; this performs the descriptor-8
/// read at address 0, a second reset through `reset_again`
/// (root or hub port), SET_ADDRESS and the full descriptors.
/// Returns the addressed slot and its device and configuration
/// descriptors, or `None` after cleaning up. [`configure`] goes
/// on once the device is authorized.
#[allow(clippy::too_many_arguments)]
async fn enumerate(
    controller: &Arc<LegacyController>,
    root_port: u8,
    parent: Option<(u8, u8)>,
    speed: PortSpeed,
    tt: Option<(u8, u8)>,
    bound: &BTreeMap<u8, Bound>,
    reset_again: ResetAgain<'_>,
) -> Option<(u8, [u8; 18], Vec<Vec<u8>>)> {
    let hub = parent.and_then(|(slot, _)| bound.get(&slot)?.rec.as_deref());
    let hub_quirks = hub.map_or(0, crate::usb_quirks::of_dev);
    let at = At {
        root_port,
        parent,
        speed,
        tt,
    };
    let addr = controller.free_address()?;
    if !give_address(controller, at, hub_quirks, addr, reset_again).await {
        return None;
    }
    if !controller.rename_device(0, addr) {
        controller.remove_device(0).await;
        return None;
    }
    let dev = crate::device::USBDevice::new_legacy(controller.clone(), addr, root_port, speed);
    let mut descriptor = [0u8; 18];
    if dev
        .control_in(0x80, 6, 0x0100, 0, &mut descriptor)
        .await
        .unwrap_or(0)
        < 18
    {
        controller.remove_device(addr).await;
        return None;
    }
    // usb_get_configuration: every configuration, at most
    // USB_MAXCONFIG. The first one is needed.
    let mut configs = Vec::new();
    for index in 0..descriptor[17].clamp(1, 8) {
        match read_config(&dev, index).await {
            Some(cfg) => configs.push(cfg),
            None => break,
        }
    }
    if configs.is_empty() {
        controller.remove_device(addr).await;
        return None;
    }
    Some((addr, descriptor, configs))
}

/// Where a device is, and how it is reached.
#[derive(Copy, Clone)]
struct At {
    root_port: u8,
    parent: Option<(u8, u8)>,
    speed: PortSpeed,
    tt: Option<(u8, u8)>,
}

/// `hub_port_init` up to SET_ADDRESS, for the device `at` a port that was just
/// reset. Whether the device took the address `addr`. It is device 0 in the
/// table then.
async fn give_address(
    controller: &Arc<LegacyController>,
    at: At,
    hub_quirks: u32,
    addr: u8,
    reset_again: ResetAgain<'_>,
) -> bool {
    let entry = controller.alloc_device(0, at.root_port, at.parent, at.speed, at.tt);
    if entry.is_none() {
        return false;
    }
    let taken = address_device(controller, at, hub_quirks, addr, reset_again).await;
    if !taken {
        controller.remove_device(0).await;
    }
    taken
}

async fn address_device(
    controller: &Arc<LegacyController>,
    at: At,
    hub_quirks: u32,
    addr: u8,
    reset_again: ResetAgain<'_>,
) -> bool {
    let dev0 = crate::device::USBDevice::new_legacy(controller.clone(), 0, at.root_port, at.speed);
    let mut head = [0u8; 8];
    let read = dev0
        .control_in(0x80, 6, 0x0100, 0, &mut head)
        .await
        .unwrap_or(0);
    if read < 8 {
        return false;
    }
    let mps = head[7];
    // Second reset (USB 2.0 §9.2.6 / Linux hub_port_init):
    // some devices only accept SET_ADDRESS after it.
    let speed = match reset_again {
        ResetAgain::Root(port) => match controller.port_reset(port).await {
            PortOutcome::Speed(speed) => Some(speed),
            PortOutcome::Companion | PortOutcome::Gone => None,
        },
        ResetAgain::Hub { hub, port } => hub_port_reset(hub, port).await,
    };
    if speed != Some(at.speed) {
        return false;
    }
    if mps != 0 {
        controller.set_ep0_mps(0, u16::from(mps));
    }
    let taken = set_address(controller, &dev0, addr, set_address_ms(hub_quirks)).await;
    narf_time::sleep_ms(10).await;
    taken
}

/// How long a device has to take its address behind a hub with `quirks`
/// (`hub_set_address`).
fn set_address_ms(quirks: u32) -> u64 {
    if quirks & crate::usb_quirks::flags::SHORT_SET_ADDRESS_REQ_TIMEOUT != 0 {
        500
    } else {
        5_000
    }
}

/// SET_ADDRESS to `dev0`, the device that is at address 0. Whether it took
/// `addr` within `ms`.
async fn set_address(
    controller: &LegacyController,
    dev0: &crate::device::USBDevice,
    addr: u8,
    ms: u64,
) -> bool {
    let setup = [0x00, crate::control::REQ_SET_ADDRESS, addr, 0, 0, 0, 0, 0];
    let sent = controller
        .submit_control(0, dev0.generation(), setup, false, 0, &[])
        .await;
    match sent {
        Ok(token) => controller.wait_token(&token, None, ms).await.is_ok(),
        Err(_) => false,
    }
}

/// Configuration descriptor `index` in full.
async fn read_config(dev: &crate::device::USBDevice, index: u8) -> Option<Vec<u8>> {
    let value = 0x0200 | u16::from(index);
    let mut head = [0u8; 9];
    if dev.control_in(0x80, 6, value, 0, &mut head).await.ok()? < 9 {
        return None;
    }
    let total = u16::from_le_bytes([head[2], head[3]]) as usize;
    if !(9..=4096).contains(&total) {
        return None;
    }
    let mut cfg = alloc::vec![0u8; total];
    let n = dev.control_in(0x80, 6, value, 0, &mut cfg).await.ok()?;
    if n < 9 {
        return None;
    }
    cfg.truncate(n);
    Some(cfg)
}

enum ResetAgain<'a> {
    Root(u8),
    Hub { hub: &'a Bound, port: u8 },
}

/// Hub port status word (USB 2.0 §11.24.2.7).
async fn hub_port_status(hub: &Bound, port: u8) -> Option<u32> {
    let mut buf = [0u8; 4];
    let n = hub
        .usb
        .control_in(0xA3, 0, 0, u16::from(port), &mut buf)
        .await
        .ok()?;
    if n < 4 {
        return None;
    }
    Some(u32::from_le_bytes(buf))
}

async fn hub_port_reset(hub: &Bound, port: u8) -> Option<PortSpeed> {
    // SET_FEATURE(PORT_RESET=4), wait, clear change bits.
    hub.usb
        .control_out(0x23, 3, 4, u16::from(port), &[])
        .await
        .ok()?;
    narf_time::sleep_ms(50).await;
    for _ in 0..25 {
        let status = hub_port_status(hub, port).await?;
        if status & 1 == 0 {
            return None;
        }
        if status & (1 << 4) == 0 {
            // Clear C_PORT_RESET (17) + C_PORT_CONNECTION (16)
            // + C_PORT_ENABLE (18).
            for feature in [16u16, 17, 18] {
                let _ = hub
                    .usb
                    .control_out(0x23, 1, feature, u16::from(port), &[])
                    .await;
            }
            let speed = if status & (1 << 10) != 0 {
                PortSpeed::High
            } else if status & (1 << 9) != 0 {
                PortSpeed::Low
            } else {
                PortSpeed::Full
            };
            return Some(speed);
        }
        narf_time::sleep_ms(10).await;
    }
    None
}

/// Take in an enumerated device (`usb_new_device`): register it, which
/// shows it in sysfs and usbfs, and configure it if it is authorized.
async fn new_device(
    controller: &Arc<LegacyController>,
    slot: u8,
    root_port: u8,
    parent: Option<(u8, u8)>,
    speed: PortSpeed,
    descriptor: [u8; 18],
    configs: Vec<Vec<u8>>,
) -> Bound {
    let vid = u16::from_le_bytes([descriptor[8], descriptor[9]]);
    let pid = u16::from_le_bytes([descriptor[10], descriptor[11]]);
    let mut usb = crate::device::USBDevice::new_legacy(controller.clone(), slot, root_port, speed);
    usb.set_ids(vid, pid);
    log_line(format_args!(
        "  {}{}: slot {} {:04x}:{:04x} class {:02x} speed {:?} root_port {}",
        controller.kind.name(),
        controller.id,
        slot,
        vid,
        pid,
        descriptor[4],
        speed,
        root_port
    ));
    // usb_dev_authorized, decided before the device becomes visible.
    let route = controller.route(slot);
    let admitted = crate::usbdev::legacy_busnum(controller.id).is_none_or(|bus| {
        usb_authorization::admit(bus, (controller.id, root_port, route), &descriptor)
    });
    let rec = crate::usbdev::register_legacy(
        &usb,
        controller.bus_addr,
        descriptor,
        configs.clone(),
        crate::usbdev::Placement {
            root_port,
            route,
            speed,
            parent_slot: parent.map(|(hub, _)| hub),
            lanes: (1, 1),
        },
    )
    .await;
    let authorized = rec.as_deref().map_or(admitted, usb_authorization::confirm);
    let mut bound = Bound {
        usb,
        root_port,
        parent,
        hub_ports: None,
        children: BTreeMap::new(),
        hub_retry: BTreeMap::new(),
        descriptor,
        configs,
        route,
        rec,
    };
    if authorized {
        configure(controller, &mut bound).await;
    }
    bound
}

/// Choose and set a configuration, show its interfaces and bind drivers
/// (`usb_generic_driver_probe`). A device that refuses stays unconfigured.
async fn configure(controller: &Arc<LegacyController>, bound: &mut Bound) {
    let value = match &bound.rec {
        Some(rec) => crate::attach::choose_configuration(rec),
        None => bound.configs.first().and_then(|c| c.get(5).copied()),
    };
    let Some(value) = value else {
        return;
    };
    if bound
        .usb
        .control_out(0x00, 9, u16::from(value), 0, &[])
        .await
        .is_err()
    {
        return;
    }
    let configs = match &bound.rec {
        Some(rec) => rec.parsed_configs(),
        None => bound.configs.as_slice(),
    };
    let Some(cfg) = configs.iter().find(|c| c.get(5) == Some(&value)) else {
        return;
    };
    let cfg = cfg.clone();
    let eps = config_endpoints(&cfg);
    if !eps.is_empty() {
        let _ = bound.usb.configure_endpoints(&eps).await;
    }
    if let Some(rec) = &bound.rec {
        rec.set_config_value(value);
        crate::usb_sysfs::publish_interfaces(rec);
    }
    bind_drivers(controller, bound, &cfg).await;
}

/// Fetch the hub descriptor: the nine bytes that every hub has, or all of
/// a hub with more than 15 ports.
async fn hub_descriptor(usb: &crate::device::USBDevice) -> Option<HubDescriptor> {
    let mut buf = [0u8; 12];
    let mut n = usb
        .control_in(0xA0, 6, 0x2900, 0, &mut buf[..9])
        .await
        .ok()?;
    if n == 9 && (16..=31).contains(&buf[2]) {
        let len = 8 + usize::from(buf[2] / 8);
        n = usb
            .control_in(0xA0, 6, 0x2900, 0, &mut buf[..len])
            .await
            .ok()?;
    }
    HubDescriptor::decode(buf.get(..n)?)
}

/// `hub_power_on`, with the time until the power is good.
async fn power_hub_ports(usb: &crate::device::USBDevice, hub: &HubDescriptor) {
    for port in 1..=hub.num_ports {
        // SET_FEATURE(PORT_POWER=8).
        let _ = usb.control_out(0x23, 3, 8, u16::from(port), &[]).await;
    }
    // hub_power_on_good_delay.
    narf_time::sleep_ms((u64::from(hub.poweron_time_2ms) * 2).max(100)).await;
}

/// Bind the drivers of a configured device: hub walk, or the class-driver
/// registry and, for the HID interfaces, usbhid. An interface that is not
/// authorized binds nothing (`usb_probe_interface`).
async fn bind_drivers(controller: &Arc<LegacyController>, bound: &mut Bound, cfg: &[u8]) {
    let slot = bound.usb.slot_id();
    if bound.descriptor[4] == 0x09 {
        let iface = crate::hub::find_hub_interface(cfg).unwrap_or(0);
        if !bound.may_bind(iface) {
            return;
        }
        if controller.topo_level(slot) >= crate::attach::MAX_TOPO_LEVEL {
            // `hub_probe` failed with -E2BIG: the device stays configured
            // without a driver.
            log_line(format_args!(
                "  {}{}: slot {} Unsupported bus topology: hub nested too deep",
                controller.kind.name(),
                controller.id,
                slot
            ));
            return;
        }
        // Hub: fetch hub descriptor, power downstream ports.
        let Some(desc) = hub_descriptor(&bound.usb).await else {
            return;
        };
        bound.hub_ports = Some(desc.num_ports);
        controller.set_hub(slot, Some(desc));
        if let Some(rec) = &bound.rec {
            let _ = rec.claim(iface, Owner::Driver("hub"));
            crate::usb_port::publish_hub_ports(rec, &desc);
        }
        power_hub_ports(&bound.usb, &desc).await;
        return;
    }
    // Class-driver registry (rtl8xxxu, module drivers, ...). A driver there
    // takes every interface that is not HID, so all of them have to be
    // authorized. It does not see HID interfaces that are not.
    let interfaces = crate::usbdev::interfaces_of(cfg);
    let may_bind = |number: u8| bound.may_bind(number);
    let whole = interfaces
        .iter()
        .all(|i| i.class == 0x03 || may_bind(i.number));
    if whole && interfaces.iter().any(|i| may_bind(i.number)) {
        let dev = Arc::new(bound.usb.clone());
        let view = crate::usb_intf::strip_interfaces(cfg, may_bind);
        if crate::class_registry::dispatch_probe(dev, &view, bound.parent) {
            bound.claim(cfg, &AttachOutcome::UsbClassDriver);
        }
    }
    if let Some(rec) = &bound.rec {
        Box::pin(crate::hid::raw::bind_unclaimed(rec)).await;
    }
}

/// Take every kernel driver off the device in `slot`; a hub's devices are
/// disconnected (`hub_disconnect`).
async fn unbind_drivers(
    controller: &Arc<LegacyController>,
    bound: &mut BTreeMap<u8, Bound>,
    slot: u8,
) {
    unbind_class_drivers(controller, bound, slot).await;
    crate::hid::raw::detach(controller.id, slot).await;
    if let Some(rec) = bound.get(&slot).and_then(|b| b.rec.as_ref()) {
        let _ = rec.release_drivers(|_, _| false);
    }
}

/// [`unbind_drivers`] but for usbhid, which binds per interface.
async fn unbind_class_drivers(
    controller: &Arc<LegacyController>,
    bound: &mut BTreeMap<u8, Bound>,
    slot: u8,
) {
    // Children first (hub subtree).
    let children: Vec<u8> = bound
        .get_mut(&slot)
        .map(|b| core::mem::take(&mut b.children).into_values().collect())
        .unwrap_or_default();
    for child in children {
        Box::pin(detach_bound(controller, bound, child)).await;
    }
    let Some(b) = bound.get_mut(&slot) else {
        return;
    };
    b.hub_retry.clear();
    if b.hub_ports.take().is_some() {
        controller.set_hub(slot, None);
        if let Some(rec) = &b.rec {
            crate::usb_port::remove_hub_ports(rec);
        }
    }
    // The other devices keep reporting while a bind of this one runs into its
    // deadlines.
    crate::enumeration_wait::run(
        crate::class_registry::wait_for_probes(controller.id, Some(slot)),
        || crate::hid::raw::pump_legacy_reports(controller.id),
    )
    .await;
    crate::class_registry::dispatch_unbind(controller.id, slot);
    if let Some(rec) = bound.get(&slot).and_then(|b| b.rec.as_ref()) {
        let _ = rec.release_drivers(|iface, _| {
            crate::hid::raw::binds_interface(controller.id, slot, iface)
        });
    }
}

/// `usb_deauthorize_device`: the device loses its drivers, its usbfs users
/// and its configuration. It stays addressed and registered.
async fn unconfigure(
    controller: &Arc<LegacyController>,
    bound: &mut BTreeMap<u8, Bound>,
    slot: u8,
) {
    let Some(rec) = bound.get(&slot).and_then(|b| b.rec.clone()) else {
        return;
    };
    for (iface, owner) in rec.claims() {
        if matches!(owner, Owner::File(_)) {
            crate::usbfs::disconnect_interface(&rec, iface).await;
        }
    }
    unbind_drivers(controller, bound, slot).await;
    controller.drop_configuration(slot, rec.generation).await;
    if let Some(b) = bound.get(&slot) {
        let _ = b.usb.control_out(0x00, 9, 0, 0, &[]).await;
    }
    rec.set_config_value(0);
}

/// Carry out the `authorized` and `drivers_probe` writes that wait for
/// `controller` ([`usb_authorization::run_pending`] on xHCI).
async fn run_authorization(controller: &Arc<LegacyController>, bound: &mut BTreeMap<u8, Bound>) {
    let id = controller.id;
    for (busnum, on) in usb_authorization::root_hub_work(id) {
        crate::usb_intf::configure_root_hub(busnum, on);
        usb_authorization::with_bus(busnum, |b| b.applied = on);
    }
    for (loc, on) in usb_authorization::device_work(id) {
        let slot = bound
            .iter()
            .find(|(_, b)| (b.root_port, b.route) == (loc.1, loc.2))
            .map(|(slot, _)| *slot);
        if let Some(slot) = slot {
            if on {
                if let Some(b) = bound.get_mut(&slot) {
                    configure(controller, b).await;
                }
            } else {
                usb_authorization::forget_below(id, loc.1, loc.2);
                unconfigure(controller, bound, slot).await;
            }
        }
        usb_authorization::mark_applied(loc, on);
    }
    for job in usb_authorization::take_jobs(id) {
        let (Job::Unbind(key, iface) | Job::Probe(key, iface)) = job;
        let unbind = matches!(job, Job::Unbind(..));
        if key.1 == 0 {
            // The root hub, keyed by its bus.
            if unbind {
                crate::usb_intf::unbind_root_hub(key.2 as u8);
            } else {
                let _ = crate::usb_intf::probe_root_hub(key.2 as u8);
            }
            continue;
        }
        let Some(rec) = bound
            .get(&key.1)
            .and_then(|b| b.rec.clone())
            .filter(|rec| rec.generation == key.2)
        else {
            continue;
        };
        if unbind {
            let owner = rec.owner(iface);
            if matches!(owner, Some(Owner::Driver(_)))
                && crate::hid::raw::unbind_interface(id, key.1, iface).await
            {
                continue;
            }
            match owner {
                Some(Owner::File(_)) => {
                    crate::usbfs::disconnect_interface(&rec, iface).await;
                    continue;
                }
                // A class driver holds every interface that is not HID. What
                // is still authorized is bound again below.
                Some(Owner::Driver(_)) => unbind_class_drivers(controller, bound, key.1).await,
                None => continue,
            }
        } else if rec.owner(iface).is_some() {
            continue;
        }
        let Some(cfg) = rec.active_config().map(<[u8]>::to_vec) else {
            continue;
        };
        if let Some(b) = bound
            .get_mut(&key.1)
            .filter(|b| !b.driven() && rec.claims().is_empty())
        {
            bind_drivers(controller, b, &cfg).await;
        } else if !unbind {
            // usbhid binds an interface on its own.
            let offset = crate::hid::raw::hid_interface_offsets(&cfg)
                .into_iter()
                .find(|&at| cfg.get(at + 2) == Some(&iface));
            if let Some(offset) = offset {
                let _ = crate::hid::raw::bind_interface(&rec, &cfg, offset).await;
            }
        }
    }
}

/// Send the translator clears that failed transfers asked for
/// (`hub_tt_work`).
// LINUX-GAP: the endpoint may be used again before its buffer is cleared.
async fn clear_translators(controller: &Arc<LegacyController>, bound: &BTreeMap<u8, Bound>) {
    let work = core::mem::take(&mut controller.inner.lock().tt_clears);
    for (hub, request) in work {
        let Some(hub) = bound.get(&hub) else {
            continue;
        };
        // A control endpoint has a buffer for each direction.
        let control = request.value & (3 << 11) == 0;
        let other = control.then_some(request.value ^ (1 << 15));
        for value in core::iter::once(request.value).chain(other) {
            let _ = hub
                .usb
                .control_out(request.kind, request.code, value, request.index, &[])
                .await;
        }
    }
}

/// Detach one bound device and its subtree.
async fn detach_bound(
    controller: &Arc<LegacyController>,
    bound: &mut BTreeMap<u8, Bound>,
    slot: u8,
) {
    unbind_drivers(controller, bound, slot).await;
    if let Some(b) = bound.remove(&slot) {
        let _ = crate::usbdev::remove(controller.id, slot);
        usb_authorization::port_disconnected(controller.id, b.root_port, b.route);
        controller.remove_device(slot).await;
        log_line(format_args!(
            "  {}{}: slot {} detached",
            controller.kind.name(),
            controller.id,
            slot
        ));
    }
}

/// Per-controller supervisor: root + hub port polling,
/// enumeration, HID pumping, disconnect detach.
pub async fn supervisor(controller: Arc<LegacyController>) {
    controller.register_waker(futures_waker().await);
    let mut bound: BTreeMap<u8, Bound> = BTreeMap::new();
    // Root port state: bound slot / companion-released /
    // failure retry time.
    let mut root_slot: BTreeMap<u8, u8> = BTreeMap::new();
    let mut root_companion: Vec<u8> = Vec::new();
    let mut root_retry: BTreeMap<u8, u64> = BTreeMap::new();
    loop {
        if controller.begin_round().await == sleep::Round::Persist {
            Box::pin(persist::run(&controller, &bound)).await;
            controller.end_persist();
            continue;
        }
        // A controller may show the end of a cycle only after it took the
        // doorbell back.
        controller.ack_advance();
        controller.reap();
        {
            // Runtime phase (#4011 S4): the raw-HID pump is
            // DRIVER_3; enumeration/bind/detach in this loop is
            // the FRAME bind-all phase of the supervisor task.
            let _scope = narf_scheduler::domain_scope::StackfulNestedScope::enter(
                narf_lib::id::DomainId::DRIVER_3,
            );
            crate::hid::raw::pump_legacy(controller.id).await;
        }
        // The ports of a deauthorized or hub-less root hub, and disabled
        // ones, count as empty.
        let bus = crate::usbdev::legacy_busnum(controller.id);
        // `usb_hc_died`: a controller that stopped or is gone has no devices.
        let bus_on = !controller.halted()
            && bus.is_none_or(|b| {
                usb_authorization::root_hub_authorized(b) && crate::usb_intf::root_hub_active(b)
            });
        let in_use: Vec<u8> = (1..=controller.n_ports)
            .filter(|&p| {
                bus_on
                    && controller.port_connected(p)
                    && !bus
                        .is_some_and(|b| crate::usb_port::root_port_disabled(controller.id, b, p))
            })
            .collect();
        // Root disconnects.
        let mut gone: Vec<(u8, u8)> = Vec::new();
        for (port, slot) in &root_slot {
            // A port that is disabled again has lost its device, whether or
            // not the next one is there already (`port_event`).
            if !in_use.contains(port) || !controller.port_enabled(*port) {
                gone.push((*port, *slot));
            }
        }
        for (port, slot) in gone {
            root_slot.remove(&port);
            detach_bound(&controller, &mut bound, slot).await;
        }
        usb_authorization::root_ports_seen(controller.id, &in_use);
        if let Some(busnum) = bus {
            let empty: Vec<u8> = (1..=controller.n_ports)
                .filter(|&p| !controller.port_connected(p))
                .collect();
            Box::pin(crate::usb_port::apply_legacy_root_power(
                &controller,
                busnum,
                &empty,
            ))
            .await;
        }
        Box::pin(clear_translators(&controller, &bound)).await;
        run_authorization(&controller, &mut bound).await;
        root_companion.retain(|&port| controller.companion_owns(port));
        // Root connects.
        for port in 1..=controller.n_ports {
            if root_slot.contains_key(&port) || root_companion.contains(&port) {
                continue;
            }
            if !in_use.contains(&port) {
                continue;
            }
            if root_retry.get(&port).copied().unwrap_or(0) > now_ms() {
                continue;
            }
            let port_id = bus.map(|busnum| HubId::Root {
                controller: controller.id,
                busnum,
            });
            if !port_id.is_none_or(|id| may_attempt(id, port)) {
                continue;
            }
            // Debounce.
            narf_time::sleep_ms(100).await;
            if !controller.port_connected(port) {
                continue;
            }
            match controller.port_reset(port).await {
                PortOutcome::Companion => root_companion.push(port),
                PortOutcome::Gone => {
                    root_retry.insert(port, now_ms() + 1000);
                }
                PortOutcome::Speed(speed) => {
                    let tt = None;
                    match enumerate(
                        &controller,
                        port,
                        None,
                        speed,
                        tt,
                        &bound,
                        ResetAgain::Root(port),
                    )
                    .await
                    {
                        Some((slot, descriptor, configs)) => {
                            let b = Box::pin(new_device(
                                &controller,
                                slot,
                                port,
                                None,
                                speed,
                                descriptor,
                                configs,
                            ))
                            .await;
                            bound.insert(slot, b);
                            root_slot.insert(port, slot);
                            if let Some(id) = port_id {
                                note_attempt(id, port, true);
                            }
                        }
                        None => {
                            usb_authorization::attach_failed((controller.id, port, 0));
                            if let Some(id) = port_id {
                                note_attempt(id, port, false);
                            }
                            root_retry.insert(port, now_ms() + 1000);
                        }
                    }
                }
            }
        }
        // Hub downstream ports.
        let hubs: Vec<u8> = bound
            .iter()
            .filter(|(_, b)| b.hub_ports.is_some())
            .map(|(slot, _)| *slot)
            .collect();
        for hub_slot in hubs {
            let Some(hub_ports) = bound.get(&hub_slot).and_then(|b| b.hub_ports) else {
                continue;
            };
            // Ports with a device, or whose status could not be read.
            let mut in_use: Vec<u8> = Vec::new();
            let mut empty: Vec<u8> = Vec::new();
            let mut walk = PortWalk::default();
            let hub_id = HubId::Hub {
                controller: controller.id,
                slot: hub_slot,
            };
            for port in 1..=hub_ports {
                let child = bound
                    .get(&hub_slot)
                    .and_then(|b| b.children.get(&port).copied());
                let status = match bound.get(&hub_slot) {
                    Some(hub) => hub_port_status(hub, port).await,
                    None => None,
                };
                let Some(status) = status else {
                    in_use.push(port);
                    continue;
                };
                let bit = 1u64 << (port & 63);
                walk.read |= bit;
                if status & (1 << 8) != 0 {
                    walk.powered |= bit;
                }
                if status & (1 << 19) != 0 {
                    walk.over_current |= bit;
                    if let Some(hub) = bound.get(&hub_slot) {
                        // Clear C_PORT_OVER_CURRENT.
                        let _ = hub.usb.control_out(0x23, 1, 19, u16::from(port), &[]).await;
                    }
                }
                if status & 1 == 0 {
                    empty.push(port);
                }
                let connected = status & 1 != 0
                    && !crate::usb_port::hub_port_disabled(controller.id, hub_slot, port);
                if connected {
                    in_use.push(port);
                }
                if let Some(child_slot) = child {
                    // As at a root port: a disabled port has another device.
                    if !connected || status & (1 << 1) == 0 {
                        if let Some(hub) = bound.get_mut(&hub_slot) {
                            hub.children.remove(&port);
                        }
                        detach_bound(&controller, &mut bound, child_slot).await;
                    }
                    continue;
                }
                if !connected {
                    continue;
                }
                if bound
                    .get(&hub_slot)
                    .and_then(|b| b.hub_retry.get(&port).copied())
                    .unwrap_or(0)
                    > now_ms()
                    || !may_attempt(hub_id, port)
                {
                    continue;
                }
                narf_time::sleep_ms(100).await;
                let speed = match bound.get(&hub_slot) {
                    Some(hub) => hub_port_reset(hub, port).await,
                    None => None,
                };
                let Some(speed) = speed else {
                    if let Some(hub) = bound.get_mut(&hub_slot) {
                        hub.hub_retry.insert(port, now_ms() + 1000);
                    }
                    continue;
                };
                let (root_port, hub_speed) = match bound.get(&hub_slot) {
                    Some(hub) => (hub.root_port, hub.usb.speed()),
                    None => continue,
                };
                let tt = if controller.kind == Kind::Ehci
                    && hub_speed == PortSpeed::High
                    && speed != PortSpeed::High
                {
                    Some((hub_slot, port))
                } else {
                    None
                };
                // ResetAgain::Hub borrows bound; enumerate
                // needs &bound too — split by taking the hub
                // reference from the same map.
                let result = {
                    let hub_ref = bound.get(&hub_slot).unwrap();
                    enumerate(
                        &controller,
                        root_port,
                        Some((hub_slot, port)),
                        speed,
                        tt,
                        &bound,
                        ResetAgain::Hub { hub: hub_ref, port },
                    )
                    .await
                };
                match result {
                    Some((slot, descriptor, configs)) => {
                        let b = Box::pin(new_device(
                            &controller,
                            slot,
                            root_port,
                            Some((hub_slot, port)),
                            speed,
                            descriptor,
                            configs,
                        ))
                        .await;
                        bound.insert(slot, b);
                        if let Some(hub) = bound.get_mut(&hub_slot) {
                            hub.children.insert(port, slot);
                        }
                        note_attempt(hub_id, port, true);
                    }
                    None => {
                        note_attempt(hub_id, port, false);
                        if let Some(hub) = bound.get_mut(&hub_slot) {
                            let child = Topology::for_downstream(
                                hub.route,
                                crate::attach::route_tier(hub.route),
                                port,
                            );
                            usb_authorization::attach_failed((
                                controller.id,
                                root_port,
                                child.route_string,
                            ));
                            hub.hub_retry.insert(port, now_ms() + 1000);
                        }
                    }
                }
            }
            if let Some(hub) = bound.get(&hub_slot) {
                usb_authorization::hub_ports_seen(
                    controller.id,
                    (
                        hub.root_port,
                        hub.route,
                        crate::attach::route_tier(hub.route),
                    ),
                    hub_ports,
                    &in_use,
                );
                crate::usb_port::note_hub_walk(controller.id, hub_slot, &walk);
                Box::pin(crate::usb_port::apply_legacy_hub_power(&hub.usb, &empty)).await;
            }
        }
        controller.end_round();
        narf_time::sleep_ms(10).await;
    }
}

/// Capture the current task waker for IRQ kicks.
async fn futures_waker() -> core::task::Waker {
    struct Capture;
    impl core::future::Future for Capture {
        type Output = core::task::Waker;
        fn poll(
            self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<Self::Output> {
            core::task::Poll::Ready(cx.waker().clone())
        }
    }
    Capture.await
}

#[cfg(any(test, feature = "kernel-test"))]
mod legacy_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn device_level_counts_the_hubs_above() -> TestResult {
        let mut devices = BTreeMap::new();
        // Addresses 1 to 7, each behind the one before.
        for addr in 1..=7u8 {
            devices.insert(
                addr,
                Device {
                    generation: u64::from(addr),
                    root_port: 1,
                    parent: (addr > 1).then(|| (addr - 1, 1)),
                    speed: PortSpeed::High,
                    ep0_mps: 64,
                    endpoints: BTreeMap::new(),
                    hub: None,
                    tt: None,
                },
            );
        }
        for addr in 1..=7u8 {
            if level_in(&devices, addr) != u32::from(addr) {
                return TestResult::Fail("wrong level");
            }
        }
        // A parent link that leads nowhere ends the walk.
        devices.remove(&1);
        if level_in(&devices, 3) != 3 {
            return TestResult::Fail("walk must end at a missing parent");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/legacy", device_level_counts_the_hubs_above);

    fn device_route_lists_the_hub_ports() -> TestResult {
        let mut devices = BTreeMap::new();
        for (addr, parent) in [(1u8, None), (2, Some((1, 3))), (3, Some((2, 20)))] {
            devices.insert(
                addr,
                Device {
                    generation: 1,
                    root_port: 1,
                    parent,
                    speed: PortSpeed::High,
                    ep0_mps: 64,
                    endpoints: BTreeMap::new(),
                    hub: None,
                    tt: None,
                },
            );
        }
        let ports = |a| [0, 1, 2].map(|tier| crate::xhci::route_port(route_in(&devices, a), tier));
        if [1, 2, 3].map(ports) != [[0, 0, 0], [3, 0, 0], [3, 20, 0]] {
            return TestResult::Fail("wrong route");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/legacy", device_route_lists_the_hub_ports);

    fn smoke_legacy_stages_and_config() -> TestResult {
        if Kind::Ehci.prog_if() != 0x20
            || Kind::Ohci.prog_if() != 0x10
            || Kind::Uhci.prog_if() != 0x00
            || LEGACY_ID_BASE < crate::xhci::MAX_CONTROLLERS as u8
        {
            return TestResult::Fail("legacy kind/id drift");
        }
        // Control IN: SETUP DATA0, data from DATA1, status DATA1.
        let stages = LegacyController::stages_for(
            Kind::Ehci,
            Some([0x80, 6, 0, 1, 0, 0, 18, 0]),
            true,
            18,
            false,
            8,
        );
        if stages.len() != 3
            || stages[0].pid != Pid::Setup
            || stages[0].toggle
            || stages[1].pid != Pid::In
            || !stages[1].toggle
            || stages[1].off != 8
            || stages[2].pid != Pid::Out
            || !stages[2].toggle
            || stages[2].len != 0
        {
            return TestResult::Fail("legacy control stages wrong");
        }
        // Bulk toggle flips per packet, and a UHCI descriptor is one packet.
        let stages = LegacyController::stages_for(Kind::Uhci, None, false, 150, false, 64);
        if [0, 1, 2].map(|i| stages.get(i).map(|s| (s.off, s.len, s.toggle)))
            != [
                Some((0, 64, false)),
                Some((64, 64, true)),
                Some((128, 22, false)),
            ]
            || stages.len() != 3
        {
            return TestResult::Fail("legacy bulk stages wrong");
        }
        // OHCI descriptors hold 4 KiB, 64 packets of 64.
        let stages = LegacyController::stages_for(Kind::Ohci, None, true, 8192, false, 64);
        if stages.len() != 2 || stages[1].toggle || stages[1].off != 4096 {
            return TestResult::Fail("legacy ohci chunking wrong");
        }
        // Zero-length bulk still posts one stage.
        let stages = LegacyController::stages_for(Kind::Ohci, None, false, 0, true, 64);
        if stages.len() != 1 || !stages[0].toggle || stages[0].len != 0 {
            return TestResult::Fail("legacy zlp stage wrong");
        }
        // Config endpoint parsing: alt-0 only.
        let cfg: [u8; 34] = [
            9, 2, 34, 0, 1, 1, 0, 0x80, 50, // config
            9, 4, 0, 0, 2, 3, 1, 1, 0, // interface alt 0
            7, 5, 0x81, 3, 8, 0, 10, // interrupt in
            9, 4, 0, 1, 1, 3, 1, 1,
            0, // interface alt 1
               // (truncated alt-1 endpoint omitted on purpose)
        ];
        let eps = config_endpoints(&cfg[..25]);
        if eps.len() != 1
            || eps[0].ep_addr != 0x81
            || eps[0].kind != EndpointKind::InterruptIn
            || eps[0].max_packet != 8
        {
            return TestResult::Fail("legacy config endpoints wrong");
        }
        if !config_endpoints(&[]).is_empty() || !config_endpoints(&[9, 2]).is_empty() {
            return TestResult::Fail("legacy config parse must bound-check");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/legacy", smoke_legacy_stages_and_config);

    /// EHCI operational registers of [`rig`]'s window.
    const RIG_OP: u64 = 0x20;

    /// A controller over ordinary memory in place of its registers. It
    /// "runs" when the test moves the frame counter.
    pub(super) fn rig(kind: Kind) -> Option<(LegacyController, DmaBuffer)> {
        let window = narf_io::alloc_coherent_masked(4096, DomainId::HOST, 0xFFFF_FFFF).ok()?;
        let mut arena = Arena::new(&narf_io::DmaDevice::coherent())?;
        let heads = [arena.alloc()?, arena.alloc()?, arena.alloc()?];
        let stop_qtd = arena.alloc()?;
        write_stop_qtd(&arena, stop_qtd);
        let regs = Regs::new(Window::Mmio(MmioRegion {
            phys: window.phys_addr(),
            virt: window.as_mut_ptr() as u64,
            len: 0x100,
            kind: narf_bus::BarKind::Mmio32 {
                prefetchable: false,
            },
        }));
        if kind == Kind::Ohci {
            let control = crate::ohci::HcControl(0).with_hcfs(crate::ohci::Hcfs::Operational);
            regs.write32(crate::ohci::regs::HC_CONTROL as u64, control.0);
        }
        let controller = LegacyController {
            dma: narf_io::DmaDevice::coherent(),
            id: LEGACY_ID_BASE,
            kind,
            bus_addr: BusAddr::Mmio(window.phys_addr()),
            regs,
            op_off: RIG_OP,
            n_ports: 1,
            n_companions: 0,
            inner: IrqSafeSpinLock::new(Inner {
                arena,
                devices: BTreeMap::new(),
                next_generation: 1,
                next_serial: 1,
                async_head: heads[0],
                stop_qtd,
                uhci_intr_qh: heads[1],
                uhci_async_qh: heads[2],
                iso_linked: Vec::new(),
                retired: Vec::new(),
                next_retired: 1,
                advance_rung: 0,
                advance_done: 0,
                advance_at: 0,
                tt_clears: Vec::new(),
            }),
            waker: IrqSafeSpinLock::new(None),
            irq_pending: AtomicBool::new(false),
            irq_count: AtomicU64::new(0),
            running: AtomicBool::new(true),
            function: None,
            sleep: sleep::Sleep::new(),
        };
        Some((controller, window))
    }

    pub(super) fn rig_frames(c: &LegacyController, frames: u32) {
        let inner = c.inner.lock();
        let next = c.frame_number(&inner) + frames;
        match c.kind {
            Kind::Ehci => c
                .regs
                .write32(c.op(crate::ehci::op_regs::FRINDEX), next << 3),
            Kind::Ohci => inner.arena.write32(
                inner.arena.base() + crate::ohci::hcca::FRAME_NUMBER_OFFSET as u32,
                next,
            ),
            Kind::Uhci => c.regs.write16(crate::uhci::regs::FRNUM as u64, next as u16),
        }
    }

    /// End the async-advance cycle that is running. `false` if none is.
    pub(super) fn rig_advance(c: &LegacyController) -> bool {
        let bit = crate::ehci::UsbCmd::INTERRUPT_ON_ASYNC_ADVANCE_DOORBELL;
        let command = c.regs.read32(c.op(crate::ehci::op_regs::USBCMD));
        c.regs
            .write32(c.op(crate::ehci::op_regs::USBCMD), command & !bit);
        // The end of the cycle, beside a bit that is not ours to clear.
        c.regs.write32(
            c.op(crate::ehci::op_regs::USBSTS),
            crate::ehci::UsbSts::INTERRUPT_ON_ASYNC_ADVANCE
                | crate::ehci::UsbSts::PORT_CHANGE_DETECT,
        );
        command & bit != 0
    }

    /// Transfer buffers that wait for the controller.
    fn rig_waiting(c: &LegacyController) -> usize {
        c.inner.lock().retired.iter().map(|r| r.bufs.len()).sum()
    }

    /// Let the controller pass everything that was unlinked, and check that
    /// the memory stays until each step is done.
    fn rig_pass(c: &LegacyController, bufs: usize) -> Result<(), &'static str> {
        c.reap();
        if rig_waiting(c) != bufs {
            return Err("released before a frame has passed");
        }
        rig_frames(c, QUIET_FRAMES);
        c.reap();
        if c.kind == Kind::Ehci {
            for last in [false, true] {
                if rig_waiting(c) != bufs {
                    return Err("released before the async advance");
                }
                // The watchdog may have ended the last one.
                if !rig_advance(c) && !last {
                    return Err("no async-advance cycle was started");
                }
                let running = {
                    let inner = c.inner.lock();
                    inner.advance_done < inner.advance_rung
                };
                c.reap();
                // Plain memory keeps what was written: the acknowledgement.
                if running
                    && c.regs.read32(c.op(crate::ehci::op_regs::USBSTS))
                        != crate::ehci::UsbSts::INTERRUPT_ON_ASYNC_ADVANCE
                {
                    return Err("the end of the cycle was not acknowledged");
                }
                if !last {
                    if rig_waiting(c) != bufs {
                        return Err("released before the overlay was seen at rest");
                    }
                    delay_ms(3);
                    c.reap();
                }
            }
        }
        if rig_waiting(c) != 0 || !c.inner.lock().retired.is_empty() {
            return Err("still held after the controller has passed");
        }
        Ok(())
    }

    /// A device at address 5 with an interrupt-IN endpoint at `0x81` and a
    /// transfer posted on it.
    fn rig_device(c: &LegacyController) -> Result<(u64, u8), &'static str> {
        let speed = if c.kind == Kind::Ehci {
            PortSpeed::High
        } else {
            PortSpeed::Full
        };
        let generation = c
            .alloc_device(5, 1, None, speed, None)
            .ok_or("device not allocated")?;
        let cfg = EndpointConfig {
            ep_addr: 0x81,
            max_packet: 8,
            kind: EndpointKind::InterruptIn,
            interval: 10,
            companion: None,
        };
        narf_scheduler::block_on_spin(c.configure_endpoints(5, generation, &[cfg]))
            .map_err(|_| "endpoint not configured")?;
        c.arm_interrupt_in(5, generation, cfg.dci(), 8)
            .map_err(|_| "transfer not posted")?;
        Ok((generation, cfg.dci()))
    }

    const KINDS: [Kind; 3] = [Kind::Ehci, Kind::Ohci, Kind::Uhci];

    fn removed_device_memory_waits_for_the_controller() -> TestResult {
        for kind in KINDS {
            let Some((c, _window)) = rig(kind) else {
                return TestResult::Skip("no DMA memory");
            };
            let free = c.inner.lock().arena.free.len();
            if let Err(e) = rig_device(&c) {
                return TestResult::Fail(e);
            }
            if c.unlink_device(5).is_none() || !c.inner.lock().devices.is_empty() {
                return TestResult::Fail("device not removed");
            }
            if let Err(e) = rig_pass(&c, 1) {
                return TestResult::Fail(e);
            }
            if c.inner.lock().arena.free.len() != free {
                return TestResult::Fail("descriptor slots lost");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/legacy",
        removed_device_memory_waits_for_the_controller
    );

    fn cancelled_transfer_memory_waits_for_the_controller() -> TestResult {
        for kind in KINDS {
            let Some((c, _window)) = rig(kind) else {
                return TestResult::Skip("no DMA memory");
            };
            let (generation, dci) = match rig_device(&c) {
                Ok(v) => v,
                Err(e) => return TestResult::Fail(e),
            };
            let Some(token) = c.pending_token(5, generation, dci) else {
                return TestResult::Fail("no transfer posted");
            };
            if c.unlink_transfer(&token, true).is_err() {
                return TestResult::Fail("transfer not cancelled");
            }
            if !c.qhs(&c.inner.lock(), Sched::Periodic).is_empty() {
                return TestResult::Fail("queue head still linked");
            }
            if c.arm_interrupt_in(5, generation, dci, 8).is_ok() {
                return TestResult::Fail("endpoint reused too early");
            }
            if let Err(e) = rig_pass(&c, 1) {
                return TestResult::Fail(e);
            }
            let linked = c.qhs(&c.inner.lock(), Sched::Periodic).len();
            if linked != 1 || c.arm_interrupt_in(5, generation, dci, 8).is_err() {
                return TestResult::Fail("endpoint not usable after a cancel");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/legacy",
        cancelled_transfer_memory_waits_for_the_controller
    );

    /// The status bit of a cycle is cleared also when it shows up after the
    /// doorbell bit went, and no other bit with it.
    fn late_advance_status_is_acknowledged() -> TestResult {
        use crate::ehci::{op_regs, UsbSts};
        let Some((c, _window)) = rig(Kind::Ehci) else {
            return TestResult::Skip("no DMA memory");
        };
        let status = c.op(op_regs::USBSTS);
        c.regs.write32(
            status,
            UsbSts::INTERRUPT_ON_ASYNC_ADVANCE | UsbSts::PORT_CHANGE_DETECT,
        );
        c.ack_advance();
        // Plain memory keeps what was written: the acknowledgement.
        if c.regs.read32(status) != UsbSts::INTERRUPT_ON_ASYNC_ADVANCE {
            return TestResult::Fail("the end of the cycle was not acknowledged");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/legacy", late_advance_status_is_acknowledged);

    /// The multiplier bits of `wMaxPacketSize` are no part of the packet
    /// size, and an endpoint configured the same way again stays.
    fn endpoint_packet_size_has_no_multiplier() -> TestResult {
        let Some((c, _window)) = rig(Kind::Ehci) else {
            return TestResult::Skip("no DMA memory");
        };
        let Some(generation) = c.alloc_device(5, 1, None, PortSpeed::High, None) else {
            return TestResult::Fail("device not allocated");
        };
        let cfg = EndpointConfig {
            ep_addr: 0x81,
            max_packet: 0x0A00,
            kind: EndpointKind::InterruptIn,
            interval: 4,
            companion: None,
        };
        let mut free = None;
        for _ in 0..2 {
            if narf_scheduler::block_on_spin(c.configure_endpoints(5, generation, &[cfg])).is_err()
            {
                return TestResult::Fail("endpoint not configured");
            }
            let inner = c.inner.lock();
            let size = inner
                .devices
                .get(&5)
                .and_then(|d| d.endpoints.get(&cfg.dci()))
                .map(|ep| ep.cfg.max_packet);
            if size != Some(512) {
                return TestResult::Fail("wrong packet size");
            }
            let left = inner.arena.free.len();
            if free.replace(left).is_some_and(|before| before != left) {
                return TestResult::Fail("the same endpoint was built again");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/legacy", endpoint_packet_size_has_no_multiplier);

    /// The packets that went before a cancel count for the data toggle, and a
    /// transfer that completed before it can still be polled.
    fn cancelled_transfer_keeps_the_data_toggle() -> TestResult {
        for kind in KINDS {
            let Some((c, _window)) = rig(kind) else {
                return TestResult::Skip("no DMA memory");
            };
            let (generation, dci) = match rig_device(&c) {
                Ok(v) => v,
                Err(e) => return TestResult::Fail(e),
            };
            let Some(token) = c.pending_token(5, generation, dci) else {
                return TestResult::Fail("no transfer posted");
            };
            {
                // One packet of eight bytes went over the bus.
                let inner = c.inner.lock();
                let Some(ep) = inner.devices.get(&5).and_then(|d| d.endpoints.get(&dci)) else {
                    return TestResult::Fail("endpoint not found");
                };
                let Some(td) = ep.pending.as_ref().and_then(|p| p.tds.first()) else {
                    return TestResult::Fail("no descriptor");
                };
                let (qh, td) = (inner.arena.slot_phys(ep.qh), inner.arena.slot_phys(*td));
                match kind {
                    Kind::Ehci => {
                        inner.arena.write32(qh + 12, td);
                        inner.arena.write32(qh + 24, 1 << 31);
                    }
                    Kind::Ohci => {
                        let head = inner.arena.read32(qh + 8);
                        inner.arena.write32(qh + 8, head | 0b10);
                    }
                    Kind::Uhci => inner.arena.write32(td + 4, 7),
                }
            }
            if kind == Kind::Uhci && c.unlink_transfer(&token, true).is_ok() {
                return TestResult::Fail("a completed transfer was cancelled");
            }
            if c.unlink_transfer(&token, false).is_err() {
                return TestResult::Fail("transfer not cancelled");
            }
            if let Err(e) = rig_pass(&c, 1) {
                return TestResult::Fail(e);
            }
            let inner = c.inner.lock();
            let ep = inner.devices.get(&5).and_then(|d| d.endpoints.get(&dci));
            if !ep.is_some_and(|ep| ep.toggle && !ep.stopping) {
                return TestResult::Fail("the data toggle was lost");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/legacy",
        cancelled_transfer_keeps_the_data_toggle
    );

    /// On a bus that takes no new device, a device is registered and stays
    /// unconfigured, without a driver, and is asked nothing.
    #[cfg(feature = "kernel-test")]
    fn unauthorized_device_stays_unconfigured() -> TestResult {
        fn reset() {
            narf_filesystem::sysfs::__reset_for_test();
            crate::usbdev::__reset_for_test();
            crate::usb_sysfs::__reset_for_test();
            crate::usb_sysfs_ext::__reset_for_test();
            crate::usb_power::__reset_for_test();
            usb_authorization::__reset_for_test();
        }
        let Some((c, _window)) = rig(Kind::Ehci) else {
            return TestResult::Skip("no DMA memory");
        };
        let c = Arc::new(c);
        if c.alloc_device(5, 1, None, PortSpeed::High, None).is_none() {
            return TestResult::Fail("device not allocated");
        }
        reset();
        crate::usb_sysfs::publish_root_hub_at(
            "devices/pci0000:00/0000:00:1d.7",
            "0000:00:1d.7",
            &crate::usbdev::RootHub {
                controller: c.id,
                busnum: 7,
                usb3: false,
                ports: 1,
            },
        );
        let policy = crate::usb_sysfs::kobj_lookup("devices/pci0000:00/0000:00:1d.7/usb7")
            .and_then(|k| k.attr_store("authorized_default", b"0"));
        let mut descriptor = [0u8; 18];
        descriptor[0] = 18;
        descriptor[1] = 1;
        descriptor[17] = 1;
        let cfg = alloc::vec![
            9, 2, 25, 0, 1, 1, 0, 0x80, 50, // config
            9, 4, 0, 0, 1, 3, 1, 1, 0, // boot keyboard
            7, 5, 0x81, 3, 8, 0, 10,
        ];
        let bound = narf_scheduler::block_on_spin(new_device(
            &c,
            5,
            1,
            None,
            PortSpeed::High,
            descriptor,
            alloc::vec![cfg],
        ));
        let config = bound.rec.as_ref().map(|rec| rec.config_value());
        let driven = bound.driven();
        let transfers = c.inner.lock().next_serial;
        drop(bound);
        reset();
        if !matches!(policy, Some(Ok(()))) {
            return TestResult::Fail("the bus did not take its policy");
        }
        if config != Some(0) {
            return TestResult::Fail("device not registered, or configured");
        }
        if driven || transfers != 1 {
            return TestResult::Fail("an unauthorized device was driven");
        }
        TestResult::Pass
    }
    #[cfg(feature = "kernel-test")]
    kernel_test_in!("drivers/usb/legacy", unauthorized_device_stays_unconfigured);

    /// Endpoint 0 has several users: a control transfer waits for the one
    /// that is posted.
    fn control_transfers_wait_their_turn() -> TestResult {
        let Some((c, _window)) = rig(Kind::Ehci) else {
            return TestResult::Skip("no DMA memory");
        };
        let Some(generation) = c.alloc_device(5, 1, None, PortSpeed::High, None) else {
            return TestResult::Fail("device not allocated");
        };
        let set_config = [0, 9, 1, 0, 0, 0, 0, 0];
        let Ok(first) = c.submit(5, generation, 1, Some(set_config), false, 0, &[]) else {
            return TestResult::Fail("transfer not posted");
        };
        let mut polls = 0;
        let mut early = false;
        let mut second = Box::pin(c.submit_control(5, generation, set_config, false, 0, &[]));
        let second = narf_scheduler::block_on_spin(core::future::poll_fn(|cx| {
            polls += 1;
            if polls == 2 {
                // The controller has carried the first one out.
                let inner = c.inner.lock();
                let ep = inner.devices.get(&5).and_then(|d| d.endpoints.get(&1));
                if let Some(posted) = ep.and_then(|ep| ep.pending.as_ref()) {
                    for td in &posted.tds {
                        inner.arena.write32(inner.arena.slot_phys(*td) + 8, 0);
                    }
                }
                drop(inner);
                early = c.poll_token(&first, None) != Ok(Some(0));
            }
            core::future::Future::poll(second.as_mut(), cx)
        }));
        if polls < 2 || early {
            return TestResult::Fail("the first transfer was not finished first");
        }
        match second {
            Ok(token) if c.pending_token(5, generation, 1) == Some(token) => TestResult::Pass,
            _ => TestResult::Fail("the second transfer was refused"),
        }
    }
    kernel_test_in!("drivers/usb/legacy", control_transfers_wait_their_turn);

    /// The arena addresses of the queue head and descriptors that `token` has.
    fn rig_chain(c: &LegacyController, token: &LegacyToken) -> Option<(u32, Vec<u32>, u32)> {
        let inner = c.inner.lock();
        let ep = inner
            .devices
            .get(&token.slot)
            .and_then(|d| d.endpoints.get(&token.dci))?;
        let pending = ep.pending.as_ref()?;
        let tds = pending.tds.iter().map(|td| inner.arena.slot_phys(*td));
        Some((
            inner.arena.slot_phys(ep.qh),
            tds.collect(),
            pending.buf.dma_addr().raw() as u32,
        ))
    }

    /// A packet shorter than the endpoint's ends a bulk read, whatever was
    /// asked for, and the next packet has the next data toggle.
    fn short_packet_ends_a_bulk_read() -> TestResult {
        for (kind, chunk, packet) in [
            (Kind::Ehci, 16384usize, 512u16),
            (Kind::Ohci, 4096, 64),
            (Kind::Uhci, 64, 64),
        ] {
            let Some((c, _window)) = rig(kind) else {
                return TestResult::Skip("no DMA memory");
            };
            let speed = if kind == Kind::Ehci {
                PortSpeed::High
            } else {
                PortSpeed::Full
            };
            let Some(generation) = c.alloc_device(5, 1, None, speed, None) else {
                return TestResult::Fail("device not allocated");
            };
            let cfg = EndpointConfig {
                ep_addr: 0x82,
                max_packet: packet,
                kind: EndpointKind::BulkIn,
                interval: 0,
                companion: None,
            };
            if narf_scheduler::block_on_spin(c.configure_endpoints(5, generation, &[cfg])).is_err()
            {
                return TestResult::Fail("endpoint not configured");
            }
            let free = c.inner.lock().arena.free.len();
            let Ok(token) = c.submit(5, generation, cfg.dci(), None, true, 3 * chunk, &[]) else {
                return TestResult::Fail("transfer not posted");
            };
            let Some((qh, tds, buf)) = rig_chain(&c, &token) else {
                return TestResult::Fail("no transfer posted");
            };
            if tds.len() != 3 {
                return TestResult::Fail("wrong number of descriptors");
            }
            // One descriptor full, ten bytes in the second.
            {
                let inner = c.inner.lock();
                let write = |phys, v| inner.arena.write32(phys, v);
                match kind {
                    Kind::Ehci => {
                        let left = (chunk as u32 - 10) << 16;
                        if inner.arena.read32(tds[1] + 4) != inner.arena.slot_phys(inner.stop_qtd) {
                            return TestResult::Fail("a short read would go on");
                        }
                        write(tds[0] + 8, 0);
                        write(tds[1] + 8, left);
                        write(qh + 12, tds[1]);
                        write(qh + 16, tds[2]);
                        write(qh + 20, inner.arena.slot_phys(inner.stop_qtd));
                        write(qh + 24, left | (1 << 31));
                    }
                    Kind::Ohci => {
                        write(tds[0], 0);
                        write(tds[0] + 4, 0);
                        write(tds[1], 9 << 28);
                        write(tds[1] + 4, buf + chunk as u32 + 10);
                        write(qh + 8, tds[2] | 0b11);
                    }
                    Kind::Uhci => {
                        write(tds[0] + 4, 63);
                        write(tds[1] + 4, 9);
                        write(qh + 4, tds[1] | 0b100);
                    }
                }
            }
            let mut out = alloc::vec![0u8; 3 * chunk];
            if c.poll_token(&token, Some(&mut out)) != Ok(Some(chunk + 10)) {
                return TestResult::Fail("a short packet did not end the read");
            }
            let inner = c.inner.lock();
            let pointers = [4, 8, 16, 20].map(|at| inner.arena.read32(qh + at) & !0xF);
            if pointers.contains(&tds[2]) || inner.arena.free.len() != free {
                return TestResult::Fail("descriptors that were left over are still in use");
            }
            let ep = inner
                .devices
                .get(&5)
                .and_then(|d| d.endpoints.get(&cfg.dci()));
            // Two packets went over the bus on UHCI, an odd number on the
            // others.
            if ep.map(|ep| ep.toggle) != Some(kind != Kind::Uhci) {
                return TestResult::Fail("wrong data toggle after a short packet");
            }
            drop(inner);
            // More descriptors than the arena starts with.
            let long = if kind == Kind::Uhci { 64 * 1200 } else { chunk };
            let Ok(token) = c.submit(5, generation, cfg.dci(), None, true, long, &[]) else {
                return TestResult::Fail("endpoint not usable after a short packet");
            };
            let Some((_, tds, _)) = rig_chain(&c, &token) else {
                return TestResult::Fail("no second transfer posted");
            };
            let inner = c.inner.lock();
            if kind == Kind::Uhci
                && !tds
                    .iter()
                    .all(|td| inner.arena.read32(td + 4) & 0x0080_0000 != 0)
            {
                return TestResult::Fail("a descriptor of a long transfer is not active");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/legacy", short_packet_ends_a_bulk_read);

    /// A device may answer a control read with less than was asked for, in
    /// any packet. The status stage follows.
    fn short_control_reply_goes_on_to_the_status_stage() -> TestResult {
        for (kind, chunk) in [(Kind::Ohci, 4096usize), (Kind::Uhci, 8)] {
            let Some((c, _window)) = rig(kind) else {
                return TestResult::Skip("no DMA memory");
            };
            let Some(generation) = c.alloc_device(5, 1, None, PortSpeed::Full, None) else {
                return TestResult::Fail("device not allocated");
            };
            let len = 3 * chunk;
            let mut setup = [0x80, 6, 0, 3, 0, 0, 0, 0];
            setup[6..8].copy_from_slice(&(len as u16).to_le_bytes());
            let Ok(token) = c.submit(5, generation, 1, Some(setup), true, len, &[]) else {
                return TestResult::Fail("transfer not posted");
            };
            let Some((qh, tds, buf)) = rig_chain(&c, &token) else {
                return TestResult::Fail("no transfer posted");
            };
            if tds.len() != 5 {
                return TestResult::Fail("wrong number of descriptors");
            }
            // Where the queue head's pointer to the next descriptor is.
            let at = qh + if kind == Kind::Ohci { 8 } else { 4 };
            let read = |phys| c.inner.lock().arena.read32(phys);
            let write = |phys, v| c.inner.lock().arena.write32(phys, v);
            // The setup stage, then five bytes.
            if kind == Kind::Ohci {
                write(tds[0], 0);
                write(tds[1], 9 << 28);
                write(tds[1] + 4, buf + 8 + 5);
                write(at, tds[2] | 1);
            } else {
                write(tds[0] + 4, 7);
                write(tds[1] + 4, 4);
                write(at, tds[1] | 0b100);
            }
            let mut out = [0u8; 8];
            for _ in 0..2 {
                if c.poll_token(&token, Some(&mut out)) != Ok(None) {
                    return TestResult::Fail("ended before the status stage");
                }
                if read(at) & !0xF != tds[4] || (kind == Kind::Ohci && read(at) & 1 != 0) {
                    return TestResult::Fail("the queue does not go on at the status stage");
                }
            }
            if kind == Kind::Ohci {
                write(tds[4], 0);
                write(at, 0);
            } else {
                write(tds[4] + 4, 0x7FF);
                write(at, 1);
            }
            if c.poll_token(&token, Some(&mut out)) != Ok(Some(5)) {
                return TestResult::Fail("wrong length of a short reply");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/legacy",
        short_control_reply_goes_on_to_the_status_stage
    );

    /// Only a split transfer that failed or was cancelled leaves something in
    /// the hub's translator.
    fn cancelled_split_transfer_clears_the_translator() -> TestResult {
        let Some((c, _window)) = rig(Kind::Ehci) else {
            return TestResult::Skip("no DMA memory");
        };
        for (addr, tt) in [(5u8, None), (6, Some((3u8, 2u8)))] {
            let Some(generation) = c.alloc_device(addr, 1, None, PortSpeed::Full, tt) else {
                return TestResult::Fail("device not allocated");
            };
            let setup = [0, 9, 1, 0, 0, 0, 0, 0];
            let Ok(token) = c.submit(addr, generation, 1, Some(setup), false, 0, &[]) else {
                return TestResult::Fail("transfer not posted");
            };
            if c.unlink_transfer(&token, false).is_err() {
                return TestResult::Fail("transfer not cancelled");
            }
        }
        // Address 6, endpoint 0, control OUT, translator port 1 of hub 3.
        let want = clear_tt_buffer_request(6, 0, TtEndpointType::Control, false, 1);
        let got = core::mem::take(&mut c.inner.lock().tt_clears);
        if got.len() != 1 || got[0].0 != 3 || Some(got[0].1) != want {
            return TestResult::Fail("wrong translator requests");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/legacy",
        cancelled_split_transfer_clears_the_translator
    );

    /// `disable` switches a root port's power where there is a switch.
    fn root_port_power_can_be_switched() -> TestResult {
        for kind in KINDS {
            let Some((c, _window)) = rig(kind) else {
                return TestResult::Skip("no DMA memory");
            };
            // EHCI HCSPARAMS: port power control.
            c.regs.write32(0x04, 1 << 4);
            c.set_port_power(1, true);
            let on = c.port_powered(1);
            c.set_port_power(1, false);
            let off = c.port_powered(1);
            let switched = kind != Kind::Uhci;
            if on != Some(true) || off != Some(!switched) || c.port_powered(2).is_some() {
                return TestResult::Fail("wrong port power");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/legacy", root_port_power_can_be_switched);

    /// Only a hub with SHORT_SET_ADDRESS_REQ_TIMEOUT shortens the wait, and only
    /// that of SET_ADDRESS.
    fn address_request_is_short_behind_a_quirked_hub() -> TestResult {
        use crate::usb_quirks::{detect, flags};
        let mut aptiv = [0u8; 18];
        aptiv[8..12].copy_from_slice(&[0x48, 0x2c, 0x32, 0x01]);
        if set_address_ms(detect(&aptiv, false)) != 500 {
            return TestResult::Fail("the quirk does not shorten the wait");
        }
        if set_address_ms(flags::HUB_SLOW_RESET) != 5_000 || set_address_ms(0) != 5_000 {
            return TestResult::Fail("another hub shortens the wait");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/legacy",
        address_request_is_short_behind_a_quirked_hub
    );

    fn stopped_controller_releases_memory_at_once() -> TestResult {
        let Some((c, _window)) = rig(Kind::Ehci) else {
            return TestResult::Skip("no DMA memory");
        };
        if let Err(e) = rig_device(&c) {
            return TestResult::Fail(e);
        }
        c.regs.write32(
            c.op(crate::ehci::op_regs::USBSTS),
            crate::ehci::UsbSts::HC_HALTED,
        );
        if c.unlink_device(5).is_none() {
            return TestResult::Fail("device not removed");
        }
        c.reap();
        if !c.inner.lock().retired.is_empty() {
            return TestResult::Fail("held although nothing runs");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/legacy",
        stopped_controller_releases_memory_at_once
    );
}
