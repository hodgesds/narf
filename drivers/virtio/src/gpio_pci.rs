// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Wire format, config layout and probe rules follow Linux
// drivers/gpio/gpio-virtio.c and include/uapi/linux/virtio_gpio.h
// (eventq 0 / requestq 1, GET_LINE_NAMES names stream, direction
// NONE/OUT/IN, IRQ type NONE/EDGE_*/LEVEL_*).

//! virtio-gpio over modern virtio-PCI transport (VirtIO 1.2 §5.16,
//! device type 41, PCI id `0x1040 + 41 = 0x1069`).
//!
//! Two virtqueues: eventq (0, only when `VIRTIO_GPIO_F_IRQ` is
//! negotiated) carries one pre-posted `virtio_gpio_irq_request` /
//! `virtio_gpio_irq_response` pair per interrupt-armed line, and
//! requestq (1) carries synchronous `virtio_gpio_request` /
//! `virtio_gpio_response` pairs (get/set direction, get/set value,
//! set IRQ type, get line names). The probed controller registers
//! with the GPIO core (`narf_drivers_gpio::registry`), so ACPI
//! OpRegion / `_AEI` consumers see it like any other controller.
//!
//! Completion is polled on the used ring (the request path is the
//! synchronous `GpioController` trait); eventq completions are
//! drained by a spawned pump task at a 5 ms cadence, which invokes
//! the registered pin handlers and re-posts their buffers. MSI-X
//! is not bound: disclosed polling, same authority as virtio-rng.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_drivers_gpio::{
    registry, GpioController, GpioDirection, GpioError, GpioIrqConfig, GpioIrqHandler, GpioPull,
};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::device_lock::DeviceGate;

use crate::pci::{
    bring_up, discover, driver_ok, fail, map_cap, queue_max, setup_queue, VirtioCaps,
    VirtioPciError, VirtioRegion, CC_DEVICE_STATUS, VIRTIO_RING_F_EVENT_IDX,
};
use crate::queue::{keepable, VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_WRITE};

pub const VIRTIO_GPIO_PCI_VENDOR: u16 = 0x1AF4;
pub const VIRTIO_GPIO_PCI_DEVICE: u16 = 0x1069;

/// `VIRTIO_GPIO_F_IRQ` (bit 0): the device supports interrupts on
/// GPIO lines (eventq present).
pub const VIRTIO_GPIO_F_IRQ: u64 = 0;

/// Request types (`VIRTIO_GPIO_MSG_*`).
pub const MSG_GET_LINE_NAMES: u16 = 0x0001;
pub const MSG_GET_DIRECTION: u16 = 0x0002;
pub const MSG_SET_DIRECTION: u16 = 0x0003;
pub const MSG_GET_VALUE: u16 = 0x0004;
pub const MSG_SET_VALUE: u16 = 0x0005;
pub const MSG_SET_IRQ_TYPE: u16 = 0x0006;

/// Direction values (`VIRTIO_GPIO_DIRECTION_*`).
pub const DIRECTION_NONE: u8 = 0x00;
pub const DIRECTION_OUT: u8 = 0x01;
pub const DIRECTION_IN: u8 = 0x02;

/// IRQ types (`VIRTIO_GPIO_IRQ_TYPE_*`).
pub const IRQ_TYPE_NONE: u8 = 0x00;
pub const IRQ_TYPE_EDGE_RISING: u8 = 0x01;
pub const IRQ_TYPE_EDGE_FALLING: u8 = 0x02;
pub const IRQ_TYPE_EDGE_BOTH: u8 = 0x03;
pub const IRQ_TYPE_LEVEL_HIGH: u8 = 0x04;
pub const IRQ_TYPE_LEVEL_LOW: u8 = 0x08;

/// Response status bytes (`VIRTIO_GPIO_STATUS_*`).
pub const STATUS_OK: u8 = 0;
pub const STATUS_ERR: u8 = 1;

/// Queue indices: eventq first, requestq second (Linux
/// `virtio_gpio_alloc_vqs` name order).
pub const EVENTQ: u16 = 0;
pub const REQUESTQ: u16 = 1;

/// Config layout offsets (`struct virtio_gpio_config`, packed):
/// `char name[32]`, `le16 ngpio`, `le16 padding`,
/// `le32 gpio_names_size`, then the names stream.
pub const CFG_NAME: u64 = 0;
pub const CFG_NGPIO: u64 = 32;
pub const CFG_GPIO_NAMES_SIZE: u64 = 36;
pub const CFG_LEN: u64 = 40;

/// Bounds stated rather than truncating: a controller claiming more
/// lines is refused, and a names stream larger than the scratch cap
/// is left unnamed instead of being silently clipped.
pub const MAX_NGPIO: u16 = 1024;
pub const MAX_NAMES_BYTES: u32 = 64 * 1024;

/// Encode one `virtio_gpio_request`: le16 type, le16 gpio, u8
/// value, 3 padding bytes. Pure, so the wire format is testable
/// without a device.
pub fn encode_request(msg_type: u16, gpio: u16, value: u8) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..2].copy_from_slice(&msg_type.to_le_bytes());
    out[2..4].copy_from_slice(&gpio.to_le_bytes());
    out[4] = value;
    out
}

/// Encode one `virtio_gpio_irq_request`: le16 gpio.
pub fn encode_irq_request(gpio: u16) -> [u8; 2] {
    gpio.to_le_bytes()
}

/// Map the GPIO core's trigger/polarity onto
/// `VIRTIO_GPIO_IRQ_TYPE_*`. Polarity follows ACPI
/// `_CRS::GpioInt`: 0=ActiveHigh, 1=ActiveLow, 2=ActiveBoth.
pub fn irq_type_for(cfg: GpioIrqConfig) -> u8 {
    match (cfg.level_triggered, cfg.polarity) {
        (false, 0) => IRQ_TYPE_EDGE_RISING,
        (false, 1) => IRQ_TYPE_EDGE_FALLING,
        (false, _) => IRQ_TYPE_EDGE_BOTH,
        (true, 1) => IRQ_TYPE_LEVEL_LOW,
        (true, _) => IRQ_TYPE_LEVEL_HIGH,
    }
}

/// Parse the GET_LINE_NAMES response payload (after the status
/// byte): `ngpio` NUL-terminated strings. A short or unterminated
/// stream yields empty names for the missing tail, never a panic —
/// the stream is device-controlled.
pub fn parse_line_names(stream: &[u8], ngpio: u16) -> Vec<String> {
    let mut names = Vec::with_capacity(ngpio as usize);
    let mut rest = stream;
    for _ in 0..ngpio {
        match rest.iter().position(|&b| b == 0) {
            Some(end) => {
                names.push(String::from_utf8_lossy(&rest[..end]).into_owned());
                rest = &rest[end + 1..];
            }
            None => names.push(String::new()),
        }
    }
    names
}

/// Parse the config-space controller name: NUL-terminated within
/// its 32-byte field; empty falls back to the Linux driver name.
pub fn parse_config_name(field: &[u8; 32]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(32);
    let name = String::from_utf8_lossy(&field[..end]).into_owned();
    if name.is_empty() {
        String::from("virtio-gpio")
    } else {
        name
    }
}

struct PinState {
    direction: Option<GpioDirection>,
    handler: Option<GpioIrqHandler>,
    /// Eventq chain head while an IRQ buffer is posted, so the pump
    /// can match completions and `unregister_irq` knows the buffer
    /// is device-owned until it completes.
    event_head: Option<u16>,
}

pub struct VirtioGpioPci {
    dma: DmaDevice,
    common: VirtioRegion,
    notify: VirtioRegion,
    notify_off_multiplier: u32,
    requestq: IrqSafeSpinLock<Option<Virtqueue>>,
    _requestq_buf: DmaBuffer,
    requestq_notify_off: u16,
    eventq: IrqSafeSpinLock<Option<Virtqueue>>,
    _eventq_buf: Option<DmaBuffer>,
    eventq_notify_off: u16,
    /// Per-pin eventq scratch slots (64 B each: irq_request at +0,
    /// irq_response status at +8), allocated only with F_IRQ.
    event_scratch: Option<DmaBuffer>,
    irq_feature: bool,
    /// Serialises synchronous requestq round-trips without masking
    /// interrupts while waiting (see `req_gate`).
    req_gate: DeviceGate,
    pins: IrqSafeSpinLock<Vec<PinState>>,
    name: String,
    line_names: Vec<String>,
    ready: AtomicBool,
}

impl core::fmt::Debug for VirtioGpioPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioGpioPci")
            .field("name", &self.name)
            .field("ngpio", &self.line_names.len())
            .field("irq_feature", &self.irq_feature)
            .field("ready", &self.ready.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

fn queue_depth(common: &VirtioRegion, q_idx: u16, want: u16) -> Result<u16, VirtioPciError> {
    // SAFETY: caller-owned common-cfg region.
    let qmax = unsafe { queue_max(common, q_idx) };
    if qmax == 0 {
        return Err(VirtioPciError::QueueTooSmall);
    }
    let mut qsize = want.min(qmax);
    if !qsize.is_power_of_two() {
        qsize = 1 << (15 - qsize.leading_zeros() as u16);
    }
    if qsize == 0 {
        qsize = 1;
    }
    Ok(qsize)
}

impl VirtioGpioPci {
    /// # Safety
    /// Caller owns the device exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        _cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Self, VirtioPciError> {
        // Per-device DMA scoping, as in rng/i2c.
        let mut dma = narf_bus::dma::configure(device).map_err(|_| VirtioPciError::BarMapFailed)?;
        let _ = dma.dma_set_mask_and_coherent(u64::MAX);
        // SAFETY: bounded walk, caller-owned device.
        let caps: VirtioCaps = unsafe { discover(device) }?;
        // SAFETY: caller-owned.
        let common = unsafe { map_cap(device, &caps.common) }?;
        // SAFETY: caller-owned.
        let notify = unsafe { map_cap(device, &caps.notify) }?;
        let notify_off_multiplier = caps.notify.notify_off_multiplier;
        let device_cap = caps.device_cfg.ok_or(VirtioPciError::NoCommonCfg)?;
        // SAFETY: caller-owned.
        let device_cfg = unsafe { map_cap(device, &device_cap) }?;
        if device_cfg.length < CFG_LEN {
            return Err(VirtioPciError::NoCommonCfg);
        }

        // Shared transport bring-up (#4102): reset+wait, ACK/DRIVER,
        // VERSION_1 + ACCESS_PLATFORM + EVENT_IDX when offered, plus
        // F_IRQ when the device offers it; FAILED on rejection.
        // SAFETY: caller-owned device.
        let negotiated = unsafe { bring_up(&common, 1u64 << VIRTIO_GPIO_F_IRQ) }?;
        let irq_feature = negotiated & (1u64 << VIRTIO_GPIO_F_IRQ) != 0;

        // Config is read after FEATURES_OK, before DRIVER_OK (Linux
        // reads ngpio/names in probe, before `virtio_device_ready`).
        let mut name_field = [0u8; 32];
        for (i, slot) in name_field.iter_mut().enumerate() {
            // SAFETY: CFG_NAME+i < CFG_LEN <= device_cfg.length.
            *slot = unsafe { device_cfg.read8(CFG_NAME + i as u64) };
        }
        // SAFETY: CFG_NGPIO+2 <= CFG_LEN <= device_cfg.length.
        let ngpio = unsafe { device_cfg.read16(CFG_NGPIO) };
        // SAFETY: CFG_GPIO_NAMES_SIZE+4 == CFG_LEN <= length.
        let names_size = unsafe { device_cfg.read32(CFG_GPIO_NAMES_SIZE) };
        if ngpio == 0 || ngpio > MAX_NGPIO {
            // SAFETY: caller-owned; abandon like a rejected probe.
            unsafe { fail(&common) };
            return Err(VirtioPciError::InvalidArgument);
        }
        let name = parse_config_name(&name_field);

        // requestq (1) always; eventq (0) only with F_IRQ — without
        // the feature the spec does not offer the queue.
        let rq_size = queue_depth(&common, REQUESTQ, 16)?;
        let requestq_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_3)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let rq_layout =
            VirtqueueLayout::new(rq_size, &requestq_buf).ok_or(VirtioPciError::QueueTooSmall)?;
        // SAFETY: caller-owned; layout is coherent DMA. NO_VECTOR:
        // completion is polled (disclosed in the module docs).
        let requestq_notify_off = unsafe { setup_queue(&common, REQUESTQ, &rq_layout, 0xFFFF) }?;

        let (eventq, eventq_buf, eventq_notify_off, event_scratch) = if irq_feature {
            let eq_size = queue_depth(&common, EVENTQ, 64)?;
            let buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_3)
                .map_err(|_| VirtioPciError::BarMapFailed)?;
            let layout =
                VirtqueueLayout::new(eq_size, &buf).ok_or(VirtioPciError::QueueTooSmall)?;
            // SAFETY: caller-owned; layout is coherent DMA.
            let notify_off = unsafe { setup_queue(&common, EVENTQ, &layout, 0xFFFF) }?;
            let scratch = narf_io::dma_alloc_coherent(
                &dma,
                (ngpio as usize * 64).max(4096),
                DomainId::DRIVER_3,
            )
            .map_err(|_| VirtioPciError::BarMapFailed)?;
            // SAFETY: layout over buf, kept alive in the struct.
            let mut q = unsafe { Virtqueue::new(layout) };
            q.set_event_idx(negotiated & (1u64 << VIRTIO_RING_F_EVENT_IDX) != 0);
            (Some(q), Some(buf), notify_off, Some(scratch))
        } else {
            (None, None, 0, None)
        };

        // SAFETY: caller-owned; queues are set up.
        unsafe { driver_ok(&common) };

        // SAFETY: rq_layout over requestq_buf, kept alive below.
        let mut requestq = unsafe { Virtqueue::new(rq_layout) };
        requestq.set_event_idx(negotiated & (1u64 << VIRTIO_RING_F_EVENT_IDX) != 0);

        let mut pins = Vec::with_capacity(ngpio as usize);
        for _ in 0..ngpio {
            pins.push(PinState {
                direction: None,
                handler: None,
                event_head: None,
            });
        }
        let mut dev = Self {
            dma,
            common,
            notify,
            notify_off_multiplier,
            requestq: IrqSafeSpinLock::new(Some(requestq)),
            _requestq_buf: requestq_buf,
            requestq_notify_off,
            eventq: IrqSafeSpinLock::new(eventq),
            _eventq_buf: eventq_buf,
            eventq_notify_off,
            event_scratch,
            irq_feature,
            req_gate: DeviceGate::new(()),
            pins: IrqSafeSpinLock::new(pins),
            name,
            line_names: Vec::new(),
            ready: AtomicBool::new(true),
        };
        // Line names are best-effort (Linux proceeds unnamed on
        // failure): an over-cap or erroring names stream leaves
        // empty names, never a failed probe.
        dev.line_names = dev.fetch_line_names(ngpio, names_size);
        Ok(dev)
    }

    fn fetch_line_names(&self, ngpio: u16, names_size: u32) -> Vec<String> {
        if names_size == 0 || names_size > MAX_NAMES_BYTES {
            return parse_line_names(&[], ngpio);
        }
        // Response is status byte + names stream.
        match self.request_raw(MSG_GET_LINE_NAMES, 0, 0, 1 + names_size as usize) {
            Ok(resp) if resp.first() == Some(&STATUS_OK) => parse_line_names(&resp[1..], ngpio),
            _ => parse_line_names(&[], ngpio),
        }
    }

    /// One synchronous requestq round-trip. Returns the response
    /// bytes (status first). The gate serialises callers; the queue
    /// lock is released between completion polls.
    fn request_raw(
        &self,
        msg_type: u16,
        gpio: u16,
        value: u8,
        resp_len: usize,
    ) -> Result<Vec<u8>, GpioError> {
        if !self.ready.load(Ordering::Acquire) {
            return Err(GpioError::BadHardware);
        }
        let _gate = self.req_gate.lock();
        let scratch =
            narf_io::dma_alloc_coherent(&self.dma, (64 + resp_len).max(4096), DomainId::DRIVER_3)
                .map_err(|_| GpioError::BadHardware)?;
        let base = scratch.dma_addr().raw();
        let req = encode_request(msg_type, gpio, value);
        // SAFETY: scratch is ours; request at +0, response at +64
        // with a 0xFF status sentinel so an untouched response can
        // never read as STATUS_OK.
        unsafe {
            for (j, byte) in req.iter().enumerate() {
                core::ptr::write_volatile(scratch.cpu_mut_ptr_at::<u8>(j as u64), *byte);
            }
            for j in 0..resp_len {
                core::ptr::write_volatile(scratch.cpu_mut_ptr_at::<u8>((64 + j) as u64), 0xFF);
            }
        }
        let descs = [
            VirtqDesc {
                addr: base,
                len: 8,
                flags: 0,
                next: 0,
            },
            VirtqDesc {
                addr: base + 64,
                len: resp_len as u32,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        ];
        let head = {
            let mut g = self.requestq.lock();
            let q = g.as_mut().ok_or(GpioError::BadHardware)?;
            q.add_buffer(&descs).ok_or(GpioError::BadHardware)?
        };
        // SAFETY: notify region mapped at bring-up.
        unsafe {
            self.notify.write16(
                self.notify_off_multiplier as u64 * self.requestq_notify_off as u64,
                REQUESTQ,
            );
        }
        let done = narf_scheduler::responsive_spin_until(
            || {
                let mut g = self.requestq.lock();
                match g.as_mut() {
                    Some(q) => matches!(q.poll_used(), Some((id, _)) if id == head as u32),
                    None => true,
                }
            },
            narf_time::Deadline::after_ms(1_000),
        );
        if !done {
            // The device may still write the scratch: poison the
            // controller (queue state is gone after reset; re-probe
            // recovers) and, as the reset may not finish either, let
            // the queue keep the scratch.
            self.poison();
            let scratch = keepable(scratch);
            if let Some(q) = self.requestq.lock().as_mut() {
                q.abandon(head, Some(scratch));
            }
            return Err(GpioError::BadHardware);
        }
        let mut resp = alloc::vec![0u8; resp_len];
        for (j, slot) in resp.iter_mut().enumerate() {
            // SAFETY: response area inside scratch, device completed.
            *slot =
                unsafe { core::ptr::read_volatile(scratch.cpu_mut_ptr_at::<u8>((64 + j) as u64)) };
        }
        {
            let mut g = self.requestq.lock();
            if let Some(q) = g.as_mut() {
                q.free_chain(head as u32);
            }
        }
        Ok(resp)
    }

    /// Request with the standard 2-byte response; returns the value
    /// byte on STATUS_OK.
    fn request(&self, msg_type: u16, gpio: u16, value: u8) -> Result<u8, GpioError> {
        let resp = self.request_raw(msg_type, gpio, value, 2)?;
        if resp[0] != STATUS_OK {
            return Err(GpioError::BadHardware);
        }
        Ok(resp[1])
    }

    fn poison(&self) {
        self.ready.store(false, Ordering::Release);
        // SAFETY: live common-cfg mapping owned by this driver.
        unsafe { self.common.write8(CC_DEVICE_STATUS, 0) };
        let _ = narf_scheduler::responsive_spin_until(
            // SAFETY: same region.
            || unsafe { self.common.read8(CC_DEVICE_STATUS) } == 0,
            narf_time::Deadline::after_ms(1_000),
        );
    }

    fn check_pin(&self, pin: u16) -> Result<(), GpioError> {
        if (pin as usize) < self.line_names.len() {
            Ok(())
        } else {
            Err(GpioError::InvalidPin)
        }
    }

    /// Post (or re-post) the eventq buffer pair for `pin`. Caller
    /// has verified F_IRQ and that no buffer is currently posted.
    fn post_event_buffer(&self, pin: u16) -> Result<(), GpioError> {
        let scratch = self.event_scratch.as_ref().ok_or(GpioError::Unsupported)?;
        let slot = pin as u64 * 64;
        let req = encode_irq_request(pin);
        // SAFETY: slot inside the per-pin scratch allocation;
        // status sentinel at +8 as in request_raw.
        unsafe {
            for (j, byte) in req.iter().enumerate() {
                core::ptr::write_volatile(scratch.cpu_mut_ptr_at::<u8>(slot + j as u64), *byte);
            }
            core::ptr::write_volatile(scratch.cpu_mut_ptr_at::<u8>(slot + 8), 0xFF);
        }
        let base = scratch.dma_addr().raw() + slot;
        let descs = [
            VirtqDesc {
                addr: base,
                len: 2,
                flags: 0,
                next: 0,
            },
            VirtqDesc {
                addr: base + 8,
                len: 1,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        ];
        let head = {
            let mut g = self.eventq.lock();
            let q = g.as_mut().ok_or(GpioError::Unsupported)?;
            q.add_buffer(&descs).ok_or(GpioError::BadHardware)?
        };
        self.pins.lock()[pin as usize].event_head = Some(head);
        // SAFETY: notify region mapped at bring-up.
        unsafe {
            self.notify.write16(
                self.notify_off_multiplier as u64 * self.eventq_notify_off as u64,
                EVENTQ,
            );
        }
        Ok(())
    }

    /// Drain completed eventq buffers: invoke handlers, free and
    /// re-post buffers for pins still armed. Called by the pump
    /// task; also the seam a future MSI-X handler would call.
    pub fn drain_events(&self) {
        loop {
            let completed = {
                let mut g = self.eventq.lock();
                match g.as_mut() {
                    Some(q) => q.poll_used(),
                    None => None,
                }
            };
            let Some((head, _len)) = completed else {
                return;
            };
            let pin = {
                let mut pins = self.pins.lock();
                let found = pins.iter().position(|p| p.event_head == Some(head as u16));
                if let Some(idx) = found {
                    pins[idx].event_head = None;
                }
                found
            };
            {
                let mut g = self.eventq.lock();
                if let Some(q) = g.as_mut() {
                    q.free_chain(head);
                }
            }
            let Some(idx) = pin else { continue };
            let handler = self.pins.lock()[idx].handler;
            if let Some(handler) = handler {
                handler(idx as u16);
                // Re-post only if still armed (the handler may have
                // unregistered itself).
                if self.pins.lock()[idx].handler.is_some() {
                    let _ = self.post_event_buffer(idx as u16);
                }
            }
        }
    }

    pub fn line_name(&self, pin: u16) -> Option<&str> {
        self.line_names.get(pin as usize).map(String::as_str)
    }

    pub fn irq_supported(&self) -> bool {
        self.irq_feature
    }
}

impl GpioController for VirtioGpioPci {
    fn name(&self) -> &str {
        &self.name
    }

    fn pin_count(&self) -> u16 {
        self.line_names.len() as u16
    }

    fn read_pin(&self, pin: u16) -> Result<bool, GpioError> {
        self.check_pin(pin)?;
        Ok(self.request(MSG_GET_VALUE, pin, 0)? != 0)
    }

    fn set_pin(&self, pin: u16, value: bool) -> Result<(), GpioError> {
        self.check_pin(pin)?;
        let tracked = self.pins.lock()[pin as usize].direction;
        if tracked == Some(GpioDirection::Input) {
            return Err(GpioError::WrongDirection);
        }
        if tracked != Some(GpioDirection::Output) {
            // Linux direction_output: value first, then direction,
            // so the line never glitches to a stale level.
            self.request(MSG_SET_VALUE, pin, value as u8)?;
            self.request(MSG_SET_DIRECTION, pin, DIRECTION_OUT)?;
            self.pins.lock()[pin as usize].direction = Some(GpioDirection::Output);
            return Ok(());
        }
        self.request(MSG_SET_VALUE, pin, value as u8)?;
        Ok(())
    }

    fn set_direction(&self, pin: u16, direction: GpioDirection) -> Result<(), GpioError> {
        self.check_pin(pin)?;
        let wire = match direction {
            GpioDirection::Input => DIRECTION_IN,
            GpioDirection::Output => DIRECTION_OUT,
        };
        self.request(MSG_SET_DIRECTION, pin, wire)?;
        self.pins.lock()[pin as usize].direction = Some(direction);
        Ok(())
    }

    fn register_irq(
        &self,
        pin: u16,
        _pull: GpioPull,
        irq: GpioIrqConfig,
        handler: GpioIrqHandler,
    ) -> Result<(), GpioError> {
        self.check_pin(pin)?;
        if !self.irq_feature {
            return Err(GpioError::Unsupported);
        }
        {
            let pins = self.pins.lock();
            match pins[pin as usize].handler {
                Some(existing) if existing as usize == handler as usize => return Ok(()),
                Some(_) => return Err(GpioError::AlreadyRegistered),
                None => {}
            }
        }
        // Pull configuration has no virtio-gpio wire form; the host
        // owns line bias. Direction + IRQ type are programmed, then
        // the event buffer is posted (Linux order: set_irq_type,
        // then queue the irq request pair).
        self.request(MSG_SET_DIRECTION, pin, DIRECTION_IN)?;
        self.request(MSG_SET_IRQ_TYPE, pin, irq_type_for(irq))?;
        self.pins.lock()[pin as usize].direction = Some(GpioDirection::Input);
        self.pins.lock()[pin as usize].handler = Some(handler);
        if let Err(e) = self.post_event_buffer(pin) {
            self.pins.lock()[pin as usize].handler = None;
            return Err(e);
        }
        Ok(())
    }

    fn unregister_irq(&self, pin: u16) {
        if self.check_pin(pin).is_err() {
            return;
        }
        let was_armed = {
            let mut pins = self.pins.lock();
            pins[pin as usize].handler.take().is_some()
        };
        if was_armed && self.irq_feature {
            // Mask at the device; a still-posted event buffer stays
            // device-owned until it completes, at which point the
            // pump frees it without re-posting (handler is gone).
            let _ = self.request(MSG_SET_IRQ_TYPE, pin, IRQ_TYPE_NONE);
        }
    }
}

static CONTROLLER: IrqSafeSpinLock<Option<Arc<VirtioGpioPci>>> = IrqSafeSpinLock::new(None);

/// Eventq pump: 5 ms cadence drain (ISH pump shape). Spawned only
/// when F_IRQ was negotiated; handlers run in task context.
async fn event_pump(dev: Arc<VirtioGpioPci>) {
    loop {
        dev.drain_events();
        // Asleep in between: a loop of yields would keep a whole CPU busy.
        narf_time::sleep_ms(5).await;
    }
}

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
    // SAFETY: caller-authority, exclusive device.
    let dev = match unsafe { VirtioGpioPci::bring_up(&device, &cap) } {
        Ok(d) => Arc::new(d),
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    *CONTROLLER.lock() = Some(dev.clone());
    registry::register_unique(dev.clone() as Arc<dyn GpioController>);
    if dev.irq_supported() {
        // Declared DRIVER_3 (#4011 S4): the event queue labels
        // DRIVER_3 (gpio is the input family, as its ioctl
        // declaration) and handlers report by pin number;
        // registration above was the FRAME probe phase.
        narf_scheduler::spawn_in_domain(event_pump(dev), DomainId::DRIVER_3);
    }
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("virtio-gpio"),
        kind: narf_drivers::BoundKind::Other,
        pci_vid: Some(VIRTIO_GPIO_PCI_VENDOR),
        pci_did: Some(VIRTIO_GPIO_PCI_DEVICE),
        domain: narf_drivers::BoundKind::Other.default_domain(),
    });
    Ok(())
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-gpio-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_GPIO_PCI_VENDOR,
            device: VIRTIO_GPIO_PCI_DEVICE,
        },
        probe,
    });
}

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_virtio_gpio_wire() -> TestResult {
        // SET_VALUE pin 0x0102 = 1.
        if encode_request(MSG_SET_VALUE, 0x0102, 1) != [0x05, 0x00, 0x02, 0x01, 1, 0, 0, 0] {
            return TestResult::Fail("set_value request wire bytes wrong");
        }
        // GET_DIRECTION pin 3, value unused.
        if encode_request(MSG_GET_DIRECTION, 3, 0) != [0x02, 0x00, 3, 0, 0, 0, 0, 0] {
            return TestResult::Fail("get_direction request wire bytes wrong");
        }
        if encode_irq_request(0x0102) != [0x02, 0x01] {
            return TestResult::Fail("irq request wire bytes wrong");
        }
        // Trigger/polarity mapping (ACPI polarity: 0 high, 1 low, 2 both).
        let cases = [
            (false, 0, IRQ_TYPE_EDGE_RISING),
            (false, 1, IRQ_TYPE_EDGE_FALLING),
            (false, 2, IRQ_TYPE_EDGE_BOTH),
            (true, 0, IRQ_TYPE_LEVEL_HIGH),
            (true, 1, IRQ_TYPE_LEVEL_LOW),
        ];
        for (level, polarity, want) in cases {
            let got = irq_type_for(GpioIrqConfig {
                level_triggered: level,
                polarity,
            });
            if got != want {
                return TestResult::Fail("irq type mapping wrong");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio/gpio_pci", smoke_virtio_gpio_wire);

    fn smoke_virtio_gpio_names_parse() -> TestResult {
        let names = parse_line_names(b"led\0button\0\0", 3);
        if names != ["led", "button", ""] {
            return TestResult::Fail("line names parse wrong");
        }
        // Short stream: missing tail is empty, not a panic.
        let names = parse_line_names(b"only\0", 3);
        if names != ["only", "", ""] {
            return TestResult::Fail("short line names parse wrong");
        }
        // Unterminated stream: no name is invented from the tail.
        let names = parse_line_names(b"unterminated", 2);
        if names != ["", ""] {
            return TestResult::Fail("unterminated line names parse wrong");
        }
        let mut field = [0u8; 32];
        field[..4].copy_from_slice(b"vgio");
        if parse_config_name(&field) != "vgio" {
            return TestResult::Fail("config name parse wrong");
        }
        if parse_config_name(&[0u8; 32]) != "virtio-gpio" {
            return TestResult::Fail("empty config name fallback wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio/gpio_pci", smoke_virtio_gpio_names_parse);
}
