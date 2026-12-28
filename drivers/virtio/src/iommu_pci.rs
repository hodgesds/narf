// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: separate requester IOVAs from the owned CPU mapping.

//! virtio-iommu over modern virtio-PCI transport (VirtIO 1.2 §5.16).
//!   <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>
//!
//! PCI match (1AF4:1057), config decode, and the requests that
//! make the device the [`narf_io::iommu::IommuHw`] of the other devices' DMA.

extern crate alloc;

pub(crate) mod events;
pub(crate) mod requests;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::pci::{
    discover, enable_msix_queue, map_cap, VirtioCaps, VirtioPciError, VirtioRegion,
    CC_DEVICE_STATUS, CC_NUM_QUEUES, CC_QUEUE_SELECT, CC_QUEUE_SIZE,
};
use crate::queue::{Virtqueue, VirtqueueLayout};
use crate::{
    VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
};

use events::EventQueue;
pub use events::Fault;
use requests::RequestQueue;
pub use requests::{
    IommuOp, ReqAttach, ReqDetach, ReqMap, ReqProbe, ReqUnmap, STATUS_INVAL, STATUS_IOERR,
    STATUS_NOENT, STATUS_OK,
};

/// PCI vendor / device id for virtio-iommu (VirtIO 1.2 §5.16, §4.1.2).
pub const VIRTIO_IOMMU_PCI_VENDOR: u16 = 0x1AF4;
pub const VIRTIO_IOMMU_PCI_DEVICE: u16 = 0x1057;

/// Feature bits (VirtIO 1.2 §5.16.3).
pub const VIRTIO_IOMMU_F_INPUT_RANGE: u64 = 0;
pub const VIRTIO_IOMMU_F_DOMAIN_RANGE: u64 = 1;
pub const VIRTIO_IOMMU_F_MAP_UNMAP: u64 = 2;
pub const VIRTIO_IOMMU_F_BYPASS: u64 = 3;
pub const VIRTIO_IOMMU_F_PROBE: u64 = 4;
pub const VIRTIO_IOMMU_F_MMIO: u64 = 5;
pub const VIRTIO_IOMMU_F_BYPASS_CONFIG: u64 = 6;
/// The queue on which the device reports faults (VirtIO 1.2 §5.13.2).
const EVENT_QUEUE: u16 = 1;
/// Attach flag: endpoint bypasses translation.
pub const VIRTIO_IOMMU_ATTACH_F_BYPASS: u32 = 1 << 0;
/// Map flags.
pub const VIRTIO_IOMMU_MAP_F_READ: u32 = 1 << 0;
pub const VIRTIO_IOMMU_MAP_F_WRITE: u32 = 1 << 1;
pub const VIRTIO_IOMMU_MAP_F_MMIO: u32 = 1 << 2;

/// virtio-iommu device-specific config (VirtIO 1.2 §5.16.4).
///
/// Wire layout (all LE):
///   +0x00 page_size_mask   : u64
///   +0x08 input_range.start: u64
///   +0x10 input_range.end  : u64
///   +0x18 domain_range.start: u32
///   +0x1C domain_range.end : u32
///   +0x20 probe_size       : u32
///   +0x24 bypass           : u8 (F_BYPASS_CONFIG) + reserved[7]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IommuDeviceConfig {
    /// `bypass` config byte (@0x24, F_BYPASS_CONFIG): 1 = endpoints
    /// not attached to a domain bypass translation. The field is in
    /// effect whenever the feature is offered, negotiated or not.
    pub bypass: u8,
    pub page_size_mask: u64,
    pub input_range_start: u64,
    pub input_range_end: u64,
    pub domain_range_start: u32,
    pub domain_range_end: u32,
    pub probe_size: u32,
}

impl IommuDeviceConfig {
    /// Wire-size of the device-specific config region, including
    /// the `bypass` byte and its reserved tail. (This was 0x24,
    /// which truncated the config exactly before `bypass`, so the
    /// decoded value was always 0 and the bypass check below could
    /// never fire.)
    pub const WIRE_SIZE: usize = 0x28;
    /// Shortest config a pre-F_BYPASS_CONFIG device may present
    /// (through `probe_size`); its `bypass` decodes as 0.
    pub const MIN_WIRE_SIZE: usize = 0x24;

    /// Decode a §5.16.4 device-cfg blob (LE). Returns `None` if the
    /// caller's slice is shorter than `MIN_WIRE_SIZE`.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::MIN_WIRE_SIZE {
            return None;
        }
        let r64 = |o: usize| u64::from_le_bytes(bytes[o..o + 8].try_into().unwrap());
        let r32 = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap());
        Some(Self {
            bypass: bytes.get(0x24).copied().unwrap_or(0),
            page_size_mask: r64(0x00),
            input_range_start: r64(0x08),
            input_range_end: r64(0x10),
            domain_range_start: r32(0x18),
            domain_range_end: r32(0x1C),
            probe_size: r32(0x20),
        })
    }

    /// Encode in §5.16.4 wire form. Round-trip with `decode`.
    pub fn encode(&self) -> [u8; Self::WIRE_SIZE] {
        let mut b = [0u8; Self::WIRE_SIZE];
        b[0x00..0x08].copy_from_slice(&self.page_size_mask.to_le_bytes());
        b[0x08..0x10].copy_from_slice(&self.input_range_start.to_le_bytes());
        b[0x10..0x18].copy_from_slice(&self.input_range_end.to_le_bytes());
        b[0x18..0x1C].copy_from_slice(&self.domain_range_start.to_le_bytes());
        b[0x1C..0x20].copy_from_slice(&self.domain_range_end.to_le_bytes());
        b[0x20..0x24].copy_from_slice(&self.probe_size.to_le_bytes());
        b[0x24] = self.bypass;
        b
    }
}

/// Whether endpoints nobody attached can still reach guest-physical
/// memory: the legacy F_BYPASS feature negotiated (its whole
/// meaning is unattached-endpoint bypass), or the F_BYPASS_CONFIG
/// `bypass` byte set — which is in effect whenever the feature is
/// offered, so it is checked whether or not it was negotiated.
pub fn unattached_bypass(negotiated: u64, bypass: u8) -> bool {
    negotiated & (1u64 << VIRTIO_IOMMU_F_BYPASS) != 0 || bypass != 0
}

/// How many bits a DMA address may have behind this device, or `None` if it
/// cannot be the backend of the DMA domains: those map single 4 KiB pages at
/// any address from the second page on, below 4 GiB at least, and number
/// themselves from 1 with 16 bits (Linux `viommu_probe` takes the same fields
/// as `pgsize_bitmap`, `geometry` and `first_domain`..`last_domain`).
pub fn usable_iova_bits(negotiated: u64, config: &IommuDeviceConfig) -> Option<u8> {
    let has = |feature: u64| negotiated & (1u64 << feature) != 0;
    // The lowest bit set is the smallest page.
    if !has(VIRTIO_IOMMU_F_MAP_UNMAP) || config.page_size_mask & 0x1fff == 0 {
        return None;
    }
    if has(VIRTIO_IOMMU_F_DOMAIN_RANGE)
        && (config.domain_range_start > 1 || config.domain_range_end < u32::from(u16::MAX))
    {
        return None;
    }
    let widest = narf_io::iommu::PT_IOVA_BITS;
    if !has(VIRTIO_IOMMU_F_INPUT_RANGE) {
        return Some(widest);
    }
    if config.input_range_start > 0x1000 {
        return None;
    }
    let bits = match config.input_range_end.checked_add(1) {
        Some(size) => size.checked_ilog2()? as u8,
        None => u64::BITS as u8,
    };
    (bits >= 32).then_some(bits.min(widest))
}

/// How many bytes the properties of an endpoint take, or 0 for a device that
/// has none to tell (Linux `viommu->probe_size`).
fn probe_size(negotiated: u64, config: &IommuDeviceConfig) -> u32 {
    if negotiated & (1u64 << VIRTIO_IOMMU_F_PROBE) != 0 {
        config.probe_size
    } else {
        0
    }
}

/// Read the §5.16.4 device-specific config out of the mapped Device cap.
///
/// # Safety
/// `region` must be the live Device-cfg cap window for a virtio-iommu
/// PCI device, exclusively owned by the caller.
pub unsafe fn read_device_config(
    region: &VirtioRegion,
) -> Result<IommuDeviceConfig, VirtioPciError> {
    if (region.length as usize) < IommuDeviceConfig::MIN_WIRE_SIZE {
        return Err(VirtioPciError::NoCommonCfg);
    }
    // Read through the `bypass` byte when the region carries it; a
    // shorter (pre-F_BYPASS_CONFIG) region decodes bypass as 0.
    let want = (region.length as usize).min(IommuDeviceConfig::WIRE_SIZE);
    let mut buf = [0u8; IommuDeviceConfig::WIRE_SIZE];
    // SAFETY: caller-asserted; offsets bounded above.
    unsafe {
        for (i, slot) in buf.iter_mut().take(want).enumerate() {
            *slot = region.read8(i as u64);
        }
    }
    IommuDeviceConfig::decode(&buf[..want]).ok_or(VirtioPciError::NoCommonCfg)
}

/// Probed virtio-iommu controller: the live transport regions, the request
/// queue and the event queue.
pub struct VirtioIommuPci {
    pub config: IommuDeviceConfig,
    pub negotiated: u64,
    common: VirtioRegion,
    notify: VirtioRegion,
    notify_off_multiplier: u32,
    /// Locked to look at the queue, never to wait for the device.
    requestq: IrqSafeSpinLock<RequestQueue>,
    eventq: IrqSafeSpinLock<EventQueue>,
    _q_buf: DmaBuffer,
    _eq_buf: DmaBuffer,
    request_notify_off: u16,
    event_notify_off: u16,
    /// Fires when the device has reported a fault.
    pub irq_vector: Option<u8>,
    msix: Option<narf_bus::MsixTable>,
    pub ready: bool,
}

impl core::fmt::Debug for VirtioIommuPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioIommuPci")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl VirtioIommuPci {
    /// Full bring-up: walk caps, reset, negotiate VERSION_1,
    /// program both virtqueues, set DRIVER_OK.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg-space exclusively for
    /// the duration of bring_up.
    pub unsafe fn bring_up(
        device: &BusDevice,
        _cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Self, VirtioPciError> {
        let dma = crate::pci::configure_dma(device)?;
        // SAFETY: bounded cap-list walk.
        let caps: VirtioCaps = unsafe { discover(device) }?;
        let device_cap = caps.device_cfg.ok_or(VirtioPciError::NoCommonCfg)?;
        // SAFETY: caller-owned BAR.
        let common = unsafe { map_cap(device, &caps.common) }?;
        // SAFETY: same.
        let notify = unsafe { map_cap(device, &caps.notify) }?;
        // SAFETY: same.
        let device_region = unsafe { map_cap(device, &device_cap) }?;
        let notify_off_multiplier = caps.notify.notify_off_multiplier;

        // Shared transport bring-up (#4102): reset+wait, ACK/DRIVER,
        // VERSION_1 + ACCESS_PLATFORM + EVENT_IDX when offered, plus
        // the implemented class features (#4106) — ranges (config
        // decode), map/unmap, the properties of an endpoint, MMIO map
        // flag and bypass config; FEATURES_OK verified, FAILED on
        // rejection.
        // F_BYPASS is deliberately not accepted: negotiating it
        // means every unattached endpoint bypasses translation,
        // which is the opposite of the blocking default per-domain
        // mode requires. Per-endpoint bypass attach is the
        // F_BYPASS_CONFIG flag, not the legacy feature.
        // SAFETY: caller-owned device.
        let negotiated = unsafe {
            crate::pci::bring_up(
                &common,
                (1u64 << VIRTIO_IOMMU_F_INPUT_RANGE)
                    | (1u64 << VIRTIO_IOMMU_F_DOMAIN_RANGE)
                    | (1u64 << VIRTIO_IOMMU_F_MAP_UNMAP)
                    | (1u64 << VIRTIO_IOMMU_F_PROBE)
                    | (1u64 << VIRTIO_IOMMU_F_MMIO)
                    | (1u64 << VIRTIO_IOMMU_F_BYPASS_CONFIG),
            )
        }?;
        let event_idx = negotiated & (1u64 << crate::pci::VIRTIO_RING_F_EVENT_IDX) != 0;

        // SAFETY: same.
        let n_q = unsafe { common.read16(CC_NUM_QUEUES) };
        if n_q < 2 {
            return Err(VirtioPciError::NoQueues);
        }

        // SAFETY: same.
        let config = unsafe { read_device_config(&device_region) }?;
        let probe_size = probe_size(negotiated, &config);
        if probe_size > requests::MAX_PROBE_SIZE {
            // What its endpoints reserve could not be read.
            return Err(VirtioPciError::RequestTooLarge);
        }

        // Queue 0 = requestq, queue 1 = eventq.
        let (q_buf, mut requestq, request_notify_off) =
            // SAFETY: identity-mapped MMIO.
            unsafe { setup_queue(&dma, &common, 0) }?;
        let (eq_buf, mut eventq, event_notify_off) =
            // SAFETY: same.
            unsafe { setup_queue(&dma, &common, EVENT_QUEUE) }?;

        requestq.set_event_idx(event_idx);
        eventq.set_event_idx(event_idx);
        // Nothing may fail once the device is live: it would go on using
        // freed rings.
        let pool_len = requests::POOL_LEN + requests::probe_area(probe_size);
        let pool = narf_io::dma_alloc_coherent(&dma, pool_len, DomainId::MEMORY_MGR)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let event_pool = narf_io::dma_alloc_coherent(&dma, events::POOL_LEN, DomainId::MEMORY_MGR)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        // SAFETY: identity-mapped MMIO.
        unsafe {
            common.write8(
                CC_DEVICE_STATUS,
                (VIRTIO_STATUS_ACKNOWLEDGE
                    | VIRTIO_STATUS_DRIVER
                    | VIRTIO_STATUS_FEATURES_OK
                    | VIRTIO_STATUS_DRIVER_OK) as u8,
            );
        }

        let me = Self {
            config,
            negotiated,
            common,
            notify,
            notify_off_multiplier,
            requestq: IrqSafeSpinLock::new(RequestQueue::new(requestq, pool, probe_size)),
            eventq: IrqSafeSpinLock::new(EventQueue::new(eventq, event_pool)),
            _q_buf: q_buf,
            _eq_buf: eq_buf,
            request_notify_off,
            event_notify_off,
            irq_vector: None,
            msix: None,
            ready: true,
        };
        me.notify_events();
        Ok(me)
    }

    /// Bind the event queue to an MSI-X vector, for [`spawn_event_pump`] to
    /// wait on. The request queue has none: its submitters poll, as in Linux.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg-space exclusively.
    pub unsafe fn enable_msix(
        &mut self,
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<u8, VirtioPciError> {
        // SAFETY: caller-asserted.
        let (v, table) = unsafe { enable_msix_queue(&self.common, cap, device, EVENT_QUEUE)? };
        self.irq_vector = Some(v);
        self.msix = Some(table);
        Ok(v)
    }

    /// Send one request, wait for the device and return the status it wrote
    /// (Linux `viommu_send_req_sync`).
    fn submit_request(&self, request: &[u8]) -> Result<u8, VirtioPciError> {
        self.exchange(|queue| queue.send(request), RequestQueue::take)
    }

    /// The addresses that `endpoint` may not use for DMA. The list is empty
    /// for a device that has no way to tell.
    pub fn probe_endpoint(
        &self,
        endpoint: u32,
    ) -> Result<Vec<narf_io::iommu::ReservedRange>, VirtioPciError> {
        let probe_size = probe_size(self.negotiated, &self.config);
        if probe_size == 0 {
            return Ok(Vec::new());
        }
        let mut properties = alloc::vec![0u8; probe_size as usize];
        let status = self.exchange(
            |queue| queue.send_probe(endpoint),
            |queue, slot| queue.take_probe(slot, &mut properties),
        )?;
        let unusable = VirtioPciError::UnexpectedResponse(u32::from(status));
        if status != STATUS_OK {
            return Err(unusable);
        }
        requests::reserved_ranges(&properties).ok_or(unusable)
    }

    /// Put a request on the queue with `send`, wait for the device, and get
    /// its answer with `take`.
    fn exchange(
        &self,
        mut send: impl FnMut(&mut RequestQueue) -> Option<usize>,
        mut take: impl FnMut(&mut RequestQueue, usize) -> Option<u8>,
    ) -> Result<u8, VirtioPciError> {
        let deadline = narf_time::Deadline::after_ms(1_000);
        let slot = poll(|| send(&mut self.requestq.lock()), deadline)
            .ok_or(VirtioPciError::CompletionTimeout)?;
        let off = u64::from(self.request_notify_off) * u64::from(self.notify_off_multiplier);
        // SAFETY: the notify window and the queue's offset in it came from the
        // device's capabilities.
        unsafe { self.notify.write16(off, 0) };
        let status = poll(|| take(&mut self.requestq.lock(), slot), deadline);
        if status.is_none() {
            self.requestq.lock().abandon(slot);
        }
        status.ok_or(VirtioPciError::CompletionTimeout)
    }

    pub fn attach(&self, domain: u32, endpoint: u32) -> Result<u8, VirtioPciError> {
        let request = ReqAttach {
            domain,
            endpoint,
            flags: 0,
        };
        self.submit_request(&request.encode())
    }
    /// Attach with bypass (the ATTACH flag under F_BYPASS_CONFIG);
    /// refused when that feature was not negotiated. The legacy
    /// F_BYPASS feature is never negotiated (see `bring_up`).
    pub fn attach_bypass(&self, domain: u32, endpoint: u32) -> Result<u8, VirtioPciError> {
        if self.negotiated & (1u64 << VIRTIO_IOMMU_F_BYPASS_CONFIG) == 0 {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let request = ReqAttach {
            domain,
            endpoint,
            flags: VIRTIO_IOMMU_ATTACH_F_BYPASS,
        };
        self.submit_request(&request.encode())
    }
    pub fn detach(&self, domain: u32, endpoint: u32) -> Result<u8, VirtioPciError> {
        let r = ReqDetach { domain, endpoint }.encode();
        self.submit_request(&r)
    }
    pub fn map(
        &self,
        domain: u32,
        virt_start: u64,
        virt_end: u64,
        phys_start: u64,
        map_flags: u32,
    ) -> Result<u8, VirtioPciError> {
        if self.negotiated & (1u64 << VIRTIO_IOMMU_F_MAP_UNMAP) == 0 {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        if map_flags & VIRTIO_IOMMU_MAP_F_MMIO != 0
            && self.negotiated & (1u64 << VIRTIO_IOMMU_F_MMIO) == 0
        {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let r = ReqMap {
            domain,
            virt_start,
            virt_end,
            phys_start,
            flags: map_flags,
        }
        .encode();
        self.submit_request(&r)
    }
    pub fn unmap(&self, domain: u32, virt_start: u64, virt_end: u64) -> Result<u8, VirtioPciError> {
        let r = ReqUnmap {
            domain,
            virt_start,
            virt_end,
        }
        .encode();
        self.submit_request(&r)
    }

    /// The next fault the device reported, if there is one.
    pub fn take_fault(&self) -> Option<Fault> {
        self.eventq.lock().take()
    }

    /// Tell the device that event buffers were posted, if it wants to know.
    fn notify_events(&self) {
        if self.eventq.lock().needs_kick() {
            let off = u64::from(self.event_notify_off) * u64::from(self.notify_off_multiplier);
            // SAFETY: the notify window and the queue's offset in it came from
            // the device's capabilities.
            unsafe { self.notify.write16(off, EVENT_QUEUE) };
        }
    }
}

/// Ask `look` until it answers or `deadline` passes, with nothing else run in
/// between. DMA is mapped with spin locks held and interrupts off, where Linux
/// polls the queue under `request_lock` too, and a sleep pump or timer run here
/// (`responsive_spin_until`) could itself want a mapping.
fn poll<T>(mut look: impl FnMut() -> Option<T>, deadline: narf_time::Deadline) -> Option<T> {
    loop {
        // Before the look, so that the last one is after the deadline.
        let last = deadline.expired();
        let found = look();
        if found.is_some() || last {
            return found;
        }
        // A CPU with interrupts off takes no TLB-shootdown IPI.
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
}

/// Helper: select queue `idx`, allocate 4 KiB backing page,
/// program addresses, enable. Same shape as console_pci's helper.
unsafe fn setup_queue(
    dma: &DmaDevice,
    common: &VirtioRegion,
    idx: u16,
) -> Result<(DmaBuffer, Virtqueue, u16), VirtioPciError> {
    // SAFETY: identity-mapped MMIO.
    let qsize_max = unsafe {
        common.write16(CC_QUEUE_SELECT, idx);
        common.read16(CC_QUEUE_SIZE)
    };
    if qsize_max == 0 {
        return Err(VirtioPciError::QueueTooSmall);
    }
    let qsize = qsize_max.min(64).next_power_of_two() / 2;
    let qsize = if qsize == 0 { 4 } else { qsize.min(qsize_max) };
    let buf = narf_io::dma_alloc_coherent(dma, 4096, DomainId::MEMORY_MGR)
        .map_err(|_| VirtioPciError::BarMapFailed)?;
    let layout = VirtqueueLayout::new(qsize, &buf).ok_or(VirtioPciError::QueueTooSmall)?;
    // Shared queue-setup helper (#4102): size clamp already done
    // above; programming, NO_VECTOR and enable are the core's.
    // SAFETY: identity-mapped MMIO; layout over buf.
    let notify_off = unsafe { crate::pci::setup_queue(common, idx, &layout, 0xFFFF) }?;
    // SAFETY: Virtqueue::new wipes the layout regions.
    let q = unsafe { Virtqueue::new(layout) };
    Ok((buf, q, notify_off))
}

static CONTROLLER: IrqSafeSpinLock<Option<Arc<VirtioIommuPci>>> = IrqSafeSpinLock::new(None);

/// Probe entry — installed via `bus::register_pci_driver`.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLER.lock().is_some() {
        return Ok(());
    }
    // Snapshot before bring-up allocates this device's own queues:
    // the late-flip guard must measure DMA addresses other devices
    // already hold, not the IOMMU's own queue buffers (which the
    // host reaches untranslated — an endpoint is not behind
    // itself).
    let identity_issued_before = narf_io::iommu::identity_dma_issued();
    // Fail-closed entry: with no silicon backend `init` entered
    // Blocked, which would also block this endpoint — the one
    // device that can lift the block, and which is not behind
    // itself. Claim the single backend bring-up window; a second
    // claimant (or a claim spent by an earlier failure) is refused.
    let claimed = narf_io::iommu::mode() == narf_io::iommu::IommuMode::Blocked;
    if claimed {
        let bdf = match device.kind {
            narf_bus::BusKind::Pcie { addr, .. } if addr.segment == 0 => {
                narf_io::iommu::Bdf::new(addr.bus, addr.device, addr.function)
            }
            _ => return Err(narf_bus::ProbeError::BadDevice),
        };
        if !narf_io::iommu::claim_backend_bringup(bdf) {
            return Err(narf_bus::ProbeError::BadDevice);
        }
    }
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| {
        if claimed {
            narf_io::iommu::release_backend_bringup();
        }
        narf_bus::ProbeError::BadDevice
    })?;
    // SAFETY: caller-authority over the device.
    let mut dev = match unsafe { VirtioIommuPci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => {
            if claimed {
                narf_io::iommu::release_backend_bringup();
                let _ = narf_bus::pci::clear_command(&cap, &device, narf_bus::pci::cmd::BUS_MASTER);
            }
            return Err(narf_bus::ProbeError::BadDevice);
        }
    };
    // SAFETY: same.
    let _ = unsafe { dev.enable_msix(&cap, &device) };
    let usable = usable_iova_bits(dev.negotiated, &dev.config).is_some();
    *CONTROLLER.lock() = Some(Arc::new(dev));
    if usable {
        // Under the boot policy: a silicon backend may already own
        // per-domain mode and `iommu=pt` keeps DMA identity — in
        // each case this stays a plain virtio-iommu driver. But if
        // this probe claimed the fail-closed bring-up window, the
        // flip is the whole point: failure parks the function and
        // fails the probe rather than leaving an identity-DMA
        // endpoint behind a Blocked mode.
        let outcome =
            narf_io::iommu::enable_per_domain_if_requested(&BACKEND, identity_issued_before);
        if claimed {
            narf_io::iommu::release_backend_bringup();
            if !matches!(
                outcome,
                narf_io::iommu::PerDomainOptIn::Enabled
                    | narf_io::iommu::PerDomainOptIn::AlreadyPerDomain
            ) {
                withdraw(&cap, &device);
                return Err(narf_bus::ProbeError::BadDevice);
            }
        }
    } else if claimed {
        // No map/unmap feature, or ranges that the DMA domains do not
        // fit in: this endpoint cannot become the backend, so the claim
        // must not leave it DMAing identity.
        narf_io::iommu::release_backend_bringup();
        withdraw(&cap, &device);
        return Err(narf_bus::ProbeError::BadDevice);
    }
    Ok(())
}

/// Take back a controller that cannot become the backend: stop the device,
/// then free its queues, with nothing locked.
fn withdraw(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) {
    let dev = CONTROLLER.lock().take();
    if let Some(dev) = &dev {
        // SAFETY: the live common-cfg window of the device this driver owns.
        unsafe { dev.common.write8(CC_DEVICE_STATUS, 0) };
    }
    let _ = narf_bus::pci::clear_command(cap, device, narf_bus::pci::cmd::BUS_MASTER);
}

/// Faults that are printed in one [`FAULT_WINDOW_MS`], as with Linux
/// `dev_err_ratelimited`: a device that goes on with refused DMA reports every
/// access.
const FAULTS_PER_WINDOW: u32 = 10;
const FAULT_WINDOW_MS: u64 = 5_000;

/// Start the task that prints the DMA faults the device reports (Linux
/// `viommu_event_handler`). Declared MEMORY_MGR, as the device's memory.
pub fn spawn_event_pump() {
    let Some(dev) = CONTROLLER.lock().clone() else {
        return;
    };
    narf_scheduler::spawn_stackful_in_domain(
        async move {
            let mut window = narf_time::Deadline::after_ms(FAULT_WINDOW_MS);
            let (mut printed, mut suppressed) = (0, 0u32);
            loop {
                // Before the queue is read, so that no interrupt is missed.
                let interrupt = dev.irq_vector.map(narf_interrupts::wait_for_irq);
                // A device that reports without end gets no CPU to itself.
                let mut more = true;
                for _ in 0..64 {
                    let Some(fault) = dev.take_fault() else {
                        more = false;
                        break;
                    };
                    if window.expired() {
                        if suppressed != 0 {
                            let _ = writeln!(
                                narf_console::Writer,
                                "virtio-iommu: {suppressed} faults suppressed"
                            );
                        }
                        window = narf_time::Deadline::after_ms(FAULT_WINDOW_MS);
                        (printed, suppressed) = (0, 0);
                    }
                    if printed < FAULTS_PER_WINDOW {
                        printed += 1;
                        let _ = writeln!(narf_console::Writer, "virtio-iommu: {fault}");
                    } else {
                        suppressed += 1;
                    }
                }
                dev.notify_events();
                if more {
                    narf_scheduler::yield_now().await;
                    continue;
                }
                match interrupt {
                    Some(interrupt) => {
                        interrupt.await;
                    }
                    None => narf_time::sleep_ms(1_000).await,
                }
            }
        },
        DomainId::MEMORY_MGR,
    );
}

/// Register the driver with the bus-level match table.
pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-iommu-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_IOMMU_PCI_VENDOR,
            device: VIRTIO_IOMMU_PCI_DEVICE,
        },
        probe,
    });
}

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

/// Run `f` on the device. No lock is held meanwhile: a request waits for the
/// device, and other devices' DMA is mapped through it at the same time.
pub fn with_controller<R>(f: impl FnOnce(&VirtioIommuPci) -> R) -> Option<R> {
    let dev = CONTROLLER.lock().clone()?;
    Some(f(&dev))
}

/// DMA backend wiring (#4106): virtio-iommu as the per-domain
/// `IommuHw` backend, so other devices' DMA domains map through
/// this device (Linux `drivers/iommu/virtio-iommu.c`). Endpoint
/// ids are PCI BDFs. Registered at probe when F_MAP_UNMAP was
/// negotiated and no silicon backend already owns per-domain mode.
#[derive(Debug)]
pub struct VirtioIommuBackend;

static BACKEND: VirtioIommuBackend = VirtioIommuBackend;

fn status_ok(status: Result<u8, VirtioPciError>) -> Result<(), narf_io::IoError> {
    match status {
        Ok(STATUS_OK) => Ok(()),
        // The device may still carry it out.
        Err(VirtioPciError::CompletionTimeout) => Err(narf_io::IoError::Timeout),
        _ => Err(narf_io::IoError::NotMapped),
    }
}

impl narf_io::iommu::IommuHw for VirtioIommuBackend {
    fn name(&self) -> &'static str {
        "virtio-iommu"
    }
    fn format(&self) -> narf_io::iommu::PageTableFormat {
        narf_io::iommu::PageTableFormat::Virtio
    }
    fn coherent_walk(&self) -> bool {
        true
    }
    fn iova_bits(&self) -> u8 {
        with_controller(|c| usable_iova_bits(c.negotiated, &c.config))
            .flatten()
            .unwrap_or(32)
    }
    /// The device frees a domain with its last endpoint.
    fn holds_mappings(&self) -> bool {
        true
    }
    fn reserved_ranges(
        &self,
        bdf: narf_io::iommu::Bdf,
    ) -> Result<Vec<narf_io::iommu::ReservedRange>, narf_io::IoError> {
        with_controller(|c| c.probe_endpoint(u32::from(bdf.raw())))
            .ok_or(narf_io::IoError::NotMapped)?
            .map_err(|error| match error {
                VirtioPciError::CompletionTimeout => narf_io::IoError::Timeout,
                _ => narf_io::IoError::NotMapped,
            })
    }
    /// The page that takes the interrupt messages of `bdf`, if they are
    /// translated like its other writes (Linux `viommu_get_resv_regions`, which
    /// adds a software-mapped window for an endpoint without one of its own).
    /// It keeps its physical address, which the messages are sent to.
    fn direct_mappings(&self, bdf: narf_io::iommu::Bdf) -> Vec<narf_io::iommu::DirectMapping> {
        let Some(page) = msi_doorbell_page().filter(|_| msi_doorbell_works()) else {
            return Vec::new();
        };
        let bypassed = self
            .reserved_ranges(bdf)
            .is_ok_and(|ranges| ranges.iter().any(|range| range.msi));
        if bypassed {
            return Vec::new();
        }
        alloc::vec![narf_io::iommu::DirectMapping {
            start: page,
            end: page + 0x1000,
            perms: narf_io::iommu::IommuPerms::WRITE,
        }]
    }
    fn attach(
        &self,
        bdf: narf_io::iommu::Bdf,
        domain_id: u16,
        _root: u64,
        _levels: u8,
    ) -> Result<(), narf_io::IoError> {
        with_controller(|c| status_ok(c.attach(u32::from(domain_id), u32::from(bdf.raw()))))
            .unwrap_or(Err(narf_io::IoError::NotMapped))
    }
    fn block_unattached(&self) -> Result<(), narf_io::IoError> {
        // Endpoints nobody attached must not bypass. A device that
        // defaults to bypass cannot provide blocking, so refuse to
        // enter per-domain mode on it (fail closed). The check is
        // `unattached_bypass`, not "bypass byte set and feature
        // negotiated": the byte is in effect whenever offered, and
        // the legacy F_BYPASS feature is itself unattached bypass.
        with_controller(|c| {
            if unattached_bypass(c.negotiated, c.config.bypass) {
                Err(narf_io::IoError::DomainMismatch)
            } else {
                Ok(())
            }
        })
        .unwrap_or(Err(narf_io::IoError::NotMapped))
    }
    fn detach(&self, bdf: narf_io::iommu::Bdf, domain_id: u16) -> Result<(), narf_io::IoError> {
        with_controller(|c| status_ok(c.detach(u32::from(domain_id), u32::from(bdf.raw()))))
            .unwrap_or(Err(narf_io::IoError::NotMapped))
    }
    fn flush_iotlb(&self, _domain_id: u16, _iova: u64, _len: u64) -> Result<(), narf_io::IoError> {
        // UNMAP already invalidates on the device.
        Ok(())
    }
    fn map_range(
        &self,
        domain_id: u16,
        iova: u64,
        phys: u64,
        len: u64,
        perms: narf_io::iommu::IommuPerms,
    ) -> Result<(), narf_io::IoError> {
        status_ok(map_range(domain_id, iova, phys, len, perms))
    }
    fn map_range_again(
        &self,
        domain_id: u16,
        iova: u64,
        phys: u64,
        len: u64,
        perms: narf_io::iommu::IommuPerms,
    ) -> Result<(), narf_io::IoError> {
        match map_range(domain_id, iova, phys, len, perms) {
            // There is a mapping in the range, and it can only be this one:
            // the domain's addresses are given out once.
            Ok(STATUS_INVAL) => Ok(()),
            status => status_ok(status),
        }
    }
    fn unmap_range(&self, domain_id: u16, iova: u64, len: u64) -> Result<(), narf_io::IoError> {
        let status = with_controller(|c| {
            c.unmap(
                u32::from(domain_id),
                iova,
                iova.saturating_add(len).saturating_sub(1),
            )
        });
        match status {
            // The device freed the domain with its last endpoint, and the
            // mapping with it.
            Some(Ok(STATUS_NOENT)) => Ok(()),
            Some(status) => status_ok(status),
            None => Err(narf_io::IoError::NotMapped),
        }
    }
}

/// Send the MAP request of [`narf_io::iommu::IommuHw::map_range`].
fn map_range(
    domain_id: u16,
    iova: u64,
    phys: u64,
    len: u64,
    perms: narf_io::iommu::IommuPerms,
) -> Result<u8, VirtioPciError> {
    with_controller(|c| {
        let mut flags = 0;
        if perms.read() {
            flags |= VIRTIO_IOMMU_MAP_F_READ;
        }
        if perms.write() {
            flags |= VIRTIO_IOMMU_MAP_F_WRITE;
        }
        if msi_doorbell_page() == Some(phys) && c.negotiated & (1u64 << VIRTIO_IOMMU_F_MMIO) != 0 {
            flags |= VIRTIO_IOMMU_MAP_F_MMIO;
        }
        c.map(
            u32::from(domain_id),
            iova,
            iova.saturating_add(len).saturating_sub(1),
            phys,
            flags,
        )
    })
    .unwrap_or(Err(VirtioPciError::NoCommonCfg))
}

/// The physical page that a device writes its interrupt messages to, where
/// they are ordinary writes: the doorbell of the GIC's ITS. On x86_64 they go
/// to a window that no IOMMU translates.
#[cfg(target_arch = "aarch64")]
fn msi_doorbell_page() -> Option<u64> {
    Some(narf_interrupts::aarch64::its::doorbell_pa() & !0xfff)
}
#[cfg(not(target_arch = "aarch64"))]
fn msi_doorbell_page() -> Option<u64> {
    None
}

/// Whether anything takes the messages at [`msi_doorbell_page`].
#[cfg(target_arch = "aarch64")]
fn msi_doorbell_works() -> bool {
    narf_interrupts::aarch64::its::status().is_some()
}
#[cfg(not(target_arch = "aarch64"))]
fn msi_doorbell_works() -> bool {
    false
}

mod tests;
