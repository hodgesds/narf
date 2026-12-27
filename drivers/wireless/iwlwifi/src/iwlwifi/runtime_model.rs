// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Private software firmware fixture. Every DMA/MMIO address below belongs
//! to this fixture; no PCI configuration or physical device is accessed.
use super::*;
use alloc::boxed::Box;
use narf_bus::{
    BarKind, BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, MmioRegion, PcieAddr,
};
use narf_capabilities::{Cap, Write};

/// Ring slots of every RX queue in a fixture. Linux's counts (2048 to 8192,
/// `rx_rfh::CompletionFormat::rx_depth`) post 8 to 32 MiB per queue, and a
/// fixture has up to three queues, more than a small test guest can spare
/// late in a boot. The device side below reuses the ring as hardware
/// does, so the depth bounds only the packets the host has yet to drain. The
/// Linux depths themselves are covered by the `runtime_tests.rs` ring tests.
pub(in crate::iwlwifi) const RX_DEPTH: usize = 1024;
/// Initial write index of such a ring: the posted prefix, in groups of eight.
pub(in crate::iwlwifi) const RX_FREE_WRITE: u32 = (RX_DEPTH as u32 - 1) & !7;

/// Take the free descriptor in ring slot `index`, as the device does, and
/// return its buffer tag. The slot is cleared, so that taking it again before
/// the host has restocked it fails here instead of corrupting a packet.
///
/// # Safety
/// `free` is the live free ring of a fixture queue with `format`, `index` is
/// inside it, and no host access to the ring runs at the same time.
unsafe fn take_posted(format: rx_rfh::CompletionFormat, free: *mut u8, index: usize) -> u16 {
    let size = format.free_size();
    // SAFETY: the caller guarantees a live ring and an in-bounds slot; the
    // slots are 8-byte aligned.
    let tag = unsafe {
        let slot = free.add(index * size);
        let tag = u16::from_le(core::ptr::read_volatile(slot.cast::<u16>()));
        core::ptr::write_bytes(slot, 0, size);
        tag
    };
    // A Qu descriptor is the page address with the tag in its low 12 bits.
    let tag = if format == rx_rfh::CompletionFormat::Qu {
        tag & 0x0fff
    } else {
        tag
    };
    assert!(tag != 0, "fixture RX ring overrun");
    tag
}

/// Bounded device-side observation of bytes copied into real command/TX DMA.
/// Snapshots are recorded only after descriptor/doorbell publication, never
/// instead of it. No observer is installed on a physical transport.
#[derive(Clone, Debug)]
pub(in crate::iwlwifi) struct TxTrace(
    alloc::sync::Arc<narf_lib::sync::IrqSafeSpinLock<alloc::collections::VecDeque<Published>>>,
    alloc::sync::Arc<
        narf_lib::sync::IrqSafeSpinLock<alloc::collections::VecDeque<ReceiveFirmware>>,
    >,
);

#[derive(Debug)]
pub(in crate::iwlwifi) struct Published {
    pub queue: u16,
    pub pointer: u16,
    pub dma_base: u64,
    pub doorbell: u32,
    pub bytes: Vec<u8>,
    pub descriptor: [u8; 256],
}

impl TxTrace {
    pub(in crate::iwlwifi) fn published(
        &self,
        queue: u16,
        pointer: u16,
        body: &DmaBuffer,
        descriptors: &DmaBuffer,
        slot: usize,
        doorbell: u32,
    ) -> Result<(), &'static str> {
        // Read only CPU mappings of allocations the real queue still owns.
        // The observed descriptor supplies the byte extent; source encoder
        // slices are deliberately unavailable here. Never dereference a DMA
        // address, even when a corrupt descriptor points outside this owner.
        dma_barrier();
        let offset = slot.checked_mul(256).ok_or("private TFH slot overflow")?;
        let descriptor: [u8; 256] = descriptors
            .as_slice()
            .get(offset..offset.checked_add(256).ok_or("private TFH slot overflow")?)
            .ok_or("private TFH slot extent")?
            .try_into()
            .unwrap();
        let count = usize::from(u16::from_le_bytes(descriptor[..2].try_into().unwrap()));
        if !(1..=25).contains(&count) {
            return Err("private TFH transfer count");
        }
        let dma_base = body.dma_addr().raw();
        let mut extent = 0usize;
        for index in 0..count {
            let start = 2 + index * 10;
            let len = usize::from(u16::from_le_bytes(
                descriptor[start..start + 2].try_into().unwrap(),
            ));
            let address = u64::from_le_bytes(descriptor[start + 2..start + 10].try_into().unwrap());
            if len == 0 || dma_base.checked_add(extent as u64) != Some(address) {
                return Err("private TFH points outside retained DMA");
            }
            extent = extent.checked_add(len).ok_or("private TFH body overflow")?;
        }
        let bytes = body
            .as_slice()
            .get(..extent)
            .ok_or("private TFH exceeds retained DMA")?;
        let mut trace = self.0.lock();
        if trace.len() == 256 {
            return Err("private firmware observation overflow");
        }
        trace.push_back(Published {
            queue,
            pointer,
            dma_base,
            doorbell,
            bytes: bytes.to_vec(),
            descriptor,
        });
        Ok(())
    }
    /// Capture CPU views only from rings retained by the native Resources
    /// owner, after their native RFH configuration receipt. Its initial
    /// free index publishes the posted prefix. Observed DMA addresses
    /// are compared as integers, never converted into writable CPU views.
    pub(super) fn receive_queue(&self, queue: &ReceiveQueue) -> Result<(), &'static str> {
        let mut views = self.1.lock();
        if views.len() == 15 || views.iter().any(|view| view.queue == queue.id) {
            return Err("private additional RFH observation bound/duplicate");
        }
        views.push_back(ReceiveFirmware {
            queue: queue.id,
            dma: [
                queue.status.dma_addr().raw(),
                queue.free.dma_addr().raw(),
                queue.used.dma_addr().raw(),
            ],
            free_write: (queue.write & !7) as u32,
            buffers: queue
                .buffers
                .iter()
                .map(|buffer| buffer.as_mut_ptr() as usize)
                .collect(),
            free: queue.free.as_mut_ptr() as usize,
            used: queue.used.as_mut_ptr() as usize,
            status: queue.status.as_mut_ptr() as usize,
            depth: queue.depth as u16,
            next: 0,
            format: queue.format,
        });
        Ok(())
    }
    /// # Safety
    /// The fixture must keep the native Hardware/rings alive and serialize
    /// device injection with every host poll until this view is retired.
    pub(in crate::iwlwifi) unsafe fn take_receive_queue(
        &self,
        queue: u8,
    ) -> Option<ReceiveFirmware> {
        let mut views = self.1.lock();
        let index = views.iter().position(|view| view.queue == queue)?;
        views.remove(index)
    }
    pub(in crate::iwlwifi) fn take(&self) -> Option<Published> {
        self.0.lock().pop_front()
    }
}

#[derive(Debug)]
pub(in crate::iwlwifi) struct ReceiveFirmware {
    pub queue: u8,
    pub dma: [u64; 3], // actual retained status/free/used DMA identities
    pub free_write: u32,
    buffers: Vec<usize>,
    free: usize,
    used: usize,
    status: usize,
    depth: u16,
    next: u16, // ring slot, wrapped to the depth
    format: rx_rfh::CompletionFormat,
}
impl ReceiveFirmware {
    pub(in crate::iwlwifi) fn inject(
        &mut self,
        command: u8,
        group: u8,
        sequence: u16,
        payload: &[u8],
    ) {
        let index = usize::from(self.next);
        assert!(8 + payload.len() <= RX_BUFFER_BYTES);
        let mut header = [0; 8];
        boot_context::put32(&mut header, 0, payload.len() as u32 + 4);
        header[4] = command;
        header[5] = group;
        boot_context::put16(&mut header, 6, sequence);
        // SAFETY: the constructor's fixture contract keeps these actual CPU
        // allocation views live and excludes a concurrent host copy. The
        // slot is wrapped to the ring depth, its descriptor names a posted
        // buffer, and the complete copied extents are checked above.
        unsafe {
            let tag = take_posted(self.format, self.free as *mut u8, index);
            let buffer = self.buffers[usize::from(tag) - 1] as *mut u8;
            core::ptr::write_bytes(buffer, 0, RX_BUFFER_BYTES);
            core::ptr::copy_nonoverlapping(header.as_ptr(), buffer, 8);
            core::ptr::copy_nonoverlapping(payload.as_ptr(), buffer.add(8), payload.len());
            let tag_offset = if self.format == rx_rfh::CompletionFormat::Ax210 {
                4
            } else {
                0
            };
            core::ptr::write_volatile(
                (self.used as *mut u8)
                    .add(index * self.format.size() + tag_offset)
                    .cast::<u16>(),
                tag.to_le(),
            );
            dma_barrier();
            self.next = (self.next + 1) & (self.depth - 1);
            core::ptr::write_volatile((self.status as *mut u8).cast::<u16>(), self.next.to_le());
        }
    }
}

pub(in crate::iwlwifi) struct Firmware {
    _registers: Box<[u32]>,
    buffers: Vec<*mut u8>,
    free: *mut u8,
    used: *mut u8,
    status: *mut u8,
    depth: u16,
    next: u16, // ring slot, wrapped to the depth
    format: rx_rfh::CompletionFormat,
}
impl Firmware {
    pub(in crate::iwlwifi) fn tx_write(&self) -> u32 {
        self._registers[tx_gen2::HBUS_TARG_WRPTR as usize / 4]
    }
    pub(in crate::iwlwifi) fn register(&mut self, offset: u32, value: u32) {
        self._registers[offset as usize / 4] = value;
    }
    /// Inject one literal firmware packet into a posted RFH buffer and
    /// publish its actual used-ring descriptor/status, as a device would.
    pub(in crate::iwlwifi) fn inject(
        &mut self,
        command: u8,
        group: u8,
        sequence: u16,
        payload: &[u8],
    ) {
        self.inject_packed(&[(command, group, sequence, payload)]);
    }
    /// Real RFH buffers may contain several64-byte-aligned firmware packets;
    /// returning fewer than64 buffers does not bound notification count to64.
    pub(in crate::iwlwifi) fn inject_packed(&mut self, packets: &[(u8, u8, u16, &[u8])]) {
        let index = usize::from(self.next);
        assert!(!packets.is_empty());
        // SAFETY: this single-threaded fixture is the sole device-side
        // writer of a still-posted buffer. Injection occurs between future
        // polls, never during a host copy; the slot is wrapped to the ring
        // depth and all complete extents are checked.
        unsafe {
            let tag = take_posted(self.format, self.free, index);
            let buffer = self.buffers[usize::from(tag) - 1];
            core::ptr::write_bytes(buffer, 0, RX_BUFFER_BYTES);
            let mut offset = 0;
            for &(command, group, sequence, payload) in packets {
                assert!(offset + 8 + payload.len() <= RX_BUFFER_BYTES);
                let mut header = [0; 8];
                boot_context::put32(&mut header, 0, payload.len() as u32 + 4);
                header[4] = command;
                header[5] = group;
                boot_context::put16(&mut header, 6, sequence);
                core::ptr::copy_nonoverlapping(header.as_ptr(), buffer.add(offset), 8);
                core::ptr::copy_nonoverlapping(
                    payload.as_ptr(),
                    buffer.add(offset + 8),
                    payload.len(),
                );
                offset = (offset + 8 + payload.len()).next_multiple_of(64);
            }
            core::ptr::write_volatile(
                self.used
                    .add(
                        index * self.format.size()
                            + if self.format == rx_rfh::CompletionFormat::Ax210 {
                                4
                            } else {
                                0
                            },
                    )
                    .cast::<u16>(),
                tag.to_le(),
            );
            dma_barrier();
            self.next = (self.next + 1) & (self.depth - 1);
            core::ptr::write_volatile(self.status.cast::<u16>(), self.next.to_le());
        }
    }
    pub(in crate::iwlwifi) fn tx_complete(&mut self, queue: u16, ssn: u16) {
        let mut payload = [0; 48];
        payload[0] = 1;
        payload[40] = 1;
        boot_context::put16(&mut payload, 36, queue);
        boot_context::put32(&mut payload, 44, u32::from(ssn));
        self.inject(0x1c, 0, 0x8000, &payload);
    }
}

pub(in crate::iwlwifi) fn create(full: bool) -> Result<(Hardware, Firmware), &'static str> {
    create_for_format(full, rx_rfh::CompletionFormat::Bz)
}
pub(in crate::iwlwifi) fn create_for_format(
    full: bool,
    format: rx_rfh::CompletionFormat,
) -> Result<(Hardware, Firmware), &'static str> {
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let mut registers = vec![0u32; 0x10000 / 4].into_boxed_slice();
    let region = MmioRegion {
        phys: narf_memory::PhysAddr::new(0),
        virt: registers.as_mut_ptr() as u64,
        len: 0x10000,
        kind: BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    let mut mmio = super::super::IwlMmioImpl::new(region, cap);
    let mut rx = ReceiveQueue::for_queue(format, 0, RX_DEPTH)?;
    rx.publish(&mut mmio)?;
    let firmware = Firmware {
        _registers: registers,
        buffers: rx.buffers.iter().map(DmaBuffer::as_mut_ptr).collect(),
        free: rx.free.as_mut_ptr(),
        used: rx.used.as_mut_ptr(),
        status: rx.status.as_mut_ptr(),
        depth: rx.depth as u16,
        next: 0,
        format,
    };
    let mut queue = super::super::data_queue::DataQueue::for_format(format)?;
    let mut response = [0; 8];
    boot_context::put16(&mut response, 0, 17);
    queue.configure(0, 0)?;
    queue.activate(&response)?;
    queue.enable_aggregation();
    if full {
        for _ in 0..super::super::data_queue::DEPTH - 1 {
            queue.send(&mut mmio, &[0; 32], 24, None)?;
        }
    }
    let address = PcieAddr::new(0, 0, 7, 0);
    let hardware = Hardware {
        dma_device: narf_io::DmaDevice::coherent(),
        sc_identity: None,
        mmio,
        resources: core::mem::ManuallyDrop::new(Resources {
            rx,
            extra_rx: Vec::new(),
            commands: CommandQueue::new()?,
            boot: BootImage {
                dma_device: narf_io::DmaDevice::coherent(),
                context: dma_alloc_model(4096)?,
                scratch: Some(dma_alloc_model(4096)?),
                iml: Some(dma_alloc_model(4096)?),
                iml_len: 0,
                _info: Some(dma_alloc_model(4096)?),
                prepare: None,
                phy_config: 0,
                _sections: Vec::new(),
                paging: 0,
            },
            data: vec![queue],
            debug: None,
        }),
        device: BusDevice {
            addr: BusAddr::Pcie(address),
            id: DeviceId {
                vendor: 0xffff,
                device: 0xffff,
                class: 0,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
            kind: BusKind::Pcie {
                addr: address,
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
        },
        cap,
        format,
        interrupts: None,
        notifications: alloc::collections::VecDeque::new(),
        responses: alloc::collections::VecDeque::new(),
        tx_completed: alloc::collections::VecDeque::new(),
        versions: Vec::new(),
        band_in_rx: false,
        scan_fixed_antenna: false,
        protected_twt: false,
        scan_six_capabilities: 0,
        power_save_firmware: super::super::ps::Firmware::default(),
        user_power_save: true,
        user_tx_power: None,
        user_tx_power_pending: false,
        station_radio: alloc::boxed::Box::default(),
        station_rx_chains: 0,
        six_tx_profile: None,
        ap_owner: None,
        p2p_go: None,
        p2p_client: None,
        client_request: None,
        client_rx: None,
        client_receiver: None,
        client_rx_mvm: None,
        client_copies: Vec::new(),
        ap_request: None,
        ap_gen2: None,
        p2p: p2p::State::default(),
        mld_link: None,
        eht_source: None,
        bios_versions: Vec::new(),
        platform_facts: Default::default(),
        platform_power: platform_power::State::default(),
        thermal: None,
        shared_memory: smem::State::default(),
        armed: false,
        failed: false,
        #[cfg(any(test, feature = "kernel-test"))]
        poke_count: 0,
        in_d3: false,
        station_stop: None,
        protected_tx: 0,
        // This RAM constructor models an already admitted post-INIT owner.
        // Real association immediately closes/reserves its own generation.
        rx_epoch: rx_epoch::State::model(),
        receive_queues: rx_multi::State::default(),
        // Fixtures pin the 3-queue baseline: the RFH/RSS/IVAR actors assert
        // exactly two additional rings, whatever the test guest's vCPU
        // count. Production `Hardware::new` scales this with online CPUs
        // (cap 16); the scaled wire layouts are covered by the
        // `rx_multi` kernel tests.
        receive_queue_target: 3,
        sources: None,
        rf_policy: None,
        scan_mcc_watch: false,
        api89: None,
        bz: None,
        mld_station: false,
    };
    Ok((hardware, firmware))
}

/// # Safety
/// Only a hardware object returned by create(), with no outstanding host
/// future/borrow, may be supplied. Its addresses were published to private
/// RAM registers, never a real device; release does not require PCI access.
pub(in crate::iwlwifi) unsafe fn destroy(hardware: Hardware) {
    let mut hardware = core::mem::ManuallyDrop::new(hardware);
    assert!(
        !hardware.armed && hardware.interrupts.is_none() && hardware.device.id.vendor == 0xffff
    );
    // SAFETY: the fixture-only contract proves that no device can reach any
    // allocation, and ManuallyDrop prevents the native PCI teardown path.
    unsafe {
        core::mem::ManuallyDrop::drop(&mut hardware.resources);
        core::ptr::drop_in_place(&mut hardware.notifications);
        core::ptr::drop_in_place(&mut hardware.responses);
        core::ptr::drop_in_place(&mut hardware.tx_completed);
        core::ptr::drop_in_place(&mut hardware.station_radio);
        core::ptr::drop_in_place(&mut hardware.versions);
        core::ptr::drop_in_place(&mut hardware.bios_versions);
        core::ptr::drop_in_place(&mut hardware.platform_power);
        core::ptr::drop_in_place(&mut hardware.thermal);
        core::ptr::drop_in_place(&mut hardware.shared_memory);
        core::ptr::drop_in_place(&mut hardware.receive_queues);
        core::ptr::drop_in_place(&mut hardware.ap_owner);
        core::ptr::drop_in_place(&mut hardware.p2p_go);
        core::ptr::drop_in_place(&mut hardware.p2p_client);
        core::ptr::drop_in_place(&mut hardware.client_request);
        core::ptr::drop_in_place(&mut hardware.client_rx);
        core::ptr::drop_in_place(&mut hardware.client_receiver);
        core::ptr::drop_in_place(&mut hardware.client_rx_mvm);
        core::ptr::drop_in_place(&mut hardware.client_copies);
        core::ptr::drop_in_place(&mut hardware.ap_request);
        core::ptr::drop_in_place(&mut hardware.ap_gen2);
        core::ptr::drop_in_place(&mut hardware.p2p);
    };
}

pub(in crate::iwlwifi) fn versions(hardware: &mut Hardware, commands: &[u8]) {
    hardware.versions = commands.to_vec();
}

/// Consume the same decoded firmware facts as native Hardware::new.
/// No production fields are supplied as a second synthetic profile.
pub(in crate::iwlwifi) fn firmware_profile(
    hardware: &mut Hardware,
    parsed: &ParsedUcode<'_>,
) -> Result<(), &'static str> {
    if hardware.device.id.vendor != 0xffff || hardware.armed || !hardware.resources.data.is_empty()
    {
        return Err("model firmware metadata on a live/native station");
    }
    hardware.p2p.metadata(&parsed.api)?;
    hardware.versions = parsed.api.commands.to_vec();
    hardware.band_in_rx = parsed.api.api_changes[1] & (1 << 27) != 0;
    hardware.scan_fixed_antenna = parsed.api.has_capability(111);
    hardware.scan_six_capabilities =
        u8::from(parsed.api.has_capability(59)) | (u8::from(parsed.api.has_capability(10)) << 1);
    hardware.power_save_firmware = super::super::ps::Firmware::from_api(&parsed.api);
    // A metadata inventory alone is not a new ALIVE/PNVM source proof.
    hardware.eht_source = None;
    hardware.ap_gen2 = None;
    hardware.shared_memory = smem::State::new(parsed);
    hardware.receive_queues = rx_multi::State::new(parsed);
    Ok(())
}

/// Post-firmware-ready Sc model with no pre-created station queues. The
/// composition must allocate and retain every queue through real commands.
pub(in crate::iwlwifi) fn station_model() -> Result<(Hardware, Firmware, TxTrace), &'static str> {
    let (mut hardware, firmware, trace) = station_model_for_format(rx_rfh::CompletionFormat::Bz)?;
    hardware.device.id.device = 0xe340;
    hardware.mld_station = true;
    Ok((hardware, firmware, trace))
}

pub(in crate::iwlwifi) fn station_model_for_format(
    format: rx_rfh::CompletionFormat,
) -> Result<(Hardware, Firmware, TxTrace), &'static str> {
    let (mut hardware, firmware) = create_for_format(false, format)?;
    hardware.resources.data.clear();
    let trace = TxTrace(
        alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
            alloc::collections::VecDeque::new(),
        )),
        alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
            alloc::collections::VecDeque::new(),
        )),
    );
    hardware.resources.commands.trace = Some(trace.clone());
    Ok((hardware, firmware, trace))
}

/// Fixture counterpart of `Hardware::restart` for a RAM transport: the
/// private device has no PCI function or embedded CPU, so the stop/BME/ALIVE
/// steps are represented by discarding every queue/command owner exactly as
/// the native path does after its acknowledged DMA stop. The posted RX ring
/// stays the fixture's device-side endpoint; every firmware-object owner
/// (station data queues, pending commands, notifications, RX epoch) restarts.
pub(in crate::iwlwifi) fn restart(hardware: &mut Hardware) -> Result<(), &'static str> {
    if hardware.device.id.vendor != 0xffff || hardware.armed || hardware.interrupts.is_some() {
        return Err("model restart on a native transport");
    }
    hardware.fail();
    let trace = hardware.resources.commands.trace.take();
    let mut commands = CommandQueue::new()?;
    commands.trace = trace;
    hardware.resources.commands = commands;
    hardware.platform_power = platform_power::State::default();
    hardware.eht_source = None;
    hardware.shared_memory.reset();
    hardware.receive_queues.reset();
    // This is the fixture's terminal DMA-stop boundary. Retire observation
    // views before releasing any of the actual additional ring allocations.
    if let Some(trace) = &hardware.resources.commands.trace {
        trace.1.lock().clear();
    }
    hardware.resources.extra_rx.clear();
    hardware.resources.data.clear();
    hardware.rx_epoch.reset_after_dma_stop();
    hardware.failed = false;
    hardware.notifications.clear();
    hardware.responses.clear();
    hardware.tx_completed.clear();
    Ok(())
}

pub(in crate::iwlwifi) fn is_model(hardware: &Hardware) -> bool {
    hardware.device.id.vendor == 0xffff
}

pub(in crate::iwlwifi) fn retained(hardware: &Hardware) -> (usize, usize, usize) {
    (
        hardware.resources.commands.pending.iter().flatten().count(),
        hardware.resources.data.len(),
        hardware
            .resources
            .data
            .iter()
            .filter(|queue| !queue.is_idle())
            .count(),
    )
}

pub(in crate::iwlwifi) fn queue_dma_addresses(hardware: &Hardware, id: u16) -> Option<(u64, u64)> {
    hardware
        .resources
        .data
        .iter()
        .find(|queue| queue.id() == Some(id))
        .map(super::super::data_queue::DataQueue::model_dma_addresses)
}

#[cfg(any(test, feature = "kernel-test"))]
mod trace_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_iwl_trace_reads_actual_published_dma_slot_and_body() -> TestResult {
        let Ok(body) = dma_alloc_model(24) else {
            return TestResult::Skip("iwlwifi fixture DMA allocation failed");
        };
        let Ok(descriptors) = dma_alloc_model(1024) else {
            return TestResult::Skip("iwlwifi fixture DMA allocation failed");
        };
        let trace = TxTrace(
            alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
                alloc::collections::VecDeque::new(),
            )),
            alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
                alloc::collections::VecDeque::new(),
            )),
        );
        // Independent packed TFH bytes, written to slot3 rather than slot0.
        let mut descriptor = [0u8; 256];
        descriptor[..2].copy_from_slice(&2u16.to_le_bytes());
        descriptor[2..4].copy_from_slice(&20u16.to_le_bytes());
        descriptor[4..12].copy_from_slice(&body.dma_addr().raw().to_le_bytes());
        descriptor[12..14].copy_from_slice(&4u16.to_le_bytes());
        descriptor[14..22].copy_from_slice(&(body.dma_addr().raw() + 20).to_le_bytes());
        write_dma(&body, 0, &[0x5a; 24]);
        write_dma(&descriptors, 3 * 256, &descriptor);
        if trace
            .published(7, 9, &body, &descriptors, 3, 0x70009)
            .is_err()
        {
            return TestResult::Fail("actual TFH/DMA snapshot rejected");
        }
        let observed = trace.take().unwrap();
        write_dma(&body, 0, &[0xa5; 24]);
        if observed.queue != 7
            || observed.pointer != 9
            || observed.dma_base != body.dma_addr().raw()
            || observed.doorbell != 0x70009
            || observed.bytes != [0x5a; 24]
            || observed.descriptor != descriptor
            || trace
                .published(7, 10, &body, &descriptors, 3, 0x7000a)
                .is_err()
            || trace.take().unwrap().bytes != [0xa5; 24]
        {
            return TestResult::Fail("trace did not snapshot actual descriptor slot/body");
        }
        if trace.published(7, 11, &body, &descriptors, 2, 0x7000b)
            != Err("private TFH transfer count")
        {
            return TestResult::Fail("unwritten TFH slot was treated as published DMA");
        }
        descriptor[4..12].copy_from_slice(&(body.dma_addr().raw() + 1).to_le_bytes());
        write_dma(&descriptors, 3 * 256, &descriptor);
        if trace.published(7, 12, &body, &descriptors, 3, 0x7000c)
            != Err("private TFH points outside retained DMA")
            || trace.take().is_some()
        {
            return TestResult::Fail("trace followed a TFH address outside retained DMA");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/runtime",
        smoke_iwl_trace_reads_actual_published_dma_slot_and_body
    );
}

/// RAM identity supplied by the native fixture's device side. Production
/// profile admission still reads these actual owned MMIO registers and its
/// retained executable; this creates no physical PCI or calibration grant.
pub(in crate::iwlwifi) fn native_station_identity(
    hardware: &mut Hardware,
    did: u16,
    revision: u32,
    radio: u32,
) -> Result<(), &'static str> {
    if hardware.device.id.vendor != 0xffff
        || hardware.armed
        || !hardware.resources.data.is_empty()
        || hardware.api89.is_some()
    {
        return Err("API89 model identity on live/native owner");
    }
    hardware.device.id.device = did;
    hardware
        .mmio
        .write(super::super::regs::CSR_HW_REV, revision);
    hardware.mmio.write(0x9c, radio);
    Ok(())
}

/// Post-ready source fixture: supplied ALIVE/PNVM bytes pass the same
/// production RF/SKU parser as native boot. No feature boolean is injected.
pub(in crate::iwlwifi) fn eht_boot(
    hardware: &mut Hardware,
    parsed: &ParsedUcode<'_>,
    subsystem: u16,
    alive: &[u8],
) -> Result<(), &'static str> {
    if hardware.device.id.vendor != 0xffff || hardware.armed || !hardware.resources.data.is_empty()
    {
        return Err("model EHT source on live/native owner");
    }
    hardware.device.id.subsystem_id = subsystem;
    hardware.retain_eht_boot(parsed, alive)
}
