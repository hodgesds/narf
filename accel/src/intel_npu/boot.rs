// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2020-2026 Intel Corporation
// SPDX-FileCopyrightText: NARF contributors
// Linux v7.4-rc6 drivers/accel/ivpu/{ivpu_drv.c,ivpu_fw.c,ivpu_ipc.c}.
// NARF implementation written 2026-12-13 for accel/src/intel_npu.rs.
// Linux kernel credits: see LICENSES.md.

use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{fence, Ordering};
use narf_bus::{pci, BusDevice, BusDeviceCap, BusKind};
use narf_capabilities::{Cap, Write};
use narf_io::{
    iommu::{self, Bdf, DmaBlock, IommuMode},
    DmaBuffer, DmaDevice, DmaDirection,
};
use narf_time::Deadline;

use super::{
    boot_mmio::{Bank, Fault, Registers},
    boot_mmu::{allocate, sync_to_device, Mmu, PageTable},
    boot_wire::{self as wire, BootParams, IpcHeader, Jsm},
    FirmwareLayout, IntelNpu,
};

const RUNTIME_CHUNK: usize = 2 * 1024 * 1024;

struct BootMemory {
    params: DmaBuffer,
    // These allocations remain pinned while firmware owns the global VM.
    _version: DmaBuffer,
    _runtime: Vec<DmaBuffer>,
    _critical_trace: DmaBuffer,
    _verbose_trace: DmaBuffer,
    _shave: Option<DmaBuffer>,
    rx: DmaBuffer,
    tx: DmaBuffer,
    job_queue: DmaBuffer,
    _global: PageTable,
    _reserved: PageTable,
    empty_job: PageTable,
    mmu: Mmu,
}

impl BootMemory {
    fn prepare(dma: &DmaDevice, layout: FirmwareLayout, payload: &[u8]) -> Result<Self, Fault> {
        let mut global = PageTable::new(dma)?;
        let mut map = |address, bytes| {
            let buffer = allocate(dma, bytes)?;
            global.map(dma, address, buffer.dma_addr().raw(), bytes, true, None)?;
            sync_to_device(&buffer);
            Ok(buffer)
        };
        let params = map(layout.boot_params.address, wire::PAGE)?;
        let version = map(layout.version_page.address, wire::PAGE)?;
        let rx = map(u64::from(wire::RX_BASE), wire::IPC_BYTES)?;
        let tx = map(u64::from(wire::TX_BASE), wire::IPC_BYTES)?;
        let job_queue = map(u64::from(wire::JOB_QUEUE), wire::PAGE)?;
        let critical_trace = map(u64::from(wire::CRITICAL_TRACE), wire::CRITICAL_BYTES)?;
        let verbose_trace = map(u64::from(wire::VERBOSE_TRACE), wire::VERBOSE_BYTES)?;
        let shave = if layout.shave_bytes == 0 {
            None
        } else {
            Some(map(
                u64::from(wire::SHAVE_BASE),
                layout.shave_bytes as usize,
            )?)
        };

        // The host buddy allocator deliberately limits a single coherent
        // allocation. The NPU's own page tables make these chunks contiguous
        // from the firmware's point of view.
        let mut runtime = Vec::new();
        let runtime_bytes = layout.runtime.bytes as usize;
        runtime
            .try_reserve_exact(runtime_bytes.div_ceil(RUNTIME_CHUNK))
            .map_err(|_| Fault::Dma)?;
        for offset in (0..runtime_bytes).step_by(RUNTIME_CHUNK) {
            let len = (runtime_bytes - offset).min(RUNTIME_CHUNK);
            let mut buffer = allocate(dma, len)?;
            if let Some(tail) = payload.get(offset..) {
                let count = len.min(tail.len());
                buffer.as_mut_slice()[..count].copy_from_slice(&tail[..count]);
            }
            sync_to_device(&buffer);
            global.map(
                dma,
                layout.runtime.address + offset as u64,
                buffer.dma_addr().raw(),
                len,
                true,
                layout.read_only,
            )?;
            runtime.push(buffer);
        }
        let reserved = PageTable::new(dma)?;
        let empty_job = PageTable::new(dma)?;
        let mmu = Mmu::new(dma, &global, &reserved, &empty_job)?;
        Ok(Self {
            params,
            _version: version,
            _runtime: runtime,
            _critical_trace: critical_trace,
            _verbose_trace: verbose_trace,
            _shave: shave,
            rx,
            tx,
            job_queue,
            _global: global,
            _reserved: reserved,
            empty_job,
            mmu,
        })
    }
}

/// The session owns all resources that can still be touched by hardware.
/// Cancellation or a failed reset never frees memory reachable by the NPU.
pub(super) struct Session {
    memory: Option<Box<BootMemory>>,
    pub(super) registers: Registers,
    pub(super) dma: DmaDevice,
    pub(super) bdf: Bdf,
    pub(super) device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    mastering: bool,
}

pub(super) fn endpoint_bdf(device: BusDevice) -> Option<Bdf> {
    match device.kind {
        BusKind::Pcie { addr, .. } if addr.segment == 0 => {
            Some(Bdf::new(addr.bus, addr.device, addr.function))
        }
        _ => None,
    }
}

impl Session {
    pub async fn boot(
        npu: &IntelNpu,
        device: BusDevice,
        cap: Cap<BusDeviceCap, Write>,
        layout: FirmwareLayout,
        payload: &[u8],
    ) -> Result<Self, Fault> {
        if iommu::mode() != IommuMode::PerDomain {
            return Err(Fault::Dma);
        }
        let bdf = endpoint_bdf(device).ok_or(Fault::Pci)?;
        if payload.len() != layout.image.bytes as usize {
            return Err(Fault::Firmware);
        }
        let mut dma = narf_bus::dma::configure(&device).map_err(|_| Fault::Dma)?;
        dma.dma_set_mask_and_coherent(narf_io::dma_bit_mask(48))
            .map_err(|_| Fault::Dma)?;
        let registers = Registers::new(npu.regv, npu.regb)?;
        let memory = BootMemory::prepare(&dma, layout, payload)?;
        let mut session = Self {
            memory: Some(Box::new(memory)),
            registers,
            dma,
            bdf,
            device,
            cap,
            mastering: false,
        };
        let result = session.start(npu, layout, bdf.bus()).await;
        if let Err(fault) = result {
            // Block external DMA before attempting to stop the device. An IOMMU
            // failure leaves the DMA pages pinned independently of the reset.
            session.stop();
            let stopped = *super::STOPPED.lock();
            if !stopped {
                let _ = Mmu::disable(registers).await;
                let _ = registers.reset().await;
            }
            return Err(fault);
        }
        Ok(session)
    }

    async fn start(
        &mut self,
        npu: &IntelNpu,
        layout: FirmwareLayout,
        bus: u8,
    ) -> Result<(), Fault> {
        let revision =
            pci::read_config32(&self.cap, &self.device, 8).map_err(|_| Fault::Pci)? as u8;
        let registers = self.registers;
        let ratios = registers.power_on(npu.ip_gen, revision).await?;
        let micros = narf_time::wall::now_wall().as_nanos().max(0) / 1000;
        let params = BootParams {
            bus,
            device_id: npu.device_id,
            revision,
            disabled_tiles: npu.tile_disable_mask().unwrap_or(0),
            ratios,
            wall_micros: micros.min(u64::MAX as i128) as u64,
            shave: layout.shave_bytes != 0,
        }
        .encode();
        let memory = self.memory.as_mut().ok_or(Fault::Dma)?;
        memory.params.as_mut_slice().copy_from_slice(&params);
        sync_to_device(&memory.params);
        fence(Ordering::Release);
        {
            let stopped = super::STOPPED.lock();
            if *stopped {
                return Err(Fault::Pci);
            }
            self.mastering = true;
            pci::set_command(&self.cap, &self.device, pci::cmd::BUS_MASTER)
                .map_err(|_| Fault::Pci)?;
        }
        memory.mmu.enable(registers).await?;
        registers.start_firmware(layout.entry).await?;
        self.wait_ready().await?;
        let packet = wire::register_doorbell(1);
        self.send(&packet)?;
        let deadline = Deadline::after_ms(1000);
        loop {
            if let Some((channel, message)) = self.receive()? {
                if channel == wire::CONTROL_CHANNEL && message.request == 1 {
                    if message.kind != wire::DOORBELL_REGISTERED || message.result != 0 {
                        return Err(Fault::Protocol);
                    }
                    return Ok(());
                }
            }
            if deadline.expired() {
                return Err(Fault::Timeout(Bank::Ip, 0x200fc, 0));
            }
            narf_time::usleep_range(25, 75).await;
        }
    }

    fn memory(&mut self) -> Result<&mut BootMemory, Fault> {
        if !self.mastering {
            return Err(Fault::Pci);
        }
        self.memory.as_deref_mut().ok_or(Fault::Dma)
    }

    async fn wait_ready(&mut self) -> Result<(), Fault> {
        let deadline = Deadline::after_ms(1500);
        loop {
            let registers = self.registers;
            let memory = self.memory()?;
            memory.mmu.check(registers)?;
            if let Some(address) = registers.receive()? {
                let (header, offset) = read_header(&memory.rx, address)?;
                free_rx(&memory.rx, offset + 12);
                if header.firmware_ready() {
                    return Ok(());
                }
                return Err(Fault::Protocol);
            }
            if deadline.expired() {
                return Err(Fault::Timeout(Bank::Ip, 0x200fc, 0));
            }
            narf_time::usleep_range(25, 75).await;
        }
    }

    fn send(&mut self, packet: &[u8; wire::TX_BYTES]) -> Result<(), Fault> {
        let registers = self.registers;
        let memory = self.memory()?;
        memory.tx.as_mut_slice()[..packet.len()].copy_from_slice(packet);
        sync_to_device(&memory.tx);
        fence(Ordering::Release);
        registers.transmit(wire::TX_BASE)
    }

    pub fn receive(&mut self) -> Result<Option<(u16, Jsm)>, Fault> {
        let registers = self.registers;
        let memory = self.memory()?;
        memory.mmu.check(registers)?;
        let Some(address) = registers.receive()? else {
            return Ok(None);
        };
        let (header, offset) = read_header(&memory.rx, address)?;
        let data = wire::receive_offset(header.payload, true).ok_or(Fault::Protocol)?;
        if header.bytes != wire::JSM_BYTES as u32 {
            return Err(Fault::Protocol);
        }
        let payload = dma_read::<{ wire::JSM_BYTES }>(&memory.rx, data);
        let message = Jsm::decode(&payload);
        free_rx(&memory.rx, data + 12);
        free_rx(&memory.rx, offset + 12);
        Ok(Some((header.channel, message)))
    }

    pub async fn set_job_table(&mut self, table: Option<&PageTable>) -> Result<(), Fault> {
        let registers = self.registers;
        let memory = self.memory()?;
        memory
            .mmu
            .set_user(registers, table.unwrap_or(&memory.empty_job))
            .await
    }

    pub fn enqueue(&mut self, address: u64, id: u32) -> Result<(), Fault> {
        let registers = self.registers;
        let memory = self.memory()?;
        let header = dma_read::<16>(&memory.job_queue, 0);
        let head = wire::word(&header, 4);
        let tail = wire::word(&header, 8);
        if head >= wire::JOB_SLOTS || tail >= wire::JOB_SLOTS {
            return Err(Fault::Protocol);
        }
        let next = (tail + 1) % wire::JOB_SLOTS;
        if next == head {
            return Err(Fault::Protocol);
        }
        let offset = wire::QUEUE_WORDS + tail as usize * wire::JOB_BYTES;
        let entry = wire::job_entry(address, id);
        // SAFETY: indices are checked against the queue capacity. The
        // producer owns this slot until it publishes the new tail.
        unsafe {
            core::ptr::copy_nonoverlapping(
                entry.as_ptr(),
                memory.job_queue.cpu_mut_ptr_at::<u8>(offset as u64),
                entry.len(),
            );
        }
        memory
            .job_queue
            .sync_for_device(offset, wire::JOB_BYTES, DmaDirection::ToDevice);
        fence(Ordering::Release);
        // SAFETY: tail is the driver's producer word and is aligned within the queue.
        unsafe {
            memory
                .job_queue
                .cpu_mut_ptr_at::<u32>(8)
                .write_volatile(next.to_le())
        };
        memory
            .job_queue
            .sync_for_device(8, 4, DmaDirection::ToDevice);
        registers.doorbell(wire::DOORBELL)
    }

    /// Prevent new DMA. The IOMMU's blocking result includes an IOTLB
    /// invalidation wait. A failed block leaves all exposed storage pinned.
    pub fn stop(&mut self) -> bool {
        if self.mastering {
            let _ = pci::clear_command(&self.cap, &self.device, pci::cmd::BUS_MASTER);
            if iommu::block_device_dma(self.bdf) != Ok(DmaBlock::Blocked) {
                return false;
            }
            self.mastering = false;
        }
        true
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let (false, Some(memory)) = (self.stop(), self.memory.take()) {
            core::mem::forget(memory);
        }
    }
}

fn read_header(rx: &DmaBuffer, address: u32) -> Result<(IpcHeader, usize), Fault> {
    let offset = wire::receive_offset(address, false).ok_or(Fault::Protocol)?;
    let bytes = dma_read::<{ wire::HEADER_BYTES }>(rx, offset);
    let header = IpcHeader::decode(&bytes).ok_or(Fault::Protocol)?;
    Ok((header, offset))
}

fn dma_read<const N: usize>(buffer: &DmaBuffer, offset: usize) -> [u8; N] {
    buffer.sync_for_cpu(offset, N, DmaDirection::FromDevice);
    let mut out = [0; N];
    for (index, byte) in out.iter_mut().enumerate() {
        // SAFETY: header/payload callers bounds-check the device-supplied
        // offsets. The queue header has a constant, in-range offset.
        *byte = unsafe {
            buffer
                .cpu_ptr_at::<u8>((offset + index) as u64)
                .read_volatile()
        };
    }
    out
}

fn free_rx(buffer: &DmaBuffer, status: usize) {
    // SAFETY: The caller checked the header/payload extent, and the
    // protocol gives the host ownership of this byte until it is released.
    unsafe { buffer.cpu_mut_ptr_at::<u8>(status as u64).write_volatile(0) };
    buffer.sync_for_device(status, 1, DmaDirection::ToDevice);
}
