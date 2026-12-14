// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2020-2026 Intel Corporation
// SPDX-FileCopyrightText: NARF contributors
// Linux v7.4-rc6 drivers/accel/ivpu/{ivpu_mmu.c,ivpu_mmu_context.c}.
// NARF implementation written 2026-12-13 for accel/src/intel_npu.rs.
// Linux kernel credits: see LICENSES.md.

//! The NPU's stage-one page tables carry host-IOMMU IOVAs. These mappings
//! are separate from the host IOMMU's requester-ID protection.

use super::platform::{allocate, bus_address, DmaBuffer, DmaDevice, DmaDirection};
use alloc::vec::Vec;

use super::boot_mmio::{Bank, Fault, Registers};
use super::boot_wire::{put64, PAGE};
use super::FirmwareRegion;

const ADDRESS: u64 = 0x0000_ffff_ffff_f000;
const TABLE: u64 = 3;
const LEAF: u64 = (1 << 11) | (1 << 10) | (1 << 6) | TABLE;
const READ_ONLY: u64 = 1 << 7;
const VALID: u64 = 1 << 31;

const CR0: u64 = 0x0020_0020;
const CR0_ACK: u64 = 0x0020_0024;
const CR1: u64 = 0x0020_0028;
const IRQ_CTRL: u64 = 0x0020_0050;
const IRQ_CTRL_ACK: u64 = 0x0020_0054;
const GERROR: u64 = 0x0020_0060;
const GERROR_ACK: u64 = 0x0020_0064;
const STRTAB_BASE: u64 = 0x0020_0080;
const STRTAB_CFG: u64 = 0x0020_0088;
const CMDQ_BASE: u64 = 0x0020_0090;
const CMDQ_PROD: u64 = 0x0020_0098;
const CMDQ_CONS: u64 = 0x0020_009c;
const EVTQ_BASE: u64 = 0x0020_00a0;
const EVTQ_PROD: u64 = 0x0021_00a8;
const EVTQ_CONS: u64 = 0x0021_00ac;
const COMMAND_ON: u32 = 1 << 3;
const EVENT_ON: u32 = 1 << 2;
const ATS_CHECK: u32 = 1 << 4;
const MMU_ON: u32 = 1;
const QUEUE_FLAG: u64 = 1 << 62;
const CFGI_ALL: [u64; 2] = [0x04, 0x1f];
const TLBI_ALL: [u64; 2] = [0x30, 0];
const SYNC: [u64; 2] = [0x46, 0];

pub(super) fn sync_to_device(buffer: &DmaBuffer) {
    buffer.sync_for_device(0, buffer.len(), DmaDirection::ToDevice);
}

pub(super) fn bus_page(address: u64) -> Result<u64, Fault> {
    if address == 0 || address & !ADDRESS != 0 {
        return Err(Fault::Dma);
    }
    Ok(address)
}

#[derive(Debug)]
pub(super) struct PageTable {
    pages: Vec<DmaBuffer>,
}

impl PageTable {
    pub fn new(dma: &DmaDevice) -> Result<Self, Fault> {
        let mut table = Self { pages: Vec::new() };
        table.allocate_page(dma)?;
        Ok(table)
    }

    fn allocate_page(&mut self, dma: &DmaDevice) -> Result<usize, Fault> {
        self.pages.try_reserve(1).map_err(|_| Fault::Dma)?;
        let buffer = allocate(dma, PAGE)?;
        bus_page(bus_address(&buffer))?;
        let index = self.pages.len();
        self.pages.push(buffer);
        Ok(index)
    }

    pub fn root(&self) -> u64 {
        bus_address(&self.pages[0])
    }

    pub fn map(
        &mut self,
        dma: &DmaDevice,
        address: u64,
        bus_address: u64,
        bytes: usize,
        writable: bool,
        read_only: Option<FirmwareRegion>,
    ) -> Result<(), Fault> {
        let size = bytes as u64;
        if bytes == 0
            || !bytes.is_multiple_of(PAGE)
            || address & !ADDRESS != 0
            || address
                .checked_add(size)
                .is_none_or(|end| end > ADDRESS + PAGE as u64)
            || bus_page(bus_address).is_err()
            || bus_address
                .checked_add(size)
                .is_none_or(|end| end > ADDRESS + PAGE as u64)
        {
            return Err(Fault::Dma);
        }
        for offset in (0..size).step_by(PAGE) {
            let va = address + offset;
            let protect = read_only.is_some_and(|range| {
                va >= range.address && va - range.address < u64::from(range.bytes)
            });
            let flags = LEAF | if !writable || protect { READ_ONLY } else { 0 };
            self.map_page(dma, va, (bus_address + offset) | flags)?;
        }
        Ok(())
    }

    /// Map the kernel-validated job spans at the NPU's fixed ABI addresses.
    pub fn map_job(
        &mut self,
        dma: &DmaDevice,
        buffers: &crate::module_abi::JobBuffers,
    ) -> Result<(), Fault> {
        use crate::module_abi::{BUFFER_STRIDE, COMMAND_ADDRESS, INPUT_BASE, OUTPUT_BASE};
        let inputs = buffers
            .inputs
            .get(..buffers.input_count as usize)
            .ok_or(Fault::Protocol)?;
        let outputs = buffers
            .outputs
            .get(..buffers.output_count as usize)
            .ok_or(Fault::Protocol)?;
        let mut map = |address, span: crate::module_abi::DmaSpan, writable| {
            if span.bytes > BUFFER_STRIDE {
                return Err(Fault::Dma);
            }
            self.map(dma, address, span.iova, span.bytes as usize, writable, None)
        };
        map(COMMAND_ADDRESS, buffers.graph, false)?;
        for (i, &span) in inputs.iter().enumerate() {
            map(INPUT_BASE + i as u64 * BUFFER_STRIDE, span, false)?;
        }
        for (i, &span) in outputs.iter().enumerate() {
            map(OUTPUT_BASE + i as u64 * BUFFER_STRIDE, span, true)?;
        }
        Ok(())
    }

    fn map_page(&mut self, dma: &DmaDevice, address: u64, leaf: u64) -> Result<(), Fault> {
        let mut page = 0;
        for shift in [39, 30, 21] {
            let offset = (((address >> shift) & 511) * 8) as usize;
            let entry = self.entry(page, offset);
            page = if entry == 0 {
                let child = self.allocate_page(dma)?;
                let pointer = bus_address(&self.pages[child]) | TABLE;
                put64(self.pages[page].as_mut_slice(), offset, pointer);
                child
            } else {
                self.pages
                    .iter()
                    .position(|child| bus_address(child) == entry & ADDRESS)
                    .ok_or(Fault::Dma)?
            };
        }
        let offset = (((address >> 12) & 511) * 8) as usize;
        if self.entry(page, offset) != 0 {
            return Err(Fault::Dma);
        }
        put64(self.pages[page].as_mut_slice(), offset, leaf);
        Ok(())
    }

    fn entry(&self, page: usize, offset: usize) -> u64 {
        let bytes = self.pages[page].as_slice()[offset..offset + 8]
            .try_into()
            .expect("page table entry");
        u64::from_le_bytes(bytes)
    }

    pub fn publish(&self) {
        for page in &self.pages {
            sync_to_device(page);
        }
    }
}

#[derive(Debug)]
pub(super) struct Mmu {
    streams: DmaBuffer,
    contexts: DmaBuffer,
    command: DmaBuffer,
    events: DmaBuffer,
    producer: u32,
}

impl Mmu {
    pub fn new(
        dma: &DmaDevice,
        global: &PageTable,
        reserved: &PageTable,
        user: &PageTable,
    ) -> Result<Self, Fault> {
        let mut mmu = Self {
            streams: allocate(dma, PAGE)?,
            contexts: allocate(dma, 4 * PAGE)?,
            command: allocate(dma, PAGE)?,
            events: allocate(dma, PAGE)?,
            producer: 0,
        };
        let context_base = bus_page(bus_address(&mmu.contexts))?;
        let stream = context_base | (8 << 59) | (5 << 1) | 1;
        let options = (2_u64 << 48) | (1 << 27) | (1 << 19) | (2 << 13);
        for id in [0, 3] {
            put64(mmu.streams.as_mut_slice(), id * 64, stream);
            put64(mmu.streams.as_mut_slice(), id * 64 + 8, options);
        }
        sync_to_device(&mmu.streams);
        mmu.write_context(0, Some(global));
        mmu.write_context(1, Some(reserved));
        mmu.write_context(super::boot_wire::JOB_SSID, Some(user));
        Ok(mmu)
    }

    fn write_context(&mut self, id: u16, table: Option<&PageTable>) {
        let offset = usize::from(id) * 64;
        if let Some(table) = table {
            table.publish();
            let control = (u64::from(id) << 48)
                | (1 << 47)
                | (1 << 45)
                | (1 << 41)
                | (5 << 32)
                | VALID
                | (1 << 30)
                | 16;
            let abort = if id <= 1 { 1 << 46 } else { 0 };
            // SAFETY: fixed context slots are in bounds and aligned. The
            // queue changes the user context only while its job is idle.
            // The device sees the valid control word after the other words.
            unsafe {
                let entry = self.contexts.cpu_mut_ptr_at::<u64>(offset as u64);
                entry.add(1).write_volatile(table.root().to_le());
                entry.add(2).write_volatile(0);
                entry.add(3).write_volatile(0x7444u64.to_le());
                core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
                entry.write_volatile((control | abort).to_le());
            }
        }
        self.contexts
            .sync_for_device(offset, 64, DmaDirection::ToDevice);
    }

    pub async fn set_user(&mut self, registers: Registers, table: &PageTable) -> Result<(), Fault> {
        self.write_context(super::boot_wire::JOB_SSID, Some(table));
        self.sync_commands(registers, &[CFGI_ALL, TLBI_ALL]).await
    }

    async fn control(registers: Registers, value: u32) -> Result<(), Fault> {
        registers.write(Bank::Ip, CR0, value)?;
        registers
            .wait(Bank::Ip, CR0_ACK, u32::MAX, value, 150)
            .await
    }

    pub async fn enable(&mut self, registers: Registers) -> Result<(), Fault> {
        let ip = Bank::Ip;
        Self::control(registers, 0).await?;
        registers.write(ip, CR1, 0xd75)?;
        registers.write64(
            STRTAB_BASE,
            bus_page(bus_address(&self.streams))? | QUEUE_FLAG,
        )?;
        registers.write(ip, STRTAB_CFG, 2)?;
        registers.write64(
            CMDQ_BASE,
            bus_page(bus_address(&self.command))? | QUEUE_FLAG | 4,
        )?;
        sync_to_device(&self.command);
        registers.write(ip, CMDQ_PROD, 0)?;
        registers.write(ip, CMDQ_CONS, 0)?;
        Self::control(registers, COMMAND_ON).await?;
        self.sync_commands(registers, &[CFGI_ALL, TLBI_ALL]).await?;
        registers.write64(
            EVTQ_BASE,
            bus_page(bus_address(&self.events))? | QUEUE_FLAG | 4,
        )?;
        sync_to_device(&self.events);
        registers.write(ip, EVTQ_PROD, 0)?;
        registers.write(ip, EVTQ_CONS, 0)?;
        Self::control(registers, COMMAND_ON | EVENT_ON).await?;
        Self::control(registers, COMMAND_ON | EVENT_ON | ATS_CHECK).await?;
        registers.write(ip, IRQ_CTRL, 0)?;
        registers.wait(ip, IRQ_CTRL_ACK, u32::MAX, 0, 150).await?;
        Self::control(registers, COMMAND_ON | EVENT_ON | ATS_CHECK | MMU_ON).await
    }

    pub async fn disable(registers: Registers) -> Result<(), Fault> {
        Self::control(registers, 0).await
    }

    fn push(&mut self, [command, argument]: [u64; 2]) {
        let offset = ((self.producer & 15) * 16) as usize;
        let bytes = self.command.as_mut_slice();
        put64(bytes, offset, command);
        put64(bytes, offset + 8, argument);
        self.producer = (self.producer + 1) & 31;
    }

    async fn sync_commands(
        &mut self,
        registers: Registers,
        commands: &[[u64; 2]],
    ) -> Result<(), Fault> {
        for &command in commands {
            self.push(command);
        }
        self.push(SYNC);
        sync_to_device(&self.command);
        registers.write(Bank::Ip, CMDQ_PROD, self.producer)?;
        registers
            .wait(Bank::Ip, CMDQ_CONS, 0x7fff_ffff, self.producer, 150)
            .await
    }

    pub fn check(&self, registers: Registers) -> Result<(), Fault> {
        let pending = registers.read(Bank::Ip, GERROR)? ^ registers.read(Bank::Ip, GERROR_ACK)?;
        if pending != 0
            || registers.read(Bank::Ip, EVTQ_PROD)? != registers.read(Bank::Ip, EVTQ_CONS)?
        {
            return Err(Fault::Protocol);
        }
        Ok(())
    }
}
