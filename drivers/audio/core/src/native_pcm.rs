// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Shared cyclic PCM storage and accounting for native controllers' DMA.

use core::sync::atomic::{fence, Ordering};
use narf_drivers_sound::{format::HwParams, SoundError};
use narf_io::{dma_alloc_coherent, DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;

#[derive(Debug)]
pub struct Ring {
    pub data: DmaBuffer,
    pub bdl: DmaBuffer,
    pub params: HwParams,
    pub bytes: usize,
    pub frame_bytes: usize,
    pub application: u64,
    pub hardware: u64,
    pub running: bool,
    pub prepared: bool,
    pub xrun: bool,
    pub free_running: bool,
    /// The controller does not snoop CPU caches (AMD GPU HD-Audio):
    /// every CPU write the device reads, and every device write the CPU
    /// reads, needs explicit cache maintenance.
    pub noncoherent: bool,
}

impl Ring {
    pub fn new(params: HwParams) -> Result<Self, SoundError> {
        Self::new_masked(params, u64::MAX)
    }

    /// [`Self::new`] with every DMA byte at or below `dma_mask`
    /// (Linux `AZX_DCAPS_NO_64BIT`: NVIDIA HDA buffers stay below
    /// 4 GiB whatever GCAP advertises).
    pub fn new_masked(params: HwParams, dma_mask: u64) -> Result<Self, SoundError> {
        Self::new_for(&DmaDevice::coherent(), params, dma_mask)
    }

    /// Allocate HDA descriptors and samples in this controller's DMA domain.
    pub fn new_for(dma: &DmaDevice, params: HwParams, dma_mask: u64) -> Result<Self, SoundError> {
        let (period, bytes) = Self::sizes(params)?;
        if !(2..=256).contains(&params.periods)
            || period < 128
            || period % 128 != 0
            || !(4096..=256 * 1024).contains(&bytes)
        {
            return Err(SoundError::InvalidParams);
        }
        let ring = Self::allocate_for(dma, params, dma_mask)?;
        for i in 0..params.periods as usize {
            let addr = ring.data.dma_addr_at((i * period) as u64).raw();
            // SAFETY: descriptor slot is in the owned, unpublished 4 KiB BDL.
            unsafe {
                let p = ring.bdl.cpu_mut_ptr::<u32>().add(i * 4);
                p.write_volatile(addr as u32);
                p.add(1).write_volatile((addr >> 32) as u32);
                p.add(2).write_volatile(period as u32);
                p.add(3).write_volatile(1);
            }
        }
        Ok(ring)
    }

    /// Bytes in a period and in the buffer.
    pub fn sizes(params: HwParams) -> Result<(usize, usize), SoundError> {
        let frame_bytes = params.channels.count() as usize * params.format.bytes_per_sample();
        let period = (params.period_size as usize)
            .checked_mul(frame_bytes)
            .ok_or(SoundError::InvalidParams)?;
        let bytes = period
            .checked_mul(params.periods as usize)
            .filter(|bytes| *bytes != 0)
            .ok_or(SoundError::InvalidParams)?;
        Ok((period, bytes))
    }

    /// The storage alone, for a controller whose limits, which the caller
    /// checks, or descriptors are not HDA's. `bdl` is a page of zeros.
    pub fn allocate(params: HwParams, dma_mask: u64) -> Result<Self, SoundError> {
        Self::allocate_for(&DmaDevice::coherent(), params, dma_mask)
    }

    /// Storage for a bus master's samples and descriptor page.
    pub fn allocate_for(
        dma: &DmaDevice,
        params: HwParams,
        dma_mask: u64,
    ) -> Result<Self, SoundError> {
        let mut dma = dma.clone();
        dma.dma_set_coherent_mask(dma_mask.min(dma.coherent_dma_mask()))
            .map_err(|_| SoundError::NoMemory)?;
        let (_, bytes) = Self::sizes(params)?;
        let frame_bytes = params.channels.count() as usize * params.format.bytes_per_sample();
        let data = dma_alloc_coherent(&dma, bytes, DomainId::DRIVER_0)
            .map_err(|_| SoundError::NoMemory)?;
        let bdl =
            dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_0).map_err(|_| SoundError::NoMemory)?;
        Ok(Self {
            data,
            bdl,
            params,
            bytes,
            frame_bytes,
            application: 0,
            hardware: 0,
            running: false,
            prepared: false,
            xrun: false,
            free_running: false,
            noncoherent: false,
        })
    }

    /// Write back (and drop) the cached ring bytes `start..start + len`,
    /// modulo the ring, when the controller does not snoop.
    pub fn sync(&self, start: usize, len: usize) {
        if !self.noncoherent || len == 0 {
            return;
        }
        let start = start % self.bytes;
        let first = len.min(self.bytes - start);
        self.data.sync(start, first);
        self.data.sync(0, len.min(self.bytes) - first);
    }
    /// Caller has stopped DMA before resetting software ownership.
    pub fn reset(&mut self) {
        // SAFETY: caller established quiescence, buffer is exclusively owned.
        unsafe {
            core::ptr::write_bytes(
                self.data.cpu_mut_ptr::<u8>(),
                self.params.format.silence(),
                self.bytes,
            );
        }
        self.application = 0;
        self.hardware = 0;
        self.running = false;
        self.prepared = true;
        self.xrun = false;
        fence(Ordering::Release);
        if self.noncoherent {
            self.data.sync(0, self.bytes);
            self.bdl.sync(0, 4096);
        }
    }

    pub fn write(&mut self, input: &[u8]) -> Result<usize, SoundError> {
        if !self.prepared || self.xrun {
            return Err(SoundError::BadState);
        }
        if input.len() % self.frame_bytes != 0 {
            return Err(SoundError::InvalidParams);
        }
        if self.free_running && self.application < self.hardware {
            self.application = self.hardware;
        }
        let queued = self
            .application
            .saturating_sub(self.hardware)
            .min(self.bytes as u64);
        let n = input.len().min(self.bytes - queued as usize);
        let offset = (self.application % self.bytes as u64) as usize;
        // SAFETY: only free playback slots are written; driver serializes CPU access.
        unsafe {
            for (i, byte) in input[..n].iter().enumerate() {
                self.data
                    .cpu_mut_ptr::<u8>()
                    .add((offset + i) % self.bytes)
                    .write_volatile(*byte);
            }
        }
        fence(Ordering::Release);
        self.sync(offset, n);
        self.application += n as u64;
        Ok(n)
    }

    pub fn overwrite(&mut self, frame: u64, input: &[u8]) -> Result<(), SoundError> {
        if !self.prepared || input.len() > self.bytes || input.len() % self.frame_bytes != 0 {
            return Err(SoundError::InvalidParams);
        }
        let offset = (frame % (self.bytes / self.frame_bytes) as u64) as usize * self.frame_bytes;
        for (i, byte) in input.iter().enumerate() {
            // SAFETY: owned DMA buffer; every offset is bounded by the ring.
            // As for ALSA mmap, DMA may read samples concurrently with stores.
            unsafe {
                self.data
                    .cpu_mut_ptr::<u8>()
                    .add((offset + i) % self.bytes)
                    .write_volatile(*byte);
            }
        }
        fence(Ordering::Release);
        self.sync(offset, input.len());
        Ok(())
    }

    pub fn read(&mut self, output: &mut [u8]) -> Result<usize, SoundError> {
        if !self.prepared || self.xrun {
            return Err(SoundError::BadState);
        }
        if output.len() % self.frame_bytes != 0 {
            return Err(SoundError::InvalidParams);
        }
        let available = self.hardware.saturating_sub(self.application);
        if available > self.bytes as u64 {
            self.xrun = true;
            return Err(SoundError::BadState);
        }
        let n = output.len().min(available as usize);
        let offset = (self.application % self.bytes as u64) as usize;
        self.sync(offset, n);
        fence(Ordering::Acquire);
        // SAFETY: only completed capture slots are read, through volatile DMA pointers.
        unsafe {
            for (i, byte) in output[..n].iter_mut().enumerate() {
                *byte = self
                    .data
                    .cpu_ptr::<u8>()
                    .add((offset + i) % self.bytes)
                    .read_volatile();
            }
        }
        self.application += n as u64;
        Ok(n)
    }
}
