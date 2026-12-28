// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Owned DMA transport for AX210/Bz/Sc. Buffers belong to the transport
//! until a matching completion, or until bus mastering is stopped.

#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::{vec, vec::Vec};
use core::sync::atomic::{compiler_fence, Ordering};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;

use super::{boot_context, rx, rx_rfh, transport::IwlMmio, tx_gen2, ParsedUcode};

/// A native IRQ/timer wait whose current source/RF authority is checked
/// on every poll. Revocation completes the wait immediately so its owner
/// reaches `Hardware::poll` and the retained stop path without timer lag.
pub struct Activity {
    inner: super::iwl_msix::Activity,
    source: Result<source::Fence, &'static str>,
}
impl core::fmt::Debug for Activity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IwlNativeActivity").finish_non_exhaustive()
    }
}
impl core::future::Future for Activity {
    type Output = ();
    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        if match &self.source {
            Ok(source) => source.invoke(|| Ok(())).is_err(),
            Err(_) => true,
        } {
            return core::task::Poll::Ready(());
        }
        core::future::Future::poll(core::pin::Pin::new(&mut self.inner), cx)
    }
}

pub const COMMAND_DEPTH: usize = 128;
pub const RX_BUFFER_BYTES: usize = 4096;

/// Order coherent DMA against the peripheral, including on aarch64
/// where an inner-shareable CPU atomic barrier alone is insufficient.
/// `CSR_HW_IF_CONFIG_REG_PERSISTENCE` (`iwl-csr.h`, 0x40000000).
const D3_PERSISTENCE: u32 = 0x4000_0000;
/// `CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ` (`iwl-csr.h`).
const GP_CNTRL_MAC_ACCESS_REQ: u32 = 1 << 3;

pub fn dma_barrier() {
    compiler_fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    // SAFETY: an outer-shareable barrier changes no memory or registers.
    unsafe {
        core::arch::asm!("dmb osh", options(nostack, preserves_flags))
    };
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(Ordering::SeqCst);
    compiler_fence(Ordering::SeqCst);
}

/// CPU-only staging for net-stack `Frame`s (copied in/out by the bridge;
/// never published to the device). This must not be device DMA: an
/// unscoped coherent allocation refuses in `IommuMode::PerDomain`, which
/// silently dropped RX publication and failed TX enqueue there.
pub(super) fn staging_alloc(size: usize) -> Result<DmaBuffer, &'static str> {
    narf_io::alloc_staging(size, DomainId::DRIVER_0)
        .map_err(|_| "iwlwifi staging allocation failed")
}

/// Unscoped coherent allocation for the kernel-test model only, whose
/// fixture device has no requester. Production device DMA uses
/// [`dma_alloc_for`] with the function's configured `DmaDevice`.
pub(super) fn dma_alloc_model(size: usize) -> Result<DmaBuffer, &'static str> {
    DmaDevice::coherent()
        .alloc_coherent(size, DomainId::DRIVER_0)
        .map_err(|_| "iwlwifi DMA allocation failed")
}

pub(super) fn dma_alloc_for(device: &DmaDevice, size: usize) -> Result<DmaBuffer, &'static str> {
    device
        .alloc_coherent(size, DomainId::DRIVER_0)
        .map_err(|_| "iwlwifi DMA allocation failed")
}

pub(super) fn write_dma(buffer: &DmaBuffer, offset: usize, bytes: &[u8]) {
    assert!(offset <= buffer.len() && bytes.len() <= buffer.len() - offset);
    // SAFETY: bounds checked above; caller owns the host write side and
    // publishes only after the copy. The source is ordinary host memory.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer.as_mut_ptr().add(offset), bytes.len())
    };
}

#[derive(Clone, Debug)]
pub struct Packet {
    pub header: rx::RxPacketHeader,
    pub payload: Vec<u8>,
    /// Immutable RFH copy-time owner. Closed-port captures never acquire a
    /// later key/association epoch merely because parsing was delayed.
    pub receive_epoch: Option<u64>,
    /// Physical RFH owner that copied this packet; never firmware payload.
    pub receive_queue: u8,
}

/// Packets extracted from one RB, plus whether a malformed length
/// truncated it. Linux `iwl_pcie_rx_handle_rb` (`pcie/rx.c`) breaks
/// out of the per-RB loop on a malformed length and the caller moves
/// to the next RB: one corrupt length word drops one buffer, it does
/// not fail the transport. `malformed` keeps that drop observable.
#[derive(Debug)]
pub struct RbPackets {
    pub packets: Vec<Packet>,
    pub malformed: bool,
}

/// Extract notifications/responses without treating padding or a short
/// packet as a valid payload. len_n_flags excludes its own four bytes.
pub fn packets(bytes: &[u8]) -> RbPackets {
    let mut result = Vec::new();
    let mut offset = 0;
    while offset + 8 <= bytes.len() {
        // The loop bound guarantees the 8-byte header parse succeeds.
        let header = rx::parse_rx_header(&bytes[offset..]).expect("RX header extent");
        if header.len_n_flags == 0x5555_0000 || header.len_n_flags == 0 {
            break;
        }
        let length = (header.len_n_flags & 0x3fff) as usize;
        if length < 4 || length + 4 > bytes.len() - offset {
            return RbPackets {
                packets: result,
                malformed: true,
            };
        }
        result.push(Packet {
            header,
            payload: bytes[offset + 8..offset + 4 + length].to_vec(),
            receive_epoch: None,
            receive_queue: 0,
        });
        offset += (length + 4).next_multiple_of(64);
    }
    RbPackets {
        packets: result,
        malformed: false,
    }
}

/// One RFH receive queue: a free list the host posts buffers onto, a used
/// list the device returns them on, and a status word the device advances.
/// The ring depth is the format's Linux-effective RBD count
/// (`rx_rfh::CompletionFormat::rx_depth`): Qu 2048, AX210 4096, Bz 8192.
/// One descriptor stays empty to distinguish full from empty, as in Linux
/// (`iwl_rxq_space`, `pcie/rx.c:236-259`).
#[derive(Debug)]
pub struct ReceiveQueue {
    id: u8,
    depth: usize,
    free: DmaBuffer,
    used: DmaBuffer,
    status: DmaBuffer,
    buffers: Vec<DmaBuffer>,
    tracker: rx_rfh::CompletionTracker,
    format: rx_rfh::CompletionFormat,
    read: usize,
    write: usize,
    advertised: usize,
    tags: Vec<u16>,
    malformed_rbs: u64,
}

impl ReceiveQueue {
    pub fn new(format: rx_rfh::CompletionFormat) -> Result<Self, &'static str> {
        Self::for_queue(format, 0, format.rx_depth())
    }
    fn for_queue(
        format: rx_rfh::CompletionFormat,
        id: u8,
        depth: usize,
    ) -> Result<Self, &'static str> {
        Self::for_queue_for(&DmaDevice::coherent(), format, id, depth)
    }
    fn for_queue_for(
        dma_device: &DmaDevice,
        format: rx_rfh::CompletionFormat,
        id: u8,
        depth: usize,
    ) -> Result<Self, &'static str> {
        if id >= 16 {
            return Err("RFH queue outside native sender mask");
        }
        // The write index advances in eights, so eight slots never publish.
        if !depth.is_power_of_two() || !(16..=format.rx_depth()).contains(&depth) {
            return Err("RFH ring depth outside native geometry");
        }
        let mut queue = Self {
            id,
            depth,
            free: dma_alloc_for(dma_device, depth * format.free_size())?,
            used: dma_alloc_for(dma_device, depth * format.size())?,
            status: dma_alloc_for(dma_device, 16)?,
            buffers: Vec::with_capacity(depth - 1),
            tracker: rx_rfh::CompletionTracker::new(format, depth),
            format,
            read: 0,
            write: 0,
            advertised: 0,
            tags: vec![0; depth],
            malformed_rbs: 0,
        };
        // One descriptor remains empty to distinguish full from empty.
        for _ in 0..depth - 1 {
            queue
                .buffers
                .push(dma_alloc_for(dma_device, RX_BUFFER_BYTES)?);
        }
        for index in 0..queue.buffers.len() {
            queue.restock(index);
        }
        Ok(queue)
    }

    /// Linux-effective RBD count of this queue (ring slots, including the
    /// one descriptor kept empty); `depth - 1` buffers are posted.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// RBs dropped for a malformed packet length, Linux-style: the
    /// buffer is skipped and draining continues with the next RB.
    pub fn malformed_rbs(&self) -> u64 {
        self.malformed_rbs
    }

    fn restock(&mut self, index: usize) {
        let tag = (index + 1) as u16;
        let mut descriptor = [0; 16];
        boot_context::put16(&mut descriptor, 0, tag);
        boot_context::put64(&mut descriptor, 8, self.buffers[index].dma_addr().raw());
        // Clear the previous packet so padding cannot replay stale data.
        // SAFETY: this buffer has returned to the host, or is not yet
        // published. No device can own it until the next doorbell.
        unsafe { core::ptr::write_bytes(self.buffers[index].as_mut_ptr(), 0, RX_BUFFER_BYTES) };
        if self.format == rx_rfh::CompletionFormat::Qu {
            let descriptor =
                super::context_v1::free_descriptor(self.buffers[index].dma_addr().raw(), tag)
                    .expect("coherent page alignment and bounded tag");
            write_dma(&self.free, self.write * 8, &descriptor);
        } else {
            write_dma(&self.free, self.write * 16, &descriptor);
        }
        self.tags[self.write] = tag;
        self.write = (self.write + 1) & (self.depth - 1);
    }

    /// RFH_QUEUE_CONFIG publishes the initial free index itself. Record
    /// every posted buffer before publishing that command, since firmware
    /// may fetch the named ring before its command ACK reaches fallback0.
    fn prepare_configuration(&mut self) -> Result<(), &'static str> {
        if self.id == 0 || self.advertised != 0 || self.read != 0 {
            return Err("RFH initial configuration ownership mismatch");
        }
        let next = self.write & !7;
        while self.advertised != next {
            self.tracker
                .post(self.tags[self.advertised])
                .map_err(|_| "double-posted configured RX buffer")?;
            self.advertised = (self.advertised + 1) & (self.depth - 1);
        }
        dma_barrier();
        Ok(())
    }

    pub fn publish(&mut self, mmio: &mut impl IwlMmio) -> Result<(), &'static str> {
        if !mmio.authorized() {
            return Err("Wi-Fi authority revoked");
        }
        let next = self.write & !7;
        if next == self.advertised {
            return Ok(());
        }
        while self.advertised != next {
            self.tracker
                .post(self.tags[self.advertised])
                .map_err(|_| "double-posted RX buffer")?;
            self.advertised = (self.advertised + 1) & (self.depth - 1);
        }
        dma_barrier();
        let (register, value) = self.format.doorbell(u16::from(self.id), next as u16);
        mmio.write(register, value);
        Ok(())
    }

    /// Bounded batch; take a single write-back snapshot and validate
    /// every tag before forming a packet slice. Repost only after the
    /// batch, so a duplicate completion cannot reclaim the same buffer.
    pub fn drain(&mut self, mmio: &mut impl IwlMmio) -> Result<Vec<Packet>, &'static str> {
        if !mmio.authorized() {
            return Err("Wi-Fi authority revoked");
        }
        // SAFETY: status is aligned coherent memory owned for the whole
        // device lifetime, and hardware updates this u16 atomically.
        let closed = u16::from_le(unsafe {
            core::ptr::read_volatile(self.status.as_mut_ptr().cast::<u16>())
        }) as usize;
        dma_barrier();
        let closed = closed & (self.depth - 1);
        let mut output = Vec::new();
        let mut returned = Vec::new();
        while self.read != closed && returned.len() < 64 {
            let mut descriptor = [0u8; 32];
            for (i, byte) in descriptor[..self.format.size()].iter_mut().enumerate() {
                // SAFETY: validated ring slot; DMA completed before the
                // status snapshot. Volatile snapshot avoids torn reuse.
                *byte = unsafe {
                    core::ptr::read_volatile(
                        self.used
                            .as_mut_ptr()
                            .add(self.read * self.format.size() + i),
                    )
                };
            }
            let buffer = self
                .tracker
                .complete(&descriptor[..self.format.size()])
                .map_err(|_| "invalid RFH completion")?;
            if buffer.buffer_index >= self.buffers.len() {
                return Err("unallocated RX buffer tag");
            }
            if !buffer.discard {
                // Complete packet copies precede any restock/doorbell.
                // A malformed RB is dropped and counted, never fatal:
                // Linux breaks out of the per-RB loop and moves on.
                let rb = packets(&self.buffers[buffer.buffer_index].as_slice()[..RX_BUFFER_BYTES]);
                if rb.malformed {
                    self.malformed_rbs = self.malformed_rbs.wrapping_add(1);
                }
                let mut copied = rb.packets;
                for packet in &mut copied {
                    packet.receive_queue = self.id;
                }
                output.extend(copied);
            }
            returned.push(buffer.buffer_index);
            self.read = (self.read + 1) & (self.depth - 1);
        }
        for index in returned {
            self.restock(index);
        }
        self.publish(mmio)?;
        Ok(output)
    }
}

#[derive(Debug)]
struct PendingCommand {
    _dma: DmaBuffer,
    sequence: u16,
    command: u8,
    group: u8,
}

impl Drop for PendingCommand {
    fn drop(&mut self) {
        // This runs only after matching completion or DMA shutdown.
        // SEC_KEY payloads must not remain in recycled coherent pages.
        for offset in 0..self._dma.len() {
            // SAFETY: the owned allocation is live and no longer device-owned.
            unsafe {
                core::ptr::write_volatile(self._dma.as_mut_ptr().add(offset), 0);
            }
        }
    }
}

#[derive(Debug)]
pub struct CommandQueue {
    dma_device: DmaDevice,
    descriptors: DmaBuffer,
    pending: Vec<Option<PendingCommand>>,
    // The hardware pointer is 16 bits; the response sequence carries
    // only its low eight bits. DMA slots wrap at the allocated depth.
    write: u16,
    outstanding: usize,
    #[cfg(any(test, feature = "kernel-test"))]
    trace: Option<model::TxTrace>,
}

impl CommandQueue {
    pub fn new() -> Result<Self, &'static str> {
        Self::new_for(DmaDevice::coherent())
    }
    pub fn new_for(dma_device: DmaDevice) -> Result<Self, &'static str> {
        Ok(Self {
            descriptors: dma_alloc_for(&dma_device, COMMAND_DEPTH * 256)?,
            dma_device,
            pending: (0..COMMAND_DEPTH).map(|_| None).collect(),
            write: 0,
            outstanding: 0,
            #[cfg(any(test, feature = "kernel-test"))]
            trace: None,
        })
    }

    pub fn send(
        &mut self,
        mmio: &mut impl IwlMmio,
        group: u8,
        command: u8,
        version: u8,
        payload: &[u8],
    ) -> Result<u16, &'static str> {
        if !mmio.authorized() {
            return Err("Wi-Fi authority revoked");
        }
        let slot = self.write as usize & (COMMAND_DEPTH - 1);
        if self.outstanding >= COMMAND_DEPTH - 1 || self.pending[slot].is_some() {
            return Err("command queue full");
        }
        if payload.len() > u16::MAX as usize - 8 {
            return Err("command too large");
        }
        let sequence = self.write & 0xff; // command queue is queue 0
        let mut bytes = zeroize::Zeroizing::new(vec![0; payload.len() + 8]);
        bytes[0] = command;
        bytes[1] = group;
        boot_context::put16(&mut bytes, 2, sequence);
        boot_context::put16(&mut bytes, 4, payload.len() as u16);
        bytes[7] = version;
        bytes[8..].copy_from_slice(payload);
        let dma = dma_alloc_for(&self.dma_device, bytes.len())?;
        write_dma(&dma, 0, &bytes);
        let mut tfd = tx_gen2::TfhTfd::default();
        let first = bytes.len().min(20);
        tfd.push_tb(dma.dma_addr().raw(), first as u16)
            .map_err(|_| "invalid command TB0")?;
        if bytes.len() > first {
            tfd.push_tb(
                dma.dma_addr().raw() + first as u64,
                (bytes.len() - first) as u16,
            )
            .map_err(|_| "invalid command TB1")?;
        }
        // SAFETY: TfhTfd is a fully initialized packed wire struct,
        // exactly 256 bytes, without padding or uninitialized fields.
        let wire = unsafe {
            core::slice::from_raw_parts((&tfd as *const tx_gen2::TfhTfd).cast::<u8>(), 256)
        };
        write_dma(&self.descriptors, slot * 256, wire);
        self.pending[slot] = Some(PendingCommand {
            _dma: dma,
            sequence,
            command,
            group,
        });
        self.outstanding += 1;
        self.write = self.write.wrapping_add(1);
        dma_barrier();
        mmio.write(tx_gen2::HBUS_TARG_WRPTR, self.write as u32);
        #[cfg(any(test, feature = "kernel-test"))]
        if let Some(trace) = &self.trace {
            trace.published(
                0,
                self.write,
                &self.pending[slot]
                    .as_ref()
                    .ok_or("private command DMA absent")?
                    ._dma,
                &self.descriptors,
                slot,
                mmio.read(tx_gen2::HBUS_TARG_WRPTR),
            )?;
        }
        Ok(sequence)
    }

    /// Reclaim only the command identified by a firmware response.
    /// Unsolicited notifications (sequence bit 15) never free TX memory.
    pub fn complete(&mut self, header: rx::RxPacketHeader) -> Result<bool, &'static str> {
        if header.sequence & 0x8000 != 0 {
            return Ok(false);
        }
        if header.sequence & 0x7f00 != 0 {
            return Ok(false);
        }
        let slot = header.sequence as usize & (COMMAND_DEPTH - 1);
        let Some(pending) = self.pending[slot].as_ref() else {
            return Err("response for empty command slot");
        };
        if pending.sequence != header.sequence
            || pending.command != header.cmd
            || !(pending.group == header.group_id || (pending.group == 1 && header.group_id == 0))
        {
            return Err("command response identity mismatch");
        }
        self.pending[slot] = None;
        self.outstanding -= 1;
        Ok(true)
    }
}

/// All allocations that firmware can reach through the boot context.
/// Retain paging, info/scratch, and rings until the device is stopped.
#[derive(Debug)]
pub struct BootImage {
    dma_device: DmaDevice,
    pub context: DmaBuffer,
    pub scratch: Option<DmaBuffer>,
    pub iml: Option<DmaBuffer>,
    pub iml_len: usize,
    _info: Option<DmaBuffer>,
    prepare: Option<super::gen2_prepare::Owner>,
    phy_config: u32,
    _sections: Vec<DmaBuffer>,
    /// The trailing `_sections` after the paging separator
    /// (`trans->init_dram.paging`, CSS block first).
    paging: usize,
}

impl BootImage {
    /// `trans->init_dram.paging` for the ini paging region.
    pub(super) fn paging_blocks(&self) -> &[DmaBuffer] {
        &self._sections[self._sections.len() - self.paging..]
    }

    pub fn set_pnvm(&mut self, chunks: &[&[u8]], fragmented: bool) -> Result<(), &'static str> {
        if chunks.is_empty() || chunks.len() > 64 {
            return Err("invalid PNVM chunks");
        }
        let total = chunks
            .iter()
            .try_fold(0u32, |sum, chunk| sum.checked_add(chunk.len() as u32))
            .ok_or("PNVM size overflow")?;
        let address;
        if fragmented {
            let mut addresses = [0; 64 * 8];
            for (i, chunk) in chunks.iter().enumerate() {
                let buffer = dma_alloc_for(&self.dma_device, chunk.len())?;
                write_dma(&buffer, 0, chunk);
                boot_context::put64(&mut addresses, i * 8, buffer.dma_addr().raw());
                self._sections.push(buffer);
            }
            let descriptors = dma_alloc_for(&self.dma_device, addresses.len())?;
            write_dma(&descriptors, 0, &addresses);
            address = descriptors.dma_addr().raw();
            self._sections.push(descriptors);
        } else {
            if chunks.len() != 2 {
                return Err("unfragmented PNVM requires two chunks");
            }
            let buffer = dma_alloc_for(&self.dma_device, total as usize)?;
            let mut offset = 0;
            for chunk in chunks {
                write_dma(&buffer, offset, chunk);
                offset += chunk.len();
            }
            address = buffer.dma_addr().raw();
            self._sections.push(buffer);
        }
        let mut config = [0; 16];
        boot_context::put64(&mut config, 0, address);
        boot_context::put32(&mut config, 8, total);
        write_dma(
            self.scratch.as_ref().ok_or("Gen2 has no PNVM scratch")?,
            16,
            &config,
        );
        dma_barrier();
        Ok(())
    }

    pub fn new(
        parsed: &ParsedUcode<'_>,
        hw_rev: u16,
        rx: &ReceiveQueue,
        command: &CommandQueue,
    ) -> Result<Self, &'static str> {
        if rx.format == rx_rfh::CompletionFormat::Qu {
            return Self::gen2(parsed, hw_rev, rx, command);
        }
        let iml_bytes = parsed.api.iml.ok_or("firmware has no IML TLV")?;
        let map = boot_context::section_map(parsed)?;
        let iml = dma_alloc_for(&command.dma_device, iml_bytes.len())?;
        write_dma(&iml, 0, iml_bytes);
        let scratch = dma_alloc_for(&command.dma_device, boot_context::SCRATCH_BYTES)?;
        let info = dma_alloc_for(&command.dma_device, 4096)?;
        let context = dma_alloc_for(&command.dma_device, boot_context::CONTEXT_BYTES)?;
        let mut scratch_bytes = boot_context::scratch(hw_rev, rx.free.dma_addr().raw());
        let mut sections = Vec::with_capacity(map.len());
        // The paging map follows the UMAC and LMAC maps.
        let paging_map = boot_context::DRAM_MAP_OFFSET + 2 * boot_context::DRAM_ENTRIES * 8;
        let paging = map
            .iter()
            .filter(|(_, offset)| *offset >= paging_map)
            .count();
        for (index, offset) in map {
            let payload = parsed.rt_sections[index].payload;
            let buffer = dma_alloc_for(&command.dma_device, payload.len())?;
            write_dma(&buffer, 0, payload);
            boot_context::put64(&mut scratch_bytes, offset, buffer.dma_addr().raw());
            sections.push(buffer);
        }
        write_dma(&scratch, 0, &scratch_bytes);
        let queues = boot_context::BootQueues {
            free: rx.free.dma_addr().raw(),
            used: rx.used.dma_addr().raw(),
            status: rx.status.dma_addr().raw(),
            command: command.descriptors.dma_addr().raw(),
            rx_depth: rx.depth() as u16,
            command_depth: COMMAND_DEPTH as u16,
        };
        write_dma(
            &context,
            0,
            &boot_context::context(queues, info.dma_addr().raw(), scratch.dma_addr().raw())?,
        );
        Ok(Self {
            dma_device: command.dma_device.clone(),
            context,
            scratch: Some(scratch),
            iml: Some(iml),
            iml_len: iml_bytes.len(),
            _info: Some(info),
            prepare: None,
            phy_config: parsed.api.phy_config,
            _sections: sections,
            paging,
        })
    }
    fn gen2(
        parsed: &ParsedUcode<'_>,
        hw_rev: u16,
        rx: &ReceiveQueue,
        command: &CommandQueue,
    ) -> Result<Self, &'static str> {
        if super::gen2_profile::firmware_api(parsed) != super::gen2_profile::API {
            return Err("unsupported Gen2 firmware API");
        }
        let queues = boot_context::BootQueues {
            free: rx.free.dma_addr().raw(),
            used: rx.used.dma_addr().raw(),
            status: rx.status.dma_addr().raw(),
            command: command.descriptors.dma_addr().raw(),
            rx_depth: rx.depth() as u16,
            command_depth: COMMAND_DEPTH as u16,
        };
        let mut bytes =
            super::context_v1::header(hw_rev, queues).map_err(|_| "invalid Gen2 boot queues")?;
        let map = super::context_v1::section_map(parsed).map_err(|_| "invalid Gen2 sections")?;
        let paging_map = super::context_v1::DRAM_OFFSET + 2 * super::context_v1::DRAM_ENTRIES * 8;
        let paging = map
            .iter()
            .filter(|(_, offset)| *offset >= paging_map)
            .count();
        let mut sections = Vec::with_capacity(map.len());
        for (index, offset) in map {
            let payload = parsed.rt_sections[index].payload;
            let buffer = dma_alloc_for(&command.dma_device, payload.len())?;
            super::context_v1::set_section(
                &mut bytes,
                offset,
                buffer.dma_addr().raw(),
                payload.len(),
            )
            .map_err(|_| "invalid Gen2 section mapping")?;
            write_dma(&buffer, 0, payload);
            sections.push(buffer);
        }
        let context = dma_alloc_for(&command.dma_device, super::context_v1::CONTEXT_BYTES)?;
        if !super::context_v1::dma_extent(
            context.dma_addr().raw(),
            super::context_v1::CONTEXT_BYTES,
        ) {
            return Err("Gen2 context crosses 4GiB");
        }
        write_dma(&context, 0, &bytes);
        Ok(Self {
            dma_device: command.dma_device.clone(),
            context,
            scratch: None,
            iml: None,
            iml_len: 0,
            _info: None,
            prepare: Some(super::gen2_prepare::Owner::default()),
            phy_config: parsed.api.phy_config,
            _sections: sections,
            paging,
        })
    }
}

#[derive(Debug)]
struct Resources {
    rx: ReceiveQueue,
    extra_rx: Vec<ReceiveQueue>,
    commands: CommandQueue,
    boot: BootImage,
    data: Vec<super::data_queue::DataQueue>,
    /// The ini debug TLVs and DRAM monitor (runtime_debug_ini.rs).
    debug: Option<alloc::boxed::Box<debug_owner::DebugIni>>,
}

/// Serialized by an async mutex in the interface. Command waits drive
/// RX themselves; they never depend on a pump blocked on that mutex.
struct Gen2PrepareIo<'a>(&'a mut super::IwlMmioImpl);
impl super::gen2_prepare::Io for Gen2PrepareIo<'_> {
    fn read(&mut self, address: u32) -> Result<u32, super::gen2_prepare::Error> {
        if !self.0.authorized() {
            return Err(super::gen2_prepare::Error::Access);
        }
        Ok(self.0.read(address))
    }
    fn write(&mut self, address: u32, value: u32) -> Result<(), super::gen2_prepare::Error> {
        if !self.0.authorized() {
            return Err(super::gen2_prepare::Error::Access);
        }
        self.0.write(address, value);
        if self.0.authorized() {
            Ok(())
        } else {
            Err(super::gen2_prepare::Error::Access)
        }
    }
    fn now_us(&self) -> u64 {
        narf_time::wall::monotonic_ns() / 1000
    }
    async fn delay_us(&mut self, us: u64) {
        narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(us.saturating_mul(1000))).await;
    }
}

/// A validated terminal TX_CMD response without acknowledgement. The frame
/// and its DMA are already retired; only the peer's receipt is absent.
pub const TX_FAILED: &str = "frame transmission failed";

pub struct Hardware {
    dma_device: DmaDevice,
    mmio: super::IwlMmioImpl,
    resources: core::mem::ManuallyDrop<Resources>,
    device: narf_bus::BusDevice,
    cap: narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
    format: rx_rfh::CompletionFormat,
    sc_identity: Option<super::firmware_identity::Sc>,
    interrupts: Option<super::iwl_msix::Interrupts>,
    pub notifications: alloc::collections::VecDeque<Packet>,
    responses: alloc::collections::VecDeque<Packet>,
    tx_completed: alloc::collections::VecDeque<(u16, u16, bool)>,
    versions: Vec<u8>,
    band_in_rx: bool,
    scan_fixed_antenna: bool,
    /// `IWL_UCODE_TLV_CAPA_PROTECTED_TWT` (twt.rs).
    protected_twt: bool,
    /// Actual TLV capabilities59(hidden6GHz) and10(TPC report), separate
    /// from API59(BAND_IN_RX_DATA) and from the native MLD consumer.
    scan_six_capabilities: u8,
    /// The station power-save gates of the running image (ps.rs): TLV18
    /// flag UAPSD_SUPPORT, API BEACON_FILTER_V4, CAPA P2P_SCM_UAPSD and
    /// SHORT_PM_TIMEOUTS, as `iwl_fw_has_{api,capa}` reads them.
    power_save_firmware: super::ps::Firmware,
    /// `sdata->u.mgd.powersave` for the next association (smps.rs) and the
    /// station PHY's valid RX antennas as last programmed through RLC.
    user_power_save: bool,
    /// The nl80211 user TX power limit in dBm (`link->user_power_level`;
    /// `None` = NL80211_TX_POWER_AUTOMATIC), a further bound on link power.
    user_tx_power: Option<i8>,
    /// The user limit changed since the station owner last serviced it.
    user_tx_power_pending: bool,
    /// TX status counters and radio times for GET_STATION/GET_SURVEY
    /// (station_stats.rs).
    station_radio: alloc::boxed::Box<super::station_stats::Radio>,
    station_rx_chains: u32,
    /// The actual installed6GHz AP power/HE snapshot. This constraint
    /// gate is checked after native credit waits at every TX publication.
    six_tx_profile: Option<alloc::sync::Arc<super::six_ghz_station::Profile>>,
    #[cfg(feature = "builtin")]
    ap_owner: Option<alloc::sync::Arc<super::ap_owner::Owner>>,
    #[cfg(feature = "builtin")]
    p2p_go: Option<alloc::sync::Arc<super::p2p_go::Native>>,
    #[cfg(feature = "builtin")]
    p2p_client: Option<narf_lib::tcb_arena::TcbArc<super::p2p_client::Native>>,
    #[cfg(feature = "builtin")]
    client_request: Option<alloc::sync::Arc<super::p2p_client_request::Request>>,
    #[cfg(feature = "builtin")]
    client_rx: Option<alloc::sync::Arc<super::p2p_client_rx::Host>>,
    #[cfg(feature = "builtin")]
    client_receiver: Option<super::p2p_client_rx::Receiver>,
    #[cfg(feature = "builtin")]
    client_rx_mvm: Option<alloc::sync::Arc<super::p2p_client_rx::MvmPower>>,
    #[cfg(feature = "builtin")]
    client_copies: Vec<super::p2p_client_rx::Publication>,
    #[cfg(feature = "builtin")]
    ap_request: Option<alloc::sync::Arc<super::ap_owner::Request>>,
    #[cfg(feature = "builtin")]
    p2p: p2p::State,
    #[cfg(feature = "builtin")]
    ap_gen2: Option<super::ap_gen2_wire::Adapter>,
    /// Module build: the API77 legacy station/PHY ABI facts read (the
    /// adapter itself is not retained: the module carries no AP role).
    #[cfg(feature = "module")]
    gen2_listener_abi: bool,
    mld_link: Option<alloc::sync::Arc<super::sc_mlo::Binding>>,
    eht_source: Option<super::sc_eht::Source>,
    bios_versions: Vec<u8>,
    /// Capability/API maps and ucode version for BIOS platform commands.
    platform_facts: super::firmware_api::PlatformFacts,
    platform_power: platform_power::State,
    /// Thermal management and hardware-kill reporting (thermal.rs).
    thermal: Option<alloc::boxed::Box<thermal_owner::Thermal>>,
    shared_memory: smem::State,
    armed: bool,
    failed: bool,
    /// Config-space pokes fired by the command wait below (test-only
    /// observation point; Linux `iwl_trans_pcie_send_hcmd_sync`).
    #[cfg(any(test, feature = "kernel-test"))]
    poke_count: u32,
    /// Firmware owns the device in WoWLAN D3 (`IWL_MVM_STATUS_IN_D3`).
    in_d3: bool,
    station_stop: Option<alloc::sync::Arc<core::sync::atomic::AtomicBool>>,
    /// Protected MPDUs published to data/management queues. Each consumes
    /// at most one fresh firmware TX PN (retries reuse it), so differences
    /// bound the PN range a pairwise key can have used.
    protected_tx: u64,
    rx_epoch: rx_epoch::State,
    receive_queues: rx_multi::State,
    /// Total RX queues (fallback queue 0 plus RSS data queues) decided at
    /// probe time from the online CPU count
    /// (`super::rx_multi::receive_queue_count_for`); `prepare_receive_queues`
    /// allocates exactly this many rings. Fixed for the transport's life:
    /// Linux likewise fixes `num_rxqs` at probe and does not resize it on
    /// CPU hotplug, and firmware restarts reuse this target.
    receive_queue_target: u8,
    sources: Option<source::Assets>,
    rf_policy: Option<super::mld_policy::Authority>,
    /// Retained firmware scan ownership. A received CHUB/MCC change must
    /// break a command wait even while its SCAN_REQ receipt is still held.
    scan_mcc_watch: bool,
    api89: Option<(super::gen3_profile::Profile, super::gen3_profile::Abi)>,
    bz: Option<super::bz_profile::Profile>,
    mld_station: bool,
}

impl core::fmt::Debug for Hardware {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IwlHardware")
            .field("armed", &self.armed)
            .field("failed", &self.failed)
            .finish()
    }
}

impl Hardware {
    pub(super) fn bind_station_stop(
        &mut self,
        stop: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
    ) {
        self.station_stop = Some(stop);
    }
    pub(super) fn authority(&self, master: bool) -> Authority {
        let native = true;
        #[cfg(any(test, feature = "kernel-test"))]
        let native = native && self.device.id.vendor != 0xffff;
        Authority {
            device: self.device,
            cap: self.cap,
            master,
            native,
        }
    }
    /// [`Self::new`] in a frame of its own, boxed: the several-KiB transport
    /// must not pass through the async boot chain by value
    /// (build/frame-budget.txt).
    #[cfg(feature = "builtin")]
    #[inline(never)]
    pub(super) fn new_boxed(
        device: narf_bus::BusDevice,
        cap: narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
        region: narf_bus::MmioRegion,
        parsed: &ParsedUcode<'_>,
        format: rx_rfh::CompletionFormat,
        sc_identity: Option<super::firmware_identity::Sc>,
    ) -> Result<alloc::boxed::Box<Self>, &'static str> {
        Self::new(device, cap, region, parsed, format, sc_identity).map(alloc::boxed::Box::new)
    }
    pub(super) fn new(
        device: narf_bus::BusDevice,
        cap: narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
        region: narf_bus::MmioRegion,
        parsed: &ParsedUcode<'_>,
        format: rx_rfh::CompletionFormat,
        sc_identity: Option<super::firmware_identity::Sc>,
    ) -> Result<Self, &'static str> {
        let sc = super::chip_config_for_pci_id(device.id.vendor, device.id.device)
            .is_some_and(|chip| chip.mac == super::MacFamily::ScA0);
        if sc && sc_identity.is_none() {
            return Err("Sc startup requires selected hardware identity");
        }
        if !sc && sc_identity.is_some() {
            return Err("Sc firmware binding on another PCI profile");
        }
        // Total RX queues for this boot's online CPU count (Linux `num_rxqs`
        // rule, capped at the 16-queue hardware max). Read once here: the
        // fixture model pins 3 explicitly (runtime_model.rs), and a live
        // topology read inside `prepare_receive_queues` would make the
        // 3-queue fixtures depend on the test guest's vCPU count.
        let receive_queue_target =
            super::rx_multi::receive_queue_count_for(narf_lib::smp::online_count());
        // Stop inherited DMA before allocating buffers or rejecting an
        // unsupported firmware profile. Early initialization failures must
        // not leave a previous boot's bus-master state running.
        super::mmio::set_master(&device, &cap, false)?;
        let mut mmio = super::IwlMmioImpl::new(region, cap);
        if let Some(identity) = sc_identity {
            identity.check(&mut mmio)?;
        }
        if format == rx_rfh::CompletionFormat::Qu {
            super::gen2_profile::select(
                device.id.device,
                mmio.read(super::regs::CSR_HW_REV),
                mmio.read(0x9c),
            )
            .map_err(|_| "unsupported Gen2 PCI/MAC/RF profile")?;
            if parsed.api.versions(0, 1).map(|v| v.1) != Some(6)
                || parsed.api.versions(0xc, 2) != Some((1, 4))
            {
                return Err("unsupported MVM initialization command versions");
            }
        }
        let dma_device = narf_bus::dma::configure_masked(&device, u32::MAX.into())
            .map_err(|_| "iwlwifi requester configuration failed")?;
        let rx = ReceiveQueue::for_queue_for(&dma_device, format, 0, format.rx_depth())?;
        let commands = CommandQueue::new_for(dma_device.clone())?;
        let boot = BootImage::new(
            parsed,
            mmio.read(super::regs::CSR_HW_REV) as u16,
            &rx,
            &commands,
        )?;
        Ok(Self {
            dma_device,
            mmio,
            resources: core::mem::ManuallyDrop::new(Resources {
                rx,
                extra_rx: Vec::new(),
                commands,
                boot,
                data: Vec::new(),
                debug: None,
            }),
            device,
            cap,
            format,
            sc_identity,
            interrupts: None,
            notifications: alloc::collections::VecDeque::new(),
            responses: alloc::collections::VecDeque::new(),
            tx_completed: alloc::collections::VecDeque::new(),
            versions: parsed.api.commands.to_vec(),
            band_in_rx: parsed.api.api_changes[1] & (1 << 27) != 0,
            scan_fixed_antenna: parsed.api.has_capability(111),
            protected_twt: parsed.api.has_capability(super::twt::CAPA_PROTECTED_TWT),
            scan_six_capabilities: u8::from(parsed.api.has_capability(59))
                | (u8::from(parsed.api.has_capability(10)) << 1),
            power_save_firmware: super::ps::Firmware::from_api(&parsed.api),
            user_power_save: super::ps::ps_on_by_default(super::ps::POWER_SCHEME),
            user_tx_power: None,
            user_tx_power_pending: false,
            station_radio: alloc::boxed::Box::default(),
            station_rx_chains: 0,
            six_tx_profile: None,
            #[cfg(feature = "builtin")]
            ap_owner: None,
            #[cfg(feature = "builtin")]
            p2p_go: None,
            #[cfg(feature = "builtin")]
            p2p_client: None,
            #[cfg(feature = "builtin")]
            client_request: None,
            #[cfg(feature = "builtin")]
            client_rx: None,
            #[cfg(feature = "builtin")]
            client_receiver: None,
            #[cfg(feature = "builtin")]
            client_rx_mvm: None,
            #[cfg(feature = "builtin")]
            client_copies: Vec::new(),
            #[cfg(feature = "builtin")]
            ap_request: None,
            #[cfg(feature = "builtin")]
            p2p: p2p::State::new(&parsed.api),
            #[cfg(feature = "builtin")]
            ap_gen2: None,
            #[cfg(feature = "module")]
            gen2_listener_abi: false,
            mld_link: None,
            eht_source: None,
            bios_versions: parsed.api.bios_commands.unwrap_or(&[]).to_vec(),
            platform_facts: super::firmware_api::PlatformFacts::new(
                &parsed.api,
                parsed.header.version,
            ),
            platform_power: platform_power::State::default(),
            thermal: None,
            shared_memory: smem::State::new(parsed),
            armed: false,
            failed: false,
            #[cfg(any(test, feature = "kernel-test"))]
            poke_count: 0,
            in_d3: false,
            station_stop: None,
            protected_tx: 0,
            rx_epoch: rx_epoch::State::default(),
            receive_queues: rx_multi::State::new(parsed),
            receive_queue_target,
            sources: None,
            rf_policy: None,
            scan_mcc_watch: false,
            api89: None,
            bz: None,
            mld_station: sc,
        })
    }

    /// The API77 listener's ABI tuple (`ap_gen2_wire::Adapter`: STA_TYPE,
    /// ADD_STA v12, the legacy PHY), which the Gen2 monitor requires. Built
    /// in it is the retained AP consumer itself.
    pub(in crate::iwlwifi) fn gen2_listener_abi(&self) -> bool {
        #[cfg(feature = "builtin")]
        return self.ap_legacy_selected();
        #[cfg(feature = "module")]
        return self.gen2_listener_abi;
    }

    /// Module build: record the API77 listener ABI facts at NVM time
    /// (`retain_gen2_ap_adapter`'s read, without retaining an AP consumer,
    /// so the station paths still see `ap_legacy_selected() == false`).
    #[cfg(feature = "module")]
    pub(in crate::iwlwifi) fn read_gen2_listener_abi(
        &mut self,
        api: &super::firmware_api::FirmwareApi<'_>,
        nvm: &super::station_api::Nvm,
    ) {
        self.gen2_listener_abi = super::ap_gen2_wire::Adapter::read(api, nvm).is_ok();
    }

    pub(super) fn gen2_profile(&mut self) -> Result<super::gen2_profile::Profile, &'static str> {
        if self.format != rx_rfh::CompletionFormat::Qu {
            return Err("MVM owner requires 22000 transport");
        }
        super::gen2_profile::select(
            self.device.id.device,
            self.mmio.read(super::regs::CSR_HW_REV),
            self.mmio.read(0x9c),
        )
        .map_err(|_| "unsupported Gen2 identity")
    }
    /// Actual live PCI/MAC/RF facts for binding signed platform power inputs.
    /// Read-only identity is never transmit or calibration authority.
    pub(super) fn gen2_power_facts(
        &mut self,
    ) -> Result<(super::gen2_profile::Profile, [u8; 16]), &'static str> {
        if self.format != rx_rfh::CompletionFormat::Qu || !self.mmio.authorized() {
            return Err("MVM power identity unavailable");
        }
        let revision = self.mmio.read(super::regs::CSR_HW_REV);
        let radio = self.mmio.read(0x9c);
        let profile = super::gen2_profile::select(self.device.id.device, revision, radio)
            .map_err(|_| "MVM power identity changed or disappeared")?;
        let mut facts = [0; 16];
        for (offset, value) in [
            (0, self.device.id.vendor),
            (2, self.device.id.device),
            (4, self.device.id.subsystem_vendor),
            (6, self.device.id.subsystem_id),
        ] {
            facts[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        facts[8..12].copy_from_slice(&revision.to_le_bytes());
        facts[12..].copy_from_slice(&radio.to_le_bytes());
        Ok((profile, facts))
    }

    pub(super) fn matches_firmware(&self, parsed: &ParsedUcode<'_>) -> bool {
        if self.format != rx_rfh::CompletionFormat::Qu
            || self.versions != parsed.api.commands
            || self.band_in_rx != (parsed.api.api_changes[1] & (1 << 27) != 0)
            || self.scan_fixed_antenna != parsed.api.has_capability(111)
            || self.scan_six_capabilities
                != (u8::from(parsed.api.has_capability(59))
                    | (u8::from(parsed.api.has_capability(10)) << 1))
            || self.resources.boot.phy_config != parsed.api.phy_config
        {
            return false;
        }
        let Ok(map) = super::context_v1::section_map(parsed) else {
            return false;
        };
        map.len() == self.resources.boot._sections.len()
            && map
                .into_iter()
                .zip(&self.resources.boot._sections)
                .all(|((index, _), buffer)| {
                    let payload = parsed.rt_sections[index].payload;
                    buffer.as_slice().get(..payload.len()) == Some(payload)
                })
    }

    pub fn version(&self, group: u8, command: u8) -> Option<(u8, u8)> {
        self.versions
            .chunks_exact(4)
            .find(|entry| entry[0] == command && entry[1] == group)
            .map(|entry| (entry[2], entry[3]))
    }

    /// Command payload lookup normalizes a narrow ID like Linux. Keep raw
    /// notification lookup and data TX header encoding separate.
    /// Station power-save firmware gates plus the command versions they
    /// select (`iwl_fw_lookup_cmd_ver(MAC_PM_POWER_TABLE / POWER_TABLE_CMD)`).
    /// `IWL_UCODE_TLV_CAPA_PROTECTED_TWT`: NL80211_EXT_FEATURE_PROTECTED_TWT.
    pub(in crate::iwlwifi) fn protected_twt(&self) -> bool {
        self.protected_twt
    }
    pub(in crate::iwlwifi) fn power_save_firmware(&self) -> super::ps::Firmware {
        super::ps::Firmware {
            mac_pm_version: self.version(1, 0xa9).map_or(0, |v| v.0),
            device_power_version: self.version(1, 0x77).map_or(0, |v| v.0),
            ..self.power_save_firmware
        }
    }

    /// `ieee80211_set_power_mgmt` state the next association's SMPS mode
    /// resolves from (smps.rs).
    pub(in crate::iwlwifi) fn set_user_power_save(&mut self, enabled: bool) {
        self.user_power_save = enabled;
    }
    pub(in crate::iwlwifi) fn user_power_save(&self) -> bool {
        self.user_power_save
    }
    /// Record the user TX power limit; a change is pending until taken.
    pub(in crate::iwlwifi) fn set_user_tx_power(&mut self, limit: Option<i8>) {
        if core::mem::replace(&mut self.user_tx_power, limit) != limit {
            self.user_tx_power_pending = true;
        }
    }
    /// Whether the user limit changed since the last call.
    pub(in crate::iwlwifi) fn take_user_tx_power_pending(&mut self) -> bool {
        core::mem::take(&mut self.user_tx_power_pending)
    }
    pub(in crate::iwlwifi) fn user_tx_power_pending(&self) -> bool {
        self.user_tx_power_pending
    }
    /// The radio-wide station statistics (station_stats.rs).
    pub(in crate::iwlwifi) fn station_radio(&self) -> &super::station_stats::Radio {
        &self.station_radio
    }
    pub(in crate::iwlwifi) fn station_radio_mut(&mut self) -> &mut super::station_stats::Radio {
        &mut self.station_radio
    }
    /// `fw_has_capa(&fw->ucode_capa, bit)` for the running image.
    pub(in crate::iwlwifi) fn firmware_capa(&self, bit: usize) -> bool {
        self.platform_facts.capa(bit)
    }
    /// `fw_has_api(&fw->ucode_capa, bit)` for the running image.
    pub(in crate::iwlwifi) fn firmware_api(&self, bit: usize) -> bool {
        self.platform_facts.api(bit)
    }
    pub(in crate::iwlwifi) fn user_tx_power(&self) -> Option<i8> {
        self.user_tx_power
    }
    /// The NVM RX antenna mask the station RLC was programmed with.
    pub(in crate::iwlwifi) fn station_rx_chains(&self) -> u32 {
        self.station_rx_chains
    }

    pub(super) fn command_version(&self, group: u8, command: u8) -> Option<u8> {
        self.version(if group == 0 { 1 } else { group }, command)
            .map(|entry| entry.0)
    }

    pub fn runtime_configuration(
        &self,
    ) -> Result<super::station_api::RuntimeConfiguration, &'static str> {
        if let Some((profile, _)) = self.api89 {
            return Ok(self.api89_runtime(profile));
        }
        if let Some(profile) = self.bz {
            return Ok(self.bz_runtime(profile));
        }
        super::station_api::runtime_configuration(
            self.device.id.device,
            self.version(1, 0x9b).ok_or("missing BT coexistence API")?.0,
            self.version(2, 1).ok_or("missing SoC configuration API")?.0,
            self.version(1, 0x77).ok_or("missing device power API")?.0,
        )
    }

    /// Linux-effective RBD count of the fallback RX queue; the bound for
    /// whole-ring drain attempts (`rx_depth() / 64` batches of 64).
    fn rx_depth(&self) -> usize {
        self.resources.rx.depth()
    }

    pub fn has_pending_rx(&self) -> bool {
        // SAFETY: coherent status allocation remains live until DMA stop;
        // hardware publishes this aligned u16 after completion descriptors.
        let closed = u16::from_le(unsafe {
            core::ptr::read_volatile(self.resources.rx.status.as_mut_ptr().cast::<u16>())
        }) as usize
            & (self.rx_depth() - 1);
        self.resources.rx.read != closed
    }

    pub fn irq_vector(&self) -> Option<u8> {
        self.interrupts
            .as_ref()
            .map(super::iwl_msix::Interrupts::vector)
    }

    /// Capture the IRQ count before polling completions, including when
    /// the command caller owns the device mutex across this wait.
    pub fn activity(&self) -> Activity {
        Activity {
            inner: super::iwl_msix::Activity::new(self.irq_vector(), 10),
            source: self.source_fence(),
        }
    }

    async fn sample_delay() {
        narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(1_000_000)).await;
    }

    async fn poll_register(
        &mut self,
        register: u32,
        mask: u32,
        expected: u32,
        ms: u64,
    ) -> Result<(), &'static str> {
        let deadline = narf_time::Deadline::after_ms(ms);
        loop {
            let value = self.mmio.read(register);
            if value == u32::MAX {
                return Err("Wi-Fi device disappeared");
            }
            if value & mask == expected {
                return Ok(());
            }
            if deadline.expired() {
                return Err("Wi-Fi register timeout");
            }
            Self::sample_delay().await;
        }
    }

    pub async fn start(&mut self, parsed: &ParsedUcode<'_>) -> Result<[u8; 6], &'static str> {
        #[cfg(feature = "builtin")]
        self.p2p.metadata(&parsed.api)?;
        self.prepare_station_profile(parsed)?;
        // iwl_mvm_mac_start: iwl_mvm_mei_get_ownership before the firmware
        // loads (mvm families only; mld has no iwlmei). Heap-held so the
        // boot futures that embed this one do not grow.
        #[cfg(feature = "builtin")]
        if self.format != rx_rfh::CompletionFormat::Bz {
            alloc::boxed::Box::pin(super::mei::before_start(self.device.addr)).await?;
        }
        use core::{
            future::{poll_fn, Future},
            pin::pin,
        };
        let assets = self.source_assets()?;
        let pci = self.cap;
        let result = {
            let mut future = pin!(self.start_inner(parsed));
            poll_fn(|cx| {
                assets
                    .invoke(|| {
                        super::mmio::invoke(&pci, || future.as_mut().poll(cx))
                            .map_err(|_| "Intel startup PCI authority revoked")
                    })
                    .unwrap_or_else(|e| core::task::Poll::Ready(Err(e)))
            })
            .await
        };
        if result.is_err() {
            self.fail();
        }
        #[cfg(feature = "builtin")]
        if let (Ok(mac), false) = (&result, self.format == rx_rfh::CompletionFormat::Bz) {
            super::mei::started(self.device.addr, *mac, self.radio_killed());
        }
        result
    }

    async fn start_inner(&mut self, parsed: &ParsedUcode<'_>) -> Result<[u8; 6], &'static str> {
        use super::regs::*;
        if super::chip_config_for_pci_id(self.device.id.vendor, self.device.id.device)
            .is_some_and(|chip| chip.mac == super::MacFamily::ScA0)
            && self.sc_identity.is_none()
        {
            return Err("Sc startup requires selected hardware identity");
        }
        if let Some(identity) = self.sc_identity {
            identity.check(&mut self.mmio)?;
        }
        super::mmio::set_master(&self.device, &self.cap, false)?;
        if self.format == rx_rfh::CompletionFormat::Qu {
            let hw_rev = self.mmio.read(CSR_HW_REV);
            let profile =
                super::gen2_profile::select(self.device.id.device, hw_rev, self.mmio.read(0x9c))
                    .map_err(|_| "unsupported Gen2 PCI/MAC/RF profile")?;
            let owner = self
                .resources
                .boot
                .prepare
                .as_mut()
                .ok_or("missing Gen2 preparation owner")?;
            let mut io = Gen2PrepareIo(&mut self.mmio);
            // SAFETY: Hardware exclusively retains the native function/cap,
            // PCI BME was verified off above, and all boot/queue mappings stay
            // owned. No DMA memory is released; no workers exist during boot.
            unsafe {
                owner
                    .prepare(&mut io, profile, hw_rev, parsed.api.phy_config)
                    .await
            }
            .map_err(|e| match e {
                // iwl_pcie_prepare_card_hw: trans->csme_own, -EBUSY.
                super::gen2_prepare::Error::CsmeOwned => "Wi-Fi device owned by CSME",
                _ => "Gen2 APM/NIC preparation failed",
            })?;
        } else {
            let control = self.mmio.read(CSR_HW_IF_CONFIG_REG);
            self.mmio.write(CSR_HW_IF_CONFIG_REG, control | (1 << 22));
            let ready = self
                .poll_register(CSR_HW_IF_CONFIG_REG, 1 << 22, 1 << 22, 50)
                .await;
            // iwl_pcie_prepare_card_hw: a NIC that does not become ready
            // while SAP is connected is CSME's (trans->csme_own).
            #[cfg(feature = "builtin")]
            if ready.is_err()
                && self.format == rx_rfh::CompletionFormat::Ax210
                && super::mei::is_connected()
            {
                return Err("Wi-Fi device owned by CSME");
            }
            ready?;
            self.mmio.write(0x88, 1 << 5); // OS_ALIVE mailbox
                                           // Reset before publishing DMA addresses, then retake ownership.
                                           // Bz reset lives in GP_CNTRL; older devices use CSR_RESET.
            let (reset, bit, delay_ms) = if self.format == rx_rfh::CompletionFormat::Bz {
                (CSR_GP_CNTRL, 1 << 31, 20)
            } else {
                (CSR_RESET, 1 << 7, 6)
            };
            let value = self.mmio.read(reset);
            self.mmio.write(reset, value | bit);
            narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(delay_ms * 1_000_000)).await;
            let control = self.mmio.read(CSR_HW_IF_CONFIG_REG);
            self.mmio.write(CSR_HW_IF_CONFIG_REG, control | (1 << 22));
            self.poll_register(CSR_HW_IF_CONFIG_REG, 1 << 22, 1 << 22, 50)
                .await?;
            self.mmio.write(0x88, 1 << 5);
            self.mmio.write(CSR_INT_MASK, 0);
            self.mmio.write(CSR_INT, u32::MAX);
            // APM workarounds: disable L0s RX, maximize FH wait threshold,
            // and permit the management bus to wake the PCIe link.
            for (register, bits) in [
                (0x100, 1 << 23),
                (0x240, 0xffff0000),
                (CSR_HW_IF_CONFIG_REG, 1 << 19),
            ] {
                let value = self.mmio.read(register);
                self.mmio.write(register, value | bits);
            }

            // Bz moved reset and clock handshakes into GP_CNTRL. Keep the
            // MAC access request asserted while the transport runs.
            let (request, ready) = if self.format == rx_rfh::CompletionFormat::Bz {
                (1 << 6 | 1 << 21, 1 << 20)
            } else {
                (1 << 2 | 1 << 3, 1)
            };
            let gp = self.mmio.read(CSR_GP_CNTRL);
            self.mmio.write(CSR_GP_CNTRL, gp | request);
            self.poll_register(CSR_GP_CNTRL, ready, ready, 25).await?;
        }

        if self.interrupts.is_none() {
            self.interrupts = Some(self.mmio.interrupts(&self.device)?);
        }
        // AX210/Bz/Sc use the UMAC interrupt selector, with peripherals
        // relocated by 0x300000. Reset clears the selector/IVARs,
        // so reprogram on every start while retaining the owned vector.
        if self.format == rx_rfh::CompletionFormat::Qu {
            super::transport::prph_write(&mut self.mmio, 0xA05C00, 1 << 25);
        } else {
            super::transport::prph_write_ax210(&mut self.mmio, 0xD05C00, 1 << 25);
        }
        self.interrupts
            .as_mut()
            .unwrap()
            .enable(self.format == rx_rfh::CompletionFormat::Bz)?;

        if let Some(identity) = self.sc_identity {
            identity.check(&mut self.mmio)?;
        }
        super::mmio::set_master(&self.device, &self.cap, true)?;
        self.armed = true;
        // Linux `iwl_pcie_gen2_rx_init` (`pcie/rx.c:1190-1193`) programs
        // the interrupt-coalescing timer before RX init: without this
        // the device interrupts at its reset default (0 = no
        // coalescing). NARF's families never select the legacy
        // `host_interrupt_operation_mode` workaround, so only the
        // timeout is programmed, via a read-modify-write that keeps
        // the register's upper bytes.
        super::transport::program_int_coalescing(&mut self.mmio);
        self.resources.rx.publish(&mut self.mmio)?;
        dma_barrier();
        self.debug_early(parsed);
        if self.format != rx_rfh::CompletionFormat::Qu {
            self.write_scratch_bios();
        }
        let boot = &self.resources.boot;
        if self.format == rx_rfh::CompletionFormat::Qu {
            super::context_v1::publish(&mut self.mmio, boot.context.dma_addr().raw())
                .map_err(|_| "invalid Gen2 context address")?;
            let profile = super::gen2_profile::select(
                self.device.id.device,
                self.mmio.read(CSR_HW_REV),
                self.mmio.read(0x9c),
            )
            .map_err(|_| "unsupported Gen2 PCI/MAC/RF profile")?;
            super::gen2_prepare::Owner::rom_ltr(&mut Gen2PrepareIo(&mut self.mmio), profile)
                .map_err(|_| "Gen2 ROM LTR configuration failed")?;
            super::context_v1::release(&mut self.mmio)
                .map_err(|_| "Gen2 CPU release authority revoked")?;
        } else {
            let regions = super::transport::Gen3BootRegions {
                ctxt_info_phys: boot.context.dma_addr().raw(),
                iml_phys: boot
                    .iml
                    .as_ref()
                    .ok_or("missing Gen3 IML")?
                    .dma_addr()
                    .raw(),
                iml_size: boot.iml_len as u32,
            };
            super::transport::start_gen3(&mut self.mmio, &regions, self.format);
        }
        self.finish_boot(parsed).await
    }
    /// `iwl_pcie_ctxt_info_v2_alloc`'s BIOS fields: `control_flags_ext`
    /// (DSBR URM bits, ECKV 32K clock) and `step_cfg` (UEFI STEP).
    #[inline(never)]
    fn write_scratch_bios(&mut self) {
        let config = self.bios_boot_config();
        let mut step = [0; 8];
        boot_context::put32(&mut step, 0, config.step[0]);
        boot_context::put32(&mut step, 4, config.step[1]);
        if let Some(scratch) = self.resources.boot.scratch.as_ref() {
            write_dma(
                scratch,
                boot_context::SCRATCH_CONTROL_FLAGS_EXT,
                &config.control_flags_ext().to_le_bytes(),
            );
            write_dma(scratch, boot_context::SCRATCH_STEP_CFG, &step);
            dma_barrier();
        }
    }

    async fn finish_boot(&mut self, parsed: &ParsedUcode<'_>) -> Result<[u8; 6], &'static str> {
        use super::regs::*;
        self.eht_source = None;
        let alive = match self.wait_notification(0, 1, 2000).await {
            // iwl_m{vm,ld}: an ALIVE timeout collects HOST_ALIVE_TIMEOUT.
            Err(e) if e == "firmware notification timed out" => {
                self.debug_sync_time_point(super::debug_ini::tp::HOST_ALIVE_TIMEOUT);
                return Err(e);
            }
            other => other?,
        };
        // iwl_pcie_check_hw_rf_kill at firmware start. Unified images run
        // in RF-kill (`run_in_rfkill`); the state goes to cfg80211.
        self.read_hw_rfkill();
        let alive_version = self
            .version(0, 1)
            .or_else(|| self.version(1, 1))
            .map(|v| v.1);
        let expected = match (self.format, alive_version) {
            (rx_rfh::CompletionFormat::Qu, Some(6)) => 144,
            (rx_rfh::CompletionFormat::Qu, _) => return Err("unsupported MVM ALIVE version"),
            (_, Some(6)) if self.is_mvm89() => 144,
            (_, Some(7)) => 144,
            (_, Some(8)) => 152,
            _ => return Err("unsupported ALIVE notification version"),
        };
        if alive.payload.len() != expected || alive.payload[..2] != 0xcafeu16.to_le_bytes() {
            return Err("invalid firmware ALIVE notification");
        }
        self.record_error_tables(parsed.api.error_tables, parsed.fw_version, &alive.payload);
        let sku = core::array::from_fn(|i| {
            u32::from_le_bytes(alive.payload[116 + i * 4..120 + i * 4].try_into().unwrap())
        });
        if self.format != rx_rfh::CompletionFormat::Qu && sku != [0; 3] {
            let pnvm = parsed.api.pnvm.ok_or("firmware needs external PNVM")?;
            let hw = self.mmio.read(CSR_HW_REV);
            let rf = self.mmio.read(0x9c);
            let chunks = super::pnvm::select(
                pnvm,
                sku,
                ((hw >> 4) & 0xfff) as u16,
                ((rf >> 12) & 0xfff) as u16,
            )?;
            self.resources
                .boot
                .set_pnvm(&chunks, parsed.api.has_capability(32))?;
            // Bz and Sc have a 0x300000 UMAC peripheral offset.
            let offset = 0x300000;
            super::transport::prph_write_ax210(&mut self.mmio, 0xA05C04 + offset, 1 << 20);
            let complete = self.wait_notification(0x0c, 0xfe, 250).await?;
            if complete.payload.len() < 4 || complete.payload[..4] != [0; 4] {
                return Err("PNVM initialization failed");
            }
        }
        self.retain_eht_boot(parsed, &alive.payload)?;
        // iwl_m{vm,ld}: IWL_FW_INI_TIME_POINT_AFTER_ALIVE after ALIVE and
        // the PNVM, before the init sequence.
        let after_alive = super::debug_ini::tp::AFTER_ALIVE;
        if self.debug_time_point_due(after_alive) {
            crate::future_heap::build(|| self.debug_time_point(after_alive)).await;
        }
        if self.format == rx_rfh::CompletionFormat::Qu || self.is_mvm89() {
            // MVM unified image: allow firmware to populate NVM, then signal
            // completion. Do not send MLD's separate PHY configuration flow.
            self.command(2, 3, &2u32.to_le_bytes()).await?;
            self.command(0xc, 0, &[0; 4]).await?;
            self.wait_notification(0, 4, 2000).await?;
        } else {
            self.command(2, 3, &4u32.to_le_bytes()).await?; // INIT_EXTENDED_CFG: PHY follows
            let version = self.version(1, 0x6a).map(|v| v.0).unwrap_or(1);
            let size = match version {
                1 => 12,
                3 => 28,
                _ => return Err("unsupported PHY configuration version"),
            };
            let mut phy = vec![0; size];
            boot_context::put32(&mut phy, 0, parsed.api.phy_config);
            boot_context::put32(&mut phy, 4, parsed.api.calibration[0]);
            boot_context::put32(&mut phy, 8, parsed.api.calibration[1]);
            if size == 28 {
                // iwl_mld_send_phy_cfg_cmd: phy_specific_cfg = the BIOS
                // phy filters (WPFC).
                let filters = self.bios_boot_config().phy_filters;
                for (index, filter) in filters.iter().enumerate() {
                    boot_context::put32(&mut phy, 12 + 4 * index, *filter);
                }
            }
            self.command(1, 0x6a, &phy).await?;
            self.wait_notification(0, 4, 2000).await?;
        }
        let base = if self.format == rx_rfh::CompletionFormat::Bz {
            0x30
        } else {
            0x380
        };
        for delta in [8, 0] {
            let a = self.mmio.read(base + delta);
            let b = self.mmio.read(base + delta + 4);
            let mac = [
                (a >> 24) as u8,
                (a >> 16) as u8,
                (a >> 8) as u8,
                a as u8,
                (b >> 8) as u8,
                b as u8,
            ];
            if mac[0] & 1 == 0 && mac != [0; 6] {
                return Ok(mac);
            }
        }
        Err("Wi-Fi hardware has no valid MAC address")
    }

    /// Mirror Linux's periodic one-shot lost-IRQ net
    /// (`drivers/net/wireless/intel/iwlwifi/pcie/rx.c:2094-2106`,
    /// `iwl-csr.h:40,191-192,640`).
    ///
    /// The driver can receive the RX interrupt before the device's
    /// shared-data update lands, so a periodic interrupt detects
    /// dangling RX activity. On any RX IRQ handling the timer is
    /// disabled first — it is a one-shot — and re-enabled (~8 ms,
    /// `CSR_INT_PERIODIC_ENA`) only if a real RX interrupt
    /// (`FH_RX`/`SW_RX`, here any RX-queue FH cause) was seen. If the
    /// firing was just the periodic interrupt itself, there was no
    /// dangling RX activity and the one-shot stays off until the next
    /// real RX interrupt re-arms it.
    ///
    /// NARF's `Activity` fallback timer (1 ms AP/P2P, 100 ms station
    /// in the pump) stays as the fallback; this is the fast path for
    /// a lost IRQ in station mode (~8 ms vs 100 ms). Timer-only wakes
    /// with no causes write nothing, so the timer is never re-armed
    /// by polling.
    fn periodic_irq_step(mmio: &mut impl IwlMmio, causes: super::iwl_msix::Causes) {
        let real_rx = causes.real_rx();
        if !real_rx && !causes.periodic() {
            return;
        }
        // Disable periodic interrupt; we use it as just a one-shot.
        mmio.write8(
            super::regs::CSR_INT_PERIODIC_REG,
            super::regs::CSR_INT_PERIODIC_DIS,
        );
        if real_rx {
            // Enable periodic interrupt in 8 msec only if we received a
            // real RX interrupt, to catch any dangling Rx interrupt.
            mmio.write8(
                super::regs::CSR_INT_PERIODIC_REG,
                super::regs::CSR_INT_PERIODIC_ENA,
            );
        }
    }

    pub fn poll(&mut self) -> Result<(), &'static str> {
        let result = self
            .source_fence()
            .and_then(|source| source.invoke(|| self.poll_inner()));
        if result.is_err() {
            self.fail();
        }
        result
    }

    fn poll_inner(&mut self) -> Result<(), &'static str> {
        if self.failed {
            return Err("Wi-Fi transport failed");
        }
        if let Some(interrupts) = &self.interrupts {
            let causes = interrupts.take_causes();
            if causes.fatal(self.format == rx_rfh::CompletionFormat::Bz) {
                // iwl_m{vm,ld}_nic_error -> iwl_fwrt_dump_error_logs,
                // unless the device is gone (iwl_trans_is_dead).
                if causes.fh != u32::MAX && causes.hw != u32::MAX {
                    self.dump_error_logs();
                    // iwl_fw_error_collect: MSIX_HW_INT_CAUSES_REG_HW_ERR
                    // selects the HW-error time point.
                    self.debug_error_time_point(causes.hw & (1 << 29) != 0);
                }
                return Err("Wi-Fi firmware/device error");
            }
            // MSIX_HW_INT_CAUSES_REG_RF_KILL: iwl_pcie_handle_rfkill_irq.
            // The switch's hardware block reaches cfg80211, which takes the
            // device down (the transport stops here); its release is
            // reported and the next operation restarts firmware.
            if causes.hw & (1 << 7) != 0 {
                let killed = self.mmio.read(super::regs::CSR_GP_CNTRL) & (1 << 27) == 0;
                self.set_hw_rfkill(killed);
                if killed {
                    return Err("Wi-Fi hardware radio disabled");
                }
            }
            // Linux `pcie/rx.c:2094-2106`: the periodic interrupt is a
            // one-shot lost-IRQ net, not a poll timer. A bare periodic
            // firing only wakes this poll (the drain below still runs);
            // the timer is re-armed only by a real RX interrupt.
            Self::periodic_irq_step(&mut self.mmio, causes);
        }
        // Fixed original source/provider observations only. A closed probe
        // subscriber must drive a native filter-clear receipt while idle.
        #[cfg(feature = "builtin")]
        self.client_refresh_filter();
        let capture = self.rx_epoch.capture();
        #[cfg(feature = "builtin")]
        let p2p_capture = self.p2p.copy_grant();
        #[cfg(feature = "builtin")]
        let go_capture = self.p2p_go.clone();
        #[cfg(feature = "builtin")]
        let client_capture = self.p2p_client.clone();
        #[cfg(feature = "builtin")]
        let client_registrations = self
            .client_rx
            .as_ref()
            .map(|host| alloc::sync::Arc::new(host.snapshot()));
        #[cfg(feature = "builtin")]
        let client_owner = client_capture.as_ref().and_then(|native| {
            if native.observation().is_err()
                || self.format == rx_rfh::CompletionFormat::Qu && self.client_rx_mvm.is_none()
            {
                return None;
            }
            Some(alloc::sync::Arc::new(super::p2p_client_rx::CopyOwner {
                native: native.clone(),
                port: self.client_receiver.as_ref()?.capture()?,
                source: self.client_receive_source().ok()?,
                receive: self.receive_publication()?,
                mvm: self.client_rx_mvm.clone(),
            }))
        });
        let mut copied = self.resources.rx.drain(&mut self.mmio)?;
        for queue in &mut self.resources.extra_rx {
            copied.extend(queue.drain(&mut self.mmio)?);
        }
        for mut packet in copied {
            packet.receive_epoch = capture;
            if packet.receive_queue != 0
                && !(packet.header.group_id == 0 && matches!(packet.header.cmd, 0xc1..=0xc3)
                    || packet.header.group_id == 5 && packet.header.cmd == 0xff
                    // RSC_NOTIF reports each queue's own counters after D3.
                    || packet.header.group_id == 5 && packet.header.cmd == 0xf1)
            {
                // Command/control ownership belongs to fallback0. A payload
                // copied from another physical ring cannot complete its DMA.
                continue;
            }
            #[cfg(feature = "builtin")]
            if self.p2p.observe(&packet, p2p_capture.as_ref())? {
                continue;
            }
            #[cfg(feature = "builtin")]
            if let Some(go) = &go_capture {
                if go.receive(&packet)? {
                    continue;
                }
            }
            #[cfg(feature = "builtin")]
            if let Some(client) = &client_capture {
                if packet.receive_queue == 0
                    && packet.header.group_id == 0
                    && packet.header.cmd == 0xc1
                {
                    if let Some(mpdu) = self.ap_mpdu(&packet.payload) {
                        client.receive(&mpdu, self.band_in_rx_supported())?;
                        if let (Some(registrations), Some(owner)) =
                            (&client_registrations, &client_owner)
                        {
                            let publications = registrations.copy(
                                owner,
                                &packet,
                                &mpdu,
                                self.band_in_rx_supported(),
                            );
                            let available = 64usize.saturating_sub(self.client_copies.len());
                            self.client_copies
                                .extend(publications.into_iter().take(available));
                        }
                    }
                }
            }
            if packet.header.group_id == 0 && packet.header.cmd == 0xc9 {
                #[cfg(feature = "builtin")]
                if let Some(client) = &self.p2p_client {
                    client.retire();
                    return Err("P2P client native MCC changed; reassociation required");
                }
                if let Some(policy) = &self.rf_policy {
                    policy.invalidate();
                    return Err("Intel native MCC changed during retained RF policy");
                }
                if self.scan_mcc_watch {
                    return Err("Intel native MCC changed during retained firmware scan");
                }
            }
            if packet.header.group_id == 0 && packet.header.cmd == 0xc5 {
                if !self.compressed_ba_supported() {
                    return Err("unsupported compressed BA notification");
                }
                if self.format == rx_rfh::CompletionFormat::Qu {
                    super::aggregation::validate_gen2_tx_ba(&packet.payload)?;
                }
                super::aggregation::complete_tx_ba(&mut self.resources.data, &packet.payload)?;
                self.station_radio
                    .block_ack(narf_time::wall::monotonic_ns() / 1_000_000);
                continue;
            }
            if packet.header.group_id == 0 && packet.header.cmd == 0x1c {
                if packet.payload.len() < 38 {
                    return Err("short TX completion");
                }
                let id = u16::from_le_bytes(packet.payload[36..38].try_into().unwrap());
                let queue = self
                    .resources
                    .data
                    .iter_mut()
                    .find(|q| q.id() == Some(id))
                    .ok_or("TX completion for unknown queue")?;
                let first = queue.next_completion();
                let (ssn, success) = queue.complete(&packet.payload)?;
                // iwl_tx_resp.failure_frame (offset 3).
                self.station_radio.tx_response(
                    packet.payload[3],
                    success,
                    narf_time::wall::monotonic_ns() / 1_000_000,
                );
                if self.tx_completed.len() == 256 {
                    return Err("unconsumed TX completion overflow");
                }
                self.tx_completed
                    .push_back((id, if success { ssn } else { first }, success));
                continue;
            }
            if self.resources.commands.complete(packet.header)? {
                if self.responses.len() == COMMAND_DEPTH {
                    self.responses.pop_front();
                }
                self.responses.push_back(packet);
            } else {
                if self.thermal_notification(&packet)?
                    || self.rfi_notification(&packet)
                    || self.coex_notification(&packet)
                {
                    continue;
                }
                if self.notifications.len() == 256 {
                    return Err("native Intel notification ownership overflow");
                }
                self.notifications.push_back(packet);
            }
        }
        Ok(())
    }

    pub async fn allocate_tx(&mut self, station: u8, tid: u8) -> Result<u16, &'static str> {
        if self.version(5, 0x17).map(|v| v.0) != Some(3) {
            return Err("unsupported queue allocation version");
        }
        let mut queue =
            super::data_queue::DataQueue::for_format_for(self.dma_device.clone(), self.format)?;
        #[cfg(any(test, feature = "kernel-test"))]
        queue.trace_for_model(self.resources.commands.trace.clone());
        let body = queue.configure(station, tid)?;
        let index = self.resources.data.len();
        // Pin BEFORE publishing the allocation command. Timeout does
        // not prove the device failed to fetch the queue addresses.
        self.resources.data.push(queue);
        let reply = self.command(5, 0x17, &body).await?;
        let id = self.resources.data[index].activate(&reply.payload)?;
        if self.resources.data[..index]
            .iter()
            .any(|q| q.id() == Some(id))
        {
            self.failed = true;
            return Err("firmware reused an active queue ID");
        }
        Ok(id)
    }

    pub fn check_aggregation_api(&self) -> Result<(), &'static str> {
        if self.version(5, 0x16).map(|v| v.0) != Some(2) || !self.compressed_ba_supported() {
            return Err("firmware has no supported Block Ack API");
        }
        Ok(())
    }

    pub fn enable_aggregation(&mut self) -> Result<(), &'static str> {
        self.check_aggregation_api()?;
        for queue in &mut self.resources.data {
            queue.enable_aggregation();
        }
        Ok(())
    }

    pub(super) fn gen2_tx_aggregation(
        &mut self,
        id: u16,
        enabled: bool,
    ) -> Result<(), &'static str> {
        if self.format != rx_rfh::CompletionFormat::Qu
            || !matches!(self.version(0, 0xc5).map(|v| v.1), Some(4 | 6 | 7))
        {
            return Err("unsupported Gen2 compressed BA contract");
        }
        self.resources
            .data
            .iter_mut()
            .find(|q| q.id() == Some(id))
            .ok_or("unknown Gen2 aggregate queue")?
            .gen2_aggregation(enabled)
    }

    /// One retained bounded batch. Every descriptor owns a separate DMA buffer;
    /// native TX_CMD singles and compressed-BA prefixes are the only reclaimers.
    pub(super) async fn transmit_gen2_batch(
        &mut self,
        id: u16,
        frames: &[(Vec<u8>, u32)],
    ) -> Result<(), &'static str> {
        if frames.is_empty()
            || frames.len() > 8
            || !self.idle_tx_binding(id, 0, 0)
            || !self
                .resources
                .data
                .iter()
                .any(|q| q.id() == Some(id) && q.aggregated())
        {
            return Err("invalid Gen2 aggregate batch owner");
        }
        self.tx_completed.retain(|entry| entry.0 != id);
        for (frame, assist) in frames {
            if self
                .station_stop
                .as_ref()
                .is_some_and(|s| s.load(Ordering::Acquire))
            {
                return Err("MVM batch closed before native publication");
            }
            self.enqueue_transmit_assisted(id, frame, 26, None, *assist)?;
        }
        let deadline = narf_time::Deadline::after_ms(2000);
        loop {
            let activity = self.activity();
            self.poll()?;
            // A failed single identifies the oldest failed frame; subsequent
            // frames in that same reclaim interval were already acknowledged.
            // Failure never authorizes resubmission or a successful batch.
            if self.tx_completed.iter().any(|e| e.0 == id && !e.2) {
                return Err("Gen2 aggregate native single retry failed");
            }
            self.tx_completed.retain(|e| e.0 != id);
            if self.idle_tx_binding(id, 0, 0) {
                return Ok(());
            }
            if deadline.expired() {
                self.failed = true;
                return Err("Gen2 aggregate terminal prefix timeout");
            }
            activity.await;
        }
    }

    /// Linux mld/tx.c `iwl_mld_update_sta_txqs`: SCD_QUEUE_CONFIG MODIFY
    /// moves every allocated queue of the AP MLD station from `old` to
    /// `new` STA mask, TID by TID (management queue as IWL_MGMT_TID).
    /// Queues must already be quiesced: an outstanding descriptor's
    /// completion is never re-attributed to a different link STA set.
    pub(super) async fn modify_tx_station_mask(
        &mut self,
        old: u32,
        new: u32,
    ) -> Result<(), &'static str> {
        if self.failed || self.version(5, 0x17).map(|v| v.0) != Some(3) || old == 0 || new == 0 {
            return Err("unsupported or failed TX queue STA mask change");
        }
        let targets: Vec<(u16, u8)> = self
            .resources
            .data
            .iter()
            .filter(|q| q.station_mask() == Some(old))
            .map(|q| {
                if !q.is_idle() {
                    return Err("TX queue STA mask change before quiescing");
                }
                Ok((q.id().unwrap(), q.tid().unwrap()))
            })
            .collect::<Result<_, _>>()?;
        for (id, tid) in targets {
            let mut body = [0; 36];
            boot_context::put32(&mut body, 0, 2); // IWL_SCD_QUEUE_MODIFY
            boot_context::put32(&mut body, 4, old);
            boot_context::put32(&mut body, 8, u32::from(tid));
            boot_context::put32(&mut body, 12, new);
            if let Err(reason) = self.command(5, 0x17, &body).await {
                // The firmware's queue mask is no longer known.
                self.failed = true;
                return Err(reason);
            }
            let queue = self
                .resources
                .data
                .iter_mut()
                .find(|q| q.id() == Some(id))
                .ok_or("TX queue vanished during STA mask change")?;
            queue.modify_station_mask(old, new)?;
        }
        Ok(())
    }

    pub async fn remove_tx(&mut self, id: u16, station: u8, tid: u8) -> Result<(), &'static str> {
        self.remove_idle_tx(id, station, tid).await
    }

    /// Retire an unused prerequisite queue only after its exact firmware
    /// remove receipt. Caller cancellation retains both queue DMA and the
    /// command allocation. Active station teardown uses its separate drain.
    pub(super) async fn remove_idle_tx(
        &mut self,
        id: u16,
        station: u8,
        tid: u8,
    ) -> Result<(), &'static str> {
        if self.failed || self.version(5, 0x17).map(|v| v.0) != Some(3) {
            return Err("unsupported or failed idle TX queue retirement");
        }
        let index = self
            .resources
            .data
            .iter()
            .position(|q| q.id() == Some(id))
            .ok_or("unknown idle TX queue")?;
        let mut body = [0; 36];
        boot_context::put32(&mut body, 0, 1);
        1u32.checked_shl(u32::from(station))
            .ok_or("invalid idle TX station")?;
        // Linux mld/tx.c iwl_mld_remove_txq names the queue's current
        // full STA mask, including any further MLD link STA.
        let mask = self.resources.data[index]
            .station_mask()
            .ok_or("unknown idle TX queue")?;
        boot_context::put32(&mut body, 4, mask);
        boot_context::put32(&mut body, 8, u32::from(tid));
        // Reserve before publication: dropping the waiter cannot reopen
        // packet admission, replay REMOVE or let ADD reuse this native ID.
        self.resources.data[index].begin_remove(station, tid)?;
        let reply = self.command(5, 0x17, &body).await?;
        // fw/api/datapath.h documents the API-v2 iwl_tx_queue_cfg_rsp
        // for allocation/config/removal, not an empty status-less ACK.
        // REMOVE must name this retained queue and report success. Its
        // initial-write-pointer field belongs to ADD and is not adopted
        // when retiring an idle queue.
        let response = &reply.payload;
        if response.len() != 8
            || u16::from_le_bytes(response[..2].try_into().unwrap()) != id
            || response[2..4] != [0; 2]
            || response[6..8] != [0; 2]
        {
            self.failed = true;
            return Err("invalid idle TX queue remove receipt");
        }
        self.resources.data.remove(index);
        Ok(())
    }

    /// Bz and later hardware include the SNAP header in the RX
    /// `CHECKSUM_COMPLETE` raw sum (`iwl_mvm_create_skb`); AX210 does not.
    pub(super) fn rx_checksum_includes_snap(&self) -> Option<bool> {
        match self.format {
            rx_rfh::CompletionFormat::Qu => None,
            rx_rfh::CompletionFormat::Ax210 => Some(false),
            rx_rfh::CompletionFormat::Bz => Some(true),
        }
    }

    fn count_protected(&mut self, frame: &[u8], assist: u32) {
        if assist & super::data_queue::HOST_PROTECTED == 0
            && frame.get(1).is_some_and(|fc| fc & 0x40 != 0)
        {
            self.protected_tx = self.protected_tx.saturating_add(1);
        }
    }

    /// Monotonic count of published protected MPDUs (see `protected_tx`).
    pub(super) fn protected_transmits(&self) -> u64 {
        self.protected_tx
    }

    pub(super) fn install_rf_policy(
        &mut self,
        policy: super::mld_policy::Authority,
    ) -> Result<(), &'static str> {
        policy.check()?;
        self.rf_policy = Some(policy);
        Ok(())
    }
    pub(super) fn rf_policy_validity(&self) -> Result<super::mld_policy::Validity, &'static str> {
        self.rf_policy
            .as_ref()
            .map(super::mld_policy::Authority::validity)
            .ok_or("Intel native RF policy owner absent")
    }
    pub(super) fn rf_policy_clone(&self) -> Option<super::mld_policy::Authority> {
        self.rf_policy.clone()
    }
    pub(super) fn watch_scan_mcc(&mut self, active: bool) {
        self.scan_mcc_watch = active;
    }

    pub(super) fn clear_rf_policy(&mut self) {
        // The module build carries none of these AP/P2P role owners.
        #[cfg(feature = "builtin")]
        {
            self.p2p_go = None;
            self.client_request = None;
            self.client_rx_mvm = None;
            self.client_copies.clear();
            if let Some(client) = self.p2p_client.take() {
                client.retire();
            }
            self.ap_request = None;
            if let Some(owner) = self.ap_owner.take() {
                owner.retire();
            }
        }
        self.six_tx_profile = None;
        self.mld_link = None;
        if let Some(policy) = self.rf_policy.take() {
            policy.invalidate();
        }
    }

    pub fn fail(&mut self) {
        // __iwl_mvm_mac_stop: iwl_mvm_mei_device_state(false).
        #[cfg(feature = "builtin")]
        if self.format != rx_rfh::CompletionFormat::Bz {
            super::mei::stopped(self.device.addr);
        }
        self.failed = true;
        self.rx_epoch.deny();
        #[cfg(feature = "builtin")]
        self.p2p.deny();
        #[cfg(feature = "builtin")]
        if let Some(client) = &self.p2p_client {
            client.retire();
        }
    }
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Reinitialize after a cancelled control operation or firmware
    /// failure. Old allocations are freed only after DMA stop and BME
    /// disable, exactly as on final teardown.
    /// System-suspend transport stop, following Linux
    /// `pcie/gen1_2/trans-gen2.c::_iwl_trans_pcie_gen2_stop_device`:
    /// mask interrupts, stop the bus master and wait for its acknowledgement
    /// (`iwl_pcie_apm_stop_master`), software-reset the NIC
    /// (`iwl_trans_pcie_sw_reset`) and clear PCI bus mastering. Allocations
    /// are retained (DMA is provably stopped) until the resume restart
    /// replaces them, or final teardown frees them.
    pub async fn stop_for_suspend(&mut self) -> Result<(), &'static str> {
        self.clear_rf_policy();
        self.fail();
        if let Some(interrupts) = &mut self.interrupts {
            interrupts.mask();
        }
        self.mmio.write(super::regs::CSR_INT_MASK, 0);
        let bz = self.format == rx_rfh::CompletionFormat::Bz;
        let stopped = if self.armed {
            let (register, request, done) = if bz {
                (super::regs::CSR_GP_CNTRL, 1 << 29, 1 << 28)
            } else {
                (super::regs::CSR_RESET, 1 << 9, 1 << 8)
            };
            let value = self.mmio.read(register);
            self.mmio.write(register, value | request);
            // Keep the bounded proof result, but never let an ambiguous
            // engine ACK skip the independent RF-reset/BME-off attempts.
            let result = self.poll_register(register, done, done, 100).await;
            if bz {
                // Linux iwl_pcie_apm_stop_master waits10..20ms after its Bz
                // stop attempt, including timeout, before the SW reset.
                narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(10_000_000)).await;
            }
            result
        } else {
            Ok(())
        };
        let authority = self.authority(false);
        let device = self.device;
        let cap = self.cap;
        let result = self.finish_stop(stopped, || {
            if authority.native {
                super::mmio::set_master(&device, &cap, false)
            } else {
                // Explicit RAM backend: invoke its real PCI capability;
                // the fixture owns no physical config space or bus master.
                authority.invoke(|| Ok(()))
            }
        });
        if result.is_ok() {
            self.scan_mcc_watch = false;
        }
        result
    }

    /// `iwl_trans_set_q_ptrs` on the WoWLAN offload TID queue.
    pub(in crate::iwlwifi) fn advance_queue_pointers(
        &mut self,
        id: u16,
        frames: u16,
    ) -> Result<(), &'static str> {
        self.resources
            .data
            .iter_mut()
            .find(|queue| queue.id() == Some(id))
            .ok_or("WoWLAN offload queue absent")?
            .advance_pointers(frames)
    }

    pub(in crate::iwlwifi) fn d3_transport_supported(&self) -> bool {
        self.format == rx_rfh::CompletionFormat::Qu
    }

    pub(in crate::iwlwifi) fn is_in_d3(&self) -> bool {
        self.in_d3
    }

    fn finish_stop(
        &mut self,
        stopped: Result<(), &'static str>,
        disable_master: impl FnOnce() -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        // Always attempt the physical RF reset and BME disable, as Linux
        // does after iwl_pcie_apm_stop_master warns about a missing ACK.
        let (register, reset) = if self.format == rx_rfh::CompletionFormat::Bz {
            (super::regs::CSR_GP_CNTRL, 1 << 31)
        } else {
            (super::regs::CSR_RESET, 1 << 7)
        };
        let value = self.mmio.read(register);
        self.mmio.write(register, value | reset);
        disable_master()?;
        // BME-off/reset do not prove already-issued DMA drained. Keep the
        // transport armed and every allocation pinned if that ACK was lost.
        stopped?;
        self.armed = false;
        #[cfg(feature = "builtin")]
        self.p2p.reset_after_dma_stop();
        self.notifications.clear();
        self.responses.clear();
        self.tx_completed.clear();
        Ok(())
    }

    pub async fn restart(&mut self, parsed: &ParsedUcode<'_>) -> Result<[u8; 6], &'static str> {
        self.clear_rf_policy();
        self.fail();
        if let Some(interrupts) = &mut self.interrupts {
            interrupts.mask();
        }
        self.mmio.write(super::regs::CSR_INT_MASK, 0);
        if self.armed {
            let (register, request, done) = if self.format == rx_rfh::CompletionFormat::Bz {
                (super::regs::CSR_GP_CNTRL, 1 << 29, 1 << 28)
            } else {
                (super::regs::CSR_RESET, 1 << 9, 1 << 8)
            };
            let value = self.mmio.read(register);
            self.mmio.write(register, value | request);
            self.poll_register(register, done, done, 100).await?;
        }
        super::mmio::set_master(&self.device, &self.cap, false)?;
        let rx =
            ReceiveQueue::for_queue_for(&self.dma_device, self.format, 0, self.format.rx_depth())?;
        let commands = CommandQueue::new_for(self.dma_device.clone())?;
        let boot = BootImage::new(
            parsed,
            self.mmio.read(super::regs::CSR_HW_REV) as u16,
            &rx,
            &commands,
        )?;
        // The DRAM monitor outlives restarts (iwl_dbg_tlv_init_cfg clears it).
        let debug = self.resources.debug.take();
        let resources = Resources {
            rx,
            extra_rx: Vec::new(),
            commands,
            boot,
            data: Vec::new(),
            debug,
        };
        // SAFETY: DMA stop was acknowledged and PCI BME is clear.
        // All fallible allocations precede this replacement.
        unsafe {
            core::mem::ManuallyDrop::drop(&mut self.resources);
        }
        self.resources = core::mem::ManuallyDrop::new(resources);
        self.platform_power = platform_power::State::default();
        self.shared_memory = smem::State::new(parsed);
        self.receive_queues = rx_multi::State::new(parsed);
        self.rx_epoch.reset_after_dma_stop();
        #[cfg(feature = "builtin")]
        self.p2p.reset_after_dma_stop();
        self.scan_mcc_watch = false;
        self.armed = false;
        self.failed = false;
        self.in_d3 = false;
        self.notifications.clear();
        self.responses.clear();
        self.tx_completed.clear();
        self.start(parsed).await
    }

    /// Stop submitting encrypted data before replacing a station key; all
    /// frames using the previous key must have terminal TX completions.
    pub async fn drain_transmits(&mut self) -> Result<(), &'static str> {
        let deadline = narf_time::Deadline::after_ms(2000);
        loop {
            let activity = self.activity();
            self.poll()?;
            self.retire_transmits();
            if self
                .resources
                .data
                .iter()
                .all(super::data_queue::DataQueue::is_idle)
            {
                return Ok(());
            }
            if deadline.expired() {
                self.failed = true;
                return Err("TX drain before key replacement timed out");
            }
            activity.await;
        }
    }

    /// Discard RX MPDUs and reorder releases captured across a key/session
    /// transition. Other firmware notifications remain available.
    pub fn discard_key_transition_rx(&mut self) -> Result<(), &'static str> {
        for _ in 0..self.rx_depth() / 64 + 1 {
            self.poll()?;
            self.notifications
                .retain(|p| p.header.group_id != 0 || !matches!(p.header.cmd, 0xc1..=0xc3));
            if !self.has_pending_rx() {
                return Ok(());
            }
        }
        self.failed = true;
        Err("RX did not quiesce across key replacement")
    }

    pub(super) fn transmit_space(&self, id: u16) -> Result<bool, &'static str> {
        if self.failed {
            return Err("Wi-Fi transport failed");
        }
        if !self.mmio.authorized() {
            return Err("Wi-Fi authority revoked");
        }
        self.resources
            .data
            .iter()
            .find(|queue| queue.id() == Some(id))
            .map(super::data_queue::DataQueue::has_space)
            .ok_or("unknown TX queue")
    }

    pub fn enqueue_transmit(
        &mut self,
        id: u16,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
    ) -> Result<(), &'static str> {
        self.enqueue_transmit_assisted(id, frame, header_len, rate, 0)
    }

    pub fn enqueue_transmit_assisted(
        &mut self,
        id: u16,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
        assist: u32,
    ) -> Result<(), &'static str> {
        if self.failed {
            return Err("Wi-Fi transport failed");
        }
        self.check_p2p_tx_publication()?;
        self.check_client_tx_publication()?;
        let sources = self.source_fence()?;
        self.check_six_tx_publication()?;
        let queue = self
            .resources
            .data
            .iter_mut()
            .find(|q| q.id() == Some(id))
            .ok_or("unknown TX queue")?;
        sources.invoke_packet(|| {
            queue.send_assisted(&mut self.mmio, frame, header_len, rate, assist)
        })?;
        self.count_protected(frame, assist);
        Ok(())
    }

    /// An unused prerequisite queue must still belong to the exact peer/TID.
    pub(super) fn idle_tx_binding(&self, id: u16, station: u8, tid: u8) -> bool {
        !self.failed
            && self
                .resources
                .data
                .iter()
                .any(|queue| queue.id() == Some(id) && queue.ready_binding(station, tid))
    }

    /// The caller owns the async device mutex, so no other submission or
    /// completion waiter can consume this queue's newly available credit.
    /// Polling here drains DMA even while the background RX task is excluded.
    pub(super) async fn wait_tx_space(&mut self, id: u16) -> Result<(), &'static str> {
        let deadline = narf_time::Deadline::after_ms(2000);
        loop {
            let activity = self.activity();
            self.poll()?;
            self.retire_transmits();
            let queue = self
                .resources
                .data
                .iter()
                .find(|q| q.id() == Some(id))
                .ok_or("unknown TX queue")?;
            if queue.has_space() {
                return Ok(());
            }
            if deadline.expired() {
                self.failed = true;
                return Err("TX queue credit timed out");
            }
            activity.await;
        }
    }

    /// Best-effort network packets do not have a waiting future. DMA
    /// has already been reclaimed by validated TX responses in poll().
    pub fn retire_transmits(&mut self) {
        self.tx_completed.clear();
    }

    pub async fn transmit(
        &mut self,
        id: u16,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
    ) -> Result<(), &'static str> {
        self.transmit_owned(id, frame, header_len, rate, false, 0, None)
            .await
    }

    /// Data transmission with checksum `offload_assist` bits prepared by
    /// [`super::csum::prepare_tx`].
    pub async fn transmit_assisted(
        &mut self,
        id: u16,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
        assist: u32,
    ) -> Result<(), &'static str> {
        self.transmit_owned(id, frame, header_len, rate, false, assist, None)
            .await
    }

    /// The close owner's own final management frame (Linux mac80211
    /// `ieee80211_set_disassoc(tx=true)`). Host stop forbids every other
    /// publication; it cannot forbid the frame which implements that stop.
    pub async fn transmit_closing(
        &mut self,
        id: u16,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
    ) -> Result<(), &'static str> {
        self.transmit_owned(id, frame, header_len, rate, true, 0, None)
            .await
    }

    pub(in crate::iwlwifi) async fn transmit_ap(
        &mut self,
        id: u16,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
        encrypt: bool,
    ) -> Result<(), &'static str> {
        self.transmit_owned(id, frame, header_len, rate, false, 0, Some(encrypt))
            .await
    }
    #[allow(clippy::too_many_arguments)]
    async fn transmit_owned(
        &mut self,
        id: u16,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
        closing: bool,
        assist: u32,
        encrypt: Option<bool>,
    ) -> Result<(), &'static str> {
        // A credit wait can copy a newer AP TPE. Resolve its exact native
        // power receipt before publishing this still-unsubmitted frame.
        let mut ready = false;
        for _ in 0..16 {
            self.wait_tx_space(id).await?;
            match self.check_six_tx_publication() {
                Ok(()) => {
                    ready = true;
                    break;
                }
                Err(super::six_ghz_station::UPDATE_REQUIRED) => self.service_six_power().await?,
                Err(reason) => return Err(reason),
            }
        }
        if !ready {
            self.fail();
            return Err("6GHz TPE changed continuously before TX publication");
        }
        if !closing
            && self
                .station_stop
                .as_ref()
                .is_some_and(|stop| stop.load(Ordering::Acquire))
        {
            return Err("MVM station closed before native packet publication");
        }
        self.check_p2p_tx_publication()?;
        self.service_p2p_client().await?;
        let projected = if encrypt.is_some() {
            self.project_go_probe(frame)?
        } else {
            None
        };
        let frame = projected.as_deref().unwrap_or(frame);
        let sources = self.source_fence()?;
        self.check_six_tx_publication()?;
        let queue = self
            .resources
            .data
            .iter_mut()
            .find(|q| q.id() == Some(id))
            .ok_or("unknown TX queue")?;
        let ssn = sources.invoke_packet(|| match encrypt {
            Some(encrypt) => queue.send_ap(&mut self.mmio, frame, header_len, rate, encrypt),
            None => queue.send_assisted(&mut self.mmio, frame, header_len, rate, assist),
        })?;
        self.count_protected(frame, assist);
        let deadline = narf_time::Deadline::after_ms(2000);
        loop {
            let activity = self.activity();
            self.poll()?;
            if let Some(index) = self
                .tx_completed
                .iter()
                .position(|entry| entry.0 == id && entry.1 == ssn)
            {
                return if self.tx_completed.remove(index).unwrap().2 {
                    Ok(())
                } else {
                    Err(TX_FAILED)
                };
            }
            // A compressed BA cumulatively retires successful frames. A
            // failed MPDU is retried singly and reported through TX_CMD.
            if self
                .resources
                .data
                .iter()
                .find(|q| q.id() == Some(id))
                .is_some_and(|q| q.has_completed(ssn))
            {
                return Ok(());
            }
            if deadline.expired() {
                self.failed = true;
                return Err("TX completion timed out");
            }
            activity.await;
        }
    }

    pub async fn command(
        &mut self,
        group: u8,
        command: u8,
        payload: &[u8],
    ) -> Result<Packet, &'static str> {
        // All reached MVM/MLD callers pass bare opcodes/WIDE_IDs. Their
        // command-ID version is0 even when the payload layout is v3/v5/v12.
        // fw/api/cmdhdr.h extracts wire version only from ID bits16..23;
        // pcie/gen1_2/tx-gen2.c copies those bits into hdr_wide.version.
        // This is independent of Qu/AX210/Bz completion formats. An actual
        // explicitly versioned command ID must use the explicit API below;
        // payload version discovery never synthesizes command-ID bits.
        self.command_with_header_version(group, command, payload, 0)
            .await
    }

    /// Linux `iwl_trans_pcie_send_hcmd_sync` (pcie/tx.c) pokes PCI
    /// config space — a `PCI_VENDOR_ID` dword read — after 200 ms with
    /// no command response, to wake a sleeping PCI link before the
    /// 2000 ms timeout. The value is discarded; the read itself is the
    /// wake. Failures are ignored: a device that has fallen off the bus
    /// reads all-ones and the deadline still fails the command below.
    /// Module builds have no config-space path (same split as the
    /// `read_config32` use in `runtime_debug_ini`); there the poke is
    /// a no-op.
    #[cfg(feature = "builtin")]
    fn poke_pci_link(&mut self) {
        #[cfg(any(test, feature = "kernel-test"))]
        {
            self.poke_count += 1;
        }
        let _ = super::mmio::invoke(&self.cap, || {
            narf_bus::pci::read_config32(&self.cap, &self.device, 0)
        });
    }
    #[cfg(not(feature = "builtin"))]
    fn poke_pci_link(&mut self) {
        #[cfg(any(test, feature = "kernel-test"))]
        {
            self.poke_count += 1;
        }
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn poke_count(&self) -> u32 {
        self.poke_count
    }

    /// Linux `iwl_trans_pcie_sync_nmi` (pcie/trans.c), run by
    /// `iwl_trans_pcie_send_hcmd_sync` when a host command times out:
    /// force a firmware NMI (`iwl_trans_force_nmi`), wait up to
    /// `IWL_TRANS_NMI_TIMEOUT` (HZ / 4) for the firmware's SW_ERR
    /// interrupt cause and clear it, then take the firmware-error path
    /// (`iwl_trans_fw_error` -> `iwl_mvm_nic_error`): dump the error logs
    /// unless the device is gone (`iwl_trans_is_dead`) and collect the
    /// error time point (`iwl_fw_error_collect`). Linux masks interrupts
    /// around the wait so its handler cannot consume the cause; here the
    /// latched and fresh causes are taken together, which also discards
    /// the others: the caller fails the transport next.
    async fn sync_nmi(&mut self) {
        use super::regs;
        // iwl_trans_force_nmi, by family (22000 has no UMAC relocation).
        match self.format {
            rx_rfh::CompletionFormat::Qu => super::transport::prph_write(
                &mut self.mmio,
                regs::UREG_NIC_SET_NMI_DRIVER,
                regs::NIC_SET_NMI_DRIVER_NMI_FROM_DRIVER,
            ),
            rx_rfh::CompletionFormat::Ax210 => super::transport::prph_write_ax210(
                &mut self.mmio,
                regs::UREG_DOORBELL_TO_ISR6 + regs::UMAC_PRPH_OFFSET,
                regs::DOORBELL_TO_ISR6_NMI_BIT,
            ),
            rx_rfh::CompletionFormat::Bz => self
                .mmio
                .write(regs::CSR_DOORBELL_VECTOR, regs::DOORBELL_TO_ISR6_NMI_BIT),
        }
        // MSIX_HW_INT_CAUSES_REG_SW_ERR(_BZ) and _HW_ERR.
        let sw_error: u32 = if self.format == rx_rfh::CompletionFormat::Bz {
            1 << 5
        } else {
            1 << 25
        };
        let mut hw_error = false;
        let mut dead = false;
        let deadline = narf_time::Deadline::after_ms(250);
        loop {
            let causes = self.sx_causes();
            if causes.fh == u32::MAX || causes.hw == u32::MAX {
                dead = true;
                break;
            }
            hw_error |= causes.hw & (1 << 29) != 0;
            if causes.hw & sw_error != 0 || deadline.expired() {
                break;
            }
            Self::sample_delay().await;
        }
        if !dead {
            self.dump_error_logs();
            self.debug_error_time_point(hw_error);
        }
    }

    /// The wire header's version comes from command-ID bits16..23, not the
    /// firmware's payload-layout lookup (Linux fw/api/cmdhdr.h and
    /// pcie/gen1_2/tx-gen2.c). Retained MVM link control uses WIDE_ID, version0.
    pub(super) async fn command_with_header_version(
        &mut self,
        group: u8,
        command: u8,
        payload: &[u8],
        version: u8,
    ) -> Result<Packet, &'static str> {
        if self.failed {
            return Err("Wi-Fi transport failed");
        }
        if self.in_d3 {
            return Err("Wi-Fi transport is in WoWLAN D3");
        }
        // iwl-trans.c::iwl_trans_send_cmd maps narrow HostCommands to
        // LONG_GROUP on a wide-header transport, except REPLY_ERROR.
        // Data TX commands and unsolicited RX packets never enter here.
        let group = if group == 0 && command != 2 { 1 } else { group };
        let sources = self.source_fence()?;
        let sequence = sources.invoke(|| {
            self.resources
                .commands
                .send(&mut self.mmio, group, command, version, payload)
        })?;
        self.responses
            .retain(|packet| packet.header.sequence != sequence);
        let deadline = narf_time::Deadline::after_ms(2000);
        // Linux `iwl_trans_pcie_send_hcmd_sync` (pcie/tx.c) waits in two
        // stages: 200 ms (HOST_COMPLETE_QUICK_TIMEOUT), then 2000 ms
        // (HOST_COMPLETE_TIMEOUT). After 200 ms with no response it pokes
        // PCI config space to wake the PCI link; without the poke a
        // sleeping link eats the whole deadline without ever seeing the
        // command. On the final timeout it returns -ETIMEDOUT after
        // `iwl_trans_pcie_sync_nmi`, whose `iwl_trans_fw_error` sets
        // STATUS_FW_ERROR: every later host command fails (-EIO in
        // `iwl_trans_send_cmd`) until the firmware restart. `failed` is
        // that state here.
        let poke_deadline = narf_time::Deadline::after_ms(200);
        let mut poked = false;
        loop {
            let activity = self.activity();
            self.poll()?;
            if let Some(index) = self
                .responses
                .iter()
                .position(|packet| packet.header.sequence == sequence)
            {
                return Ok(self.responses.remove(index).unwrap());
            }
            if !poked && poke_deadline.expired() {
                poked = true;
                self.poke_pci_link();
            }
            if deadline.expired() {
                self.sync_nmi().await;
                self.failed = true; // pending DMA stays pinned until stop
                return Err("firmware command timed out");
            }
            activity.await;
        }
    }

    pub async fn wait_notification(
        &mut self,
        group: u8,
        command: u8,
        ms: u64,
    ) -> Result<Packet, &'static str> {
        let deadline = narf_time::Deadline::after_ms(ms);
        loop {
            let activity = self.activity();
            self.poll()?;
            if let Some(index) = self
                .notifications
                .iter()
                .position(|p| p.header.group_id == group && p.header.cmd == command)
            {
                return Ok(self.notifications.remove(index).unwrap());
            }
            if deadline.expired() {
                return Err("firmware notification timed out");
            }
            activity.await;
        }
    }
}

/// Read-only retained PCI publication authority; the model-only constructor
/// still invokes its real object-table capability and never reads physical PCI.
#[derive(Clone)]
pub(super) struct Authority {
    device: narf_bus::BusDevice,
    cap: narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
    master: bool,
    native: bool,
}
impl Authority {
    pub(super) fn invoke<T>(
        &self,
        operation: impl FnOnce() -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        super::mmio::invoke(&self.cap, || {
            if self.native {
                use narf_bus::pci::{
                    self,
                    cmd::{BUS_MASTER, INTX_DISABLE, MEM_SPACE},
                };
                let command = pci::read_command(&self.cap, &self.device)
                    .map_err(|_| "MVM PCI command unavailable")?;
                let required = MEM_SPACE | INTX_DISABLE | if self.master { BUS_MASTER } else { 0 };
                if command & required != required {
                    return Err("MVM PCI publication command lost");
                }
            }
            operation()
        })
        .map_err(|_| "MVM PCI authority revoked")?
    }
    /// `iwl_mvm_set_wakeup` -> `device_set_wakeup_enable(trans->dev, ..)`:
    /// the PCI PM layer arms PME in D3 from `device_may_wakeup`. Linux
    /// ignores the result (-EINVAL on a device without PM wake capability).
    #[cfg(feature = "builtin")]
    pub(super) fn set_wakeup(&self, enabled: bool) {
        let _ = narf_bus::wakeup::device_set_wakeup_enable(&self.cap, &self.device, enabled);
    }
    /// `device_may_wakeup(trans->dev)`.
    #[cfg(feature = "builtin")]
    pub(super) fn may_wakeup(&self) -> bool {
        narf_bus::wakeup::device_may_wakeup(&self.device)
    }
    /// The PCI core's `device_set_wakeup_capable` from the PM capability
    /// (fixtures have no PM capability scan).
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn model_wakeup_capable(&self, capable: bool) {
        let _ = narf_bus::wakeup::device_set_wakeup_capable(&self.cap, &self.device, capable);
    }
}

impl Drop for Hardware {
    fn drop(&mut self) {
        use super::regs::*;
        if let Some(interrupts) = &mut self.interrupts {
            interrupts.mask();
        }
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) && !self.armed {
            // SAFETY: this is the only drop, and a fixture's addresses were
            // never given to a device. It has no PCI function to quiesce.
            unsafe { core::mem::ManuallyDrop::drop(&mut self.resources) };
            return;
        }
        // Disable host interrupts first, then wait for the device's DMA
        // engine to acknowledge stop before releasing any allocation.
        let stopped = if !self.armed {
            true
        } else {
            self.mmio.write(CSR_INT_MASK, 0);
            let (register, request, done) = if self.format == rx_rfh::CompletionFormat::Bz {
                (CSR_GP_CNTRL, 1 << 29, 1 << 28)
            } else {
                (CSR_RESET, 1 << 9, 1 << 8)
            };
            let value = self.mmio.read(register);
            self.mmio.write(register, value | request);
            narf_scheduler::responsive_spin_until(
                || {
                    let status = self.mmio.read(register);
                    status != u32::MAX && status & done != 0
                },
                narf_time::Deadline::after_ms(100),
            )
        };
        let disabled = super::mmio::set_master(&self.device, &self.cap, false).is_ok();
        if stopped && disabled {
            // SAFETY: this is the only drop, and hardware has acknowledged
            // DMA stop (or was never given addresses), with PCI BME off.
            unsafe { core::mem::ManuallyDrop::drop(&mut self.resources) };
        } else {
            // A bounded leak is preferable to DMA into reallocated pages.
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "iwlwifi: DMA stop failed; quarantining allocations"
            );
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "runtime_tests.rs"]
mod tests;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "runtime_model.rs"]
pub(super) mod model;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "runtime_gen2_tests.rs"]
mod gen2_tests;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "runtime_retirement_tests.rs"]
mod retirement_tests;

#[path = "runtime_rx_epoch.rs"]
pub(super) mod rx_epoch;

#[path = "runtime_rx_multi.rs"]
mod rx_multi;

#[cfg(feature = "builtin")]
#[path = "runtime_source.rs"]
pub(super) mod source;
/// The module build's source fence: firmware bytes are a private copy and
/// the KABI enforces the device token (`module/source.rs`).
#[cfg(feature = "module")]
#[path = "module/source.rs"]
pub(super) mod source;

#[path = "runtime_thermal.rs"]
mod thermal_owner;

#[path = "runtime_coex.rs"]
mod coex_owner;

#[path = "runtime_fw_dump.rs"]
mod fw_dump_owner;

#[path = "runtime_debug_ini.rs"]
mod debug_owner;

#[path = "runtime_mld_power.rs"]
mod platform_power;
pub(in crate::iwlwifi) use platform_power::Gen2Bios;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "runtime_stop_tests.rs"]
mod stop_tests;

#[path = "runtime_smem.rs"]
mod smem;

#[cfg(feature = "builtin")]
#[path = "runtime_ptp.rs"]
mod ptp_clock;
#[path = "runtime_profile.rs"]
mod station_profile;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "runtime_gen3_tests.rs"]
mod gen3_tests;

#[path = "runtime_bz.rs"]
mod bz_profile;

#[path = "runtime_d3.rs"]
mod d3_transport;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "runtime_bz_tests.rs"]
mod bz_tests;

#[cfg(feature = "builtin")]
#[path = "runtime_ap.rs"]
mod ap;
#[path = "runtime_monitor.rs"]
mod monitor;

#[cfg(feature = "builtin")]
#[path = "runtime_p2p.rs"]
pub(in crate::iwlwifi) mod p2p;
#[cfg(feature = "builtin")]
#[path = "runtime_p2p_client.rs"]
mod p2p_client_native;
