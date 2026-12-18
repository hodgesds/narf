// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

//! Retained RTL8821CE/RTL8822CE control and bounded four-buffer DATA ownership;
//! native rings stay in their original firmware backend. No reset,
//! descriptor-owner reconstruction or IRQ service.
use super::packet_format::{self as format, Queue};
#[cfg(feature = "module")]
#[allow(unused_imports)]
use crate::rtw88::platform::{narf_io, narf_wireless};
use alloc::{collections::VecDeque, vec::Vec};
use narf_io::DmaBuffer;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Error {
    State,
    Busy,
    Access,
    Address,
    Memory,
    Packet,
    Timeout,
}
impl From<format::Error> for Error {
    fn from(_: format::Error) -> Self {
        Self::Packet
    }
}
/// # Safety
/// The exact retained native firmware/radio owner exclusively owns both
/// ordinary TX rings and all512 RX mappings. No reset, IRQ or H2C client may
/// mutate these rings. All CPU/config/MMIO access executes inside current
/// device capability invocation. Device-to-CPU ownership observations include
/// cache maintenance and outer-shareable acquire order before buffer reads.
/// Every possibly published mapping survives failure, cancellation and drop.
pub(super) unsafe trait Port {
    fn rts_threshold(&self) -> Option<u32> {
        None
    }
    fn originator_ba_allowed(&self) -> bool {
        false
    }
    fn originator_ba_tids(&self) -> u8 {
        u8::from(self.originator_ba_allowed())
    }
    fn batch_allowed(&mut self, tid: u8, profile: format::DataProfile) -> Result<(), Error> {
        if tid >= 6
            || self.originator_ba_tids() & (1 << tid) == 0
            || profile.tid_queue(tid).is_none()
        {
            return Err(Error::Access);
        }
        self.transmit_allowed()
    }
    fn batch_publication<T>(
        &mut self,
        profile: format::DataProfile,
        operation: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error>
    where
        Self: Sized,
    {
        let _ = profile;
        operation(self)
    }
    fn recipient_ba_allowed(&self) -> bool {
        false
    }
    fn receive_chip(&self) -> Result<super::packet_phy::Chip, Error>;
    fn transmit_allowed(&mut self) -> Result<(), Error>;
    fn memory<T>(&mut self, operation: impl FnOnce() -> Result<T, Error>) -> Result<T, Error>;
    fn allocate(&mut self, length: usize) -> Result<DmaBuffer, Error>;
    fn index(&mut self, register: u16) -> Result<u32, Error>;
    fn publish(&mut self, register: u16, host: u16) -> Result<(), Error>;
    fn tx_descriptor(
        &mut self,
        queue: Queue,
        slot: usize,
        descriptor: &[u8; 16],
    ) -> Result<(), Error>;
    fn rx_descriptor(&mut self, slot: usize) -> Result<[u8; 8], Error>;
    fn rx_bytes(&mut self, slot: usize, offset: usize, length: usize) -> Result<Vec<u8>, Error>;
    fn rx_repost(&mut self, slot: usize) -> Result<(), Error>;
    fn start(&mut self) -> Result<(), Error>;
    fn stop(&mut self) -> Result<(), Error>;
    fn now_us(&self) -> u64;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Prepared,
    Running,
    /// `pci.c::rtw_pci_stop` for WoW: rings were reset to index zero with
    /// every mapping retained; reversible only through [`Core::restart`].
    Halted,
    Stopped,
    Failed,
}
struct Pending {
    id: u64,
    queue: Queue,
    length: usize,
    next: u16,
    sequence: Option<u8>,
    report: Option<bool>,
    consumed: bool,
    started: u64,
}
#[derive(Debug)]
pub(super) struct Receipt {
    pub(super) id: u64,
    /// Read from the actual retained DMA body after terminal ownership.
    pub(super) bytes: Vec<u8>,
    pub(super) radio_acknowledged: bool,
}
#[derive(Debug)]
pub(super) struct Frame {
    bytes: Vec<u8>,
    pub(super) rate: u8,
    pub(super) phy: Option<super::packet_phy::Evidence>,
    /// Original32-byte PHY-status record for dynamic-mechanism statistics.
    pub(super) status: Option<alloc::boxed::Box<[u8; 32]>>,
}
impl Frame {
    /// A received MPDU (FCS removed) parsed by another host interface's
    /// packet owner (`usb_packet.rs`) under the same admission rules.
    pub(super) fn received(
        bytes: Vec<u8>,
        rate: u8,
        phy: Option<super::packet_phy::Evidence>,
        status: Option<alloc::boxed::Box<[u8; 32]>>,
    ) -> Self {
        Self {
            bytes,
            rate,
            phy,
            status,
        }
    }
}
impl narf_wireless::station_security::RawFrame for Frame {
    fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn unmodified(&self) -> bool {
        true
    }
}
#[derive(Default, Debug)]
pub(super) struct Step {
    /// False only after an actual native RX index observation found no work.
    pub(super) consumed_rx: bool,
    pub(super) frame: Option<Frame>,
    pub(super) c2h: Option<Vec<u8>>,
    pub(super) receipt: Option<Receipt>,
}
pub(super) struct Core {
    phase: Phase,
    frame: Option<DmaBuffer>,
    batch_buffers: Vec<DmaBuffer>,
    batch_pending: VecDeque<batch::Pending>,
    aggregation: Option<format::Aggregation>,
    batch_published: bool,
    own: [u8; 6],
    /// Current random scan SA (`rtw_core_scan_start`), probes only.
    scan: Option<[u8; 6]>,
    mac_id: u8,
    data_profile: format::DataProfile,
    receive_chip: super::packet_phy::Chip,
    /// Current operating primary; C22 PHY status must report it.
    operating_channel: u8,
    /// RTW bandwidth code of the committed channel (0=20, 1=40 via N2xB).
    operating_width: u8,
    tx_host: [u16; 5],
    tx_device: [u16; 5],
    rx: u16,
    tag: u16,
    /// WARN-only RX mismatch counts (Linux `pci.c:684` `rtw_pci_dma_check`
    /// warns and continues; #2947 D2). A mismatch never fails the core.
    /// Cumulative across ring resets; the counts are the warning record —
    /// this crate has no log sink to emit them through.
    rx_index_mismatches: u32,
    rx_tag_mismatches: u32,
    next_id: u64,
    reports: u8,
    rx_idle: bool,
    pending: Option<Pending>,
    published: bool,
}
fn queue_slot(queue: Queue) -> usize {
    match queue {
        Queue::Management => 0,
        Queue::Data => 1,
        Queue::Background => 2,
        Queue::Video => 3,
        Queue::Voice => 4,
    }
}
fn barrier() {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    // SAFETY: coherent PCI ownership crosses the outer-shareable domain.
    unsafe {
        core::arch::asm!("dmb osh", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
fn copy_from(memory: &DmaBuffer, offset: usize, length: usize) -> Result<Vec<u8>, Error> {
    if offset
        .checked_add(length)
        .is_none_or(|end| end > memory.len())
    {
        return Err(Error::Address);
    }
    memory.sync(offset, length);
    barrier();
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).map_err(|_| Error::Memory)?;
    for index in offset..offset + length {
        // SAFETY: checked complete retained CPU mapping, after device acquire.
        bytes.push(unsafe { memory.cpu_ptr_at::<u8>(index as u64).read_volatile() });
    }
    Ok(bytes)
}
fn copy_to(memory: &DmaBuffer, offset: usize, bytes: &[u8]) -> Result<(), Error> {
    if offset
        .checked_add(bytes.len())
        .is_none_or(|end| end > memory.len())
    {
        return Err(Error::Address);
    }
    for (index, value) in bytes.iter().copied().enumerate() {
        // SAFETY: caller owns the buffer; complete CPU extent checked above.
        unsafe {
            memory
                .cpu_mut_ptr_at::<u8>((offset + index) as u64)
                .write_volatile(value);
        }
    }
    memory.sync(offset, bytes.len());
    barrier();
    Ok(())
}
impl Core {
    pub(super) fn prepare(port: &mut impl Port, own: [u8; 6], mac_id: u8) -> Result<Self, Error> {
        if own == [0; 6] || own[0] & 1 != 0 || mac_id > 127 {
            return Err(Error::Packet);
        }
        port.transmit_allowed()?;
        let receive_chip = port.receive_chip()?;
        for queue in [
            Queue::Management,
            Queue::Data,
            Queue::Background,
            Queue::Video,
            Queue::Voice,
        ] {
            if port.index(queue.index())? & 0x0fff_0fff != 0 {
                return Err(Error::State);
            }
        }
        if port.index(0x3b4)? & 0x0fff_0fff != 0 {
            return Err(Error::State);
        }
        let frame = port.allocate(format::TX_DESC + format::MAX_TX_MPDU)?;
        let base = frame.dma_addr().raw();
        if frame.len() < format::TX_DESC + format::MAX_TX_MPDU
            || base == 0
            || base & 3 != 0
            || base
                .checked_add(frame.len() as u64 - 1)
                .is_none_or(|end| end > u64::from(u32::MAX))
        {
            return Err(Error::Address);
        }
        port.memory(|| copy_to(&frame, 0, &[0; format::TX_DESC]))?;
        let mut batch_buffers = Vec::new();
        batch_buffers
            .try_reserve_exact(4)
            .map_err(|_| Error::Memory)?;
        for _ in 0..4 {
            let buffer = port.allocate(format::TX_DESC + format::MAX_TX_MPDU)?;
            format::buffer_descriptor(buffer.dma_addr().raw(), format::MAX_TX_MPDU)?;
            if buffer.len() < format::TX_DESC + format::MAX_TX_MPDU {
                return Err(Error::Address);
            }
            port.memory(|| copy_to(&buffer, 0, &[0; format::TX_DESC]))?;
            batch_buffers.push(buffer);
        }
        Ok(Self {
            phase: Phase::Prepared,
            frame: Some(frame),
            batch_buffers,
            batch_pending: VecDeque::new(),
            aggregation: None,
            batch_published: false,
            own,
            mac_id,
            data_profile: format::DataProfile::LEGACY,
            receive_chip,
            operating_channel: 1,
            operating_width: 0,
            scan: None,
            tx_host: [0; 5],
            tx_device: [0; 5],
            rx: 0,
            tag: 0,
            rx_index_mismatches: 0,
            rx_tag_mismatches: 0,
            next_id: 1,
            reports: 0,
            rx_idle: false,
            pending: None,
            published: false,
        })
    }
    pub(super) fn start(&mut self, port: &mut impl Port) -> Result<(), Error> {
        if self.phase != Phase::Prepared {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        port.transmit_allowed()?;
        port.start()?;
        self.phase = Phase::Running;
        Ok(())
    }
    pub(super) fn maintenance_quiet(
        &self,
        mut index: impl FnMut(u16) -> Result<u32, Error>,
    ) -> Result<bool, Error> {
        if !self.rx_idle || !self.transmit_quiet(&mut index)? {
            return Ok(false);
        }
        let rx = index(0x3b4)?;
        let expected = u32::from(self.rx);
        Ok(rx & 0x0fff0fff == (expected | expected << 16))
    }
    /// TX joint completions and actual native ring pointers; RX may contain
    /// an original pre-association beacon and is parked separately.
    pub(super) fn transmit_quiet(
        &self,
        mut index: impl FnMut(u16) -> Result<u32, Error>,
    ) -> Result<bool, Error> {
        if !self.ready() {
            return Ok(false);
        }
        for q in [
            Queue::Management,
            Queue::Data,
            Queue::Background,
            Queue::Video,
            Queue::Voice,
        ] {
            let slot = queue_slot(q);
            let expected = u32::from(self.tx_host[slot]);
            if self.tx_host[slot] != self.tx_device[slot]
                || index(q.index())? & 0x0fff0fff != (expected | expected << 16)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub(super) fn ready(&self) -> bool {
        self.phase == Phase::Running && self.pending.is_none() && self.batch_pending.is_empty()
    }
    /// Admit broadcast Probe Requests from a unicast random scan address.
    pub(super) fn set_operating_width(&mut self, width: u8) {
        self.operating_width = width;
    }
    /// Commit the operating primary. Crossing bands resets DATA to that
    /// band's base profile (`hal.current_band_type` selects CCK1 or OFDM6
    /// in `rtw_tx_pkt_info_update_rate`); retunes run only on base-only
    /// gates, and association reconfigures the profile afterwards.
    pub(super) fn set_operating_channel(&mut self, channel: u8) {
        self.operating_channel = channel;
        let band5 = super::band5::primary(channel);
        if self.data_profile.band5 != band5 {
            self.data_profile = if band5 {
                format::DataProfile::LEGACY5
            } else {
                format::DataProfile::LEGACY
            };
        }
    }
    pub(super) fn set_scan(&mut self, address: Option<[u8; 6]>) -> Result<(), Error> {
        if address.is_some_and(|a| a == [0; 6] || a[0] & 1 != 0 || a == self.own)
            || address.is_some() == self.scan.is_some()
        {
            return Err(Error::State);
        }
        self.scan = address;
        Ok(())
    }
    pub(super) fn configure_data(&mut self, profile: format::DataProfile) -> Result<(), Error> {
        if !self.ready() || !profile.valid() {
            return Err(Error::State);
        }
        self.data_profile = profile;
        Ok(())
    }
    pub(super) fn submit(
        &mut self,
        port: &mut impl Port,
        frame: &[u8],
        radio_report: bool,
    ) -> Result<u64, Error> {
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        if self.pending.is_some() || !self.batch_pending.is_empty() {
            return Err(Error::Busy);
        }
        // The64 native six-bit CCX identities may be reused only after every
        // previous report retired and an actual RX-idle fence. Timeout/error
        // poisons this whole owner, so an ambiguous report never reuses an ID.
        if radio_report && self.reports == 64 {
            if !self.rx_idle {
                return Err(Error::Busy);
            }
            let index = port.index(0x3b4)?;
            if index & 0xfff != u32::from(self.rx) || (index >> 16) & 0xfff != u32::from(self.rx) {
                self.rx_idle = false;
                return Err(Error::Busy);
            }
            self.reports = 0;
        }
        let sequence = radio_report.then_some(self.reports << 2);
        if format::recipient_control(frame) && !port.recipient_ba_allowed() {
            return Err(Error::Access);
        }
        if format::originator_control_tid(frame)
            .is_some_and(|tid| port.originator_ba_tids() & (1 << tid) == 0)
        {
            return Err(Error::Access);
        }
        // A Probe Request from the current random scan address is the only
        // frame whose source is not the own address.
        let source = match self.scan {
            Some(scan)
                if frame.len() >= 24
                    && frame[..4] == [0x40, 0, 0, 0]
                    && frame[4..10] == [255; 6]
                    && frame[10..16] == scan =>
            {
                scan
            }
            _ => self.own,
        };
        let (mut descriptor, queue) =
            format::transmit_profile(frame, source, self.mac_id, sequence, self.data_profile)?;
        if queue.data() && (!radio_report || frame[0] == 0x88) {
            super::protection::descriptor(&mut descriptor, frame.len(), port.rts_threshold());
        }
        let memory = self.frame.as_ref().ok_or(Error::State)?;
        let bd = format::buffer_descriptor(memory.dma_addr().raw(), frame.len())?;
        let id = self.next_id;
        let next_id = id.checked_add(1).ok_or(Error::State)?;
        port.transmit_allowed()?;
        let slot = queue_slot(queue);
        let host = self.tx_host[slot];
        let next = (usize::from(host) + 1) % queue.depth();
        let result = (|| {
            port.memory(|| {
                copy_to(memory, 0, &descriptor)?;
                copy_to(memory, format::TX_DESC, frame)
            })?;
            // Retain identity and immutable payload before the first visible BD.
            self.pending = Some(Pending {
                id,
                queue,
                length: frame.len(),
                next: next as u16,
                sequence,
                report: None,
                consumed: false,
                started: port.now_us(),
            });
            self.published = true;
            port.tx_descriptor(queue, usize::from(host), &bd)?;
            port.transmit_allowed()?;
            barrier();
            port.publish(queue.index(), next as u16)?;
            self.tx_host[slot] = next as u16;
            self.next_id = next_id;
            if radio_report {
                self.reports += 1;
            }
            self.rx_idle = false;
            Ok(id)
        })();
        if result.is_err() {
            self.phase = Phase::Failed;
        }
        result
    }
    fn receive(&mut self, port: &mut impl Port, step: &mut Step) -> Result<(), Error> {
        let index = port.index(0x3b4)?;
        let host = (index & 0xfff) as u16;
        let device = ((index >> 16) & 0xfff) as u16;
        if host != self.rx || device >= 512 {
            // Linux never fails RX on the index word: the pending count is
            // computed from HW wp vs host wp (`pci.c:1024`
            // `rtw_pci_get_hw_rx_ring_nr`) and a torn or out-of-range read
            // simply yields no work this poll. Warn (count it) and retry
            // on the next poll; the core stays alive and TX completions
            // still flow through `poll()`. (#2947 D2)
            self.rx_index_mismatches = self.rx_index_mismatches.saturating_add(1);
            return Ok(());
        }
        if device == self.rx {
            self.rx_idle = true;
            return Ok(());
        }
        self.rx_idle = false;
        step.consumed_rx = true;
        let slot = usize::from(self.rx);
        let bd = port.rx_descriptor(slot)?;
        // RX-tag mode stores a 13-bit sequence, not a packet byte count.
        if u16::from_le_bytes([bd[2], bd[3]]) != self.tag {
            // Linux only warns on a tag mismatch (`pci.c:684`
            // `rtw_pci_dma_check`: `rtw_warn` + `rx_tag =
            // (rx_tag + 1) % RX_TAG_MAX`) and the NAPI loop continues
            // (`pci.c:1064`). Drop this one frame, repost the slot, and
            // advance both indices exactly as the success path does; a
            // drift of k frames resyncs over k polls. `consumed_rx` is
            // already set, so the station drain loop continues to the next
            // frame. (#2947 D2)
            self.rx_tag_mismatches = self.rx_tag_mismatches.saturating_add(1);
            port.rx_repost(slot)?;
            self.rx = (self.rx + 1) % 512;
            self.tag = (self.tag + 1) % 8192;
            barrier();
            port.publish(0x3b4, self.rx)?;
            return Ok(());
        }
        let descriptor = port.rx_bytes(slot, 0, format::RX_DESC)?;
        if let Ok(descriptor) = <&[u8; format::RX_DESC]>::try_from(descriptor.as_slice()) {
            if let Ok(metadata) = format::receive_rates(
                descriptor,
                self.data_profile.rx_mcs,
                self.data_profile.vht.map_or(0, |v| v.rx),
            ) {
                let mut body =
                    port.rx_bytes(slot, metadata.payload.start, metadata.payload.len())?;
                if body.len() != metadata.payload.len() {
                    return Err(Error::Packet);
                }
                if metadata.c2h {
                    if let Some(report) = format::report(&body)? {
                        if let Some(pending) = self.pending.as_mut() {
                            if pending.sequence == Some(report.sequence)
                                && pending.report.replace(report.acknowledged).is_some()
                            {
                                return Err(Error::Packet);
                            }
                        }
                        for pending in &mut self.batch_pending {
                            if pending.report_sequence == report.sequence
                                && pending.report.replace(report.acknowledged).is_some()
                            {
                                return Err(Error::Packet);
                            }
                        }
                    }
                    step.c2h = Some(body);
                } else {
                    let mut status = None;
                    let phy = match format::phy_status(descriptor) {
                        Some(range) => {
                            let bytes = port.rx_bytes(slot, range.start, range.len())?;
                            status = <[u8; 32]>::try_from(bytes.as_slice())
                                .ok()
                                .map(alloc::boxed::Box::new);
                            super::packet_phy::parse_at(
                                self.receive_chip,
                                metadata.rate,
                                &bytes,
                                self.operating_width,
                            )
                            .ok()
                            .filter(|p| {
                                p.on_operating(self.operating_channel, self.operating_width)
                            })
                            .map(Some)
                        }
                        None => Some(None),
                    };
                    if let Some(phy) = phy {
                        body.truncate(body.len() - 4);
                        if body.len() >= 24 || format::native_bar(&body) {
                            step.frame = Some(Frame {
                                bytes: body,
                                rate: metadata.rate,
                                phy,
                                status,
                            });
                        }
                    }
                }
            }
        } else {
            return Err(Error::Packet);
        }
        port.rx_repost(slot)?;
        self.rx = (self.rx + 1) % 512;
        self.tag = (self.tag + 1) % 8192;
        barrier();
        port.publish(0x3b4, self.rx)?;
        Ok(())
    }
    fn complete(&mut self, port: &mut impl Port) -> Result<Option<Receipt>, Error> {
        let Some(pending) = self.pending.as_mut() else {
            return Ok(None);
        };
        let index = port.index(pending.queue.index())?;
        let slot = queue_slot(pending.queue);
        let host = (index & 0xfff) as u16;
        let device = ((index >> 16) & 0xfff) as u16;
        if host != self.tx_host[slot]
            || usize::from(device) >= pending.queue.depth()
            || device != self.tx_device[slot] && device != pending.next
        {
            return Err(Error::Packet);
        }
        if device == pending.next {
            pending.consumed = true;
            self.tx_device[slot] = device;
        }
        if port.now_us().saturating_sub(pending.started) >= 1_000_000 {
            return Err(Error::Timeout);
        }
        if !pending.consumed || pending.sequence.is_some() && pending.report.is_none() {
            return Ok(None);
        }
        if pending.report == Some(false) {
            return Err(Error::Packet);
        }
        let memory = self.frame.as_ref().ok_or(Error::State)?;
        let bytes = port.memory(|| copy_from(memory, format::TX_DESC, pending.length))?;
        let receipt = Receipt {
            id: pending.id,
            bytes,
            radio_acknowledged: pending.report == Some(true),
        };
        self.pending = None;
        Ok(Some(receipt))
    }
    pub(super) fn poll(&mut self, port: &mut impl Port) -> Result<Step, Error> {
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        let result = (|| {
            port.transmit_allowed()?;
            let mut step = Step::default();
            self.receive(port, &mut step)?;
            step.receipt = match self.complete(port)? {
                Some(receipt) => Some(receipt),
                None => self.complete_batch(port)?,
            };
            Ok(step)
        })();
        if result.is_err() {
            self.phase = Phase::Failed;
        }
        result
    }
    pub(super) fn stop(&mut self, port: &mut impl Port) -> Result<(), Error> {
        self.phase = Phase::Stopped;
        self.rx_idle = false;
        // BME-off/stop bits do not release published allocations.
        port.stop()
    }
}
impl Core {
    /// `pci.c::rtw_pci_stop` -> `rtw_pci_dma_release`: only a running core
    /// with no pending TX and every TX ring retired to the host's index may
    /// be halted. Unreaped RX frames are dropped by the ring reset exactly
    /// as Linux drops them. The caller then resets the native ring pointers
    /// (`rtw_pci_reset_buf_desc`); host indices follow to zero. Unlike
    /// [`Core::stop`], published buffers stay owned and reusable.
    pub(super) fn halt(
        &mut self,
        index: impl FnMut(u16) -> Result<u32, Error>,
    ) -> Result<(), Error> {
        if !self.transmit_quiet(index)? {
            return Err(Error::State);
        }
        self.phase = Phase::Halted;
        self.rx_idle = false;
        Ok(())
    }
    /// The native owner has reset every ring pointer (`rtw_pci_setup`:
    /// `rtw_pci_reset_buf_desc` + `rtw_pci_dma_reset`, which also zeroes
    /// `rx_tag`) and re-armed every RX descriptor; mirror the zero indices.
    pub(super) fn reset_indices(&mut self) -> Result<(), Error> {
        if self.phase != Phase::Halted {
            return Err(Error::State);
        }
        self.tx_host = [0; 5];
        self.tx_device = [0; 5];
        self.rx = 0;
        self.tag = 0;
        self.rx_idle = false;
        Ok(())
    }
    /// `rtw_pci_start` after [`Core::reset_indices`].
    pub(super) fn restart(
        &mut self,
        mut index: impl FnMut(u16) -> Result<u32, Error>,
    ) -> Result<(), Error> {
        if self.phase != Phase::Halted || self.tx_host != [0; 5] || self.rx != 0 || self.tag != 0 {
            return Err(Error::State);
        }
        for q in [
            Queue::Management,
            Queue::Data,
            Queue::Background,
            Queue::Video,
            Queue::Voice,
        ] {
            if index(q.index())? & 0x0fff_0fff != 0 {
                self.phase = Phase::Failed;
                return Err(Error::State);
            }
        }
        if index(0x3b4)? & 0x0fff_0fff != 0 {
            self.phase = Phase::Failed;
            return Err(Error::State);
        }
        self.phase = Phase::Running;
        Ok(())
    }
    pub(super) fn halted(&self) -> bool {
        self.phase == Phase::Halted
    }
}
impl Core {
    /// After `dma_stop::prove` on the stopped owner: the device can no
    /// longer read the frame or batch buffers, so Drop may free them.
    pub(super) fn release(&mut self) -> Result<(), Error> {
        if self.phase != Phase::Stopped {
            return Err(Error::State);
        }
        self.pending = None;
        self.batch_pending.clear();
        self.published = false;
        self.batch_published = false;
        Ok(())
    }
    pub(super) fn reclaimable(&self) -> bool {
        self.phase == Phase::Stopped && !self.published && !self.batch_published
    }
}
impl Drop for Core {
    fn drop(&mut self) {
        if self.published {
            if let Some(memory) = self.frame.take() {
                core::mem::forget(memory);
            }
        }
        if self.batch_published {
            core::mem::forget(core::mem::take(&mut self.batch_buffers));
        }
    }
}
#[path = "packet_core/batch.rs"]
mod batch;

#[cfg(feature = "kernel-test")]
#[path = "packet_core/tests.rs"]
pub(super) mod tests;

/// RX poll batch budget (issue #2947 divergence D1): one
/// frame per poll capped throughput far below Linux
/// `rtw_pci_rx_napi`, which drains under a NAPI budget.
/// The budget for one poll is the queued count clamped to
/// the NAPI weight (64); an empty ring budgets zero so the
/// poller can sleep instead of spinning.
#[allow(dead_code)] // wired by the poll-loop slice under #2947
pub fn rtw88_rx_poll_budget(queued: usize) -> usize {
    queued.min(64)
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_2947_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_rtw88_rx_poll_budget() -> TestResult {

        if rtw88_rx_poll_budget(0) != 0
            || rtw88_rx_poll_budget(1) != 1
            || rtw88_rx_poll_budget(64) != 64
            || rtw88_rx_poll_budget(512) != 64
        {
            return TestResult::Fail("budget is queued clamped to the NAPI weight");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/wireless/rtw88", smoke_rtw88_rx_poll_budget);
}
