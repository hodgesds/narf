// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

use super::*;
use alloc::{collections::VecDeque, sync::Arc, vec};
use core::sync::atomic::{AtomicBool, Ordering};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
const OWN: [u8; 6] = [2, 1, 2, 3, 4, 5];
fn frame() -> Vec<u8> {
    let mut bytes = vec![0x59; 100];
    bytes[..2].copy_from_slice(&[8, 1]);
    bytes[4..10].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    bytes[10..16].copy_from_slice(&OWN);
    bytes[22..24].fill(0);
    bytes
}
struct Received {
    descriptor: [u8; 8],
    bytes: Vec<u8>,
}
pub(in crate::rtw88) type Reaction =
    dyn Fn(&[u8]) -> Result<(Vec<Vec<u8>>, bool), Error> + Send + Sync;
#[derive(Clone, Copy)]
struct Submission {
    queue: Queue,
    report: Option<u8>,
    length: usize,
    address: u64,
    next: u16,
    rts: bool,
}
pub(in crate::rtw88) struct Controls {
    pub(in crate::rtw88) held: AtomicBool,
    pub(in crate::rtw88) tx_doorbells: IrqSafeSpinLock<Vec<(u16, u16)>>,
    pub(in crate::rtw88) release: AtomicBool,
    pub(in crate::rtw88) corrupt_receipt: AtomicBool,
    pub(in crate::rtw88) fifo_stuck: AtomicBool,
    pub(in crate::rtw88) fifo_invalid: AtomicBool,
    pub(in crate::rtw88) rts_failure: AtomicBool,
    /// The next frame gets no ACK.
    pub(in crate::rtw88) nack: AtomicBool,
    /// The access point is gone: it hears no frame and acknowledges none.
    pub(in crate::rtw88) silent: AtomicBool,
    pub(in crate::rtw88) incoming: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
    pub(in crate::rtw88) incoming_profiles: IrqSafeSpinLock<VecDeque<(Vec<u8>, u8, u8)>>,
}
impl Default for Controls {
    fn default() -> Self {
        Self {
            held: AtomicBool::new(false),
            tx_doorbells: IrqSafeSpinLock::new(Vec::new()),
            release: AtomicBool::new(false),
            corrupt_receipt: AtomicBool::new(false),
            fifo_stuck: AtomicBool::new(false),
            fifo_invalid: AtomicBool::new(false),
            rts_failure: AtomicBool::new(false),
            nack: AtomicBool::new(false),
            silent: AtomicBool::new(false),
            incoming: IrqSafeSpinLock::new(VecDeque::new()),
            incoming_profiles: IrqSafeSpinLock::new(VecDeque::new()),
        }
    }
}
pub(in crate::rtw88) struct Model {
    pub(in crate::rtw88) protection: Option<Arc<crate::rtw88::protection::Grant>>,
    pub(in crate::rtw88) originator_ba: bool,
    pub(in crate::rtw88) originator_tids: u8,
    pub(in crate::rtw88) batch_authority:
        Option<Arc<dyn Fn(format::DataProfile) -> bool + Send + Sync>>,
    pub(in crate::rtw88) recipient_ba: bool,
    pub(in crate::rtw88) receive_chip: crate::rtw88::packet_phy::Chip,
    indices: [u32; 6],
    pub(in crate::rtw88) now: u64,
    pub(in crate::rtw88) live: bool,
    pub(in crate::rtw88) allowed: bool,
    pub(in crate::rtw88) active: bool,
    allocations: usize,
    pub(in crate::rtw88) publications: usize,
    pub(in crate::rtw88) tx_publications: usize,
    ignore: bool,
    bodies: [Option<Vec<u8>>; 6],
    rx: VecDeque<Received>,
    tag: u16,
    payload_cpu: Option<usize>,
    payload_dma: Option<u64>,
    payloads: Vec<(u64, usize, usize)>,
    pub(in crate::rtw88) reaction: Option<Arc<Reaction>>,
    pub(in crate::rtw88) authority: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    pub(in crate::rtw88) after_descriptor: Option<Arc<dyn Fn() + Send + Sync>>,
    pub(in crate::rtw88) after_idle: Option<Arc<dyn Fn() + Send + Sync>>,
    pub(in crate::rtw88) last_descriptor: Option<[u8; 48]>,
    submissions: VecDeque<Submission>,
    held: VecDeque<Submission>,
    pub(in crate::rtw88) descriptors: Vec<[u8; 48]>,
    pub(in crate::rtw88) controls: Arc<Controls>,
}
impl Model {
    pub(in crate::rtw88) fn payload_identity(&self) -> Option<(usize, u64)> {
        Some((self.payload_cpu?, self.payload_dma?))
    }
    pub(in crate::rtw88) fn new() -> Self {
        Self {
            protection: None,
            recipient_ba: false,
            originator_ba: false,
            originator_tids: 1,
            batch_authority: None,
            receive_chip: crate::rtw88::packet_phy::Chip::C22,
            indices: [0; 6],
            now: 0,
            live: true,
            allowed: true,
            active: false,
            allocations: 0,
            publications: 0,
            tx_publications: 0,
            ignore: false,
            bodies: Default::default(),
            rx: VecDeque::new(),
            tag: 0,
            payload_cpu: None,
            payload_dma: None,
            payloads: Vec::new(),
            reaction: None,
            authority: None,
            after_descriptor: None,
            after_idle: None,
            last_descriptor: None,
            submissions: VecDeque::new(),
            held: VecDeque::new(),
            descriptors: Vec::new(),
            controls: Arc::new(Controls::default()),
        }
    }
    /// Current device index word without device progress (teardown view).
    pub(in crate::rtw88) fn raw_index(&self, register: u16) -> Option<u32> {
        Self::slot(register).ok().map(|slot| self.indices[slot])
    }
    fn slot(register: u16) -> Result<usize, Error> {
        match register {
            0x3b0 => Ok(0),
            0x3a8 => Ok(1),
            0x3b4 => Ok(2),
            0x3ac => Ok(3),
            0x3a4 => Ok(4),
            0x3a0 => Ok(5),
            _ => Err(Error::Address),
        }
    }
    /// Model index slot of a TX queue (the RX index is slot 2).
    fn ring(queue: Queue) -> usize {
        Self::slot(queue.index()).unwrap_or(0)
    }
    pub(in crate::rtw88) fn guard(&self) -> Result<(), Error> {
        if self.live {
            Ok(())
        } else {
            Err(Error::Access)
        }
    }
    pub(in crate::rtw88) fn consumed(&mut self, queue: Queue) {
        let i = Self::ring(queue);
        let host = self.indices[i] & 0xfff;
        self.indices[i] = host | host << 16;
    }
    pub(in crate::rtw88) fn receive(&mut self, body: &[u8], c2h: bool, bad_crc: bool) {
        let mut bytes = vec![0; format::RX_DESC];
        let first = (body.len() + if c2h { 0 } else { 4 }) as u32 | u32::from(bad_crc) << 14;
        bytes[..4].copy_from_slice(&first.to_le_bytes());
        bytes[8..12].copy_from_slice(&(u32::from(c2h) << 28).to_le_bytes());
        bytes.extend_from_slice(body);
        if !c2h {
            bytes.extend_from_slice(&[0; 4]);
        }
        let mut descriptor = [0; 8];
        descriptor[2..4].copy_from_slice(&self.tag.to_le_bytes());
        self.tag = (self.tag + 1) % 8192;
        self.rx.push_back(Received { descriptor, bytes });
        let next = (((self.indices[2] >> 16) & 0xfff) + 1) % 512;
        self.indices[2] = self.indices[2] & 0xfff | next << 16;
    }
    pub(in crate::rtw88) fn receive_rate(&mut self, body: &[u8], rate: u8, bw: u8) {
        self.receive(body, false, false);
        let packet = self.rx.back_mut().unwrap();
        packet.bytes[12] = rate;
        packet.bytes[16] = bw << 4;
    }
    /// Authored native descriptor/status bytes. No production status encoder
    /// is used to create expectations for the parser under test.
    pub(in crate::rtw88) fn receive_status(
        &mut self,
        body: &[u8],
        status: &[u8],
        info: u8,
        present: bool,
        shift: u8,
    ) {
        self.receive_rate(body, 19, 0);
        let packet = self.rx.back_mut().unwrap();
        let first = (body.len() + 4) as u32
            | u32::from(info) << 16
            | u32::from(present) << 26
            | u32::from(shift) << 24;
        packet.bytes[..4].copy_from_slice(&first.to_le_bytes());
        let mut raw = packet.bytes[..24].to_vec();
        raw.resize(24 + usize::from(shift), 0xe5);
        raw.extend_from_slice(status);
        raw.extend_from_slice(body);
        raw.extend_from_slice(&[0; 4]);
        packet.bytes = raw;
    }
    pub(in crate::rtw88) fn report(&mut self, sequence: u8, success: bool) {
        let mut body = [0; 12];
        body[0] = 255;
        body[2] = 15;
        body[10] = sequence;
        body[11] = if success { 0 } else { 0x40 };
        self.receive(&body, true, false);
    }
    pub(in crate::rtw88) fn mutate_payload(&mut self) {
        let Some(submission) = self
            .held
            .front()
            .or_else(|| self.submissions.front())
            .copied()
        else {
            return;
        };
        if let Some(&(_, address, extent)) =
            self.payloads.iter().find(|p| p.0 == submission.address)
        {
            if submission.length == 0 || format::TX_DESC + submission.length > extent {
                return;
            }
            // Corrupt the actual submitted body, including a33-byte ADDBA
            // response or20-byte BAR. Byte50 could otherwise hit only DMA
            // padding and leave the immutable receipt completely unchanged.
            let offset = 50.min(submission.length - 1);
            // SAFETY: Model records the live CPU provenance from allocation;
            // the complete submitted extent is checked and retained by Core,
            // with no concurrent CPU/model access.
            unsafe {
                let byte = (address as *mut u8).add(format::TX_DESC + offset);
                let value = byte.read_volatile();
                byte.write_volatile(if value == 0xee { 0xed } else { 0xee });
            }
        }
    }
    pub(in crate::rtw88) fn complete_held(&mut self) -> bool {
        if self.held.is_empty() {
            return false;
        }
        while let Some(submission) = self.held.pop_front() {
            let i = Self::ring(submission.queue);
            self.indices[i] = self.indices[i] & 0xffff | u32::from(submission.next) << 16;
            if let Some(sequence) = submission.report {
                self.report(sequence, true);
            }
        }
        self.controls.held.store(false, Ordering::Release);
        true
    }
    fn actual_body(&self, submission: Submission) -> Result<Vec<u8>, Error> {
        let (_, pointer, extent) = *self
            .payloads
            .iter()
            .find(|p| p.0 == submission.address)
            .ok_or(Error::Address)?;
        if format::TX_DESC + submission.length > extent {
            return Err(Error::Address);
        }
        let pointer = pointer as *const u8;
        // SAFETY: the model records the CPU pointer from this same retained
        // allocation; tx_descriptor checked the complete submission extent.
        Ok(unsafe {
            core::slice::from_raw_parts(pointer.add(format::TX_DESC), submission.length).to_vec()
        })
    }
    fn asynchronous_device_progress(&mut self) {
        loop {
            let next = self.controls.incoming_profiles.lock().pop_front();
            let Some((bytes, rate, bw)) = next else {
                break;
            };
            self.receive_rate(&bytes, rate, bw);
        }
        if self.controls.corrupt_receipt.swap(false, Ordering::AcqRel) {
            self.mutate_payload();
        }
        if self.controls.release.swap(false, Ordering::AcqRel) {
            self.complete_held();
        }
        loop {
            let next = self.controls.incoming.lock().pop_front();
            let Some(bytes) = next else { break };
            self.receive(&bytes, false, false);
        }
    }
}
// SAFETY: inert single-threaded model owns unique real coherent allocations;
// simulated bus addresses only match complete owned maps, never become CPU pointers.
unsafe impl Port for Model {
    fn rts_threshold(&self) -> Option<u32> {
        self.protection.as_ref().map(|g| g.threshold())
    }
    fn originator_ba_allowed(&self) -> bool {
        self.originator_ba
    }
    fn originator_ba_tids(&self) -> u8 {
        if self.originator_ba {
            self.originator_tids
        } else {
            0
        }
    }
    fn batch_allowed(&mut self, tid: u8, profile: format::DataProfile) -> Result<(), Error> {
        if tid >= 6
            || self.originator_ba_tids() & (1 << tid) == 0
            || profile.tid_queue(tid).is_none()
            || self
                .batch_authority
                .as_ref()
                .is_some_and(|check| !check(profile))
        {
            return Err(Error::Access);
        }
        self.transmit_allowed()
    }
    fn recipient_ba_allowed(&self) -> bool {
        self.recipient_ba
    }
    fn receive_chip(&self) -> Result<crate::rtw88::packet_phy::Chip, Error> {
        Ok(self.receive_chip)
    }
    fn transmit_allowed(&mut self) -> Result<(), Error> {
        self.guard()?;
        if self.allowed && self.authority.as_ref().is_none_or(|check| check()) {
            Ok(())
        } else {
            Err(Error::Access)
        }
    }
    fn memory<T>(&mut self, op: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        self.guard()?;
        self.asynchronous_device_progress();
        op()
    }
    fn allocate(&mut self, length: usize) -> Result<DmaBuffer, Error> {
        self.guard()?;
        self.allocations += 1;
        let buffer = narf_io::alloc_coherent_masked(
            length,
            narf_lib::id::DomainId::DRIVER_0,
            u64::from(u32::MAX),
        )
        .map_err(|_| Error::Memory)?;
        let cpu = buffer.cpu_mut_ptr_at::<u8>(0) as usize;
        let dma = buffer.dma_addr().raw();
        self.payload_cpu.get_or_insert(cpu);
        self.payload_dma.get_or_insert(dma);
        self.payloads.push((dma, cpu, buffer.len()));
        Ok(buffer)
    }
    fn index(&mut self, reg: u16) -> Result<u32, Error> {
        self.guard()?;
        self.asynchronous_device_progress();
        let value = self.indices[Self::slot(reg)?];
        // Device-side hook after the exact final RX-idle register read was
        // authorized and observed, before its consumer publishes host state.
        if reg == 0x3b4 && value & 0xfff == (value >> 16) & 0xfff {
            if let Some(callback) = self.after_idle.clone() {
                callback();
            }
        }
        Ok(value)
    }
    fn publish(&mut self, reg: u16, host: u16) -> Result<(), Error> {
        self.guard()?;
        self.publications += 1;
        if self.ignore {
            return Err(Error::Access);
        }
        let index = Self::slot(reg)?;
        if index != 2 {
            self.tx_publications += 1;
            self.controls.tx_doorbells.lock().push((reg, host));
        }
        self.indices[index] = self.indices[index] & 0xffff_0000 | u32::from(host);
        if let Some(reaction) = self.reaction.clone() {
            while let Some(position) = self.submissions.iter().position(|s| s.queue.index() == reg)
            {
                let submission = self.submissions.remove(position).ok_or(Error::State)?;
                if submission.rts && self.controls.rts_failure.load(Ordering::Acquire) {
                    let i = Self::ring(submission.queue);
                    self.indices[i] = self.indices[i] & 0xffff | u32::from(submission.next) << 16;
                    self.report(submission.report.ok_or(Error::Packet)?, false);
                    continue;
                }
                // The simulated device consumes current DMA bytes at the
                // doorbell, independently of the earlier descriptor write.
                let body = self.actual_body(submission)?;
                self.bodies[Self::ring(submission.queue)] = Some(body.clone());
                let silent = self.controls.silent.load(Ordering::Acquire);
                let (responses, hold) = if silent {
                    (Vec::new(), false)
                } else {
                    reaction(&body)?
                };
                for response in responses {
                    self.receive(&response, false, false);
                }
                if hold {
                    self.held.push_back(submission);
                    self.controls.held.store(true, Ordering::Release);
                } else {
                    let i = Self::ring(submission.queue);
                    self.indices[i] = self.indices[i] & 0xffff | u32::from(submission.next) << 16;
                    if let Some(sequence) = submission.report {
                        let acknowledged =
                            !silent && !self.controls.nack.swap(false, Ordering::AcqRel);
                        self.report(sequence, acknowledged);
                    }
                }
            }
        }
        Ok(())
    }
    fn tx_descriptor(
        &mut self,
        queue: Queue,
        slot: usize,
        descriptor: &[u8; 16],
    ) -> Result<(), Error> {
        self.guard()?;
        let address = u32::from_le_bytes(descriptor[4..8].try_into().unwrap()) as u64;
        let length = u32::from_le_bytes(descriptor[8..12].try_into().unwrap()) as usize;
        let (_, pointer, extent) = *self
            .payloads
            .iter()
            .find(|p| p.0 == address)
            .ok_or(Error::Address)?;
        if length > format::MAX_TX_MPDU || format::TX_DESC + length > extent {
            return Err(Error::Address);
        }
        let pointer = pointer as *const u8;
        // SAFETY: this CPU pointer was recorded from this exact allocation;
        // full extent is validated, synchronous model observes published data.
        let body = unsafe { core::slice::from_raw_parts(pointer.add(format::TX_DESC), length) };
        self.bodies[Self::ring(queue)] = Some(body.to_vec());
        // SAFETY: descriptor is the first48 bytes of this same validated live
        // mapping. Observe actual requested CCX identity, never synthesize one
        // from the host station's pending state.
        let descriptor = unsafe { core::slice::from_raw_parts(pointer, format::TX_DESC) };
        self.last_descriptor = Some(descriptor.try_into().map_err(|_| Error::Packet)?);
        self.descriptors
            .push(descriptor.try_into().map_err(|_| Error::Packet)?);
        let status = u32::from_le_bytes(descriptor[8..12].try_into().unwrap());
        let rts = u32::from_le_bytes(descriptor[12..16].try_into().unwrap()) & (1 << 12) != 0;
        if rts
            && (u32::from_le_bytes(descriptor[16..20].try_into().unwrap()) >> 24 & 31 != 8
                || u32::from_le_bytes(descriptor[20..24].try_into().unwrap()) & (1 << 12) == 0)
        {
            return Err(Error::Packet);
        }
        let sequence = descriptor[24] & 0xfc;
        self.submissions.push_back(Submission {
            queue,
            report: (status & (1 << 19) != 0).then_some(sequence),
            length,
            address,
            next: ((slot + 1) % queue.depth()) as u16,
            rts,
        });
        if let Some(callback) = self.after_descriptor.clone() {
            callback();
        }
        Ok(())
    }
    fn rx_descriptor(&mut self, _slot: usize) -> Result<[u8; 8], Error> {
        self.guard()?;
        Ok(self.rx.front().ok_or(Error::State)?.descriptor)
    }
    fn rx_bytes(&mut self, _slot: usize, offset: usize, length: usize) -> Result<Vec<u8>, Error> {
        self.guard()?;
        self.rx
            .front()
            .ok_or(Error::State)?
            .bytes
            .get(offset..offset + length)
            .map(|bytes| bytes.to_vec())
            .ok_or(Error::Address)
    }
    fn rx_repost(&mut self, _slot: usize) -> Result<(), Error> {
        self.guard()?;
        self.rx.pop_front().ok_or(Error::State)?;
        Ok(())
    }
    fn start(&mut self) -> Result<(), Error> {
        self.guard()?;
        self.active = true;
        Ok(())
    }
    fn stop(&mut self) -> Result<(), Error> {
        self.guard()?;
        self.active = false;
        Ok(())
    }
    fn now_us(&self) -> u64 {
        self.now
    }
}
fn check_native_ccx_and_real_rx_idle() -> Result<(), &'static str> {
    let mut model = Model::new();
    let mut core = Core::prepare(&mut model, OWN, 0).map_err(|_| "prepare")?;
    core.start(&mut model).map_err(|_| "start")?;
    let bytes = frame();
    let id = core
        .submit(&mut model, &bytes, true)
        .map_err(|_| "submit")?;
    if model.bodies[1].as_ref() != Some(&bytes) {
        return Err("actual DMA body differs");
    }
    model.consumed(Queue::Data);
    if core.poll(&mut model).map_err(|_| "poll")?.receipt.is_some() {
        return Err("DMA alone delivered security reply");
    }
    model.receive(&bytes, false, true);
    let bad = core.poll(&mut model).map_err(|_| "bad CRC consumed")?;
    if !bad.consumed_rx || bad.frame.is_some() || core.rx_idle {
        return Err("CRC became frame/idle fence");
    }
    model.report(0, true);
    let done = core.poll(&mut model).map_err(|_| "report")?;
    let receipt = done.receipt.ok_or("missing exact CCX receipt")?;
    if receipt.id != id
        || receipt.bytes != bytes
        || !receipt.radio_acknowledged
        || !done.consumed_rx
        || core.rx_idle
    {
        return Err("CCX/fence identity mismatch");
    }
    if core.poll(&mut model).map_err(|_| "idle")?.consumed_rx || !core.rx_idle {
        return Err("missing genuine RX idle");
    }
    // Wrap all64 report identities only after each exact terminal report.
    for _ in 1..130 {
        core.submit(&mut model, &bytes, true)
            .map_err(|_| "wrapped submit")?;
        let sn = core
            .pending
            .as_ref()
            .and_then(|p| p.sequence)
            .ok_or("report identity")?;
        model.report(sn, true); // report may precede transport retirement.
        if core
            .poll(&mut model)
            .map_err(|_| "early report")?
            .receipt
            .is_some()
        {
            return Err("CCX alone retired DMA");
        }
        model.consumed(Queue::Data);
        if core
            .poll(&mut model)
            .map_err(|_| "retire")?
            .receipt
            .is_none()
        {
            return Err("wrapped receipt missing");
        }
    }
    core.stop(&mut model).map_err(|_| "stop")?;
    if core.ready() || core.submit(&mut model, &bytes, false).is_ok() {
        return Err("stopped generation reused");
    }
    Ok(())
}

fn smoke_rtw88_rx_ba_native_emitter_requires_separate_grant_and_ccx() -> TestResult {
    let result = (|| -> Result<(), &'static str> {
        let mut model = Model::new();
        let mut core = Core::prepare(&mut model, OWN, 0).map_err(|_| "recipient packet prepare")?;
        core.start(&mut model)
            .map_err(|_| "recipient packet start")?;
        core.configure_data(format::DataProfile {
            rates: 0xfff,
            qos: true,
            mcs: 255,
            rx_mcs: 0xff,
            sgi: false,
            ldpc: false,
            stbc: false,
            acs: 0,
            fallback: false,
            bw40: false,
            band5: false,
            vht: None,
        })
        .map_err(|_| "recipient H profile")?;
        let ap = [2, 0, 0, 0, 0, 1];
        let mut response = vec![0xd0, 0, 0, 0];
        response.extend_from_slice(&ap);
        response.extend_from_slice(&OWN);
        response.extend_from_slice(&ap);
        response.extend_from_slice(&[0, 0, 3, 1, 1, 0, 0, 3, 2, 0, 0]);
        if core.submit(&mut model, &response, true) != Err(Error::Access)
            || core.pending.is_some()
            || model.last_descriptor.is_some()
        {
            return Err("H alone published BA success");
        }
        model.recipient_ba = true;
        let id = core
            .submit(&mut model, &response, true)
            .map_err(|_| "recipient success actual DMA")?;
        model.consumed(Queue::Management);
        if core
            .poll(&mut model)
            .map_err(|_| "recipient DMA progress")?
            .receipt
            .is_some()
        {
            return Err("PCI consumption invented CCX");
        }
        model.report(0, true);
        let receipt = core
            .poll(&mut model)
            .map_err(|_| "recipient actual CCX")?
            .receipt
            .ok_or("recipient CCX missing")?;
        if receipt.id != id || receipt.bytes != response || !receipt.radio_acknowledged {
            return Err("recipient exact native response receipt");
        }
        Ok(())
    })();
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/wireless/rtw88/rx_ba",
    smoke_rtw88_rx_ba_native_emitter_requires_separate_grant_and_ccx
);
fn check_native_failure_policy_and_actual_payload() -> Result<(), &'static str> {
    for mode in 0..6 {
        let mut model = Model::new();
        let mut core = Core::prepare(&mut model, OWN, 0).map_err(|_| "prepare")?;
        core.start(&mut model).map_err(|_| "start")?;
        let bytes = frame();
        core.submit(&mut model, &bytes, true)
            .map_err(|_| "submit")?;
        match mode {
            0 => model.live = false,
            1 => model.allowed = false,
            2 => model.now = 1_000_000,
            3 => {
                model.report(0, false);
                model.consumed(Queue::Data);
            }
            4 => model.indices[1] |= 4 << 16,
            _ => {
                model.mutate_payload();
                model.report(0, true);
                model.consumed(Queue::Data);
            }
        }
        let result = core.poll(&mut model);
        if mode == 3 {
            // `rtw_tx_report_tx_status`: no ACK ends the frame, not the queue.
            let receipt = result
                .map_err(|_| "a frame without an ACK stopped the queue")?
                .receipt
                .ok_or("no receipt for a frame without an ACK")?;
            if receipt.radio_acknowledged
                || receipt.bytes != bytes
                || core.submit(&mut model, &bytes, true).is_err()
            {
                return Err("a frame without an ACK left the queue unusable");
            }
            continue;
        }
        if mode == 5 {
            let receipt = result
                .map_err(|_| "modified native payload")?
                .receipt
                .ok_or("modified receipt absent")?;
            if receipt.bytes == bytes || receipt.bytes[50] != 0xee {
                return Err("receipt used cached CPU reply");
            }
        } else if result.is_ok() || core.ready() || core.submit(&mut model, &bytes, true).is_ok() {
            return Err("failed packet owner replayed");
        }
        if !core.published || core.frame.is_none() {
            return Err("uncertain payload not retained");
        }
    }
    Ok(())
}
fn smoke_rtw8822ce_native_packet_ccx_rx_idle_and_wrap() -> TestResult {
    match check_native_ccx_and_real_rx_idle() {
        Ok(()) => TestResult::Pass,
        Err(error) => TestResult::Fail(error),
    }
}
fn smoke_rtw8822ce_native_packet_policy_failure_and_dma_bytes() -> TestResult {
    match check_native_failure_policy_and_actual_payload() {
        Ok(()) => TestResult::Pass,
        Err(error) => TestResult::Fail(error),
    }
}
kernel_test_in!(
    "drivers/wireless/rtw88/packet",
    smoke_rtw8822ce_native_packet_ccx_rx_idle_and_wrap
);
kernel_test_in!(
    "drivers/wireless/rtw88/packet",
    smoke_rtw8822ce_native_packet_policy_failure_and_dma_bytes
);

/// #2947 D2: a host-index/tag mismatch used to hard-fail the poll, which
/// `with_packet` turned into a Terminal core. Linux only warns and
/// continues (`pci.c:684` `rtw_pci_dma_check`, `pci.c:1024`
/// `rtw_pci_get_hw_rx_ring_nr`). A mismatch now counts as a warning,
/// drops at most one frame, and the core keeps receiving.
fn check_rx_index_and_tag_mismatch_warns_and_continues() -> Result<(), &'static str> {
    let mut model = Model::new();
    let mut core = Core::prepare(&mut model, OWN, 0).map_err(|_| "prepare")?;
    core.start(&mut model).map_err(|_| "start")?;
    // Host index disagrees with the published read index: no frame, no
    // failure, one warning.
    model.indices[2] = (model.indices[2] & 0xffff_0000) | 7;
    let step = core
        .poll(&mut model)
        .map_err(|_| "index mismatch killed core")?;
    if step.frame.is_some() || step.consumed_rx || core.rx_index_mismatches != 1 {
        return Err("index mismatch not counted as warn-only");
    }
    if !core.ready() {
        return Err("index mismatch left core unready");
    }
    // Out-of-range device index: the same warn-only path.
    model.indices[2] = 600 << 16;
    let step = core
        .poll(&mut model)
        .map_err(|_| "device index killed core")?;
    if step.frame.is_some() || step.consumed_rx || core.rx_index_mismatches != 2 {
        return Err("device index not counted as warn-only");
    }
    // Restore the published index, then a tag mismatch drops exactly one
    // frame and the core resyncs on the next good frame.
    model.indices[2] = 0;
    let bytes = frame();
    model.receive(&bytes, false, false);
    let queued = model.rx.front_mut().ok_or("no queued frame")?;
    let tag = u16::from_le_bytes([queued.descriptor[2], queued.descriptor[3]]);
    queued.descriptor[2..4].copy_from_slice(&tag.wrapping_add(1).to_le_bytes());
    let step = core
        .poll(&mut model)
        .map_err(|_| "tag mismatch killed core")?;
    if step.frame.is_some() || !step.consumed_rx || core.rx_tag_mismatches != 1 {
        return Err("tag mismatch not dropped warn-only");
    }
    if !model.rx.is_empty() {
        return Err("dropped frame not reposted");
    }
    model.receive(&bytes, false, false);
    let step = core.poll(&mut model).map_err(|_| "resync poll failed")?;
    if step.frame.is_none()
        || core.rx_tag_mismatches != 1
        || core.rx_index_mismatches != 2
        || !core.ready()
    {
        return Err("core did not resync after tag mismatch");
    }
    Ok(())
}
fn smoke_rtw8822ce_native_packet_rx_mismatch_warns_and_continues() -> TestResult {
    match check_rx_index_and_tag_mismatch_warns_and_continues() {
        Ok(()) => TestResult::Pass,
        Err(error) => TestResult::Fail(error),
    }
}
kernel_test_in!(
    "drivers/wireless/rtw88/packet",
    smoke_rtw8822ce_native_packet_rx_mismatch_warns_and_continues
);

fn qos_frames() -> Vec<Vec<u8>> {
    (0..4)
        .map(|i| {
            let mut b = frame();
            b[0] = 0x88;
            b[24..26].fill(0);
            b[22..24].copy_from_slice(&((4094u16 + i) & 4095).wrapping_shl(4).to_le_bytes());
            b[30] = i as u8;
            b
        })
        .collect()
}
fn batch_core(model: &mut Model) -> Result<Core, &'static str> {
    let mut core = Core::prepare(model, OWN, 0).map_err(|_| "batch parked allocation")?;
    core.start(model).map_err(|_| "batch core start")?;
    core.configure_data(format::DataProfile {
        rates: 0xfff,
        qos: true,
        mcs: 255,
        rx_mcs: 0xff,
        sgi: true,
        ldpc: false,
        stbc: false,
        acs: 0,
        fallback: false,
        bw40: false,
        band5: false,
        vht: None,
    })
    .map_err(|_| "batch HT profile")?;
    core.aggregation(Some(format::Aggregation {
        density: 4,
        count: 4,
        bytes: 8191,
        airtime: 4000,
    }))
    .map_err(|_| "batch geometry")?;
    Ok(core)
}
fn native_batch_order() -> Result<(), &'static str> {
    let mut model = Model::new();
    model.originator_ba = true;
    let mut core = batch_core(&mut model)?;
    let frames = qos_frames();
    let ids = core
        .submit_batch(&mut model, &frames)
        .map_err(|_| "native batch publication")?;
    if model.allocations != 5
        || model.tx_publications != 1
        || model.submissions.len() != 4
        || model.descriptors.len() != 4
    {
        return Err("batch did not use four parked allocations and one actual WP");
    }
    let mut addresses = Vec::new();
    for (i, s) in model.submissions.iter().enumerate() {
        if addresses.contains(&s.address)
            || model.actual_body(*s).map_err(|_| "actual DMA body")? != frames[i]
        {
            return Err("batch aliased DMA or descriptor/body identity");
        }
        addresses.push(s.address);
        let d = model.descriptors[i];
        if u32::from_le_bytes(d[8..12].try_into().unwrap()) & 0x0078_1000 != 0x0048_1000
            || u32::from_le_bytes(d[12..16].try_into().unwrap()) >> 17 & 31 != 3
        {
            return Err("literal native AMPDU/CCX/density/factor TXD");
        }
    }
    // Firmware reports can arrive backwards; neither CCX nor consumed PCI
    // alone returns ownership, and receipts remain original FIFO order.
    for sequence in [12, 8, 4] {
        model.report(sequence, true);
        if core
            .poll(&mut model)
            .map_err(|_| "reverse CCX")?
            .receipt
            .is_some()
        {
            return Err("out-of-order CCX returned prefix early");
        }
    }
    model.indices[1] = 4 | (2 << 16);
    model.report(0, true);
    let first = core
        .poll(&mut model)
        .map_err(|_| "first consumed prefix")?
        .receipt
        .ok_or("first prefix receipt")?;
    let second = core
        .poll(&mut model)
        .map_err(|_| "second consumed prefix")?
        .receipt
        .ok_or("second prefix receipt")?;
    if first.id != ids[0]
        || first.bytes != frames[0]
        || second.id != ids[1]
        || second.bytes != frames[1]
        || core
            .poll(&mut model)
            .map_err(|_| "unconsumed suffix")?
            .receipt
            .is_some()
    {
        return Err("prefix order/bytes or unconsumed suffix changed");
    }
    model.indices[1] = 4 | (4 << 16);
    for i in 2..4 {
        let r = core
            .poll(&mut model)
            .map_err(|_| "final consumed prefix")?
            .receipt
            .ok_or("final receipt")?;
        if r.id != ids[i] || r.bytes != frames[i] || !r.radio_acknowledged {
            return Err("final per-MPDU CCX/bytes order");
        }
    }
    if !core.ready() {
        return Err("all exact receipts did not release CPU credits");
    }
    Ok(())
}
fn native_batch_failures() -> Result<(), &'static str> {
    for mode in 0..6 {
        let mut model = Model::new();
        model.originator_ba = true;
        let mut core = batch_core(&mut model)?;
        let frames = qos_frames();
        core.submit_batch(&mut model, &frames)
            .map_err(|_| "failure batch submit")?;
        match mode {
            0 => model.allowed = false,
            1 => model.now = 1_000_000,
            2 => {
                model.indices[1] = 4 | (4 << 16);
                model.report(12, false);
            }
            3 => model.indices[1] = 4 | (5 << 16),
            4 => {
                model.report(12, true);
                core.poll(&mut model).map_err(|_| "first suffix CCX")?;
                model.report(12, true);
            }
            _ => {
                copy_to(&core.batch_buffers[0], format::TX_DESC + 50, &[0xee])
                    .map_err(|_| "actual batch DMA modification")?;
                model.indices[1] = 4 | (1 << 16);
                model.report(0, true);
            }
        }
        let result = core.poll(&mut model);
        if mode == 2 {
            if result
                .map_err(|_| "a frame without an ACK stopped its batch")?
                .receipt
                .is_some()
            {
                return Err("receipts of a batch out of order");
            }
            let mut acknowledged = Vec::new();
            for sequence in [0, 4, 8] {
                model.report(sequence, true);
                for _ in 0..2 {
                    let step = core
                        .poll(&mut model)
                        .map_err(|_| "the rest of a batch without one ACK")?;
                    if let Some(r) = step.receipt {
                        acknowledged.push(r.radio_acknowledged);
                    }
                }
            }
            if acknowledged != [true, true, true, false] || !core.ready() {
                return Err("a batch lost the outcome of a frame");
            }
            continue;
        }
        if mode == 5 {
            let r = result
                .map_err(|_| "actual modified batch receipt")?
                .receipt
                .ok_or("modified batch receipt absent")?;
            if r.bytes == frames[0] || r.bytes[50] != 0xee {
                return Err("batch receipt used cached host bytes");
            }
        } else if result.is_ok() || core.ready() || core.submit_batch(&mut model, &frames).is_ok() {
            return Err("failed native batch remained reusable");
        }
        if !core.batch_published || core.batch_buffers.len() != 4 {
            return Err("ambiguous batch reclaimed DMA");
        }
    }
    Ok(())
}
fn native_batch_bounds() -> Result<(), &'static str> {
    let mut model = Model::new();
    let mut core = batch_core(&mut model)?;
    let frames = qos_frames();
    if core.submit_batch(&mut model, &frames) != Err(Error::Access) || model.tx_publications != 0 {
        return Err("H/R alone emitted TX aggregate");
    }
    model.originator_ba = true;
    let profile = format::DataProfile {
        rates: 0xfff,
        qos: true,
        mcs: 1,
        rx_mcs: 0xff,
        sgi: false,
        ldpc: false,
        stbc: false,
        acs: 0,
        fallback: false,
        bw40: false,
        band5: false,
        vht: None,
    };
    let cfg = format::Aggregation {
        density: 7,
        count: 4,
        bytes: 8191,
        airtime: 4000,
    };
    if cfg.admits_lengths(profile, [usize::MAX].into_iter())
        || cfg.admits_lengths(profile, [1514; 4].into_iter())
        || !cfg.admits_lengths(profile, [100].into_iter())
    {
        return Err("checked length/symbol/time budget changed");
    }
    let admitted = format::Aggregation {
        density: 0,
        count: 4,
        bytes: 8191,
        airtime: 4000,
    };
    if core.aggregation(Some(admitted)).is_err() {
        return Err("bounded current config");
    }
    let alive = Arc::new(AtomicBool::new(true));
    let authority = alive.clone();
    model.authority = Some(Arc::new(move || authority.load(Ordering::Acquire)));
    let calls = Arc::new(core::sync::atomic::AtomicUsize::new(0));
    let observed = calls.clone();
    model.after_descriptor = Some(Arc::new(move || {
        if observed.fetch_add(1, Ordering::AcqRel) == 1 {
            alive.store(false, Ordering::Release);
        }
    }));
    if core.submit_batch(&mut model, &frames) != Err(Error::Access)
        || model.submissions.len() != 2
        || model.tx_publications != 0
        || !core.batch_published
        || core.batch_buffers.len() != 4
    {
        return Err("between-BD revocation escaped current source fence or DMA pin");
    }
    Ok(())
}
fn smoke_rtw88_tx_ba_four_native_dma_ccx_consumed_prefix() -> TestResult {
    match native_batch_order() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
fn smoke_rtw88_tx_ba_native_failures_duplicates_timeout_and_bytes() -> TestResult {
    match native_batch_failures() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
fn smoke_rtw88_tx_ba_native_limits_authority_and_partial_publication() -> TestResult {
    match native_batch_bounds() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/wireless/rtw88/tx_ba",
    smoke_rtw88_tx_ba_four_native_dma_ccx_consumed_prefix
);
kernel_test_in!(
    "drivers/wireless/rtw88/tx_ba",
    smoke_rtw88_tx_ba_native_failures_duplicates_timeout_and_bytes
);
kernel_test_in!(
    "drivers/wireless/rtw88/tx_ba",
    smoke_rtw88_tx_ba_native_limits_authority_and_partial_publication
);

fn originator_controls(tid: u8) -> [Vec<u8>; 3] {
    let ap = [2, 0, 0, 0, 0, 1];
    let mut request = vec![0xd0, 0, 0, 0];
    request.extend_from_slice(&ap);
    request.extend_from_slice(&OWN);
    request.extend_from_slice(&ap);
    request.extend_from_slice(&[0, 0, 3, 0, 7]);
    request.extend_from_slice(&(0x1002 | u16::from(tid) << 2).to_le_bytes());
    request.extend_from_slice(&[0, 0, 0x10, 1]);
    let mut bar = vec![0x84, 0, 0, 0];
    bar.extend_from_slice(&ap);
    bar.extend_from_slice(&OWN);
    bar.extend_from_slice(&(4 | u16::from(tid) << 12).to_le_bytes());
    bar.extend_from_slice(&[0x10, 1]);
    let mut delba = request[..24].to_vec();
    delba.extend_from_slice(&[3, 2]);
    delba.extend_from_slice(&(0x0800 | u16::from(tid) << 12).to_le_bytes());
    delba.extend_from_slice(&[39, 0]);
    [request, bar, delba]
}
fn all_tid_control_receipts() -> Result<(), &'static str> {
    for tid in 0..6 {
        for frame in originator_controls(tid) {
            let mut model = Model::new();
            model.originator_ba = true;
            model.originator_tids = 0x3f;
            let mut core = batch_core(&mut model)?;
            let id = core
                .submit(&mut model, &frame, true)
                .map_err(|_| "T2 exact native ADDBA/BAR/DELBA publication")?;
            let submission = *model
                .submissions
                .front()
                .ok_or("T2 actual management control descriptor")?;
            let d = model.last_descriptor.ok_or("T2 native control TXD")?;
            if submission.queue != Queue::Management
                || model
                    .actual_body(submission)
                    .map_err(|_| "T2 actual control DMA")?
                    != frame
                || d[5] & 31 != 18
                || d[16] != 0
                || model.tx_publications != 1
                || core.ready()
            {
                return Err("T2 control bypassed original management DMA/CCX owner");
            }
            model.indices[0] = 1 | (1 << 16);
            model.report(0, true);
            let receipt = core
                .poll(&mut model)
                .map_err(|_| "T2 actual control native terminal")?
                .receipt
                .ok_or("T2 control missing real CCX/consumption receipt")?;
            if receipt.id != id
                || receipt.bytes != frame
                || !receipt.radio_acknowledged
                || !core.ready()
            {
                return Err("T2 control receipt reconstructed/changed original identity");
            }
        }
    }
    Ok(())
}
fn all_tid_control_denials() -> Result<(), &'static str> {
    for tid in 0..8 {
        for frame in originator_controls(tid) {
            let mut model = Model::new();
            model.originator_ba = tid != 0;
            model.originator_tids = if tid < 6 { 1 } else { 0x3f };
            let mut core = batch_core(&mut model)?;
            let before = (core.next_id, core.reports, core.published);
            if core.submit(&mut model, &frame, true).is_ok()
                || model.tx_publications != 0
                || !model.descriptors.is_empty()
                || (core.next_id, core.reports, core.published) != before
                || !core.ready()
            {
                return Err(
                    "T2 parser widened T1/missing/VO control authority or consumed identity",
                );
            }
        }
    }
    for mut frame in originator_controls(5) {
        if frame.len() == 33 {
            // Capability bit0 (A-MSDU supported) is the 5GHz producer's
            // request; the SSN fragment field stays reserved.
            frame[31] |= 1;
        } else if frame.len() == 20 {
            frame[16] |= 1;
        } else {
            frame[26] |= 1;
        }
        let mut model = Model::new();
        model.originator_ba = true;
        model.originator_tids = 0x3f;
        let mut core = batch_core(&mut model)?;
        if core.submit(&mut model, &frame, true).is_ok()
            || model.tx_publications != 0
            || !model.descriptors.is_empty()
        {
            return Err("T2 malformed source control reserved flags emitted");
        }
    }
    Ok(())
}

fn all_tid_ring_receipts() -> Result<(), &'static str> {
    all_tid_control_receipts()?;
    for tid in 0..6 {
        let mut model = Model::new();
        model.originator_ba = true;
        model.originator_tids = 0x3f;
        let mut core = batch_core(&mut model)?;
        core.configure_data(format::DataProfile {
            acs: 7,
            ..core.data_profile
        })
        .map_err(|_| "T2 native all-AC profile")?;
        let queue = match tid {
            1 | 2 => Queue::Background,
            4 | 5 => Queue::Video,
            _ => Queue::Data,
        };
        let ring = queue_slot(queue);
        let model_ring = Model::ring(queue);
        let before = (queue.depth() - 2) as u16;
        core.tx_host[ring] = before;
        core.tx_device[ring] = before;
        model.indices[model_ring] = u32::from(before) | (u32::from(before) << 16);
        let mut frames = qos_frames();
        for b in &mut frames {
            b[24] = tid;
        }
        let ids = core
            .submit_batch(&mut model, &frames)
            .map_err(|_| "T2 native ring wrap submit")?;
        if model.tx_publications != 1
            || model.submissions.len() != 4
            || model.indices[model_ring] & 0xffff != 2
            || model.submissions.iter().any(|s| s.queue != queue)
            || model.descriptors.iter().any(|d| d[5] & 31 != tid)
        {
            return Err("T2 QSEL/actual physical ring/depth/WP differs");
        }
        for (i, submission) in model.submissions.iter().enumerate() {
            if model
                .actual_body(*submission)
                .map_err(|_| "T2 actual mapped immutable body")?
                != frames[i]
            {
                return Err("T2 ring choice changed actual DMA original");
            }
        }
        for sequence in [12, 8, 4] {
            model.report(sequence, true);
            if core
                .poll(&mut model)
                .map_err(|_| "T2 reverse CCX")?
                .receipt
                .is_some()
            {
                return Err("T2 CCX alone returned another ring's original");
            }
        }
        model.indices[model_ring] = 2; // actual consumed prefix wraps at0
        model.report(0, true);
        for i in 0..2 {
            let r = core
                .poll(&mut model)
                .map_err(|_| "T2 consumed prefix")?
                .receipt
                .ok_or("T2 prefix receipt absent")?;
            if r.id != ids[i] || r.bytes != frames[i] {
                return Err("T2 per-ring prefix order/body mismatch");
            }
        }
        if core
            .poll(&mut model)
            .map_err(|_| "T2 unconsumed suffix")?
            .receipt
            .is_some()
        {
            return Err("T2 returned unconsumed ring suffix");
        }
        model.indices[model_ring] = 2 | (2 << 16);
        for i in 2..4 {
            let r = core
                .poll(&mut model)
                .map_err(|_| "T2 suffix receipt")?
                .receipt
                .ok_or("T2 suffix absent")?;
            if r.id != ids[i] || r.bytes != frames[i] {
                return Err("T2 suffix FIFO/body mismatch");
            }
        }
        if !core.ready() {
            return Err("T2 final exact native receipts failed to release credits");
        }
    }
    Ok(())
}
fn all_tid_native_denials() -> Result<(), &'static str> {
    all_tid_control_denials()?;
    for kind in 0..4 {
        let mut model = Model::new();
        model.originator_ba = true;
        model.originator_tids = if kind == 0 { 1 } else { 0x3f };
        let mut core = batch_core(&mut model)?;
        core.configure_data(format::DataProfile {
            acs: 7,
            ..core.data_profile
        })
        .map_err(|_| "T2 negative current all-AC profile")?;
        let mut frames = qos_frames();
        for f in &mut frames {
            f[24] = if kind == 2 { 6 } else { 5 };
        }
        if kind == 1 {
            frames[2][24] = 4;
        }
        if kind == 3 {
            let current = Arc::new(AtomicBool::new(true));
            let revoke = current.clone();
            model.batch_authority = Some(Arc::new(move |_| current.load(Ordering::Acquire)));
            model.after_descriptor = Some(Arc::new(move || {
                revoke.store(false, Ordering::Release);
            }));
        }
        if core.submit_batch(&mut model, &frames).is_ok() || model.tx_publications != 0 {
            return Err("T2 v1/mixed-TID/VO/current-cut negative rang a native WP");
        }
        if kind == 3 {
            if core.ready()
                || model.descriptors.len() != 1
                || core.release().is_ok()
                || core.batch_buffers.len() != 4
                || core.batch_pending.is_empty()
            {
                return Err("T2 partial native publication was reconstructed/reclaimed");
            }
        } else if !model.descriptors.is_empty() || !core.ready() {
            return Err("T2 preflight denial changed native ownership");
        }
    }
    Ok(())
}
fn smoke_rtw88_tx_ba_all_tids_native_rings_wrap_and_independent_terminal_prefix() -> TestResult {
    match all_tid_ring_receipts() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
fn smoke_rtw88_tx_ba_all_tids_native_v1_vo_mixed_and_partial_source_denials() -> TestResult {
    match all_tid_native_denials() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/wireless/rtw88/tx_ba_all_tids",
    smoke_rtw88_tx_ba_all_tids_native_rings_wrap_and_independent_terminal_prefix
);
kernel_test_in!(
    "drivers/wireless/rtw88/tx_ba_all_tids",
    smoke_rtw88_tx_ba_all_tids_native_v1_vo_mixed_and_partial_source_denials
);

/// `pci.c::rtw_pci_stop` / `rtw_pci_setup` + `rtw_pci_start` on the core:
/// halt only when TX is retired, refuse packet work while halted, mirror
/// the native ring reset to index zero and run again from slot zero.
fn halt_and_restart_from_zero() -> Result<(), &'static str> {
    let mut model = Model::new();
    let mut core = Core::prepare(&mut model, OWN, 0).map_err(|_| "prepare")?;
    core.start(&mut model).map_err(|_| "start")?;
    let bytes = frame();
    core.submit(&mut model, &bytes, false)
        .map_err(|_| "submit")?;
    if core.halt(|r| model.index(r)).is_ok() {
        return Err("halted with a pending TX");
    }
    model.consumed(Queue::Data);
    core.poll(&mut model).map_err(|_| "retire")?;
    core.halt(|r| model.index(r)).map_err(|_| "quiet halt")?;
    if !core.halted() || core.ready() || core.poll(&mut model).is_ok() {
        return Err("halted core admitted packet work");
    }
    if core.restart(|r| model.index(r)).is_ok() {
        return Err("restart before the index reset");
    }
    // Native `rtw_pci_reset_buf_desc`: RWPTR_CLR zeroes every index.
    model.indices = [0; 6];
    model.tag = 0;
    core.reset_indices().map_err(|_| "reset indices")?;
    core.restart(|r| model.index(r)).map_err(|_| "restart")?;
    core.submit(&mut model, &bytes, false)
        .map_err(|_| "submit after restart")?;
    if model.raw_index(0x3a8).map(|v| v & 0xfff) != Some(1) {
        return Err("restarted ring did not publish slot zero");
    }
    Ok(())
}
fn smoke_rtw88_wow_packet_core_halt_restart_from_zero() -> TestResult {
    match halt_and_restart_from_zero() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/wireless/rtw88/wow",
    smoke_rtw88_wow_packet_core_halt_restart_from_zero
);
