// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.

use super::*;
use alloc::{sync::Arc, vec};
use core::sync::atomic::{AtomicBool, Ordering};
use narf_bus::BusDeviceCap;
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

pub(in crate::rtw89) const OWN: [u8; 6] = [2, 1, 2, 3, 4, 5];
pub(in crate::rtw89) fn frame() -> Vec<u8> {
    let mut bytes = vec![0x59; 100];
    bytes[..2].copy_from_slice(&[8, 1]);
    bytes[4..10].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    bytes[10..16].copy_from_slice(&OWN);
    bytes[22..24].fill(0);
    bytes
}
#[derive(Clone, Copy)]
struct Region {
    dma: u64,
    cpu: usize,
    length: usize,
}
#[derive(Clone, Copy, Debug)]
pub(in crate::rtw89) struct Submission {
    pub(in crate::rtw89) legacy_rate: u16,
    /// INFO0 USE_RATE: false when firmware RA owns the DATA rate.
    pub(in crate::rtw89) fixed_rate: bool,
    /// INFO1 DATA_RTY_LOWEST_RATE.
    pub(in crate::rtw89) retry_lowest: u16,
    /// INFO0 DATA_ER (HE extended-range SU, firmware RA data only).
    pub(in crate::rtw89) er: bool,
    /// BODY3 AGG_EN with (INFO1 MAX_AGGNUM, INFO2 AMPDU_DENSITY).
    pub(in crate::rtw89) agg: Option<(u8, u8)>,
    pub(in crate::rtw89) sequence: u16,
    pub(in crate::rtw89) channel: u8,
    pub(in crate::rtw89) qsel: u8,
    pub(in crate::rtw89) mac_id: u8,
    pub(in crate::rtw89) host_sequence: u16,
    pub(in crate::rtw89) hardware_sequence: bool,
    body: u64,
    length: usize,
    next: u16,
}
pub(in crate::rtw89) type Reaction =
    dyn Fn(&[u8]) -> Result<(Vec<Vec<u8>>, bool), Error> + Send + Sync;
pub(in crate::rtw89) struct Controls {
    pub(in crate::rtw89) held: AtomicBool,
    pub(in crate::rtw89) release: AtomicBool,
    pub(in crate::rtw89) corrupt: AtomicBool,
    /// The next frame gets no ACK.
    pub(in crate::rtw89) nack: AtomicBool,
    /// The access point is gone: it hears no frame and acknowledges none.
    pub(in crate::rtw89) silent: AtomicBool,
    pub(in crate::rtw89) incoming: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
}
impl Default for Controls {
    fn default() -> Self {
        Self {
            held: AtomicBool::new(false),
            release: AtomicBool::new(false),
            corrupt: AtomicBool::new(false),
            nack: AtomicBool::new(false),
            silent: AtomicBool::new(false),
            incoming: IrqSafeSpinLock::new(VecDeque::new()),
        }
    }
}
pub(in crate::rtw89) struct Model {
    registers: Vec<u8>,
    regions: Vec<Region>,
    incoming: VecDeque<rx_packet::Event>,
    pub(in crate::rtw89) authority: Cap<BusDeviceCap, Write>,
    inside: bool,
    pub(in crate::rtw89) allowed: bool,
    pub(in crate::rtw89) amsdu: Option<usize>,
    pub(in crate::rtw89) revoke_amsdu_on_allocate: bool,
    peer_live: bool,
    // Station descriptors use MACID0; the AP fixture explicitly binds its
    // peer's MACID before issuing a descriptor.
    expected_mac_id: u8,
    fragment: Option<crate::rtw89::command_native::FragmentPart>,
    pub(in crate::rtw89) peer: Option<crate::rtw89::station_control::Peer>,
    deny_after_allocation: Option<bool>,
    pub(in crate::rtw89) now: u64,
    accesses: usize,
    allocations: usize,
    pub(in crate::rtw89) publications: usize,
    pub(in crate::rtw89) transmitted: Vec<Vec<u8>>,
    pub(in crate::rtw89) last: Option<Submission>,
    /// Every accepted publication, oldest first.
    pub(in crate::rtw89) history: Vec<Submission>,
    pub(in crate::rtw89) reaction: Option<Arc<Reaction>>,
    pub(in crate::rtw89) consume: bool,
    pub(in crate::rtw89) release: bool,
    ignore: bool,
    pub(in crate::rtw89) controls: Arc<Controls>,
    /// Reported `Port::chip` (RTL8852B unless a C case sets it).
    pub(in crate::rtw89) chip: ChipId,
}
impl Model {
    pub(in crate::rtw89) fn pending_receive(&self) -> bool {
        !self.incoming.is_empty() || !self.controls.incoming.lock().is_empty()
    }
    pub(in crate::rtw89) fn new() -> Self {
        // Fresh live BusDevice/Write fixture authority, minted via the
        // safe `Cap::bootstrap_with` path (SEC-B5, #1293: `Cap::mint` is
        // crate-private to `capabilities/`).
        let authority =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        let mut registers = vec![0; 65536];
        registers[0x1010..0x1014].copy_from_slice(&format::STOP_ALL.to_le_bytes());
        Self {
            registers,
            regions: Vec::new(),
            incoming: VecDeque::new(),
            authority,
            inside: false,
            allowed: true,
            amsdu: None,
            revoke_amsdu_on_allocate: false,
            peer_live: true,
            expected_mac_id: 0,
            fragment: None,
            peer: None,
            deny_after_allocation: None,
            now: 0,
            accesses: 0,
            allocations: 0,
            publications: 0,
            transmitted: Vec::new(),
            last: None,
            history: Vec::new(),
            reaction: None,
            chip: ChipId::Rtl8852B,

            consume: false,
            release: false,
            ignore: false,
            controls: Arc::new(Controls::default()),
        }
    }
    fn guard(&mut self) -> Result<(), power::Error> {
        if !self.inside {
            return Err(power::Error::Access);
        }
        self.accesses += 1;
        if self.controls.corrupt.swap(false, Ordering::AcqRel) {
            if let Some(submission) = self.last {
                let pointer = self
                    .pointer(submission.body, submission.length)
                    .map_err(|_| power::Error::Access)?;
                // SAFETY: exact retained live mapping resolved through its
                // recorded CPU provenance; no concurrent model/CPU operation.
                unsafe {
                    let byte = pointer.add(submission.length - 1);
                    byte.write_volatile(byte.read_volatile() ^ 1);
                }
            }
        }
        if self.controls.release.swap(false, Ordering::AcqRel) {
            self.complete().map_err(|_| power::Error::Access)?;
        }
        loop {
            let next = self.controls.incoming.lock().pop_front();
            let Some(bytes) = next else { break };
            self.inject(&bytes).map_err(|_| power::Error::Access)?;
        }
        Ok(())
    }
    pub(in crate::rtw89) fn word(&self, address: u32) -> u32 {
        u32::from_le_bytes(
            self.registers[address as usize..address as usize + 4]
                .try_into()
                .unwrap(),
        )
    }
    /// Fixture-side 16-bit register view (no access window: the
    /// guarded `power::Io` path refuses reads outside a programmed
    /// window, which a post-program check is).
    pub(in crate::rtw89) fn half(&self, address: u32) -> u16 {
        u16::from_le_bytes(
            self.registers[address as usize..address as usize + 2]
                .try_into()
                .unwrap(),
        )
    }
    fn put(&mut self, address: u32, value: u32) {
        self.registers[address as usize..address as usize + 4]
            .copy_from_slice(&value.to_le_bytes());
    }
    fn pointer(&self, address: u64, length: usize) -> Result<*mut u8, Error> {
        let region = self
            .regions
            .iter()
            .find(|region| {
                address.checked_sub(region.dma).is_some_and(|offset| {
                    offset
                        .checked_add(length as u64)
                        .is_some_and(|end| end <= region.length as u64)
                })
            })
            .ok_or(Error::Address)?;
        let offset = address.checked_sub(region.dma).ok_or(Error::Address)? as usize;
        Ok((region.cpu + offset) as *mut u8)
    }
    fn bytes(&self, address: u64, length: usize) -> Result<Vec<u8>, Error> {
        let pointer = self.pointer(address, length)?;
        // SAFETY: exact bounded region resolves through recorded CPU provenance;
        // Core retains this mapping throughout the synchronous device reaction.
        Ok(unsafe { core::slice::from_raw_parts(pointer, length).to_vec() })
    }
    pub(in crate::rtw89) fn inject(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.inject_rate(bytes, 0)
    }
    pub(in crate::rtw89) fn inject_c2h(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let event = rx_packet::C2h::parse(bytes.to_vec()).map_err(|_| Error::Packet)?;
        self.incoming.push_back(rx_packet::Event::Firmware(event));
        Ok(())
    }
    /// Inject with an RXWD DWORD1 rate (e.g. `0x80` = HT MCS0).
    pub(in crate::rtw89) fn inject_rate(&mut self, bytes: &[u8], rate: u16) -> Result<(), Error> {
        self.inject_phy(bytes, rate, 0)
    }
    /// RXWD DWORD1 RX_DATARATE[24:16] plus RX_GI_LTF[27:25].
    pub(in crate::rtw89) fn inject_phy(
        &mut self,
        bytes: &[u8],
        rate: u16,
        gi_ltf: u8,
    ) -> Result<(), Error> {
        let mut wire = vec![0; 20];
        let size = (20 + bytes.len() + 4) as u32;
        wire[..4].copy_from_slice(&(size | 1 << 15 | 1 << 14).to_le_bytes());
        wire[4..8].copy_from_slice(&((bytes.len() + 4) as u32).to_le_bytes());
        // RXWD DWORD1 (after the 4-byte RXBD info) carries RX_DATARATE[24:16].
        wire[8..12]
            .copy_from_slice(&(u32::from(rate) << 16 | u32::from(gi_ltf) << 25).to_le_bytes());
        wire.extend_from_slice(bytes);
        wire.extend_from_slice(&[0; 4]);
        let event = rx_packet::Assembler::default()
            .segment(&wire, false)
            .map_err(|_| Error::Packet)?
            .ok_or(Error::Packet)?;
        self.incoming.push_back(event);
        Ok(())
    }
    pub(in crate::rtw89) fn report(
        &mut self,
        submission: Submission,
        status: u8,
    ) -> Result<(), Error> {
        // Independently encode actual firmware RPQ bytes, then use the real
        // RXBD/RXD parser. No direct queue call or invented completion shortcut.
        let mut bytes = vec![0; 24];
        bytes[..4].copy_from_slice(&(24u32 | 1 << 15 | 1 << 14).to_le_bytes());
        bytes[4..8].copy_from_slice(&(4u32 | 7 << 24).to_le_bytes());
        let report = u32::from(submission.sequence) << 16
            | u32::from(status) << 13
            | u32::from(submission.qsel) << 8
            | u32::from(submission.mac_id);
        bytes[20..24].copy_from_slice(&report.to_le_bytes());
        let event = rx_packet::Assembler::default()
            .segment(&bytes, true)
            .map_err(|_| Error::Packet)?
            .ok_or(Error::Packet)?;
        self.incoming.push_back(event);
        Ok(())
    }
    pub(in crate::rtw89) fn consumed(&mut self, submission: Submission) {
        let queue = [
            format::Queue::Data,
            format::Queue::Management,
            format::Queue::Background,
            format::Queue::Video,
            format::Queue::Voice,
        ]
        .into_iter()
        .find(|queue| queue.channel() == submission.channel)
        .unwrap_or(format::Queue::Management);
        let index = queue.regs().idx as u32;
        self.put(
            index,
            u32::from(submission.next) << 16 | self.word(index) & 0xffff,
        );
    }
    pub(in crate::rtw89) fn complete(&mut self) -> Result<(), Error> {
        let submission = self.last.ok_or(Error::State)?;
        self.consumed(submission);
        self.controls.held.store(false, Ordering::Release);
        self.report(submission, 0)
    }
    fn doorbell(&mut self, kind: format::Queue, next: u16, previous: u16) -> Result<(), Error> {
        let regs = kind.regs();
        let base = u64::from(self.word(regs.desa_l as u32))
            | u64::from(self.word(regs.desa_h as u32)) << 32;
        if self.word(0x1010) & (1 << (8 + kind.channel()) | 1 << 19) != 0
            || self.word(0xc000) & (1 << 29) == 0
            || next != (previous + 1) % format::DEPTH
            || self.word(regs.num as u32) & 0x0fff != u32::from(format::DEPTH)
        {
            return Err(Error::State);
        }
        let descriptor = self.bytes(base + u64::from(previous) * 8, 8)?;
        let length = u16::from_le_bytes(descriptor[..2].try_into().unwrap()) as usize;
        let option = u16::from_le_bytes(descriptor[2..4].try_into().unwrap());
        let header_dma = u64::from(u32::from_le_bytes(descriptor[4..8].try_into().unwrap()))
            | u64::from((option & 0x3fc0) >> 6) << 32;
        if length != 64 || option & !0x3fc0 != 1 << 14 || header_dma > 0xf_ffff_ffff {
            return Err(Error::Packet);
        }
        let header = self.bytes(header_dma, length)?;
        let word =
            |offset: usize| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
        let packet_len = (word(8) & 0x3fff) as usize;
        let body_dma = u64::from(word(60))
            | u64::from((u16::from_le_bytes(header[58..60].try_into().unwrap()) & 0x3fc0) >> 6)
                << 32;
        if packet_len < 24 {
            return Err(Error::Packet);
        }
        let body = self.bytes(body_dma, packet_len)?;
        if let Some(part) = &self.fragment {
            if part.model_issued_current().is_err() || part.bytes() != body {
                return Err(Error::Access);
            }
        }
        let a_ctrl = body[1] & 0x80 != 0;
        let previous_a_ctrl = self
            .transmitted
            .last()
            .is_some_and(|frame| frame[1] & 0x80 != 0);
        // Decode independently from the descriptor: the raw QoS data header
        // contributes its two actual control bytes to ieee80211_hdrlen/2.
        let header_words = if body[0] & 0xfc == 0x88 {
            // Independent decode of the QoS TID -> AC -> ACH mapping.
            let qc = body.get(24).copied().ok_or(Error::Packet)?;
            let tid = qc & 15;
            let expected = match tid {
                0 | 3 => format::Queue::Data,
                1 | 2 => format::Queue::Background,
                4 | 5 => format::Queue::Video,
                6 | 7 => format::Queue::Voice,
                _ => return Err(Error::Packet),
            };
            if kind != expected
                || body.get(25) != Some(&0)
                || qc & if self.amsdu.is_some() { 0x68 } else { 0xe8 } != 0
                || qc & 0x80 != 0 && (a_ctrl || body[16..22] != body[4..10])
                || (qc & 0x10 != 0) != a_ctrl
                || a_ctrl && body.get(26..30) != Some(&[0x1b, 0, 0, 0])
                || (word(8) >> 23 & 1 == 1) != matches!(tid, 2 | 3 | 5 | 7)
            {
                return Err(Error::Packet);
            }
            if a_ctrl {
                15
            } else {
                13
            }
        } else if body[0] == 0xc8 {
            // QoS Null: the same 26-byte header, on the management ring.
            13
        } else {
            12
        };
        let expected0 = 1 << 22
            | u32::from(kind.channel()) << 16
            | header_words << 11
            | 1 << 7
            | if kind == format::Queue::Management && self.fragment.is_none() {
                5
            } else {
                0
            };
        let sequence = u16::from_le_bytes(header[48..50].try_into().unwrap());
        if word(0) != expected0
            || word(4) != 0
            || word(8) >> 24 != u32::from(self.expected_mac_id)
            || body[0] != 0x88 && word(8) >> 23 & 1 != 0
            || word(8) >> 17 & 0x3f != u32::from(kind.qsel())
            || header[16..24] != [0; 8]
            // Either a fixed source rate (USE_RATE|DISDATAFB, INFO1 zero) or
            // firmware RA data (INFO0 zero, INFO1 lowest retry rate only).
            || !(word(24) & !(0x1ff << 16) == 1 << 30 | 1 << 10
                && (word(24) >> 16) & 0x1ff <= 11
                && word(28) == 0
                || kind != format::Queue::Management
                    && word(24) & !(1 << 15) == 0
                    && word(28) & !(0x1ff << 16 | 0xff | 1 << 14) == 0
                    && (word(28) >> 16) & 0x1ff <= 11)
            // Management goes at the band floor (core.c
            // `rtw89_core_get_mgmt_rate`): CCK1 on 2.4GHz, OFDM6 on 5GHz.
            || kind == format::Queue::Management
                && !matches!((word(24) >> 16) & 0x1ff, 0 | 4)
            // A-MPDU fields only together on firmware-RA QoS DATA.
            || word(12) & !(0xfff | 1 << 12 | 1 << 13) != 0
            || (word(12) & (1 << 13) != 0) != (a_ctrl != previous_a_ctrl)
            || (word(28) & (1 << 14) != 0) != a_ctrl
            || !(word(12) & 1 << 12 == 0 && word(28) & 0xff == 0 && word(32) == 0
                || word(12) & 1 << 12 != 0
                    && body[0] == 0x88
                    && word(24) & 1 << 30 == 0
                    && word(32) & !(7 << 18) == 0)
            || word(36) & !(1 << 10) != 0
            // BMC (no ACK) only for a broadcast probe request.
            || word(40) != 1 << 31 | if body[0] == 0x40 && body[4] & 1 != 0 { 0 } else { 1 << 27 }
            || word(44) != 0
            || sequence & 0x8000 == 0
            || sequence & 0x7fff >= 512
            || header[50..56] != [0; 6]
            || u16::from_le_bytes(header[56..58].try_into().unwrap()) as usize != packet_len
            || u16::from_le_bytes(header[58..60].try_into().unwrap()) & !0x3fc0 != 0x8001
            || body_dma
                .checked_add(packet_len as u64 - 1)
                .is_none_or(|end| end > 0xf_ffff_ffff)
        {
            return Err(Error::Packet);
        }
        let submission = Submission {
            legacy_rate: ((word(24) >> 16) & 0x1ff) as u16,
            fixed_rate: word(24) & 1 << 30 != 0,
            retry_lowest: ((word(28) >> 16) & 0x1ff) as u16,
            er: word(24) & 1 << 15 != 0,
            agg: (word(12) & 1 << 12 != 0)
                .then_some(((word(28) & 0xff) as u8, (word(32) >> 18) as u8)),

            sequence: sequence & 0x7fff,
            channel: kind.channel(),
            qsel: kind.qsel(),
            mac_id: (word(8) >> 24) as u8,
            host_sequence: (word(12) & 0xfff) as u16,
            hardware_sequence: word(0) & 7 != 0,
            body: body_dma,
            length: packet_len,
            next,
        };
        self.publications += 1;
        self.transmitted.push(body.clone());
        self.last = Some(submission);
        self.history.push(submission);
        let silent = self.controls.silent.load(Ordering::Acquire);
        let (responses, hold) = match self.reaction.clone() {
            Some(reaction) if !silent => reaction(&body)?,
            _ => (Vec::new(), false),
        };
        for bytes in responses {
            self.inject(&bytes)?;
        }
        self.controls.held.store(hold, Ordering::Release);
        if !hold {
            if self.consume {
                self.consumed(submission);
            }
            if self.release {
                // `RTW89_TX_RETRY_LIMIT` is 1.
                let status = silent || self.controls.nack.swap(false, Ordering::AcqRel);
                self.report(submission, u8::from(status))?;
            }
        }
        Ok(())
    }
}
impl power::Io for Model {
    fn read8(&mut self, address: u32) -> Result<u8, power::Error> {
        self.guard()?;
        Ok(self.registers[address as usize])
    }
    fn read16(&mut self, address: u32) -> Result<u16, power::Error> {
        self.guard()?;
        Ok(u16::from_le_bytes(
            self.registers[address as usize..address as usize + 2]
                .try_into()
                .unwrap(),
        ))
    }
    fn read32(&mut self, address: u32) -> Result<u32, power::Error> {
        self.guard()?;
        Ok(self.word(address))
    }
    fn write8(&mut self, address: u32, value: u8) -> Result<(), power::Error> {
        self.guard()?;
        self.registers[address as usize] = value;
        Ok(())
    }
    fn write16(&mut self, address: u32, value: u16) -> Result<(), power::Error> {
        self.guard()?;
        let previous = u16::from_le_bytes(
            self.registers[address as usize..address as usize + 2]
                .try_into()
                .unwrap(),
        );
        if !self.ignore {
            self.registers[address as usize..address as usize + 2]
                .copy_from_slice(&value.to_le_bytes());
        }
        for kind in [
            format::Queue::Data,
            format::Queue::Management,
            format::Queue::Background,
            format::Queue::Video,
            format::Queue::Voice,
        ] {
            if kind.regs().idx == u64::from(address) && !self.ignore {
                self.doorbell(kind, value, previous)
                    .map_err(|_| power::Error::Access)?;
            }
        }
        Ok(())
    }
    fn write32(&mut self, address: u32, value: u32) -> Result<(), power::Error> {
        self.guard()?;
        self.put(address, value);
        Ok(())
    }
    fn now_us(&self) -> u64 {
        self.now
    }
    async fn delay_us(&mut self, us: u64) {
        self.now = self.now.saturating_add(us);
    }
    async fn read_ecv(&mut self) -> Result<Option<u8>, power::Error> {
        Ok(None)
    }
}
// SAFETY: one synchronous inert device model; exact current epoch invocation
// surrounds CPU/MMIO/DMA, and native addresses resolve only through owned maps.
// The model is the sole producer and never grants any production RF receipt.
unsafe impl Port for Model {
    fn current<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let authority = self.authority;
        crate::rtw88::pci_park::invoke(&authority, || {
            if self.inside {
                return Err(Error::State);
            }
            self.inside = true;
            let result = operation(self);
            self.inside = false;
            result
        })
        .map_err(|_| Error::Access)?
    }
    fn chip(&self) -> ChipId {
        self.chip
    }
    fn ordinary_allowed(&mut self) -> Result<(), Error> {
        self.guard()?;
        if self.allowed {
            Ok(())
        } else {
            Err(Error::Access)
        }
    }
    fn amsdu_allowed(&mut self) -> Result<Option<usize>, Error> {
        self.guard()?;
        Ok(self.amsdu)
    }
    fn peer_allowed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.guard()?;
        if let Some(peer) = self.peer.as_ref() {
            return if if format::amsdu(bytes) && self.amsdu.is_some() {
                peer.admits_amsdu(bytes)
            } else {
                peer.admits(bytes)
            } {
                Ok(())
            } else {
                Err(Error::Access)
            };
        }
        if self.peer_live
            && bytes.len() >= 24
            && bytes[10..16] == OWN
            && bytes[4..10] == [2, 0, 0, 0, 0, 1]
        {
            Ok(())
        } else {
            Err(Error::Access)
        }
    }
    fn fragment_ready(
        &mut self,
        part: &crate::rtw89::command_native::FragmentPart,
    ) -> Result<(), Error> {
        self.guard()?;
        part.current().map_err(|_| Error::Access)
    }
    fn fragment_publish<T>(
        &mut self,
        part: &crate::rtw89::command_native::FragmentPart,
        operation: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if self.fragment.is_some() {
            return Err(Error::State);
        }
        self.fragment = Some(part.clone());
        let result = part
            .model_with_current(|| Ok(operation(self)))
            .map_err(|_| Error::Access);
        self.fragment = None;
        result?
    }
    fn allocate(&mut self, length: usize) -> Result<DmaBuffer, Error> {
        self.guard()?;
        let memory = narf_io::alloc_coherent_masked(
            length,
            narf_lib::id::DomainId::DRIVER_0,
            format::DMA_MASK,
        )
        .map_err(|_| Error::Memory)?;
        self.regions.push(Region {
            dma: memory.dma_addr().raw(),
            cpu: memory.cpu_mut_ptr::<u8>() as usize,
            length: memory.len(),
        });
        self.allocations += 1;
        if self.revoke_amsdu_on_allocate {
            self.amsdu = None;
        }
        if self.allocations == 4 {
            match self.deny_after_allocation {
                Some(true) => self.allowed = false,
                Some(false) => self.peer_live = false,
                None => {}
            }
        }
        Ok(memory)
    }
    fn receive(&mut self) -> Result<RxStep, Error> {
        self.guard()?;
        let event = self.incoming.pop_front();
        Ok(RxStep {
            consumed: event.is_some(),
            event,
        })
    }
    fn start(&mut self, open: u32) -> Result<(), Error> {
        self.ordinary_allowed()?;
        if open & STOP != STOP || open & !format::AP_STOP_ALL != 0 {
            return Err(Error::State);
        }
        self.put(0x1010, self.word(0x1010) & !open);
        self.put(0xc000, self.word(0xc000) | 1 << 29);
        Ok(())
    }
    fn stop(&mut self) -> Result<(), Error> {
        self.guard()?;
        self.put(0x1010, self.word(0x1010) | format::STOP_ALL);
        self.put(0xc000, self.word(0xc000) & !(1 << 29));
        Ok(())
    }
}
pub(in crate::rtw89) fn fixture() -> Result<(Core, Model), &'static str> {
    let mut model = Model::new();
    let mut core = Core::prepare(&mut model, OWN, 0).map_err(|_| "B native packet preparation")?;
    core.start(&mut model)
        .map_err(|_| "B native packet start")?;
    Ok((core, model))
}

fn smoke_rtw89_b_packet_joint_rp_rpq_actual_dma_receipt() -> TestResult {
    for report_first in [false, true] {
        let (mut core, mut model) = match fixture() {
            Ok(value) => value,
            Err(error) => return TestResult::Fail(error),
        };
        let bytes = frame();
        let id = core.submit(&mut model, &bytes, true).unwrap();
        let submission = model.last.unwrap();
        if model.transmitted != [bytes.clone()]
            || core.ready()
            || core.poll(&mut model).unwrap().receipt.is_some()
        {
            return TestResult::Fail(
                "packet publication did not follow actual BD/header/payload DMA",
            );
        }
        if report_first {
            model.report(submission, 0).unwrap();
        } else {
            model.consumed(submission);
        }
        if core.poll(&mut model).unwrap().receipt.is_some() || core.ready() {
            return TestResult::Fail("one native ownership fact completed a packet");
        }
        // A source-snapshot receipt would miss this actual retained DMA change.
        let pointer = model.pointer(submission.body, submission.length).unwrap();
        // SAFETY: the exact pending body is retained, no concurrent producer.
        unsafe {
            pointer.add(50).write_volatile(0xef);
        }
        if report_first {
            model.consumed(submission);
        } else {
            model.report(submission, 0).unwrap();
        }
        let Some(receipt) = core.poll(&mut model).unwrap().receipt else {
            return TestResult::Fail("joint native completion missing");
        };
        let mut expected = bytes;
        expected[50] = 0xef;
        if receipt.id != id
            || receipt.bytes != expected
            || !receipt.radio_acknowledged
            || !core.ready()
        {
            return TestResult::Fail("terminal receipt did not acquire exact held DMA bytes");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_packet_joint_rp_rpq_actual_dma_receipt
);

fn smoke_rtw89_b_packet_wrong_duplicate_and_stale_release_fail_closed() -> TestResult {
    for fault in [0, 1, 2, 3, 5] {
        let (mut core, mut model) = fixture().unwrap();
        core.submit(&mut model, &frame(), true).unwrap();
        let original = model.last.unwrap();
        let mut bad = original;
        match fault {
            0 => bad.mac_id = 1,
            1 => bad.qsel = 0x12,
            2 => bad.sequence += 1,
            3 => {
                model.report(original, 0).unwrap();
                if core.poll(&mut model).is_err() {
                    return TestResult::Fail("first release before RP");
                }
            }
            5 => {}
            _ => unreachable!(),
        }
        model.report(bad, 0).unwrap();
        if fault == 5 {
            model.consumed(original);
            if core.poll(&mut model).unwrap().receipt.is_none() {
                return TestResult::Fail("prior terminal fixture");
            }
            core.submit(&mut model, &frame(), true).unwrap();
            model.report(original, 0).unwrap();
        }
        if core.poll(&mut model).is_ok()
            || core.ready()
            || core.submit(&mut model, &frame(), false) != Err(Error::State)
        {
            return TestResult::Fail(
                "wrong/duplicate/stale RPQ did not terminally close packet owner",
            );
        }
    }
    // `rtw89_pci_tx_status`: the retry limit ends the frame, not the queue.
    let (mut core, mut model) = fixture().unwrap();
    core.submit(&mut model, &frame(), true).unwrap();
    let submission = model.last.unwrap();
    model.consumed(submission);
    model.report(submission, 1).unwrap();
    let Ok(step) = core.poll(&mut model) else {
        return TestResult::Fail("a frame without an ACK closed the packet owner");
    };
    if step
        .receipt
        .is_none_or(|receipt| receipt.radio_acknowledged)
        || !core.ready()
        || core.submit(&mut model, &frame(), true).is_err()
    {
        return TestResult::Fail("a frame without an ACK left the queue unusable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_packet_wrong_duplicate_and_stale_release_fail_closed
);

fn smoke_rtw89_b_packet_current_epoch_rf_gate_and_stop_retention() -> TestResult {
    let mut model = Model::new();
    model.allowed = false;
    let mut core = Core::prepare(&mut model, OWN, 0).unwrap();
    let bases: Vec<_> = core
        .rings
        .iter()
        .map(|ring| ring.descriptors.as_ref().unwrap().dma_addr().raw())
        .collect();
    if core.start(&mut model) != Err(Error::Access)
        || model.word(0x1010) & STOP != STOP
        || model.word(0xc000) & (1 << 29) != 0
    {
        return TestResult::Fail("stopped DMA preparation granted ordinary RF authority");
    }
    if core
        .rings
        .iter()
        .map(|ring| ring.descriptors.as_ref().unwrap().dma_addr().raw())
        .collect::<Vec<_>>()
        != bases
    {
        return TestResult::Fail("failed start discarded published descriptor maps");
    }
    let (mut core, mut model) = fixture().unwrap();
    model.authority.revoke();
    let before = (
        model.accesses,
        model.allocations,
        model.publications,
        model.registers.clone(),
    );
    if core.submit(&mut model, &frame(), true) != Err(Error::Access)
        || before
            != (
                model.accesses,
                model.allocations,
                model.publications,
                model.registers.clone(),
            )
    {
        return TestResult::Fail("real revoked epoch accessed DMA/config/register publication");
    }
    let (mut core, mut model) = fixture().unwrap();
    core.submit(&mut model, &frame(), true).unwrap();
    let body = model.last.unwrap().body;
    if core.stop(&mut model).is_err()
        || core.pending.is_empty()
        || core.ready()
        || core
            .rings
            .iter()
            .any(|ring| !ring.armed || ring.descriptors.is_none())
        || model.word(0x1010) & STOP != STOP
        || model.bytes(body, 100).unwrap() != frame()
    {
        return TestResult::Fail("bounded stop released or rebuilt an unretired native packet");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_packet_current_epoch_rf_gate_and_stop_retention
);

fn smoke_rtw89_b_packet_impossible_rp_timeout_and_reused_identity_rejected() -> TestResult {
    for fault in 0..4 {
        let (mut core, mut model) = fixture().unwrap();
        core.submit(&mut model, &frame(), true).unwrap();
        let index = format::Queue::Data.regs().idx as u32;
        match fault {
            0 => model.put(index, 2 << 16 | 1),
            1 => model.put(index, 1 << 16 | 2),
            2 => model.now = 1_000_000,
            3 => {
                model.ignore = true;
                model.complete().unwrap();
                if core.poll(&mut model).is_err() {
                    return TestResult::Fail("identity exhaustion baseline");
                }
                //512 is Linux's page-pool bound. Exercise the boundary via
                // real sequential reserve/publish/joint-retire operations.
                model.ignore = false;
                model.consume = true;
                model.release = true;
                for _ in 1..512 {
                    core.submit(&mut model, &frame(), false).unwrap();
                    if core.poll(&mut model).unwrap().receipt.is_none() {
                        return TestResult::Fail("bounded page identity progress");
                    }
                }
                let before = model.publications;
                if core.submit(&mut model, &frame(), false) != Err(Error::State)
                    || model.publications != before
                {
                    return TestResult::Fail("unsupported or reused WD-page identity published");
                }
                continue;
            }
            _ => unreachable!(),
        }
        if core.poll(&mut model).is_ok() || core.ready() {
            return TestResult::Fail("impossible native RP or deadline did not close packet owner");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_packet_impossible_rp_timeout_and_reused_identity_rejected
);

fn smoke_rtw89_b_packet_rechecks_peer_rf_before_bd_and_retains_uncertain_doorbell() -> TestResult {
    for radio in [false, true] {
        let (mut core, mut model) = fixture().unwrap();
        model.deny_after_allocation = Some(radio);
        let base = core.rings[0].descriptors.as_ref().unwrap().dma_addr().raw();
        if core.submit(&mut model, &frame(), true) != Err(Error::Access)
            || model.publications != 0
            || model.bytes(base, 8).unwrap() != [0; 8]
            || !core.pending.is_empty()
            || core.ready()
            || model.word(0x1010) & STOP != STOP
        {
            return TestResult::Fail("late peer/RF closure reached actual native BD/doorbell");
        }
    }
    let (mut core, mut model) = fixture().unwrap();
    model.ignore = true;
    if core.submit(&mut model, &frame(), true) != Err(Error::Access) {
        return TestResult::Fail("unacknowledged actual doorbell accepted");
    }
    let pending = core.pending.first().unwrap();
    let queue = pending.queue;
    let Some(ring) = core.rings.iter_mut().find(|ring| ring.kind == queue) else {
        return TestResult::Fail("pending ring missing");
    };
    let base = ring.descriptors.as_ref().unwrap().dma_addr().raw();
    if ring.queue.write_pointer() != 1
        || ring.queue.reserved_mut(pending.ticket).is_ok()
        || model.bytes(base, 8).unwrap() == [0; 8]
        || model.publications != 0
        || model.word(0x1010) & STOP != STOP
        || core.poll(&mut model).is_ok()
    {
        return TestResult::Fail("uncertain descriptor publication was rolled back/reusable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_packet_rechecks_peer_rf_before_bd_and_retains_uncertain_doorbell
);

fn smoke_rtw89_b_packet_reclaim_releases_rings_and_unretired_packets() -> TestResult {
    let (mut core, mut model) = match fixture() {
        Ok(value) => value,
        Err(error) => return TestResult::Fail(error),
    };
    if core.submit(&mut model, &frame(), true).is_err() || core.stop(&mut model).is_err() {
        return TestResult::Fail("packet reclaim baseline");
    }
    let rings = core.rings.len();
    if core.reclaimed() {
        return TestResult::Fail("bounded stop alone counted as reclamation");
    }
    // SAFETY: inert RAM model; there is no device or DMA producer.
    let storage = unsafe { core.reclaim_fenced() };
    // Every descriptor ring plus the in-flight header and body.
    if storage.len() != rings + 2
        || !core.reclaimed()
        || !core.pending.is_empty()
        || core.ready()
        || core.submit(&mut model, &frame(), true) != Err(Error::State)
        || core.poll(&mut model).is_ok()
    {
        return TestResult::Fail("packet reclamation kept, duplicated or reopened DMA storage");
    }
    // SAFETY: same inert model; nothing remains to release.
    if !unsafe { core.reclaim_fenced() }.is_empty() {
        return TestResult::Fail("packet reclamation released storage twice");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_packet_reclaim_releases_rings_and_unretired_packets
);

fn qos_frame(sequence: u16) -> Vec<u8> {
    let mut bytes = frame();
    bytes[0] = 0x88;
    bytes[22..24].copy_from_slice(&(sequence << 4).to_le_bytes());
    bytes[24..26].fill(0);
    bytes
}
fn smoke_rtw89_b_packet_aggregate_window_multi_slot_rpq_retirement() -> TestResult {
    let agg = format::Agg {
        num: 63,
        density: 5,
    };
    let rate = format::FIRMWARE_RA;
    // Program not granted: no aggregation without enable_aggregation, and
    // a legacy-only owner cannot enable it.
    let (mut core, mut model) = fixture().unwrap();
    if core.enable_aggregation().is_ok()
        || core.submit_agg(&mut model, &qos_frame(1), false, rate, Some(agg)) != Err(Error::Packet)
        || model.publications != 0
    {
        return TestResult::Fail("aggregation admitted without the signed program");
    }
    let mut model = Model::new();
    let Ok(mut core) = Core::prepare_with(&mut model, OWN, 0, false, RxPhy::Ht) else {
        return TestResult::Fail("HT packet preparation");
    };
    if core.enable_aggregation().is_err() || core.start(&mut model).is_err() {
        return TestResult::Fail("aggregate packet start");
    }
    if core.enable_aggregation().is_ok() {
        return TestResult::Fail("aggregation enabled after start");
    }
    // Success: AGG_WINDOW aggregated frames in flight, each in its own slot
    // with AGG_EN/MAX_AGGNUM/AMPDU_DENSITY; the window then closes.
    let mut ids = Vec::new();
    for sequence in 0..AGG_WINDOW as u16 {
        match core.submit_agg(&mut model, &qos_frame(sequence), false, rate, Some(agg)) {
            Ok(id) => ids.push(id),
            Err(_) => return TestResult::Fail("aggregated frame refused inside the window"),
        }
    }
    let history = model.history.clone();
    if history.len() != AGG_WINDOW
        || history.iter().any(|s| s.agg != Some((63, 5)))
        || core.ready_aggregate()
        || core.ready()
        || core.submit_agg(&mut model, &qos_frame(99), false, rate, Some(agg)) != Err(Error::Busy)
    {
        return TestResult::Fail("aggregate window or TXWD A-MPDU fields differ");
    }
    // A non-aggregated frame never joins aggregated frames in flight.
    if core.submit_rate(&mut model, &frame(), false, rate) != Err(Error::Busy) {
        return TestResult::Fail("non-aggregated frame joined the aggregate");
    }
    // Multi-entry RPQ retirement out of order, after the read pointer.
    model.consumed(history[AGG_WINDOW - 1]);
    for submission in history.iter().rev() {
        if model.report(*submission, 0).is_err() {
            return TestResult::Fail("fixture report");
        }
    }
    let mut receipts = Vec::new();
    for _ in 0..AGG_WINDOW * 2 {
        match core.poll(&mut model) {
            Ok(step) => receipts.extend(step.receipt.map(|r| r.id)),
            Err(_) => return TestResult::Fail("multi-entry RPQ retirement failed"),
        }
    }
    receipts.sort_unstable();
    if receipts != ids || !core.ready() || !core.ready_aggregate() {
        return TestResult::Fail("every in-flight frame did not retire exactly once");
    }
    // Failure: a duplicate report for an already retired frame closes it.
    if core
        .submit_agg(&mut model, &qos_frame(40), false, rate, Some(agg))
        .is_err()
    {
        return TestResult::Fail("aggregate after retirement refused");
    }
    model.report(history[1], 0).unwrap();
    if core.poll(&mut model).is_ok() || core.ready() {
        return TestResult::Fail("stale multi-entry RPQ report accepted");
    }
    // Teardown: several unretired slots are all reclaimed.
    let mut model = Model::new();
    let mut core = Core::prepare_with(&mut model, OWN, 0, false, RxPhy::Ht).unwrap();
    core.enable_aggregation().unwrap();
    core.start(&mut model).unwrap();
    for sequence in 0..3 {
        core.submit_agg(&mut model, &qos_frame(sequence), false, rate, Some(agg))
            .unwrap();
    }
    let rings = core.rings.len();
    let _ = core.stop(&mut model);
    // SAFETY: inert RAM model; there is no device or DMA producer.
    let storage = unsafe { core.reclaim_fenced() };
    if storage.len() != rings + 6 || !core.reclaimed() || !core.pending.is_empty() {
        return TestResult::Fail("unretired aggregate slots not reclaimed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_packet_aggregate_window_multi_slot_rpq_retirement
);

/// 6GHz HE-only TX A-MPDU (sweep F1): an HE program without HT maps to
/// `RxPhy::He` (not `Legacy`), so `enable_aggregation` admits it and an
/// aggregated frame with Linux's 6GHz density 0 submits.
fn smoke_rtw89_c_packet_he_only_aggregates_with_zero_density() -> TestResult {
    if RxPhy::from_programs(false, true) != RxPhy::He
        || RxPhy::from_programs(false, false) != RxPhy::Legacy
        || RxPhy::from_programs(true, false) != RxPhy::Ht
    {
        return TestResult::Fail("HE-only program did not map to the He owner");
    }
    let mut model = Model::new();
    model.chip = ChipId::Rtl8852C;
    let Ok(mut core) =
        Core::prepare_with(&mut model, OWN, 0, false, RxPhy::from_programs(false, true))
    else {
        return TestResult::Fail("HE-only packet preparation");
    };
    if core.enable_aggregation().is_err() || core.start(&mut model).is_err() {
        return TestResult::Fail("HE-only aggregation start");
    }
    let agg = format::Agg {
        num: 63,
        density: 0,
    };
    // The fixture `Model` decodes only the AX v0 TXWD (64-byte header,
    // `doorbell`), so the C v1 descriptor is checked at the encoder that
    // `submit_agg` uses for RTL8852C.
    if format::transmit_c(
        &qos_frame(1),
        OWN,
        0,
        0,
        0x1000,
        false,
        format::FIRMWARE_RA,
        Some(agg),
    )
    .is_err()
    {
        return TestResult::Fail("HE-only aggregated frame with density 0 refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_c_packet_he_only_aggregates_with_zero_density
);

/// Inert source/hardware setup for the actual Native publication fixture:
/// prepare/start and retained mappings are genuine Core operations. Only PCI/
/// RFK/startup readiness is replaced by this existing exclusive RAM model.
pub(in crate::rtw89) fn native_fragment_core(
    own: [u8; 6],
) -> Result<(Core, Vec<(u32, u32)>), Error> {
    native_fragment_core_for_chip(ChipId::Rtl8852B, own)
}
/// [`native_fragment_core`] for the given chip: the Core's chip selects its
/// ring registers and actual fragment TXWD chip profile (the AX v0 body
/// shared by RTL8852A and B).
pub(in crate::rtw89) fn native_fragment_core_for_chip(
    chip: ChipId,
    own: [u8; 6],
) -> Result<(Core, Vec<(u32, u32)>), Error> {
    let mut model = Model::new();
    model.chip = chip;
    let mut core = Core::prepare(&mut model, own, 0)?;
    core.start(&mut model)?;
    let mut regs = Vec::new();
    for queue in format::Queue::ordinary(false) {
        let r = queue.regs();
        for address in [r.desa_l, r.desa_h, r.num, r.idx] {
            regs.push((address as u32, model.word(address as u32)));
        }
    }
    regs.push((0x1010, model.word(0x1010)));
    regs.push((0xc000, model.word(0xc000)));
    Ok((core, regs))
}
pub(in crate::rtw89) struct FragmentSnapshot {
    pub id: u64,
    pub queue: format::Queue,
    pub ticket: tx_transport::Ticket,
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub descriptors: Vec<u8>,
    pub next: u16,
}
impl Core {
    pub(in crate::rtw89) fn model_fragment(&self) -> Result<Option<FragmentSnapshot>, Error> {
        let Some(pending) = self.pending.first() else {
            return Ok(None);
        };
        let ring = self
            .rings
            .iter()
            .find(|r| r.kind == pending.queue)
            .ok_or(Error::State)?;
        let packet = ring
            .queue
            .model_retained(pending.ticket)
            .ok_or(Error::State)?;
        Ok(Some(FragmentSnapshot {
            id: pending.id,
            queue: pending.queue,
            ticket: pending.ticket,
            header: copy_from(&packet.header, format::HEADER)?,
            body: copy_from(&packet.body, packet.length)?,
            descriptors: copy_from(
                ring.descriptors.as_ref().ok_or(Error::State)?,
                usize::from(format::DEPTH) * 8,
            )?,
            next: ring.queue.write_pointer(),
        }))
    }
}

fn smoke_rtw8852c_packet_rings_use_v1_desa_and_refuse_b_only_programs() -> TestResult {
    let mut model = Model::new();
    model.chip = ChipId::Rtl8852C;
    let Ok(mut core) = Core::prepare_with(&mut model, OWN, 0, false, RxPhy::Ht) else {
        return TestResult::Fail("C ordinary rings refused");
    };
    // Signed C A-MPDU on HT RX; A-MSDU has no C path.
    if core.enable_aggregation().is_err() || core.enable_amsdu(1).is_ok() {
        return TestResult::Fail("C A-MPDU refused or A-MSDU admitted");
    }
    // Signed C all-AC QoS: ACH1..3 at the `_V1` DESA (0x1238/0x1240/0x1248)
    // with the shared NUM registers (0x1026/0x1028/0x102a).
    let mut model = Model::new();
    model.chip = ChipId::Rtl8852C;
    if Core::prepare_with(&mut model, OWN, 0, true, RxPhy::Legacy).is_err() {
        return TestResult::Fail("C all-AC QoS rings refused");
    }
    for (desa, num, base) in [
        (0x1238, 0x1026, 0x1118),
        (0x1240, 0x1028, 0x1120),
        (0x1248, 0x102a, 0x1128),
    ] {
        if model.word(desa) == 0 || model.half(num) != format::DEPTH || model.word(base) != 0 {
            return TestResult::Fail("C ACH1..3 bases did not follow the V1 address set");
        }
    }
    let mut model = Model::new();
    model.chip = ChipId::Rtl8852C;
    if Core::prepare(&mut model, OWN, 0).is_err()
        || Core::prepare_ap(&mut model, OWN, false, RxPhy::Legacy).is_ok()
    {
        return TestResult::Fail("C station ring preparation or AP refusal");
    }
    // rtw89_pci_ch_dma_addr_set_v1: ACH0 0x1230/0x1234, CH8 0x1270/0x1274
    // with the shared NUM registers; the baseline DESA stays untouched.
    let half = |model: &mut Model, a: u32| model.half(a);
    if model.word(0x1230) == 0
        || model.word(0x1270) == 0
        || half(&mut model, 0x1024) != format::DEPTH
        || half(&mut model, 0x1034) != format::DEPTH
        || model.word(0x1110) != 0
        || model.word(0x1150) != 0
    {
        return TestResult::Fail("C ring bases did not follow the V1 address set");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw8852c_packet_rings_use_v1_desa_and_refuse_b_only_programs
);

fn smoke_rtw89_b_packet_rx_width_follows_programmed_channel() -> TestResult {
    let mut model = Model::new();
    let Ok(mut core) = Core::prepare_with(&mut model, OWN, 0, false, RxPhy::Ht) else {
        return TestResult::Fail("HT packet preparation");
    };
    if core.rx_width != 0 || core.admits_rate(0x105) || !core.admits_rate(0x87) {
        return TestResult::Fail("20MHz owner admits wide/VHT RX");
    }
    // 5GHz 80MHz: bandwidth up to 80MHz and VHT rates.
    core.set_operating_width(2, true);
    if core.rx_width != 2 || !core.admits_rate(0x105) || !core.admits_rate(0x119) {
        return TestResult::Fail("5GHz 80MHz owner refuses VHT RX");
    }
    // 2.4GHz HT40: 40MHz, no VHT; a later 20MHz retune clears both.
    core.set_operating_width(1, false);
    if core.rx_width != 1 || core.admits_rate(0x105) {
        return TestResult::Fail("2.4GHz HT40 owner admits VHT RX");
    }
    core.set_operating_width(0, true);
    if core.rx_width != 0 || core.admits_rate(0x105) {
        return TestResult::Fail("20MHz retune kept wide RX admission");
    }
    // VHT needs the HT program.
    let mut model = Model::new();
    let Ok(mut legacy) = Core::prepare_with(&mut model, OWN, 0, false, RxPhy::Legacy) else {
        return TestResult::Fail("legacy packet preparation");
    };
    legacy.set_operating_width(2, true);
    if legacy.admits_rate(0x105) {
        return TestResult::Fail("VHT admitted without the HT program");
    }
    // RTL8852B never widens past 80MHz; RTL8852C admits 160MHz only when
    // programmed at RTW89_CHANNEL_WIDTH_160.
    core.set_operating_width(3, true);
    if core.rx_width != 2 {
        return TestResult::Fail("RTL8852B RX bound widened to 160MHz");
    }
    let mut model = Model::new();
    model.chip = ChipId::Rtl8852C;
    let Ok(mut c) = Core::prepare_with(&mut model, OWN, 0, false, RxPhy::Ht) else {
        return TestResult::Fail("C HT packet preparation");
    };
    c.set_operating_width(2, true);
    if c.rx_width != 2 {
        return TestResult::Fail("C 80MHz program admitted 160MHz RX");
    }
    c.set_operating_width(3, true);
    if c.rx_width != 3 || !c.admits_rate(0x105) {
        return TestResult::Fail("C 160MHz program refused 160MHz VHT RX");
    }
    c.set_operating_width(0, true);
    if c.rx_width != 0 || c.admits_rate(0x105) {
        return TestResult::Fail("C 20MHz retune kept 160MHz RX admission");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_packet_rx_width_follows_programmed_channel
);

fn smoke_rtw8852a_packet_rings_use_ax_desa() -> TestResult {
    let mut model = Model::new();
    model.chip = ChipId::Rtl8852A;
    if Core::prepare(&mut model, OWN, 0).is_err() {
        return TestResult::Fail("A station ring preparation");
    }
    // rtw89_pci_ch_dma_addr_set: ACH0 0x1110/0x1114, CH8 0x1150/0x1154
    // with the shared NUM registers; the V1 DESA stays untouched.
    let half = |model: &mut Model, a: u32| model.half(a);
    if model.word(0x1110) == 0
        || model.word(0x1150) == 0
        || half(&mut model, 0x1024) != format::DEPTH
        || half(&mut model, 0x1034) != format::DEPTH
        || model.word(0x1230) != 0
        || model.word(0x1270) != 0
    {
        return TestResult::Fail("A ring bases did not follow the AX address set");
    }
    TestResult::Pass
}

fn smoke_rtw89_a_packet_station_amsdu_aggregate_ap() -> TestResult {
    // RTL8852A station: ordinary rings on the AX address set (A and B share
    // `AX_DMA_ADDR_SET` and the v0 TXWD, `rtw89_core_fill_txdesc`), A-MPDU
    // plus A-MSDU to A's own 3500-byte ceiling, and the AP role.
    let mut model = Model::new();
    model.chip = ChipId::Rtl8852A;
    let Ok(mut core) = Core::prepare_with(&mut model, OWN, 0, false, RxPhy::Ht) else {
        return TestResult::Fail("A ordinary rings refused");
    };
    // A-MSDU needs the aggregate program first; the ceiling is A's 3500
    // (`rtw8852a_chip_info.max_amsdu_limit`), not B's 5000.
    if core.enable_amsdu(1).is_ok() {
        return TestResult::Fail("A A-MSDU admitted without the aggregate program");
    }
    if core.enable_aggregation().is_err()
        || core.enable_amsdu(3500).is_err()
        || core.enable_amsdu(3501).is_ok()
        || core.enable_amsdu(5000).is_ok()
    {
        return TestResult::Fail("A A-MSDU ceiling differs from rtw8852a max_amsdu_limit");
    }
    // A never widens past 80MHz (`support_bandwidths` 20/40/80).
    core.set_operating_width(3, true);
    if core.rx_width != 2 {
        return TestResult::Fail("RTL8852A RX bound widened to 160MHz");
    }
    if core.start(&mut model).is_err() {
        return TestResult::Fail("A packet start");
    }
    // One aggregated QoS frame, retired exactly once.
    let agg = format::Agg {
        num: 63,
        density: 5,
    };
    let rate = format::FIRMWARE_RA;
    let Ok(id) = core.submit_agg(&mut model, &qos_frame(1), false, rate, Some(agg)) else {
        return TestResult::Fail("A aggregated frame refused inside the window");
    };
    let history = model.history.clone();
    if history.len() != 1 || history[0].agg != Some((63, 5)) {
        return TestResult::Fail("A aggregate TXWD A-MPDU fields differ");
    }
    model.consumed(history[0]);
    model.report(history[0], 0).unwrap();
    let mut receipt = None;
    for _ in 0..4 {
        match core.poll(&mut model) {
            Ok(step) => receipt = receipt.or(step.receipt.map(|r| r.id)),
            Err(_) => return TestResult::Fail("A aggregate retirement failed"),
        }
    }
    if receipt != Some(id) || !core.ready() {
        return TestResult::Fail("A aggregated frame did not retire exactly once");
    }
    // One A-MSDU frame (QoS data with the A-MSDU subframe header bit) under
    // the companion grant, retired exactly once.
    let mut amsdu = qos_frame(2);
    amsdu[16..22].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    amsdu[24] = 0x80;
    model.amsdu = Some(3500);
    let Ok(id) = core.submit(&mut model, &amsdu, false) else {
        return TestResult::Fail("A A-MSDU frame refused");
    };
    let history = model.history.clone();
    if history.len() != 2 || model.transmitted.last() != Some(&amsdu) {
        return TestResult::Fail("A A-MSDU publication differs");
    }
    model.consumed(history[1]);
    model.report(history[1], 0).unwrap();
    let mut receipt = None;
    for _ in 0..4 {
        match core.poll(&mut model) {
            Ok(step) => receipt = receipt.or(step.receipt.map(|r| r.id)),
            Err(_) => return TestResult::Fail("A A-MSDU retirement failed"),
        }
    }
    if receipt != Some(id) || !core.ready() {
        return TestResult::Fail("A A-MSDU frame did not retire exactly once");
    }
    // The AP role: ordinary rings plus CH9 on the AX address set (the C V1
    // DESA stays untouched), one unicast data frame, retired once.
    let mut model = Model::new();
    model.chip = ChipId::Rtl8852A;
    // The fixture's idle DMA_STOP1 covers ACH0..3/CH8 only; the AP role's
    // HIQ ring (CH9, `B_AX_STOP_CH9`) must also start stopped.
    model.put(0x1010, model.word(0x1010) | 1 << 17);
    let Ok(mut ap) = Core::prepare_ap(&mut model, OWN, false, RxPhy::Legacy) else {
        return TestResult::Fail("A AP rings refused");
    };
    if !ap.ap()
        || model.word(0x1110) == 0
        || model.word(0x1158) == 0
        || model.word(0x1230) != 0
        || ap.start(&mut model).is_err()
    {
        return TestResult::Fail("A AP ring bases did not follow the AX address set");
    }
    let tx = format::ApTx {
        mac_id: 1,
        port: 0,
        after_dtim: false,
        report: false,
        rate: format::FIRMWARE_RA,
    };
    // frame() is a station ToDS fixture. AP data must carry FromDS;
    // retain a real unicast source in address3 as an Ethernet sender.
    let mut ap_frame = frame();
    ap_frame[1] = 2;
    ap_frame[16..22].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
    model.expected_mac_id = tx.mac_id;
    let Ok(id) = ap.submit_ap(&mut model, &ap_frame, tx) else {
        return TestResult::Fail("A AP frame refused");
    };
    if model.transmitted.last() != Some(&ap_frame) {
        return TestResult::Fail("A AP FromDS publication changed its source frame");
    }
    let history = model.history.clone();
    model.consumed(history[0]);
    model.report(history[0], 0).unwrap();
    let mut receipt = None;
    for _ in 0..4 {
        match ap.poll(&mut model) {
            Ok(step) => receipt = receipt.or(step.receipt.map(|r| r.id)),
            Err(_) => return TestResult::Fail("A AP retirement failed"),
        }
    }
    if receipt != Some(id) || !ap.ready() {
        return TestResult::Fail("A AP frame did not retire exactly once");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw8852a_packet_rings_use_ax_desa
);

kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_a_packet_station_amsdu_aggregate_ap
);
