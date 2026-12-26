// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// The device's side of Linux v6.8 drivers/net/ethernet/amazon/ena/
// (ena_admin_defs.h, ena_eth_io_defs.h, ena_regs_defs.h).
// Linux kernel credits: see LICENSES.md.

//! An ENA device in software: registers, admin and event queues, I/O queues.
//! It reads and writes DMA memory by physical address and raises no
//! interrupts, so the tests poll.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use crate::com::Bars;
use crate::hw::{
    self, feature, get16, get32, get_addr, opcode, put16, put32, reg, RxCompletion, RxStatus,
    TxDesc, TxHeaders, TxOffload, ADMIN_DEPTH, ADMIN_ENTRY, AENQ_DEPTH,
};
use crate::pci::Function;

pub const MAC: [u8; 6] = [0x02, 0x4E, 0x41, 0x52, 0x46, 0x0E];
/// Where the device has its queues' registers.
const SQ_DB: u32 = 0x1000;
const CQ_HEAD: u32 = 0x2000;
const CQ_UNMASK: u32 = 0x3000;
const CQ_NUMA: u32 = 0x4000;
/// Device memory per transmit queue.
const LLQ_STRIDE: usize = 128 << 10;

fn mem(pa: u64) -> *mut u8 {
    PhysAddr::new(pa).kernel_mut_ptr::<u8>()
}

/// Bytes the driver gave the address of.
pub fn peek(pa: u64, len: usize) -> Vec<u8> {
    let mut out = alloc::vec![0; len];
    // SAFETY: the driver's own DMA memory, which it holds until the model
    // says it is done with it; `out` is this function's.
    unsafe { core::ptr::copy_nonoverlapping(mem(pa), out.as_mut_ptr(), len) };
    out
}

pub fn poke(pa: u64, data: &[u8]) {
    // SAFETY: as in `peek`, the other way round.
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), mem(pa), data.len()) };
}

/// A frame the device sent.
#[derive(Clone, Debug)]
pub struct Sent {
    pub queue: u16,
    pub bytes: Vec<u8>,
    pub offload: TxOffload,
    /// The headers as last described to the queue.
    pub headers: Option<TxHeaders>,
}

#[derive(Clone, Debug)]
pub struct Cq {
    pub base: u64,
    pub depth: u16,
    pub vector: u32,
    pub tail: u16,
}

#[derive(Clone, Debug)]
pub struct Sq {
    pub tx: bool,
    pub cq: u16,
    pub depth: u16,
    base: u64,
    /// In device memory.
    device: bool,
    head: u16,
    pub tail: u16,
    headers: Option<TxHeaders>,
    /// Frames taken and not reported yet, by request id.
    pub held: Vec<u16>,
}

#[derive(Debug)]
pub struct State {
    pub regs: BTreeMap<u32, u32>,
    pub readless: bool,
    pub features: u32,
    pub capabilities: u32,
    pub mac: [u8; 6],
    pub max_mtu: u32,
    pub dma_bits: u32,
    pub offloads: (u32, u32),
    /// Queue pairs and entries per ring.
    pub queues: u32,
    pub depth: u32,
    pub llq: Option<[u8; 32]>,
    pub hints: [u16; 8],
    pub link: (u32, u32),
    pub delay_unit: u16,
    pub hash_fields: u16,

    in_reset: bool,
    /// Why the device was reset, each time.
    pub resets: Vec<u32>,
    /// Refuses to be reset.
    pub stuck: bool,
    /// Answers no admin command.
    pub silent: bool,
    /// The opcode, and feature, to refuse with a status.
    pub refuse: Option<(u8, u8, u8)>,
    pub commands: u32,
    aq_head: u16,
    acq_tail: u16,
    aenq_tail: u16,

    pub mtu: u32,
    pub host_info: u64,
    pub events: u32,
    pub hash: (u32, [u8; hw::RSS_KEY]),
    pub fields: [u32; hw::flow::COUNT],
    pub table: [u32; hw::RSS_TABLE],
    pub eni: [u64; 5],
    pub llq_entry: usize,

    pub cqs: BTreeMap<u16, Cq>,
    pub sqs: BTreeMap<u16, Sq>,
    next_queue: u16,
    memory: Vec<u8>,
    /// Transmitted frames are kept instead of finished.
    pub hold: bool,
    pub sent: Vec<Sent>,
    /// What was last written to each queue's unmask register.
    pub unmasked: BTreeMap<u16, u32>,
    pub master: bool,
    pub interrupts: bool,
}

/// The device, and the function it sits behind.
#[derive(Debug)]
pub struct Model(pub IrqSafeSpinLock<State>);

const ALL_FEATURES: u32 = 1 << feature::MAX_QUEUES_NUM
    | 1 << feature::HW_HINTS
    | 1 << feature::LLQ
    | 1 << feature::MAX_QUEUES_EXT
    | 1 << feature::RSS_HASH_FUNCTION
    | 1 << feature::STATELESS_OFFLOAD
    | 1 << feature::RSS_INDIRECTION
    | 1 << feature::MTU
    | 1 << feature::RSS_HASH_INPUT
    | 1 << feature::INTERRUPT_MODERATION
    | 1 << feature::AENQ_CONFIG
    | 1 << feature::LINK_CONFIG
    | 1 << feature::HOST_ATTR;

/// The transmit queue memory of a current device: 128 or 256 byte entries,
/// two descriptors before the header.
pub fn llq(accel: u16, burst: u16) -> [u8; 32] {
    let mut d = [0; 32];
    put32(&mut d, 0, 8);
    put32(&mut d, 4, 1024);
    put16(&mut d, 8, 1);
    put16(&mut d, 12, 1 | 4);
    put16(&mut d, 16, 2);
    put16(&mut d, 20, 2);
    put16(&mut d, 28, accel);
    put16(&mut d, 30, burst);
    d
}

impl State {
    fn new() -> Self {
        Self {
            regs: BTreeMap::new(),
            readless: true,
            features: ALL_FEATURES,
            capabilities: 1,
            mac: MAC,
            max_mtu: 9216,
            dma_bits: 48,
            offloads: (0x7F, 0xF),
            queues: 8,
            depth: 1024,
            llq: None,
            hints: [0; 8],
            link: (25_000, 1 | 2),
            delay_unit: 2,
            hash_fields: 0x3F,
            in_reset: false,
            resets: Vec::new(),
            stuck: false,
            silent: false,
            refuse: None,
            commands: 0,
            aq_head: 0,
            acq_tail: 0,
            aenq_tail: 0,
            mtu: 0,
            host_info: 0,
            events: 0,
            hash: (2, [0; hw::RSS_KEY]),
            fields: [0; hw::flow::COUNT],
            table: [0; hw::RSS_TABLE],
            eni: [11, 22, 33, 44, 55],
            llq_entry: 0,
            cqs: BTreeMap::new(),
            sqs: BTreeMap::new(),
            next_queue: 1,
            memory: Vec::new(),
            hold: false,
            sent: Vec::new(),
            unmasked: BTreeMap::new(),
            master: true,
            interrupts: false,
        }
    }

    fn reg(&self, off: u32) -> u32 {
        self.regs.get(&off).copied().unwrap_or(0)
    }
    fn addr(&self, lo: u32) -> u64 {
        u64::from(self.reg(lo)) | u64::from(self.reg(lo + 4)) << 32
    }

    fn read(&self, off: u32) -> u32 {
        match off {
            reg::VERSION => 2 << 8,
            reg::CONTROLLER_VERSION => 1,
            // Steps of a reset take 100 ms at most, no opinion on commands.
            reg::CAPS => 1 << 1 | self.dma_bits << 8,
            reg::DEV_STS if self.in_reset => hw::STS_RESET_IN_PROGRESS,
            reg::DEV_STS => hw::STS_READY,
            _ => self.reg(off),
        }
    }

    fn write(&mut self, off: u32, v: u32) {
        self.regs.insert(off, v);
        match off {
            reg::MMIO_REG_READ => {
                let at = self.addr(reg::MMIO_RESP_LO);
                if at != 0 {
                    let mut answer = [0; 8];
                    put32(&mut answer, 0, v);
                    put32(&mut answer, 4, self.read(v >> 16));
                    // The device writes the value first.
                    poke(at + 4, &answer[4..]);
                    poke(at, &answer[..4]);
                }
            }
            reg::DEV_CTL if self.stuck => {}
            reg::DEV_CTL if v & hw::CTL_RESET != 0 => {
                self.in_reset = true;
                self.resets.push(v >> hw::CTL_REASON_SHIFT);
                self.regs.clear();
                self.cqs.clear();
                self.sqs.clear();
                self.unmasked.clear();
                (self.aq_head, self.acq_tail, self.aenq_tail) = (0, 0, 0);
                (self.events, self.mtu, self.host_info) = (0, 0, 0);
            }
            reg::DEV_CTL => self.in_reset = false,
            reg::AQ_DB => self.admin(v as u16),
            _ if (SQ_DB..CQ_HEAD).contains(&off) => self.doorbell((off - SQ_DB) as u16 / 4, v),
            _ if (CQ_UNMASK..CQ_NUMA).contains(&off) => {
                self.unmasked.insert((off - CQ_UNMASK) as u16 / 4, v);
            }
            _ => {}
        }
    }

    // ── admin queue ───────────────────────────────────────────────────

    fn admin(&mut self, tail: u16) {
        while self.aq_head != tail && !self.silent {
            let at = usize::from(self.aq_head) % ADMIN_DEPTH;
            let cmd = peek(
                self.addr(reg::AQ_BASE_LO) + (at * ADMIN_ENTRY) as u64,
                ADMIN_ENTRY,
            );
            let turn = self.aq_head / ADMIN_DEPTH as u16;
            assert_eq!(cmd[3] & 1, 1 - turn as u8 % 2, "model: admin phase");
            self.aq_head = self.aq_head.wrapping_add(1);
            self.commands += 1;
            let mut out = [0; ADMIN_ENTRY];
            let status = match self.refuse {
                Some((op, id, status))
                    if op == cmd[2] && (id == 0 || id == cmd[hw::FEATURE_ID]) =>
                {
                    status
                }
                _ => self.command(&cmd, &mut out),
            };
            let at = usize::from(self.acq_tail) % ADMIN_DEPTH;
            let turn = self.acq_tail / ADMIN_DEPTH as u16;
            out[0..2].copy_from_slice(&cmd[0..2]);
            out[2] = status;
            out[3] = 1 - turn as u8 % 2;
            let entry = self.addr(reg::ACQ_BASE_LO) + (at * ADMIN_ENTRY) as u64;
            poke(entry + 4, &out[4..]);
            poke(entry, &out[..4]);
            self.acq_tail = self.acq_tail.wrapping_add(1);
        }
    }

    fn command(&mut self, cmd: &[u8], out: &mut [u8]) -> u8 {
        match cmd[2] {
            opcode::CREATE_CQ => {
                let idx = self.next_queue;
                self.next_queue = self.next_queue % 900 + 1;
                self.cqs.insert(
                    idx,
                    Cq {
                        base: get_addr(cmd, 12),
                        depth: get16(cmd, 6),
                        vector: get32(cmd, 8),
                        tail: 0,
                    },
                );
                put16(out, 8, idx);
                put32(out, 12, CQ_NUMA + u32::from(idx) * 4);
                put32(out, 16, CQ_HEAD + u32::from(idx) * 4);
                put32(out, 20, CQ_UNMASK + u32::from(idx) * 4);
            }
            opcode::CREATE_SQ => {
                let cq = get16(cmd, 8);
                if !self.cqs.contains_key(&cq) {
                    return hw::STATUS_ILLEGAL;
                }
                let idx = self.next_queue;
                self.next_queue = self.next_queue % 900 + 1;
                let device = cmd[6] & 0xF == 3;
                let slot = self.sqs.values().filter(|q| q.device).count();
                let base = if device {
                    (slot * LLQ_STRIDE) as u64
                } else {
                    get_addr(cmd, 12)
                };
                self.sqs.insert(
                    idx,
                    Sq {
                        tx: cmd[4] >> 5 == 1,
                        cq,
                        depth: get16(cmd, 10),
                        base,
                        device,
                        head: 0,
                        tail: 0,
                        headers: None,
                        held: Vec::new(),
                    },
                );
                put16(out, 8, idx);
                put32(out, 12, SQ_DB + u32::from(idx) * 4);
                put32(out, 16, base as u32);
            }
            opcode::DESTROY_SQ => {
                if self.sqs.remove(&get16(cmd, 4)).is_none() {
                    return hw::STATUS_ILLEGAL;
                }
            }
            opcode::DESTROY_CQ => {
                let idx = get16(cmd, 4);
                if self.sqs.values().any(|q| q.cq == idx) || self.cqs.remove(&idx).is_none() {
                    return hw::STATUS_ILLEGAL;
                }
            }
            opcode::GET_STATS => {
                for (i, v) in self.eni.into_iter().enumerate() {
                    put32(out, 8 + i * 8, v as u32);
                    put32(out, 12 + i * 8, (v >> 32) as u32);
                }
            }
            opcode::GET_FEATURE => return self.get_feature(cmd, &mut out[hw::RESPONSE_DATA..]),
            opcode::SET_FEATURE => return self.set_feature(cmd),
            _ => return hw::STATUS_BAD_OPCODE,
        }
        hw::STATUS_SUCCESS
    }

    fn get_feature(&mut self, cmd: &[u8], d: &mut [u8]) -> u8 {
        let buf = get_addr(cmd, hw::CTRL_BUF + 4);
        match cmd[hw::FEATURE_ID] {
            feature::DEVICE_ATTRIBUTES => {
                put32(d, 4, 0x0203);
                put32(d, 8, self.features);
                put32(d, 12, self.capabilities);
                d[24..30].copy_from_slice(&self.mac);
                put32(d, 32, self.max_mtu);
            }
            feature::MAX_QUEUES_EXT => {
                d[0] = 1;
                let (q, n) = (self.queues, self.depth);
                for (i, v) in [q, q, q, q, n, n, n, n, 96].into_iter().enumerate() {
                    put32(d, 4 + i * 4, v);
                }
                put16(d, 40, 17);
                put16(d, 42, 4);
            }
            feature::MAX_QUEUES_NUM => {
                let (q, n) = (self.queues, self.depth);
                for (i, v) in [q, n, q, n, 0, 0, 96].into_iter().enumerate() {
                    put32(d, i * 4, v);
                }
                put16(d, 28, 17);
                put16(d, 30, 4);
            }
            feature::STATELESS_OFFLOAD => {
                put32(d, 0, self.offloads.0);
                put32(d, 4, self.offloads.1);
            }
            feature::AENQ_CONFIG => put32(d, 0, hw::event::ALL),
            feature::HW_HINTS => {
                for (i, v) in self.hints.into_iter().enumerate() {
                    put16(d, i * 2, v);
                }
            }
            feature::LLQ => match &self.llq {
                Some(l) => d[..32].copy_from_slice(l),
                None => return hw::STATUS_UNSUPPORTED,
            },
            feature::LINK_CONFIG => {
                put32(d, 0, self.link.0);
                put32(d, 8, self.link.1);
            }
            feature::INTERRUPT_MODERATION => put16(d, 0, self.delay_unit),
            feature::RSS_INDIRECTION => {
                put16(d, 0, 5);
                put16(d, 2, 7);
            }
            feature::RSS_HASH_FUNCTION => {
                put32(d, 0, 1 << 1 | 1 << 2);
                put32(d, 4, self.hash.0);
                poke(buf + 8, &self.hash.1);
            }
            feature::RSS_HASH_INPUT => {
                for i in 0..hw::flow::COUNT {
                    let at = buf + i as u64 * 4;
                    poke(at, &u32::from(self.hash_fields).to_le_bytes());
                    let selected = self.fields[i];
                    poke(at + hw::flow::COUNT as u64 * 4, &selected.to_le_bytes());
                }
            }
            _ => return hw::STATUS_UNSUPPORTED,
        }
        hw::STATUS_SUCCESS
    }

    fn set_feature(&mut self, cmd: &[u8]) -> u8 {
        let buf = get_addr(cmd, hw::CTRL_BUF + 4);
        let d = &cmd[hw::FEATURE_DATA..];
        match cmd[hw::FEATURE_ID] {
            feature::MTU => self.mtu = get32(d, 0),
            feature::HOST_ATTR => self.host_info = get_addr(d, 0),
            feature::AENQ_CONFIG => self.events = get32(d, 4),
            feature::LLQ => {
                self.llq_entry = match get16(d, 14) {
                    1 => 128,
                    2 => 192,
                    _ => 256,
                };
                let len = self.queues as usize * LLQ_STRIDE;
                self.memory.resize(len, 0);
            }
            feature::RSS_HASH_FUNCTION => {
                self.hash.0 = get32(d, 4);
                self.hash.1.copy_from_slice(&peek(buf + 8, hw::RSS_KEY));
            }
            feature::RSS_HASH_INPUT => {
                for (i, f) in self.fields.iter_mut().enumerate() {
                    let at = buf + (hw::flow::COUNT + i) as u64 * 4;
                    *f = get32(&peek(at, 4), 0);
                }
            }
            feature::RSS_INDIRECTION => {
                let bytes = peek(buf, hw::RSS_TABLE * 4);
                for (i, q) in self.table.iter_mut().enumerate() {
                    *q = get32(&bytes, i * 4);
                }
                let known = |q: &u32| self.sqs.get(&(*q as u16)).is_some_and(|s| !s.tx);
                if !self.table.iter().all(known) {
                    return hw::STATUS_ILLEGAL;
                }
            }
            _ => return hw::STATUS_UNSUPPORTED,
        }
        hw::STATUS_SUCCESS
    }

    /// Tell the driver something.
    pub fn event(&mut self, group: u16, syndrome: u16, data: &[u8]) {
        let at = usize::from(self.aenq_tail) % AENQ_DEPTH;
        let turn = self.aenq_tail / AENQ_DEPTH as u16;
        let mut e = [0; ADMIN_ENTRY];
        put16(&mut e, 0, group);
        put16(&mut e, 2, syndrome);
        e[4] = 1 - turn as u8 % 2;
        e[hw::EVENT_DATA..hw::EVENT_DATA + data.len()].copy_from_slice(data);
        poke(self.addr(reg::AENQ_BASE_LO) + (at * ADMIN_ENTRY) as u64, &e);
        self.aenq_tail = self.aenq_tail.wrapping_add(1);
    }

    // ── transmit ──────────────────────────────────────────────────────

    fn doorbell(&mut self, idx: u16, tail: u32) {
        let Some(sq) = self.sqs.get_mut(&idx) else {
            return;
        };
        sq.tail = tail as u16;
        if sq.tx {
            while let Some((id, frame)) = self.next_frame(idx) {
                self.sent.push(frame);
                if self.hold {
                    self.sqs.get_mut(&idx).unwrap().held.push(id);
                } else {
                    self.finish(idx, id);
                }
            }
        }
    }

    fn device(&self, at: u64, len: usize) -> Vec<u8> {
        self.memory[at as usize..at as usize + len].to_vec()
    }

    /// Take one packet off a transmit queue.
    fn next_frame(&mut self, idx: u16) -> Option<(u16, Sent)> {
        let mut sq = self.sqs.get(&idx)?.clone();
        if sq.head == sq.tail {
            return None;
        }
        let phase_of = |sq: &Sq| (sq.head / sq.depth) % 2 == 0;
        let (desc, header) = if sq.device {
            let size = self.llq_entry;
            let at = sq.base + u64::from(sq.head % sq.depth) * size as u64;
            let entry = self.device(at, size);
            sq.head = sq.head.wrapping_add(1);
            let mut d = 0;
            if let Some((h, _)) = TxHeaders::decode(&entry) {
                sq.headers = Some(h);
                d = hw::TX_DESC;
            }
            let (desc, _) = TxDesc::decode(&entry[d..]);
            let header = entry[2 * hw::TX_DESC..][..usize::from(desc.header_len)].to_vec();
            (desc, header)
        } else {
            let at = |sq: &Sq| sq.base + u64::from(sq.head % sq.depth) * hw::TX_DESC as u64;
            let mut raw = peek(at(&sq), hw::TX_DESC);
            if let Some((h, phase)) = TxHeaders::decode(&raw) {
                assert_eq!(phase, phase_of(&sq), "model: meta phase");
                sq.headers = Some(h);
                sq.head = sq.head.wrapping_add(1);
                raw = peek(at(&sq), hw::TX_DESC);
            }
            let (desc, phase) = TxDesc::decode(&raw);
            assert_eq!(phase, phase_of(&sq), "model: descriptor phase");
            sq.head = sq.head.wrapping_add(1);
            (desc, Vec::new())
        };
        let mut bytes = header;
        if desc.addr != 0 {
            bytes.extend(peek(desc.addr, usize::from(desc.len)));
        }
        let frame = Sent {
            queue: idx,
            bytes,
            offload: desc.offload,
            headers: sq.headers,
        };
        self.sqs.insert(idx, sq);
        Some((desc.req_id, frame))
    }

    /// Report a transmitted frame, by the id the driver gave it.
    pub fn finish(&mut self, sq: u16, id: u16) {
        let Some(cq) = self.sqs.get(&sq).map(|q| q.cq) else {
            return;
        };
        let mut c = [0; hw::TX_CDESC];
        put16(&mut c, 0, id);
        self.complete(cq, &mut c, hw::TX_CDESC_FLAGS, 1);
    }

    /// Report everything held.
    pub fn release(&mut self) {
        let held: Vec<_> = self
            .sqs
            .iter_mut()
            .map(|(idx, q)| (*idx, core::mem::take(&mut q.held)))
            .collect();
        for (sq, ids) in held {
            ids.into_iter().for_each(|id| self.finish(sq, id));
        }
    }

    /// Write a completion, its phase bit last.
    fn complete(&mut self, cq: u16, entry: &mut [u8], flags: usize, bit: u8) {
        let q = self.cqs.get_mut(&cq).unwrap();
        let phase = (q.tail / q.depth) % 2 == 0;
        entry[flags] = entry[flags] & !bit | if phase { bit } else { 0 };
        let at = q.base + u64::from(q.tail % q.depth) * entry.len() as u64;
        q.tail = q.tail.wrapping_add(1);
        poke(at + 4, &entry[4..]);
        poke(at, &entry[..4]);
    }

    // ── receive ───────────────────────────────────────────────────────

    /// The receive queues, in the order they were made.
    pub fn rx_queues(&self) -> Vec<u16> {
        let mut q: Vec<_> = self.sqs.iter().filter(|(_, q)| !q.tx).collect();
        q.sort_by_key(|(_, q)| self.cqs[&q.cq].vector);
        q.into_iter().map(|(i, _)| *i).collect()
    }
    pub fn tx_queues(&self) -> Vec<u16> {
        let mut q: Vec<_> = self.sqs.iter().filter(|(_, q)| q.tx).collect();
        q.sort_by_key(|(_, q)| self.cqs[&q.cq].vector);
        q.into_iter().map(|(i, _)| *i).collect()
    }

    /// Buffers the driver has posted to a receive queue.
    pub fn posted(&self, sq: u16) -> u16 {
        let q = &self.sqs[&sq];
        q.tail.wrapping_sub(q.head)
    }

    /// A packet arrives on queue pair `n`, in one buffer per piece. `offset`
    /// is where the first one's data starts. False when there is no buffer.
    pub fn arrive(&mut self, n: usize, pieces: &[&[u8]], offset: u8, status: u32) -> bool {
        let idx = self.rx_queues()[n];
        if usize::from(self.posted(idx)) < pieces.len() {
            return false;
        }
        for (i, piece) in pieces.iter().enumerate() {
            let q = self.sqs.get_mut(&idx).unwrap();
            let at = q.base + u64::from(q.head % q.depth) * hw::RX_DESC as u64;
            let d = peek(at, hw::RX_DESC);
            assert_eq!(
                d[3] & 1 != 0,
                (q.head / q.depth) % 2 == 0,
                "model: receive descriptor phase"
            );
            q.head = q.head.wrapping_add(1);
            let cq = q.cq;
            let skip = if i == 0 { offset } else { 0 };
            assert!(piece.len() + usize::from(skip) <= usize::from(get16(&d, 0)));
            let addr = u64::from(get32(&d, 8)) | u64::from(get16(&d, 12)) << 32;
            poke(addr + u64::from(skip), piece);
            let first = if i == 0 { 1 << 26 } else { 0 };
            let last = if i + 1 == pieces.len() { 1 << 27 } else { 0 };
            let c = RxCompletion {
                status: RxStatus(status | first | last),
                len: piece.len() as u16,
                req_id: get16(&d, 4),
                hash: 0x1234_5678,
                offset: skip,
            };
            self.complete(cq, &mut c.encode(), 3, 1);
        }
        true
    }

    /// A completion as the driver must not believe it.
    pub fn arrive_raw(&mut self, n: usize, c: RxCompletion) {
        let idx = self.rx_queues()[n];
        let cq = self.sqs[&idx].cq;
        self.complete(cq, &mut c.encode(), 3, 1);
    }
}

impl Model {
    pub fn new(change: impl FnOnce(&mut State)) -> Arc<Self> {
        let mut s = State::new();
        change(&mut s);
        Arc::new(Self(IrqSafeSpinLock::new(s)))
    }
    pub fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock())
    }
}

impl Bars for Model {
    fn read(&self, off: u32) -> u32 {
        self.with(|s| s.read(off))
    }
    fn write(&self, off: u32, value: u32) {
        self.with(|s| s.write(off, value));
    }
    fn has_register(&self, off: u32) -> bool {
        off < 0x5000 && off % 4 == 0
    }
    fn memory(&self) -> u64 {
        self.with(|s| {
            if s.llq.is_some() {
                u64::from(s.queues) * LLQ_STRIDE as u64
            } else {
                0
            }
        })
    }
    fn push(&self, off: u64, data: &[u8]) {
        assert!(data.len() % 8 == 0 && off % 8 == 0, "model: push alignment");
        let at = off as usize;
        self.with(|s| s.memory[at..at + data.len()].copy_from_slice(data));
    }
}

impl Function for Model {
    fn set_master(&self, on: bool) {
        self.with(|s| s.master = on);
    }
    fn set_interrupts(&self, on: bool) {
        self.with(|s| s.interrupts = on);
    }
}
