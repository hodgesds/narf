// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999-2008 LSI Corporation
// The device model follows the messages and registers of Linux v6.8
// drivers/message/fusion/lsi/mpi*.h and what mptbase.c expects of them.
// Linux kernel credits: see LICENSES.md.

//! Fusion-MPT smokes: messages, the driver against a software controller that
//! can misbehave, and live I/O on QEMU's `mptsas1068`.

use alloc::boxed::Box;
use narf_lib::tcb_arena::{TcbArc};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::Ordering;
use core::task::{Context as TaskContext, Poll, Waker};

use narf_block::{BlockDeviceSync, BlockIoError, BlockOp, BlockRequest, QosHint};
use narf_drivers_storage_core::scsi_cmd::{DataDir, HostStatus, Payload, ScsiCmd, ScsiResult};
use narf_drivers_storage_core::scsi_disk::{Attachment, ScsiBlock, ScsiDisk, ScsiHost};
use narf_io::sg::Segment;
use narf_io::{DmaBuffer, DmaDevice};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use crate::adapter::{Adapter, Chip, Gate, Host, Lost, OwnFrame, Place, MEMBER};
use crate::ioc::{Model, Regs, DEV_53C1030, DEV_SAS1068, DEV_SAS1068E, DEV_SAS1078, MODELS};
use crate::mpi::{
    self, db, diag, event, func, int, reg, status, Context, Fields, Kind, Reply, Sent, SgeFormat,
    Task,
};
use crate::spi::Agreement;

// ── messages ──────────────────────────────────────────────────────

fn smoke_mptfusion_messages() -> TestResult {
    let mut cdb = [0u8; 16];
    cdb[..4].copy_from_slice(&[0x2A, 1, 2, 3]);
    let io = mpi::ScsiIo {
        bus: 1,
        id: 9,
        member: false,
        lun: 3,
        cdb: &cdb,
        cdb_len: 10,
        control: mpi::control::WRITE,
        data_len: 0x200,
        sense: 0x99AA_0000,
        index: 7,
    };
    let r = mpi::scsi_io(&io, true);
    let b = r.as_bytes();
    kt_assert_eq!(b.len(), mpi::SGL);
    kt_assert_eq!(
        &b[..16],
        &[9, 1, 0, 0, 10, 64, 0, 1, 7, 0, 1, 0, 0, 3, 0, 0]
    );
    kt_assert_eq!(&b[20..28], &[0, 0, 0, 1, 0x2A, 1, 2, 3]);
    kt_assert_eq!((b.word(40), b.word(44)), (0x200, 0x99AA_0000));

    let r = mpi::task_mgmt(Task::Abort, 0, 4, 2, false, 0x1_0005);
    let b = r.as_bytes();
    kt_assert_eq!((b.len(), b[0], b[3], b[5], b[13]), (52, 4, 1, 1, 2));
    kt_assert_eq!(b.word(48), 0x1_0005);

    let h = mpi::PageHeader::of(mpi::Page::SAS_DEVICE_0);
    let fmt = SgeFormat {
        wide: false,
        errata_36g: false,
    };
    let r = mpi::config(mpi::PageAction::Header, &h, 0xFFFF, fmt, 0);
    let b = r.as_bytes();
    kt_assert_eq!((b.len(), b[3], b[6], b.word(24)), (36, 4, 0x12, 0xFFFF));
    kt_assert_eq!(&b[20..24], &[5, 0, 0, 0x0F]);

    let c = Context {
        kind: Kind::EventAck,
        index: 3,
    };
    kt_assert_eq!(Context::decode(c.encode()), Some(c));
    kt_assert_eq!(Context::decode(0), None);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_messages);

/// Every length of scatter list comes out of its frames as it went in.
fn smoke_mptfusion_scatter_lists() -> TestResult {
    const CHAINS: u64 = 0x1_0000;
    for (wide, req_sz) in [(false, 128), (true, 128), (false, 96), (true, 96)] {
        let fmt = SgeFormat {
            wide,
            errata_36g: false,
        };
        let max = fmt.max_segments(req_sz, 34);
        kt_assert!(max >= 64);
        for n in 1..=max {
            let segs: Vec<Segment> = (0..n as u64)
                .map(|i| Segment {
                    dma: 0x100_0000 + i * 0x2000,
                    len: 512 + i as u32,
                })
                .collect();
            let count = fmt.chain_frames(req_sz, n);
            let mut head = alloc::vec![0u8; req_sz];
            let mut chains = alloc::vec![0u8; count * req_sz];
            let mut inside = true;
            let (chain, used) = fmt.lay_out(req_sz, true, &segs, CHAINS, &mut |f, off, b| {
                inside &= off + b.len() <= req_sz && f.is_none_or(|f| f < count);
                if !inside {
                    return;
                }
                match f {
                    None => head[off..off + b.len()].copy_from_slice(b),
                    Some(f) => chains[f * req_sz + off..][..b.len()].copy_from_slice(b),
                }
            });
            kt_assert!(inside && used <= req_sz);
            head[2] = chain;
            let got = walk(&head, mpi::SGL, usize::from(chain) * 4, &mut |addr| {
                let at = (addr - CHAINS) as usize;
                chains.get(at..at + req_sz).map(<[u8]>::to_vec)
            });
            let want: Vec<(u64, u32)> = segs.iter().map(|s| (s.dma, s.len)).collect();
            if got != want {
                return TestResult::Fail("a scatter list did not survive");
            }
        }
    }
    // The 1078 reaches memory from 36 to 40 GiB as if it were its own.
    let fmt = SgeFormat {
        wide: true,
        errata_36g: true,
    };
    let e = fmt.single(true, 512, 0x9_1000_0000);
    kt_assert_eq!(e.as_bytes()[11], 0x80);
    kt_assert_eq!(e.as_bytes()[3] & 0x08, 0x08);
    kt_assert_eq!(fmt.single(true, 512, 0x8_1000_0000).as_bytes()[11], 0);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_scatter_lists);

/// Follow a scatter list the way the controller does.
fn walk(
    head: &[u8],
    at: usize,
    chain: usize,
    fetch: &mut dyn FnMut(u64) -> Option<Vec<u8>>,
) -> Vec<(u64, u32)> {
    const LAST: u32 = 1 << 31;
    const END: u32 = 1 << 24;
    let (mut frame, mut at, mut chain) = (head.to_vec(), at, chain);
    let mut out = Vec::new();
    // Longer than any list there may be.
    for _ in 0..1024 {
        let w = frame.word(at);
        let wide = w & 1 << 25 != 0;
        let addr = |b: &[u8], at: usize| match wide {
            true => b.long(at + 4),
            false => b.word(at + 4).into(),
        };
        if w >> 28 & 3 != 1 {
            return Vec::new();
        }
        out.push((addr(&frame, at), w & 0xFF_FFFF));
        at += if wide { 12 } else { 8 };
        if w & END != 0 {
            break;
        }
        if w & LAST != 0 {
            let c = frame.word(chain);
            if c >> 28 & 3 != 3 || chain != at {
                return Vec::new();
            }
            let Some(f) = fetch(addr(&frame, chain)) else {
                return Vec::new();
            };
            frame = f;
            frame.truncate((c & 0xFFFF) as usize);
            at = 0;
            chain = (c >> 16 & 0xFF) as usize * 4;
        }
    }
    out
}

fn smoke_mptfusion_completion_status() -> TestResult {
    let sent = |op, spi| Sent {
        spi,
        data_len: 512,
        cdb: [op, 0],
    };
    let reply = |ioc: u16, scsi: u8, state: u8, moved: u32| {
        let mut r = Reply::EMPTY;
        r.0[12] = scsi;
        r.0[13] = state;
        r.0[14..16].copy_from_slice(&ioc.to_le_bytes());
        r.0[20..24].copy_from_slice(&moved.to_le_bytes());
        r.0[24] = 18;
        r
    };
    let of = |op, spi, r: Reply| {
        let mut sense = [0u8; mpi::SENSE];
        sense[0] = 0x70;
        sense[2] = 6;
        sense[7] = 10;
        sense[12] = 0x29;
        mpi::scsi_result(&sent(op, spi), &r, &mut sense)
    };
    const READ: u8 = 0x28;
    const INQUIRY: u8 = 0x12;
    for (ioc, state, moved, want) in [
        (status::SUCCESS, 0, 512, HostStatus::Ok),
        (status::DEVICE_NOT_THERE, 0, 0, HostStatus::NoConnect),
        (status::INVALID_TARGETID, 0, 0, HostStatus::NoConnect),
        (status::IOC_TERMINATED, 0, 0, HostStatus::Reset),
        (status::TASK_TERMINATED, 0, 0, HostStatus::Reset),
        (status::PROTOCOL_ERROR, 0, 0, HostStatus::Error),
        (status::RESIDUAL_MISMATCH, 0, 0, HostStatus::Error),
        (status::RESIDUAL_MISMATCH, 0, 512, HostStatus::Ok),
        // A short read is one that failed.
        (status::DATA_UNDERRUN, 0, 100, HostStatus::Error),
        (status::DATA_OVERRUN, 0, 512, HostStatus::Ok),
        // No status at all, or no autosense although there was a reason.
        (status::SUCCESS, 4, 512, HostStatus::Error),
        (status::SUCCESS, 2, 512, HostStatus::Error),
        (status::SUCCESS, 8, 512, HostStatus::Reset),
    ] {
        for spi in [false, true] {
            kt_assert_eq!(of(READ, spi, reply(ioc, 0, state, moved)).host, want);
        }
    }
    // For INQUIRY it is normal.
    let r = of(INQUIRY, false, reply(status::DATA_UNDERRUN, 0, 0, 100));
    kt_assert_eq!((r.host, r.resid), (HostStatus::Ok, 412));
    // Not even begun: the target's own status counts.
    let r = of(READ, false, reply(status::DATA_UNDERRUN, 8, 0, 0));
    kt_assert_eq!((r.host, r.status), (HostStatus::Ok, 8));
    let r = of(READ, false, reply(status::BUSY, 0, 0, 0));
    kt_assert_eq!((r.host, r.status), (HostStatus::Ok, 8));
    let r = of(READ, true, reply(status::SUCCESS, 2, 1, 0));
    kt_assert_eq!(r.sense.map(|s| (s.key, s.asc)), Some((6, 0x29)));

    // The 1030 reports an incorrect length that does not add up.
    let mut s = [0u8; mpi::SENSE];
    s[..8].copy_from_slice(&[0xF0, 0, 0x20, 0, 0, 0, 100, 10]);
    let r = mpi::scsi_result(
        &sent(0x08, true),
        &reply(status::SUCCESS, 2, 1, 400),
        &mut s,
    );
    kt_assert_eq!(r.sense.map(|s| s.key), Some(3));
    let mut lost = reply(status::IOC_TERMINATED | status::LOG_INFO, 0, 0, 0);
    kt_assert!(!mpi::is_nexus_loss(&lost));
    lost.0[16..20].copy_from_slice(&0x3117_0004u32.to_le_bytes());
    kt_assert!(mpi::is_nexus_loss(&lost));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mptfusion",
    smoke_mptfusion_completion_status
);

// ── the device model ──────────────────────────────────────────────

const BLOCKS: usize = 512;
/// The model answers at once or never, so nobody has to wait long for it.
const PATIENCE_MS: u64 = 20;
/// An echo buffer's size, somewhat odd.
const ECHO: usize = 252;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Event {
    /// A reset of the message queues.
    Unit,
    /// A reset of the whole chip.
    Chip,
    /// Task management of this type.
    Task(u8),
    /// An event was acknowledged.
    Ack(u8),
    /// The persistent table was cleaned up.
    Clear,
    /// The RAID engine was stopped or let go on.
    Raid(u8),
}

/// What the model does wrong.
#[derive(Copy, Clone, Debug, Default)]
struct Faults {
    /// Never complete commands with this opcode.
    hang: Option<u8>,
    /// Task management of these types ends nothing.
    ignore: &'static [u8],
    /// Task management gets no reply.
    mute: bool,
    /// Configuration requests get none.
    mute_pages: bool,
    /// A reset of the message queues does not work.
    deaf: bool,
    /// Not even one of the chip does.
    broken: bool,
    /// It fell off the bus.
    gone: bool,
    /// Refuse SYNCHRONIZE CACHE although WCE is on.
    refuse_sync: bool,
    /// Queries find no command.
    forget: bool,
    /// This page, by type and number, cannot be read just now.
    broken_page: Option<(u8, u8)>,
    /// RAID actions are refused.
    refuse_raid: bool,
    /// INQUIRY only gets a busy status.
    shy: bool,
    /// The chip does not start from the firmware it is given.
    picky: bool,
}

#[derive(Clone)]
struct Unit {
    /// Bus and id, or [`MEMBER`] and the number.
    target: u32,
    inquiry: [u8; 96],
}

impl Unit {
    fn new(target: u32, kind: u8) -> Self {
        let mut inquiry = [b' '; 96];
        // SPC-3; wide, synchronous, with tagged commands.
        inquiry[..8].copy_from_slice(&[kind, 0, 5, 2, 91, 0, 0, 0x32]);
        inquiry[8..13].copy_from_slice(b"MODEL");
        inquiry[16..20].copy_from_slice(b"DISK");
        // Information units, quick arbitration, double transitions.
        inquiry[56] = 7;
        Self { target, inquiry }
    }
}

/// One controller and what is behind it.
struct Dev {
    state: u32,
    who: u32,
    int: u32,
    mask: u32,
    active: bool,
    want: usize,
    input: Vec<u8>,
    out: VecDeque<u16>,
    closing: bool,
    diag: u32,
    keys: usize,
    master: bool,
    /// Accesses to memory while that was forbidden.
    trespass: usize,

    free: VecDeque<u32>,
    posted: VecDeque<u32>,
    high: u64,
    events_on: bool,
    facts: [u8; 80],
    port: [u8; 40],
    /// By type, number and address.
    pages: BTreeMap<(u8, u8, u32), Vec<u8>>,
    /// SAS targets and their device information.
    devices: Vec<(u32, u32)>,
    units: Vec<Unit>,
    disk: Vec<u8>,
    echo: Vec<u8>,

    /// Transfer parameters by id.
    agreed: BTreeMap<u32, u32>,
    /// All that were asked for.
    asked: Vec<(u32, Agreement)>,
    /// Whether `len` bytes get through with these.
    cable: fn(Agreement, usize) -> bool,

    /// Firmware, for a controller without flash, and where the driver put it.
    image: Vec<u8>,
    loaded: BTreeMap<u32, u32>,
    load_at: u32,
    /// How often it was read out.
    uploads: usize,
    /// The ports are decoded.
    ports: bool,

    faults: Faults,
    /// `(IOCStatus, SCSI status, sense key/asc/ascq)` for the next media
    /// commands.
    inject: Vec<(u16, u8, [u8; 3])>,
    /// Contexts of hung commands and their targets.
    held: Vec<(u32, u32)>,
    log: Vec<Event>,
    ops: Vec<u8>,
    /// The least depth of disabled preemption task management came with.
    preempt: u32,
}

struct Ctl {
    dev: IrqSafeSpinLock<Dev>,
    /// The other function of a dual chip.
    peer: IrqSafeSpinLock<Weak<Self>>,
}

struct CtlRegs(Arc<Ctl>);

fn mem<T>(pa: u64) -> *mut T {
    PhysAddr::new(pa).kernel_mut_ptr::<T>()
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// A plain page with a header.
fn page(kind: u8, number: u8, len: usize) -> Vec<u8> {
    let mut p = alloc::vec![0u8; len];
    p[1] = (len / 4) as u8;
    p[2] = number;
    p[3] = kind;
    p
}

/// An extended one.
fn ext_page(kind: u8, number: u8, len: usize) -> Vec<u8> {
    let mut p = alloc::vec![0u8; len];
    p[2] = number;
    p[3] = 0x0F;
    put16(&mut p, 4, (len / 4) as u16);
    p[6] = kind;
    p
}

const SSP_TARGET: u32 = 0x400;

impl Dev {
    fn new(sas: bool) -> Self {
        let mut facts = [0u8; 80];
        put16(&mut facts, 0, 0x0105);
        facts[2] = 20;
        facts[3] = func::IOC_FACTS;
        put16(&mut facts, 4, 0x0E00);
        // Chain depth, dwords per block, reply queue, request frame.
        facts[20] = 34;
        facts[22] = 8;
        put16(&mut facts, 24, 128);
        put16(&mut facts, 26, 32);
        // Credits, ports, capabilities, firmware.
        put16(&mut facts, 36, 128);
        facts[38] = 1;
        put32(&mut facts, 52, 1);
        put32(&mut facts, 56, 0x0117_2A00);
        let mut port = [0u8; 40];
        port[2] = 10;
        port[3] = func::PORT_FACTS;
        put16(&mut port, 22, if sas { 0 } else { 16 });
        put16(&mut port, 24, if sas { 128 } else { 7 });
        put16(&mut port, 26, 8);

        let mut pages = BTreeMap::new();
        let mut p = page(9, 0, 76);
        p[28..32].copy_from_slice(b"TEST");
        pages.insert((9, 0, 0), p);
        // Replies wait 100 us for company.
        let mut p = page(1, 1, 16);
        p[4] = 1;
        p[8] = 100;
        pages.insert((1, 1, 0), p);
        let mut p = page(1, 4, 12);
        p[5] = 8;
        pages.insert((1, 4, 0), p);
        if sas {
            pages.insert((0x10, 0, 0), ext_page(0x10, 0, 32));
            let mut p = ext_page(0x10, 1, 32);
            p[18] = 0x81;
            pages.insert((0x10, 1, 0), p);
        } else {
            let mut p = page(3, 0, 12);
            // LVD, wide, offset 127, U320 and all that goes with it.
            put32(&mut p, 4, 1 << 29 | 127 << 16 | 8 << 8 | 7);
            p[8] = 3;
            pages.insert((3, 0, 0), p);
            let mut p = page(3, 2, 76);
            (0..16).for_each(|i| put32(&mut p, 12 + 4 * i, 8 << 8 | 10));
            pages.insert((3, 2, 0), p);
        }
        Self {
            state: db::READY,
            who: 0,
            int: 0,
            mask: 0,
            active: false,
            want: 0,
            input: Vec::new(),
            out: VecDeque::new(),
            closing: false,
            diag: diag::RESET_HISTORY,
            keys: 0,
            master: true,
            trespass: 0,
            free: VecDeque::new(),
            posted: VecDeque::new(),
            high: 0,
            events_on: false,
            facts,
            port,
            pages,
            devices: if sas {
                alloc::vec![(0, SSP_TARGET)]
            } else {
                Vec::new()
            },
            units: alloc::vec![Unit::new(0, 0)],
            disk: alloc::vec![0; BLOCKS * 512],
            echo: alloc::vec![0; ECHO],
            agreed: BTreeMap::new(),
            asked: Vec::new(),
            cable: |_, _| true,
            image: Vec::new(),
            loaded: BTreeMap::new(),
            load_at: 0,
            uploads: 0,
            ports: false,
            faults: Faults::default(),
            inject: Vec::new(),
            held: Vec::new(),
            log: Vec::new(),
            ops: Vec::new(),
            preempt: u32::MAX,
        }
    }

    fn sas(&self) -> bool {
        self.pages.contains_key(&(0x10, 0, 0))
    }

    // ── memory ────────────────────────────────────────────────────

    fn load(&mut self, pa: u64, len: usize) -> Vec<u8> {
        let mut b = alloc::vec![0u8; len];
        if !self.master {
            self.trespass += 1;
            return b;
        }
        // SAFETY: the driver handed the device this live coherent memory.
        unsafe { core::ptr::copy_nonoverlapping(mem::<u8>(pa), b.as_mut_ptr(), len) };
        b
    }

    fn store(&mut self, pa: u64, b: &[u8]) {
        if !self.master {
            self.trespass += 1;
            return;
        }
        // SAFETY: as `load`.
        unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), mem::<u8>(pa), b.len()) };
    }

    // ── resets ────────────────────────────────────────────────────

    /// Forget all that the driver set up.
    fn forget(&mut self) {
        self.free.clear();
        self.posted.clear();
        self.held.clear();
        self.out.clear();
        self.high = 0;
        self.who = 0;
        self.int = 0;
        self.active = false;
        self.closing = false;
        self.events_on = false;
    }

    fn chip_reset(&mut self) {
        self.log.push(Event::Chip);
        self.forget();
        self.agreed.clear();
        self.loaded.clear();
        self.state = match () {
            () if self.faults.broken => db::FAULT,
            // It waits for its firmware.
            () if !self.image.is_empty() => db::RESET,
            () => db::READY,
        };
        self.diag = diag::RESET_HISTORY;
        self.keys = 0;
    }

    /// Both what the diagnostic register is for, and whether the chip has to
    /// be reset.
    fn diagnostic(&mut self, v: u32) -> bool {
        if self.keys != diag::KEYS.len() {
            return false;
        }
        if v & diag::RESET_ADAPTER != 0 {
            return true;
        }
        self.diag = v & !diag::WRITE_ENABLED;
        let started = v & (diag::PREVENT_IOC_BOOT | diag::DISABLE_ARM) == 0;
        let fed = !self.faults.picky && self.loaded.contains_key(&0x5000);
        if self.state == db::RESET && started && fed {
            self.state = db::READY;
        }
        false
    }

    // ── the doorbell ──────────────────────────────────────────────

    fn doorbell(&self) -> u32 {
        self.state
            | if self.active { db::ACTIVE } else { 0 }
            | self.who << db::WHO_INIT_SHIFT
            | u32::from(self.out.front().copied().unwrap_or(0))
    }

    fn ring(&mut self, v: u32) {
        if self.want != 0 {
            self.input.extend(v.to_le_bytes());
            self.want -= 1;
            if self.want == 0 {
                let request = core::mem::take(&mut self.input);
                let reply = self.handshake(&request);
                self.int |= int::DOORBELL;
                if reply.is_empty() {
                    self.active = false;
                } else {
                    self.out = reply
                        .chunks_exact(2)
                        .map(|h| u16::from_le_bytes([h[0], h[1]]))
                        .collect();
                }
            }
            return;
        }
        match (v >> db::FUNCTION_SHIFT) as u8 {
            func::HANDSHAKE => {
                self.want = (v >> db::DWORDS_SHIFT & 0xFF) as usize;
                self.active = true;
                self.int |= int::DOORBELL;
            }
            func::MESSAGE_UNIT_RESET if !self.faults.deaf && self.state != db::FAULT => {
                self.log.push(Event::Unit);
                self.forget();
                if self.state != db::RESET {
                    self.state = db::READY;
                }
            }
            _ => {}
        }
    }

    fn quiet(&mut self) {
        if self.int & int::DOORBELL == 0 {
            return;
        }
        self.int &= !int::DOORBELL;
        if self.out.pop_front().is_some() {
            self.int |= int::DOORBELL;
            self.closing = self.out.is_empty();
        } else if core::mem::take(&mut self.closing) {
            self.active = false;
        }
    }

    /// Perform what comes through the doorbell.
    fn handshake(&mut self, b: &[u8]) -> Vec<u8> {
        let mut r = alloc::vec![0u8; 20];
        r[2] = 5;
        r[3] = b[3];
        match b[3] {
            func::IOC_FACTS => {
                self.facts[39] = self.events_on.into();
                return self.facts.to_vec();
            }
            func::PORT_FACTS => return self.port.to_vec(),
            func::IOC_INIT => {
                self.high = u64::from(b.word(16)) << 32;
                self.who = b[0].into();
                self.state = db::OPERATIONAL;
            }
            func::EVENT_NOTIFICATION => {
                self.events_on = b[0] != 0;
                r.resize(28, 0);
                r[2] = 7;
            }
            func::FW_UPLOAD => {
                self.uploads += 1;
                let len = b.word(24);
                let to = walk(b, 28, 0, &mut |_| None);
                let image = self.image.clone();
                if to.first().is_some_and(|t| t.1 == len) {
                    self.store(to[0].0, &image);
                }
                r.resize(24, 0);
                r[2] = 6;
                put32(&mut r, 20, image.len() as u32);
            }
            func::SCSI_TASK_MGMT => {
                self.task(b);
                return Vec::new();
            }
            _ => {}
        }
        r
    }

    // ── the queues ────────────────────────────────────────────────

    /// Post `r`, which names its request, by address.
    fn answer(&mut self, r: &[u8]) {
        let Some(low) = self.free.pop_front() else {
            return;
        };
        self.store(self.high | u64::from(low), r);
        self.posted.push_back(1 << 31 | low >> 1);
    }

    fn reply_to(b: &[u8], len: usize, status: u16) -> Vec<u8> {
        let mut r = alloc::vec![0u8; len];
        r[..2].copy_from_slice(&b[..2]);
        r[2] = (len / 4) as u8;
        r[3] = b[3];
        r[8..12].copy_from_slice(&b[8..12]);
        put16(&mut r, 14, status);
        r
    }

    fn request(&mut self, v: u32) {
        let at = self.high | u64::from(v & !7);
        let b = self.load(at, mpi::FRAME);
        match b[3] {
            func::SCSI_IO | func::RAID_SCSI_IO => self.scsi(&b),
            func::SCSI_TASK_MGMT => self.task(&b),
            func::CONFIG if !self.faults.mute_pages => self.config(&b),
            func::CONFIG => {}
            func::EVENT_ACK => {
                self.log.push(Event::Ack(b[12]));
                self.answer(&Self::reply_to(&b, 20, 0));
            }
            func::SAS_IO_UNIT_CONTROL => {
                self.log.push(Event::Clear);
                self.answer(&Self::reply_to(&b, 20, 0));
            }
            func::RAID_ACTION => {
                self.log.push(Event::Raid(b[0]));
                // MPI_IOCSTATUS_INVALID_STATE.
                let status = if self.faults.refuse_raid { 8 } else { 0 };
                self.answer(&Self::reply_to(&b, 28, status));
            }
            _ => self.answer(&Self::reply_to(&b, 20, 1)),
        }
    }

    fn event(&mut self, code: u8, data: &[u8], ack: bool, logged: bool) {
        let mut r = alloc::vec![0u8; 80];
        put16(&mut r, 0, data.len().div_ceil(4) as u16);
        r[2] = 20;
        r[3] = func::EVENT_NOTIFICATION;
        r[6] = ack.into();
        put16(&mut r, 14, if logged { status::LOG_INFO } else { 0 });
        r[20] = code;
        put32(&mut r, 24, 0xE0E0);
        r[28..28 + data.len()].copy_from_slice(data);
        self.answer(&r);
    }

    fn task(&mut self, b: &[u8]) {
        let kind = b[5];
        self.log.push(Event::Task(kind));
        self.preempt = self.preempt.min(narf_scheduler::preempt_count());
        if self.faults.mute {
            return;
        }
        let target = u32::from(b.half(0));
        let context = b.word(48);
        let known = self.held.iter().any(|h| h.0 == context);
        let mut r = Self::reply_to(b, 24, 0);
        if kind == Task::Query as u8 {
            r[4] = if known && !self.faults.forget { 8 } else { 0 };
        } else if self.faults.ignore.contains(&kind) {
            // MPI_IOCSTATUS_SCSI_TASK_MGMT_FAILED.
            put16(&mut r, 14, 0x4A);
        } else {
            let hit = |h: &(u32, u32)| match kind {
                1 => h.0 == context,
                4 => h.1 & 0xFF00 == target & 0xFF00 || h.1 & MEMBER != 0,
                _ => h.1 == target,
            };
            let ended: Vec<_> = self.held.iter().copied().filter(hit).collect();
            self.held.retain(|h| !hit(h));
            put32(&mut r, 20, ended.len() as u32);
            for (context, target) in ended {
                let mut b = [0u8; 12];
                put16(&mut b, 0, target as u16);
                put32(&mut b, 8, context);
                self.answer(&Self::reply_to(&b, 36, status::TASK_TERMINATED));
            }
        }
        self.answer(&r);
    }

    // ── pages ─────────────────────────────────────────────────────

    fn sas_device(&self, address: u32) -> Option<Vec<u8>> {
        // Handles are the target numbers from 9 on.
        let (target, info) = match address >> 28 {
            0 if address == 0xFFFF => self.devices.first().copied()?,
            0 => {
                let i = self.devices.iter().position(|d| d.0 + 9 == address)?;
                self.devices.get(i + 1).copied()?
            }
            1 => self
                .devices
                .iter()
                .find(|d| d.0 == address & 0xFFFF)
                .copied()?,
            _ => return None,
        };
        let mut p = ext_page(0x12, 0, 36);
        put16(&mut p, 24, target as u16 + 9);
        put16(&mut p, 26, target as u16);
        put32(&mut p, 28, info);
        put16(&mut p, 32, 3);
        Some(p)
    }

    fn page_at(&self, kind: u8, number: u8, address: u32) -> Option<Vec<u8>> {
        match (kind, number) {
            (0x12, 0) => self.sas_device(address),
            (4, 0) if !self.sas() => {
                let mut p = page(4, 0, 12);
                put32(&mut p, 4, self.agreed.get(&address).copied().unwrap_or(0));
                Some(p)
            }
            (4, 1) if !self.sas() => Some(page(4, 1, 16)),
            _ => self.pages.get(&(kind, number, address)).cloned(),
        }
    }

    fn config(&mut self, b: &[u8]) {
        let (action, number, address) = (b[0], b[22], b.word(24));
        let extended = b[23] & 0x0F == 0x0F;
        let kind = if extended { b[6] } else { b[23] & 0x0F };
        if self.faults.broken_page == Some((kind, number)) {
            // MPI_IOCSTATUS_CONFIG_INVALID_DATA.
            return self.answer(&Self::reply_to(b, 24, 0x23));
        }
        let Some(p) = self.page_at(kind, number, address) else {
            // Page 4 is written at the address of the enclosure it gains.
            if (kind, number, action) == (1, 4, 2) {
                self.write_page(b, kind, number, address);
            } else {
                self.answer(&Self::reply_to(b, 24, status::CONFIG_INVALID_PAGE));
            }
            return;
        };
        match action {
            1 | 6 => {
                if let Some((to, len)) = walk(b, 28, 0, &mut |_| None).first() {
                    let n = p.len().min(*len as usize);
                    self.store(*to, &p[..n]);
                }
            }
            2 | 4 => return self.write_page(b, kind, number, address),
            _ => {}
        }
        let mut r = Self::reply_to(b, 24, 0);
        r[20..24].copy_from_slice(&p[..4]);
        r[4..7].copy_from_slice(&if extended { [p[4], p[5], p[6]] } else { [0; 3] });
        self.answer(&r);
    }

    fn write_page(&mut self, b: &[u8], kind: u8, number: u8, address: u32) {
        if let Some((from, len)) = walk(b, 28, 0, &mut |_| None).first() {
            let p = self.load(*from, *len as usize);
            if (kind, number) == (4, 1) {
                let a = Agreement(p.word(4));
                self.asked.push((address, a));
                self.agreed.insert(address, a.0);
            } else {
                self.pages.insert((kind, number, address), p);
            }
        }
        self.answer(&Self::reply_to(b, 24, 0));
    }

    // ── SCSI ──────────────────────────────────────────────────────

    fn end(&mut self, b: &[u8], ioc: u16, scsi: u8, state: u8, moved: usize) {
        let mut r = Self::reply_to(b, 36, ioc);
        r[12] = scsi;
        r[13] = state;
        put32(&mut r, 20, moved as u32);
        put32(&mut r, 24, if state & 1 != 0 { 18 } else { 0 });
        self.answer(&r);
    }

    fn check(&mut self, b: &[u8], s: [u8; 3]) {
        let mut sense = [0u8; 18];
        sense[0] = 0x70;
        sense[2] = s[0];
        sense[7] = 10;
        sense[12] = s[1];
        sense[13] = s[2];
        self.store(self.high | u64::from(b.word(44)), &sense);
        self.end(b, status::SUCCESS, 2, 1, 0);
    }

    fn segments(&mut self, b: &[u8]) -> Vec<(u64, u32)> {
        let master = self.master;
        walk(b, mpi::SGL, usize::from(b[2]) * 4, &mut |addr| {
            // SAFETY: a chain frame of the driver's, which the walk was led to
            // by its elements.
            master.then(|| unsafe {
                core::slice::from_raw_parts(mem::<u8>(addr), mpi::FRAME).to_vec()
            })
        })
    }

    /// Whether `len` bytes make it over the bus of `target` unharmed.
    fn passes(&self, target: u32, len: usize) -> bool {
        self.sas()
            || (self.cable)(
                Agreement(self.agreed.get(&(target & 0xFF)).copied().unwrap_or(0)),
                len,
            )
    }

    /// Answer a command with data to read.
    fn reply(&mut self, b: &[u8], target: u32, data: &[u8]) {
        let mut data = data.to_vec();
        if !self.passes(target, data.len()) {
            data[0] ^= 0x40;
        }
        let mut done = 0;
        for (to, len) in self.segments(b) {
            let n = (len as usize).min(data.len() - done);
            self.store(to, &data[done..done + n]);
            done += n;
        }
        self.good(b, done);
    }

    /// A command that moved `n` bytes went well.
    fn good(&mut self, b: &[u8], n: usize) {
        if n as u32 == b.word(40) {
            self.posted.push_back(b.word(8));
        } else {
            self.end(b, status::DATA_UNDERRUN, 0, 0, n);
        }
    }

    fn take(&mut self, b: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        for (from, len) in self.segments(b) {
            let part = self.load(from, len as usize);
            data.extend(part);
        }
        data
    }

    fn scsi(&mut self, b: &[u8]) {
        let target = if b[3] == func::RAID_SCSI_IO {
            MEMBER | u32::from(b[0])
        } else {
            b.half(0).into()
        };
        let cdb: [u8; 16] = b.at(24);
        let op = cdb[0];
        self.ops.push(op);
        let unit = self.units.iter().find(|u| u.target == target).cloned();
        let Some(unit) = unit.filter(|_| b[13] == 0) else {
            return self.end(b, status::DEVICE_NOT_THERE, 0, 0, 0);
        };
        if self.faults.hang == Some(op) {
            self.held.push((b.word(8), target));
            return;
        }
        let media = matches!(op, 0x28 | 0x2A);
        if media && !self.inject.is_empty() {
            let (ioc, scsi, sense) = self.inject.remove(0);
            return if scsi == 2 {
                self.check(b, sense)
            } else {
                self.end(b, ioc, scsi, 0, 0)
            };
        }
        let len = b.word(40) as usize;
        match op {
            // Busy.
            0x12 if self.faults.shy => self.end(b, 0, 8, 0, 0),
            0x00 => self.good(b, 0),
            0x12 if cdb[1] == 0 => {
                let n = len.min(96);
                self.reply(b, target, &unit.inquiry[..n]);
            }
            0x12 => match cdb[2] {
                0x00 => self.reply(b, target, &[0, 0, 0, 2, 0x00, 0x80]),
                0x80 => self.reply(b, target, &[0, 0x80, 0, 4, b'S', b'N', b'1', b' ']),
                _ => self.check(b, [5, 0x24, 0]),
            },
            0xA0 => {
                let mut r = [0u8; 16];
                r[3] = 8;
                self.reply(b, target, &r[..len.min(16)]);
            }
            0x9E => {
                let mut r = [0u8; 32];
                r[4..8].copy_from_slice(&(BLOCKS as u32 - 1).to_be_bytes());
                r[8..12].copy_from_slice(&512u32.to_be_bytes());
                self.reply(b, target, &r[..len.min(32)]);
            }
            0x1A => {
                let mut r = [0u8; 24];
                r[0] = 23;
                r[4..7].copy_from_slice(&[0x08, 18, 0x04]);
                self.reply(b, target, &r[..len.min(24)]);
            }
            0x35 if self.faults.refuse_sync => self.check(b, [5, 0x20, 0]),
            0x35 => self.good(b, 0),
            0x3C if cdb[1] == 0x0B => self.reply(b, target, &[0, 0, 0, ECHO as u8]),
            0x3C => {
                let echo = self.echo.clone();
                self.reply(b, target, &echo[..len.min(ECHO)]);
            }
            0x3B => {
                let mut data = self.take(b);
                if !self.passes(target, data.len()) {
                    // Not what happens on the way back, which would undo it.
                    data[1] ^= 0x40;
                }
                self.echo = data;
                self.good(b, len);
            }
            0x28 | 0x2A => {
                let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as usize;
                let n = usize::from(u16::from_be_bytes([cdb[7], cdb[8]]));
                let range = lba * 512..(lba + n) * 512;
                if op == 0x28 {
                    let data = self.disk[range].to_vec();
                    self.reply(b, target, &data);
                } else {
                    let data = self.take(b);
                    self.disk[range].copy_from_slice(&data);
                    self.good(b, len);
                }
            }
            _ => self.check(b, [5, 0x20, 0]),
        }
    }
}

impl CtlRegs {
    /// The chip is reset, and that is both functions.
    fn chip_reset(&self) {
        self.0.dev.lock().chip_reset();
        let peer = self.0.peer.lock().upgrade();
        if let Some(p) = peer {
            p.dev.lock().chip_reset();
        }
    }
}

impl Regs for CtlRegs {
    fn read32(&self, off: u64) -> u32 {
        let d = &mut *self.0.dev.lock();
        if d.faults.gone {
            return u32::MAX;
        }
        match off {
            reg::DOORBELL => d.doorbell(),
            reg::INT_STATUS => d.int,
            reg::REPLY_FIFO => d.posted.pop_front().unwrap_or(u32::MAX),
            reg::DIAGNOSTIC if d.keys == diag::KEYS.len() => d.diag | diag::WRITE_ENABLED,
            reg::DIAGNOSTIC => d.diag,
            _ => 0,
        }
    }
    fn write32(&self, off: u64, val: u32) {
        let mut reset = false;
        {
            let d = &mut *self.0.dev.lock();
            if d.faults.gone {
                return;
            }
            match off {
                reg::DOORBELL => d.ring(val),
                reg::INT_STATUS => d.quiet(),
                reg::INT_MASK => d.mask = val,
                reg::WRITE_SEQUENCE => {
                    d.keys = match diag::KEYS.get(d.keys) {
                        Some(k) if *k == val => d.keys + 1,
                        _ => 0,
                    }
                }
                reg::DIAGNOSTIC => reset = d.diagnostic(val),
                reg::RESET_1078 => reset = val == 7,
                reg::REPLY_FIFO => d.free.push_back(val),
                reg::REQUEST_FIFO | reg::REQUEST_HI_PRI_FIFO if d.state == db::OPERATIONAL => {
                    d.request(val);
                }
                _ => {}
            }
        }
        if reset {
            self.chip_reset();
        }
    }
    fn port_read32(&self, off: u64) -> u32 {
        let d = &mut *self.0.dev.lock();
        if !d.ports {
            u32::MAX
        } else if off == reg::DIAG_RW_DATA {
            let v = d.loaded.get(&d.load_at).copied().unwrap_or(0);
            d.load_at += 4;
            v
        } else {
            0
        }
    }
    fn port_write32(&self, off: u64, val: u32) {
        let d = &mut *self.0.dev.lock();
        match off {
            _ if !d.ports => {}
            reg::DIAG_RW_ADDRESS => d.load_at = val,
            reg::DIAG_RW_DATA if d.diag & diag::RW_ENABLE != 0 => {
                d.loaded.insert(d.load_at, val);
                d.load_at += 4;
            }
            _ => {}
        }
    }
    fn decode_ports(&self, on: bool) {
        self.0.dev.lock().ports = on;
    }
    fn bus_master(&self, on: bool) {
        self.0.dev.lock().master = on;
    }
    fn save(&self) {}
    fn restore(&self) {}
    fn wait(&self, ms: u64, done: &mut dyn FnMut() -> bool) -> bool {
        let deadline = narf_time::Deadline::after_ms(ms.min(PATIENCE_MS));
        narf_scheduler::responsive_spin_until(done, deadline)
    }
}

// ── the driver on the model ───────────────────────────────────────

fn chip(device: u16) -> Model {
    MODELS[MODELS.iter().position(|m| m.device == device).unwrap_or(0)]
}

/// Where a test's adapter pretends to be.
fn place(peer: Option<Arc<Adapter>>) -> Place {
    let pci = narf_bus::PcieAddr::new(0xFFFF, 0xFE, 0x1F, 6);
    Place {
        attachment: Some(Attachment {
            pci,
            pci_id: (0x1000, 0x0054),
            host_no: narf_block::scsi_device::alloc_host_numbers(1),
            host_name: "MPT model",
            proc_name: "mptmodel",
            emulated: false,
            unique_id: 0,
            sysfs_parent: narf_filesystem::sysfs::block_host::pci_path(pci),
        }),
        atto: false,
        chip: peer.as_ref().map_or_else(Chip::new, |p| p.chip()),
        peer,
    }
}

/// A test's adapter. Takes back what it published.
struct Rig {
    c: Arc<Ctl>,
    a: Arc<Adapter>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        for t in self.a.units.targets() {
            self.a.remove_target(t);
        }
    }
}

impl Rig {
    fn new(device: u16) -> Option<Self> {
        Self::with(device, None, |_| {})
    }

    fn with(device: u16, peer: Option<&Self>, set: impl FnOnce(&mut Dev)) -> Option<Self> {
        let model = chip(device);
        let mut dev = Dev::new(model.sas);
        set(&mut dev);
        let c = Arc::new(Ctl {
            dev: IrqSafeSpinLock::new(dev),
            peer: IrqSafeSpinLock::new(Weak::new()),
        });
        if let Some(p) = peer {
            *c.peer.lock() = Arc::downgrade(&p.c);
            *p.c.peer.lock() = Arc::downgrade(&c);
        }
        let regs = Box::new(CtlRegs(Arc::clone(&c)));
        let place = place(peer.map(|p| Arc::clone(&p.a)));
        let a = Adapter::bring_up(regs, model, DmaDevice::coherent(), place).ok()?;
        a.drain_ms.store(PATIENCE_MS, Ordering::Relaxed);
        Some(Self { c, a })
    }

    fn dev<R>(&self, f: impl FnOnce(&mut Dev) -> R) -> R {
        f(&mut self.c.dev.lock())
    }

    fn reset(&self, mild: bool) -> bool {
        let _g = self.a.recovery();
        self.a.host_reset(mild)
    }

    fn host(&self) -> Host {
        Host(Arc::clone(&self.a))
    }

    fn event(&self, code: u8, data: &[u8]) {
        self.dev(|d| d.event(code, data, false, false));
        self.a.process_replies();
    }

    /// What was logged since the last call.
    fn log(&self) -> Vec<Event> {
        self.dev(|d| core::mem::take(&mut d.log))
    }

    fn agreement(&self, target: u32) -> Agreement {
        self.a.agreement(target).unwrap_or(Agreement(0))
    }

    /// Nothing is left over, and memory was only touched when allowed.
    fn is_clean(&self) -> bool {
        self.a.in_flight() == 0
            && self.a.free_slots() == self.a.queue_depth() + 4
            && self.dev(|d| d.trespass) == 0
    }
}

/// The model reaches DMA memory by physical address.
fn dma_is_physical() -> bool {
    narf_io::iommu::mode() != narf_io::iommu::IommuMode::PerDomain
}

macro_rules! rig {
    ($e:expr) => {{
        if !dma_is_physical() {
            return TestResult::Skip("the device model needs physical DMA addresses");
        }
        match $e {
            Some(r) => r,
            None => return TestResult::Fail("bring-up on the model failed"),
        }
    }};
}

fn buffer() -> Option<Arc<DmaBuffer>> {
    narf_io::alloc_coherent(4096, DomainId::DRIVER_1)
        .ok()
        .map(Arc::new)
}

macro_rules! buffer {
    () => {
        match buffer() {
            Some(b) => b,
            None => return TestResult::Fail("alloc"),
        }
    };
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u8)
                .wrapping_mul(31)
                .wrapping_add((i >> 8) as u8 ^ seed)
        })
        .collect()
}

fn read_cmd(target: u32, buf: &Arc<DmaBuffer>, timeout_ms: u64) -> ScsiCmd {
    ScsiCmd::new(target, 0, &[0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0], timeout_ms).with_buffer(
        DataDir::In,
        buf,
        512,
    )
}

fn poll_once<F: Future + ?Sized>(f: &mut Pin<Box<F>>) -> Poll<F::Output> {
    f.as_mut().poll(&mut TaskContext::from_waker(Waker::noop()))
}

const TIMED_OUT: ScsiResult = ScsiResult::host(HostStatus::TimedOut);

fn smoke_mptfusion_model_disk() -> TestResult {
    for device in [DEV_SAS1068, DEV_53C1030, DEV_SAS1078] {
        let r = rig!(Rig::new(device));
        // As many as the controller takes but for those of our own.
        kt_assert_eq!(r.a.queue_depth(), 128 - 10 - 4);
        kt_assert_eq!(r.a.board_name(), "TEST");
        r.a.set_target(0, |t| t.depth = 64);
        let host: Arc<dyn ScsiHost> = Arc::new(r.host());
        kt_assert!(ScsiDisk::attach(Arc::clone(&host), 1, 0).is_err());
        let Ok(disk) = ScsiDisk::attach(host, 0, 0) else {
            return TestResult::Fail("the model's disk did not attach");
        };
        kt_assert_eq!(
            (disk.vendor(), disk.model(), disk.serial()),
            ("MODEL", "DISK", "SN1")
        );
        let b = ScsiBlock::new(disk);
        kt_assert_eq!((b.lba_size(), b.capacity()), (512, BLOCKS as u64));
        // 200 KiB crosses the bounce size three times.
        let w = pattern(3, 400 * 512);
        kt_assert_eq!(b.write(7, 400, &w), Ok(()));
        let mut got = alloc::vec![0u8; w.len()];
        kt_assert_eq!(b.read(7, 400, &mut got), Ok(()));
        kt_assert!(got == w);
        // A unit attention, a reset, a full queue and an abort are retried
        // through; an unrecovered read error is not.
        r.dev(|d| {
            d.inject = alloc::vec![
                (0, 2, [6, 0x29, 0]),
                (status::IOC_TERMINATED, 0, [0; 3]),
                (status::BUSY, 0, [0; 3]),
                (0, 0x28, [0; 3]),
            ];
        });
        kt_assert_eq!(b.read(7, 1, &mut got), Ok(()));
        kt_assert!(r.dev(|d| d.inject.is_empty()));
        r.dev(|d| d.inject = alloc::vec![(0, 2, [3, 0x11, 0])]);
        kt_assert_eq!(b.read(7, 1, &mut got), Err(BlockIoError::DriverError));
        // A cache that cannot be drained must fail the flush.
        kt_assert_eq!(BlockDeviceSync::flush(&b), Ok(()));
        r.dev(|d| d.faults.refuse_sync = true);
        kt_assert_eq!(BlockDeviceSync::flush(&b), Err(BlockIoError::DriverError));
        kt_assert!(r.is_clean());
    }
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_model_disk);

fn smoke_mptfusion_model_timeouts() -> TestResult {
    use Event::{Chip, Task as T, Unit};
    let r = rig!(Rig::new(DEV_SAS1068));
    let buf = buffer!();
    let host = r.host();
    let depth = narf_scheduler::preempt_count();
    // What it takes to end a command, as less and less works.
    for (faults, want) in [
        (Faults::default(), alloc::vec![T(1)]),
        (
            Faults {
                ignore: &[1],
                ..Faults::default()
            },
            alloc::vec![T(1), T(5)],
        ),
        (
            Faults {
                ignore: &[1, 5],
                ..Faults::default()
            },
            alloc::vec![T(1), T(5), T(3)],
        ),
        (
            Faults {
                ignore: &[1, 3, 4, 5],
                ..Faults::default()
            },
            alloc::vec![T(1), T(5), T(3), T(4), Unit],
        ),
        (
            Faults {
                ignore: &[1, 3, 4, 5],
                deaf: true,
                ..Faults::default()
            },
            alloc::vec![T(1), T(5), T(3), T(4), Chip],
        ),
        // No answer to the abort: only a reset of the controller helps, and
        // for SAS that is one of the chip.
        (
            Faults {
                mute: true,
                ..Faults::default()
            },
            alloc::vec![T(1), Chip],
        ),
    ] {
        // A user's command ends in time too, although it goes through the
        // queue: the monitor may be who sent it, so nobody else sees to it.
        for long in [false, true] {
            r.dev(|d| {
                d.faults = Faults {
                    hang: Some(0x28),
                    ..faults
                }
            });
            r.log();
            let c = read_cmd(0, &buf, 10);
            let got = if long {
                host.execute_long(&c)
            } else {
                host.execute(&c)
            };
            drop(c);
            kt_assert_eq!(got, TIMED_OUT);
            kt_assert_eq!(r.log(), want);
            kt_assert_eq!(Arc::strong_count(&buf), 1);
            kt_assert!(r.is_clean());
        }
        // The adapter works again.
        r.dev(|d| d.faults = Faults::default());
        kt_assert_eq!(host.execute(&read_cmd(0, &buf, 1000)).host, HostStatus::Ok);
    }
    // Whoever recovers kept the CPU: a task that took it over could spin for
    // the right to recover.
    kt_assert!(r.dev(|d| d.preempt) > depth);

    // Without a queue for them, task management goes through the doorbell.
    let r = rig!(Rig::with(DEV_53C1030, None, |d| put32(&mut d.facts, 52, 0)));
    r.dev(|d| d.faults.hang = Some(0x28));
    kt_assert_eq!(r.host().execute(&read_cmd(0, &buf, 10)), TIMED_OUT);
    kt_assert_eq!(r.log(), alloc::vec![T(1)]);
    kt_assert!(r.is_clean());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_model_timeouts);

fn smoke_mptfusion_model_queue() -> TestResult {
    let r = rig!(Rig::new(DEV_SAS1068));
    let buf = buffer!();
    let host = r.host();
    // One target takes no more than its depth, all together no more than
    // there are slots, less a few for synchronous commands.
    r.a.set_target(0, |t| t.depth = 5);
    r.dev(|d| {
        d.faults = Faults {
            hang: Some(0x28),
            ignore: &[1],
            ..Faults::default()
        }
    });
    let mut held: Vec<_> = (0..6)
        .map(|_| host.submit(read_cmd(0, &buf, 60_000)))
        .collect();
    for f in &mut held {
        kt_assert!(poll_once(f).is_pending());
    }
    kt_assert_eq!(r.a.in_flight(), 5);
    let depth = r.a.queue_depth();
    r.a.set_target(0, |t| t.depth = u16::MAX);
    held.extend((0..depth).map(|_| host.submit(read_cmd(0, &buf, 60_000))));
    for f in &mut held {
        kt_assert!(poll_once(f).is_pending());
    }
    kt_assert_eq!((r.a.in_flight(), r.a.free_slots()), (depth, 4));
    // A synchronous command does not depend on the queue's.
    let ready = ScsiCmd::new(0, 0, &[0; 6], 1000);
    kt_assert_eq!(host.execute(&ready).host, HostStatus::Ok);

    // Dropping a submission asks for an abort but frees nothing the device
    // may still write to.
    r.log();
    let pinned = Arc::strong_count(&buf);
    let gone = held.remove(0);
    drop(gone);
    kt_assert_eq!((r.a.in_flight(), r.a.free_slots()), (depth, 4));
    // The future's own reference went; the slot's stayed.
    kt_assert_eq!(Arc::strong_count(&buf), pinned - 1);
    // The monitor aborts it; the reset that takes ends the rest.
    r.dev(|d| d.faults.ignore = &[1, 3, 4, 5]);
    r.a.recover_overdue();
    kt_assert_eq!(r.log().last(), Some(&Event::Unit));
    r.dev(|d| d.faults = Faults::default());
    let ended = held
        .iter_mut()
        .map(poll_once)
        .filter(|p| *p == Poll::Ready(ScsiResult::host(HostStatus::Reset)))
        .count();
    kt_assert_eq!(ended, depth - 1);
    // Those that had to wait were sent instead.
    drop(held);
    r.a.process_replies();
    r.a.sweep();
    kt_assert_eq!(Arc::strong_count(&buf), 1);
    kt_assert!(r.is_clean());

    // Scatter-gather: pieces enough for chains arrive in order.
    let n = r.a.max_segments().min(8);
    let w = pattern(9, n * 512);
    r.dev(|d| d.disk[..n * 512].copy_from_slice(&w));
    let segs = (0..n as u64 * 8)
        .map(|i| Segment {
            dma: buf.dma_addr_at((n as u64 * 8 - 1 - i) * 64).raw(),
            len: 64,
        })
        .collect();
    let c = ScsiCmd::new(0, 0, &[0x28, 0, 0, 0, 0, 0, 0, 0, n as u8, 0], 1000).with_data(
        DataDir::In,
        segs,
        Payload::Buffer(Arc::clone(&buf)),
    );
    kt_assert_eq!(host.execute(&c).host, HostStatus::Ok);
    // SAFETY: the command completed; the buffer is ours again.
    let got = unsafe { core::slice::from_raw_parts(buf.cpu_ptr::<u8>(), n * 512) };
    kt_assert!(got.rchunks(64).eq(w.chunks(64)));
    // More pieces than there is room for are refused, not cut short.
    let segs = (0..=r.a.max_segments() as u64)
        .map(|_| Segment {
            dma: buf.dma_addr().raw(),
            len: 4,
        })
        .collect();
    let c = ScsiCmd::new(0, 0, &[0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0], 1000).with_data(
        DataDir::In,
        segs,
        Payload::Buffer(Arc::clone(&buf)),
    );
    kt_assert_eq!(host.execute(&c).host, HostStatus::Offline);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_model_queue);

fn smoke_mptfusion_model_power() -> TestResult {
    let buf = buffer!();
    for device in [DEV_SAS1068E, DEV_53C1030] {
        let r = rig!(Rig::new(device));
        r.a.first_scan();
        kt_assert_eq!(r.a.units.targets(), alloc::vec![0]);
        let host = r.host();
        let mut hung = host.submit(read_cmd(0, &buf, 60_000));
        // A command that does not end keeps the machine awake.
        r.dev(|d| d.faults.hang = Some(0x28));
        kt_assert!(poll_once(&mut hung).is_pending());
        kt_assert!(r.a.quiesce(Gate::Suspended).is_err());
        kt_assert_eq!(r.a.hw.lock().gate, Gate::Open);
        drop(hung);
        r.a.recover_overdue();
        r.a.sweep();
        r.dev(|d| d.faults = Faults::default());
        // So does a cache that cannot be drained.
        r.dev(|d| d.faults.refuse_sync = true);
        kt_assert!(r.a.quiesce(Gate::Suspended).is_err());
        r.dev(|d| d.faults.refuse_sync = false);

        r.dev(|d| d.ops.clear());
        kt_assert!(r.a.quiesce(Gate::Suspended).is_ok());
        kt_assert_eq!(r.dev(|d| d.ops.clone()), alloc::vec![0x35]);
        kt_assert_eq!(r.dev(|d| (d.state, d.master)), (db::READY, false));
        kt_assert_eq!(
            host.execute(&read_cmd(0, &buf, 100)).host,
            HostStatus::Offline
        );
        let mut waiting = host.submit(read_cmd(0, &buf, 1000));
        kt_assert!(poll_once(&mut waiting).is_pending());
        kt_assert_eq!(r.a.in_flight(), 0);
        // The power was off.
        r.dev(|d| {
            d.forget();
            d.state = db::READY;
            d.diag = 0;
        });
        r.a.resume();
        kt_assert_eq!(r.a.hw.lock().gate, Gate::Open);
        kt_assert!(poll_once(&mut waiting).is_pending());
        r.a.process_replies();
        kt_assert_eq!(
            poll_once(&mut waiting),
            Poll::Ready(ScsiResult::host(HostStatus::Ok))
        );
        kt_assert!(r.is_clean());

        // A command that never ends keeps a shutdown from no disk's cache.
        r.dev(|d| {
            d.faults.hang = Some(0x28);
            d.ops.clear();
        });
        let mut hung = host.submit(read_cmd(0, &buf, 60_000));
        kt_assert!(poll_once(&mut hung).is_pending());
        kt_assert!(r.a.quiesce(Gate::Closed).is_ok());
        kt_assert_eq!(r.dev(|d| d.ops.clone()), alloc::vec![0x28, 0x35]);
        kt_assert_eq!(
            poll_once(&mut hung),
            Poll::Ready(ScsiResult::host(HostStatus::Reset))
        );
        kt_assert_eq!(
            host.execute(&read_cmd(0, &buf, 10)).host,
            HostStatus::Offline
        );
        kt_assert!(r.is_clean());
    }
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_model_power);

fn smoke_mptfusion_model_faults() -> TestResult {
    let buf = buffer!();
    let r = rig!(Rig::new(DEV_SAS1068));
    let host = r.host();
    let read = || host.execute(&read_cmd(0, &buf, 1000)).host;
    let mut hung = host.submit(read_cmd(0, &buf, 60_000));
    r.dev(|d| d.faults.hang = Some(0x28));
    kt_assert!(poll_once(&mut hung).is_pending());
    r.log();
    // Its firmware crashed: the monitor sees to that, and what was under way
    // is tried again.
    r.dev(|d| {
        d.faults = Faults::default();
        d.state = db::FAULT | 0x1234;
    });
    r.a.check_health();
    kt_assert_eq!(r.log(), alloc::vec![Event::Chip]);
    kt_assert_eq!(
        poll_once(&mut hung),
        Poll::Ready(ScsiResult::host(HostStatus::Reset))
    );
    kt_assert_eq!(read(), HostStatus::Ok);
    // No answer to a question of the driver's own.
    r.dev(|d| d.faults.mute_pages = true);
    kt_assert_eq!(r.a.board_name(), "");
    // The frame is left alone until the controller is done with it.
    let ask = || {
        r.a.exchange(OwnFrame::Base, &mpi::Request::new(func::CONFIG, 32), 10)
    };
    kt_assert!(matches!(ask(), Err(Lost::TimedOut)));
    r.dev(|d| d.faults.mute_pages = false);
    kt_assert!(matches!(ask(), Err(Lost::TimedOut)));
    kt_assert!(r.reset(true));
    kt_assert_eq!(r.a.board_name(), "TEST");

    // It does not come back. Nothing hangs, and it touches no memory.
    r.dev(|d| {
        d.faults.broken = true;
        d.state = db::FAULT;
    });
    r.a.check_health();
    kt_assert_eq!(r.a.hw.lock().gate, Gate::Dead);
    kt_assert!(!r.dev(|d| d.master));
    kt_assert_eq!(read(), HostStatus::Offline);
    // The user may try again.
    r.dev(|d| d.faults.broken = false);
    kt_assert!(host.reset(0, narf_block::scsi_device::ResetScope::Host));
    kt_assert_eq!(read(), HostStatus::Ok);
    kt_assert!(r.is_clean());
    // Pulled out.
    r.dev(|d| d.faults.gone = true);
    r.a.check_health();
    kt_assert_eq!(read(), HostStatus::Offline);
    kt_assert!(r.a.quiesce(Gate::Closed).is_ok());

    // One that cannot be brought up in the first place.
    let set = |d: &mut Dev| {
        d.state = db::FAULT;
        d.faults.broken = true;
    };
    kt_assert!(Rig::with(DEV_SAS1068, None, set).is_none());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_model_faults);

/// The two functions of a dual chip are reset together.
fn smoke_mptfusion_model_dual() -> TestResult {
    let buf = buffer!();
    let one = rig!(Rig::new(DEV_53C1030));
    let read = |r: &Rig| r.host().execute(&read_cmd(0, &buf, 1000)).host;
    // The second one was left in a bad way: the first is reset with it.
    let two = rig!(Rig::with(DEV_53C1030, Some(&one), |d| d.state = db::FAULT));
    kt_assert_eq!(one.log(), alloc::vec![Event::Chip]);
    kt_assert_eq!((read(&one), read(&two)), (HostStatus::Ok, HostStatus::Ok));
    for r in [&one, &two] {
        one.log();
        two.log();
        kt_assert!(r.reset(false));
        kt_assert!(one.log().contains(&Event::Chip));
        kt_assert!(two.log().contains(&Event::Chip));
        kt_assert_eq!((read(&one), read(&two)), (HostStatus::Ok, HostStatus::Ok));
    }
    // While one sleeps, a reset of the other leaves it alone.
    kt_assert!(two.a.quiesce(Gate::Suspended).is_ok());
    kt_assert!(one.reset(false));
    kt_assert_eq!(read(&one), HostStatus::Ok);
    two.a.resume();
    kt_assert_eq!((read(&one), read(&two)), (HostStatus::Ok, HostStatus::Ok));
    kt_assert!(one.is_clean() && two.is_clean());
    // They hold each other; the model does not.
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_model_dual);

/// A controller without flash gets its firmware back after a reset.
fn smoke_mptfusion_model_firmware() -> TestResult {
    let buf = buffer!();
    let mut image = pattern(0x33, 0x140);
    for (at, v) in [
        (0x2C, 0x100),
        (0x30, 0x100),
        (0x34, 0x1000),
        (0x38, 0xCAFE),
        (0x3C, 0x5000),
        // The second part.
        (0x108, 0x40),
        (0x10C, 0),
        (0x110, 0x8000),
    ] {
        put32(&mut image, at, v);
    }
    for device in [DEV_53C1030, DEV_SAS1068] {
        let r = rig!(Rig::with(device, None, |d| {
            d.image.clone_from(&image);
            d.facts[23] = 1;
            put32(&mut d.facts, 48, image.len() as u32);
        }));
        kt_assert!(r.a.chip().firmware().is_some());
        kt_assert!(r.reset(false));
        // The ports, off to begin with, were switched on for it.
        let loaded = r.dev(|d| d.loaded.clone());
        let same = |from: usize, len: usize, to: u32| {
            (0..len)
                .step_by(4)
                .all(|i| loaded.get(&(to + i as u32)) == Some(&image.word(from + i)))
        };
        kt_assert!(same(0, 0x100, 0x1000) && same(0x100, 0x40, 0x8000));
        kt_assert_eq!(loaded.get(&0x5000), Some(&0xCAFE));
        let read = || r.host().execute(&read_cmd(0, &buf, 1000)).host;
        kt_assert_eq!(read(), HostStatus::Ok);
        // It has some of its own after all, and none of ours is wanted.
        r.dev(|d| {
            d.faults.picky = true;
            d.image.clear();
        });
        kt_assert!(r.reset(false));
        kt_assert_eq!(read(), HostStatus::Ok);
    }
    // Both functions of a chip are asked for it, "to prevent IOC from running
    // in degraded mode", and one copy will do.
    let set = |d: &mut Dev| {
        d.image.clone_from(&image);
        d.facts[23] = 1;
        put32(&mut d.facts, 48, image.len() as u32);
    };
    let one = rig!(Rig::with(DEV_53C1030, None, set));
    let two = rig!(Rig::with(DEV_53C1030, Some(&one), set));
    kt_assert_eq!([&one, &two].map(|r| r.dev(|d| d.uploads)), [1, 1]);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_model_firmware);

// ── the parallel bus ──────────────────────────────────────────────

fn smoke_mptfusion_model_negotiation() -> TestResult {
    const ALL: u32 = Agreement::WIDE | Agreement::DT | Agreement::IU | Agreement::QAS;
    let settle = |set: &dyn Fn(&mut Dev)| {
        let r = Rig::with(DEV_53C1030, None, |d| set(d))?;
        r.a.first_scan();
        Some(r)
    };
    let of = |r: &Rig| {
        let a = r.agreement(0);
        (a.0 & ALL, a.period(), a.offset())
    };
    // Everything the best of all worlds has to offer.
    let r = rig!(settle(&|_| {}));
    kt_assert_eq!(of(&r), (ALL, 8, 127));
    kt_assert_eq!(r.agreement(0).rate(), 320_000);
    kt_assert_eq!(r.a.target(0).map(|t| (t.tagged, t.depth)), Some((true, 64)));
    // The bus is reset first, and nobody is asked twice.
    let first = |r: &Rig, e| r.log().iter().position(|x| *x == e);
    kt_assert_eq!(first(&r, Event::Task(4)), Some(0));
    // Replies do not wait long for company any more.
    kt_assert_eq!(r.dev(|d| d.pages[&(1, 1, 0)][8]), 0x10);
    // Not if the settings that may forbid it cannot be read.
    let r2 = rig!(settle(&|d| {
        d.pages.remove(&(3, 2, 0));
    }));
    kt_assert_eq!(first(&r2, Event::Task(4)), None);
    drop(r2);
    // An adapter that does not even answer that is reset.
    let r2 = rig!(settle(&|d| d.faults.mute = true));
    let log = r2.log();
    let i = log.iter().position(|e| *e == Event::Task(4)).unwrap_or(0);
    kt_assert!(log[i..].contains(&Event::Unit));
    drop(r2);
    // After a reset of the adapter all of that is gone, and done again.
    kt_assert!(r.reset(false));
    kt_assert_eq!(r.dev(|d| d.agreed.get(&0).copied()), None);
    r.a.service();
    kt_assert_eq!(of(&r), (ALL, 8, 127));
    kt_assert_eq!(r.dev(|d| d.agreed.get(&0).map(|a| a & ALL)), Some(ALL));
    // A disk that goes leaves a slow bus to its successor.
    r.dev(|d| d.units.clear());
    kt_assert!(!r.a.scan_target(0));
    kt_assert_eq!(r.dev(|d| d.agreed.get(&0).copied()), Some(0));
    kt_assert!(r.a.units.targets().is_empty());

    // Cables that are not that good. Small transfers may pass where large
    // ones do not.
    for (cable, want) in [
        (
            (|a, _| !a.has(Agreement::IU)) as fn(Agreement, usize) -> bool,
            (Agreement::WIDE | Agreement::DT | Agreement::QAS, 9, 127),
        ),
        (
            |a, len| len < 100 || a.period() >= 0x0B || a.offset() == 0,
            (Agreement::WIDE | Agreement::DT, 0x0B, 127),
        ),
        (|a, _| !a.has(Agreement::WIDE), (Agreement::QAS, 10, 127)),
        (|a, _| a.offset() == 0, (Agreement::WIDE, 0, 0)),
    ] {
        let r = rig!(settle(&|d| d.cable = cable));
        let (flags, period, offset) = of(&r);
        kt_assert_eq!(offset, want.2);
        // Whatever is left switched on without a clock does nothing, and there
        // is no period.
        if offset != 0 {
            kt_assert_eq!((flags, period), (want.0, want.1));
        } else {
            kt_assert_eq!(flags & Agreement::WIDE, want.0);
        }
        kt_assert_eq!(r.a.units.targets(), alloc::vec![0]);
        kt_assert!(r.is_clean());
    }

    // What adapter, settings and target say counts before that.
    let r = rig!(settle(&|d| d.units[0].inquiry[56] = 4));
    kt_assert_eq!(of(&r), (Agreement::WIDE | Agreement::DT, 9, 127));
    let r = rig!(settle(&|d| d.units[0].inquiry[2] = 2));
    kt_assert_eq!(of(&r).1, 8);
    let r = rig!(settle(&|d| {
        d.units[0].inquiry[2] = 2;
        d.units[0].inquiry[56] = 0;
    }));
    kt_assert_eq!(of(&r), (Agreement::WIDE, 10, 127));
    // An old one that knows no clock.
    let r = rig!(settle(&|d| {
        d.units[0].inquiry[2] = 1;
        d.units[0].inquiry[7] = 0;
        d.units[0].inquiry[56] = 0;
    }));
    kt_assert_eq!(of(&r).2, 0);
    // One without quick arbitration keeps those after it from using that.
    let r = rig!(settle(&|d| {
        for id in 1..3 {
            let mut u = Unit::new(id, 0);
            u.inquiry[56] = if id == 1 { 5 } else { 7 };
            d.units.push(u);
        }
    }));
    kt_assert_eq!(
        [0, 1, 2].map(|id| r.agreement(id).has(Agreement::QAS)),
        [true, false, false]
    );
    kt_assert_eq!([1, 2].map(|id| r.agreement(id).period()), [8, 8]);
    let r = rig!(settle(&|d| d.units[0].inquiry[7] = 0));
    kt_assert_eq!(of(&r).1, 0xFF);
    kt_assert_eq!(r.a.target(0).map(|t| (t.tagged, t.depth)), Some((false, 1)));
    // Single-ended signals.
    let r = rig!(settle(&|d| {
        if let Some(p) = d.pages.get_mut(&(3, 0, 0)) {
            p[8] = 2;
        }
    }));
    kt_assert_eq!((of(&r).0 & Agreement::DT, of(&r).1), (0, 0x0C));
    // The board's settings: ten megahertz, narrow.
    let r = rig!(settle(&|d| {
        if let Some(p) = d.pages.get_mut(&(3, 2, 0)) {
            put32(p, 12, 0x10 << 16 | 0x19 << 8 | 10);
        }
    }));
    kt_assert_eq!((of(&r).0 & Agreement::WIDE, of(&r).1), (0, 0x19));

    // An enclosure processor is announced to the RAID firmware, once.
    let r = rig!(settle(&|d| {
        let mut u = Unit::new(6, 3);
        u.inquiry[44..50].copy_from_slice(b"SAF-TE");
        d.units.push(u);
    }));
    let told = r
        .dev(|d| d.pages.get(&(1, 4, 6)).cloned())
        .unwrap_or_default();
    kt_assert_eq!((told.len(), told.byte(4), told.word(8)), (12, 1, 6));
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 6]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mptfusion",
    smoke_mptfusion_model_negotiation
);

/// The members of a volume are validated with the RAID engine stopped.
fn smoke_mptfusion_model_spi_raid() -> TestResult {
    let r = rig!(Rig::with(DEV_53C1030, None, |d| {
        raid(d, 0, 2, 1);
        d.units.push(Unit::new(MEMBER | 1, 0));
        // What the engine thinks of being stopped does not matter.
        d.faults.refuse_raid = true;
    }));
    r.a.first_scan();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, MEMBER | 1]);
    kt_assert_eq!(r.host().address(MEMBER | 1), (1, 2));
    // The volume is the firmware's business.
    kt_assert!(r.dev(|d| d.asked.iter().all(|a| a.0 == 2)));
    kt_assert!(r.agreement(MEMBER | 1).has(Agreement::DT));
    let stops: Vec<_> = r
        .log()
        .into_iter()
        .filter(|e| matches!(e, Event::Raid(_)))
        .collect();
    kt_assert_eq!(stops, alloc::vec![Event::Raid(6), Event::Raid(7)]);
    // A replaced disk is looked at anew.
    r.dev(|d| d.asked.clear());
    r.event(event::INTEGRATED_RAID, &[0, 0, 9, 1]);
    r.a.service();
    kt_assert!(r.dev(|d| !d.asked.is_empty()));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_model_spi_raid);

/// Give the controller RAID firmware, a volume at `id`, and its one member,
/// the disk `num` at `member`.
fn raid(d: &mut Dev, id: u8, member: u8, num: u8) {
    put16(&mut d.facts, 30, 0x0700);
    let mut p = page(1, 2, 20);
    p[8] = 1;
    p[12] = id;
    d.pages.insert((1, 2, 0), p);
    let mut p = page(1, 3, 12);
    p[4] = 1;
    p[8] = member;
    p[11] = num;
    d.pages.insert((1, 3, 0), p);
    let mut p = page(8, 0, 44);
    p[8] = 1;
    p[36] = 1;
    p[43] = num;
    d.pages.insert((8, 0, id.into()), p);
}

// ── serial attached SCSI ──────────────────────────────────────────

fn device_event(target: u16, reason: u8) -> [u8; 24] {
    let mut e = [0u8; 24];
    put16(&mut e, 0, target);
    e[2] = reason;
    put32(&mut e, 8, SSP_TARGET);
    e
}

fn smoke_mptfusion_model_hot_plug() -> TestResult {
    let buf = buffer!();
    let r = rig!(Rig::with(DEV_SAS1068, None, |d| {
        d.devices.push((3, SSP_TARGET));
        // An expander's own processor takes no commands.
        d.devices.push((4, 0));
        d.units.push(Unit::new(3, 0));
    }));
    r.a.first_scan();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 3]);
    // Replies do not wait long for company any more.
    kt_assert_eq!(r.dev(|d| d.pages[&(1, 1, 0)][8]), 0x10);
    kt_assert_eq!(r.a.target(3).map(|t| (t.tagged, t.depth)), Some((true, 64)));

    // One more.
    r.dev(|d| {
        d.devices.push((5, SSP_TARGET));
        d.units.push(Unit::new(5, 0));
    });
    r.event(event::SAS_DEVICE_STATUS, &device_event(5, 3));
    r.a.service();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 3, 5]);

    // One less: its commands end at once, and the controller hears that.
    let host = r.host();
    r.dev(|d| d.faults.hang = Some(0x28));
    let mut hung = host.submit(read_cmd(3, &buf, 60_000));
    kt_assert!(poll_once(&mut hung).is_pending());
    r.log();
    r.dev(|d| d.devices.retain(|d| d.0 != 3));
    r.dev(|d| d.event(event::SAS_DEVICE_STATUS, &device_event(3, 4), true, false));
    r.a.process_replies();
    kt_assert_eq!(
        host.execute(&read_cmd(3, &buf, 1000)).host,
        HostStatus::NoConnect
    );
    r.a.service();
    kt_assert_eq!(
        poll_once(&mut hung),
        Poll::Ready(ScsiResult::host(HostStatus::NoConnect))
    );
    let ack = Event::Ack(event::SAS_DEVICE_STATUS);
    kt_assert_eq!(r.log(), alloc::vec![ack, Event::Task(3)]);
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 5]);
    r.dev(|d| d.faults = Faults::default());
    // It waits for that even if there was no disk for us.
    r.event(event::SAS_DEVICE_STATUS, &device_event(9, 4));
    r.a.service();
    kt_assert_eq!(r.log(), alloc::vec![Event::Task(3)]);
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 5]);

    // More events than there are frames to acknowledge them with.
    r.dev(|d| {
        for _ in 0..20 {
            d.event(event::SAS_PHY_LINK_STATUS, &[0, 0, 5, 0], true, false);
        }
    });
    r.a.process_replies();
    r.a.service();
    kt_assert_eq!(
        r.log(),
        alloc::vec![Event::Ack(event::SAS_PHY_LINK_STATUS); 20]
    );

    // A disk that is busy when it comes, with others still on their way.
    r.dev(|d| {
        d.faults.shy = true;
        d.devices.push((6, SSP_TARGET));
        d.units.push(Unit::new(6, 0));
    });
    r.event(event::SAS_DEVICE_STATUS, &device_event(6, 3));
    r.a.service();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 5]);
    r.event(event::SAS_DISCOVERY, &[1, 0, 0, 0]);
    r.dev(|d| d.faults.shy = false);
    r.event(event::SAS_DISCOVERY, &[0, 0, 0, 0]);
    r.a.service();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 5, 6]);
    kt_assert_eq!(r.a.target(6).map(|t| (t.tagged, t.depth)), Some((true, 64)));

    // Another one, and nothing happens afterwards that would tell: it is
    // asked again when a second has passed.
    r.dev(|d| {
        d.faults.shy = true;
        d.devices.push((7, SSP_TARGET));
        d.units.push(Unit::new(7, 0));
    });
    r.event(event::SAS_DEVICE_STATUS, &device_event(7, 3));
    r.a.service();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 5, 6]);
    r.a.units.unhindered();
    r.a.service();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 5, 6]);
    r.dev(|d| d.faults.shy = false);
    r.a.units.unhindered();
    r.a.service();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 5, 6, 7]);

    // Changes that nobody reported show after a reset.
    r.dev(|d| {
        d.devices = alloc::vec![(0, SSP_TARGET), (3, SSP_TARGET)];
    });
    kt_assert!(r.reset(true));
    r.a.service();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 3]);
    kt_assert_eq!(host.execute(&read_cmd(3, &buf, 1000)).host, HostStatus::Ok);
    // The table of addresses is full of devices long gone.
    r.log();
    r.event(event::PERSISTENT_TABLE_FULL, &[]);
    r.a.service();
    kt_assert_eq!(r.log(), alloc::vec![Event::Clear]);
    kt_assert!(r.is_clean());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_model_hot_plug);

fn smoke_mptfusion_model_sas_raid() -> TestResult {
    let r = rig!(Rig::with(DEV_SAS1068, None, |d| {
        put16(&mut d.facts, 30, 0x0700);
        d.devices.push((3, SSP_TARGET));
        d.units.push(Unit::new(3, 0));
    }));
    r.a.first_scan();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 3]);
    // Disk 3 becomes the member of a new volume.
    r.log();
    r.dev(|d| {
        raid(d, 8, 3, 2);
        d.units[1].target = MEMBER | 2;
        d.units.push(Unit::new(8, 0));
    });
    r.event(event::INTEGRATED_RAID, &[8, 0, 0, 0]);
    r.a.service();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 8, MEMBER | 2]);
    let host = r.host();
    kt_assert_eq!(host.address(0), (0, 0));
    kt_assert_eq!(host.address(8), (1, 8));
    kt_assert_eq!(host.address(MEMBER | 2), (1, 3));
    // Neither the new volume nor its member was reset for that.
    kt_assert!(r.log().is_empty());
    // A page that cannot be read says nothing about what there is.
    for page in [(1, 2), (1, 3), (8, 0)] {
        r.dev(|d| d.faults.broken_page = Some(page));
        r.event(
            event::INTEGRATED_RAID,
            &[8, 0, 3, 0, 0, 0, 0, 0, 1, 0, 0, 0],
        );
        r.a.service();
        kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 8, MEMBER | 2]);
        kt_assert_eq!(r.a.raid.members().first().map(|m| m.volume), Some(Some(8)));
    }
    r.dev(|d| d.faults.broken_page = None);
    // The numbers of disks that went are those of the volume and of its
    // member; they are what was meant to be reset, no more.
    for id in [8, 3] {
        r.event(event::SAS_DEVICE_STATUS, &device_event(id, 4));
        r.a.service();
        kt_assert_eq!(r.log(), alloc::vec![Event::Task(3)]);
        kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 8, MEMBER | 2]);
        kt_assert_eq!(r.a.target(8).map(|t| t.gone), Some(false));
    }
    // A volume takes no aborts.
    let buf = buffer!();
    r.dev(|d| d.faults.hang = Some(0x28));
    kt_assert_eq!(host.execute(&read_cmd(8, &buf, 10)), TIMED_OUT);
    kt_assert_eq!(r.log(), alloc::vec![Event::Task(5)]);
    r.dev(|d| d.faults.hang = None);
    // A full queue of the member is one of the volume.
    for _ in 0..11 {
        r.event(event::QUEUE_FULL, &[3, 0, 20, 0]);
        r.a.set_target(8, |t| t.full.seen_ns = 0);
        r.a.service();
    }
    kt_assert_eq!(r.a.target(8).map(|t| t.depth), Some(63));
    kt_assert_eq!(r.a.target(0).map(|t| t.depth), Some(64));

    // The volume fails: it is gone at once.
    if let Some(p) = r.dev(|d| d.pages.get(&(8, 0, 8)).cloned()) {
        let mut p = p;
        p[9] = 2;
        r.dev(|d| d.pages.insert((8, 0, 8), p));
    }
    r.event(
        event::INTEGRATED_RAID,
        &[8, 0, 3, 0, 0, 0, 0, 0, 1, 2, 0, 0],
    );
    kt_assert_eq!(r.a.target(8).map(|t| t.gone), Some(true));
    r.a.service();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, MEMBER | 2]);
    // Its member is in no list then, but has a page.
    r.dev(|d| {
        d.pages.insert((1, 3, 0), page(1, 3, 12));
        let mut p = page(10, 0, 12);
        (p[4], p[7]) = (3, 2);
        d.pages.insert((10, 0, 2), p);
    });
    for broken in [true, false] {
        r.dev(|d| d.faults.broken_page = broken.then_some((10, 0)));
        r.a.units.look_again();
        r.a.service();
        kt_assert_eq!(r.a.units.targets(), alloc::vec![0, MEMBER | 2]);
        kt_assert_eq!(r.a.raid.members().first().map(|m| m.volume), Some(Some(8)));
    }
    // Deleted, it leaves a disk like any other.
    r.dev(|d| {
        d.pages.remove(&(1, 2, 0));
        let mut p = page(1, 2, 20);
        p[8] = 0;
        d.pages.insert((1, 2, 0), p);
        d.pages.remove(&(1, 3, 0));
        d.units[1].target = 3;
    });
    r.event(event::INTEGRATED_RAID, &[3, 0, 6, 2]);
    r.a.service();
    kt_assert_eq!(r.a.units.targets(), alloc::vec![0, 3]);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_model_sas_raid);

/// The controller has commands wait while it sorts its devices out.
fn smoke_mptfusion_model_sas_waits() -> TestResult {
    let buf = buffer!();
    let r = rig!(Rig::new(DEV_SAS1068));
    r.a.first_scan();
    let host = r.host();
    let ok = Poll::Ready(HostStatus::Ok);
    let poll = |f: &mut Pin<Box<_>>| poll_once(f).map(|r: ScsiResult| r.host);
    // While it discovers, nothing is sent.
    r.event(event::SAS_DISCOVERY, &[1, 0, 0, 0]);
    let mut waiting = host.submit(read_cmd(0, &buf, 1000));
    kt_assert!(poll(&mut waiting).is_pending());
    kt_assert_eq!(r.a.in_flight(), 0);
    r.event(event::SAS_DISCOVERY, &[0, 0, 0, 0]);
    kt_assert!(poll(&mut waiting).is_pending());
    r.a.process_replies();
    kt_assert_eq!(poll(&mut waiting), ok);
    // The end of it may go unreported.
    let busy = |on: u8| {
        r.dev(|d| {
            if let Some(p) = d.pages.get_mut(&(0x10, 0, 0)) {
                p[17] = on * 8;
            }
        });
    };
    busy(1);
    r.event(event::SAS_DISCOVERY, &[1, 0, 0, 0]);
    r.a.service();
    let mut waiting = host.submit(read_cmd(0, &buf, 1000));
    kt_assert!(poll(&mut waiting).is_pending());
    busy(0);
    kt_assert_eq!(host.execute(&read_cmd(0, &buf, 1000)).host, HostStatus::Ok);
    kt_assert!(poll(&mut waiting).is_pending());
    r.a.process_replies();
    kt_assert_eq!(poll(&mut waiting), ok);

    // A device that may come back keeps its commands.
    r.dev(|d| {
        d.faults.hang = Some(0x28);
        d.event(event::SAS_DEVICE_STATUS, &device_event(0, 8), false, true);
    });
    r.a.process_replies();
    kt_assert_eq!(r.a.target(0).map(|t| t.delayed), Some(true));
    let mut hung = host.submit(read_cmd(0, &buf, 0));
    kt_assert!(poll(&mut hung).is_pending());
    r.log();
    r.a.recover_overdue();
    kt_assert!(r.log().is_empty() && r.a.in_flight() == 1);
    // Back it is.
    r.event(event::SAS_PHY_LINK_STATUS, &[0, 0x91, 9, 0]);
    r.a.service();
    kt_assert_eq!(r.a.target(0).map(|t| t.delayed), Some(false));
    drop(hung);
    r.a.recover_overdue();
    kt_assert_eq!(r.log(), alloc::vec![Event::Task(1)]);

    // A target that has something to say to all may have dropped commands.
    for forget in [false, true] {
        r.dev(|d| d.faults.forget = forget);
        let mut hung = host.submit(read_cmd(0, &buf, 60_000));
        kt_assert!(poll(&mut hung).is_pending());
        r.log();
        r.event(event::SAS_BROADCAST, &[0, 0, 0, 4]);
        r.a.service();
        if forget {
            kt_assert_eq!(r.log(), alloc::vec![Event::Task(7), Event::Task(2)]);
            kt_assert_eq!(poll(&mut hung), Poll::Ready(HostStatus::Reset));
        } else {
            kt_assert_eq!(r.log(), alloc::vec![Event::Task(7)]);
            kt_assert!(poll(&mut hung).is_pending());
            drop(hung);
            r.a.recover_overdue();
        }
    }
    r.a.sweep();
    kt_assert!(r.is_clean());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_model_sas_waits);

/// The bus lets the driver at an adapter that the BIOS or another kernel has
/// used, for it resets the adapter first.
fn smoke_mptfusion_takes_a_used_adapter() -> TestResult {
    let declared = narf_bus::reset_audit::declaration_of("mptfusion");
    kt_assert_eq!(declared, Some(narf_bus::ResetDeclaration::DriverResets));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mptfusion",
    smoke_mptfusion_takes_a_used_adapter
);

// ── live, on QEMU's device ────────────────────────────────────────

/// A published disk this test may write to: only QEMU's own emulated one.
fn live() -> Option<(Arc<Adapter>, TcbArc<dyn BlockDeviceSync>, u64)> {
    let a = crate::adapters().into_iter().next()?;
    let e = narf_block::block_devices().into_iter().find(|e| {
        e.parent.is_none()
            && e.identity
                .as_ref()
                .is_some_and(|i| i.transport == "scsi" && i.model.starts_with("QEMU"))
    })?;
    let cap = e.dev.capacity();
    (cap >= 4096).then_some((a, e.dev, cap))
}

/// Give the timers and interrupts a moment, as any polled waiter does.
fn pump() {
    let mut first = true;
    narf_scheduler::responsive_spin_until(
        move || !core::mem::replace(&mut first, false),
        narf_time::Deadline::after_ms(5),
    );
}

fn smoke_mptfusion_live_sync_io() -> TestResult {
    let Some((a, d, cap)) = live() else {
        return TestResult::Skip("no QEMU disk behind a Fusion-MPT adapter");
    };
    // The disk's last 300 blocks, restored afterwards.
    let lba = cap - 300;
    let len = 300 * d.lba_size() as usize;
    let mut saved = alloc::vec![0u8; len];
    kt_assert_eq!(d.read(lba, 300, &mut saved), Ok(()));
    let w = pattern(0x5C, len);
    kt_assert_eq!(d.write(lba, 300, &w), Ok(()));
    kt_assert_eq!(d.flush(), Ok(()));
    let mut r = alloc::vec![0u8; len];
    kt_assert_eq!(d.read(lba, 300, &mut r), Ok(()));
    let same = r == w;
    kt_assert_eq!(d.write_fua(lba, 300, &saved), Ok(()));
    kt_assert!(same);
    kt_assert_eq!(d.read(cap, 1, &mut r), Err(BlockIoError::OutOfRange));
    kt_assert_eq!(a.in_flight(), 0);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_live_sync_io);

fn smoke_mptfusion_live_queued_io() -> TestResult {
    let Some((a, d, cap)) = live() else {
        return TestResult::Skip("no QEMU disk behind a Fusion-MPT adapter");
    };
    const N: usize = 24;
    const BLOCKS: u32 = 8;
    let Some(q) = d.queue() else {
        return TestResult::Fail("a SCSI disk must have a queue");
    };
    kt_assert!(q.supports_sg() && q.limits().queue_depth > N as u32);
    let bytes = BLOCKS as usize * d.lba_size() as usize;
    let base = cap - 1024;
    let mut saved = alloc::vec![0u8; N * bytes];
    kt_assert_eq!(d.read(base, (N as u32 * BLOCKS) as u16, &mut saved), Ok(()));
    let mut caps = Vec::new();
    for i in 0..2 * N {
        let Ok(b) = narf_io::alloc_coherent(bytes, DomainId::DRIVER_1) else {
            return TestResult::Fail("alloc");
        };
        let p = pattern(i as u8, bytes);
        // SAFETY: a fresh buffer of `bytes` bytes.
        unsafe { core::ptr::copy_nonoverlapping(p.as_ptr(), b.cpu_mut_ptr::<u8>(), bytes) };
        caps.push(narf_io::register_with_cap(b));
    }
    // All writes at once, then all reads, into the second set of buffers. How
    // many are in flight together is up to QEMU's speed; the model fills the
    // queue.
    let round = |set: usize, op: BlockOp| -> Result<(), &'static str> {
        let mut futs = Vec::new();
        for i in 0..N {
            let buffer = caps[set * N + i].derive().map_err(|_| "derive")?;
            futs.push(q.submit(BlockRequest {
                op,
                lba: base + i as u64 * u64::from(BLOCKS),
                blocks: BLOCKS,
                buffer,
                qos: QosHint::Throughput,
                user_tag: i as u64,
            }));
        }
        let deadline = narf_time::Deadline::after_ms(30_000);
        let mut bad = false;
        while !futs.is_empty() {
            futs.retain_mut(|f| match poll_once(f) {
                Poll::Ready(c) => {
                    bad |= c.result.is_err();
                    false
                }
                Poll::Pending => true,
            });
            if deadline.expired() {
                return Err("queued requests did not complete in 30 s");
            }
            pump();
        }
        if bad {
            Err("a queued request failed")
        } else {
            Ok(())
        }
    };
    let ran = round(0, BlockOp::Write { fua: false }).and_then(|()| round(1, BlockOp::Read));
    let same = (0..N).all(|i| {
        narf_io::resolve_cap(&caps[N + i]).is_some_and(|b| {
            // SAFETY: no request names the buffer any more.
            let got = unsafe { core::slice::from_raw_parts(b.cpu_ptr::<u8>(), bytes) };
            got == &pattern(i as u8, bytes)[..]
        })
    });
    for c in caps {
        narf_io::unregister(c);
    }
    kt_assert_eq!(d.write(base, (N as u32 * BLOCKS) as u16, &saved), Ok(()));
    if let Err(e) = ran {
        return TestResult::Fail(e);
    }
    kt_assert!(same);
    kt_assert_eq!((a.in_flight(), a.free_slots()), (0, a.queue_depth() + 4));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_live_queued_io);

fn smoke_mptfusion_live_discard() -> TestResult {
    let Some((_, d, cap)) = live() else {
        return TestResult::Skip("no QEMU disk behind a Fusion-MPT adapter");
    };
    if !d.supports_trim() {
        return TestResult::Skip("the disk does not deallocate (discard=unmap)");
    }
    let (lba, n) = (cap - 2048, 1024u16);
    let mut saved = alloc::vec![0u8; usize::from(n) * d.lba_size() as usize];
    kt_assert_eq!(d.read(lba, n, &mut saved), Ok(()));
    kt_assert_eq!(d.trim(lba, u64::from(n)), Ok(()));
    kt_assert_eq!(d.write(lba, n, &saved), Ok(()));
    kt_assert_eq!(d.trim(cap - 1, 2), Err(BlockIoError::OutOfRange));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_live_discard);

/// Commands of `SG_IO` and its resets.
fn smoke_mptfusion_live_pass_through() -> TestResult {
    use narf_block::scsi_device::{self, ResetScope, ScsiData};
    let Some((_, d, cap)) = live() else {
        return TestResult::Skip("no QEMU disk behind a Fusion-MPT adapter");
    };
    let Some(unit) = scsi_device::devices()
        .into_iter()
        .find(|u| u.info().proc_name == "mptsas" && u.info().kind == 0)
    else {
        return TestResult::Fail("the disk is not in the SCSI registry");
    };
    kt_assert_eq!(&unit.info().vendor, b"QEMU    ");
    let bs = d.lba_size() as usize;
    let mut want = alloc::vec![0u8; 8 * bs];
    kt_assert_eq!(d.read(cap - 8, 8, &mut want), Ok(()));
    let mut cdb = [0u8; 16];
    cdb[0] = 0x88;
    cdb[2..10].copy_from_slice(&(cap - 8).to_be_bytes());
    cdb[13] = 8;
    let mut got = alloc::vec![0u8; 8 * bs];
    let read = |got: &mut [u8]| unit.execute(&cdb, ScsiData::In(got), 10_000);
    let r = read(&mut got);
    kt_assert_eq!((r.is_good(), r.resid), (true, 0));
    kt_assert!(got == want);
    // A command it does not know, with the sense data for that.
    let r = unit.execute(&[0xC0, 0, 0, 0, 0, 0, 0, 0, 0, 0], ScsiData::None, 10_000);
    let s = r.sense_header().map(|s| (s.key, s.asc));
    kt_assert_eq!((r.status, s), (2, Some((5, 0x20))));
    for scope in [ResetScope::Device, ResetScope::Bus, ResetScope::Host] {
        kt_assert!(unit.reset(scope));
        // The block layer takes the unit attention there may be.
        kt_assert_eq!(d.read(cap - 8, 8, &mut got), Ok(()));
        kt_assert!(got == want);
    }
    let r = read(&mut got);
    kt_assert!(r.is_good() && got == want);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/mptfusion",
    smoke_mptfusion_live_pass_through
);

fn smoke_mptfusion_live_host_reset() -> TestResult {
    let Some((a, d, cap)) = live() else {
        return TestResult::Skip("no QEMU disk behind a Fusion-MPT adapter");
    };
    let mut before = alloc::vec![0u8; 8 * d.lba_size() as usize];
    kt_assert_eq!(d.read(cap - 8, 8, &mut before), Ok(()));
    let g = a.recovery();
    kt_assert!(a.host_reset(true) && a.host_reset(false));
    drop(g);
    // The queues start over; the first command after may see the reset's
    // unit attention, which the disk layer absorbs.
    let mut after = alloc::vec![0u8; before.len()];
    kt_assert_eq!(d.read(cap - 8, 8, &mut after), Ok(()));
    kt_assert!(before == after);
    kt_assert!(a.quiesce(Gate::Suspended).is_ok());
    a.resume();
    kt_assert_eq!(d.read(cap - 8, 8, &mut after), Ok(()));
    kt_assert!(before == after);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/mptfusion", smoke_mptfusion_live_host_reset);
