// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Expected register values follow Linux v6.8 drivers/ata/ata_piix.c and
// drivers/ata/libata-core.c.
// Linux kernel credits: see LICENSES.md.

//! ata_piix smokes: the pure tables, the channel against software drives
//! that can misbehave (QEMU's never do), and live I/O on QEMU's PIIX.

use alloc::boxed::Box;
use narf_lib::tcb_arena::{TcbArc};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_block::scsi_device::{host_status, ScsiData, ScsiResult, ScsiTransport};
use narf_block::{BlockDeviceSync, BlockIoError};
use narf_drivers_storage_core::satl::Satl;
use narf_drivers_storage_core::scsi_cmd::{DataDir, HostStatus, ScsiCmd};
use narf_drivers_storage_core::scsi_disk::{AttachError, ScsiBlock, ScsiDisk, ScsiHost};
use narf_io::DmaDevice;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use crate::channel::{prd_entries, rw_taskfile, Channel, Host};
use crate::chip::{self, Cable, ChannelInfo, Config, DriveTiming, Mode, Model, Slot};
use crate::disk::{Disk, PacketHost, Port};
use crate::id::{self, Id, Modes, SpeedDown, Trouble};
use crate::sff::{bm, er, reg, st, Io};

// ── pure parts ────────────────────────────────────────────────────

struct Space(IrqSafeSpinLock<[u32; 64]>);

impl Space {
    fn new() -> Self {
        Self(IrqSafeSpinLock::new([0; 64]))
    }
}

impl Config for Space {
    fn read32(&self, off: u16) -> u32 {
        self.0.lock()[usize::from(off / 4)]
    }
    fn write32(&self, off: u16, val: u32) {
        self.0.lock()[usize::from(off / 4)] = val;
    }
}

fn smoke_ata_piix_timings() -> TestResult {
    let c = Space::new();
    c.write16(0x40, 0x8000);
    c.write8(0x48, 0x0F);
    let d = |channel, slave, pio, disk| DriveTiming {
        channel,
        slave,
        pio,
        iordy: true,
        disk,
    };
    // PIO 4 on both primary positions: the well-known E3x7.
    chip::set_pio(&c, Model::Ich100, d(0, false, 4, true), 4);
    kt_assert_eq!(c.read16(0x40), 0xE307);
    chip::set_pio(&c, Model::Ich100, d(0, true, 4, false), 4);
    kt_assert_eq!((c.read16(0x40), c.read8(0x44)), (0xE337, 0x0B));
    kt_assert_eq!(c.read8(0x48), 0x0C);
    // The secondary slave shares the slave timing register.
    chip::set_pio(&c, Model::Ich100, d(1, true, 3, true), 3);
    kt_assert_eq!((c.read16(0x42), c.read8(0x44)), (0x4070, 0x9B));
    // UDMA 5 needs the fast clock, UDMA 4 the 66 MHz one, UDMA 2 neither.
    let u = |n| chip::set_dma(&c, Model::Ich100, d(0, false, 4, true), Mode::Udma(n));
    for (n, cycle, clock) in [(5, 1, 0x1000), (4, 2, 1), (3, 1, 1), (2, 2, 0), (0, 0, 0)] {
        u(n);
        kt_assert_eq!(c.read16(0x4A) & 3, cycle);
        kt_assert_eq!(c.read16(chip::IOCFG) & 0x1001, clock);
        kt_assert_eq!(c.read8(0x48) & 1, 1);
    }
    // A PIIX4 has no clock selection.
    let c = Space::new();
    chip::set_dma(&c, Model::Piix33, d(1, true, 4, true), Mode::Udma(2));
    kt_assert_eq!((c.read16(0x4A), c.read8(0x48)), (0x2000, 0x08));
    kt_assert_eq!(c.read32(chip::IOCFG), 0);
    // MWDMA 2 with a slower PIO mode: fast timing for DMA only.
    let c = Space::new();
    chip::set_dma(&c, Model::Piix33, d(0, false, 0, true), Mode::Mwdma(2));
    kt_assert_eq!(c.read16(0x40), 0x630F);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_timings);

fn smoke_ata_piix_chips() -> TestResult {
    kt_assert_eq!(chip::model(0x7111, 0, 0), Some(Model::Piix33));
    kt_assert_eq!(chip::model(0x7111, 0x15AD, 0x1976), Some(Model::PiixVmw));
    kt_assert_eq!(chip::model(0x2828, 0x106B, 0x00A1), Some(Model::Ich8mApple));
    kt_assert_eq!(chip::model(0x2922, 0, 0), None);
    let mut ids: Vec<u16> = chip::IDS.iter().map(|(d, _)| *d).collect();
    ids.sort_unstable();
    ids.dedup();
    kt_assert_eq!(ids.len(), chip::IDS.len());

    // ICH5 in combined mode: the primary channel is parallel.
    let map = Model::Ich5Sata.map_db().map(|db| db.select(6));
    kt_assert_eq!(
        map,
        Some([Slot::Ide, Slot::Ide, Slot::Port(0), Slot::Port(1)])
    );
    let ch = chip::channels(Model::Ich5Sata, map);
    kt_assert_eq!((ch[0].model, ch[0].slave), (Model::Ich100, true));
    kt_assert_eq!((ch[1].model, ch[1].slave), (Model::Ich5Sata, true));
    let two = Model::Ich8Sata2.map_db().map(|db| db.select(0));
    kt_assert!(!chip::channels(Model::Ich8Sata2, two)[0].slave);

    let none = (0, 0, 0);
    kt_assert_eq!(chip::cable(Model::Ich100, 0, 0x10, none), Cable::Pata80);
    kt_assert_eq!(chip::cable(Model::Ich100, 1, 0x10, none), Cable::Pata40);
    kt_assert_eq!(chip::cable(Model::Ich100, 1, 0x80, none), Cable::Pata80);
    kt_assert_eq!(chip::cable(Model::Piix33, 0, !0, none), Cable::Pata40);
    let hp = (0x27DF, 0x103C, 0x30A1);
    kt_assert_eq!(chip::cable(Model::Ich100, 0, 0, hp), Cable::Pata40Short);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_chips);

fn set_word(id: &mut Id, n: usize, v: u16) {
    id[2 * n..2 * n + 2].copy_from_slice(&v.to_le_bytes());
}

fn set_string(id: &mut Id, first: usize, words: usize, s: &str) {
    for i in 0..words {
        let at = |k: usize| s.as_bytes().get(2 * i + k).copied().unwrap_or(b' ');
        set_word(id, first + i, u16::from_be_bytes([at(0), at(1)]));
    }
}

/// IDENTIFY data of a UDMA/100 disk of `sectors`.
fn disk_id(sectors: u32) -> Id {
    let mut id = [0u8; 512];
    set_word(&mut id, 0, 0x0040);
    set_string(&mut id, 10, 10, "SN42");
    set_string(&mut id, 23, 4, "FW1");
    set_string(&mut id, 27, 20, "MODEL DISK");
    set_word(&mut id, 49, 0x0B00);
    set_word(&mut id, 53, 0x0006);
    set_word(&mut id, 60, sectors as u16);
    set_word(&mut id, 61, (sectors >> 16) as u16);
    set_word(&mut id, 63, 0x0007);
    set_word(&mut id, 64, 0x0003);
    set_word(&mut id, 80, 0x00F0);
    set_word(&mut id, 82, 0x1020);
    set_word(&mut id, 83, 0x7400);
    set_word(&mut id, 84, 0x4000);
    set_word(&mut id, 85, 0x1020);
    set_word(&mut id, 88, 0x003F);
    set_word(&mut id, 100, sectors as u16);
    set_word(&mut id, 101, (sectors >> 16) as u16);
    set_word(&mut id, 169, 1);
    id
}

fn packet_id() -> Id {
    let mut id = [0u8; 512];
    set_word(&mut id, 0, 0x85C0);
    set_string(&mut id, 23, 4, "FW2");
    set_string(&mut id, 27, 20, "MODEL CDROM");
    set_word(&mut id, 49, 0x0B00);
    set_word(&mut id, 53, 0x0006);
    set_word(&mut id, 63, 0x0007);
    set_word(&mut id, 64, 0x0003);
    set_word(&mut id, 80, 0x0010);
    set_word(&mut id, 88, 0x0007);
    id
}

fn smoke_ata_piix_identify() -> TestResult {
    let d = disk_id(1000);
    let m = Modes::of_device(&d);
    kt_assert_eq!((m.pio, m.mwdma, m.udma), (0x1F, 0x07, 0x3F));
    kt_assert_eq!(m.best_dma(), Some(Mode::Udma(5)));
    kt_assert_eq!((m.best_pio(), id::major_version(&d)), (4, 7));
    kt_assert_eq!(Mode::Udma(5).xfer(), 0x45);
    kt_assert_eq!((Mode::Mwdma(2).xfer(), Mode::Pio(4).xfer()), (0x22, 0x0C));
    // Without word 64 the old PIO field counts.
    let mut old = [0u8; 512];
    set_word(&mut old, 51, 0x0200);
    kt_assert_eq!(Modes::of_device(&old).pio, 0x07);
    // CHS: the current translation, when valid, else the default one.
    for (w, v) in [(1, 100), (3, 4), (6, 17), (54, 50), (55, 8), (56, 34)] {
        set_word(&mut old, w, v);
    }
    kt_assert_eq!((id::chs(&old), id::sectors(&old)), ((4, 17, 100), 6800));
    set_word(&mut old, 53, 1);
    kt_assert_eq!((id::chs(&old), id::sectors(&old)), ((8, 34, 50), 13600));
    let tf = rw_taskfile(&old, false, false, 34 * 8 * 3 + 34 * 5 + 7, 2);
    kt_assert_eq!(
        tf.map(|t| (t.command, t.device, t.lba, t.count)),
        Some((0x20, 5, 8 | 3 << 8, 2))
    );
    kt_assert!(rw_taskfile(&old, false, false, 13600, 1).is_none());

    let q = |model: &str, fw: &str| {
        let mut i = disk_id(1);
        set_string(&mut i, 27, 20, model);
        set_string(&mut i, 23, 4, fw);
        id::quirks(&i)
    };
    kt_assert!(q("WDC AC11000H", "x").no_dma && !q("WDC AC11000HB", "x").no_dma);
    kt_assert!(q("HITACHI CDR-8335", "").no_dma && !q("HITACHI CDR-8535", "").no_dma);
    kt_assert!(q("SAMSUNG CD-ROM SN-124", "N001").no_dma);
    kt_assert!(!q("SAMSUNG CD-ROM SN-124", "N002").no_dma);
    kt_assert!(q("M88V29ANYTHING", "").no_trim && q("Config  Disk", "").disable);
    kt_assert!(id::glob(b"*ab[cd]*e", b"aabdxe") && !id::glob(b"*ab[cd]*e", b"abab"));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_identify);

fn smoke_ata_piix_commands() -> TestResult {
    let mut d = disk_id(1000);
    let t = |d: &Id, w, dma, lba, n| {
        rw_taskfile(d, w, dma, lba, n).map(|t| (t.command, t.device, t.lba, t.count, t.lba48))
    };
    kt_assert_eq!(
        t(&d, false, true, 0x0ABC_DEF0, 256),
        Some((0xC8, 0x4A, 0xBC_DEF0, 0, false))
    );
    // The last 28-bit sector, and one past it.
    let top = (1 << 28) - 1;
    kt_assert_eq!(t(&d, true, true, top, 1).map(|t| t.0), Some(0xCA));
    kt_assert_eq!(t(&d, true, true, top, 2), Some((0x35, 0x40, top, 2, true)));
    kt_assert_eq!(t(&d, false, false, top, 2).map(|t| t.0), Some(0x24));
    kt_assert_eq!(t(&d, false, true, 0, 257).map(|t| t.0), Some(0x25));
    set_word(&mut d, 83, 0x4000);
    kt_assert_eq!(t(&d, true, true, top, 2), None);

    // No descriptor crosses 64 KiB; a full one reads zero.
    const END: u32 = 1 << 31;
    kt_assert_eq!(
        prd_entries(0x1_0000, 0x1_0000),
        alloc::vec![(0x1_0000, END)]
    );
    kt_assert_eq!(
        prd_entries(0x1_F000, 0x1_0000),
        alloc::vec![(0x1_F000, 0x1000), (0x2_0000, 0xF000 | END)]
    );
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_commands);

fn smoke_ata_piix_speed_down() -> TestResult {
    const S: u64 = 1_000_000_000;
    let ata = Modes {
        pio: 0x1F,
        mwdma: 0x06,
        udma: 0x3F,
    };
    let mut m = ata;
    let mut s = SpeedDown::default();
    for i in 0..3 {
        kt_assert!(!s.record(i * S, Trouble::Bus, &mut m, true));
    }
    // The fourth within ten minutes costs a mode, then the 80-wire ones.
    kt_assert!(s.record(4 * S, Trouble::Bus, &mut m, true));
    kt_assert_eq!(m.udma, 0x1F);
    let mut again =
        |m: &mut Modes, from: u64, t| (0..8).any(|i| s.record((from + i) * S, t, m, true));
    kt_assert!(again(&mut m, 10, Trouble::Timeout));
    kt_assert_eq!(m.udma, 0x07);
    // Still failing: no more DMA.
    kt_assert!(again(&mut m, 20, Trouble::Timeout));
    kt_assert_eq!((m.udma, m.mwdma, m.pio), (0, 0, 0x1F));

    // Errors far apart do not add up.
    let mut m = ata;
    let mut s = SpeedDown::default();
    for i in 0..20 {
        kt_assert!(!s.record(i * 601 * S, Trouble::Bus, &mut m, true));
    }
    kt_assert_eq!(m, ata);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_speed_down);

// ── software drives ───────────────────────────────────────────────

/// What a drive does to a media command.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Mishap {
    /// CRC error on the cable.
    Crc,
    /// Unreadable sector.
    Media,
    /// Never answers.
    Hang,
    /// The bus master reports an error and nothing happens.
    HostBus,
    /// Moves less than asked and reports success.
    Short,
}

struct Drive {
    packet: bool,
    id: Id,
    data: Vec<u8>,
    /// Packet device: sense of the last failed command.
    sense: [u8; 3],
    /// A unit attention or medium state to report first.
    attention: Option<[u8; 3]>,
    medium: bool,
    /// Transfer modes it was told, and the highest it accepts; 0: it hangs
    /// when told one.
    modes: Vec<u8>,
    top_mode: u8,
    regs: [u8; 8],
    status: u8,
    asleep: bool,
}

/// Where a data phase goes.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    /// To the host, from here; the DRQ block size.
    In(Vec<u8>, usize),
    /// From the host to this offset of the medium, this many bytes.
    Out(usize, usize, Vec<u8>),
    Cdb,
    /// A bus-master transfer waits for the engine.
    DmaIn(Vec<u8>),
    DmaOut(usize, usize),
    DmaTrim,
}

struct Bus {
    drives: [Option<Drive>; 2],
    sel: usize,
    hob: [u8; 8],
    phase: Phase,
    bm_cmd: u8,
    bm_status: u8,
    prd: u32,
    mishaps: Vec<Mishap>,
    /// Every command, by device; DMA packets as 0x1A0.
    log: Vec<(usize, u16)>,
    trimmed: Vec<(u64, u16)>,
    resets: usize,
    control: u8,
    irq: bool,
    /// The error that a packet command ends with after its data.
    after_data: u8,
    /// The packet device has more data whenever its reply is over.
    endless: bool,
    /// IDENTIFY DEVICE fails.
    anonymous: bool,
    /// The depth of disabled preemption that the last command came with.
    preempt: u32,
    /// Done while a command that never ends is waited for.
    meanwhile: Option<Box<dyn FnOnce() + Send>>,
}

struct Cable2(Arc<IrqSafeSpinLock<Bus>>);

fn mem<T>(pa: u64) -> *mut T {
    PhysAddr::new(pa).kernel_mut_ptr::<T>()
}

impl Bus {
    fn cur(&mut self) -> Option<&mut Drive> {
        self.drives[self.sel].as_mut()
    }

    fn end(&mut self, error: u8) {
        self.phase = Phase::Idle;
        let error = error | core::mem::take(&mut self.after_data);
        if let Some(d) = self.cur() {
            d.regs[usize::from(reg::ERROR)] = error;
            d.status = st::DRDY | if error != 0 { st::ERR } else { 0 };
        }
        self.irq = true;
        if self.control & 0x02 == 0 {
            self.bm_status |= bm::INTR;
        }
    }

    fn drq(&mut self, phase: Phase) {
        self.phase = phase;
        if let Some(d) = self.cur() {
            d.status = st::DRDY | st::DRQ;
        }
    }

    /// Walk the descriptor table, moving `data` to or from memory. False if
    /// there was more in the table.
    fn walk(&self, data: &mut [u8], to_memory: bool) -> bool {
        let mut done = 0;
        for i in 0..512u64 {
            let at = u64::from(self.prd) + 8 * i;
            // SAFETY: the driver's live descriptor table, in range as the
            // last entry is marked.
            let (addr, n) = unsafe {
                (
                    core::ptr::read_volatile(mem::<u32>(at)),
                    core::ptr::read_volatile(mem::<u32>(at + 4)),
                )
            };
            let len = match n & 0xFFFF {
                0 => 0x1_0000,
                n => n as usize,
            };
            let k = len.min(data.len() - done);
            // SAFETY: the table names the driver's live DMA memory.
            unsafe {
                let m = mem::<u8>(u64::from(addr));
                if to_memory {
                    core::ptr::copy_nonoverlapping(data[done..].as_ptr(), m, k);
                } else {
                    core::ptr::copy_nonoverlapping(m, data[done..].as_mut_ptr(), k);
                }
            }
            done += k;
            if n >> 31 != 0 || done == data.len() {
                return n >> 31 != 0 && k == len;
            }
        }
        false
    }

    fn start_dma(&mut self) {
        let to_memory = self.bm_cmd & bm::TO_MEMORY != 0;
        match core::mem::replace(&mut self.phase, Phase::Idle) {
            Phase::DmaIn(mut v) if to_memory => {
                if !self.walk(&mut v, true) {
                    self.bm_status |= bm::ACTIVE;
                }
                self.end(0);
            }
            Phase::DmaOut(at, len) if !to_memory => {
                let mut v = alloc::vec![0u8; len];
                self.walk(&mut v, false);
                if let Some(d) = self.cur() {
                    d.data[at..at + len].copy_from_slice(&v);
                }
                self.end(0);
            }
            Phase::DmaTrim if !to_memory => {
                let mut v = [0u8; 512];
                self.walk(&mut v, false);
                for e in v.chunks_exact(8) {
                    let e = u64::from_le_bytes(e.try_into().unwrap_or([0; 8]));
                    if e != 0 {
                        self.trimmed.push((e & 0xFFFF_FFFF_FFFF, (e >> 48) as u16));
                    }
                }
                self.end(0);
            }
            other => self.phase = other,
        }
    }

    fn command(&mut self, c: u8) {
        let sel = self.sel;
        let hob = self.hob;
        let Some(d) = self.drives[sel].as_mut() else {
            return;
        };
        let r = d.regs;
        let (packet, feature) = (d.packet, r[1]);
        self.preempt = narf_scheduler::preempt_count();
        d.status = st::BSY;
        self.log.push((
            sel,
            u16::from(c) | u16::from(c == 0xA0 && feature & 1 != 0) << 8,
        ));
        let ext = matches!(c, 0x24 | 0x25 | 0x34 | 0x35);
        let low = u64::from(r[3]) | u64::from(r[4]) << 8 | u64::from(r[5]) << 16;
        let lba = if ext {
            low | u64::from(hob[3]) << 24 | u64::from(hob[4]) << 32
        } else {
            low | u64::from(r[6] & 0xF) << 24
        };
        let count = match (ext, r[2], hob[2]) {
            (false, 0, _) => 256,
            (true, 0, 0) => 65536,
            (true, l, h) => usize::from(l) | usize::from(h) << 8,
            (false, n, _) => usize::from(n),
        };
        if d.asleep {
            return;
        }
        let media = matches!(c, 0x20 | 0x24 | 0x25 | 0x30 | 0x34 | 0x35 | 0xC8 | 0xCA);
        if media {
            let (at, len) = (lba as usize * 512, count * 512);
            if packet || at + len > d.data.len() {
                return self.end(er::IDNF);
            }
            if !self.mishaps.is_empty() {
                match self.mishaps.remove(0) {
                    Mishap::Crc => return self.end(er::ICRC | er::ABRT),
                    Mishap::Media => return self.end(er::UNC),
                    Mishap::Hang => return,
                    Mishap::HostBus => {
                        self.bm_status |= bm::ERR;
                        return;
                    }
                    // The engine is left with part of its table.
                    Mishap::Short => {
                        self.bm_status |= bm::ACTIVE;
                        return self.end(0);
                    }
                }
            }
            let phase = match c {
                0x20 | 0x24 => Phase::In(d.data[at..at + len].to_vec(), 512),
                0x30 | 0x34 => Phase::Out(at, len, Vec::new()),
                0x25 | 0xC8 => Phase::DmaIn(d.data[at..at + len].to_vec()),
                _ => Phase::DmaOut(at, len),
            };
            return self.drq(phase);
        }
        match c {
            0xEC if self.anonymous => self.end(er::ABRT),
            0xEC if !packet => {
                let id = d.id.to_vec();
                self.drq(Phase::In(id, 512))
            }
            0xA1 if packet => {
                let id = d.id.to_vec();
                self.drq(Phase::In(id, 512))
            }
            0xEF if feature == 3 && d.top_mode == 0 => {}
            0xEF if feature == 3 && r[2] <= d.top_mode => {
                d.modes.push(r[2]);
                self.end(0)
            }
            0xEF if feature == 0x02 || feature == 0x82 => {
                let on = u16::from(feature == 0x02) << 5;
                let w = id::word(&d.id, 85) & !(1 << 5);
                set_word(&mut d.id, 85, w | on);
                self.end(0)
            }
            0xE6 => {
                d.asleep = true;
                self.end(0)
            }
            // SMART: its log directory, and whether the drive is failing.
            0xB0 if feature == 0xD5 && r[4..6] == [0x4F, 0xC2] => {
                self.drq(Phase::In(pattern(9, 512), 512))
            }
            0xB0 if feature == 0xDA => {
                (d.regs[4], d.regs[5]) = (0xF4, 0x2C);
                self.end(0)
            }
            // READ NATIVE MAX ADDRESS EXT.
            0x27 => {
                d.regs[3..6].copy_from_slice(&[0x11, 0x22, 0x33]);
                self.hob[3..6].copy_from_slice(&[0x44, 0x55, 0x66]);
                self.end(0)
            }
            // A short read of a log by DMA.
            0x47 => {
                self.bm_status |= bm::ACTIVE;
                self.end(0)
            }
            // Never ends.
            0xF7 => {}
            0x06 if !packet && feature == 1 => self.drq(Phase::DmaTrim),
            0xE0 | 0xE7 | 0xEA if !packet => self.end(0),
            0xA0 if packet => self.drq(Phase::Cdb),
            _ => self.end(er::ABRT),
        }
    }

    fn cdb(&mut self, cdb: &[u8]) {
        let sel = self.sel;
        let Some(d) = self.drives[sel].as_mut() else {
            return;
        };
        let dma = d.regs[1] & 1 != 0;
        let chunk = usize::from(d.regs[4]) | usize::from(d.regs[5]) << 8;
        let fail = |d: &mut Drive, s: [u8; 3]| {
            d.sense = s;
            Some(s[0] << 4)
        };
        let blocks = d.data.len() / 2048;
        let ready = |d: &mut Drive| match d.attention.take() {
            Some(a) => Some(a),
            None if !d.medium => Some([2, 0x3A, 0]),
            None => None,
        };
        let mut reply: Vec<u8> = Vec::new();
        let error = match cdb[0] {
            0x12 => {
                reply = alloc::vec![b' '; 36];
                reply[..8].copy_from_slice(&[5, 0x80, 0, 0x21, 31, 0, 0, 0]);
                reply[8..13].copy_from_slice(b"MODEL");
                reply[16..21].copy_from_slice(b"CDROM");
                None
            }
            0x03 => {
                reply = alloc::vec![0; 18];
                reply[0] = 0x70;
                reply[2] = d.sense[0];
                reply[7] = 10;
                reply[12] = d.sense[1];
                reply[13] = d.sense[2];
                None
            }
            0x00 => ready(d).and_then(|s| fail(d, s)),
            0x25 => match ready(d) {
                Some(s) => fail(d, s),
                None => {
                    reply.extend_from_slice(&(blocks as u32 - 1).to_be_bytes());
                    reply.extend_from_slice(&2048u32.to_be_bytes());
                    None
                }
            },
            0x28 => match ready(d) {
                Some(s) => fail(d, s),
                None => {
                    let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as usize;
                    let n = usize::from(u16::from_be_bytes([cdb[7], cdb[8]]));
                    if lba + n > blocks {
                        fail(d, [5, 0x21, 0])
                    } else {
                        reply = d.data[lba * 2048..(lba + n) * 2048].to_vec();
                        None
                    }
                }
            },
            // READ CD, of the user data in each sector.
            0xBE => {
                let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as usize;
                let n = usize::from(u16::from_be_bytes([cdb[7], cdb[8]]));
                reply = d.data[lba * 2048..(lba + n) * 2048].to_vec();
                None
            }
            _ => fail(d, [5, 0x20, 0]),
        };
        if let Some(e) = error {
            self.end(e | er::ABRT);
        } else if reply.is_empty() {
            self.end(0);
        } else if dma {
            self.drq(Phase::DmaIn(reply));
            if self.bm_cmd & bm::START != 0 {
                self.start_dma();
            }
        } else {
            let alloc_len = match cdb[0] {
                0x12 | 0x03 => usize::from(cdb[4]),
                _ => reply.len(),
            };
            reply.truncate(alloc_len);
            self.offer(reply, chunk);
        }
    }

    /// Offer the next DRQ block of a packet reply.
    fn offer(&mut self, reply: Vec<u8>, chunk: usize) {
        let n = reply.len().min(chunk);
        self.drq(Phase::In(reply, chunk));
        if let Some(d) = self.cur() {
            d.regs[2] = 2;
            d.regs[4] = n as u8;
            d.regs[5] = (n >> 8) as u8;
        }
    }
}

impl Io for Cable2 {
    fn read(&self, r: u8) -> u8 {
        let mut b = self.0.lock();
        if r == reg::STATUS {
            b.irq = false;
        }
        let hob = b.hob[usize::from(r)];
        let old = b.control & 0x80 != 0 && (reg::COUNT..reg::DEVICE).contains(&r);
        match b.cur() {
            None => 0,
            Some(_) if old => hob,
            Some(d) if r == reg::STATUS => d.status,
            Some(d) => d.regs[usize::from(r)],
        }
    }
    fn write(&self, r: u8, v: u8) {
        let mut b = self.0.lock();
        if r == reg::COMMAND {
            return b.command(v);
        }
        if r == reg::DEVICE {
            b.sel = usize::from(v >> 4 & 1);
        }
        if let Some(d) = b.cur() {
            b.hob[usize::from(r)] = core::mem::replace(&mut d.regs[usize::from(r)], v);
        }
        for d in b.drives.iter_mut().flatten() {
            d.regs[usize::from(r)] = v;
        }
    }
    fn alt_status(&self) -> u8 {
        let meanwhile = {
            let mut b = self.0.lock();
            let hung = b.log.last().is_some_and(|(_, c)| *c == 0xF7);
            b.meanwhile.take_if(|_| hung)
        };
        if let Some(f) = meanwhile {
            f();
        }
        self.0.lock().cur().map_or(0, |d| d.status)
    }
    fn control(&self, v: u8) {
        let mut b = self.0.lock();
        let was = core::mem::replace(&mut b.control, v);
        if was & 4 != 0 && v & 4 == 0 {
            b.resets += 1;
            b.phase = Phase::Idle;
            b.sel = 0;
            for d in b.drives.iter_mut().flatten() {
                let (mid, high) = if d.packet { (0x14, 0xEB) } else { (0, 0) };
                d.regs = [0, 1, 1, 1, mid, high, 0, 0];
                d.status = st::DRDY;
                d.asleep = false;
            }
        }
    }
    fn data_in(&self, buf: &mut [u8]) {
        let mut b = self.0.lock();
        let Phase::In(mut v, chunk) = core::mem::replace(&mut b.phase, Phase::Idle) else {
            return;
        };
        let packet = b.cur().is_some_and(|d| d.packet) && v.len() != 512;
        let n = buf.len().min(v.len());
        buf[..n].copy_from_slice(&v[..n]);
        v.drain(..n);
        if v.is_empty() && packet && b.endless {
            v.resize(2048, 0);
        }
        if v.is_empty() {
            b.end(0);
        } else if packet {
            b.offer(v, chunk);
        } else {
            b.drq(Phase::In(v, chunk));
        }
    }
    fn data_out(&self, buf: &[u8]) {
        let mut b = self.0.lock();
        match core::mem::replace(&mut b.phase, Phase::Idle) {
            Phase::Cdb => b.cdb(buf),
            Phase::Out(at, len, mut v) => {
                v.extend_from_slice(buf);
                if v.len() < len {
                    b.phase = Phase::Out(at, len, v);
                    return;
                }
                if let Some(d) = b.cur() {
                    d.data[at..at + len].copy_from_slice(&v[..len]);
                }
                b.end(0);
            }
            other => b.phase = other,
        }
    }
    fn has_dma(&self) -> bool {
        true
    }
    fn dma_command(&self) -> u8 {
        self.0.lock().bm_cmd
    }
    fn set_dma_command(&self, v: u8) {
        let mut b = self.0.lock();
        b.bm_cmd = v;
        if v & bm::START != 0 {
            b.start_dma();
        } else {
            b.bm_status &= !bm::ACTIVE;
        }
    }
    fn dma_status(&self) -> u8 {
        self.0.lock().bm_status
    }
    fn set_dma_status(&self, v: u8) {
        self.0.lock().bm_status &= !(v & (bm::INTR | bm::ERR));
    }
    fn set_prd(&self, table: u32) {
        self.0.lock().prd = table;
    }
}

const SECTORS: usize = 1024;

fn drive(packet: bool) -> Drive {
    let data = (0..SECTORS * 512).map(|i| (i / 512 + i) as u8).collect();
    Drive {
        packet,
        id: if packet {
            packet_id()
        } else {
            disk_id(SECTORS as u32)
        },
        data,
        sense: [0; 3],
        attention: None,
        medium: true,
        modes: Vec::new(),
        top_mode: 0x47,
        regs: [0; 8],
        status: st::DRDY,
        asleep: false,
    }
}

type Shared = Arc<IrqSafeSpinLock<Bus>>;

fn rig(drives: [Option<Drive>; 2]) -> Option<(Shared, Arc<Channel>)> {
    let bus = Arc::new(IrqSafeSpinLock::new(Bus {
        drives,
        sel: 0,
        hob: [0; 8],
        phase: Phase::Idle,
        bm_cmd: 0,
        bm_status: 0,
        prd: 0,
        mishaps: Vec::new(),
        log: Vec::new(),
        trimmed: Vec::new(),
        resets: 0,
        control: 0,
        irq: false,
        after_data: 0,
        endless: false,
        anonymous: false,
        preempt: 0,
        meanwhile: None,
    }));
    let host = Arc::new(Host::new(Box::new(Space::new()), 0, DmaDevice::coherent()));
    let info = ChannelInfo {
        model: Model::Ich100,
        slave: true,
    };
    let ch = Channel::new(
        host,
        0,
        info,
        Cable::Pata80,
        true,
        Box::new(Cable2(Arc::clone(&bus))),
    )
    .ok()?;
    ch.engine.__set_time_divisor_for_test(200);
    ch.scan();
    Some((bus, Arc::new(ch)))
}

/// The model reaches DMA memory by physical address below 4 GiB.
fn dma_is_physical() -> bool {
    narf_io::iommu::mode() != narf_io::iommu::IommuMode::PerDomain
}
const SKIP: TestResult = TestResult::Skip("the drive model needs physical DMA addresses");

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            (i as u8)
                .wrapping_mul(31)
                .wrapping_add((i >> 8) as u8 ^ seed)
        })
        .collect()
}

fn smoke_ata_piix_model_disk() -> TestResult {
    if !dma_is_physical() {
        return SKIP;
    }
    let Some((bus, ch)) = rig([Some(drive(false)), None]) else {
        return TestResult::Fail("channel setup failed");
    };
    let Some(d) = Disk::new(&ch, 0) else {
        return TestResult::Fail("the model's disk was not found");
    };
    kt_assert!(Disk::new(&ch, 1).is_none() && ch.packet_device(0).is_none());
    kt_assert_eq!((d.lba_size(), d.capacity()), (512, SECTORS as u64));
    kt_assert_eq!(
        (d.facts().model.as_str(), d.facts().serial.as_str()),
        ("MODEL DISK", "SN42")
    );
    kt_assert_eq!(ch.__mode_for_test(0), Some((4, Some(Mode::Udma(5)))));
    kt_assert_eq!(bus.lock().drives[0].as_ref().map(|d| d.modes.clone()), {
        Some(alloc::vec![0x45])
    });

    // 150 KiB is three commands.
    let w = pattern(3, 300 * 512);
    kt_assert_eq!(d.write(5, 300, &w), Ok(()));
    let mut r = alloc::vec![0u8; w.len()];
    kt_assert_eq!(d.read(5, 300, &mut r), Ok(()));
    kt_assert!(r == w);
    kt_assert_eq!(d.read(1023, 2, &mut r), Err(BlockIoError::OutOfRange));
    kt_assert_eq!(
        d.read(0, 2, &mut r[..512]),
        Err(BlockIoError::BufferTooSmall)
    );

    // The cache is drained with the 48-bit form, FUA by a drain behind it.
    bus.lock().log.clear();
    kt_assert_eq!(d.write_fua(0, 1, &w), Ok(()));
    kt_assert_eq!(bus.lock().log.clone(), alloc::vec![(0, 0xCA), (0, 0xEA)]);
    kt_assert!(d.supports_trim());
    kt_assert_eq!(d.trim(3, 900), Ok(()));
    kt_assert_eq!(bus.lock().trimmed.clone(), alloc::vec![(3, 900)]);
    kt_assert_eq!(d.trim(200, 900), Err(BlockIoError::OutOfRange));

    // Suspend drains and parks; resume resets and restores the mode.
    bus.lock().log.clear();
    kt_assert_eq!(ch.quiesce(false), Ok(()));
    kt_assert_eq!(bus.lock().log.clone(), alloc::vec![(0, 0xEA), (0, 0xE0)]);
    kt_assert_eq!(d.read(5, 1, &mut r), Err(BlockIoError::DriverError));
    ch.resume();
    kt_assert_eq!(d.read(5, 1, &mut r), Ok(()));
    kt_assert!(r[..512] == w[..512]);
    // Shut down, it takes nothing more.
    kt_assert_eq!(ch.quiesce(true), Ok(()));
    kt_assert_eq!(d.read(5, 1, &mut r), Err(BlockIoError::DriverError));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_model_disk);

fn smoke_ata_piix_model_errors() -> TestResult {
    if !dma_is_physical() {
        return SKIP;
    }
    let Some((bus, ch)) = rig([Some(drive(false)), None]) else {
        return TestResult::Fail("channel setup failed");
    };
    let Some(d) = Disk::new(&ch, 0) else {
        return TestResult::Fail("the model's disk was not found");
    };
    let want = bus.lock().drives[0]
        .as_ref()
        .map(|d| d.data[512..1024].to_vec());
    let mut r = alloc::vec![0u8; 512];
    // A command that has ended is not overdue, whoever failed to notice.
    let resets = bus.lock().resets;
    ch.engine.__set_time_divisor_for_test(0);
    kt_assert_eq!(d.read(1, 1, &mut r), Ok(()));
    kt_assert_eq!(bus.lock().resets, resets);
    ch.engine.__set_time_divisor_for_test(200);
    // Each of these resets the channel and is retried through.
    for m in [Mishap::Crc, Mishap::Hang, Mishap::HostBus, Mishap::Short] {
        let resets = bus.lock().resets;
        bus.lock().mishaps = alloc::vec![m];
        r.fill(0);
        kt_assert_eq!(d.read(1, 1, &mut r), Ok(()));
        kt_assert_eq!(Some(&r), want.as_ref());
        kt_assert_eq!(bus.lock().resets, resets + 1);
    }
    // An unreadable sector is reported at once.
    bus.lock().log.clear();
    bus.lock().mishaps = alloc::vec![Mishap::Media];
    kt_assert_eq!(d.read(1, 1, &mut r), Err(BlockIoError::DriverError));
    kt_assert_eq!(bus.lock().log.clone(), alloc::vec![(0, 0xC8)]);
    // Bus errors that keep coming slow the drive down, never lose data.
    for _ in 0..3 {
        bus.lock().mishaps = alloc::vec![Mishap::Crc; 3];
        kt_assert_eq!(d.read(1, 1, &mut r), Ok(()));
        kt_assert_eq!(Some(&r), want.as_ref());
    }
    let Some((4, Some(Mode::Udma(n)))) = ch.__mode_for_test(0) else {
        return TestResult::Fail("the drive must still run Ultra DMA");
    };
    kt_assert!(n <= 2);
    // One that never works again fails in bounded time, and only its I/O.
    bus.lock().mishaps = alloc::vec![Mishap::Crc; 6];
    kt_assert_eq!(d.read(1, 1, &mut r), Err(BlockIoError::DriverError));
    kt_assert_eq!(d.read(1, 1, &mut r), Ok(()));

    // Another disk in its place after a reset is not this disk.
    if let Some(d) = bus.lock().drives[0].as_mut() {
        set_string(&mut d.id, 10, 10, "OTHER");
    }
    bus.lock().mishaps = alloc::vec![Mishap::Crc];
    kt_assert_eq!(d.write(1, 1, &r), Err(BlockIoError::DeviceRemoved));
    kt_assert!(ch.is_gone(0));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_model_errors);

/// A disk that names another sector size after a reset than it was published
/// with is not the same disk.
fn smoke_ata_piix_model_sector_size() -> TestResult {
    if !dma_is_physical() {
        return SKIP;
    }
    // A size of 1024 bytes in words 117 and 118, and none.
    for words in [512, 0] {
        let Some((bus, ch)) = rig([Some(drive(false)), None]) else {
            return TestResult::Fail("channel setup failed");
        };
        let Some(d) = Disk::new(&ch, 0) else {
            return TestResult::Fail("the model's disk was not found");
        };
        let mut r = alloc::vec![0u8; 512];
        bus.lock().mishaps = alloc::vec![Mishap::Crc];
        kt_assert_eq!(d.read(1, 1, &mut r), Ok(()));
        if let Some(d) = bus.lock().drives[0].as_mut() {
            set_word(&mut d.id, 106, 0x5000);
            set_word(&mut d.id, 117, words);
        }
        bus.lock().mishaps = alloc::vec![Mishap::Crc];
        kt_assert_eq!(d.read(1, 1, &mut r), Err(BlockIoError::DeviceRemoved));
        kt_assert!(ch.is_gone(0));
    }
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_model_sector_size);

fn smoke_ata_piix_model_pio() -> TestResult {
    if !dma_is_physical() {
        return SKIP;
    }
    // A disk that refuses every DMA mode, beside one that takes UDMA 2.
    let mut slow = drive(false);
    slow.top_mode = 0x0C;
    let mut second = drive(false);
    second.top_mode = 0x42;
    set_string(&mut second.id, 10, 10, "SN43");
    let Some((bus, ch)) = rig([Some(slow), Some(second)]) else {
        return TestResult::Fail("channel setup failed");
    };
    kt_assert_eq!(ch.__mode_for_test(0), Some((4, None)));
    kt_assert_eq!(ch.__mode_for_test(1), Some((4, Some(Mode::Udma(2)))));
    let (Some(a), Some(b)) = (Disk::new(&ch, 0), Disk::new(&ch, 1)) else {
        return TestResult::Fail("both disks must be there");
    };
    let (x, y) = (pattern(1, 40 * 512), pattern(2, 40 * 512));
    kt_assert_eq!((a.write(9, 40, &x), b.write(9, 40, &y)), (Ok(()), Ok(())));
    let mut r = alloc::vec![0u8; x.len()];
    kt_assert_eq!(a.read(9, 40, &mut r), Ok(()));
    kt_assert!(r == x);
    kt_assert_eq!(b.read(9, 40, &mut r), Ok(()));
    kt_assert!(r == y);
    let log = bus.lock().log.clone();
    kt_assert!(log.contains(&(0, 0x30)) && log.contains(&(0, 0x20)));
    kt_assert!(log.contains(&(1, 0xCA)) && !log.contains(&(0, 0xC8)));
    // TRIM needs DMA.
    kt_assert!(!a.supports_trim() && b.supports_trim());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_model_pio);

fn smoke_ata_piix_model_give_up() -> TestResult {
    if !dma_is_physical() {
        return SKIP;
    }
    let mute = || {
        let mut d = drive(false);
        d.top_mode = 0;
        d
    };
    // A disk that hangs when told its mode does not cost its neighbour.
    let Some((_, ch)) = rig([Some(mute()), Some(drive(false))]) else {
        return TestResult::Fail("channel setup failed");
    };
    kt_assert!(ch.is_gone(0) && !ch.is_gone(1));
    let Some(d) = Disk::new(&ch, 1) else {
        return TestResult::Fail("the working disk must be there");
    };
    let x = pattern(3, 4 * 512);
    let mut r = alloc::vec![0u8; x.len()];
    kt_assert_eq!((d.write(5, 4, &x), d.read(5, 4, &mut r)), (Ok(()), Ok(())));
    kt_assert!(r == x);
    // Nor do two of them go on for ever.
    let Some((_, ch)) = rig([Some(mute()), Some(mute())]) else {
        return TestResult::Fail("channel setup failed");
    };
    kt_assert!(ch.is_gone(0) && ch.is_gone(1));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_model_give_up);

/// What packet commands report that move less than there is room for, or fail
/// after they moved it.
fn smoke_ata_piix_model_short_packets() -> TestResult {
    if !dma_is_physical() {
        return SKIP;
    }
    let Some((bus, ch)) = rig([None, Some(drive(true))]) else {
        return TestResult::Fail("channel setup failed");
    };
    let host = Arc::new(PacketHost::new(&ch, DmaDevice::coherent()));
    let Ok(cd) = ScsiDisk::attach(host.clone(), 1, 0) else {
        return TestResult::Fail("the model's CD-ROM did not attach");
    };
    let b = ScsiBlock::new(cd);
    let depth = narf_scheduler::preempt_count();
    let mut r = alloc::vec![0u8; 2048];
    kt_assert_eq!(b.read(3, 1, &mut r), Ok(()));
    // One for the channel, one for the bounce buffer: a task that took this
    // CPU over could spin for either.
    kt_assert_eq!(bus.lock().preempt, depth + 2);
    kt_assert_eq!(narf_scheduler::preempt_count(), depth);

    // Data that the drive had some trouble with is data.
    let want = r.clone();
    r.fill(0);
    let recovered = |bus: &Shared| {
        let mut b = bus.lock();
        b.after_data = 1 << 4;
        if let Some(d) = b.drives[1].as_mut() {
            d.sense = [1, 0x17, 1];
        }
    };
    recovered(&bus);
    let reads = bus.lock().log.len();
    kt_assert_eq!(b.read(3, 1, &mut r), Ok(()));
    kt_assert!(r == want);
    // The read and REQUEST SENSE, no second try.
    kt_assert_eq!(bus.lock().log.len(), reads + 2);

    // READ CD of sector 3 into more than it needs: by DMA, which does not
    // tell how much came, and by PIO, which does.
    let Ok(buf) = narf_io::alloc_coherent(8192, DomainId::DRIVER_1) else {
        return TestResult::Fail("alloc");
    };
    let buf = Arc::new(buf);
    for (len, op, resid) in [(2352, 0x1A0, 0), (4096, 0xA0, 2048)] {
        let cdb = [0xBE, 0, 0, 0, 0, 3, 0, 0, 1, 0x10, 0, 0];
        let c = ScsiCmd::new(1, 0, &cdb, 1_000).with_buffer(DataDir::In, &buf, len);
        // SAFETY: no command has the buffer.
        unsafe { core::ptr::write_bytes(buf.cpu_mut_ptr::<u8>(), 0, 8192) };
        let r = host.execute_long(&c);
        kt_assert_eq!((r.host, r.status, r.resid), (HostStatus::Ok, 0, resid));
        kt_assert_eq!(bus.lock().log.last().copied(), Some((1, op)));
        // Other tasks may have run meanwhile.
        kt_assert_eq!(bus.lock().preempt, depth);
        // SAFETY: the command is over.
        let got = unsafe { core::slice::from_raw_parts(buf.cpu_ptr::<u8>(), len) };
        kt_assert!(got[..2048] == want[..] && got[2048..].iter().all(|b| *b == 0));
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/ata_piix",
    smoke_ata_piix_model_short_packets
);

/// A packet command ends although the drive goes on offering data, and the
/// drive works again after it.
fn smoke_ata_piix_model_packet_data_ends() -> TestResult {
    if !dma_is_physical() {
        return SKIP;
    }
    let Some((bus, ch)) = rig([None, Some(drive(true))]) else {
        return TestResult::Fail("channel setup failed");
    };
    let host = PacketHost::new(&ch, DmaDevice::coherent());
    let Ok(buf) = narf_io::alloc_coherent(4096, DomainId::DRIVER_1) else {
        return TestResult::Fail("alloc");
    };
    let buf = Arc::new(buf);
    // READ CD of one sector into room for two goes by PIO.
    let cdb = [0xBE, 0, 0, 0, 0, 3, 0, 0, 1, 0x10, 0, 0];
    let read = || {
        let c = ScsiCmd::new(1, 0, &cdb, 1_000).with_buffer(DataDir::In, &buf, 4096);
        let r = host.execute_long(&c);
        (r.host, r.status, r.resid)
    };
    bus.lock().endless = true;
    let (host_status, status, _) = read();
    kt_assert!(host_status != HostStatus::Ok || status != 0);
    kt_assert!(!ch.is_gone(1));
    bus.lock().endless = false;
    kt_assert_eq!(read(), (HostStatus::Ok, 0, 2048));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/ata_piix",
    smoke_ata_piix_model_packet_data_ends
);

fn smoke_ata_piix_model_cdrom() -> TestResult {
    if !dma_is_physical() {
        return SKIP;
    }
    let Some((bus, ch)) = rig([Some(drive(false)), Some(drive(true))]) else {
        return TestResult::Fail("channel setup failed");
    };
    kt_assert_eq!(
        ch.packet_device(1),
        Some((String::from("MODEL CDROM"), String::from("FW2")))
    );
    let host = Arc::new(PacketHost::new(&ch, DmaDevice::coherent()));
    // The disk is no packet device.
    kt_assert_eq!(
        ScsiDisk::attach(host.clone(), 0, 0).err(),
        Some(AttachError::NoDevice)
    );
    // Power-on attention first, as after every reset.
    let with = |f: &dyn Fn(&mut Drive)| {
        if let Some(d) = bus.lock().drives[1].as_mut() {
            f(d);
        }
    };
    with(&|d| d.attention = Some([6, 0x29, 0]));
    let Ok(cd) = ScsiDisk::attach(host, 1, 0) else {
        return TestResult::Fail("the model's CD-ROM did not attach");
    };
    let b = ScsiBlock::new(Arc::clone(&cd));
    let blocks = (SECTORS / 4) as u64;
    kt_assert_eq!((b.lba_size(), b.capacity()), (2048, blocks));
    kt_assert!(b.is_read_only() && b.topology().removable && b.queue().is_none());
    let want = bus.lock().drives[1]
        .as_ref()
        .map(|d| d.data[4096..4096 + 80 * 2048].to_vec());
    let mut r = alloc::vec![0u8; 80 * 2048];
    kt_assert_eq!(b.read(2, 80, &mut r), Ok(()));
    kt_assert_eq!(Some(&r), want.as_ref());
    // Data by DMA, everything else by PIO.
    let log = bus.lock().log.clone();
    kt_assert!(log.contains(&(1, 0x1A0)) && log.contains(&(1, 0xA0)));
    kt_assert_eq!(b.write(0, 1, &r), Err(BlockIoError::ReadOnly));

    // Another disc: reads fail until the change has been noticed.
    with(&|d| {
        d.attention = Some([6, 0x28, 0]);
        d.data.truncate(100 * 2048);
    });
    kt_assert!(b.read(2, 1, &mut r).is_err());
    kt_assert!(b.read(2, 1, &mut r).is_err());
    cd.poll_medium();
    // Whoever had the old disc open does not get the new one's data.
    kt_assert_eq!(b.capacity(), 0);
    kt_assert!(b.read(2, 1, &mut r).is_err());
    let b = ScsiBlock::new(Arc::clone(&cd));
    kt_assert_eq!((b.capacity(), b.read(2, 1, &mut r)), (100, Ok(())));
    // No disc at all, then one again.
    with(&|d| d.medium = false);
    cd.poll_medium();
    kt_assert_eq!(b.capacity(), 0);
    kt_assert!(b.read(0, 1, &mut r).is_err());
    with(&|d| d.medium = true);
    cd.poll_medium();
    let b = ScsiBlock::new(Arc::clone(&cd));
    kt_assert_eq!((b.capacity(), b.read(99, 1, &mut r)), (100, Ok(())));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_model_cdrom);

/// ATA PASS-THROUGH (16) of `protocol`, asking for the registers.
fn pass(protocol: u8, dir_in: bool, tf: &[(usize, u8)]) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    // CK_COND, the direction, blocks, their number in the count register.
    (cdb[0], cdb[1], cdb[2]) = (0x85, protocol << 1, 0x26 | u8::from(dir_in) << 3);
    for (i, v) in tf {
        cdb[*i] = *v;
    }
    cdb
}

/// The ATA registers in the descriptor of a reply: error, count and LBA with
/// their high halves, device, status.
fn registers(r: &ScsiResult) -> Option<[u8; 12]> {
    let s = &r.sense[..usize::from(r.sense_len)];
    (s.get(8..10)? == [9, 12]).then(|| s.get(10..22)?.try_into().ok())?
}

/// The error and status registers of a command the disk refused: in sense data
/// of the fixed format, unless it was told to use the other one.
fn refusal(r: &ScsiResult) -> Option<(u8, u8)> {
    let s = &r.sense[..usize::from(r.sense_len)];
    (r.host == 0 && r.status == 2 && s.first()? & 0x7F == 0x70)
        .then(|| Some((*s.get(3)?, *s.get(4)?)))?
}

fn smoke_ata_piix_model_pass_through() -> TestResult {
    if !dma_is_physical() {
        return SKIP;
    }
    let mut slow = drive(false);
    slow.top_mode = 0x0C;
    set_string(&mut slow.id, 10, 10, "SN43");
    let Some((bus, ch)) = rig([Some(drive(false)), Some(slow)]) else {
        return TestResult::Fail("channel setup failed");
    };
    let unit = |dev| {
        let port = Port {
            channel: Arc::clone(&ch),
            dev,
        };
        ch.identity(dev).map(|id| Satl::new(port, id))
    };
    let (Some(a), Some(b), Some(d)) = (unit(0), unit(1), Disk::new(&ch, 0)) else {
        return TestResult::Fail("both disks must be there");
    };
    let last = |bus: &Shared| bus.lock().log.last().copied();

    // SCSI reads and writes: by DMA, and by PIO for the disk without.
    let w = pattern(5, 16 * 512);
    let mut r = alloc::vec![0u8; w.len()];
    for (u, dev, write, read) in [(&a, 0, 0xCA, 0xC8), (&b, 1, 0x30, 0x20)] {
        let mut cdb = [0x2A, 0, 0, 0, 0, 7, 0, 0, 16, 0];
        kt_assert!(u.execute(&cdb, ScsiData::Out(&w), 1_000).is_good());
        kt_assert_eq!(last(&bus), Some((dev, write)));
        cdb[0] = 0x28;
        r.fill(0);
        kt_assert!(u.execute(&cdb, ScsiData::In(&mut r), 1_000).is_good());
        kt_assert_eq!(last(&bus), Some((dev, read)));
        kt_assert!(r == w);
    }
    // The block device is the same disk.
    r.fill(0);
    kt_assert_eq!(d.read(7, 16, &mut r), Ok(()));
    kt_assert!(r == w);

    // `smartctl`: a data command, and one that answers in the registers.
    let smart = pass(
        4,
        true,
        &[(4, 0xD5), (6, 1), (10, 0x4F), (12, 0xC2), (14, 0xB0)],
    );
    kt_assert_eq!(
        a.execute(&smart, ScsiData::In(&mut r[..512]), 1_000).host,
        0
    );
    kt_assert!(r[..512] == pattern(9, 512)[..]);
    let status = pass(3, false, &[(4, 0xDA), (10, 0x4F), (12, 0xC2), (14, 0xB0)]);
    let regs = registers(&a.execute(&status, ScsiData::None, 1_000));
    kt_assert_eq!(regs.map(|r| (r[7], r[9])), Some((0xF4, 0x2C)));
    // The high halves of an extended command (EXTEND).
    let mut native = pass(3, false, &[(14, 0x27)]);
    native[1] |= 1;
    let regs = registers(&a.execute(&native, ScsiData::None, 1_000));
    kt_assert_eq!(
        regs.map(|r| [r[5], r[7], r[9], r[4], r[6], r[8]]),
        Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
    );

    // `hdparm -W0`, `-W1`: flushes follow what the cache does now.
    kt_assert!(d.capabilities().volatile_cache && ch.write_cache(0));
    for (sub, on) in [(0x82, false), (0x02, true)] {
        let set = pass(3, false, &[(4, sub), (14, 0xEF)]);
        kt_assert_eq!(a.execute(&set, ScsiData::None, 1_000).host, 0);
        kt_assert_eq!(
            (ch.write_cache(0), d.capabilities().volatile_cache),
            (on, on)
        );
    }

    // What a command that moved less than its table left alone is not what
    // others read before.
    let log = pass(6, true, &[(6, 1), (14, 0x47)]);
    r.fill(0xEE);
    let _ = a.execute(&log, ScsiData::In(&mut r[..512]), 1_000);
    kt_assert!(r[..512].iter().all(|x| *x == 0));

    // A command the disk refuses is no reason for a reset.
    let resets = bus.lock().resets;
    let bad = a.execute(&pass(3, false, &[(14, 0xF1)]), ScsiData::None, 1_000);
    kt_assert_eq!(refusal(&bad), Some((er::ABRT, st::DRDY | st::ERR)));
    kt_assert_eq!(bus.lock().resets, resets);
    // One that never ends is, and the disk goes on.
    let hung = a.execute(&pass(3, false, &[(14, 0xF7)]), ScsiData::None, 100_000);
    kt_assert_eq!(hung.host, host_status::DID_TIME_OUT);
    kt_assert_eq!(bus.lock().resets, resets + 1);
    kt_assert_eq!(d.read(7, 16, &mut r), Ok(()));
    kt_assert!(r == w);

    // A disk put to sleep wakes for the next command, and is no trouble to a
    // suspend.
    for by_block in [true, false] {
        kt_assert_eq!(
            a.execute(&pass(3, false, &[(14, 0xE6)]), ScsiData::None, 1_000)
                .host,
            0
        );
        let resets = bus.lock().resets;
        if by_block {
            kt_assert_eq!(d.read(7, 16, &mut r), Ok(()));
            kt_assert!(r == w);
        } else {
            kt_assert_eq!(ch.quiesce(false), Ok(()));
            kt_assert_eq!(bus.lock().resets, resets);
            let gone = a.execute(&smart, ScsiData::In(&mut r[..512]), 1_000);
            kt_assert_eq!(gone.host, host_status::DID_NO_CONNECT);
            ch.resume();
        }
        kt_assert_eq!(bus.lock().resets, resets + 1);
        kt_assert!(a.execute(&[0; 6], ScsiData::None, 1_000).is_good());
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/ata_piix",
    smoke_ata_piix_model_pass_through
);

/// Neither a user's setting nor their command keeps a cache from the medium.
fn smoke_ata_piix_model_shutdown() -> TestResult {
    if !dma_is_physical() {
        return SKIP;
    }
    let Some((bus, ch)) = rig([Some(drive(false)), None]) else {
        return TestResult::Fail("channel setup failed");
    };
    let port = Port {
        channel: Arc::clone(&ch),
        dev: 0,
    };
    let (Some(a), Some(d)) = (
        ch.identity(0).map(|id| Satl::new(port, id)),
        Disk::new(&ch, 0),
    ) else {
        return TestResult::Fail("the disk must be there");
    };
    let flushes = || {
        let b = bus.lock();
        let flush = |(_, c): &&(usize, u16)| matches!(*c, 0xE7 | 0xEA);
        b.log.iter().filter(flush).count()
    };
    // The cache comes on, and the disk does not say so.
    for (sub, anonymous) in [(0x82, false), (0x02, true)] {
        bus.lock().anonymous = anonymous;
        let set = pass(3, false, &[(4, sub), (14, 0xEF)]);
        kt_assert_eq!(a.execute(&set, ScsiData::None, 1_000).host, 0);
    }
    kt_assert!(ch.write_cache(0));
    bus.lock().anonymous = false;
    kt_assert_eq!((ch.quiesce(false), flushes()), (Ok(()), 1));
    ch.resume();
    let mut r = [0u8; 512];
    kt_assert_eq!(d.read(0, 1, &mut r), Ok(()));

    // The machine goes down during a command that never ends. The wait here
    // is on top of the command's own, so this shutdown cannot win; one from
    // another task finds the channel free once the command was given up.
    ch.__set_quiesce_patience_for_test(20);
    let lost = Arc::new(AtomicBool::new(false));
    let (going, seen) = (Arc::clone(&ch), Arc::clone(&lost));
    bus.lock().meanwhile = Some(Box::new(move || {
        seen.store(going.quiesce(true).is_err(), Ordering::Release);
    }));
    let resets = bus.lock().resets;
    let start = narf_time::monotonic_ns();
    let hung = a.execute(&pass(3, false, &[(14, 0xF7)]), ScsiData::None, u32::MAX);
    kt_assert_eq!(hung.host, host_status::DID_TIME_OUT);
    kt_assert!(lost.load(Ordering::Acquire));
    kt_assert!(narf_time::monotonic_ns() - start < 10_000_000_000);
    kt_assert_eq!(bus.lock().resets, resets + 1);
    // Nothing gets in between.
    kt_assert!(d.read(0, 1, &mut r).is_err());
    kt_assert_eq!((ch.quiesce(true), flushes()), (Ok(()), 2));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_model_shutdown);

// ── live, on QEMU's device ────────────────────────────────────────

/// What this driver published, of QEMU's emulated drives only.
#[cfg(target_arch = "x86_64")]
fn live(name: &str, model: &str) -> Option<TcbArc<dyn BlockDeviceSync>> {
    crate::is_probed().then_some(())?;
    narf_block::block_devices()
        .into_iter()
        .find(|e| {
            e.parent.is_none()
                && e.name.starts_with(name)
                && e.identity.as_ref().is_some_and(|i| i.model.contains(model))
        })
        .map(|e| e.dev)
}

#[cfg(target_arch = "x86_64")]
fn smoke_ata_piix_live_disk() -> TestResult {
    let Some(d) = live("ata", "QEMU HARDDISK") else {
        return TestResult::Skip("no QEMU disk behind a PIIX IDE controller");
    };
    let cap = d.capacity();
    kt_assert!(cap >= 4096);
    // The disk's last 300 sectors, restored afterwards.
    let lba = cap - 300;
    let len = 300 * d.lba_size() as usize;
    let mut saved = alloc::vec![0u8; len];
    kt_assert_eq!(d.read(lba, 300, &mut saved), Ok(()));
    let w = pattern(0xA7, len);
    kt_assert_eq!(d.write(lba, 300, &w), Ok(()));
    kt_assert_eq!(d.flush(), Ok(()));
    let mut r = alloc::vec![0u8; len];
    kt_assert_eq!(d.read(lba, 300, &mut r), Ok(()));
    let same = r == w;
    let trimmed = d.supports_trim().then(|| d.trim(lba, 300));
    kt_assert_eq!(d.write_fua(lba, 300, &saved), Ok(()));
    kt_assert!(same);
    kt_assert!(matches!(trimmed, None | Some(Ok(()))));
    kt_assert_eq!(d.read(cap, 1, &mut r), Err(BlockIoError::OutOfRange));
    // It runs by DMA, and interrupts arrive.
    let by_dma = crate::pci::controllers()
        .iter()
        .flat_map(|c| c.channels.iter())
        .any(|ch| (0..2).any(|i| matches!(ch.__mode_for_test(i), Some((_, Some(_))))));
    kt_assert!(by_dma);
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_live_disk);

/// A reset under a running system loses nothing.
#[cfg(target_arch = "x86_64")]
fn smoke_ata_piix_live_suspend_resume() -> TestResult {
    let Some(d) = live("ata", "QEMU HARDDISK") else {
        return TestResult::Skip("no QEMU disk behind a PIIX IDE controller");
    };
    let mut before = alloc::vec![0u8; 16 * 512];
    kt_assert_eq!(d.read(0, 16, &mut before), Ok(()));
    for c in crate::pci::controllers() {
        for ch in &c.channels {
            kt_assert_eq!(ch.quiesce(false), Ok(()));
        }
        for ch in &c.channels {
            ch.resume();
        }
    }
    let mut after = alloc::vec![0u8; 16 * 512];
    kt_assert_eq!(d.read(0, 16, &mut after), Ok(()));
    kt_assert!(before == after);
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "drivers/storage/ata_piix",
    smoke_ata_piix_live_suspend_resume
);

/// Both kinds of device through the SCSI registry, which `/dev/sg*` serves.
#[cfg(target_arch = "x86_64")]
fn smoke_ata_piix_live_pass_through() -> TestResult {
    use narf_block::scsi_device;
    let Some(d) = live("ata", "QEMU HARDDISK") else {
        return TestResult::Skip("no QEMU disk behind a PIIX IDE controller");
    };
    let find = |kind| {
        scsi_device::devices()
            .into_iter()
            .find(|u| u.info().proc_name == "ata_piix" && u.info().kind == kind)
    };
    let Some(unit) = find(0) else {
        return TestResult::Fail("the disk is not in the SCSI registry");
    };
    kt_assert_eq!(&unit.info().vendor, b"ATA     ");
    let mut want = alloc::vec![0u8; 8 * 512];
    kt_assert_eq!(d.read(0, 8, &mut want), Ok(()));
    let mut got = alloc::vec![0u8; 8 * 512];
    let read = [0x28, 0, 0, 0, 0, 0, 0, 0, 8, 0];
    kt_assert!(unit
        .execute(&read, ScsiData::In(&mut got), 10_000)
        .is_good());
    kt_assert!(got == want);
    // IDENTIFY DEVICE, as `hdparm -I` asks for it.
    let identify = pass(4, true, &[(6, 1), (14, 0xEC)]);
    let r = unit.execute(&identify, ScsiData::In(&mut got[..512]), 10_000);
    kt_assert_eq!(r.host, 0);
    kt_assert_eq!(&got[54..60], b"EQUMH ");
    // A command QEMU's disk does not know ends in an error of the disk's.
    let r = unit.execute(&pass(3, false, &[(14, 0xF1)]), ScsiData::None, 10_000);
    let (error, status) = refusal(&r).unwrap_or_default();
    kt_assert_eq!((error & er::ABRT, status & st::ERR), (er::ABRT, st::ERR));

    if let Some(cd) = find(5) {
        let mut inquiry = [0u8; 36];
        let r = cd.execute(&[0x12, 0, 0, 0, 36, 0], ScsiData::In(&mut inquiry), 10_000);
        kt_assert!(r.is_good());
        kt_assert_eq!((&inquiry[8..12], inquiry[2]), (&b"QEMU"[..], 5));
        let r = cd.execute(&[0xC0, 0, 0, 0, 0, 0, 0, 0, 0, 0], ScsiData::None, 10_000);
        let s = r.sense_header().map(|s| (s.key, s.asc));
        kt_assert_eq!((r.status, s), (2, Some((5, 0x20))));
    }
    kt_assert_eq!(d.read(0, 8, &mut got), Ok(()));
    kt_assert!(got == want);
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_live_pass_through);

#[cfg(target_arch = "x86_64")]
fn smoke_ata_piix_live_cdrom() -> TestResult {
    let Some(d) = live("sr", "QEMU DVD-ROM") else {
        return TestResult::Skip("no QEMU CD-ROM behind a PIIX IDE controller");
    };
    kt_assert_eq!(d.lba_size(), 2048);
    kt_assert!(d.is_read_only() && d.topology().removable);
    if d.capacity() == 0 {
        return TestResult::Skip("the CD-ROM drive is empty");
    }
    // An ISO 9660 image names itself in sector 16.
    let mut r = alloc::vec![0u8; 40 * 2048];
    kt_assert_eq!(d.read(16, 1, &mut r), Ok(()));
    kt_assert_eq!(&r[1..6], b"CD001");
    // The same data however it is cut.
    let n = d.capacity().min(40) as u16;
    kt_assert_eq!(d.read(0, n, &mut r), Ok(()));
    let mut one = alloc::vec![0u8; 2048];
    for i in 0..n {
        kt_assert_eq!(d.read(u64::from(i), 1, &mut one), Ok(()));
        let at = usize::from(i) * 2048;
        kt_assert!(one[..] == r[at..at + 2048]);
    }
    kt_assert_eq!(d.write(0, 1, &one), Err(BlockIoError::ReadOnly));
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("drivers/storage/ata_piix", smoke_ata_piix_live_cdrom);
