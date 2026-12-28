// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// The device model follows the register protocol of Linux v6.8
// drivers/scsi/vmw_pvscsi.{h,c}.
// Linux kernel credits: see LICENSES.md.

//! PVSCSI smokes: layouts, the adapter against a software device that can
//! misbehave (QEMU's never times out), and live I/O on QEMU's `pvscsi`.

use alloc::boxed::Box;
use narf_lib::tcb_arena::{TcbArc};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use narf_block::{BlockDeviceSync, BlockIoError, BlockOp, BlockRequest, QosHint};
use narf_drivers_storage_core::scsi_cmd::{DataDir, HostStatus, Payload, ScsiCmd, ScsiResult};
use narf_drivers_storage_core::scsi_disk::{ScsiBlock, ScsiDisk, ScsiHost};
use narf_io::sg::Segment;
use narf_io::{DmaBuffer, DmaDevice};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use crate::adapter::{Adapter, Host, Regs};
use crate::ring::{self, state, Completion, Message};

// ── layouts ───────────────────────────────────────────────────────

fn smoke_pvscsi_ring_layout() -> TestResult {
    let c = ScsiCmd {
        dir: DataDir::Out,
        segs: Arc::from(alloc::vec![Segment {
            dma: 0x1000,
            len: 0x200
        }]),
        ..ScsiCmd::new(9, 3, &[0x2A, 1, 2, 3], 1)
    };
    let d = ring::encode_req(&c, 0x1122, 0x3344_5566_7788, true, (0x99AA, 96), 7);
    kt_assert_eq!(&d[0..8], &0x1122u64.to_le_bytes());
    kt_assert_eq!(&d[8..16], &0x3344_5566_7788u64.to_le_bytes());
    kt_assert_eq!(&d[16..24], &0x200u64.to_le_bytes());
    kt_assert_eq!(&d[24..32], &0x99AAu64.to_le_bytes());
    kt_assert_eq!(&d[32..36], &96u32.to_le_bytes());
    // SG list | to-device.
    kt_assert_eq!(&d[36..40], &0x11u32.to_le_bytes());
    kt_assert_eq!(&d[40..44], &[0x2A, 1, 2, 3]);
    // cdbLen, lun[8], tag, bus, target, vcpuHint.
    kt_assert_eq!(&d[56..70], &[4, 0, 3, 0, 0, 0, 0, 0, 0, 0x20, 0, 9, 7, 0]);

    let mut e = [0u8; ring::CMP_DESC_BYTES];
    e[0] = 5;
    e[8..16].copy_from_slice(&512u64.to_le_bytes());
    e[16] = 18;
    e[20] = 0x12;
    e[22] = 2;
    let want = Completion {
        context: 5,
        data_len: 512,
        sense_len: 18,
        host_status: 0x12,
        scsi_status: 2,
    };
    kt_assert_eq!(ring::decode_cmp(&e), want);

    let mut m = [0u8; ring::MSG_DESC_BYTES];
    m[0] = 1;
    m[8] = 4;
    m[13] = 2;
    kt_assert_eq!(ring::decode_msg(&m), Message::Removed { target: 4, lun: 2 });
    m[0] = 7;
    kt_assert_eq!(ring::decode_msg(&m), Message::Unknown(7));

    let w = ring::setup_rings_words(0x1_0000_0000_0000, 0x5000, 0x9000, 2);
    kt_assert_eq!(&w[..8], &[2, 2, 0, 0x10, 5, 0, 6, 0]);
    kt_assert_eq!(&w[68..72], &[9, 0, 10, 0]);
    kt_assert_eq!(w[72], 0);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/pvscsi", smoke_pvscsi_ring_layout);

fn smoke_pvscsi_completion_status() -> TestResult {
    let e = |host_status, scsi_status, data_len| Completion {
        host_status,
        scsi_status,
        data_len,
        ..Default::default()
    };
    let of = |c: Completion, rw| ring::result_of(&c, 512, rw, &[]);
    for (host, want) in [
        (0x11, HostStatus::NoConnect),
        (0x22, HostStatus::Reset),
        (0x25, HostStatus::Reset),
        (0x26, HostStatus::BusBusy),
        (0x20, HostStatus::Error),
        (0x7F, HostStatus::Error),
        (0x12, HostStatus::Error),
        (0x0C, HostStatus::Error),
        (0x0A, HostStatus::Ok),
    ] {
        kt_assert_eq!(of(e(host, 0, 0), true).host, want);
    }
    // A short reply is normal for INQUIRY and friends.
    kt_assert_eq!(of(e(0x12, 0, 0), false).host, HostStatus::Ok);
    kt_assert_eq!(of(e(0, 0, 100), false).resid, 412);
    // Zero says nothing about the length.
    kt_assert_eq!(of(e(0, 0, 0), true).resid, 0);
    // Sense counts only with CHECK CONDITION.
    let mut s = [0u8; 18];
    s[0] = 0x70;
    s[2] = 6;
    s[7] = 10;
    let cc = ring::result_of(&e(0, 2, 0), 0, false, &s);
    kt_assert_eq!(cc.sense.map(|s| s.key), Some(6));
    kt_assert_eq!(ring::result_of(&e(0, 8, 0), 0, false, &s).sense, None);
    // QEMU says "overrun" of every data command that fails.
    let cc = ring::result_of(&e(0x12, 2, 100), 512, true, &s);
    kt_assert_eq!((cc.sense.map(|s| s.key), cc.resid), (Some(6), 412));
    kt_assert_eq!(of(e(0, 0x22, 0), false).host, HostStatus::Reset);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/pvscsi", smoke_pvscsi_completion_status);

// ── the device model ──────────────────────────────────────────────

const BLOCKS: usize = 512;

/// What the model does wrong.
#[derive(Copy, Clone, Debug, Default)]
struct Faults {
    /// Never complete commands with this opcode.
    hang: Option<u8>,
    ignore_abort: bool,
    ignore_partial_reset: bool,
    /// Refuse SYNCHRONIZE CACHE although WCE is on.
    refuse_sync: bool,
}

struct Dev {
    cmd: u32,
    words: Vec<u32>,
    state: u64,
    req: u64,
    cmp: u64,
    pages: u64,
    disk: Vec<u8>,
    faults: Faults,
    /// `(host status, SCSI status, sense key/asc/ascq)` for the next media
    /// commands.
    inject: Vec<(u16, u16, [u8; 3])>,
    /// Contexts of hung commands.
    held: Vec<u64>,
    /// Commands other than ring setup, and every CDB opcode, in order.
    commands: Vec<u32>,
    ops: Vec<u8>,
    /// The least depth of disabled preemption a recovery command came with.
    preempt: u32,
}

struct Model(IrqSafeSpinLock<Dev>);

struct ModelRegs(Arc<Model>);

fn mem<T>(pa: u64) -> *mut T {
    PhysAddr::new(pa).kernel_mut_ptr::<T>()
}

fn peek(pa: u64) -> u32 {
    // SAFETY: the driver handed the device this live coherent memory.
    unsafe { core::ptr::read_volatile(mem::<u32>(pa)) }
}

fn poke(pa: u64, v: u32) {
    // SAFETY: as `peek`.
    unsafe { core::ptr::write_volatile(mem::<u32>(pa), v) }
}

impl Dev {
    fn word(&self, w: usize) -> u64 {
        self.state + w as u64 * 4
    }

    fn post(&mut self, context: u64, host: u16, scsi: u16, len: u64) {
        let prod = peek(self.word(state::CMP_PROD));
        let entries = self.pages * 32;
        let at = self.cmp + (u64::from(prod) % entries) * ring::CMP_DESC_BYTES as u64;
        let mut d = [0u8; ring::CMP_DESC_BYTES];
        d[0..8].copy_from_slice(&context.to_le_bytes());
        d[8..16].copy_from_slice(&len.to_le_bytes());
        d[20..22].copy_from_slice(&host.to_le_bytes());
        d[22..24].copy_from_slice(&scsi.to_le_bytes());
        // SAFETY: inside the driver's completion ring.
        unsafe { core::ptr::copy_nonoverlapping(d.as_ptr(), mem::<u8>(at), d.len()) };
        poke(self.word(state::CMP_PROD), prod.wrapping_add(1));
    }

    /// Move `bytes` to (or, `store`, from) the command's data segments.
    fn transfer(d: &[u8; 128], bytes: &mut [u8], store: bool) -> usize {
        let le64 = |b: &[u8]| u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]));
        let addr = le64(&d[8..]);
        let total = (le64(&d[16..]) as usize).min(bytes.len());
        let sg = d[36] & 1 != 0;
        let mut done = 0;
        let mut i = 0u64;
        while done < total {
            let (pa, len) = if sg {
                let e = addr + i * 16;
                let a = u64::from(peek(e)) | u64::from(peek(e + 4)) << 32;
                (a, peek(e + 8) as usize)
            } else {
                (addr, total)
            };
            let n = len.min(total - done);
            // SAFETY: the driver's descriptor names live DMA memory.
            unsafe {
                if store {
                    core::ptr::copy_nonoverlapping(mem::<u8>(pa), bytes[done..].as_mut_ptr(), n);
                } else {
                    core::ptr::copy_nonoverlapping(bytes[done..].as_ptr(), mem::<u8>(pa), n);
                }
            }
            done += n;
            i += 1;
        }
        done
    }

    fn check(&mut self, d: &[u8; 128], context: u64, s: [u8; 3]) {
        self.check_with(0, d, context, s);
    }

    fn check_with(&mut self, host: u16, d: &[u8; 128], context: u64, s: [u8; 3]) {
        let sense = u64::from_le_bytes(d[24..32].try_into().unwrap_or([0; 8]));
        let mut b = [0u8; 18];
        b[0] = 0x70;
        b[2] = s[0];
        b[7] = 10;
        b[12] = s[1];
        b[13] = s[2];
        // SAFETY: the driver's sense buffer holds 96 bytes.
        unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), mem::<u8>(sense), b.len()) };
        self.post(context, host, 2, 0);
    }

    /// The command just written is one of error recovery.
    fn recovery(&mut self) {
        self.commands.push(self.cmd);
        self.preempt = self.preempt.min(narf_scheduler::preempt_count());
    }

    fn reply(&mut self, d: &[u8; 128], context: u64, bytes: &mut [u8]) {
        let n = Self::transfer(d, bytes, false);
        self.post(context, 0, 0, n as u64);
    }

    fn run(&mut self) {
        loop {
            let cons = peek(self.word(state::REQ_CONS));
            if cons == peek(self.word(state::REQ_PROD)) {
                return;
            }
            let at = self.req + u64::from(cons) % (self.pages * 32) * 128;
            let mut d = [0u8; 128];
            // SAFETY: inside the driver's request ring.
            unsafe { core::ptr::copy_nonoverlapping(mem::<u8>(at), d.as_mut_ptr(), 128) };
            poke(self.word(state::REQ_CONS), cons.wrapping_add(1));
            self.one(&d);
        }
    }

    fn one(&mut self, d: &[u8; 128]) {
        let context = u64::from_le_bytes(d[0..8].try_into().unwrap_or([0; 8]));
        let cdb: [u8; 16] = d[40..56].try_into().unwrap_or([0; 16]);
        let op = cdb[0];
        self.ops.push(op);
        if d[67] != 0 {
            return self.post(context, 0x11, 0, 0);
        }
        if self.faults.hang == Some(op) {
            self.held.push(context);
            return;
        }
        let media = matches!(op, 0x28 | 0x2A);
        if media && !self.inject.is_empty() {
            let (host, scsi, sense) = self.inject.remove(0);
            return if scsi == 2 {
                self.check_with(host, d, context, sense)
            } else {
                self.post(context, host, scsi, 0)
            };
        }
        match op {
            0x00 => self.post(context, 0, 0, 0),
            0x12 if cdb[1] == 0 => {
                let mut b = [b' '; 36];
                b[..8].copy_from_slice(&[0, 0, 5, 2, 31, 0, 0, 2]);
                b[8..13].copy_from_slice(b"MODEL");
                b[16..20].copy_from_slice(b"DISK");
                self.reply(d, context, &mut b);
            }
            0x12 => match cdb[2] {
                0x00 => self.reply(d, context, &mut [0, 0, 0, 2, 0x00, 0x80]),
                0x80 => self.reply(d, context, &mut [0, 0x80, 0, 4, b'S', b'N', b'1', b' ']),
                _ => self.check(d, context, [5, 0x24, 0]),
            },
            0x9E => {
                let mut b = [0u8; 32];
                b[4..8].copy_from_slice(&(BLOCKS as u32 - 1).to_be_bytes());
                b[8..12].copy_from_slice(&512u32.to_be_bytes());
                self.reply(d, context, &mut b);
            }
            0x1A => {
                let mut b = [0u8; 24];
                b[0] = 23;
                b[4..7].copy_from_slice(&[0x08, 18, 0x04]);
                self.reply(d, context, &mut b);
            }
            0x35 if self.faults.refuse_sync => self.check(d, context, [5, 0x20, 0]),
            0x35 => self.post(context, 0, 0, 0),
            0x28 | 0x2A => {
                let lba = u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]) as usize;
                let n = usize::from(u16::from_be_bytes([cdb[7], cdb[8]]));
                let range = lba * 512..(lba + n) * 512;
                let mut disk = core::mem::take(&mut self.disk);
                let len = Self::transfer(d, &mut disk[range], op == 0x2A);
                self.disk = disk;
                self.post(context, 0, 0, len as u64);
            }
            _ => self.check(d, context, [5, 0x20, 0]),
        }
    }

    fn command_word(&mut self, v: u32) {
        self.words.push(v);
        let w = &self.words;
        match (self.cmd, w.len()) {
            (ring::CMD_SETUP_RINGS, 132) => {
                let ppn = |i: usize| (u64::from(w[i]) | u64::from(w[i + 1]) << 32) << 12;
                (self.pages, self.state, self.req, self.cmp) =
                    (u64::from(w[0]), ppn(2), ppn(4), ppn(68));
                let log2 = (self.pages * 32).trailing_zeros();
                poke(self.word(state::REQ_LOG2), log2);
                poke(self.word(state::CMP_LOG2), log2);
            }
            (ring::CMD_ABORT_CMD, 4) => {
                let ctx = u64::from(w[0]) | u64::from(w[1]) << 32;
                self.recovery();
                if !self.faults.ignore_abort {
                    if let Some(i) = self.held.iter().position(|&c| c == ctx) {
                        self.held.swap_remove(i);
                        self.post(ctx, 0x26, 0, 0);
                    }
                }
            }
            (ring::CMD_RESET_DEVICE, 3) => {
                self.recovery();
                self.partial_reset();
            }
            _ => {}
        }
    }

    fn partial_reset(&mut self) {
        if !self.faults.ignore_partial_reset {
            for c in core::mem::take(&mut self.held) {
                self.post(c, 0x25, 0, 0);
            }
        }
    }
}

impl Regs for ModelRegs {
    fn read32(&self, off: u64) -> u32 {
        let d = self.0 .0.lock();
        // Neither the message ring nor the request threshold exists.
        let unknown = matches!(
            d.cmd,
            ring::CMD_SETUP_MSG_RING | ring::CMD_SETUP_REQCALLTHRESHOLD | ring::CMD_CONFIG
        );
        if off == ring::REG_COMMAND_STATUS && unknown {
            u32::MAX
        } else {
            0
        }
    }
    fn write32(&self, off: u64, val: u32) {
        let mut d = self.0 .0.lock();
        match off {
            ring::REG_COMMAND => {
                d.cmd = val;
                d.words.clear();
                if val == ring::CMD_ADAPTER_RESET {
                    d.commands.push(val);
                    d.held.clear();
                    d.state = 0;
                } else if val == ring::CMD_RESET_BUS {
                    d.recovery();
                    d.partial_reset();
                }
            }
            ring::REG_COMMAND_DATA => d.command_word(val),
            ring::REG_KICK_NON_RW_IO | ring::REG_KICK_RW_IO if d.state != 0 => d.run(),
            _ => {}
        }
    }
}

fn model() -> Option<(Arc<Model>, Arc<Adapter>)> {
    let m = Arc::new(Model(IrqSafeSpinLock::new(Dev {
        cmd: 0,
        words: Vec::new(),
        state: 0,
        req: 0,
        cmp: 0,
        pages: 1,
        disk: alloc::vec![0; BLOCKS * 512],
        faults: Faults::default(),
        inject: Vec::new(),
        held: Vec::new(),
        commands: Vec::new(),
        ops: Vec::new(),
        preempt: u32::MAX,
    })));
    let a = Adapter::bring_up(
        Box::new(ModelRegs(Arc::clone(&m))),
        DmaDevice::coherent(),
        None,
    )
    .ok()?;
    a.__set_recovery_step_for_test(20);
    Some((m, a))
}

/// The model reaches DMA memory by physical address.
fn dma_is_physical() -> bool {
    narf_io::iommu::mode() != narf_io::iommu::IommuMode::PerDomain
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

fn smoke_pvscsi_model_disk() -> TestResult {
    if !dma_is_physical() {
        return TestResult::Skip("the device model needs physical DMA addresses");
    }
    let Some((m, a)) = model() else {
        return TestResult::Fail("bring-up on the model failed");
    };
    kt_assert_eq!(a.depth(), 256);
    let host: Arc<dyn ScsiHost> = Arc::new(Host(Arc::clone(&a)));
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
    kt_assert!(b.capabilities().volatile_cache && !b.capabilities().fua);

    // 200 KiB crosses the bounce size three times.
    let w = pattern(3, 400 * 512);
    kt_assert_eq!(b.write(7, 400, &w), Ok(()));
    let mut r = alloc::vec![0u8; w.len()];
    kt_assert_eq!(b.read(7, 400, &mut r), Ok(()));
    kt_assert!(r == w);
    kt_assert_eq!(
        b.read(BLOCKS as u64 - 1, 2, &mut r),
        Err(BlockIoError::OutOfRange)
    );
    kt_assert_eq!(
        b.read(0, 2, &mut r[..512]),
        Err(BlockIoError::BufferTooSmall)
    );

    // A unit attention, a bus reset and an abort are retried through.
    m.0.lock().inject = alloc::vec![(0, 2, [6, 0x29, 0]), (0x25, 0, [0; 3]), (0, 0x40, [0; 3])];
    kt_assert_eq!(b.read(7, 1, &mut r), Ok(()));
    kt_assert!(m.0.lock().inject.is_empty());
    // So is a unit attention that QEMU calls an overrun.
    m.0.lock().inject = alloc::vec![(0x12, 2, [6, 0x29, 0])];
    kt_assert_eq!(b.read(7, 1, &mut r), Ok(()));
    m.0.lock().inject = alloc::vec![(0x12, 2, [3, 0x11, 0])];
    kt_assert_eq!(b.read(7, 1, &mut r), Err(BlockIoError::DriverError));
    // An unrecovered read error is not.
    m.0.lock().inject = alloc::vec![(0, 2, [3, 0x11, 0])];
    kt_assert_eq!(b.read(7, 1, &mut r), Err(BlockIoError::DriverError));

    // FUA without DPOFUA is the write and then a cache drain.
    m.0.lock().ops.clear();
    kt_assert_eq!(b.write_fua(0, 1, &w), Ok(()));
    kt_assert_eq!(m.0.lock().ops.clone(), alloc::vec![0x2A, 0x35]);
    // A cache that cannot be drained must fail the flush.
    m.0.lock().faults.refuse_sync = true;
    kt_assert_eq!(BlockDeviceSync::flush(&b), Err(BlockIoError::DriverError));
    kt_assert_eq!(a.free_slots(), a.depth());
    TestResult::Pass
}
kernel_test_in!("drivers/storage/pvscsi", smoke_pvscsi_model_disk);

fn read_cmd(buf: &Arc<DmaBuffer>, timeout_ms: u64) -> ScsiCmd {
    ScsiCmd::new(0, 0, &[0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0], timeout_ms).with_buffer(
        DataDir::In,
        buf,
        512,
    )
}

fn smoke_pvscsi_model_timeouts() -> TestResult {
    if !dma_is_physical() {
        return TestResult::Skip("the device model needs physical DMA addresses");
    }
    let Some((m, a)) = model() else {
        return TestResult::Fail("bring-up on the model failed");
    };
    let Ok(buf) = narf_io::alloc_coherent(4096, DomainId::DRIVER_1) else {
        return TestResult::Fail("alloc");
    };
    let buf = Arc::new(buf);
    let host = Host(Arc::clone(&a));
    let timed_out = ScsiResult::host(HostStatus::TimedOut);
    use ring::{CMD_ABORT_CMD, CMD_ADAPTER_RESET, CMD_RESET_BUS, CMD_RESET_DEVICE};
    for (ignore_abort, ignore_partial_reset, want) in [
        (false, false, alloc::vec![CMD_ABORT_CMD]),
        (true, false, alloc::vec![CMD_ABORT_CMD, CMD_RESET_DEVICE]),
        (
            true,
            true,
            alloc::vec![
                CMD_ABORT_CMD,
                CMD_RESET_DEVICE,
                CMD_RESET_BUS,
                CMD_ADAPTER_RESET
            ],
        ),
    ] {
        // A user's command ends in time too, although it goes through the
        // queue: the monitor may be who sent it, so nobody else sees to it.
        for long in [false, true] {
            {
                let mut d = m.0.lock();
                d.faults = Faults {
                    hang: Some(0x28),
                    ignore_abort,
                    ignore_partial_reset,
                    refuse_sync: false,
                };
                d.commands.clear();
            }
            let c = read_cmd(&buf, 10);
            let r = if long {
                host.execute_long(&c)
            } else {
                host.execute(&c)
            };
            drop(c);
            kt_assert_eq!(r, timed_out);
            kt_assert_eq!(m.0.lock().commands.clone(), want);
            kt_assert_eq!(a.free_slots(), a.depth());
            kt_assert_eq!(Arc::strong_count(&buf), 1);
        }
        // The adapter works again.
        m.0.lock().faults = Faults::default();
        kt_assert_eq!(host.execute(&read_cmd(&buf, 1000)).host, HostStatus::Ok);
    }
    // Whoever recovers kept the CPU: a task that took it over could spin for
    // the right to recover.
    let depth = narf_scheduler::preempt_count();
    kt_assert!(m.0.lock().preempt > depth);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/pvscsi", smoke_pvscsi_model_timeouts);

/// A command that never ends keeps a shutdown from no disk's cache.
fn smoke_pvscsi_model_shutdown() -> TestResult {
    if !dma_is_physical() {
        return TestResult::Skip("the device model needs physical DMA addresses");
    }
    let Some((m, a)) = model() else {
        return TestResult::Fail("bring-up on the model failed");
    };
    let Ok(buf) = narf_io::alloc_coherent(4096, DomainId::DRIVER_1) else {
        return TestResult::Fail("alloc");
    };
    let buf = Arc::new(buf);
    let host: Arc<dyn ScsiHost> = Arc::new(Host(Arc::clone(&a)));
    let Ok(disk) = ScsiDisk::attach(Arc::clone(&host), 0, 0) else {
        return TestResult::Fail("the model's disk did not attach");
    };
    a.__adopt_for_test(disk);
    m.0.lock().faults.hang = Some(0x28);
    let mut hung = host.submit(read_cmd(&buf, 60_000));
    kt_assert!(poll_once(&mut hung).is_pending());
    m.0.lock().ops.clear();
    kt_assert!(a.__shutdown_for_test(20));
    kt_assert_eq!(m.0.lock().ops.clone(), alloc::vec![0x35]);
    kt_assert_eq!(
        poll_once(&mut hung),
        Poll::Ready(ScsiResult::host(HostStatus::Reset))
    );
    kt_assert_eq!(host.execute(&read_cmd(&buf, 10)).host, HostStatus::Offline);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/pvscsi", smoke_pvscsi_model_shutdown);

fn poll_once<F: Future + ?Sized>(f: &mut Pin<Box<F>>) -> Poll<F::Output> {
    f.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

fn smoke_pvscsi_model_queue() -> TestResult {
    if !dma_is_physical() {
        return TestResult::Skip("the device model needs physical DMA addresses");
    }
    let Some((m, a)) = model() else {
        return TestResult::Fail("bring-up on the model failed");
    };
    let Ok(buf) = narf_io::alloc_coherent(4096, DomainId::DRIVER_1) else {
        return TestResult::Fail("alloc");
    };
    let buf = Arc::new(buf);
    let host = Host(Arc::clone(&a));

    // Fill every slot with commands the device sits on; one more waits.
    m.0.lock().faults = Faults {
        hang: Some(0x28),
        ignore_abort: true,
        ..Default::default()
    };
    let (depth, spare) = (a.queue_depth(), a.depth() - a.queue_depth());
    kt_assert_eq!(host.limits().queue_depth as usize, depth);
    let mut held: Vec<_> = (0..depth)
        .map(|_| host.submit(read_cmd(&buf, 60_000)))
        .collect();
    for f in &mut held {
        kt_assert!(poll_once(f).is_pending());
    }
    kt_assert_eq!((a.in_flight(), a.free_slots()), (depth, spare));
    let mut extra = host.submit(read_cmd(&buf, 60_000));
    kt_assert!(poll_once(&mut extra).is_pending());
    kt_assert_eq!(a.in_flight(), depth);
    // A synchronous command does not depend on the queue's.
    let ready = ScsiCmd::new(0, 0, &[0; 6], 1000);
    kt_assert_eq!(host.execute(&ready).host, HostStatus::Ok);

    // Dropping a submission asks for an abort but frees nothing the device
    // may still write to.
    m.0.lock().commands.clear();
    let pinned = Arc::strong_count(&buf);
    drop(held.pop());
    kt_assert_eq!(
        m.0.lock().commands.clone(),
        alloc::vec![ring::CMD_ABORT_CMD]
    );
    kt_assert_eq!((a.in_flight(), a.free_slots()), (depth, spare));
    // The future's own reference went; the slot's stayed.
    kt_assert_eq!(Arc::strong_count(&buf), pinned - 1);

    // Suspended, the queue holds submitters back; a reset ends the rest.
    m.0.lock().faults = Faults::default();
    a.host_reset();
    for f in &mut held {
        kt_assert_eq!(
            poll_once(f),
            Poll::Ready(ScsiResult::host(HostStatus::Reset))
        );
    }
    kt_assert!(matches!(
        poll_once(&mut extra),
        Poll::Pending | Poll::Ready(_)
    ));
    drop((held, extra));
    a.__service_for_test();
    kt_assert_eq!((a.free_slots(), Arc::strong_count(&buf)), (a.depth(), 1));

    kt_assert!(a.__suspend_for_test());
    kt_assert_eq!(host.execute(&read_cmd(&buf, 100)).host, HostStatus::Offline);
    let mut waiting = host.submit(read_cmd(&buf, 1000));
    kt_assert!(poll_once(&mut waiting).is_pending());
    kt_assert_eq!(a.in_flight(), 0);
    a.__resume_for_test();
    let done = (0..4).find_map(|_| match poll_once(&mut waiting) {
        Poll::Ready(r) => Some(r.host),
        Poll::Pending => None,
    });
    kt_assert_eq!(done, Some(HostStatus::Ok));

    // Scatter-gather: eight scattered pieces arrive in order.
    let w = pattern(9, 4096);
    m.0.lock().disk[..4096].copy_from_slice(&w);
    let segs = (0..8u64)
        .map(|i| Segment {
            dma: buf.dma_addr_at((7 - i) * 512).raw(),
            len: 512,
        })
        .collect();
    let c = ScsiCmd::new(0, 0, &[0x28, 0, 0, 0, 0, 0, 0, 0, 8, 0], 1000).with_data(
        DataDir::In,
        segs,
        Payload::Buffer(Arc::clone(&buf)),
    );
    kt_assert_eq!(host.execute(&c).host, HostStatus::Ok);
    // SAFETY: the command completed; the buffer is ours again.
    let got = unsafe { core::slice::from_raw_parts(buf.cpu_ptr::<u8>(), 4096) };
    kt_assert!((0..8).all(|i| got[(7 - i) * 512..(8 - i) * 512] == w[i * 512..(i + 1) * 512]));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/pvscsi", smoke_pvscsi_model_queue);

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

fn smoke_pvscsi_live_sync_io() -> TestResult {
    let Some((a, d, cap)) = live() else {
        return TestResult::Skip("no QEMU disk behind a PVSCSI adapter");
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
kernel_test_in!("drivers/storage/pvscsi", smoke_pvscsi_live_sync_io);

fn smoke_pvscsi_live_queued_io() -> TestResult {
    let Some((a, d, cap)) = live() else {
        return TestResult::Skip("no QEMU disk behind a PVSCSI adapter");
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
    kt_assert_eq!((a.in_flight(), a.free_slots()), (0, a.depth()));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/pvscsi", smoke_pvscsi_live_queued_io);

fn smoke_pvscsi_live_discard() -> TestResult {
    let Some((_, d, cap)) = live() else {
        return TestResult::Skip("no QEMU disk behind a PVSCSI adapter");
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
kernel_test_in!("drivers/storage/pvscsi", smoke_pvscsi_live_discard);

/// Commands of `SG_IO` and its resets.
fn smoke_pvscsi_live_pass_through() -> TestResult {
    use narf_block::scsi_device::{self, ResetScope, ScsiData};
    let Some((_, d, cap)) = live() else {
        return TestResult::Skip("no QEMU disk behind a PVSCSI adapter");
    };
    let Some(unit) = scsi_device::devices()
        .into_iter()
        .find(|u| u.info().proc_name == "vmw_pvscsi" && u.info().kind == 0)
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
kernel_test_in!("drivers/storage/pvscsi", smoke_pvscsi_live_pass_through);

fn smoke_pvscsi_live_host_reset() -> TestResult {
    let Some((a, d, cap)) = live() else {
        return TestResult::Skip("no QEMU disk behind a PVSCSI adapter");
    };
    let mut before = alloc::vec![0u8; 8 * d.lba_size() as usize];
    kt_assert_eq!(d.read(cap - 8, 8, &mut before), Ok(()));
    a.host_reset();
    // The rings start over; the first command after may see the reset's
    // unit attention, which the disk layer absorbs.
    let mut after = alloc::vec![0u8; before.len()];
    kt_assert_eq!(d.read(cap - 8, 8, &mut after), Ok(()));
    kt_assert!(before == after);
    kt_assert!(a.__suspend_for_test());
    a.__resume_for_test();
    kt_assert_eq!(d.read(cap - 8, 8, &mut after), Ok(()));
    kt_assert!(before == after);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/pvscsi", smoke_pvscsi_live_host_reset);
