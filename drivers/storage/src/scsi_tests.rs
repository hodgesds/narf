// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Expected dispositions follow Linux v6.8 drivers/scsi/scsi_error.c
// (scsi_check_sense) and drivers/scsi/scsi_lib.c (scsi_io_completion_action).
// Linux kernel credits: see LICENSES.md.

//! Smokes for the shared SCSI command layer: CDB forms, page parsers, sense
//! decoding, the retry policy, and what a medium that changes under a disk
//! does to its users.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use narf_block::{BlockDeviceSync, BlockIoError, BlockQueue, LbaRange};
use narf_drivers_storage_core::scsi_cmd::{self as cmd, Disposition, Failure, HostStatus};
use narf_drivers_storage_core::scsi_cmd::{DataDir, ScsiCmd, ScsiResult, Sense, UnitChange};
use narf_drivers_storage_core::scsi_disk::{
    self as disk, Attempts, BoxedScsi, HostLimits, ScsiBlock, ScsiDisk, ScsiHost, Step,
};
use narf_drivers_storage_core::scsi_scan::{parse_luns, units, ScanError, Units};
use narf_drivers_storage_core::scsi_unit;
use narf_io::DmaDevice;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

fn smoke_scsi_rw_cdb_forms() -> TestResult {
    // The 10-byte form up to its limits.
    let (c, n) = cmd::rw_cdb(false, 0xFFFF_FFFF, 0xFFFF, false);
    kt_assert_eq!(n, 10);
    kt_assert_eq!(
        &c[..10],
        &[0x28, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0xFF, 0xFF, 0]
    );
    // Past either limit the 16-byte form, with FUA in the same bit.
    let (c, n) = cmd::rw_cdb(true, 0x1_0000_0000, 8, true);
    kt_assert_eq!(n, 16);
    kt_assert_eq!(c, [0x8A, 8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0]);
    let (c, n) = cmd::rw_cdb(false, 0, 0x1_0000, false);
    kt_assert_eq!((n, c[0]), (16, 0x88));
    kt_assert_eq!(&c[10..14], &[0, 1, 0, 0]);
    let p = cmd::unmap_param(0x0102_0304_0506_0708, 0x0A0B_0C0D);
    kt_assert_eq!(&p[..4], &[0, 22, 0, 16]);
    kt_assert_eq!(&p[8..20], &[1, 2, 3, 4, 5, 6, 7, 8, 0x0A, 0x0B, 0x0C, 0x0D]);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/scsi", smoke_scsi_rw_cdb_forms);

fn smoke_scsi_mode_and_vpd_parsers() -> TestResult {
    // MODE SENSE(6): another page first, then caching with WCE.
    let mut b = [0u8; 40];
    b[..4].copy_from_slice(&[35, 0, 0x90, 8]);
    b[12..16].copy_from_slice(&[0x01, 2, 0, 0]);
    b[16..19].copy_from_slice(&[0x08, 18, 0x04]);
    let m = cmd::parse_mode_caching(&b, false);
    kt_assert_eq!(
        m.map(|m| (m.write_protect, m.dpofua, m.wce)),
        Some((true, true, Some(true)))
    );
    // The page lies beyond the reply's own length: absent.
    b[0] = 13;
    kt_assert_eq!(cmd::parse_mode_caching(&b, false).and_then(|m| m.wce), None);
    // A page whose length runs off the end must not be chased.
    kt_assert!(cmd::parse_mode_caching(&[0xFF, 0, 0, 0, 0x01, 0xFF], false).is_some());
    kt_assert!(cmd::parse_mode_caching(&[1, 2], false).is_none());

    let mut l = [0u8; 64];
    l[1] = 0xB0;
    l[3] = 0x3C;
    l[7] = 8;
    l[8..12].copy_from_slice(&1000u32.to_be_bytes());
    l[20..24].copy_from_slice(&5000u32.to_be_bytes());
    l[24..28].copy_from_slice(&1u32.to_be_bytes());
    let lim = cmd::parse_block_limits(&l).unwrap_or_default();
    kt_assert_eq!((lim.opt_granularity, lim.max_transfer), (8, 1000));
    kt_assert_eq!((lim.max_unmap_lba, lim.max_unmap_desc), (5000, 1));
    // An SBC-2 page stops before the UNMAP fields.
    l[3] = 0x0C;
    kt_assert_eq!(
        cmd::parse_block_limits(&l).map(|l| l.max_unmap_lba),
        Some(0)
    );
    kt_assert_eq!(cmd::parse_block_limits(&l[..3]), None);

    kt_assert!(!cmd::parse_rotational(&[0, 0xB1, 0, 2, 0, 1]));
    kt_assert!(cmd::parse_rotational(&[0, 0xB1, 0, 2, 0x1C, 0x20]));
    kt_assert!(cmd::parse_rotational(&[0; 6]));

    // VPD 83h: a vendor string first, then the binary EUI-64.
    let mut d = [0u8; 24];
    d[1] = 0x83;
    d[3] = 18;
    d[4..10].copy_from_slice(&[2, 0, 0, 2, b'h', b'i']);
    d[10..22].copy_from_slice(&[1, 2, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
    kt_assert_eq!(cmd::parse_eui64(&d), Some([1, 2, 3, 4, 5, 6, 7, 8]));
    d[13] = 200;
    kt_assert_eq!(cmd::parse_eui64(&d), None);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/scsi", smoke_scsi_mode_and_vpd_parsers);

fn check(key: u8, asc: u8, ascq: u8) -> ScsiResult {
    let mut b = [0u8; 18];
    (b[0], b[2], b[7], b[12], b[13]) = (0x70, key, 10, asc, ascq);
    ScsiResult::check(0, &b)
}

fn smoke_scsi_disposition_table() -> TestResult {
    use Disposition::{Done, Fail, Requeue, Retry};
    for (r, want) in [
        (check(0x1, 0x17, 0x01), Done),
        (check(0x6, 0x29, 0x00), Retry),
        (check(0x2, 0x04, 0x01), Requeue),
        (check(0x2, 0x04, 0x02), Fail(Failure::NeedsStart)),
        (check(0x2, 0x04, 0x24), Fail(Failure::NotReady)),
        (check(0x2, 0x3A, 0x00), Fail(Failure::NotReady)),
        (check(0x3, 0x11, 0x00), Fail(Failure::Io)),
        (check(0x3, 0x0C, 0x00), Retry),
        (check(0x4, 0x44, 0x00), Fail(Failure::Io)),
        (check(0x5, 0x20, 0x00), Fail(Failure::Unsupported)),
        (check(0x5, 0x27, 0x00), Fail(Failure::ReadOnly)),
        (check(0x7, 0x27, 0x00), Fail(Failure::ReadOnly)),
        (check(0x7, 0x27, 0x07), Fail(Failure::Io)),
        (check(0xB, 0x47, 0x00), Retry),
        (check(0xB, 0x10, 0x01), Fail(Failure::Io)),
        (
            ScsiResult::host(HostStatus::NoConnect),
            Fail(Failure::NoDevice),
        ),
        (
            ScsiResult::host(HostStatus::Offline),
            Fail(Failure::Offline),
        ),
        (ScsiResult::host(HostStatus::TimedOut), Retry),
        (ScsiResult::host(HostStatus::Reset), Retry),
        (ScsiResult::host(HostStatus::BusBusy), Requeue),
    ] {
        kt_assert_eq!(cmd::disposition(&r), want);
    }
    // Deferred sense says nothing about this command, nor does none.
    let mut r = check(0x5, 0x20, 0);
    r.sense = r.sense.map(|s| Sense {
        deferred: true,
        ..s
    });
    kt_assert_eq!(cmd::disposition(&r), Retry);
    r.sense = None;
    kt_assert_eq!(cmd::disposition(&r), Retry);
    kt_assert_eq!(
        check(6, 0x2A, 9).unit_change(),
        Some(UnitChange::Parameters)
    );
    kt_assert_eq!(check(6, 0x3F, 0x0E).unit_change(), Some(UnitChange::Luns));
    kt_assert_eq!(check(5, 0x2A, 9).unit_change(), None);

    // Fixed and descriptor sense; fixed data cut before the ASC.
    let mut f = [0u8; 18];
    f[0] = 0xF0;
    f[2] = 0x26;
    f[7] = 10;
    f[12] = 0x29;
    f[13] = 2;
    let s = Sense {
        deferred: false,
        key: 6,
        asc: 0x29,
        ascq: 2,
    };
    kt_assert_eq!(Sense::parse(&f), Some(s));
    f[7] = 4;
    kt_assert_eq!(Sense::parse(&f).map(|s| s.asc), Some(0));
    kt_assert_eq!(
        Sense::parse(&[0x73, 6, 0x29, 2, 0, 0, 0, 0]),
        Some(Sense {
            deferred: true,
            ..s
        })
    );
    kt_assert_eq!(Sense::parse(&[0; 18]), None);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/scsi", smoke_scsi_disposition_table);

fn smoke_scsi_retry_budget() -> TestResult {
    let good = ScsiResult::host(HostStatus::Ok);
    let reset = ScsiResult::host(HostStatus::Reset);
    let busy = ScsiResult { status: 8, ..good };
    // Five retries, then the failure.
    let mut a = Attempts::new(0);
    for _ in 0..5 {
        kt_assert_eq!(a.next(reset, true, 0), Step::Again(0));
    }
    kt_assert_eq!(a.next(reset, true, 0), Step::Finish(Err(Failure::Io)));
    // A busy device is waited for by time and spends no retry.
    let mut a = Attempts::new(0);
    for _ in 0..100 {
        kt_assert!(matches!(a.next(busy, true, 1_000_000), Step::Again(ms) if ms > 0));
    }
    kt_assert_eq!(a.next(busy, true, u64::MAX), Step::Finish(Err(Failure::Io)));
    kt_assert_eq!(a.next(good, true, u64::MAX), Step::Finish(Ok(good)));
    // A short medium transfer is not success; a short INQUIRY is.
    let short = ScsiResult { resid: 512, ..good };
    kt_assert_eq!(Attempts::new(0).next(short, true, 0), Step::Again(0));
    kt_assert_eq!(
        Attempts::new(0).next(short, false, 0),
        Step::Finish(Ok(short))
    );
    TestResult::Pass
}
kernel_test_in!("drivers/storage/scsi", smoke_scsi_retry_budget);

// ── which units a target has ──────────────────────────────────────

/// Targets with several units, by number: 0 is none, 1 an old one, 2 a new
/// one, 3 a new one that refuses REPORT LUNS, 4 one that has only
/// placeholders, 5 one that never gets well, 6 a new one with a list that
/// fails, 7 a new one with an empty list.
struct Shelf {
    dma: DmaDevice,
    /// Units that exist.
    luns: &'static [u8],
    /// The next command is told of a unit attention.
    attention: core::sync::atomic::AtomicBool,
    /// Commands to this unit get lost.
    deaf: Option<u8>,
    asked: IrqSafeSpinLock<Vec<(u8, u8)>>,
}

impl ScsiHost for Shelf {
    fn limits(&self) -> HostLimits {
        HostLimits {
            max_segments: 16,
            max_segment_bytes: 1 << 20,
            max_transfer_bytes: 1 << 20,
            dma_alignment: 4,
            queue_depth: 1,
        }
    }
    fn dma(&self) -> &DmaDevice {
        &self.dma
    }
    fn execute(&self, c: &ScsiCmd) -> ScsiResult {
        if c.target == 0 {
            return ScsiResult::host(HostStatus::NoConnect);
        }
        self.asked.lock().push((c.cdb[0], c.lun));
        if c.target == 5 || self.deaf == Some(c.lun) || (c.target == 6 && c.cdb[0] == 0xA0) {
            return ScsiResult::host(HostStatus::Error);
        }
        if self
            .attention
            .swap(false, core::sync::atomic::Ordering::Relaxed)
        {
            return check(6, 0x29, 0);
        }
        let there = self.luns.contains(&c.lun) && c.target != 4;
        match c.cdb[0] {
            0x12 => {
                let mut b = [b' '; 36];
                let version = if c.target == 1 { 2 } else { 6 };
                b[..8].copy_from_slice(&[0, 0, version, 2, 31, 0, 0, 2]);
                if !there {
                    // No device, but the target could have one here.
                    b[0] = 0x3F;
                }
                fill(c, &mut b)
            }
            0xA0 if c.target == 2 => {
                let mut b = alloc::vec![0u8; 8];
                b[..4].copy_from_slice(&(8 * self.luns.len() as u32).to_be_bytes());
                for lun in self.luns {
                    b.extend([0, *lun, 0, 0, 0, 0, 0, 0]);
                }
                fill(c, &mut b)
            }
            0xA0 if c.target == 7 => fill(c, &mut [0; 8]),
            _ => check(5, 0x20, 0),
        }
    }
}

fn smoke_scsi_logical_units() -> TestResult {
    // The list says more than it has, twice the same, and not in order;
    // two more are on a bus behind the target or further down.
    let mut b = alloc::vec![0, 0, 0, 200, 9, 9, 9, 9];
    for lun in [[0, 3], [0, 0], [0, 3], [1, 5], [0x40, 7]] {
        b.extend(lun);
        b.extend([0; 6]);
    }
    b.extend([0, 8, 0, 0, 0, 1, 0, 0]);
    b.extend([0, 9, 0]);
    kt_assert_eq!(parse_luns(&b), [0, 3]);
    // No more than the header says.
    b[3] = 8;
    kt_assert_eq!(parse_luns(&b), [3]);
    kt_assert!(parse_luns(&b[..7]).is_empty() && parse_luns(&[0; 8]).is_empty());

    if !dma_is_physical() {
        return NEEDS_PHYSICAL;
    }
    let shelf = |luns| Shelf {
        dma: DmaDevice::coherent(),
        luns,
        attention: core::sync::atomic::AtomicBool::new(true),
        deaf: None,
        asked: IrqSafeSpinLock::new(Vec::new()),
    };
    let all = |luns| {
        Ok(Units {
            luns,
            complete: true,
        })
    };
    let some = |luns| {
        Ok(Units {
            luns,
            complete: false,
        })
    };
    let gaps = shelf(&[0, 1, 2, 5]);
    kt_assert_eq!(units(&gaps, 0), Err(ScanError::NoTarget));
    // An old target is asked for one after the other, up to the first gap;
    // the first command only tells of the reset.
    kt_assert_eq!(units(&gaps, 1), all(alloc::vec![0, 1, 2]));
    kt_assert_eq!(
        *gaps.asked.lock(),
        [(0x12, 0), (0x12, 0), (0x12, 1), (0x12, 2), (0x12, 3)]
    );
    gaps.asked.lock().clear();
    // A new one lists them.
    kt_assert_eq!(units(&gaps, 2), all(alloc::vec![0, 1, 2, 5]));
    kt_assert_eq!(*gaps.asked.lock(), [(0x12, 0), (0xA0, 0)]);
    kt_assert_eq!(units(&gaps, 3), all(alloc::vec![0, 1, 2]));
    kt_assert_eq!(units(&gaps, 4), all(Vec::new()));
    kt_assert_eq!(units(&gaps, 5), Err(ScanError::Unknown));
    // What did not answer may be there still. A unit 0 that did is, whatever
    // the list says.
    kt_assert_eq!(units(&gaps, 6), some(alloc::vec![0, 1, 2]));
    let mut lost = shelf(&[0, 1, 2]);
    lost.deaf = Some(1);
    kt_assert_eq!(units(&lost, 1), some(alloc::vec![0]));
    kt_assert_eq!(units(&gaps, 7), all(alloc::vec![0]));
    // An old target has eight at most, and a unit 0 that is not there does
    // not hide the others of a new one.
    let many = shelf(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    kt_assert_eq!(units(&many, 1), all((0..8).collect()));
    kt_assert_eq!(units(&many, 3), all((0..10).collect()));
    let behind = shelf(&[4]);
    kt_assert_eq!(units(&behind, 1), all(Vec::new()));
    kt_assert_eq!(units(&behind, 2), all(alloc::vec![4]));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/scsi", smoke_scsi_logical_units);

// ── a drive whose medium comes and goes ───────────────────────────

const BLOCKS: usize = 1024;

#[derive(Default)]
struct Drive {
    cdrom: bool,
    /// Bytes per block of a disk; 0 for 512.
    block: usize,
    /// The medium; empty for none.
    medium: Vec<u8>,
    /// A unit attention waits to be told.
    attention: bool,
    /// The drive says it is becoming ready, or its host reports an error.
    failing: bool,
    /// Swap in this medium after so many more media commands, and let
    /// "another command" take the unit attention.
    swap_after: Option<(usize, Vec<u8>)>,
    /// Answer BUSY to the next media command.
    busy: bool,
    /// Whoever is told of the swap behind the command's back.
    disk: Option<Arc<ScsiDisk>>,
    writes: usize,
    syncs: usize,
}

struct Changer {
    drive: IrqSafeSpinLock<Drive>,
    dma: DmaDevice,
}

/// The data phase of `c` against `bytes`.
fn fill(c: &ScsiCmd, bytes: &mut [u8]) -> ScsiResult {
    let mut done = 0;
    for s in c.segs.iter() {
        let n = (s.len as usize).min(bytes.len() - done);
        let m = PhysAddr::new(s.dma).kernel_mut_ptr::<u8>();
        // SAFETY: the command names live DMA memory, at its physical
        // address (`dma_is_physical`).
        unsafe {
            if c.dir == DataDir::Out {
                core::ptr::copy_nonoverlapping(m, bytes[done..].as_mut_ptr(), n);
            } else {
                core::ptr::copy_nonoverlapping(bytes[done..].as_ptr(), m, n);
            }
        }
        done += n;
    }
    ScsiResult {
        resid: (c.data_len() as usize - done) as u32,
        ..ScsiResult::host(HostStatus::Ok)
    }
}

impl Changer {
    fn one(&self, c: &ScsiCmd) -> ScsiResult {
        let good = ScsiResult::host(HostStatus::Ok);
        let mut d = self.drive.lock();
        let op = c.cdb[0];
        if op == 0x12 {
            let mut b = [b' '; 36];
            b[..8].copy_from_slice(&[if d.cdrom { 5 } else { 0 }, 0x80, 5, 2, 31, 0, 0, 2]);
            if c.cdb[1] != 0 {
                return check(5, 0x24, 0);
            }
            return fill(c, &mut b);
        }
        if op == 0x4A {
            // No news: the drive does not repeat itself.
            return fill(c, &mut [0, 6, 4, 0x10, 0, 2, 0, 0]);
        }
        if core::mem::take(&mut d.attention) {
            return check(6, 0x28, 0);
        }
        if d.failing {
            return ScsiResult::host(HostStatus::Error);
        }
        if d.medium.is_empty() {
            return check(2, 0x3A, 0);
        }
        let bs: usize = match d.block {
            _ if d.cdrom => 2048,
            0 => 512,
            n => n,
        };
        match op {
            0x25 => {
                let mut b = [0u8; 8];
                b[..4].copy_from_slice(&((d.medium.len() / bs) as u32 - 1).to_be_bytes());
                b[4..].copy_from_slice(&(bs as u32).to_be_bytes());
                fill(c, &mut b)
            }
            // Caching, write-enabled.
            0x1A => {
                let mut b = [0u8; 24];
                b[0] = 23;
                b[4..7].copy_from_slice(&[0x08, 18, 0x04]);
                fill(c, &mut b)
            }
            0x35 => {
                d.syncs += 1;
                good
            }
            0x28 | 0x2A => {
                if core::mem::take(&mut d.busy) {
                    drop(d);
                    self.swap_behind(0);
                    return ScsiResult { status: 8, ..good };
                }
                d.writes += usize::from(op == 0x2A);
                let lba = u32::from_be_bytes([c.cdb[2], c.cdb[3], c.cdb[4], c.cdb[5]]) as usize;
                let len = c.data_len() as usize;
                let r = fill(c, &mut d.medium[lba * bs..lba * bs + len]);
                drop(d);
                self.swap_behind(1);
                r
            }
            0x00 => good,
            _ => check(5, 0x20, 0),
        }
    }

    /// `commands` more went by; when the time has come, change the medium
    /// and have the disk notice, as a poll on another CPU would.
    fn swap_behind(&self, commands: usize) {
        let mut d = self.drive.lock();
        match d.swap_after.take() {
            Some((n, medium)) if n <= commands => {
                d.medium = medium;
                d.attention = true;
            }
            Some((n, medium)) => {
                d.swap_after = Some((n - commands, medium));
                return;
            }
            None => return,
        }
        let disk = d.disk.clone();
        drop(d);
        if let Some(disk) = disk {
            disk.poll_medium();
        }
    }
}

struct Host(Arc<Changer>);

impl ScsiHost for Host {
    fn limits(&self) -> HostLimits {
        HostLimits {
            max_segments: 16,
            max_segment_bytes: 1 << 20,
            max_transfer_bytes: 1 << 20,
            dma_alignment: 4,
            queue_depth: 4,
        }
    }
    fn dma(&self) -> &DmaDevice {
        &self.0.dma
    }
    fn queued(&self) -> bool {
        true
    }
    fn submit(&self, cmd: ScsiCmd) -> BoxedScsi {
        let c = Arc::clone(&self.0);
        Box::pin(async move { c.one(&cmd) })
    }
    fn execute(&self, cmd: &ScsiCmd) -> ScsiResult {
        self.0.one(cmd)
    }
}

/// A medium full of `fill`, with one partition when `at` is not 0.
fn medium(fill: u8, at: u8) -> Vec<u8> {
    let mut m = alloc::vec![fill; BLOCKS * 512];
    m[..512].fill(0);
    if at != 0 {
        m[446 + 4] = 0x83;
        m[446 + 8] = at;
        m[446 + 12] = 64;
    }
    m[510..512].copy_from_slice(&[0x55, 0xAA]);
    m
}

fn changer(cdrom: bool, medium: Vec<u8>) -> Option<(Arc<Changer>, Arc<ScsiDisk>)> {
    changer_with_blocks(cdrom, 0, medium)
}

fn changer_with_blocks(
    cdrom: bool,
    block: usize,
    medium: Vec<u8>,
) -> Option<(Arc<Changer>, Arc<ScsiDisk>)> {
    let c = Arc::new(Changer {
        drive: IrqSafeSpinLock::new(Drive {
            cdrom,
            block,
            medium,
            ..Default::default()
        }),
        dma: DmaDevice::coherent(),
    });
    let d = ScsiDisk::attach(Arc::new(Host(Arc::clone(&c))), 0, 0).ok()?;
    c.drive.lock().disk = Some(Arc::clone(&d));
    Some((c, d))
}

fn dma_is_physical() -> bool {
    narf_io::iommu::mode() != narf_io::iommu::IommuMode::PerDomain
}

const NEEDS_PHYSICAL: TestResult = TestResult::Skip("the drive model needs physical DMA addresses");

/// Finish a future whose commands complete at once.
fn finish<F: Future>(f: F) -> Option<F::Output> {
    match pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(r) => Some(r),
        Poll::Pending => None,
    }
}

/// The place of an adapter that is not there.
fn nowhere() -> disk::Attachment {
    disk::Attachment {
        pci: narf_bus::PcieAddr {
            segment: 0xFFFE,
            bus: 0,
            device: 0,
            function: 0,
        },
        pci_id: (0, 0),
        host_no: u32::MAX,
        host_name: "smoke",
        proc_name: "smoke",
        emulated: false,
        unique_id: 0,
        sysfs_parent: String::new(),
    }
}

fn smoke_scsi_swapped_partitions() -> TestResult {
    if !dma_is_physical() {
        return NEEDS_PHYSICAL;
    }
    let Some((c, d)) = changer(false, medium(0xAA, 8)) else {
        return TestResult::Fail("the drive did not attach");
    };
    let at = nowhere();
    let name = disk::publish(&d, &at);
    let part = alloc::format!("{name}p1");
    let run = || -> TestResult {
        let find = narf_block::find_block_device;
        let (Some(whole_a), Some(p_a)) = (find(name), find(&part)) else {
            return TestResult::Fail("the first medium was not published");
        };
        let mut b = [0u8; 512];
        kt_assert_eq!((p_a.read(0, 1, &mut b), b[0]), (Ok(()), 0xAA));

        // The other medium has its partition elsewhere.
        {
            let mut v = c.drive.lock();
            v.medium = medium(0xBB, 32);
            v.attention = true;
        }
        disk::__monitor_for_test(name);
        // What was open stays with the medium that is gone, and says so.
        for old in [&p_a, &whole_a] {
            kt_assert!(old.read(0, 1, &mut b).is_err());
            kt_assert!(old.write(0, 1, &[1; 512]).is_err());
            kt_assert!(old.flush().is_err());
        }
        kt_assert_eq!(c.drive.lock().writes, 0);
        let Some(p_b) = find(&part) else {
            return TestResult::Fail("the second medium was not scanned");
        };
        kt_assert_eq!((p_b.read(0, 1, &mut b), b[0]), (Ok(()), 0xBB));
        kt_assert_eq!(p_b.write(0, 1, &[0xCC; 512]), Ok(()));
        kt_assert_eq!(p_b.flush(), Ok(()));
        kt_assert_eq!(c.drive.lock().medium[32 * 512], 0xCC);

        // Taken out, and another put in without a word.
        c.drive.lock().medium.clear();
        disk::__monitor_for_test(name);
        kt_assert!(find(&part).is_none());
        kt_assert_eq!(find(name).map(|d| d.capacity()), Some(0));
        c.drive.lock().medium = medium(0xDD, 16);
        disk::__monitor_for_test(name);
        kt_assert!(p_b.write(0, 1, &[1; 512]).is_err());
        kt_assert_eq!(
            find(&part).map(|p| (p.read(0, 1, &mut b), b[0])),
            Some((Ok(()), 0xDD))
        );
        TestResult::Pass
    };
    let result = run();
    d.mark_gone();
    disk::unpublish(name);
    c.drive.lock().disk = None;
    kt_assert!(narf_block::find_block_device(&part).is_none());
    result
}
kernel_test_in!("drivers/storage/scsi", smoke_scsi_swapped_partitions);

/// `SG_IO` on a published disk, and on a unit that is no disk.
fn smoke_scsi_pass_through() -> TestResult {
    use narf_block::scsi_device::{self, host_status, ScsiData};
    if !dma_is_physical() {
        return NEEDS_PHYSICAL;
    }
    let Some((c, d)) = changer(false, medium(0xAA, 0)) else {
        return TestResult::Fail("the drive did not attach");
    };
    let name = disk::publish(&d, &nowhere());
    let run = || -> TestResult {
        let Some(unit) = scsi_device::of_disk(name) else {
            return TestResult::Fail("the disk is no SCSI device");
        };
        kt_assert_eq!((unit.info().kind, unit.info().removable), (0, true));
        kt_assert_eq!((unit.info().version, unit.max_transfer()), (5, 512 * 1024));
        let read = [0x28, 0, 0, 0, 0, 4, 0, 0, 1, 0];
        let mut b = [0u8; 512];
        let r = unit.execute(&read, ScsiData::In(&mut b), 1_000);
        kt_assert_eq!((r.is_good(), r.resid, b == [0xAA; 512]), (true, 0, true));
        // One byte too many asked for: the rest is told and left alone.
        let mut b = [0x55u8; 40];
        let r = unit.execute(&[0x12, 0, 0, 0, 40, 0], ScsiData::In(&mut b), 1_000);
        kt_assert_eq!((r.is_good(), r.resid, b[2], b[36]), (true, 4, 5, 0x55));
        let r = unit.execute(
            &[0x2A, 0, 0, 0, 0, 4, 0, 0, 1, 0],
            ScsiData::Out(&[0xDD; 512]),
            0,
        );
        kt_assert_eq!((r.is_good(), c.drive.lock().medium[4 * 512]), (true, 0xDD));
        // Sense data arrive as they were sent, without a second attempt.
        let r = unit.execute(&[0x5E, 0, 0, 0, 0, 0, 0, 0, 0, 0], ScsiData::None, 1_000);
        let s = r.sense_header().map(|s| (s.key, s.asc));
        kt_assert_eq!((r.status, r.sense_len, s), (2, 18, Some((5, 0x20))));
        let r = unit.execute(&[0; 17], ScsiData::None, 1_000);
        kt_assert_eq!(r.host, host_status::DID_ERROR);

        // A user's command takes the news of a new medium: the old handle
        // must not reach it.
        let Some(old) = narf_block::find_block_device(name) else {
            return TestResult::Fail("the disk was not published");
        };
        {
            let mut v = c.drive.lock();
            v.medium = medium(0xBB, 0);
            v.attention = true;
        }
        let r = unit.execute(&[0; 6], ScsiData::None, 1_000);
        kt_assert_eq!(r.sense_header().map(|s| (s.key, s.asc)), Some((6, 0x28)));
        kt_assert!(old.write(0, 1, &[1; 512]).is_err());
        c.drive.lock().failing = true;
        let r = unit.execute(&[0; 6], ScsiData::None, 1_000);
        kt_assert_eq!(r.host, host_status::DID_ERROR);
        c.drive.lock().failing = false;

        let mut inquiry = [b' '; 36];
        inquiry[..4].copy_from_slice(&[1, 0x80, 5, 2]);
        let host: Arc<dyn ScsiHost> = Arc::new(Host(Arc::clone(&c)));
        let tape = scsi_unit::publish_other(host, 1, 0, &inquiry, &nowhere());
        let r = tape.execute(&[0; 6], ScsiData::None, 1_000);
        scsi_device::remove(&tape);
        kt_assert_eq!((tape.info().kind, tape.info().disk.is_none()), (1, true));
        kt_assert!(r.is_good());
        let r = tape.execute(&[0; 6], ScsiData::None, 1_000);
        kt_assert_eq!(r.host, host_status::DID_NO_CONNECT);
        TestResult::Pass
    };
    let r = run();
    c.drive.lock().disk = None;
    let unit = scsi_device::of_disk(name);
    d.mark_gone();
    disk::unpublish(name);
    if !unit.is_some_and(|u| u.is_gone()) || scsi_device::of_disk(name).is_some() {
        return TestResult::Fail("the SCSI device outlived its disk");
    }
    r
}
kernel_test_in!("drivers/storage/scsi", smoke_scsi_pass_through);

/// The block sizes `sd_read_capacity` takes, and the ones it does not.
fn smoke_scsi_large_blocks() -> TestResult {
    if !dma_is_physical() {
        return NEEDS_PHYSICAL;
    }
    for bs in [8192usize, 65536] {
        let Some((c, d)) = changer_with_blocks(false, bs, alloc::vec![0xAA; 8 * bs]) else {
            return TestResult::Fail("a disk with large blocks did not attach");
        };
        let b = ScsiBlock::new(Arc::clone(&d));
        kt_assert_eq!((b.lba_size() as usize, b.capacity()), (bs, 8));
        // Three blocks: more than one command where a block fills one.
        let data: Vec<u8> = (0..3 * bs).map(|i| (i / 512 + i) as u8).collect();
        let mut back = alloc::vec![0u8; 3 * bs];
        kt_assert_eq!(b.write(2, 3, &data), Ok(()));
        kt_assert_eq!(b.read(2, 3, &mut back), Ok(()));
        kt_assert!(back == data);
        {
            let v = c.drive.lock();
            kt_assert!(v.medium[2 * bs..5 * bs] == data[..]);
            kt_assert!(v.medium[..2 * bs].iter().all(|&x| x == 0xAA));
            kt_assert!(v.medium[5 * bs..].iter().all(|&x| x == 0xAA));
        }
        c.drive.lock().disk = None;
    }
    for bs in [256usize, 1536, 1 << 17] {
        kt_assert!(changer_with_blocks(false, bs, alloc::vec![0; 8 * bs]).is_none());
    }
    TestResult::Pass
}
kernel_test_in!("drivers/storage/scsi", smoke_scsi_large_blocks);

fn smoke_scsi_swap_under_way() -> TestResult {
    if !dma_is_physical() {
        return NEEDS_PHYSICAL;
    }
    let Some((c, d)) = changer(false, medium(0xAA, 0)) else {
        return TestResult::Fail("the drive did not attach");
    };
    // After the first of three chunks.
    let b = ScsiBlock::new(Arc::clone(&d));
    c.drive.lock().swap_after = Some((1, medium(0xBB, 0)));
    let data = alloc::vec![0xEE; 384 * 512];
    kt_assert_eq!(b.write(8, 384, &data), Err(BlockIoError::DriverError));
    let untouched = |m: &[u8], fill| m[512..].iter().all(|&x| x == fill);
    kt_assert!(untouched(&c.drive.lock().medium, 0xBB));

    // While the command waits for its second try.
    let b = ScsiBlock::new(Arc::clone(&d));
    {
        let mut v = c.drive.lock();
        v.busy = true;
        v.swap_after = Some((0, medium(0xDD, 0)));
    }
    kt_assert_eq!(b.write(8, 1, &data), Err(BlockIoError::DriverError));
    kt_assert!(untouched(&c.drive.lock().medium, 0xDD));

    // The queue of an old handle refuses too, without a command.
    let syncs = c.drive.lock().syncs;
    kt_assert!(matches!(finish(BlockQueue::flush(&b)), Some(Err(_))));
    let range = LbaRange {
        start: 0,
        blocks: 1,
    };
    kt_assert!(matches!(finish(b.discard(range)), Some(Err(_))));
    kt_assert_eq!(c.drive.lock().syncs, syncs);
    let b = ScsiBlock::new(Arc::clone(&d));
    kt_assert!(matches!(finish(BlockQueue::flush(&b)), Some(Ok(()))));
    kt_assert_eq!(c.drive.lock().syncs, syncs + 1);
    c.drive.lock().disk = None;
    TestResult::Pass
}
kernel_test_in!("drivers/storage/scsi", smoke_scsi_swap_under_way);

fn smoke_scsi_slow_disc() -> TestResult {
    if !dma_is_physical() {
        return NEEDS_PHYSICAL;
    }
    let Some((c, d)) = changer(true, Vec::new()) else {
        return TestResult::Fail("the drive did not attach");
    };
    let capacity = || ScsiBlock::new(Arc::clone(&d)).capacity();
    d.poll_medium();
    kt_assert_eq!(capacity(), 0);
    // A disc that cannot be read yet, and is announced only once.
    {
        let mut v = c.drive.lock();
        v.medium = alloc::vec![0x11; 64 * 2048];
        v.failing = true;
    }
    d.poll_medium();
    kt_assert_eq!(capacity(), 0);
    c.drive.lock().failing = false;
    d.poll_medium();
    kt_assert_eq!(capacity(), 64);
    // A hiccup of the drive does not take the disc away.
    let b = ScsiBlock::new(Arc::clone(&d));
    c.drive.lock().failing = true;
    d.poll_medium();
    c.drive.lock().failing = false;
    let mut r = alloc::vec![0u8; 2048];
    kt_assert_eq!((b.read(5, 1, &mut r), r[0]), (Ok(()), 0x11));
    c.drive.lock().disk = None;
    TestResult::Pass
}
kernel_test_in!("drivers/storage/scsi", smoke_scsi_slow_disc);
