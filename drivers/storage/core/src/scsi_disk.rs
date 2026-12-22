// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 1992 Drew Eckhardt
// Copyright (C) 1993, 1994, 1995, 1999 Eric Youngdale
// Linux sources for portions of this file:
// - drivers/scsi/sd.c (sd_revalidate_disk, sd_spinup_disk, sd_read_capacity,
//   sd_read_cache_type, sd_sync_cache, sd_setup_unmap_cmnd) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/sd.c
// Modified 2026-12-22: rewritten in Rust for NARF over narf-block's sync and
// queued interfaces.
// Linux kernel credits: see LICENSES.md.

//! SCSI disks behind any host adapter (Linux `sd`).
//!
//! A host driver implements [`ScsiHost`]: it carries one command to a
//! target and reports what became of it. [`ScsiDisk::attach`] identifies
//! the logical unit (INQUIRY, spin-up, capacity, cache mode, VPD limits),
//! and the disk then serves both block interfaces over the host:
//! [`narf_block::BlockDeviceSync`] through a small pool of bounce buffers,
//! and [`narf_block::BlockQueue`] with zero-copy scatter-gather commands,
//! as many in flight as the host takes. Retries, sense handling, cache
//! drains and UNMAP live here once, for every adapter. Commands of others, from
//! `SG_IO`, come through [`crate::scsi_unit`].

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use narf_block::scsi as t10;
use narf_block::scsi_device::ResetScope;
use narf_block::{
    BlockCaps, BlockCompletion, BlockError, BlockIoError, BlockOp, BlockRequest, BlockTopology,
    BoxedCancel, BoxedCompletion, BoxedResult, CancelResult, LbaRange, QueueLimits, SgRequest,
};
use narf_io::sg::Segment;
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::sleep_pumps::{block_nested, NestedBlock};

use crate::scsi_cmd::{
    self as cmd, disposition, BlockLimits, CapacityExt, DataDir, Disposition, Failure, HostStatus,
    Payload, Provisioning, ScsiCmd, ScsiResult, UnitChange,
};
use crate::scsi_unit;

/// Linux `SD_TIMEOUT`.
const RW_TIMEOUT_MS: u64 = 30_000;
/// Linux `SD_FLUSH_TIMEOUT` (`SD_TIMEOUT * 2`).
const FLUSH_TIMEOUT_MS: u64 = 60_000;
/// Linux `SD_MAX_RETRIES`.
const MAX_RETRIES: u32 = 5;
/// Longest a busy or not-yet-ready device is waited for.
const REQUEUE_BUDGET_MS: u64 = 30_000;
/// Pause before reissuing to a busy device.
const REQUEUE_PAUSE_MS: u64 = 20;
/// Bytes one bounced sync command carries.
pub const BOUNCE_BYTES: usize = 64 * 1024;
/// Bounce buffers per disk: sync callers beyond this wait their turn.
const BOUNCE_BUFFERS: usize = 2;

/// What a host accepts in one command and altogether.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HostLimits {
    pub max_segments: u32,
    pub max_segment_bytes: u32,
    pub max_transfer_bytes: u32,
    pub dma_alignment: u32,
    /// Commands the host holds at once.
    pub queue_depth: u32,
}

/// Boxed future of one command.
pub type BoxedScsi = Pin<Box<dyn Future<Output = ScsiResult> + Send + 'static>>;

/// A SCSI host adapter (Linux `struct Scsi_Host` + its template).
///
/// Contract: a returned [`ScsiResult`] means the device no longer touches
/// the command's memory. The host owns timeouts: a command that overruns
/// `timeout_ms` is aborted, by reset if need be, and completes with
/// `TimedOut` or `Reset`. Dropping the future of [`Self::submit`] requests
/// an abort; the payload stays pinned until the terminal completion.
pub trait ScsiHost: Send + Sync {
    fn limits(&self) -> HostLimits;
    /// The adapter as a DMA master, for buffers this layer allocates.
    fn dma(&self) -> &DmaDevice;
    /// Whether [`Self::submit`] works. A host that performs one command at
    /// a time on the caller's CPU offers [`Self::execute`] only, and its
    /// disks no request queue.
    fn queued(&self) -> bool {
        false
    }
    /// Queue `cmd`, waiting for a free slot if there is none.
    fn submit(&self, _cmd: ScsiCmd) -> BoxedScsi {
        Box::pin(core::future::ready(ScsiResult::host(HostStatus::Error)))
    }
    /// Perform `cmd`, waiting for it on this CPU. Process context, no
    /// spinlock held.
    fn execute(&self, cmd: &ScsiCmd) -> ScsiResult;
    /// [`Self::execute`] for a command that may take as long as a user says:
    /// other tasks run while it is waited for.
    fn execute_long(&self, cmd: &ScsiCmd) -> ScsiResult {
        if !self.queued() {
            return self.execute(cmd);
        }
        let mut f = self.submit(cmd.clone());
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(r) = f.as_mut().poll(&mut cx) {
                return r;
            }
            if !narf_scheduler::cooperative_yield() {
                // Nothing to give way to.
                pause(1);
            }
        }
    }
    /// Wait while an [`Self::execute_long`] keeps the host from others. Called
    /// before something is taken that other tasks may spin for.
    fn make_way(&self) {}
    /// A unit attention named a change of the target's logical units or of
    /// `lun`'s parameters. Called from any context a completion is
    /// consumed in; must not wait.
    fn unit_changed(&self, _target: u32, _change: UnitChange) {}
    /// Reset `target` or more, for someone who asked for it (`SG_SCSI_RESET`).
    /// False if that cannot be done. Process context.
    fn reset(&self, _target: u32, _scope: ResetScope) -> bool {
        false
    }
}

/// Standard INQUIRY data.
pub type Inquiry = [u8; 36];

/// Why [`ScsiDisk::attach`] produced no disk.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AttachError {
    /// Nothing answers at the address.
    NoDevice,
    /// A device of a peripheral type without a driver, for
    /// [`crate::scsi_unit::publish_other`].
    NotADisk(Inquiry),
    /// It never became ready, or reports a geometry the block layer
    /// cannot carry.
    Unusable,
    NoMemory,
}

/// Capacity and mode facts that may change under a live disk.
#[derive(Copy, Clone, Debug, Default)]
struct Mode {
    write_protect: bool,
    dpofua: bool,
    wce: bool,
}

/// How the device deallocates.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Discard {
    None,
    Unmap { max_blocks: u32 },
    WriteSame { max_blocks: u32 },
}

/// What drives the unit in Linux.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Direct access: `sd`.
    Disk,
    /// CD/DVD/BD: `sr`, read only. Its medium comes and goes; without one
    /// the capacity is zero.
    Rom,
}

/// Sector size of a CD-ROM drive. Media of any other are not read.
const ROM_SECTOR: u32 = 2048;

/// One SCSI block logical unit.
pub struct ScsiDisk {
    kind: Kind,
    /// How often the medium of a removable unit may have become another
    /// one, and how much of that [`Self::revalidate`] has looked at.
    /// Transfers are refused while the two differ.
    medium: AtomicU32,
    medium_seen: AtomicU32,
    /// The drive does not report media events; poll the medium itself.
    no_events: AtomicBool,
    host: Arc<dyn ScsiHost>,
    target: u32,
    lun: u8,
    inquiry: Inquiry,
    vendor: String,
    model: String,
    revision: String,
    serial: String,
    eui64: Option<[u8; 8]>,
    lba_size: u32,
    capacity: AtomicU64,
    write_protect: AtomicBool,
    dpofua: AtomicBool,
    wce: AtomicBool,
    gone: AtomicBool,
    ext: CapacityExt,
    limits: BlockLimits,
    rotational: bool,
    removable: bool,
    discard: Discard,
    in_flight: AtomicUsize,
    bounce: IrqSafeSpinLock<Vec<Arc<DmaBuffer>>>,
}

impl core::fmt::Debug for ScsiDisk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScsiDisk")
            .field("target", &self.target)
            .field("lun", &self.lun)
            .field("model", &self.model)
            .field("lba_size", &self.lba_size)
            .field("capacity", &self.capacity.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

// ── retry policy ──────────────────────────────────────────────────

/// Decides, completion by completion, whether a command is finished. The
/// sync and async issue loops share it.
#[derive(Debug)]
pub struct Attempts {
    retries: u32,
    requeue_until_ns: u64,
}

/// The next step for a command.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Finish(Result<ScsiResult, Failure>),
    /// Reissue after this many milliseconds.
    Again(u64),
}

impl Attempts {
    /// `now_ns`: the time the command was first issued.
    pub fn new(now_ns: u64) -> Self {
        Self {
            retries: 0,
            requeue_until_ns: now_ns.saturating_add(REQUEUE_BUDGET_MS * 1_000_000),
        }
    }

    pub fn next(&mut self, r: ScsiResult, is_rw: bool, now_ns: u64) -> Step {
        let d = match disposition(&r) {
            // Every medium transfer is whole blocks: a short one failed,
            // whatever the status says.
            Disposition::Done if is_rw && r.resid != 0 => Disposition::Retry,
            d => d,
        };
        match d {
            Disposition::Done => Step::Finish(Ok(r)),
            Disposition::Fail(f) => Step::Finish(Err(f)),
            Disposition::Retry if self.retries < MAX_RETRIES => {
                self.retries += 1;
                Step::Again(0)
            }
            Disposition::Requeue if now_ns < self.requeue_until_ns => Step::Again(REQUEUE_PAUSE_MS),
            Disposition::Retry | Disposition::Requeue => Step::Finish(Err(Failure::Io)),
        }
    }
}

fn io_error(f: Failure) -> BlockIoError {
    match f {
        Failure::NoDevice => BlockIoError::DeviceRemoved,
        Failure::ReadOnly => BlockIoError::ReadOnly,
        _ => BlockIoError::DriverError,
    }
}

fn block_error(f: Failure) -> BlockError {
    match f {
        Failure::NoDevice => BlockError::DeviceRemoved,
        Failure::ReadOnly => BlockError::PermissionDenied,
        _ => BlockError::IOError,
    }
}

/// Issue `c` until it is finished, waiting on this CPU.
fn execute(host: &dyn ScsiHost, c: &ScsiCmd) -> Result<ScsiResult, Failure> {
    let mut note = |c: &ScsiCmd, r: &ScsiResult| {
        if let Some(change) = r.unit_change() {
            host.unit_changed(c.target, change);
        }
        Ok(())
    };
    execute_via(&mut |c| Ok(host.execute(c)), &mut note, c)
}

/// [`execute`] through `issue`, which may refuse; `note` sees every
/// completion and may end the command.
fn execute_via(
    issue: &mut dyn FnMut(&ScsiCmd) -> Result<ScsiResult, Failure>,
    note: &mut dyn FnMut(&ScsiCmd, &ScsiResult) -> Result<(), Failure>,
    c: &ScsiCmd,
) -> Result<ScsiResult, Failure> {
    let mut attempts = Attempts::new(narf_time::monotonic_ns());
    loop {
        let r = issue(c)?;
        note(c, &r)?;
        match attempts.next(r, c.is_rw(), narf_time::monotonic_ns()) {
            Step::Finish(done) => return done,
            Step::Again(0) => {}
            Step::Again(ms) => pause(ms),
        }
    }
}

fn pause(ms: u64) {
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(ms));
}

// ── identification ────────────────────────────────────────────────

/// Commands of the identification sequence, sharing one reply buffer.
struct Prober<'a> {
    host: &'a dyn ScsiHost,
    target: u32,
    lun: u8,
    buf: Arc<DmaBuffer>,
}

impl Prober<'_> {
    /// Sectors of the medium in a CD-ROM drive (`get_sectorsize`); zero
    /// when there is none, or none that can be read. `Err`: the drive did
    /// not say, and may another time.
    fn rom_capacity(&self) -> Result<u64, Failure> {
        let ready = self.plain(&cmd::test_unit_ready(), RW_TIMEOUT_MS);
        let reply = match ready {
            Ok(_) | Err(Failure::Unsupported) => self.read(&t10::read_capacity_10(), 8),
            Err(e) => Err(e),
        };
        let b = match reply {
            Ok(b) => b,
            Err(Failure::NotReady | Failure::NeedsStart | Failure::Unsupported) => return Ok(0),
            Err(e) => return Err(e),
        };
        let Ok((last, size)) = t10::parse_read_capacity_10(&b) else {
            return Ok(0);
        };
        // Some old recorders report raw sector sizes for 2048-byte ones.
        Ok(match size {
            0 | 2340 | 2352 | ROM_SECTOR => u64::from(last) + 1,
            _ => 0,
        })
    }

    fn new(host: &dyn ScsiHost, target: u32, lun: u8) -> Option<Prober<'_>> {
        let buf = narf_io::dma_alloc_coherent(host.dma(), 4096, DomainId::DRIVER_0).ok()?;
        Some(Prober {
            host,
            target,
            lun,
            buf: Arc::new(buf),
        })
    }

    fn plain(&self, cdb: &[u8], timeout_ms: u64) -> Result<ScsiResult, Failure> {
        let c = ScsiCmd::new(self.target, self.lun, cdb, timeout_ms);
        execute(self.host, &c)
    }

    /// Issue `cdb` reading up to `len` bytes; the bytes that arrived.
    fn read(&self, cdb: &[u8], len: usize) -> Result<Vec<u8>, Failure> {
        // A device that transfers less than it claims must not expose the
        // previous reply.
        // SAFETY: the buffer is ours between commands and holds 4096 bytes.
        unsafe { core::ptr::write_bytes(self.buf.cpu_mut_ptr::<u8>(), 0, len) };
        let c = ScsiCmd::new(self.target, self.lun, cdb, RW_TIMEOUT_MS).with_buffer(
            DataDir::In,
            &self.buf,
            len,
        );
        let r = execute(self.host, &c)?;
        let got = len - (r.resid as usize).min(len);
        let mut out = alloc::vec![0u8; got];
        // SAFETY: the command completed, so the device is done with the
        // buffer; `got <= len <= 4096`.
        unsafe {
            core::ptr::copy_nonoverlapping(self.buf.cpu_ptr::<u8>(), out.as_mut_ptr(), got);
        }
        Ok(out)
    }

    fn vpd(&self, page: u8, len: u16) -> Option<Vec<u8>> {
        self.read(&t10::inquiry(true, page, len), usize::from(len))
            .ok()
            .filter(|b| cmd::vpd_body(b, page).is_some())
    }

    /// TEST UNIT READY until ready, starting a stopped unit once
    /// (`sd_spinup_disk`).
    fn spin_up(&self) -> Result<(), Failure> {
        match self.plain(&cmd::test_unit_ready(), RW_TIMEOUT_MS) {
            Err(Failure::NeedsStart) => {
                self.plain(&cmd::start_unit(), RW_TIMEOUT_MS)?;
                self.plain(&cmd::test_unit_ready(), RW_TIMEOUT_MS)?;
            }
            // Some targets do not implement it; reads will tell.
            Ok(_) | Err(Failure::Unsupported) => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// `(blocks, block size, 16-byte form extras)`.
    fn capacity(&self, prefer_16: bool) -> Result<(u64, u32, CapacityExt), Failure> {
        let long = || -> Result<(u64, u32, CapacityExt), Failure> {
            let b = self.read(&t10::read_capacity_16(32), 32)?;
            let (last, size, _) = t10::parse_read_capacity_16(&b).map_err(|_| Failure::Io)?;
            let blocks = last.checked_add(1).ok_or(Failure::Io)?;
            Ok((blocks, size, cmd::parse_capacity_16_ext(&b)))
        };
        if prefer_16 {
            match long() {
                Ok(c) => return Ok(c),
                Err(e @ (Failure::NoDevice | Failure::Offline)) => return Err(e),
                Err(_) => {}
            }
        }
        let b = self.read(&t10::read_capacity_10(), 8)?;
        let (last, size) = t10::parse_read_capacity_10(&b).map_err(|_| Failure::Io)?;
        if last == u32::MAX {
            return long();
        }
        Ok((u64::from(last) + 1, size, CapacityExt::default()))
    }

    /// Cache mode and write protection (`sd_read_cache_type`). `Err` only
    /// when the device could not be asked.
    fn mode(&self) -> Result<Mode, Failure> {
        let ask = |cdb: &[u8], ten| match self.read(cdb, 192) {
            Ok(b) => Ok(cmd::parse_mode_caching(&b, ten)),
            Err(e @ (Failure::NoDevice | Failure::Offline)) => Err(e),
            Err(_) => Ok(None),
        };
        let mut page = ask(&cmd::mode_sense_6(0x08, 192), false)?;
        if page.is_none_or(|m| m.wce.is_none()) {
            page = ask(&cmd::mode_sense_10(0x08, 192), true)?.or(page);
        }
        let wce = match page.and_then(|m| m.wce) {
            Some(wce) => wce,
            // The device does not say. Unless it knows no SYNCHRONIZE
            // CACHE, treat it as caching: a needless drain is harmless, a
            // missing one loses data (Linux assumes write-through here).
            None => match self.plain(&cmd::sync_cache_10(), FLUSH_TIMEOUT_MS) {
                Err(e @ (Failure::NoDevice | Failure::Offline)) => return Err(e),
                Err(Failure::Unsupported) => false,
                _ => true,
            },
        };
        Ok(Mode {
            write_protect: page.is_some_and(|m| m.write_protect),
            dpofua: page.is_some_and(|m| m.dpofua),
            wce,
        })
    }
}

fn discard_method(ext: CapacityExt, limits: &BlockLimits, prov: Provisioning) -> Discard {
    if !ext.lbpme {
        return Discard::None;
    }
    if prov.unmap && limits.max_unmap_lba != 0 && limits.max_unmap_desc != 0 {
        return Discard::Unmap {
            max_blocks: limits.max_unmap_lba,
        };
    }
    if prov.write_same_16 {
        // Linux caps an unreported WRITE SAME length at SD_MAX_WS16_BLOCKS.
        let max = match u32::try_from(limits.max_write_same) {
            Ok(0) | Err(_) => 0x007F_FFFF,
            Ok(n) => n.min(0x007F_FFFF),
        };
        return Discard::WriteSame { max_blocks: max };
    }
    Discard::None
}

impl ScsiDisk {
    /// Identify the logical unit at `target`:`lun` of `host`. A removable
    /// disk needs a medium for it: its sector size is fixed from here on.
    pub fn attach(
        host: Arc<dyn ScsiHost>,
        target: u32,
        lun: u8,
    ) -> Result<Arc<ScsiDisk>, AttachError> {
        let p = Prober::new(&*host, target, lun).ok_or(AttachError::NoMemory)?;
        let reply = p
            .read(&t10::inquiry(false, 0, 36), 36)
            .map_err(|_| AttachError::NoDevice)?;
        let mut inquiry: Inquiry = [0; 36];
        inquiry[..reply.len()].copy_from_slice(&reply);
        let inq = t10::InquiryData::parse(&reply).map_err(|_| AttachError::NoDevice)?;
        // Qualifier 1 or 3: a target without this logical unit.
        if inq.peripheral_qualifier != 0 {
            return Err(AttachError::NoDevice);
        }
        let kind = match inq.peripheral_device_type {
            t10::PDT_DIRECT_ACCESS_BLOCK => Kind::Disk,
            // Write-once optical drives are read the same way.
            0x04 | 0x05 => Kind::Rom,
            _ => return Err(AttachError::NotADisk(inquiry)),
        };
        let (blocks, lba_size, ext, mode) = match kind {
            Kind::Disk => {
                p.spin_up().map_err(|_| AttachError::Unusable)?;
                let (blocks, lba_size, ext) = p
                    .capacity(inq.spc_version >= 5)
                    .map_err(|_| AttachError::Unusable)?;
                if !matches!(lba_size, 512 | 1024 | 2048 | 4096) || blocks == 0 {
                    return Err(AttachError::Unusable);
                }
                (
                    blocks,
                    lba_size,
                    ext,
                    p.mode().map_err(|_| AttachError::Unusable)?,
                )
            }
            Kind::Rom => (
                match p.rom_capacity() {
                    Ok(blocks) => blocks,
                    Err(Failure::NoDevice | Failure::Offline) => return Err(AttachError::NoDevice),
                    // Empty for now: the media monitor asks again.
                    Err(_) => 0,
                },
                ROM_SECTOR,
                CapacityExt::default(),
                Mode {
                    write_protect: true,
                    ..Default::default()
                },
            ),
        };
        // VPD exists from SPC-3 on; asking an older target may hang it
        // (Linux `scsi_device_supports_vpd`).
        let pages = if kind == Kind::Disk && inq.spc_version >= 5 {
            p.vpd(0x00, 255).unwrap_or_default()
        } else {
            Vec::new()
        };
        let has = |page: u8| cmd::vpd_body(&pages, 0x00).is_some_and(|l| l.contains(&page));
        let get = |page: u8| has(page).then(|| p.vpd(page, 255)).flatten();
        let serial = get(0x80)
            .and_then(|b| {
                let s = core::str::from_utf8(cmd::vpd_body(&b, 0x80)?).ok()?;
                Some(String::from(s.trim_matches(|c| c == ' ' || c == '\0')))
            })
            .unwrap_or_default();
        let eui64 = get(0x83).and_then(|b| cmd::parse_eui64(&b));
        let limits = get(0xB0)
            .and_then(|b| cmd::parse_block_limits(&b))
            .unwrap_or_default();
        let rotational = get(0xB1).is_none_or(|b| cmd::parse_rotational(&b));
        let prov = get(0xB2).map_or_else(Default::default, |b| cmd::parse_provisioning(&b));
        let mut bounce = Vec::with_capacity(BOUNCE_BUFFERS);
        for _ in 0..BOUNCE_BUFFERS {
            let b = narf_io::dma_alloc_coherent(host.dma(), BOUNCE_BYTES, DomainId::DRIVER_0)
                .map_err(|_| AttachError::NoMemory)?;
            bounce.push(Arc::new(b));
        }
        drop(p);
        Ok(Arc::new(ScsiDisk {
            kind,
            medium: AtomicU32::new(0),
            medium_seen: AtomicU32::new(0),
            no_events: AtomicBool::new(false),
            target,
            lun,
            inquiry,
            vendor: inq.vendor_id,
            model: inq.product_id,
            revision: inq.product_revision,
            serial,
            eui64,
            lba_size,
            capacity: AtomicU64::new(blocks),
            write_protect: AtomicBool::new(mode.write_protect),
            dpofua: AtomicBool::new(mode.dpofua),
            wce: AtomicBool::new(mode.wce),
            gone: AtomicBool::new(false),
            ext,
            limits,
            rotational,
            removable: inq.removable_medium || kind == Kind::Rom,
            discard: discard_method(ext, &limits, prov),
            in_flight: AtomicUsize::new(0),
            bounce: IrqSafeSpinLock::new(bounce),
            host,
        }))
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn target(&self) -> u32 {
        self.target
    }
    pub fn lun(&self) -> u8 {
        self.lun
    }
    pub(crate) fn host(&self) -> &Arc<dyn ScsiHost> {
        &self.host
    }
    pub fn vendor(&self) -> &str {
        &self.vendor
    }
    pub fn model(&self) -> &str {
        &self.model
    }
    pub fn revision(&self) -> &str {
        &self.revision
    }
    pub fn serial(&self) -> &str {
        &self.serial
    }
    pub fn eui64(&self) -> Option<[u8; 8]> {
        self.eui64
    }

    /// Refuse all further I/O: the device was removed.
    pub fn mark_gone(&self) {
        self.gone.store(true, Ordering::Release);
    }

    pub fn is_gone(&self) -> bool {
        self.gone.load(Ordering::Acquire)
    }

    /// Another medium may be in the drive (Linux `sdev->changed`).
    fn is_stale(&self) -> bool {
        self.medium.load(Ordering::Acquire) != self.medium_seen.load(Ordering::Acquire)
    }

    /// Re-read what may change under a live disk: capacity, cache mode and
    /// write protection. Process context.
    pub fn revalidate(&self) -> Result<(), Failure> {
        let p = Prober::new(&*self.host, self.target, self.lun).ok_or(Failure::Io)?;
        // Read first: a change during the look counts for the next one.
        let medium = self.medium.load(Ordering::Acquire);
        let looked_at = |blocks: u64| {
            let before = self.capacity.swap(blocks, Ordering::AcqRel);
            // An emptied drive ends the old medium and a filled one starts
            // another, whether or not a unit attention said so.
            let seen = if (blocks == 0) != (before == 0) {
                self.medium.fetch_add(1, Ordering::AcqRel);
                medium.wrapping_add(1)
            } else {
                medium
            };
            self.medium_seen.store(seen, Ordering::Release);
        };
        if self.kind == Kind::Rom {
            looked_at(p.rom_capacity()?);
            return Ok(());
        }
        match p.spin_up() {
            // An empty drive (`set_media_not_present`).
            Err(Failure::NotReady) if self.removable => {
                looked_at(0);
                return Ok(());
            }
            ready => ready?,
        }
        let (blocks, lba_size, _) = p.capacity(true)?;
        if lba_size != self.lba_size {
            // Reformatted: nothing holding the old geometry can go on.
            self.mark_gone();
            return Err(Failure::NoDevice);
        }
        let m = p.mode()?;
        self.write_protect.store(m.write_protect, Ordering::Release);
        self.dpofua.store(m.dpofua, Ordering::Release);
        self.wce.store(m.wce, Ordering::Release);
        looked_at(blocks);
        Ok(())
    }

    /// Notice a medium that came, went or was swapped, as Linux polls
    /// `sr_check_events` and `sd_check_events`. Nothing to do for a fixed
    /// disk. Process context.
    pub fn poll_medium(&self) {
        if !self.removable || self.is_gone() {
            return;
        }
        if self.kind == Kind::Disk {
            // The unit attention of a swap makes the disk stale.
            let ready = self.execute(None, &self.cmd(&cmd::test_unit_ready(), RW_TIMEOUT_MS));
            let empty = self.capacity.load(Ordering::Acquire) == 0;
            if self.is_stale() || ready.is_ok() == empty {
                let _ = self.revalidate();
            }
            return;
        }
        // Drives report changes cheaply; ones that do not are asked for
        // the medium itself.
        let changed = if self.no_events.load(Ordering::Relaxed) {
            None
        } else {
            let reply = Prober::new(&*self.host, self.target, self.lun)
                .ok_or(Failure::Io)
                .and_then(|p| p.read(&cmd::media_event(), 8));
            match reply {
                Ok(b) => cmd::parse_media_event(&b),
                Err(Failure::NoDevice | Failure::Offline) => return,
                Err(_) => None,
            }
        };
        match changed {
            // Stale until a look succeeds.
            Some(true) => drop(self.medium.fetch_add(1, Ordering::AcqRel)),
            Some(false) => {}
            None => self.no_events.store(true, Ordering::Relaxed),
        }
        // An empty drive is asked every time: a disc that took too long to
        // spin up is not announced again.
        if changed.is_none() || self.is_stale() || self.capacity.load(Ordering::Acquire) == 0 {
            let _ = self.revalidate();
        }
    }

    /// Take note of what a completion says changed. `Err`: the medium the
    /// command was meant for may not be the one in the drive.
    fn note(&self, c: &ScsiCmd, r: &ScsiResult) -> Result<(), Failure> {
        match r.unit_change() {
            // A fixed disk says this after a power glitch or a reset.
            Some(UnitChange::Medium) if self.removable => {
                self.medium.fetch_add(1, Ordering::AcqRel);
                return Err(Failure::NotReady);
            }
            Some(change) => self.host.unit_changed(c.target, change),
            None => {}
        }
        Ok(())
    }

    /// Whether the unit still answers: `Err` only when it is gone.
    /// Process context.
    pub fn probe_presence(&self) -> Result<(), Failure> {
        match self.execute(None, &self.cmd(&cmd::test_unit_ready(), RW_TIMEOUT_MS)) {
            Err(Failure::NoDevice) => Err(Failure::NoDevice),
            _ => Ok(()),
        }
    }

    /// Drain the write cache with commands issued through `issue`: the
    /// host's own path past its suspended gate.
    pub fn drain_cache_via(
        &self,
        issue: &mut dyn FnMut(&ScsiCmd) -> ScsiResult,
    ) -> Result<(), Failure> {
        // What a swapped medium did not get is lost already.
        if self.is_gone() || self.is_stale() || !self.wce.load(Ordering::Acquire) {
            return Ok(());
        }
        let c = self.cmd(&cmd::sync_cache_10(), FLUSH_TIMEOUT_MS);
        execute_via(&mut |c| Ok(issue(c)), &mut |c, r| self.note(c, r), &c).map(|_| ())
    }

    fn cmd(&self, cdb: &[u8], timeout_ms: u64) -> ScsiCmd {
        ScsiCmd::new(self.target, self.lun, cdb, timeout_ms)
    }

    /// `Err` unless `medium` is the one in the drive. Asked before every
    /// command and every repeat of one: a swap may have been noticed by
    /// another command since.
    fn holds(&self, medium: u32) -> Result<(), Failure> {
        if self.is_gone() {
            Err(Failure::NoDevice)
        } else if self.medium.load(Ordering::Acquire) != medium
            || self.medium_seen.load(Ordering::Acquire) != medium
        {
            Err(Failure::NotReady)
        } else {
            Ok(())
        }
    }

    /// Issue `c`, meant for medium `on` or, with `None`, for the unit.
    fn execute(&self, on: Option<u32>, c: &ScsiCmd) -> Result<ScsiResult, Failure> {
        let _g = InFlight::enter(&self.in_flight);
        execute_via(
            &mut |c| {
                match on {
                    Some(medium) => self.holds(medium)?,
                    None if self.is_gone() => return Err(Failure::NoDevice),
                    None => {}
                }
                Ok(self.host.execute(c))
            },
            &mut |c, r| self.note(c, r),
            c,
        )
    }

    /// Send someone else's command, once, and take note of what it says or
    /// may have changed.
    pub(crate) fn pass_through(&self, c: &ScsiCmd) -> ScsiResult {
        if self.is_gone() {
            return ScsiResult::host(HostStatus::NoConnect);
        }
        let _g = InFlight::enter(&self.in_flight);
        let r = self.host.execute_long(c);
        // An error here is about this command, which its sender judges.
        let _ = self.note(c, &r);
        // MODE SELECT: the write cache may be on now. Nothing else tells,
        // as the unit attention goes to other initiators.
        if self.kind == Kind::Disk
            && matches!(c.cdb[0], 0x15 | 0x55)
            && disposition(&r) == Disposition::Done
        {
            let _ = self.revalidate();
        }
        r
    }

    /// [`Self::execute`] on `medium` through the host's queue.
    async fn run(self: Arc<Self>, medium: u32, c: ScsiCmd) -> Result<ScsiResult, Failure> {
        let mut attempts = Attempts::new(narf_time::monotonic_ns());
        loop {
            self.holds(medium)?;
            let r = {
                let _g = InFlight::enter(&self.in_flight);
                self.host.submit(c.clone()).await
            };
            self.note(&c, &r)?;
            match attempts.next(r, c.is_rw(), narf_time::monotonic_ns()) {
                Step::Finish(done) => return done,
                Step::Again(0) => {}
                Step::Again(ms) => narf_time::sleep_ms(ms).await,
            }
        }
    }

    /// Whether a FUA write needs a flush behind it.
    fn fua_by_flush(&self) -> bool {
        self.wce.load(Ordering::Acquire) && !self.dpofua.load(Ordering::Acquire)
    }

    fn check_range(&self, lba: u64, blocks: u64) -> bool {
        lba.checked_add(blocks)
            .is_some_and(|end| end <= self.capacity.load(Ordering::Acquire))
    }

    fn take_bounce(&self) -> Bounce<'_> {
        loop {
            // Before the lease: a task polled on top of its holder's wait
            // could want the buffer the holder cannot give back.
            let nested = block_nested();
            if let Some(b) = self.bounce.lock().pop() {
                return Bounce {
                    disk: self,
                    buf: Some(b),
                    _nested: nested,
                };
            }
            drop(nested);
            let _ = narf_scheduler::responsive_spin_until(
                || !self.bounce.lock().is_empty(),
                narf_time::Deadline::after_ms(1000),
            );
        }
    }

    /// One sync transfer, bounced in chunks. `data` is the caller's slice:
    /// exactly one of the two is used, by direction.
    fn bounced(
        &self,
        medium: u32,
        lba: u64,
        n_blocks: u16,
        fua: bool,
        mut data: SyncData<'_>,
    ) -> Result<(), BlockIoError> {
        let bs = self.lba_size as usize;
        let total = usize::from(n_blocks) * bs;
        let (write, have) = match &data {
            SyncData::Read(b) => (false, b.len()),
            SyncData::Write(b) => (true, b.len()),
        };
        if have < total {
            return Err(BlockIoError::BufferTooSmall);
        }
        self.holds(medium).map_err(io_error)?;
        if !self.check_range(lba, u64::from(n_blocks)) {
            return Err(BlockIoError::OutOfRange);
        }
        if write && self.write_protect.load(Ordering::Acquire) {
            return Err(BlockIoError::ReadOnly);
        }
        let native_fua = fua && self.dpofua.load(Ordering::Acquire);
        let chunk = BOUNCE_BYTES.min(self.limits().max_transfer_bytes as usize) / bs * bs;
        self.host.make_way();
        let bounce = self.take_bounce();
        let buf = bounce.buf();
        let mut at = 0;
        while at < total {
            let len = chunk.min(total - at);
            let (cdb, n) = cmd::rw_cdb(
                write,
                lba + (at / bs) as u64,
                (len / bs) as u32,
                native_fua && write,
            );
            let dir = if write { DataDir::Out } else { DataDir::In };
            let c = self
                .cmd(&cdb[..n], RW_TIMEOUT_MS)
                .with_buffer(dir, buf, len);
            if let SyncData::Write(src) = &data {
                // SAFETY: the bounce buffer is leased to us and holds
                // BOUNCE_BYTES >= len; no command naming it is in flight.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        src[at..at + len].as_ptr(),
                        buf.cpu_mut_ptr::<u8>(),
                        len,
                    );
                }
            }
            self.execute(Some(medium), &c).map_err(io_error)?;
            if let SyncData::Read(dst) = &mut data {
                // SAFETY: as above; the read completed in full.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        buf.cpu_ptr::<u8>(),
                        dst[at..at + len].as_mut_ptr(),
                        len,
                    );
                }
            }
            at += len;
        }
        Ok(())
    }

    fn limits(&self) -> QueueLimits {
        let h = self.host.limits();
        let bs = self.lba_size;
        let mut max = h.max_transfer_bytes;
        if self.limits.max_transfer != 0 {
            max = max.min(self.limits.max_transfer.saturating_mul(bs));
        }
        QueueLimits {
            logical_block_size: bs,
            max_transfer_bytes: (max / bs * bs).max(bs),
            max_segments: h.max_segments,
            max_segment_bytes: h.max_segment_bytes,
            dma_alignment: h.dma_alignment,
            queue_depth: h.queue_depth,
            nr_queues: 1,
        }
    }

    /// The next deallocation command for `range` and the blocks it covers.
    fn discard_cmd(&self, range: LbaRange) -> Result<(ScsiCmd, u64), Failure> {
        let max = match self.discard {
            Discard::None => return Err(Failure::Unsupported),
            Discard::Unmap { max_blocks } | Discard::WriteSame { max_blocks } => max_blocks,
        };
        let n = range.blocks.min(u64::from(max)) as u32;
        let len = match self.discard {
            Discard::Unmap { .. } => 24,
            _ => self.lba_size as usize,
        };
        let buf = narf_io::dma_alloc_coherent(self.host.dma(), len, DomainId::DRIVER_0)
            .map_err(|_| Failure::Io)?;
        let c = if let Discard::Unmap { .. } = self.discard {
            let p = cmd::unmap_param(range.start, n);
            // SAFETY: a fresh buffer of at least 24 bytes, exclusively ours.
            unsafe {
                core::ptr::copy_nonoverlapping(p.as_ptr(), buf.cpu_mut_ptr::<u8>(), p.len());
            }
            self.cmd(&cmd::unmap(24), RW_TIMEOUT_MS)
        } else {
            // The coherent allocator returns zeroed memory: one zero block.
            self.cmd(&cmd::write_same_16_unmap(range.start, n), FLUSH_TIMEOUT_MS)
        };
        Ok((
            c.with_buffer(DataDir::Out, &Arc::new(buf), len),
            u64::from(n),
        ))
    }
}

enum SyncData<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

/// A leased bounce buffer.
struct Bounce<'a> {
    disk: &'a ScsiDisk,
    buf: Option<Arc<DmaBuffer>>,
    _nested: NestedBlock,
}

impl Bounce<'_> {
    fn buf(&self) -> &Arc<DmaBuffer> {
        self.buf.as_ref().expect("leased until drop")
    }
}

impl Drop for Bounce<'_> {
    fn drop(&mut self) {
        if let Some(b) = self.buf.take() {
            // Within the vector's initial capacity: no allocation.
            self.disk.bounce.lock().push(b);
        }
    }
}

struct InFlight<'a>(&'a AtomicUsize);

impl<'a> InFlight<'a> {
    fn enter(n: &'a AtomicUsize) -> Self {
        n.fetch_add(1, Ordering::Relaxed);
        Self(n)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

// ── block interfaces ──────────────────────────────────────────────

/// A [`ScsiDisk`] with the medium that was in it when the handle was made.
/// The registry gets a new one with each medium; whoever still holds the old
/// one, or a partition of it, gets errors instead of another medium's data.
#[derive(Clone, Debug)]
pub struct ScsiBlock {
    disk: Arc<ScsiDisk>,
    medium: u32,
}

impl ScsiBlock {
    pub fn new(disk: Arc<ScsiDisk>) -> Self {
        let medium = disk.medium_seen.load(Ordering::Acquire);
        Self { disk, medium }
    }

    /// Build and run a queued READ or WRITE over `segs`.
    fn queue_rw(
        &self,
        op: BlockOp,
        lba: u64,
        blocks: u32,
        segs: Vec<Segment>,
        payload: Payload,
        user_tag: u64,
    ) -> BoxedCompletion {
        let (write, fua) = match op {
            BlockOp::Read => (false, false),
            BlockOp::Write { fua } => (true, fua),
            BlockOp::Trim | BlockOp::WriteZeroes => {
                return narf_block::queue::ready_completion(
                    user_tag,
                    Err(BlockError::InvalidRange),
                );
            }
        };
        let (d, medium) = (&self.disk, self.medium);
        let l = d.limits();
        let refused = if let Err(e) = d.holds(medium) {
            Some(block_error(e))
        } else if narf_block::sg::fit(&segs, blocks, &l) != narf_block::sg::Fit::Fits
            || !d.check_range(lba, u64::from(blocks))
        {
            Some(BlockError::InvalidRange)
        } else if write && d.write_protect.load(Ordering::Acquire) {
            Some(BlockError::PermissionDenied)
        } else {
            None
        };
        if let Some(e) = refused {
            return narf_block::queue::ready_completion(user_tag, Err(e));
        }
        let native = fua && d.dpofua.load(Ordering::Acquire);
        let flush_after = fua && d.fua_by_flush();
        let (cdb, n) = cmd::rw_cdb(write, lba, blocks, native);
        let dir = if write { DataDir::Out } else { DataDir::In };
        let c = d
            .cmd(&cdb[..n], RW_TIMEOUT_MS)
            .with_data(dir, segs, payload);
        let disk = Arc::clone(d);
        Box::pin(async move {
            let mut r = Arc::clone(&disk).run(medium, c).await;
            if r.is_ok() && flush_after {
                let sync = disk.cmd(&cmd::sync_cache_10(), FLUSH_TIMEOUT_MS);
                r = disk.run(medium, sync).await;
            }
            BlockCompletion {
                tag: lba,
                user_tag,
                result: r.map(|_| ()).map_err(block_error),
            }
        })
    }
}

impl narf_block::BlockDeviceSync for ScsiBlock {
    fn lba_size(&self) -> u32 {
        self.disk.lba_size
    }
    fn capacity(&self) -> u64 {
        if self.disk.medium_seen.load(Ordering::Acquire) != self.medium {
            return 0;
        }
        self.disk.capacity.load(Ordering::Acquire)
    }
    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.disk
            .bounced(self.medium, lba, n_blocks, false, SyncData::Read(out))
    }
    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.disk
            .bounced(self.medium, lba, n_blocks, false, SyncData::Write(data))
    }
    fn is_read_only(&self) -> bool {
        self.disk.write_protect.load(Ordering::Acquire)
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        // Even without a cache: what went to a medium since removed must
        // not be called durable on the strength of this one.
        self.disk.holds(self.medium).map_err(io_error)?;
        if !self.disk.wce.load(Ordering::Acquire) {
            return Ok(());
        }
        // A caching device that refuses the drain fails the flush: its
        // completed writes are not durable and saying so is the contract.
        let c = self.disk.cmd(&cmd::sync_cache_10(), FLUSH_TIMEOUT_MS);
        self.disk
            .execute(Some(self.medium), &c)
            .map(|_| ())
            .map_err(io_error)
    }
    fn has_real_flush(&self) -> bool {
        true
    }
    fn capabilities(&self) -> BlockCaps {
        BlockCaps {
            volatile_cache: self.disk.wce.load(Ordering::Acquire),
            fua: self.disk.dpofua.load(Ordering::Acquire),
        }
    }
    fn write_fua(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.disk
            .bounced(self.medium, lba, n_blocks, true, SyncData::Write(data))?;
        if self.disk.fua_by_flush() {
            self.flush()?;
        }
        Ok(())
    }
    fn queue(&self) -> Option<Arc<dyn narf_block::BlockQueue>> {
        self.disk
            .host
            .queued()
            .then(|| Arc::new(self.clone()) as Arc<dyn narf_block::BlockQueue>)
    }
    fn supports_trim(&self) -> bool {
        self.disk.discard != Discard::None
    }
    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), BlockIoError> {
        self.disk.holds(self.medium).map_err(io_error)?;
        if !self.disk.check_range(lba, n_blocks) {
            return Err(BlockIoError::OutOfRange);
        }
        if self.is_read_only() {
            return Err(BlockIoError::ReadOnly);
        }
        let mut left = LbaRange {
            start: lba,
            blocks: n_blocks,
        };
        while left.blocks > 0 {
            let (c, n) = self.disk.discard_cmd(left).map_err(io_error)?;
            self.disk.execute(Some(self.medium), &c).map_err(io_error)?;
            left.start += n;
            left.blocks -= n;
        }
        Ok(())
    }
    fn topology(&self) -> BlockTopology {
        let d = &self.disk;
        let bs = d.lba_size;
        let physical = bs << d.ext.physical_exp.min(12);
        let max_discard = match d.discard {
            Discard::None => 0,
            Discard::Unmap { max_blocks } | Discard::WriteSame { max_blocks } => {
                max_blocks.saturating_mul(bs / 512)
            }
        };
        BlockTopology {
            physical_block_size: physical,
            io_min: d.limits.opt_granularity.saturating_mul(bs),
            io_opt: d.limits.opt_transfer.saturating_mul(bs),
            alignment_offset: u32::from(d.ext.lowest_aligned) * bs % physical,
            rotational: d.rotational,
            add_random: d.rotational,
            max_discard_sectors: max_discard,
            discard_granularity: d.limits.unmap_granularity.saturating_mul(bs),
            removable: d.removable,
            ..Default::default()
        }
    }
}

impl narf_block::BlockQueue for ScsiBlock {
    fn limits(&self) -> QueueLimits {
        self.disk.limits()
    }
    fn submit(&self, req: BlockRequest) -> BoxedCompletion {
        if req.op == BlockOp::Trim {
            let user_tag = req.user_tag;
            let lba = req.lba;
            let done = self.discard(LbaRange {
                start: lba,
                blocks: u64::from(req.blocks),
            });
            return Box::pin(async move {
                BlockCompletion {
                    tag: lba,
                    user_tag,
                    result: done.await,
                }
            });
        }
        let Some(buf) = narf_io::resolve_cap(&req.buffer) else {
            return narf_block::queue::ready_completion(
                req.user_tag,
                Err(BlockError::PermissionDenied),
            );
        };
        let len = u64::from(req.blocks) * u64::from(self.disk.lba_size);
        if len == 0 {
            return narf_block::queue::ready_completion(req.user_tag, Ok(()));
        }
        if len > buf.len() as u64 || len > u64::from(u32::MAX) {
            return narf_block::queue::ready_completion(
                req.user_tag,
                Err(BlockError::InvalidRange),
            );
        }
        let segs = alloc::vec![Segment {
            dma: buf.dma_addr().raw(),
            len: len as u32,
        }];
        self.queue_rw(
            req.op,
            req.lba,
            req.blocks,
            segs,
            Payload::Buffer(buf),
            req.user_tag,
        )
    }
    fn flush(&self) -> BoxedResult {
        if let Err(e) = self.disk.holds(self.medium) {
            return narf_block::queue::ready_result(Err(block_error(e)));
        }
        if !self.disk.wce.load(Ordering::Acquire) {
            return narf_block::queue::ready_result(Ok(()));
        }
        let c = self.disk.cmd(&cmd::sync_cache_10(), FLUSH_TIMEOUT_MS);
        let (disk, medium) = (Arc::clone(&self.disk), self.medium);
        Box::pin(async move { disk.run(medium, c).await.map(|_| ()).map_err(block_error) })
    }
    fn cancel(&self, _tag: u64) -> BoxedCancel {
        // Cancellation is dropping the submission future, which aborts the
        // command at the adapter; the completion tag names no live request.
        Box::pin(core::future::ready(CancelResult::NotFound))
    }
    fn in_flight(&self) -> usize {
        self.disk.in_flight.load(Ordering::Relaxed)
    }
    fn submit_sg(&self, req: SgRequest) -> BoxedCompletion {
        let Some(list) = req.resolve() else {
            return narf_block::queue::ready_completion(
                req.user_tag,
                Err(BlockError::PermissionDenied),
            );
        };
        let Some(segs) = req.segments(&list, self.disk.lba_size) else {
            return narf_block::queue::ready_completion(
                req.user_tag,
                Err(BlockError::InvalidRange),
            );
        };
        self.queue_rw(
            req.op,
            req.lba,
            req.blocks,
            segs,
            Payload::Pages(list),
            req.user_tag,
        )
    }
    fn supports_sg(&self) -> bool {
        true
    }
    fn discard(&self, range: LbaRange) -> BoxedResult {
        let d = &self.disk;
        if let Err(e) = d.holds(self.medium) {
            return narf_block::queue::ready_result(Err(block_error(e)));
        }
        if d.discard == Discard::None || !d.check_range(range.start, range.blocks) {
            return narf_block::queue::ready_result(Err(BlockError::InvalidRange));
        }
        if d.write_protect.load(Ordering::Acquire) {
            return narf_block::queue::ready_result(Err(BlockError::PermissionDenied));
        }
        let (disk, medium) = (Arc::clone(d), self.medium);
        Box::pin(async move {
            let mut left = range;
            while left.blocks > 0 {
                let (c, n) = disk.discard_cmd(left).map_err(block_error)?;
                Arc::clone(&disk)
                    .run(medium, c)
                    .await
                    .map_err(block_error)?;
                left.start += n;
                left.blocks -= n;
            }
            Ok(())
        })
    }
    fn supports_discard(&self) -> bool {
        self.disk.discard != Discard::None
    }
}

// ── publication ───────────────────────────────────────────────────

/// Where a disk hangs: what its registry and sysfs entries say about it.
#[derive(Clone, Debug)]
pub struct Attachment {
    pub pci: narf_bus::PcieAddr,
    /// PCI vendor and device id of the adapter.
    pub pci_id: (u16, u16),
    /// SCSI host number ([`narf_block::scsi_device::alloc_host_numbers`]).
    pub host_no: u32,
    /// The adapter driver's names (Linux `name` and `proc_name`).
    pub host_name: &'static str,
    pub proc_name: &'static str,
    /// It is not a SCSI host underneath.
    pub emulated: bool,
    /// The host's `unique_id`.
    pub unique_id: u32,
    /// The directory below `/sys/devices` the host is in.
    pub sysfs_parent: String,
}

impl Attachment {
    /// `dev_name` of the adapter.
    pub(crate) fn bus_name(&self) -> String {
        let a = self.pci;
        alloc::format!(
            "{:04x}:{:02x}:{:02x}.{}",
            a.segment,
            a.bus,
            a.device,
            a.function
        )
    }
}

/// Next `scsi<N>` and `sr<N>` names. Names are not reused within a boot: a
/// new disk must not appear under a name a filesystem may still hold.
static NEXT_DISK: AtomicUsize = AtomicUsize::new(0);
static NEXT_ROM: AtomicUsize = AtomicUsize::new(0);

/// What the block registry knows about a disk.
#[derive(Debug)]
struct Published {
    name: &'static str,
    disk: Arc<ScsiDisk>,
    identity: narf_block::DiskIdentity,
    /// The medium it was registered with.
    medium: AtomicU32,
}

impl Published {
    /// Register the disk, replacing an entry for an earlier medium, and the
    /// partitions of the medium in it.
    fn register(&self) {
        let handle = ScsiBlock::new(Arc::clone(&self.disk));
        self.medium.store(handle.medium, Ordering::Release);
        let surface: Arc<dyn narf_block::BlockDeviceSync> = Arc::new(handle);
        narf_block::register_block_device_with_identity(
            self.name,
            Arc::clone(&surface),
            self.identity.clone(),
        );
        // As Linux: no partitions on optical media.
        if self.disk.kind == Kind::Disk && surface.capacity() != 0 {
            let _ = narf_block::partition::scan_and_register_partitions(surface, self.name);
        }
    }

    /// Follow a change of the medium (`disk_check_media_change`). Only the
    /// media monitor calls this.
    fn follow_medium(&self) {
        let d = &self.disk;
        if d.is_gone()
            || d.is_stale()
            || d.medium_seen.load(Ordering::Acquire) == self.medium.load(Ordering::Acquire)
        {
            return;
        }
        withdraw_partitions(self.name);
        self.register();
        // `unpublish` may have come and gone in between.
        if d.is_gone() {
            withdraw(self.name);
        }
    }
}

/// Published units with removable media, for the media monitor.
static REMOVABLE: IrqSafeSpinLock<Vec<Arc<Published>>> = IrqSafeSpinLock::new(Vec::new());
/// How often each is looked at (udev's default for Linux's poll).
const MEDIA_POLL_MS: u64 = 2_000;

/// Look for media changes in every published removable unit, for good. Call
/// once, after the scheduler runs.
pub fn spawn_media_monitor() {
    narf_scheduler::spawn_stackful(async {
        loop {
            narf_time::sleep_until(narf_time::Deadline::after_ms(MEDIA_POLL_MS)).await;
            let all = REMOVABLE.lock().clone();
            for p in all {
                p.disk.poll_medium();
                p.follow_medium();
            }
        }
    });
}

/// What the media monitor does for the disk published as `name`, now.
#[doc(hidden)]
pub fn __monitor_for_test(name: &str) {
    let found = REMOVABLE.lock().iter().find(|p| p.name == name).cloned();
    if let Some(p) = found {
        p.disk.poll_medium();
        p.follow_medium();
    }
}

/// Register `disk` with the block layer, as `scsi<N>` with its partitions
/// or, for a CD-ROM drive, as `sr<N>`; returns the name.
pub fn publish(disk: &Arc<ScsiDisk>, at: &Attachment) -> &'static str {
    use narf_filesystem::sysfs::block_host::{set_disk_host, DiskHost};
    let name = match disk.kind {
        Kind::Disk => alloc::format!("scsi{}", NEXT_DISK.fetch_add(1, Ordering::Relaxed)),
        Kind::Rom => alloc::format!("sr{}", NEXT_ROM.fetch_add(1, Ordering::Relaxed)),
    };
    let name: &'static str = Box::leak(name.into_boxed_str());
    let hctl = alloc::format!("0:{}:{}", disk.target, disk.lun);
    let mut info = scsi_unit::info(&*disk.host, at, disk.target, disk.lun, &disk.inquiry);
    info.disk = Some(String::from(name));
    set_disk_host(name, DiskHost::Scsi(info.clone()));
    let identity = narf_block::DiskIdentity {
        transport: "scsi",
        // udev `path_id`: every disk of the adapter needs its own path.
        bus_path: alloc::format!("{}-scsi-0:{hctl}", at.bus_name()),
        controller: alloc::format!("host{}", at.host_no),
        model: alloc::format!("{}_{}", disk.vendor, disk.model),
        serial: disk.serial.clone(),
        firmware: disk.revision.clone(),
        vendor_id: at.pci_id.0,
        eui64: disk.eui64,
        ..Default::default()
    };
    let published = Arc::new(Published {
        name,
        disk: Arc::clone(disk),
        identity,
        medium: AtomicU32::new(0),
    });
    published.register();
    let _ = scsi_unit::add_disk(disk, info);
    if disk.removable {
        REMOVABLE.lock().push(published);
    }
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: String::from(name),
        kind: narf_drivers::BoundKind::Block,
        pci_vid: Some(at.pci_id.0),
        pci_did: Some(at.pci_id.1),
        domain: narf_drivers::BoundKind::Block.default_domain(),
    });
    name
}

/// Withdraw what [`publish`] registered under `name`, partitions first.
/// The caller has marked the disk gone.
pub fn unpublish(name: &str) {
    withdraw(name);
    if let Some(unit) = narf_block::scsi_device::of_disk(name) {
        narf_block::scsi_device::remove(&unit);
    }
    narf_filesystem::sysfs::block_host::clear_disk_host(name);
    // Dropped after the lock: the last reference frees DMA memory.
    let _dead: Vec<Arc<Published>> = {
        let mut all = REMOVABLE.lock();
        let (dead, live) = core::mem::take(&mut *all)
            .into_iter()
            .partition(|p| p.disk.is_gone());
        *all = live;
        dead
    };
}

fn withdraw(name: &str) {
    withdraw_partitions(name);
    narf_block::unregister_block_device(name);
}

fn withdraw_partitions(name: &str) {
    let parts: Vec<&'static str> = narf_block::block_devices()
        .iter()
        .filter(|e| e.parent == Some(name))
        .map(|e| e.name)
        .collect();
    for p in parts {
        narf_block::unregister_block_device(p);
    }
}
