// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 1992 Drew Eckhardt
// Copyright (C) 1993, 1994, 1995, 1999 Eric Youngdale
// Copyright (C) 1997 Eric Youngdale
// Copyright (C) 2014 Christoph Hellwig
// Linux sources for portions of this file:
// - drivers/scsi/scsi_error.c (scsi_check_sense, scsi_decide_disposition) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/scsi_error.c
// - drivers/scsi/scsi_lib.c (scsi_io_completion_action) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/scsi_lib.c
// - drivers/scsi/sd.c (sd_setup_*_cmnd, sd_read_*) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/sd.c
// Modified 2026-12-22: rewritten in Rust for NARF; the decision tables and
// command layouts follow the sources above.
// Linux kernel credits: see LICENSES.md.

//! SCSI commands as the storage host drivers exchange them, and the pure
//! decisions the disk layer ([`crate::scsi_disk`]) makes about them: CDB
//! builders and page parsers `narf_block::scsi` does not carry, sense
//! decoding in both formats, and the completion disposition (Linux
//! `scsi_decide_disposition` + `scsi_check_sense` +
//! `scsi_io_completion_action`).

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::scsi as t10;
use narf_io::sg::{PageList, Segment};
use narf_io::DmaBuffer;

/// Linux `SCSI_SENSE_BUFFERSIZE`.
pub const SENSE_BYTES: usize = 96;

pub const OP_MODE_SENSE_10: u8 = 0x5A;
pub const OP_UNMAP: u8 = 0x42;
pub const OP_READ_16: u8 = 0x88;
pub const OP_WRITE_16: u8 = 0x8A;
pub const OP_WRITE_SAME_16: u8 = 0x93;

// ── commands ──────────────────────────────────────────────────────

/// Data phase of a command.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DataDir {
    None,
    /// Device to memory.
    In,
    /// Memory to device.
    Out,
}

/// What backs a command's segments. The host keeps it alive until the
/// device can no longer touch the memory, whatever became of the submitter.
#[derive(Clone, Debug)]
pub enum Payload {
    Buffer(Arc<DmaBuffer>),
    Pages(Arc<PageList>),
}

/// One command for a [`crate::scsi_disk::ScsiHost`].
#[derive(Clone, Debug)]
pub struct ScsiCmd {
    pub target: u32,
    pub lun: u8,
    pub cdb: [u8; 16],
    pub cdb_len: u8,
    pub dir: DataDir,
    pub segs: Arc<[Segment]>,
    pub payload: Option<Payload>,
    pub timeout_ms: u64,
}

impl ScsiCmd {
    /// A command without a data phase; `cdb` is at most 16 bytes.
    pub fn new(target: u32, lun: u8, cdb: &[u8], timeout_ms: u64) -> Self {
        let mut c = [0u8; 16];
        let n = cdb.len().min(16);
        c[..n].copy_from_slice(&cdb[..n]);
        Self {
            target,
            lun,
            cdb: c,
            cdb_len: n as u8,
            dir: DataDir::None,
            segs: Arc::from(Vec::new()),
            payload: None,
            timeout_ms,
        }
    }

    /// Attach `segs` of `payload` as the data phase.
    pub fn with_data(mut self, dir: DataDir, segs: Vec<Segment>, payload: Payload) -> Self {
        self.dir = dir;
        self.segs = Arc::from(segs);
        self.payload = Some(payload);
        self
    }

    /// Attach the first `len` bytes of `buf` as the data phase.
    pub fn with_buffer(self, dir: DataDir, buf: &Arc<DmaBuffer>, len: usize) -> Self {
        debug_assert!(len <= buf.len());
        let seg = Segment {
            dma: buf.dma_addr().raw(),
            len: len as u32,
        };
        self.with_data(dir, alloc::vec![seg], Payload::Buffer(Arc::clone(buf)))
    }

    /// Bytes of the data phase.
    pub fn data_len(&self) -> u64 {
        self.segs.iter().map(|s| u64::from(s.len)).sum()
    }

    /// Whether this is a READ or WRITE of the medium (Linux `scsi_is_rw`).
    pub fn is_rw(&self) -> bool {
        is_rw(self.cdb[0])
    }
}

/// READ/WRITE (6), (10), (12) and (16).
pub fn is_rw(op: u8) -> bool {
    matches!(
        op,
        0x08 | 0x0A | t10::OP_READ_10 | t10::OP_WRITE_10 | 0xA8 | 0xAA | OP_READ_16 | OP_WRITE_16
    )
}

/// READ or WRITE of `blocks` at `lba`, as `sd_setup_read_write_cmnd` picks
/// the form: (10) when the address and count fit it, else (16). Returns the
/// CDB and its length.
pub fn rw_cdb(write: bool, lba: u64, blocks: u32, fua: bool) -> ([u8; 16], usize) {
    let mut cdb = [0u8; 16];
    match (u32::try_from(lba), u16::try_from(blocks)) {
        (Ok(lba), Ok(blocks)) => {
            let c = if write {
                t10::write_10(lba, blocks, fua)
            } else {
                t10::read_10(lba, blocks, fua)
            };
            cdb[..10].copy_from_slice(&c);
            (cdb, 10)
        }
        _ => {
            cdb[0] = if write { OP_WRITE_16 } else { OP_READ_16 };
            cdb[1] = if fua { 1 << 3 } else { 0 };
            cdb[2..10].copy_from_slice(&lba.to_be_bytes());
            cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
            (cdb, 16)
        }
    }
}

/// SYNCHRONIZE CACHE(10) of the whole medium.
pub fn sync_cache_10() -> [u8; 10] {
    let mut c = [0u8; 10];
    c[0] = t10::OP_SYNC_CACHE_10;
    c
}

/// TEST UNIT READY.
pub fn test_unit_ready() -> [u8; 6] {
    [t10::OP_TEST_UNIT_READY, 0, 0, 0, 0, 0]
}

/// START STOP UNIT with START set (waits for the spin-up).
pub fn start_unit() -> [u8; 6] {
    [t10::OP_START_STOP_UNIT, 0, 0, 0, 1, 0]
}

/// GET EVENT STATUS NOTIFICATION, polled, media class, 8 bytes (MMC).
pub fn media_event() -> [u8; 10] {
    [0x4A, 1, 0, 0, 1 << 4, 0, 0, 0, 8, 0]
}

/// What a [`media_event`] reply reports (Linux `sr_get_events`): whether
/// the medium came or went. `None`: the device does not report events.
pub fn parse_media_event(b: &[u8]) -> Option<bool> {
    if b.len() < 8 || be16(b, 0) < 4 || b[2] & 0x80 != 0 || b[2] & 7 != 4 {
        return None;
    }
    Some(matches!(b[4] & 0xF, 2 | 3))
}

/// MODE SENSE(6) of `page`, block descriptors disabled.
pub fn mode_sense_6(page: u8, len: u8) -> [u8; 6] {
    [t10::OP_MODE_SENSE_6, 0x08, page, 0, len, 0]
}

/// MODE SENSE(10) of `page`, block descriptors disabled.
pub fn mode_sense_10(page: u8, len: u16) -> [u8; 10] {
    let l = len.to_be_bytes();
    [OP_MODE_SENSE_10, 0x08, page, 0, 0, 0, 0, l[0], l[1], 0]
}

/// UNMAP carrying a parameter list of `len` bytes.
pub fn unmap(len: u16) -> [u8; 10] {
    let l = len.to_be_bytes();
    [OP_UNMAP, 0, 0, 0, 0, 0, 0, l[0], l[1], 0]
}

/// UNMAP parameter list with one block descriptor.
pub fn unmap_param(lba: u64, blocks: u32) -> [u8; 24] {
    let mut p = [0u8; 24];
    p[0..2].copy_from_slice(&22u16.to_be_bytes());
    p[2..4].copy_from_slice(&16u16.to_be_bytes());
    p[8..16].copy_from_slice(&lba.to_be_bytes());
    p[16..20].copy_from_slice(&blocks.to_be_bytes());
    p
}

/// WRITE SAME(16) with the UNMAP bit; carries one zeroed logical block.
pub fn write_same_16_unmap(lba: u64, blocks: u32) -> [u8; 16] {
    let mut c = [0u8; 16];
    c[0] = OP_WRITE_SAME_16;
    c[1] = 1 << 3;
    c[2..10].copy_from_slice(&lba.to_be_bytes());
    c[10..14].copy_from_slice(&blocks.to_be_bytes());
    c
}

// ── parsers ───────────────────────────────────────────────────────

fn be16(b: &[u8], at: usize) -> u32 {
    u32::from(u16::from_be_bytes([b[at], b[at + 1]]))
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// What MODE SENSE of the caching page says about the medium.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CacheMode {
    pub write_protect: bool,
    pub dpofua: bool,
    /// Write cache enabled; `None` when the caching page was absent.
    pub wce: Option<bool>,
}

/// Parse a MODE SENSE reply (`ten`: the 10-byte command's 8-byte header).
/// `None` when even the header is short.
pub fn parse_mode_caching(b: &[u8], ten: bool) -> Option<CacheMode> {
    let hdr = if ten { 8 } else { 4 };
    if b.len() < hdr {
        return None;
    }
    let (total, dev, bdl) = if ten {
        (be16(b, 0) as usize + 2, b[3], be16(b, 6) as usize)
    } else {
        (usize::from(b[0]) + 1, b[2], usize::from(b[3]))
    };
    let end = total.min(b.len());
    let mut at = hdr + bdl;
    let mut wce = None;
    while at + 2 < end {
        let subpage = b[at] & 0x40 != 0;
        if b[at] & 0x3F == 0x08 && !subpage {
            wce = Some(b[at + 2] & 0x04 != 0);
            break;
        }
        at += if subpage {
            if at + 4 > end {
                break;
            }
            4 + be16(b, at + 2) as usize
        } else {
            2 + usize::from(b[at + 1])
        };
    }
    Some(CacheMode {
        write_protect: dev & 0x80 != 0,
        dpofua: dev & 0x10 != 0,
        wce,
    })
}

/// READ CAPACITY(16) fields beyond the capacity itself.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CapacityExt {
    /// Logical blocks per physical block, as a power of two.
    pub physical_exp: u8,
    /// Lowest naturally aligned logical block.
    pub lowest_aligned: u16,
    /// Logical block provisioning is enabled (LBPME): discard may work.
    pub lbpme: bool,
}

pub fn parse_capacity_16_ext(b: &[u8]) -> CapacityExt {
    if b.len() < 16 {
        return CapacityExt::default();
    }
    CapacityExt {
        physical_exp: b[13] & 0x0F,
        lowest_aligned: (be16(b, 14) & 0x3FFF) as u16,
        lbpme: b[14] & 0x80 != 0,
    }
}

/// The body of VPD page `page` in `b`, bounded by its own length.
pub fn vpd_body(b: &[u8], page: u8) -> Option<&[u8]> {
    if b.len() < 4 || b[1] != page {
        return None;
    }
    let len = be16(b, 2) as usize;
    b.get(4..(4 + len).min(b.len()))
}

/// VPD 0xB0, block limits. Zero = not reported.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockLimits {
    pub opt_granularity: u32,
    pub max_transfer: u32,
    pub opt_transfer: u32,
    pub max_unmap_lba: u32,
    pub max_unmap_desc: u32,
    pub unmap_granularity: u32,
    pub max_write_same: u64,
}

pub fn parse_block_limits(b: &[u8]) -> Option<BlockLimits> {
    let body = vpd_body(b, 0xB0)?;
    if body.len() < 12 {
        return None;
    }
    let mut l = BlockLimits {
        opt_granularity: be16(b, 6),
        max_transfer: be32(b, 8),
        opt_transfer: be32(b, 12),
        ..Default::default()
    };
    // SBC-3 length; SBC-2 devices stop before the UNMAP fields.
    if body.len() >= 0x3C {
        l.max_unmap_lba = be32(b, 20);
        l.max_unmap_desc = be32(b, 24);
        l.unmap_granularity = be32(b, 28);
        l.max_write_same = (u64::from(be32(b, 36)) << 32) | u64::from(be32(b, 40));
    }
    Some(l)
}

/// VPD 0xB1: whether the medium rotates (a rate of 1 is "non-rotating";
/// a device that says nothing is assumed to rotate, as `sd` does).
pub fn parse_rotational(b: &[u8]) -> bool {
    match vpd_body(b, 0xB1) {
        Some(body) if body.len() >= 2 => be16(b, 4) != 1,
        _ => true,
    }
}

/// VPD 0xB2: which provisioning commands the device takes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Provisioning {
    pub unmap: bool,
    pub write_same_16: bool,
}

pub fn parse_provisioning(b: &[u8]) -> Provisioning {
    match vpd_body(b, 0xB2) {
        Some(body) if body.len() >= 2 => Provisioning {
            unmap: b[5] & 0x80 != 0,
            write_same_16: b[5] & 0x40 != 0,
        },
        _ => Provisioning::default(),
    }
}

/// VPD 0x83: the logical unit's binary EUI-64, when it reports one.
pub fn parse_eui64(b: &[u8]) -> Option<[u8; 8]> {
    let body = vpd_body(b, 0x83)?;
    let mut at = 0;
    while at + 4 <= body.len() {
        let len = usize::from(body[at + 3]);
        let id = body.get(at + 4..at + 4 + len)?;
        let binary = body[at] & 0x0F == 1;
        let of_lun = (body[at + 1] >> 4) & 0x3 == 0;
        if binary && of_lun && body[at + 1] & 0x0F == 2 && len == 8 {
            return id.try_into().ok();
        }
        at += 4 + len;
    }
    None
}

// ── sense and disposition ─────────────────────────────────────────

/// Decoded sense data, either format.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Sense {
    /// About an earlier command (response code 0x71 / 0x73).
    pub deferred: bool,
    pub key: u8,
    pub asc: u8,
    pub ascq: u8,
}

impl Sense {
    /// Linux `scsi_normalize_sense`; `None` when `b` holds no sense data.
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 8 {
            return None;
        }
        let code = b[0] & 0x7F;
        let deferred = code & 1 != 0;
        match code {
            0x70 | 0x71 => {
                // Bytes past the additional length are not valid.
                let end = (8 + usize::from(b[7])).min(b.len());
                Some(Self {
                    deferred,
                    key: b[2] & 0x0F,
                    asc: if end > 12 { b[12] } else { 0 },
                    ascq: if end > 13 { b[13] } else { 0 },
                })
            }
            0x72 | 0x73 => Some(Self {
                deferred,
                key: b[1] & 0x0F,
                asc: b[2],
                ascq: b[3],
            }),
            _ => None,
        }
    }
}

/// Sense data as the device sent them, for those who read them themselves.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct RawSense {
    len: u8,
    bytes: [u8; SENSE_BYTES],
}

impl RawSense {
    pub const NONE: Self = Self {
        len: 0,
        bytes: [0; SENSE_BYTES],
    };

    pub fn new(b: &[u8]) -> Self {
        let mut s = Self::NONE;
        let len = b.len().min(SENSE_BYTES);
        s.bytes[..len].copy_from_slice(&b[..len]);
        s.len = len as u8;
        s
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl core::fmt::Debug for RawSense {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:02x?}", self.as_slice())
    }
}

/// What became of a command at the host adapter (Linux `DID_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HostStatus {
    /// The target answered; the SCSI status is valid.
    Ok,
    /// No device at that address.
    NoConnect,
    /// Terminated by a bus, device or adapter reset.
    Reset,
    /// The transport could not take the command right now.
    BusBusy,
    /// Overran its deadline and was aborted.
    TimedOut,
    /// Transport or adapter failure.
    Error,
    /// The adapter is suspended or shut down: nothing was sent.
    Offline,
}

/// A finished command. When the host returns one, the device is done with
/// the command's memory.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScsiResult {
    pub host: HostStatus,
    pub status: u8,
    /// Bytes of the data phase that did not transfer.
    pub resid: u32,
    pub sense: Option<Sense>,
    /// What `sense` was decoded from.
    pub raw_sense: RawSense,
}

impl ScsiResult {
    /// A command the target never answered.
    pub const fn host(host: HostStatus) -> Self {
        Self {
            host,
            status: t10::STATUS_GOOD,
            resid: 0,
            sense: None,
            raw_sense: RawSense::NONE,
        }
    }

    /// CHECK CONDITION with the sense data that came along; empty for none.
    pub fn check(resid: u32, sense: &[u8]) -> Self {
        Self {
            host: HostStatus::Ok,
            status: t10::STATUS_CHECK_CONDITION,
            resid,
            sense: Sense::parse(sense),
            raw_sense: RawSense::new(sense),
        }
    }

    /// What a unit attention says changed, if this is one.
    pub fn unit_change(&self) -> Option<UnitChange> {
        let s = self.sense?;
        if self.status != t10::STATUS_CHECK_CONDITION || s.key != t10::SENSE_KEY_UNIT_ATTENTION {
            return None;
        }
        match (s.asc, s.ascq) {
            // CAPACITY DATA HAS CHANGED; INQUIRY / mode parameters changed;
            // the thin-provisioning threshold (38/07) is only a warning.
            (0x2A, 0x09 | 0x01) | (0x3F, 0x03) => Some(UnitChange::Parameters),
            (0x3F, 0x0E) => Some(UnitChange::Luns),
            // NOT READY TO READY CHANGE.
            (0x28, _) => Some(UnitChange::Medium),
            _ => None,
        }
    }
}

/// What a unit attention reported ([`ScsiResult::unit_change`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UnitChange {
    /// Capacity, cache mode or write protection may differ now.
    Parameters,
    /// The set of logical units changed.
    Luns,
    /// The medium of a removable unit may be another one.
    Medium,
}

/// Why a command finally failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The device is gone.
    NoDevice,
    /// Its adapter is suspended or shut down; the device may be fine.
    Offline,
    /// The device refused the command itself (ILLEGAL REQUEST).
    Unsupported,
    /// Write protected.
    ReadOnly,
    /// NOT READY, needs a START UNIT.
    NeedsStart,
    /// NOT READY for good, e.g. no medium.
    NotReady,
    /// Medium, hardware or transport error, after retries.
    Io,
}

/// What to do with a completed command.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Disposition {
    Done,
    /// Reissue, spending one of the command's retries.
    Retry,
    /// Reissue after a pause; bounded by time, not by count (the device is
    /// healthy but busy).
    Requeue,
    Fail(Failure),
}

/// Classify a completion.
pub fn disposition(r: &ScsiResult) -> Disposition {
    use Disposition::{Done, Fail, Requeue, Retry};
    match r.host {
        HostStatus::Ok => {}
        HostStatus::NoConnect => return Fail(Failure::NoDevice),
        HostStatus::Offline => return Fail(Failure::Offline),
        HostStatus::BusBusy => return Requeue,
        HostStatus::Reset | HostStatus::TimedOut | HostStatus::Error => return Retry,
    }
    match r.status {
        t10::STATUS_GOOD | t10::STATUS_CONDITION_MET => Done,
        t10::STATUS_BUSY | t10::STATUS_TASK_SET_FULL => Requeue,
        t10::STATUS_TASK_ABORTED => Retry,
        t10::STATUS_CHECK_CONDITION => match r.sense {
            // No sense, or sense about some earlier command: this one's
            // fate is unknown.
            None => Retry,
            Some(s) if s.deferred => Retry,
            Some(s) => sense_disposition(s),
        },
        _ => Fail(Failure::Io),
    }
}

fn sense_disposition(s: Sense) -> Disposition {
    use Disposition::{Done, Fail, Requeue, Retry};
    match s.key {
        t10::SENSE_KEY_NO_SENSE | t10::SENSE_KEY_RECOVERED_ERROR => Done,
        t10::SENSE_KEY_UNIT_ATTENTION => Retry,
        // Protection information errors (ASC 10h) do not go away.
        t10::SENSE_KEY_ABORTED_COMMAND if s.asc == 0x10 => Fail(Failure::Io),
        // Command duration limit exceeded.
        t10::SENSE_KEY_ABORTED_COMMAND if s.asc == 0x2E && (1..=3).contains(&s.ascq) => {
            Fail(Failure::Io)
        }
        t10::SENSE_KEY_ABORTED_COMMAND => Retry,
        t10::SENSE_KEY_NOT_READY => match (s.asc, s.ascq) {
            // Becoming ready, formatting, rebuilding, self-test, ALUA
            // transition, spin-up. Depopulation (04/24, 04/25) may take
            // hours and is not waited for.
            (0x04, 0x01 | 0x04..=0x0A | 0x11 | 0x14 | 0x1A | 0x1B | 0x1D) => Requeue,
            (0x04, 0x02) => Fail(Failure::NeedsStart),
            _ => Fail(Failure::NotReady),
        },
        t10::SENSE_KEY_MEDIUM_ERROR => match s.asc {
            // Unrecovered read error, address mark or record not found.
            0x11 | 0x13 | 0x14 => Fail(Failure::Io),
            _ => Retry,
        },
        // Some devices report write protection this way.
        t10::SENSE_KEY_ILLEGAL_REQUEST if s.asc == 0x27 => Fail(Failure::ReadOnly),
        t10::SENSE_KEY_ILLEGAL_REQUEST => Fail(Failure::Unsupported),
        // SPACE ALLOCATION FAILED WRITE PROTECT: out of thin-provisioned
        // space, not a protected medium.
        t10::SENSE_KEY_DATA_PROTECT if s.asc == 0x27 && s.ascq == 0x07 => Fail(Failure::Io),
        t10::SENSE_KEY_DATA_PROTECT => Fail(Failure::ReadOnly),
        _ => Fail(Failure::Io),
    }
}
