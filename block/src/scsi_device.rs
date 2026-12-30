// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/scsi/{scsi_device.h,scsi_status.h,
// scsi_proto.h}, drivers/scsi/{scsi_common.c,scsi_ioctl.c}, v6.8.
// Linux kernel credits: see LICENSES.md.

//! SCSI logical units, for those who send them commands of their own.
//!
//! A driver whose device speaks SCSI (USB storage, virtio-scsi, an ATAPI
//! drive), or is made to (libata's translation for ATA disks), registers a
//! [`ScsiDevice`] with [`add`] for each logical unit, beside the block device
//! it may be. `/dev/sg*` and the `SG_IO` ioctls, in the filesystem crate,
//! find them here. The block layer's own requests do not come this way.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_lib::shared_alloc::shared_clone;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

use crate::disk_policy;
use crate::scsi::{self, STATUS_CHECK_CONDITION};

/// `SCSI_SENSE_BUFFERSIZE`.
pub const SENSE_SIZE: usize = 96;
/// The longest command (`sizeof(scsi_cmnd.cmnd)`).
pub const MAX_CDB: usize = 32;

/// `enum scsi_host_status`: what became of a command short of the device.
pub mod host_status {
    pub const DID_OK: u8 = 0x00;
    pub const DID_NO_CONNECT: u8 = 0x01;
    pub const DID_BUS_BUSY: u8 = 0x02;
    pub const DID_TIME_OUT: u8 = 0x03;
    pub const DID_BAD_TARGET: u8 = 0x04;
    pub const DID_ABORT: u8 = 0x05;
    pub const DID_PARITY: u8 = 0x06;
    pub const DID_ERROR: u8 = 0x07;
    pub const DID_RESET: u8 = 0x08;
    pub const DID_BAD_INTR: u8 = 0x09;
    pub const DID_PASSTHROUGH: u8 = 0x0a;
    pub const DID_SOFT_ERROR: u8 = 0x0b;
    pub const DID_TRANSPORT_DISRUPTED: u8 = 0x0e;
}
use host_status::{DID_NO_CONNECT, DID_OK};

/// A command's data and which way it goes.
#[derive(Debug)]
pub enum ScsiData<'a> {
    None,
    /// From the device.
    In(&'a mut [u8]),
    /// To the device.
    Out(&'a [u8]),
}

impl ScsiData<'_> {
    pub fn len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::In(data) => data.len(),
            Self::Out(data) => data.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The same data, for one attempt of several.
    pub fn reborrow(&mut self) -> ScsiData<'_> {
        match self {
            Self::None => ScsiData::None,
            Self::In(data) => ScsiData::In(data),
            Self::Out(data) => ScsiData::Out(data),
        }
    }
}

/// How a command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScsiResult {
    /// The SCSI status byte (`crate::scsi::STATUS_*`).
    pub status: u8,
    /// One of [`host_status`].
    pub host: u8,
    /// Bytes of the data that were not transferred.
    pub resid: u32,
    /// Bytes of `sense` that are valid; 0 without any.
    pub sense_len: u8,
    pub sense: [u8; SENSE_SIZE],
}

impl ScsiResult {
    /// GOOD, with `resid` bytes less than asked for.
    pub const fn good(resid: u32) -> Self {
        Self {
            status: scsi::STATUS_GOOD,
            host: DID_OK,
            resid,
            sense_len: 0,
            sense: [0; SENSE_SIZE],
        }
    }

    /// A command that did not get to an answer from the device.
    pub const fn host(host: u8, resid: u32) -> Self {
        let mut r = Self::good(resid);
        r.host = host;
        r
    }

    /// `status` as the device gave it, with the `sense` it sent along.
    pub fn device(status: u8, resid: u32, sense: &[u8]) -> Self {
        let mut r = Self::good(resid);
        r.status = status;
        let len = sense.len().min(SENSE_SIZE);
        r.sense[..len].copy_from_slice(&sense[..len]);
        r.count_sense();
        r
    }

    /// `scsi_io_completion_nz_result`: as many bytes of sense data as they say
    /// they are, and none with GOOD.
    fn count_sense(&mut self) {
        self.sense_len = match SenseHeader::parse(&self.sense) {
            Some(_) if self.status != scsi::STATUS_GOOD => {
                (8 + usize::from(self.sense[7])).min(SENSE_SIZE) as u8
            }
            _ => 0,
        };
    }

    /// `scsi_build_sense`: CHECK CONDITION with sense data in descriptor or
    /// fixed format.
    pub fn check(descriptor: bool, key: u8, asc: u8, ascq: u8) -> Self {
        let mut r = Self::good(0);
        r.status = STATUS_CHECK_CONDITION;
        if descriptor {
            r.sense[0] = 0x72;
            r.sense[1] = key;
            r.sense[2] = asc;
            r.sense[3] = ascq;
        } else {
            r.sense[0] = 0x70;
            r.sense[2] = key;
            r.sense[7] = 0x0a;
            r.sense[12] = asc;
            r.sense[13] = ascq;
        }
        r.count_sense();
        r
    }

    /// Where in the sense data the descriptor of type `kind` is, or a new one
    /// of `len` bytes goes; `None` if there is no room.
    fn sense_descriptor(&mut self, kind: u8, len: usize) -> Option<usize> {
        let end = (8 + usize::from(self.sense[7])).min(SENSE_SIZE);
        let mut at = 8;
        while at + 2 <= end {
            if self.sense[at] == kind {
                return (at + len <= SENSE_SIZE).then_some(at);
            }
            at += 2 + usize::from(self.sense[at + 1]);
        }
        if end + len > SENSE_SIZE {
            return None;
        }
        self.sense[7] = (end + len - 8) as u8;
        self.sense[end] = kind;
        self.sense[end + 1] = (len - 2) as u8;
        Some(end)
    }

    /// `scsi_set_sense_information`, the block a failure was at.
    pub fn set_information(&mut self, info: u64) {
        match self.sense[0] & 0x7f {
            0x72 => {
                if let Some(at) = self.sense_descriptor(0, 12) {
                    self.sense[at + 2] = 0x80;
                    self.sense[at + 3] = 0;
                    self.sense[at + 4..at + 12].copy_from_slice(&info.to_be_bytes());
                }
            }
            0x70 => {
                self.sense[0] &= 0x7f;
                if info <= u64::from(u32::MAX) {
                    self.sense[0] |= 0x80;
                }
                self.sense[3..7].copy_from_slice(&(info as u32).to_be_bytes());
            }
            _ => {}
        }
        self.count_sense();
    }

    /// `scsi_set_sense_field_pointer`: the byte, and bit if there is one,
    /// that was wrong, of the command or else of the data.
    pub fn set_field(&mut self, field: u16, bit: Option<u8>, in_command: bool) {
        let mut flags = 0x80;
        if in_command {
            flags |= 0x40;
        }
        if let Some(bit) = bit {
            flags |= 0x8 | (bit & 7);
        }
        match self.sense[0] & 0x7f {
            0x72 => {
                if let Some(at) = self.sense_descriptor(2, 8) {
                    self.sense[at + 4] = flags;
                    self.sense[at + 5..at + 7].copy_from_slice(&field.to_be_bytes());
                }
            }
            0x70 => {
                self.sense[7] = self.sense[7].max(18);
                self.sense[15] = flags;
                self.sense[16..18].copy_from_slice(&field.to_be_bytes());
            }
            _ => {}
        }
        self.count_sense();
    }

    /// Say what the ATA registers held after a pass-through command
    /// (`ata_scsi_set_passthru_sense_fields`): `error`, `status`, `device`,
    /// then count and the three LBA registers, low bytes and high bytes.
    pub fn set_ata_registers(
        &mut self,
        [error, status, device]: [u8; 3],
        low: [u8; 4],
        high: Option<[u8; 4]>,
    ) {
        if self.sense[0] & 0x7f >= 0x72 {
            let Some(at) = self.sense_descriptor(9, 14) else {
                return;
            };
            let d = &mut self.sense[at..at + 14];
            d[1] = 12;
            d[2] = u8::from(high.is_some());
            d[3] = error;
            for (i, (low, high)) in low.into_iter().zip(high.unwrap_or_default()).enumerate() {
                d[4 + 2 * i] = high;
                d[5 + 2 * i] = low;
            }
            d[12] = device;
            d[13] = status;
        } else {
            self.sense[0] |= 0x80;
            self.sense[3] = error;
            self.sense[4] = status;
            self.sense[5] = device;
            self.sense[6] = low[0];
            if let Some([count, lba @ ..]) = high {
                self.sense[8] |= 0x80;
                if count != 0 {
                    self.sense[8] |= 0x40;
                }
                if lba != [0; 3] {
                    self.sense[8] |= 0x20;
                }
            }
            self.sense[9..12].copy_from_slice(&low[1..]);
        }
        self.count_sense();
    }

    /// The command did what it was asked to.
    pub fn is_good(&self) -> bool {
        self.host == DID_OK && self.status == scsi::STATUS_GOOD
    }

    /// `scsi_normalize_sense`.
    pub fn sense_header(&self) -> Option<SenseHeader> {
        SenseHeader::parse(&self.sense[..usize::from(self.sense_len)])
    }
}

/// `struct scsi_sense_hdr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SenseHeader {
    pub response_code: u8,
    pub key: u8,
    pub asc: u8,
    pub ascq: u8,
}

impl SenseHeader {
    /// `scsi_normalize_sense`: fixed (0x70, 0x71) or descriptor format.
    pub fn parse(sense: &[u8]) -> Option<Self> {
        let at = |i: usize| sense.get(i).copied().unwrap_or(0);
        let response_code = sense.first()? & 0x7f;
        if response_code & 0x70 != 0x70 {
            return None;
        }
        Some(if response_code >= 0x72 {
            Self {
                response_code,
                key: at(1) & 0xf,
                asc: at(2),
                ascq: at(3),
            }
        } else {
            // Bytes past the length the sense data give are not valid.
            let len = sense.len().min(8 + usize::from(at(7)));
            Self {
                response_code,
                key: at(2) & 0xf,
                asc: if len > 12 { at(12) } else { 0 },
                ascq: if len > 13 { at(13) } else { 0 },
            }
        })
    }

    /// `scsi_sense_is_deferred`: about an earlier command.
    pub fn is_deferred(&self) -> bool {
        self.response_code & 1 != 0
    }
}

/// What a reset is to reach (`SG_SCSI_RESET_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetScope {
    Device,
    Target,
    Bus,
    Host,
}

/// How commands get to a logical unit.
pub trait ScsiTransport: Send + Sync {
    /// Send one command and wait until it is over, `timeout_ms` at most
    /// (0: the transport's own limit). One attempt: whoever sends it looks
    /// at the status and the sense data.
    fn execute(&self, cdb: &[u8], data: ScsiData<'_>, timeout_ms: u32) -> ScsiResult;

    /// The most bytes one command can transfer.
    fn max_transfer(&self) -> u32;

    /// Reset; false if that failed or cannot be done.
    fn reset(&self, _scope: ResetScope) -> bool {
        false
    }
}

/// What a driver says of a logical unit.
#[derive(Clone, Debug, Default)]
pub struct ScsiInfo {
    /// `host_no:channel:id:lun`.
    pub host_no: u32,
    pub channel: u32,
    pub id: u32,
    pub lun: u64,
    /// The peripheral device type (`crate::scsi::PDT_*`).
    pub kind: u8,
    pub removable: bool,
    /// INQUIRY's version byte (`scsi_level`).
    pub version: u8,
    /// Its response data format.
    pub response_format: u8,
    pub vendor: [u8; 8],
    pub product: [u8; 16],
    pub revision: [u8; 4],
    /// The host template's `name` and `proc_name`.
    pub host_name: &'static str,
    pub proc_name: &'static str,
    /// The template's `emulated`: not a SCSI host underneath.
    pub emulated: bool,
    /// The host's `unique_id`.
    pub unique_id: u32,
    /// `dev_name` of the device the host is on, `0000:00:1f.2`.
    pub bus_name: String,
    pub cmd_per_lun: u16,
    pub queue_depth: u16,
    /// The most scatter-gather entries for one command.
    pub sg_tablesize: u16,
    /// The registry name of the block device it is, if it is one.
    pub disk: Option<String>,
    /// The directory below `/sys/devices` of the device that the host is on;
    /// empty for none.
    pub sysfs_parent: String,
}

impl ScsiInfo {
    /// Take over what standard INQUIRY data say (`scsi_probe_lun`).
    pub fn set_inquiry(&mut self, data: &[u8; 36]) {
        self.kind = data[0] & 0x1f;
        self.removable = data[1] & 0x80 != 0;
        self.version = data[2];
        self.response_format = data[3] & 0xf;
        self.vendor.copy_from_slice(&data[8..16]);
        self.product.copy_from_slice(&data[16..32]);
        self.revision.copy_from_slice(&data[32..36]);
    }

    /// `sdev->scsi_level`: the version, with room for SCSI-1 with CCS at 2.
    pub fn scsi_level(&self) -> u8 {
        let version = self.version & 0xf;
        if version >= 2 || (version == 1 && self.response_format == 1) {
            version + 1
        } else {
            version
        }
    }

    /// `host:channel:id:lun`, the device's name.
    pub fn name(&self) -> String {
        alloc::format!("{}:{}:{}:{}", self.host_no, self.channel, self.id, self.lun)
    }
}

/// Take the next `count` numbers for SCSI hosts (`host_index_ida`).
pub fn alloc_host_numbers(count: u32) -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    NEXT.fetch_add(count, Ordering::Relaxed)
}

/// Standard INQUIRY data, asked for up to three times, as the first command
/// after a reset is answered with UNIT ATTENTION. `None` if there is no
/// logical unit.
pub fn inquire(transport: &dyn ScsiTransport) -> Option<[u8; 36]> {
    let cdb = scsi::inquiry(false, 0, 36);
    for _ in 0..3 {
        let mut data = [0u8; 36];
        let r = transport.execute(&cdb, ScsiData::In(&mut data), 20_000);
        if r.is_good() {
            // Peripheral qualifier 3 or type 31: nothing there.
            return (data[0] >> 5 != 3 && data[0] & 0x1f != 0x1f && r.resid < 31).then_some(data);
        }
        if r.sense_header()
            .is_none_or(|s| s.key != scsi::SENSE_KEY_UNIT_ATTENTION)
        {
            return None;
        }
    }
    None
}

/// Why a command may not be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `scsi_cmd_allowed` says no: `EPERM`.
    NotAllowed,
    /// It may write, and the disk is protected (`narf.disks`): `EROFS`.
    Protected,
}

/// A logical unit: `struct scsi_device`.
pub struct ScsiDevice {
    info: ScsiInfo,
    transport: Arc<dyn ScsiTransport>,
    gone: AtomicBool,
    /// Settings of the `SG_*` ioctls on the block device: the timeout in
    /// milliseconds, or 0 for [`DEFAULT_SG_TIMEOUT_MS`], and a size that is
    /// only remembered.
    pub sg_timeout: AtomicU32,
    pub sg_reserved_size: AtomicU32,
    /// The device takes PREVENT ALLOW MEDIUM REMOVAL.
    pub lockable: AtomicBool,
    pub locked: AtomicBool,
}

impl core::fmt::Debug for ScsiDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScsiDevice")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

impl ScsiDevice {
    pub fn info(&self) -> &ScsiInfo {
        &self.info
    }

    /// The device was taken away ([`remove`]).
    pub fn is_gone(&self) -> bool {
        self.gone.load(Ordering::Acquire)
    }

    pub fn max_transfer(&self) -> u32 {
        self.transport.max_transfer()
    }

    /// Send one command and wait for its end.
    ///
    /// While the device says BUSY or TASK SET FULL it is sent again, for as
    /// long as the timeout (`ADD_TO_MLQUEUE`, `scsi_cmd_runtime_exceeced`).
    pub fn execute(&self, cdb: &[u8], mut data: ScsiData<'_>, timeout_ms: u32) -> ScsiResult {
        const STATUS_BUSY: u8 = 0x08;
        const STATUS_TASK_SET_FULL: u8 = 0x28;
        /// `SCSI_QUEUE_DELAY`.
        const PAUSE_MS: u64 = 3;
        let patience = narf_time::Deadline::after_ms(timeout_ms.into());
        loop {
            if self.is_gone() {
                return ScsiResult::host(DID_NO_CONNECT, data.len() as u32);
            }
            let result = self.transport.execute(cdb, data.reborrow(), timeout_ms);
            if result.host != DID_OK
                || !matches!(result.status, STATUS_BUSY | STATUS_TASK_SET_FULL)
                || patience.expired()
            {
                return result;
            }
            let pause = narf_time::Deadline::after_ms(PAUSE_MS);
            while !pause.expired() {
                if !narf_scheduler::cooperative_yield() {
                    narf_scheduler::responsive_spin_until(|| false, pause);
                }
            }
        }
    }

    pub fn reset(&self, scope: ResetScope) -> bool {
        !self.is_gone() && self.transport.reset(scope)
    }

    /// Whether a user may send `cdb`: Linux's list, unless `raw_io`
    /// (`CAP_SYS_RAWIO`), and nothing that may write to a disk that
    /// [`disk_policy`] protects, whoever asks.
    pub fn check_command(
        &self,
        cdb: &[u8],
        raw_io: bool,
        open_for_write: bool,
    ) -> Result<(), Refusal> {
        if !raw_io && !command_allowed(cdb, open_for_write) {
            return Err(Refusal::NotAllowed);
        }
        if disk_policy::policy() == disk_policy::DiskPolicy::All
            || self
                .info
                .disk
                .as_deref()
                .is_some_and(disk_policy::write_allowed)
            || changes_nothing(self.info.kind, cdb)
        {
            return Ok(());
        }
        Err(Refusal::Protected)
    }
}

/// `COMMAND_SIZE`: the length of a command, by its first byte.
pub fn command_size(opcode: u8) -> usize {
    [6, 10, 10, 12, 16, 12, 10, 10][usize::from(opcode >> 5)]
}

/// `scsi_cmd_allowed` for a user without `CAP_SYS_RAWIO`.
pub fn command_allowed(cdb: &[u8], open_for_write: bool) -> bool {
    match cdb.first().copied().unwrap_or(0xff) {
        // TEST UNIT READY, REQUEST SENSE, READ(6, 10, 12, 16), READ BUFFER,
        // READ DEFECT DATA, READ CAPACITY, READ LONG.
        0x00 | 0x03 | 0x08 | 0x28 | 0xa8 | 0x88 | 0x3c | 0x37 | 0x25 | 0x3e => true,
        // INQUIRY, MODE SENSE(6, 10), LOG SENSE, START STOP UNIT,
        // VERIFY(10, 16), REPORT LUNS, SERVICE ACTION IN(16), RECEIVE
        // DIAGNOSTIC, MAINTENANCE IN (also SEND KEY), READ BUFFER CAPACITY.
        0x12 | 0x1a | 0x5a | 0x4d | 0x1b | 0x2f | 0x8f | 0xa0 | 0x9e | 0x1c | 0xa3 | 0x5c => true,
        // Audio CD: PLAY CD, PLAY AUDIO(10), MSF, TRACK INDEX, PAUSE RESUME.
        0xbc | 0x45 | 0x47 | 0x48 | 0x4b => true,
        // CD and DVD: READ CD, READ CD MSF, DISC INFORMATION, DVD STRUCTURE,
        // HEADER, TRACK INFORMATION, SUBCHANNEL, TOC, REPORT KEY, SCAN, GET
        // CONFIGURATION, READ FORMAT CAPACITIES, GET EVENT STATUS, GET
        // PERFORMANCE, SEEK, STOP PLAY.
        0xbe | 0xb9 | 0x51 | 0xad | 0x44 | 0x52 | 0x42 | 0x43 | 0xa4 | 0xba | 0x46 | 0x23
        | 0x4a | 0xac | 0x2b | 0x4e => true,
        // ZBC IN.
        0x95 => true,
        // WRITE(6, 10, 12, 16), WRITE AND VERIFY(10, 12), WRITE LONG(10, 16),
        // WRITE SAME(10, 16, 32), ERASE, MODE SELECT(6, 10), LOG SELECT.
        0x0a | 0x2a | 0xaa | 0x8a | 0x2e | 0xae | 0x3f | 0xea | 0x41 | 0x93 | 0x0d | 0x19
        | 0x55 | 0x15 | 0x4c => open_for_write,
        // BLANK, CLOSE TRACK, SYNCHRONIZE CACHE, FORMAT UNIT, REPAIR TRACK,
        // RESERVE TRACK, SEND DVD STRUCTURE, SEND EVENT, SEND OPC, SEND CUE
        // SHEET, SET SPEED, PREVENT ALLOW, LOAD UNLOAD, SET STREAMING, SET
        // READ AHEAD.
        0xa1 | 0x5b | 0x35 | 0x04 | 0x58 | 0x53 | 0xbf | 0xa2 | 0x54 | 0x5d | 0xbb | 0x1e
        | 0xa6 | 0xb6 | 0xa7 => open_for_write,
        // ZBC OUT.
        0x94 => open_for_write,
        _ => false,
    }
}

/// Whether `cdb` leaves what is on a device of type `kind`, and how it works,
/// as it is. What is not known to does not.
pub fn changes_nothing(kind: u8, cdb: &[u8]) -> bool {
    // The commands of CD and DVD drives have the numbers of others that write
    // to a disk: UNMAP is READ SUBCHANNEL there, XPWRITE(10) READ DISC
    // INFORMATION and ERASE(12) GET PERFORMANCE.
    let cd = kind == scsi::PDT_CD_DVD;
    let at = |i: usize| cdb.get(i).copied().unwrap_or(0);
    match cdb.first().copied().unwrap_or(0xff) {
        // As in `command_allowed`, without READ BUFFER (some of its modes are
        // the vendor's), READ LONG and MAINTENANCE IN's SEND KEY.
        0x00 | 0x03 | 0x08 | 0x28 | 0xa8 | 0x88 | 0x37 | 0x25 => true,
        0x12 | 0x1a | 0x5a | 0x1b | 0x2f | 0x8f | 0xa0 | 0x1c => true,
        // SERVICE ACTION IN(16): READ CAPACITY, READ LONG, GET LBA STATUS and
        // REPORT REFERRALS. Others take elements of the disk away.
        0x9e => matches!(at(1) & 0x1f, 0x10..=0x13),
        0xbe | 0xb9 | 0x51 | 0xad | 0x44 | 0x52 | 0x42 | 0x43 | 0x46 | 0x23 | 0x4a | 0xac => cd,
        // SEEK.
        0x2b => true,
        // ZBC IN: REPORT ZONES. Others activate zones.
        0x95 => at(1) & 0x1f == 0,
        // LOG SENSE that does not save parameters.
        0x4d => at(1) & 1 == 0,
        // MAINTENANCE IN: the REPORT commands of SPC, identifying information
        // to timestamp. A CD drive takes a key there.
        0xa3 => !cd && matches!(at(1) & 0x1f, 0x05 | 0x0a..=0x0f),
        // SYNCHRONIZE CACHE(10, 16), PREVENT ALLOW MEDIUM REMOVAL.
        0x35 | 0x91 | 0x1e => true,
        // ATA PASS-THROUGH(12), which is BLANK to a CD drive, and (16).
        0xa1 => !cd && ata_changes_nothing(at(1), at(2), at(3), at(9)),
        0x85 => ata_changes_nothing(at(1), at(2), at(4), at(14)),
        _ => false,
    }
}

/// The same for the ATA command in a pass-through.
fn ata_changes_nothing(protocol: u8, flags: u8, feature: u8, command: u8) -> bool {
    const T_DIR: u8 = 1 << 3;
    // No data (3), or data from the device.
    if (protocol >> 1) & 0xf != 3 && flags & T_DIR == 0 {
        return false;
    }
    match command {
        // IDENTIFY DEVICE, IDENTIFY PACKET DEVICE, CHECK POWER MODE, FLUSH
        // CACHE and its EXT.
        0xec | 0xa1 | 0xe5 | 0xe7 | 0xea => true,
        // READ LOG EXT, READ LOG DMA EXT, READ NATIVE MAX ADDRESS and EXT.
        0x2f | 0x47 | 0xf8 | 0x27 => true,
        // READ SECTORS, READ DMA, READ MULTIPLE, READ VERIFY, with their EXT.
        0x20 | 0x24 | 0xc8 | 0x25 | 0xc4 | 0x29 | 0x40 | 0x42 => true,
        // SMART READ DATA, READ THRESHOLDS, READ LOG, RETURN STATUS.
        0xb0 => matches!(feature, 0xd0 | 0xd1 | 0xd5 | 0xda),
        _ => false,
    }
}

// ── The registry ──────────────────────────────────────────────────

/// What happened to a device, for [`set_change_hook`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Added,
    Removed,
}

/// Told of each device, outside the registry's lock.
pub type ChangeHook = fn(&TcbArc<ScsiDevice>, Change);

struct Registry {
    devices: narf_lib::tcb_arena::TcbVec<TcbArc<ScsiDevice>>,
    hook: Option<ChangeHook>,
}

static REGISTRY: IrqSafeSpinLock<Registry> = IrqSafeSpinLock::new(Registry {
    devices: narf_lib::tcb_arena::TcbVec::new(),
    hook: None,
});

/// `BLK_DEFAULT_SG_TIMEOUT`, and here in milliseconds.
pub const DEFAULT_SG_TIMEOUT_MS: u32 = 60_000;

/// Register a logical unit (`scsi_sysfs_add_sdev`).
pub fn add(info: ScsiInfo, transport: Arc<dyn ScsiTransport>) -> TcbArc<ScsiDevice> {
    // Found by the block worker or an ioctl of the family that scanned the
    // bus, and used by `/dev/sg`, sysfs and every opener of the disk.
    narf_memory::debug_assert_shared(&*transport);
    let device = TcbArc::new(ScsiDevice {
        info: shared_clone(&info),
        transport,
        gone: AtomicBool::new(false),
        sg_timeout: AtomicU32::new(0),
        sg_reserved_size: AtomicU32::new(i32::MAX as u32),
        lockable: AtomicBool::new(true),
        locked: AtomicBool::new(false),
    });
    let hook = {
        let mut registry = REGISTRY.lock();
        registry.devices.push(device.clone());
        registry.hook
    };
    if let Some(hook) = hook {
        hook(&device, Change::Added);
    }
    device
}

/// Take a logical unit away (`__scsi_remove_device`). No command is sent to
/// it from here on.
pub fn remove(device: &TcbArc<ScsiDevice>) {
    device.gone.store(true, Ordering::Release);
    let (known, hook) = {
        let mut registry = REGISTRY.lock();
        let before = registry.devices.len();
        registry.devices.retain(|d| !TcbArc::ptr_eq(d, device));
        (registry.devices.len() != before, registry.hook)
    };
    if let (true, Some(hook)) = (known, hook) {
        hook(device, Change::Removed);
    }
}

/// The logical unit that block device `name` is.
pub fn of_disk(name: &str) -> Option<TcbArc<ScsiDevice>> {
    REGISTRY
        .lock()
        .devices
        .iter()
        .find(|d| d.info.disk.as_deref() == Some(name))
        .cloned()
}

/// Every registered logical unit.
pub fn devices() -> Vec<TcbArc<ScsiDevice>> {
    REGISTRY.lock().devices.iter().cloned().collect()
}

/// Have `hook` told of every device: of those there are now, and of each that
/// comes or goes.
pub fn set_change_hook(hook: ChangeHook) {
    let present = {
        let mut registry = REGISTRY.lock();
        registry.hook = Some(hook);
        registry.devices.iter().cloned().collect::<Vec<_>>()
    };
    for device in &present {
        hook(device, Change::Added);
    }
}
