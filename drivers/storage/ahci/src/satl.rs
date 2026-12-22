// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/ata/libata-scsi.c (ata_get_xlat_func,
// ata_scsi_simulate, ata_scsi_pass_thru, ata_scsi_rw_xlat, atapi_xlat),
// include/linux/ata.h, v6.8.
// Linux kernel credits: see LICENSES.md.

//! ATA disks as SCSI devices, the way libata translates.
//!
//! `/dev/sg*` and the `SG_IO` ioctl take SCSI commands also for a SATA disk:
//! INQUIRY and its vital product data come from IDENTIFY DEVICE, reads and
//! writes become ATA commands, and ATA PASS-THROUGH(12, 16) carries the
//! commands of `hdparm` and `smartctl` as they are. An ATAPI drive takes SCSI
//! commands itself ([`Atapi`]); only their packet and the sense data after a
//! failure are done here.
//!
//! LINUX-GAPs: no zoned disks, command duration limits, NCQ or SECURITY
//! PROTOCOL; the last is off in Linux too (`libata.allow_tpm`). No ATA
//! PASS-THROUGH(16) to an ATAPI drive. A command moves 128 KiB at most, where
//! Linux goes up to 32 MiB.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_block::scsi::{
    SENSE_KEY_ABORTED_COMMAND, SENSE_KEY_DATA_PROTECT, SENSE_KEY_HARDWARE_ERROR,
    SENSE_KEY_ILLEGAL_REQUEST, SENSE_KEY_MEDIUM_ERROR, SENSE_KEY_NOT_READY,
    SENSE_KEY_RECOVERED_ERROR, SENSE_KEY_UNIT_ATTENTION, STATUS_CHECK_CONDITION,
};
use narf_block::scsi_device::{command_size, host_status, ScsiData, ScsiResult, ScsiTransport};
use narf_lib::sync::IrqSafeSpinLock;

/// An ATA command, or the registers after one, where `command` is the status
/// and `feature` the error (`struct ata_taskfile`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Taskfile {
    pub command: u8,
    pub feature: u8,
    pub nsect: u8,
    pub lbal: u8,
    pub lbam: u8,
    pub lbah: u8,
    pub device: u8,
    /// The high bytes of a 48-bit command.
    pub hob_feature: u8,
    pub hob_nsect: u8,
    pub hob_lbal: u8,
    pub hob_lbam: u8,
    pub hob_lbah: u8,
    pub lba48: bool,
    /// Data is sent by PIO: the end of the command is told another way.
    pub pio: bool,
    /// The SCSI command of a PACKET command.
    pub packet: Option<[u8; 16]>,
}

impl Taskfile {
    /// Set the LBA and count registers.
    fn set_range(&mut self, block: u64, count: u32) {
        let lba = block.to_le_bytes();
        [self.lbal, self.lbam, self.lbah] = [lba[0], lba[1], lba[2]];
        self.nsect = count as u8;
        // LBA mode.
        self.device = 0x40;
        if self.lba48 {
            [self.hob_lbal, self.hob_lbam, self.hob_lbah] = [lba[3], lba[4], lba[5]];
            self.hob_nsect = (count >> 8) as u8;
        } else {
            self.device |= lba[3] & 0xf;
        }
    }

    /// `ata_tf_read_block`.
    fn block(&self) -> u64 {
        let low = [self.lbal, self.lbam, self.lbah];
        let high = if self.lba48 {
            [self.hob_lbal, self.hob_lbam, self.hob_lbah]
        } else {
            [self.device & 0xf, 0, 0]
        };
        u64::from_le_bytes([low[0], low[1], low[2], high[0], high[1], high[2], 0, 0])
    }
}

/// How a command ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AtaEnd {
    /// The registers after it.
    pub after: Taskfile,
    /// Bytes that were transferred.
    pub moved: usize,
    /// It failed. The status register alone does not say so: after PIO data
    /// it may still have DRQ set.
    pub failed: bool,
}

const ATA_BUSY: u8 = 0x80;
const ATA_DF: u8 = 0x20;
const ATA_CORR: u8 = 0x04;

const ATA_CMD_READ: u8 = 0xc8;
const ATA_CMD_READ_EXT: u8 = 0x25;
const ATA_CMD_WRITE: u8 = 0xca;
const ATA_CMD_WRITE_EXT: u8 = 0x35;
const ATA_CMD_WRITE_FUA_EXT: u8 = 0x3d;
const ATA_CMD_VERIFY: u8 = 0x40;
const ATA_CMD_VERIFY_EXT: u8 = 0x42;
const ATA_CMD_FLUSH: u8 = 0xe7;
const ATA_CMD_FLUSH_EXT: u8 = 0xea;
const ATA_CMD_STANDBYNOW1: u8 = 0xe0;
const ATA_CMD_SET_FEATURES: u8 = 0xef;
const ATA_CMD_PACKET: u8 = 0xa0;
pub const ATA_CMD_ID_ATA: u8 = 0xec;
pub const ATA_CMD_ID_ATAPI: u8 = 0xa1;
pub const ATA_CMD_SLEEP: u8 = 0xe6;

const SETFEATURES_XFER: u8 = 0x03;
const SETFEATURES_WC_ON: u8 = 0x02;
const SETFEATURES_WC_OFF: u8 = 0x82;
const SETFEATURES_RA_ON: u8 = 0xaa;
const SETFEATURES_RA_OFF: u8 = 0x55;

/// A command that got no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtaFailure {
    /// The device or its controller is gone, or asleep.
    Gone,
    TimedOut,
    /// The controller could not send it.
    NotSent,
}

/// A SATA port with a device.
pub trait AtaPort: Send + Sync {
    /// Issue `tf` and wait for its end.
    fn issue(
        &self,
        tf: &Taskfile,
        data: ScsiData<'_>,
        timeout_ms: u32,
    ) -> Result<AtaEnd, AtaFailure>;

    /// [`Self::issue`] a PACKET command and, if it fails, [`request_sense`]:
    /// its data go to `sense`, and the bool says whether they came.
    fn issue_packet(
        &self,
        tf: &Taskfile,
        data: ScsiData<'_>,
        timeout_ms: u32,
        sense: &mut [u8; ATAPI_SENSE_SIZE],
    ) -> Result<(AtaEnd, bool), AtaFailure> {
        let end = self.issue(tf, data, timeout_ms)?;
        let came = end.failed
            && self
                .issue(&request_sense(), ScsiData::In(sense), 5_000)
                .is_ok_and(|end| !end.failed);
        Ok((end, came))
    }

    fn max_transfer(&self) -> u32;

    /// What IDENTIFY DEVICE says has changed.
    fn identity_changed(&self, _id: &[u8; 512]) {}
}

fn failure(why: AtaFailure) -> ScsiResult {
    let host = match why {
        AtaFailure::Gone => host_status::DID_NO_CONNECT,
        AtaFailure::TimedOut => host_status::DID_TIME_OUT,
        AtaFailure::NotSent => host_status::DID_ERROR,
    };
    ScsiResult::host(host, 0)
}

/// The words of IDENTIFY DEVICE (`ata_id_*`).
#[derive(Clone, Copy)]
struct Identify<'a>(&'a [u8; 512]);

impl Identify<'_> {
    fn word(&self, i: usize) -> u16 {
        u16::from_le_bytes([self.0[2 * i], self.0[2 * i + 1]])
    }

    /// `ata_id_string`: each word has its first character in the high byte.
    fn string(&self, first_word: usize, out: &mut [u8]) {
        for (i, pair) in out.chunks_mut(2).enumerate() {
            let word = self.word(first_word + i).to_be_bytes();
            pair.copy_from_slice(&word[..pair.len()]);
        }
    }

    fn major_version(&self) -> u32 {
        match self.word(80) {
            0xffff => 0,
            word => (word & 0x7ffe).checked_ilog2().unwrap_or(0),
        }
    }

    fn has_lba48(&self) -> bool {
        self.word(83) & 0xc000 == 0x4000
            && self.word(83) & (1 << 10) != 0
            && (100..104).any(|i| self.word(i) != 0)
    }

    /// READ and WRITE MULTIPLE are set up (`dev->multi_count`).
    fn has_multiple(&self) -> bool {
        let (most, now) = (self.word(47), self.word(59));
        most >> 8 == 0x80
            && now & 0x100 != 0
            && (most & 0xff).is_power_of_two()
            && (now & 0xff).is_power_of_two()
            && now & 0xff <= most & 0xff
    }

    fn sectors(&self) -> u64 {
        if self.has_lba48() {
            (0..4).fold(0, |n, i| n | (u64::from(self.word(100 + i)) << (16 * i)))
        } else {
            u64::from(self.word(60)) | (u64::from(self.word(61)) << 16)
        }
    }

    fn logical_sector_size(&self) -> u32 {
        let w106 = self.word(106);
        if w106 & 0xc000 == 0x4000 && w106 & (1 << 12) != 0 {
            (u32::from(self.word(117)) | (u32::from(self.word(118)) << 16)).saturating_mul(2)
        } else {
            512
        }
    }

    fn log2_per_physical_sector(&self) -> u8 {
        let w106 = self.word(106);
        if w106 & 0xc000 == 0x4000 && w106 & (1 << 13) != 0 {
            (w106 & 0xf) as u8
        } else {
            0
        }
    }

    /// `ata_id_logical_sector_offset`.
    fn lowest_aligned(&self) -> u16 {
        let (word, log2) = (self.word(209), self.log2_per_physical_sector());
        if log2 > 1 && word & 0xc000 == 0x4000 && word & 0x3fff > 0 {
            (1u16 << log2).wrapping_sub(word & 0x3fff)
        } else {
            0
        }
    }

    fn features_valid(&self) -> bool {
        self.word(87) & 0xc000 == 0x4000
    }

    fn write_cache_on(&self) -> bool {
        self.features_valid() && self.word(85) & (1 << 5) != 0
    }

    fn read_ahead_on(&self) -> bool {
        self.features_valid() && self.word(85) & (1 << 6) != 0
    }

    fn has_trim(&self) -> bool {
        self.major_version() >= 7 && self.word(169) & 1 != 0
    }

    fn has_wwn(&self) -> bool {
        self.word(87) & 0xc100 == 0x4100
    }

    fn is_locked(&self) -> bool {
        self.word(128) & 7 == 7
    }

    /// The flush command there is, if there is one.
    fn flush(&self) -> Option<u8> {
        let has = |bit: u32| self.word(83) & 0xc000 == 0x4000 && self.word(83) & (1 << bit) != 0;
        if self.has_lba48() && has(13) {
            Some(ATA_CMD_FLUSH_EXT)
        } else if has(12) || self.write_cache_on() {
            Some(ATA_CMD_FLUSH)
        } else {
            None
        }
    }

    fn rotation_rate(&self) -> u16 {
        match self.word(217) {
            _ if self.major_version() < 7 => 0,
            0xffff | 2..=0x400 => 0,
            rate => rate,
        }
    }

    fn form_factor(&self) -> u8 {
        match self.word(168) & 0xf {
            size @ 1..=5 if self.major_version() >= 7 => size as u8,
            _ => 0,
        }
    }
}

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// Whether a 28-bit command reaches these blocks. A count of 256 is a 0 there.
fn lba_28_ok(block: u64, count: u32) -> bool {
    block.saturating_add(u64::from(count)) < (1 << 28) - 1 && count <= 256
}

/// The answer buffer of a command that is simulated (`ata_scsi_rbuf`), long
/// enough for the ATA Information page.
type Reply = [u8; 576];

/// What is wrong with a command: a byte of it and a bit there.
#[derive(Clone, Copy)]
enum Bad {
    Field(u16, Option<u8>),
    Parameter(u16),
    Sense(u8, u8, u8),
}

const RW_RECOVERY_PAGE: [u8; 12] = [0x01, 10, 1 << 7, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const CACHE_PAGE: [u8; 20] = [
    0x08, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const CONTROL_PAGE: [u8; 12] = [0x0a, 10, 2, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 30];

/// An ATA disk as a SCSI device.
pub struct Satl<P> {
    port: P,
    id: IrqSafeSpinLock<[u8; 512]>,
    /// Sense data in descriptor format (`ATA_DFLAG_D_SENSE`).
    descriptor_sense: AtomicBool,
}

impl<P> core::fmt::Debug for Satl<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Satl").finish_non_exhaustive()
    }
}

impl<P: AtaPort> Satl<P> {
    /// The disk on `port`, which answered IDENTIFY DEVICE with `id`.
    pub fn new(port: P, id: [u8; 512]) -> Arc<Self> {
        Arc::new(Self {
            port,
            id: IrqSafeSpinLock::new(id),
            descriptor_sense: AtomicBool::new(false),
        })
    }

    fn check(&self, key: u8, asc: u8, ascq: u8) -> ScsiResult {
        ScsiResult::check(
            self.descriptor_sense.load(Ordering::Relaxed),
            key,
            asc,
            ascq,
        )
    }

    fn refuse(&self, bad: Bad) -> ScsiResult {
        match bad {
            Bad::Field(field, bit) => {
                let mut r = self.check(SENSE_KEY_ILLEGAL_REQUEST, 0x24, 0);
                r.set_field(field, bit, true);
                r
            }
            Bad::Parameter(field) => {
                let mut r = self.check(SENSE_KEY_ILLEGAL_REQUEST, 0x26, 0);
                r.set_field(field, None, false);
                r
            }
            Bad::Sense(key, asc, ascq) => self.check(key, asc, ascq),
        }
    }

    /// Issue a command that is not a pass-through.
    fn issue(&self, tf: &Taskfile, data: ScsiData<'_>, timeout_ms: u32) -> ScsiResult {
        match self.port.issue(tf, data, timeout_ms) {
            Err(why) => failure(why),
            // `ata_gen_ata_sense`.
            Ok(AtaEnd {
                after,
                failed: true,
                ..
            }) => {
                if Identify(&self.id.lock()).is_locked() {
                    return self.check(SENSE_KEY_DATA_PROTECT, 0x74, 0x71);
                }
                let (key, asc, ascq) = sense_of(&after);
                let mut r = self.check(key, asc, ascq);
                r.set_information(after.block());
                r
            }
            Ok(_) => ScsiResult::good(0),
        }
    }

    /// `ata_scsi_rw_xlat`.
    fn read_write(
        &self,
        cdb: &[u8],
        data: ScsiData<'_>,
        timeout_ms: u32,
    ) -> Result<ScsiResult, Bad> {
        let short = |len: usize| match cdb.len() < len {
            true => Err(Bad::Field(len as u16 - 1, None)),
            false => Ok(()),
        };
        let (write, block, count, fua) = match cdb[0] {
            0x08 | 0x0a => {
                short(6)?;
                let block = be32(cdb, 0) & 0x1f_ffff;
                let count = if cdb[4] == 0 { 256 } else { u32::from(cdb[4]) };
                (cdb[0] == 0x0a, u64::from(block), count, false)
            }
            0x28 | 0x2a => {
                short(10)?;
                let (block, count) = (be32(cdb, 2), be16(cdb, 7));
                let fua = cdb[1] & (1 << 3) != 0;
                (cdb[0] == 0x2a, u64::from(block), u32::from(count), fua)
            }
            _ => {
                short(16)?;
                let block = (u64::from(be32(cdb, 2)) << 32) | u64::from(be32(cdb, 6));
                let fua = cdb[1] & (1 << 3) != 0;
                (cdb[0] == 0x8a, block, be32(cdb, 10), fua)
            }
        };
        let raw = *self.id.lock();
        let id = Identify(&raw);
        let bytes = u64::from(count) * u64::from(id.logical_sector_size());
        // `ata_check_nblocks`: more than there is data for.
        if bytes > data.len() as u64 {
            return Err(Bad::Field(0, None));
        }
        if count == 0 {
            return Ok(ScsiResult::good(0));
        }
        const OUT_OF_RANGE: Bad = Bad::Sense(SENSE_KEY_ILLEGAL_REQUEST, 0x21, 0);
        if block
            .checked_add(u64::from(count))
            .is_none_or(|end| end > id.sectors())
        {
            return Err(OUT_OF_RANGE);
        }
        let mut tf = Taskfile::default();
        // A write with FUA is a 48-bit command, and there is no read with it.
        if fua && !write {
            return Err(Bad::Field(0, None));
        }
        tf.lba48 = fua || !lba_28_ok(block, count);
        if tf.lba48 && (!id.has_lba48() || count > 65_536) {
            return Err(OUT_OF_RANGE);
        }
        tf.command = match (write, tf.lba48) {
            (false, false) => ATA_CMD_READ,
            (false, true) => ATA_CMD_READ_EXT,
            (true, false) => ATA_CMD_WRITE,
            (true, true) if fua => ATA_CMD_WRITE_FUA_EXT,
            (true, true) => ATA_CMD_WRITE_EXT,
        };
        tf.set_range(block, count);
        // The data that is asked for, whatever room there is.
        let bytes = bytes as usize;
        let data = match data {
            ScsiData::In(data) if !write => ScsiData::In(&mut data[..bytes]),
            ScsiData::Out(data) if write => ScsiData::Out(&data[..bytes]),
            _ => return Err(Bad::Sense(SENSE_KEY_ABORTED_COMMAND, 0x4b, 0x0a)),
        };
        Ok(self.issue(&tf, data, timeout_ms))
    }

    /// `ata_scsi_verify_xlat`.
    fn verify(&self, cdb: &[u8], timeout_ms: u32) -> Result<ScsiResult, Bad> {
        let (block, count) = if cdb[0] == 0x2f {
            if cdb.len() < 10 {
                return Err(Bad::Field(9, None));
            }
            (u64::from(be32(cdb, 2)), u32::from(be16(cdb, 7)))
        } else {
            if cdb.len() < 16 {
                return Err(Bad::Field(15, None));
            }
            let block = (u64::from(be32(cdb, 2)) << 32) | u64::from(be32(cdb, 6));
            (block, be32(cdb, 10))
        };
        if count == 0 {
            return Ok(ScsiResult::good(0));
        }
        let raw = *self.id.lock();
        let id = Identify(&raw);
        let mut tf = Taskfile {
            lba48: !lba_28_ok(block, count),
            ..Default::default()
        };
        if block
            .checked_add(u64::from(count))
            .is_none_or(|end| end > id.sectors())
            || (tf.lba48 && (!id.has_lba48() || count > 65_536))
        {
            return Err(Bad::Sense(SENSE_KEY_ILLEGAL_REQUEST, 0x21, 0));
        }
        tf.command = if tf.lba48 {
            ATA_CMD_VERIFY_EXT
        } else {
            ATA_CMD_VERIFY
        };
        tf.set_range(block, count);
        Ok(self.issue(&tf, ScsiData::None, timeout_ms))
    }

    /// `ata_scsi_start_stop_xlat`.
    fn start_stop(&self, cdb: &[u8], timeout_ms: u32) -> Result<ScsiResult, Bad> {
        if cdb.len() < 5 {
            return Err(Bad::Field(4, None));
        }
        // LOEJ, and the power conditions.
        if cdb[4] & 2 != 0 {
            return Err(Bad::Field(4, Some(1)));
        }
        if cdb[4] >> 4 != 0 {
            return Err(Bad::Field(4, Some(3)));
        }
        let mut tf = Taskfile::default();
        if cdb[4] & 1 != 0 {
            // Reading a sector spins it up.
            tf.command = ATA_CMD_VERIFY;
            tf.set_range(0, 1);
        } else {
            tf.command = ATA_CMD_STANDBYNOW1;
        }
        Ok(self.issue(&tf, ScsiData::None, timeout_ms))
    }

    /// `ata_scsi_pass_thru` and the end of it in `ata_scsi_qc_complete`.
    fn pass_through(
        &self,
        cdb: &[u8],
        data: ScsiData<'_>,
        timeout_ms: u32,
    ) -> Result<ScsiResult, Bad> {
        if cdb.len() < if cdb[0] == 0x85 { 16 } else { 12 } {
            return Err(Bad::Field(1, None));
        }
        let len = data.len();
        let mut tf = Taskfile::default();
        match (cdb[1] >> 1) & 0xf {
            // Non-data.
            3 => {}
            // DMA, and UDMA in and out.
            6 | 10 | 11 => {}
            // PIO in and out.
            4 | 5 => tf.pio = true,
            _ => return Err(Bad::Field(1, None)),
        }
        let has_data = (cdb[1] >> 1) & 0xf != 3;
        // No length, but data.
        if cdb[2] & 3 == 0 && len != 0 {
            return Err(Bad::Field(2, None));
        }
        let (feature_at, command_at) = if cdb[0] == 0x85 {
            if cdb[1] & 1 != 0 {
                tf.lba48 = true;
                tf.hob_feature = cdb[3];
                tf.hob_nsect = cdb[5];
                tf.hob_lbal = cdb[7];
                tf.hob_lbam = cdb[9];
                tf.hob_lbah = cdb[11];
            }
            tf.feature = cdb[4];
            tf.nsect = cdb[6];
            tf.lbal = cdb[8];
            tf.lbam = cdb[10];
            tf.lbah = cdb[12];
            tf.device = cdb[13];
            tf.command = cdb[14];
            (4, 14)
        } else {
            tf.feature = cdb[3];
            tf.nsect = cdb[4];
            tf.lbal = cdb[5];
            tf.lbam = cdb[6];
            tf.lbah = cdb[7];
            tf.device = cdb[8];
            tf.command = cdb[9];
            (3, 9)
        };
        // Device 0, whatever it says.
        tf.device &= !(1 << 4);
        // READ and WRITE LONG have sectors of another size.
        if matches!(tf.command, 0x22 | 0x23 | 0x32 | 0x33) && (!tf.pio || tf.nsect != 1) {
            return Err(Bad::Field(1, None));
        }
        // The count is for READ and WRITE MULTIPLE, and then the one that is
        // set counts. The transfer mode is the controller's. The TPM commands
        // are off, as with `libata.allow_tpm=0`.
        let multiple = matches!(tf.command, 0xc4 | 0xc5 | 0x29 | 0x39 | 0xce);
        if multiple && !Identify(&self.id.lock()).has_multiple() {
            return Err(Bad::Sense(SENSE_KEY_ABORTED_COMMAND, 0, 0));
        }
        if !multiple && cdb[1] & 0xe0 != 0 {
            return Err(Bad::Field(1, None));
        }
        if tf.command == ATA_CMD_SET_FEATURES && tf.feature == SETFEATURES_XFER {
            return Err(Bad::Field(feature_at, None));
        }
        if (0x5c..=0x5f).contains(&tf.command) {
            return Err(Bad::Field(command_at, None));
        }
        let ck_cond = cdb[2] & 0x20 != 0;
        let answer = if has_data && len == 0 {
            // A disk would wait for them. `ata_qc_issue` does not send it.
            Ok(AtaEnd {
                after: Taskfile::default(),
                moved: 0,
                failed: true,
            })
        } else {
            self.port.issue(&tf, data, timeout_ms)
        };
        let AtaEnd { after, failed, .. } = match answer {
            Ok(end) => end,
            Err(why) => return Ok(failure(why)),
        };
        let changes_identity = match tf.command {
            ATA_CMD_SET_FEATURES => matches!(
                tf.feature,
                SETFEATURES_WC_ON | SETFEATURES_WC_OFF | SETFEATURES_RA_ON | SETFEATURES_RA_OFF
            ),
            // INITIALIZE DEVICE PARAMETERS, SET MULTIPLE MODE.
            0x91 | 0xc6 => true,
            _ => false,
        };
        if changes_identity && !failed {
            self.identify_again();
        }
        let mut r = if failed {
            let (key, asc, ascq) = sense_of(&after);
            self.check(key, asc, ascq)
        } else if ck_cond {
            // ATA PASS THROUGH INFORMATION AVAILABLE.
            ScsiResult::check(true, SENSE_KEY_RECOVERED_ERROR, 0, 0x1d)
        } else {
            ScsiResult::good(0)
        };
        if r.status == STATUS_CHECK_CONDITION {
            r.set_ata_registers(
                [after.feature, after.command, after.device],
                [after.nsect, after.lbal, after.lbam, after.lbah],
                tf.lba48.then_some([
                    after.hob_nsect,
                    after.hob_lbal,
                    after.hob_lbam,
                    after.hob_lbah,
                ]),
            );
        }
        Ok(r)
    }

    /// Ask for IDENTIFY DEVICE again, as a setting in it has changed
    /// (`ata_dev_revalidate`).
    fn identify_again(&self) {
        let mut id = [0u8; 512];
        let tf = Taskfile {
            command: ATA_CMD_ID_ATA,
            pio: true,
            ..Default::default()
        };
        let end = self.port.issue(&tf, ScsiData::In(&mut id), 5_000);
        if end.is_ok_and(|end| !end.failed && end.moved == 512) {
            *self.id.lock() = id;
            self.port.identity_changed(&id);
        }
    }

    /// `ata_scsi_mode_select_xlat`.
    fn mode_select(
        &self,
        cdb: &[u8],
        data: ScsiData<'_>,
        timeout_ms: u32,
    ) -> Result<ScsiResult, Bad> {
        const PARAMETER_LENGTH: Bad = Bad::Sense(SENSE_KEY_ILLEGAL_REQUEST, 0x1a, 0);
        let six = cdb[0] == 0x15;
        let (need, header) = if six { (5, 4) } else { (9, 8) };
        if cdb.len() < need {
            return Err(Bad::Field(need as u16 - 1, None));
        }
        let len = if six {
            usize::from(cdb[4])
        } else {
            usize::from(be16(cdb, 7))
        };
        // PF set, SP clear.
        if cdb[1] & 0x11 != 0x10 {
            let bit = if cdb[1] & 1 != 0 { 1 } else { 5 };
            return Err(Bad::Field(1, Some(bit)));
        }
        let ScsiData::Out(all) = data else {
            return Err(PARAMETER_LENGTH);
        };
        if all.len() < len || len < header {
            return Err(PARAMETER_LENGTH);
        }
        let list = &all[..len];
        let descriptors = if six {
            usize::from(list[3])
        } else {
            usize::from(be16(list, 6))
        };
        if len - header < descriptors {
            return Err(PARAMETER_LENGTH);
        }
        if descriptors != 0 && descriptors != 8 {
            let at = if six { 3 } else { 6 };
            return Err(Bad::Parameter((at + descriptors + header) as u16));
        }
        let before = (header + descriptors) as u16;
        let page = &list[header + descriptors..];
        let good = Ok(ScsiResult::good(0));
        let Some(&first) = page.first() else {
            return good;
        };
        if first & 0x40 != 0 {
            // Every subpage there is, Linux takes with command duration limits.
            return Err(if page.len() < 4 {
                PARAMETER_LENGTH
            } else {
                Bad::Parameter(before)
            });
        }
        if page.len() < 2 || page.len() - 2 < usize::from(page[1]) {
            return Err(PARAMETER_LENGTH);
        }
        let (page_len, values) = (usize::from(page[1]), &page[2..]);
        // Only the one bit in the first byte may differ from what is set.
        let compare = |now: &[u8]| -> Result<(), Bad> {
            if page_len != now.len() - 2 {
                return Err(Bad::Parameter(before + page_len.min(now.len() - 2) as u16));
            }
            match (1..page_len).find(|&i| values[i] != now[i + 2]) {
                Some(at) => Err(Bad::Parameter(before + at as u16)),
                None if values.len() > page_len => Err(Bad::Parameter(u16::MAX)),
                None => Ok(()),
            }
        };
        match first & 0x3f {
            0x08 => {
                let mut now = [0u8; 20];
                caching_page(Identify(&self.id.lock()), &mut now, false);
                compare(&now)?;
                let tf = Taskfile {
                    command: ATA_CMD_SET_FEATURES,
                    feature: if values[0] & (1 << 2) != 0 {
                        SETFEATURES_WC_ON
                    } else {
                        SETFEATURES_WC_OFF
                    },
                    ..Default::default()
                };
                let r = self.issue(&tf, ScsiData::None, timeout_ms);
                if r.is_good() {
                    self.identify_again();
                }
                Ok(r)
            }
            0x0a => {
                let mut now = [0u8; 12];
                self.control_page(&mut now, false);
                compare(&now)?;
                self.descriptor_sense
                    .store(values[0] & (1 << 2) != 0, Ordering::Relaxed);
                good
            }
            _ => Err(Bad::Parameter(before)),
        }
    }

    fn control_page(&self, out: &mut [u8], changeable: bool) {
        copy_page(out, &CONTROL_PAGE, changeable);
        if changeable || self.descriptor_sense.load(Ordering::Relaxed) {
            out[2] |= 1 << 2;
        }
    }

    /// `ata_scsiop_mode_sense`: how long the answer is.
    fn mode_sense(&self, cdb: &[u8], id: Identify<'_>, out: &mut Reply) -> Result<usize, Bad> {
        let six = cdb[0] == 0x1a;
        let descriptor = cdb[1] & 8 == 0;
        let changeable = match cdb[2] >> 6 {
            // Saved values.
            3 => return Err(Bad::Sense(SENSE_KEY_ILLEGAL_REQUEST, 0x39, 0)),
            control => control == 1,
        };
        if cdb[3] != 0 && cdb[3] != 0xff {
            return Err(Bad::Field(3, None));
        }
        let header = if six { 4 } else { 8 };
        let mut at = header + if descriptor { 8 } else { 0 };
        let page = cdb[2] & 0x3f;
        if !matches!(page, 0x01 | 0x08 | 0x0a | 0x3f) {
            return Err(Bad::Field(2, None));
        }
        if matches!(page, 0x01 | 0x3f) {
            copy_page(&mut out[at..at + 12], &RW_RECOVERY_PAGE, changeable);
            at += 12;
        }
        if matches!(page, 0x08 | 0x3f) {
            caching_page(id, &mut out[at..at + 20], changeable);
            at += 20;
        }
        if matches!(page, 0x0a | 0x3f) {
            self.control_page(&mut out[at..at + 12], changeable);
            at += 12;
        }
        // 512 byte blocks, as the block layer counts.
        let block_descriptor = [0, 0, 0, 0, 0, 0, 2, 0];
        if six {
            out[0] = at as u8 - 1;
        } else {
            out[..2].copy_from_slice(&(at as u16 - 2).to_be_bytes());
        }
        if descriptor {
            out[if six { 3 } else { 7 }] = 8;
            out[header..header + 8].copy_from_slice(&block_descriptor);
        }
        Ok(at)
    }

    /// `ata_scsi_rbuf_fill` with the command's actor.
    fn simulate(&self, cdb: &[u8], data: ScsiData<'_>) -> Result<ScsiResult, Bad> {
        let out: &mut [u8] = match data {
            ScsiData::Out(_) => return Err(Bad::Sense(SENSE_KEY_ABORTED_COMMAND, 0x4b, 0x0a)),
            ScsiData::In(out) => out,
            ScsiData::None => &mut [],
        };
        // The bytes past a short command are 0.
        let mut full = [0u8; 16];
        full[..cdb.len()].copy_from_slice(cdb);
        let cdb = &full;
        let raw = *self.id.lock();
        let id = Identify(&raw);
        let mut reply: Reply = [0; 576];
        let len = match cdb[0] {
            0x12 => inquiry(cdb, id, &mut reply)?,
            0x1a | 0x5a => self.mode_sense(cdb, id, &mut reply)?,
            0x25 | 0x9e => read_capacity(cdb, id, &mut reply)?,
            0xa0 => {
                // REPORT LUNS: one, number 0.
                reply[3] = 8;
                16
            }
            _ => report_opcode(cdb, &mut reply)?,
        };
        let len = len.min(out.len());
        out[..len].copy_from_slice(&reply[..len]);
        Ok(ScsiResult::good((out.len() - len) as u32))
    }

    /// `ata_get_xlat_func` and `ata_scsi_simulate`.
    fn translate(
        &self,
        cdb: &[u8],
        data: ScsiData<'_>,
        timeout_ms: u32,
    ) -> Result<ScsiResult, Bad> {
        match cdb[0] {
            0x08 | 0x0a | 0x28 | 0x2a | 0x88 | 0x8a => self.read_write(cdb, data, timeout_ms),
            0x2f | 0x8f => self.verify(cdb, timeout_ms),
            0x1b => self.start_stop(cdb, timeout_ms),
            0x85 | 0xa1 => self.pass_through(cdb, data, timeout_ms),
            0x15 | 0x55 => self.mode_select(cdb, data, timeout_ms),
            // SYNCHRONIZE CACHE(10, 16).
            0x35 | 0x91 => {
                let Some(command) = Identify(&self.id.lock()).flush() else {
                    return Ok(ScsiResult::good(0));
                };
                let tf = Taskfile {
                    command,
                    lba48: command == ATA_CMD_FLUSH_EXT,
                    ..Default::default()
                };
                Ok(self.issue(&tf, ScsiData::None, timeout_ms))
            }
            0x12 | 0x1a | 0x5a | 0x25 | 0x9e | 0xa0 | 0xa3 => self.simulate(cdb, data),
            // REQUEST SENSE: there is none left to report.
            0x03 => Err(Bad::Sense(0, 0, 0)),
            // TEST UNIT READY, REZERO UNIT, SEEK(6, 10).
            0x00 | 0x01 | 0x0b | 0x2b => Ok(ScsiResult::good(0)),
            // SEND DIAGNOSTIC: the default self-test.
            0x1d => {
                let at = |i: usize| cdb.get(i).copied().unwrap_or(0);
                if at(1) & !(1 << 3) != 0x4 || at(3) != 0 || at(4) != 0 {
                    return Err(Bad::Field(1, None));
                }
                Ok(ScsiResult::good(0))
            }
            _ => Err(Bad::Sense(SENSE_KEY_ILLEGAL_REQUEST, 0x20, 0)),
        }
    }
}

impl<P: AtaPort> ScsiTransport for Satl<P> {
    fn execute(&self, cdb: &[u8], data: ScsiData<'_>, timeout_ms: u32) -> ScsiResult {
        // `dev->cdb_len`.
        if cdb.is_empty() || cdb.len() > 16 {
            return ScsiResult::host(host_status::DID_ERROR, 0);
        }
        match self.translate(cdb, data, timeout_ms) {
            Ok(r) => r,
            Err(bad) => self.refuse(bad),
        }
    }

    fn max_transfer(&self) -> u32 {
        self.port.max_transfer()
    }
}

/// `modecpy`: a page, or which of its bits can be changed.
fn copy_page(out: &mut [u8], page: &[u8], changeable: bool) {
    out.copy_from_slice(page);
    if changeable {
        out[2..].fill(0);
    }
}

/// `ata_msense_caching`: WCE, which can be changed, and DRA.
fn caching_page(id: Identify<'_>, out: &mut [u8], changeable: bool) {
    copy_page(out, &CACHE_PAGE, changeable);
    if changeable || id.write_cache_on() {
        out[2] |= 1 << 2;
    }
    if !changeable && !id.read_ahead_on() {
        out[12] |= 1 << 5;
    }
}

/// `ata_scsiop_inquiry`.
fn inquiry(cdb: &[u8; 16], id: Identify<'_>, out: &mut Reply) -> Result<usize, Bad> {
    // CMDDT.
    if cdb[1] & 2 != 0 {
        return Err(Bad::Field(1, None));
    }
    if cdb[1] & 1 == 0 {
        out[..8].copy_from_slice(&[0, 0, 5, 2, 95 - 4, 0, 0, 2]);
        if id.word(0) & (1 << 7) != 0 {
            out[1] |= 1 << 7;
        }
        out[8..16].copy_from_slice(b"ATA     ");
        id.string(27, &mut out[16..32]);
        // The end of the firmware revision, or its start if that is blank.
        id.string(25, &mut out[32..36]);
        if &out[32..36] == b"    " {
            id.string(23, &mut out[32..36]);
        }
        if matches!(out[32], 0 | b' ') {
            out[32..36].copy_from_slice(b"n/a ");
        }
        // SAM-3, SBC-2 and SPC-3, no version claimed.
        out[58..64].copy_from_slice(&[0x00, 0x60, 0x03, 0x20, 0x03, 0x00]);
        return Ok(96);
    }
    let page = cdb[2];
    out[1] = page;
    let len = match page {
        0x00 => {
            const PAGES: [u8; 8] = [0x00, 0x80, 0x83, 0x89, 0xb0, 0xb1, 0xb2, 0xb9];
            out[4..12].copy_from_slice(&PAGES);
            PAGES.len()
        }
        // The serial number.
        0x80 => {
            id.string(10, &mut out[4..24]);
            20
        }
        0x83 => identification(id, out),
        // ATA Information.
        0x89 => {
            out[8..16].copy_from_slice(b"linux   ");
            out[16..32].copy_from_slice(b"libata          ");
            out[32..36].copy_from_slice(b"3.00");
            // The FIS that a drive sends first: ready, and an ATA disk.
            out[36] = 0x34;
            out[37] = 1 << 7;
            out[38] = 1 << 6;
            out[40] = 1;
            out[48] = 1;
            out[56] = ATA_CMD_ID_ATA;
            out[60..572].copy_from_slice(id.0);
            0x238
        }
        // Block limits.
        0xb0 => {
            let granularity = 1u16 << id.log2_per_physical_sector();
            out[6..8].copy_from_slice(&granularity.to_be_bytes());
            if id.has_trim() {
                out[28..32].copy_from_slice(&1u32.to_be_bytes());
                out[36..44].copy_from_slice(&(65_535u64 * 64).to_be_bytes());
            }
            0x3c
        }
        // Block device characteristics.
        0xb1 => {
            out[4..6].copy_from_slice(&id.rotation_rate().to_be_bytes());
            out[7] = id.form_factor();
            0x3c
        }
        // Logical block provisioning: by WRITE SAME(16) with UNMAP.
        0xb2 => {
            out[5] = 1 << 6;
            4
        }
        _ => return Err(Bad::Field(2, None)),
    };
    out[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    Ok(len + 4)
}

/// `ata_scsiop_inq_83`: names made of the serial number, of the model and
/// the serial number, and the world wide name.
fn identification(id: Identify<'_>, out: &mut Reply) -> usize {
    let mut at = 4;
    // ASCII, the vendor's.
    out[at] = 2;
    out[at + 3] = 20;
    id.string(10, &mut out[at + 4..at + 24]);
    at += 24;
    // ASCII, a T10 vendor name first.
    out[at] = 2;
    out[at + 1] = 1;
    out[at + 3] = 68;
    out[at + 4..at + 12].copy_from_slice(b"ATA     ");
    id.string(27, &mut out[at + 12..at + 52]);
    id.string(10, &mut out[at + 52..at + 72]);
    at += 72;
    if id.has_wwn() {
        // Binary, NAA.
        out[at] = 1;
        out[at + 1] = 3;
        out[at + 3] = 8;
        id.string(108, &mut out[at + 4..at + 12]);
        at += 12;
    }
    at - 4
}

/// `ata_scsiop_read_cap`.
fn read_capacity(cdb: &[u8; 16], id: Identify<'_>, out: &mut Reply) -> Result<usize, Bad> {
    let last = id.sectors().wrapping_sub(1);
    let size = id.logical_sector_size().to_be_bytes();
    if cdb[0] == 0x25 {
        let last = u32::try_from(last).unwrap_or(u32::MAX);
        out[..4].copy_from_slice(&last.to_be_bytes());
        out[4..8].copy_from_slice(&size);
        return Ok(8);
    }
    // READ CAPACITY(16) is the only service action.
    if cdb[1] & 0x1f != 0x10 {
        return Err(Bad::Field(1, None));
    }
    out[..8].copy_from_slice(&last.to_be_bytes());
    out[8..12].copy_from_slice(&size);
    out[13] = id.log2_per_physical_sector();
    out[14..16].copy_from_slice(&(id.lowest_aligned() & 0x3fff).to_be_bytes());
    if id.has_trim() {
        // LBPME.
        out[14] |= 0x80;
    }
    Ok(16)
}

/// `ata_scsiop_maint_in`: REPORT SUPPORTED OPERATION CODES, one at a time.
fn report_opcode(cdb: &[u8; 16], out: &mut Reply) -> Result<usize, Bad> {
    if cdb[1] & 0x1f != 0x0c {
        return Err(Bad::Field(1, None));
    }
    if cdb[2] != 1 && cdb[2] != 3 {
        return Err(Bad::Field(2, None));
    }
    let supported = matches!(
        cdb[3],
        0x12 | 0x1a
            | 0x5a
            | 0x25
            | 0x9e
            | 0xa0
            | 0x03
            | 0x35
            | 0x91
            | 0x01
            | 0x0b
            | 0x2b
            | 0x00
            | 0x1d
            | 0xa3
            | 0x08
            | 0x28
            | 0x88
            | 0x0a
            | 0x2a
            | 0x8a
            | 0xa1
            | 0x85
            | 0x2f
            | 0x8f
            | 0x15
            | 0x55
            | 0x1b
    );
    out[1] = if supported { 3 } else { 0 };
    Ok(4)
}

/// `ata_to_sense_error`: sense key and code for the registers after a
/// failure.
fn sense_of(after: &Taskfile) -> (u8, u8, u8) {
    const BY_ERROR: [(u8, u8, u8, u8); 13] = [
        (0xd1, SENSE_KEY_ABORTED_COMMAND, 0x00, 0x00),
        (0xd0, SENSE_KEY_ABORTED_COMMAND, 0x00, 0x00),
        (0x61, SENSE_KEY_HARDWARE_ERROR, 0x00, 0x00),
        // A CRC error on the cable.
        (0x84, SENSE_KEY_ABORTED_COMMAND, 0x47, 0x00),
        (0x37, SENSE_KEY_NOT_READY, 0x04, 0x00),
        (0x09, SENSE_KEY_NOT_READY, 0x04, 0x00),
        (0x01, SENSE_KEY_MEDIUM_ERROR, 0x13, 0x00),
        (0x02, SENSE_KEY_HARDWARE_ERROR, 0x00, 0x00),
        (0x08, SENSE_KEY_NOT_READY, 0x04, 0x00),
        (0x10, SENSE_KEY_ILLEGAL_REQUEST, 0x21, 0x00),
        (0x20, SENSE_KEY_UNIT_ATTENTION, 0x28, 0x00),
        // Uncorrectable, and a bad block.
        (0x40, SENSE_KEY_MEDIUM_ERROR, 0x11, 0x04),
        (0x80, SENSE_KEY_MEDIUM_ERROR, 0x11, 0x04),
    ];
    const BY_STATUS: [(u8, u8, u8); 3] = [
        (ATA_BUSY, SENSE_KEY_ABORTED_COMMAND, 0x00),
        (ATA_DF, SENSE_KEY_HARDWARE_ERROR, 0x44),
        (ATA_CORR, SENSE_KEY_RECOVERED_ERROR, 0x00),
    ];
    let (status, error) = (after.command, after.feature);
    if status & ATA_BUSY == 0 {
        // (The error register is not valid while the device is busy.)
        if let Some(&(_, key, asc, ascq)) = BY_ERROR
            .iter()
            .find(|(bits, ..)| error != 0 && bits & error == *bits)
        {
            return (key, asc, ascq);
        }
    }
    BY_STATUS
        .iter()
        .find(|(bits, ..)| bits & status != 0)
        .map_or((SENSE_KEY_ABORTED_COMMAND, 0, 0), |&(_, key, asc)| {
            (key, asc, 0)
        })
}

/// An ATAPI drive: a SCSI device behind the PACKET command.
#[derive(Debug)]
pub struct Atapi<P> {
    port: P,
    /// `dev->cdb_len`: 12 or 16 bytes go to the drive.
    cdb_len: usize,
}

impl<P: AtaPort> Atapi<P> {
    /// The drive on `port`, which answered IDENTIFY PACKET DEVICE with `id`.
    pub fn new(port: P, id: &[u8; 512]) -> Arc<Self> {
        let cdb_len = if id[0] & 3 == 1 { 16 } else { 12 };
        Arc::new(Self { port, cdb_len })
    }
}

/// The taskfile of a PACKET command for `len` bytes of data.
fn packet_taskfile(cdb: &[u8], len: usize) -> Taskfile {
    let mut packet = [0u8; 16];
    packet[..cdb.len()].copy_from_slice(cdb);
    // `atapi_check_dma`: only whole multiples of 16 bytes go by DMA.
    let dma = len != 0 && len % 16 == 0;
    // The most bytes for each round of PIO.
    let limit = (len.min(63 * 1024).next_multiple_of(2) as u16).to_le_bytes();
    Taskfile {
        command: ATA_CMD_PACKET,
        feature: u8::from(dma),
        lbam: limit[0],
        lbah: limit[1],
        pio: len != 0 && !dma,
        packet: Some(packet),
        ..Default::default()
    }
}

/// What REQUEST SENSE asks a drive for (`SCSI_SENSE_BUFFERSIZE`).
pub const ATAPI_SENSE_SIZE: usize = 96;

/// The taskfile of `atapi_eh_request_sense`.
pub fn request_sense() -> Taskfile {
    let cdb = [0x03, 0, 0, 0, ATAPI_SENSE_SIZE as u8, 0];
    packet_taskfile(&cdb, ATAPI_SENSE_SIZE)
}

impl<P: AtaPort> ScsiTransport for Atapi<P> {
    fn execute(&self, cdb: &[u8], mut data: ScsiData<'_>, timeout_ms: u32) -> ScsiResult {
        const INQUIRY: u8 = 0x12;
        let len = data.len();
        let size = cdb.first().map_or(usize::MAX, |&op| command_size(op));
        if size > cdb.len() || size > self.cdb_len || cdb.len() > 16 {
            return ScsiResult::host(host_status::DID_ERROR, 0);
        }
        let tf = packet_taskfile(cdb, len);
        let mut sense = [0u8; ATAPI_SENSE_SIZE];
        let (end, came) = match self
            .port
            .issue_packet(&tf, data.reborrow(), timeout_ms, &mut sense)
        {
            Ok(end) => end,
            Err(why) => return failure(why),
        };
        if !end.failed {
            if let (INQUIRY, 0, ScsiData::In(to)) = (cdb[0], cdb[1] & 1, data) {
                // `atapi_fixup_inquiry`: drives say that they know no
                // version, but take the commands of SPC-3.
                if to.len() > 3 && to[2] == 0 {
                    to[2] = 0x5;
                    to[3] = 0x32;
                }
            }
            return ScsiResult::good(0);
        }
        if !came {
            // The sense key is in the error register too.
            sense.fill(0);
            sense[0] = 0x70;
            sense[2] = end.after.feature >> 4;
        }
        ScsiResult::device(STATUS_CHECK_CONDITION, 0, &sense)
    }

    fn max_transfer(&self) -> u32 {
        self.port.max_transfer()
    }
}
