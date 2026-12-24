// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/ata/libata-scsi.c, v6.8.
// Linux kernel credits: see LICENSES.md.

//! The SCSI translation of ATA disks and ATAPI drives, against a port that
//! answers from memory and keeps what it was sent.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::scsi_device::{host_status, ScsiData, ScsiResult, ScsiTransport};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::ahci::{command_progress, AhciRegs};
use crate::satl::{AtaEnd, AtaFailure, AtaPort, Atapi, Satl, Taskfile};

/// Status and error registers after a command that ended well.
const READY: Taskfile = Taskfile {
    command: 0x50,
    feature: 0,
    nsect: 0,
    lbal: 0,
    lbam: 0,
    lbah: 0,
    device: 0x40,
    hob_feature: 0,
    hob_nsect: 0,
    hob_lbal: 0,
    hob_lbam: 0,
    hob_lbah: 0,
    lba48: false,
    pio: false,
    packet: None,
};

struct State {
    issued: Vec<(Taskfile, Vec<u8>)>,
    /// Ends of the next commands, the last first; READY after them.
    ends: Vec<Result<Taskfile, AtaFailure>>,
    id: [u8; 512],
}

#[derive(Clone)]
struct FakePort(Arc<IrqSafeSpinLock<State>>);

impl AtaPort for FakePort {
    fn issue(
        &self,
        tf: &Taskfile,
        data: ScsiData<'_>,
        _timeout_ms: u32,
    ) -> Result<AtaEnd, AtaFailure> {
        let mut state = self.0.lock();
        let sent = match &data {
            ScsiData::Out(bytes) => bytes.to_vec(),
            _ => Vec::new(),
        };
        state.issued.push((*tf, sent));
        let mut after = state.ends.pop().unwrap_or(Ok(READY))?;
        let failed = after.command & 1 != 0;
        if tf.pio && matches!(data, ScsiData::In(_)) && !failed {
            // The status that some controllers give after PIO data.
            after.command |= 0x08;
        }
        let moved = match data {
            _ if failed => 0,
            ScsiData::In(to) if tf.command == 0xec => {
                to.copy_from_slice(&state.id);
                to.len()
            }
            ScsiData::In(to) if tf.packet.is_some_and(|p| p[0] == 0x03) => {
                // MEDIUM NOT PRESENT.
                to[..14].copy_from_slice(&[0x70, 0, 2, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0x3a, 0]);
                to.len()
            }
            ScsiData::In(to) if tf.packet.is_some_and(|p| p[0] == 0x12) => {
                to.fill(0);
                to.len()
            }
            ScsiData::In(to) => {
                to.fill(0xa5);
                to.len()
            }
            other => other.len(),
        };
        Ok(AtaEnd {
            after,
            moved,
            failed,
        })
    }

    fn max_transfer(&self) -> u32 {
        128 * 1024
    }
}

/// IDENTIFY DEVICE of a disk of 2^28 + 1000 sectors with 4 KiB physical
/// ones, a write cache that is on, and TRIM.
fn identity() -> [u8; 512] {
    let mut id = [0u8; 512];
    let mut set = |word: usize, value: u16| {
        id[2 * word..2 * word + 2].copy_from_slice(&value.to_le_bytes());
    };
    let text = |s: &[u8; 8], i: usize| u16::from_be_bytes([s[2 * i], s[2 * i + 1]]);
    for i in 0..4 {
        set(10 + i, text(b"SERIAL01", i));
        set(23 + i, text(b"FW  1.23", i));
        set(27 + i, text(b"NARFDISK", i));
    }
    for i in (14..20).chain(31..47) {
        set(i, 0x2020);
    }
    set(60, 0xffff);
    set(61, 0x0fff);
    set(80, 0x01f0);
    // Flush, and 48-bit commands with one of their own.
    set(82, 1 << 5);
    set(83, 0x4000 | 1 << 13 | 1 << 12 | 1 << 10);
    set(85, 1 << 5 | 1 << 6);
    set(87, 0x4000);
    let sectors = (1u64 << 28) + 1000;
    set(100, sectors as u16);
    set(101, (sectors >> 16) as u16);
    set(106, 0x4000 | 1 << 13 | 3);
    set(169, 1);
    set(217, 1);
    id
}

fn fixture() -> (Arc<Satl<FakePort>>, FakePort) {
    let port = FakePort(Arc::new(IrqSafeSpinLock::new(State {
        issued: Vec::new(),
        ends: Vec::new(),
        id: identity(),
    })));
    (Satl::new(port.clone(), identity()), port)
}

impl FakePort {
    fn last(&self) -> (Taskfile, Vec<u8>) {
        let state = self.0.lock();
        state.issued.last().cloned().unwrap_or_default()
    }

    fn count(&self) -> usize {
        self.0.lock().issued.len()
    }

    fn end_with(&self, end: Result<Taskfile, AtaFailure>) {
        self.0.lock().ends.push(end);
    }
}

fn key_of(r: &ScsiResult) -> Option<(u8, u8, u8)> {
    r.sense_header().map(|s| (s.key, s.asc, s.ascq))
}

macro_rules! check {
    ($cond:expr, $what:literal) => {
        if !$cond {
            return TestResult::Fail($what);
        }
    };
}

fn smoke_satl_simulated_commands() -> TestResult {
    let (disk, port) = fixture();
    let ask = |cdb: &[u8], len: usize| {
        let mut data = alloc::vec![0xeeu8; len];
        let r = disk.execute(cdb, ScsiData::In(&mut data), 0);
        (r, data)
    };
    let (r, d) = ask(&[0x12, 0, 0, 0, 96, 0], 96);
    check!(
        r.is_good() && r.resid == 0 && d[..8] == [0, 0, 5, 2, 91, 0, 0, 2],
        "standard INQUIRY"
    );
    check!(
        &d[8..36] == b"ATA     NARFDISK        1.23",
        "vendor, product and revision of INQUIRY"
    );
    let (r, d) = ask(&[0x12, 1, 0x80, 0, 255, 0], 255);
    check!(
        r.is_good() && r.resid == 231 && &d[4..12] == b"SERIAL01" && d[24] == 0xee,
        "unit serial number, and nothing written past it"
    );
    let (r, d) = ask(&[0x12, 1, 0x89, 2, 0x3c, 0], 572);
    check!(
        r.is_good() && d[2..4] == [0x02, 0x38] && d[60..] == identity(),
        "ATA Information holds IDENTIFY DEVICE"
    );
    let (r, d) = ask(&[0x12, 1, 0xb1, 0, 64, 0], 64);
    check!(
        r.is_good() && d[4..6] == [0, 1],
        "a disk that does not turn"
    );
    let (r, _) = ask(&[0x12, 1, 0x42, 0, 64, 0], 64);
    check!(
        key_of(&r) == Some((5, 0x24, 0)) && r.resid == 0,
        "a page there is not"
    );
    // The field pointer: byte 2 of the command.
    check!(r.sense[15..18] == [0xc0, 0, 2], "sense key specific bytes");

    let (r, d) = ask(&[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8);
    check!(
        r.is_good() && d == [0x10, 0, 3, 0xe7, 0, 0, 2, 0],
        "READ CAPACITY(10)"
    );
    let mut cap16 = [0u8; 16];
    (cap16[0], cap16[1], cap16[13]) = (0x9e, 0x10, 32);
    let (r, d) = ask(&cap16, 32);
    check!(
        r.is_good()
            && d[..12] == [0, 0, 0, 0, 0x10, 0, 3, 0xe7, 0, 0, 2, 0]
            && d[13] == 3
            && d[14] & 0x80 != 0,
        "READ CAPACITY(16)"
    );

    // MODE SENSE(6) of the caching page: header, block descriptor, WCE on.
    let (r, d) = ask(&[0x1a, 0, 0x08, 0, 64, 0], 64);
    check!(
        r.is_good() && d[0] == 31 && d[3] == 8 && d[12..15] == [8, 18, 4] && d[24] & 0x20 == 0,
        "caching page"
    );
    let (r, _) = ask(&[0x1a, 0, 0xc8, 0, 64, 0], 64);
    check!(key_of(&r) == Some((5, 0x39, 0)), "saved mode pages");
    let (r, _) = ask(&[0xfe, 0, 0, 0, 0, 0], 0);
    check!(key_of(&r) == Some((5, 0x20, 0)), "an unknown command");
    check!(port.count() == 0, "none of these concerns the disk");
    TestResult::Pass
}
kernel_test_in!("drivers/ahci/satl", smoke_satl_simulated_commands);

fn smoke_satl_reads_and_writes() -> TestResult {
    let (disk, port) = fixture();
    let mut data = alloc::vec![0u8; 1024];
    // READ(10), with room for one sector more than it asks for.
    let r = disk.execute(
        &[0x28, 0, 0x01, 0x02, 0x03, 0x04, 0, 0, 1, 0],
        ScsiData::In(&mut data),
        0,
    );
    let (tf, _) = port.last();
    check!(
        (tf.command, tf.lba48, tf.nsect) == (0xc8, false, 1)
            && [tf.lbal, tf.lbam, tf.lbah, tf.device] == [4, 3, 2, 0x41],
        "READ DMA"
    );
    check!(
        r.is_good() && r.resid == 0 && data[..512] == [0xa5; 512] && data[512..] == [0; 512],
        "data and residue of a read"
    );
    // The same past what 28 bits reach, and 256 sectors, which is a 0.
    let r = disk.execute(
        &[0x28, 0, 0x10, 0, 0, 0, 0, 0, 2, 0],
        ScsiData::In(&mut data),
        0,
    );
    let (tf, _) = port.last();
    check!(
        r.is_good()
            && (tf.command, tf.lba48, tf.nsect, tf.hob_nsect) == (0x25, true, 2, 0)
            && tf.hob_lbal == 0x10,
        "READ DMA EXT"
    );
    let mut big = alloc::vec![0u8; 128 * 1024];
    let r = disk.execute(&[0x08, 0, 0, 8, 0, 0], ScsiData::In(&mut big), 0);
    let (tf, _) = port.last();
    check!(
        r.is_good() && r.resid == 0 && (tf.command, tf.nsect, tf.lbal) == (0xc8, 0, 8),
        "READ(6) of 256 sectors"
    );
    // WRITE(16) that is to be on the medium.
    let mut write16 = [0u8; 16];
    (write16[0], write16[1], write16[9], write16[13]) = (0x8a, 1 << 3, 5, 2);
    let r = disk.execute(&write16, ScsiData::Out(&data), 0);
    let (tf, sent) = port.last();
    check!(
        r.is_good() && (tf.command, tf.lba48, tf.lbal, tf.nsect) == (0x3d, true, 5, 2),
        "WRITE DMA FUA EXT"
    );
    check!(sent == data, "what is written");

    let count = port.count();
    let r = disk.execute(
        &[0x28, 0, 0x10, 0, 3, 0xe8, 0, 0, 1, 0],
        ScsiData::In(&mut data),
        0,
    );
    check!(
        key_of(&r) == Some((5, 0x21, 0)) && r.resid == 0,
        "a read past the end"
    );
    let r = disk.execute(&[0x2a, 0, 0, 0, 0, 0, 0, 0, 3, 0], ScsiData::Out(&data), 0);
    check!(
        key_of(&r) == Some((5, 0x24, 0)),
        "a write of more than there is data for"
    );
    check!(port.count() == count, "neither may get to the disk");

    // An unreadable sector, and a controller that is gone.
    port.end_with(Ok(Taskfile {
        command: 0x51,
        feature: 0x40,
        lbal: 9,
        ..READY
    }));
    let r = disk.execute(
        &[0x28, 0, 0, 0, 0, 8, 0, 0, 2, 0],
        ScsiData::In(&mut data),
        0,
    );
    check!(
        r.status == 2 && key_of(&r) == Some((3, 0x11, 4)) && r.sense[3..7] == [0, 0, 0, 9],
        "an uncorrectable error and where it is"
    );
    for (why, host) in [
        (AtaFailure::Gone, host_status::DID_NO_CONNECT),
        (AtaFailure::TimedOut, host_status::DID_TIME_OUT),
        (AtaFailure::NotSent, host_status::DID_ERROR),
    ] {
        port.end_with(Err(why));
        let r = disk.execute(&[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], ScsiData::None, 0);
        check!(r.host == host && r.status == 0, "a command with no answer");
    }
    check!(port.last().0.command == 0xea, "FLUSH CACHE EXT");
    TestResult::Pass
}
kernel_test_in!("drivers/ahci/satl", smoke_satl_reads_and_writes);

fn smoke_satl_ata_pass_through() -> TestResult {
    let (disk, port) = fixture();
    // `hdparm -I`: IDENTIFY DEVICE by PIO, with the registers asked for.
    let mut cdb = [0u8; 16];
    (cdb[0], cdb[1], cdb[2], cdb[6], cdb[14]) = (0x85, 4 << 1, 0x2e, 1, 0xec);
    let mut data = [0u8; 512];
    let r = disk.execute(&cdb, ScsiData::In(&mut data), 0);
    let (tf, _) = port.last();
    check!(
        tf.command == 0xec && tf.pio && !tf.lba48 && data == identity(),
        "IDENTIFY DEVICE passed through"
    );
    check!(
        r.status == 2 && key_of(&r) == Some((1, 0, 0x1d)) && r.sense[..2] == [0x72, 1],
        "ATA PASS THROUGH INFORMATION AVAILABLE"
    );
    check!(
        r.sense[7] == 14 && r.sense[8..10] == [9, 12] && r.sense[21] == 0x58,
        "ATA Status Return descriptor"
    );
    // `smartctl`: SMART RETURN STATUS of a disk that is about to fail.
    port.end_with(Ok(Taskfile {
        lbam: 0xf4,
        lbah: 0x2c,
        ..READY
    }));
    let smart = [0xa1, 3 << 1, 0x20, 0xda, 0, 0, 0x4f, 0xc2, 0, 0xb0, 0, 0];
    let r = disk.execute(&smart, ScsiData::None, 0);
    let (tf, _) = port.last();
    check!(
        (tf.command, tf.feature, tf.lbam, tf.lbah) == (0xb0, 0xda, 0x4f, 0xc2),
        "SMART RETURN STATUS passed through"
    );
    check!(
        r.sense[17] == 0xf4 && r.sense[19] == 0x2c,
        "the registers after it"
    );
    // A command that the disk aborts, without asking for the registers.
    port.end_with(Ok(Taskfile {
        command: 0x51,
        feature: 0x04,
        ..READY
    }));
    cdb[2] = 0x0e;
    let r = disk.execute(&cdb, ScsiData::In(&mut data), 0);
    check!(
        r.status == 2 && key_of(&r).is_some_and(|s| s.0 == 0xb) && r.resid == 0,
        "a command that is aborted"
    );
    // The transfer mode is not the user's, and neither is a device reset.
    let count = port.count();
    let mut set_mode = [0u8; 16];
    (set_mode[0], set_mode[1], set_mode[4], set_mode[14]) = (0x85, 3 << 1, 0x03, 0xef);
    let r = disk.execute(&set_mode, ScsiData::None, 0);
    check!(
        key_of(&r) == Some((5, 0x24, 0)),
        "SET FEATURES transfer mode"
    );
    set_mode[1] = 1 << 1;
    let r = disk.execute(&set_mode, ScsiData::None, 0);
    check!(key_of(&r) == Some((5, 0x24, 0)), "a reset protocol");
    // A disk would wait for data that never come, and READ MULTIPLE was never
    // set up.
    cdb[14] = 0xec;
    let r = disk.execute(&cdb, ScsiData::None, 0);
    check!(
        key_of(&r) == Some((0xb, 0, 0)),
        "PIO data in without a buffer"
    );
    cdb[14] = 0xc4;
    let r = disk.execute(&cdb, ScsiData::In(&mut data), 0);
    check!(key_of(&r) == Some((0xb, 0, 0)), "READ MULTIPLE");
    check!(port.count() == count, "neither may get to the disk");
    TestResult::Pass
}
kernel_test_in!("drivers/ahci/satl", smoke_satl_ata_pass_through);

/// The registers of a port: CI, IS, TFD and SSTS.
struct Port {
    ci: u32,
    is: u32,
    tfd: u32,
    ssts: u32,
}

impl AhciRegs for Port {
    fn read32(&self, off: u64) -> u32 {
        match off {
            0x38 => self.ci,
            0x10 => self.is,
            0x20 => self.tfd,
            0x28 => self.ssts,
            _ => 0,
        }
    }
    fn write32(&self, _off: u64, _val: u32) {}
}

/// When a command of `SG_IO` on a port is over.
fn smoke_ahci_command_progress() -> TestResult {
    const TFES: u32 = 1 << 30;
    let port = Port {
        ci: 1,
        is: 0,
        tfd: 0x150,
        ssts: 0x133,
    };
    check!(
        command_progress(&port, 0, false) == (false, 0),
        "still with the device"
    );
    let failed = Port { tfd: 0x451, ..port };
    check!(
        command_progress(&failed, 0, false) == (true, TFES),
        "an error of this command"
    );
    check!(
        command_progress(&failed, 0, true) == (false, 0),
        "an error that was there before"
    );
    let again = Port { is: TFES, ..failed };
    check!(
        command_progress(&again, 0, true) == (true, TFES),
        "another error after an earlier one"
    );
    let done = Port { ci: 0, ..port };
    check!(command_progress(&done, 0, false) == (true, 0), "done");
    let unplugged = Port { ssts: 0, ..port };
    let (over, errors) = command_progress(&unplugged, 0, false);
    check!(over && errors & !TFES != 0, "no device any more");
    TestResult::Pass
}
kernel_test_in!("drivers/ahci/satl", smoke_ahci_command_progress);

fn smoke_satl_mode_select() -> TestResult {
    let (disk, port) = fixture();
    // Turn the write cache off: MODE SELECT(6) with what MODE SENSE gave.
    let mut list = [0u8; 32];
    let sense = [0x1a, 0, 0x08, 0, 32, 0];
    disk.execute(&sense, ScsiData::In(&mut list), 0);
    list[0] = 0;
    list[14] = 0;
    let off = {
        let mut id = identity();
        id[170] &= !(1 << 5);
        id
    };
    port.0.lock().id = off;
    let select = [0x15, 0x10, 0, 0, 32, 0];
    let r = disk.execute(&select, ScsiData::Out(&list), 0);
    let (first, _) = port.0.lock().issued.first().cloned().unwrap_or_default();
    check!(
        r.is_good() && (first.command, first.feature) == (0xef, 0x82),
        "the write cache is turned off"
    );
    check!(port.last().0.command == 0xec, "and the disk asked again");
    disk.execute(&sense, ScsiData::In(&mut list), 0);
    check!(list[14] & 4 == 0, "MODE SENSE says so");
    // Another bit is not to be changed.
    list[0] = 0;
    list[20] = 1;
    let r = disk.execute(&select, ScsiData::Out(&list), 0);
    check!(
        key_of(&r) == Some((5, 0x26, 0)),
        "a field that cannot be changed"
    );
    // Sense data in descriptor format.
    let mut control = [0u8; 24];
    disk.execute(&[0x1a, 0, 0x0a, 0, 24, 0], ScsiData::In(&mut control), 0);
    control[0] = 0;
    control[14] |= 4;
    let r = disk.execute(&[0x15, 0x10, 0, 0, 24, 0], ScsiData::Out(&control), 0);
    check!(r.is_good(), "D_SENSE is turned on");
    let r = disk.execute(&[0xfe, 0, 0, 0, 0, 0], ScsiData::None, 0);
    check!(
        r.sense[0] == 0x72 && key_of(&r) == Some((5, 0x20, 0)),
        "sense data in descriptor format"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/ahci/satl", smoke_satl_mode_select);

fn smoke_atapi_packets() -> TestResult {
    let (_, port) = fixture();
    // A drive that takes 12 byte packets.
    let drive = Atapi::new(port.clone(), &[0; 512]);
    let mut data = [0u8; 36];
    let r = drive.execute(&[0x12, 0, 0, 0, 36, 0], ScsiData::In(&mut data), 0);
    let (tf, _) = port.last();
    check!(
        r.is_good()
            && (tf.command, tf.feature, tf.pio) == (0xa0, 0, true)
            && [tf.lbam, tf.lbah] == [36, 0]
            && tf.packet.is_some_and(|p| p[..6] == [0x12, 0, 0, 0, 36, 0]),
        "INQUIRY by PIO"
    );
    check!(
        data[2..4] == [0x05, 0x32],
        "a version for a drive that says none"
    );
    let mut sector = [0u8; 2048];
    let r = drive.execute(
        &[0x28, 0, 0, 0, 0, 16, 0, 0, 1, 0],
        ScsiData::In(&mut sector),
        0,
    );
    let (tf, _) = port.last();
    check!(
        r.is_good() && tf.feature == 1 && !tf.pio,
        "a sector goes by DMA"
    );
    // No medium: the sense data are asked for.
    port.end_with(Ok(Taskfile {
        command: 0x51,
        feature: 0x20,
        ..READY
    }));
    let r = drive.execute(&[0; 6], ScsiData::None, 0);
    let (tf, _) = port.last();
    check!(
        r.status == 2
            && r.sense_len == 18
            && key_of(&r) == Some((2, 0x3a, 0))
            && tf.packet.is_some_and(|p| p[0] == 3),
        "REQUEST SENSE after a failure"
    );
    let count = port.count();
    let r = drive.execute(&[0x88; 16], ScsiData::None, 0);
    check!(
        r.host == host_status::DID_ERROR && port.count() == count,
        "a command longer than a packet"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/ahci/satl", smoke_atapi_packets);
