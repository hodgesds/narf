// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/scsi/{scsi_common.c,scsi_ioctl.c},
// drivers/ata/libata-scsi.c, v6.8.
// Linux kernel credits: see LICENSES.md.

//! Smokes for [`crate::scsi_device`]: sense data, the lists of commands, and
//! the registry.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::disk_policy::{DiskPolicy, __set_policy_for_test};
use crate::scsi_device::{
    self, changes_nothing, command_allowed, command_size, host_status, Refusal, ScsiData, ScsiInfo,
    ScsiResult, ScsiTransport, SenseHeader,
};
use narf_lib::tcb_arena::TcbArc;

/// Peripheral device types.
const DISK: u8 = 0;
const CD: u8 = 5;

macro_rules! check {
    ($cond:expr, $what:literal) => {
        if !$cond {
            return TestResult::Fail($what);
        }
    };
}

fn smoke_scsi_sense_data() -> TestResult {
    // ILLEGAL REQUEST, INVALID FIELD IN CDB: bit 6 of byte 2 of the command.
    let mut r = ScsiResult::check(false, 5, 0x24, 0);
    r.set_field(2, Some(6), true);
    check!(
        r.sense[..18] == [0x70, 0, 5, 0, 0, 0, 0, 18, 0, 0, 0, 0, 0x24, 0, 0, 0xce, 0, 2],
        "field pointer, fixed format"
    );
    check!(r.sense_len == 26, "as long as the sense data say");
    let mut r = ScsiResult::check(true, 5, 0x26, 0);
    r.set_field(4, None, false);
    check!(
        r.sense[..17] == [0x72, 5, 0x26, 0, 0, 0, 0, 8, 2, 6, 0, 0, 0x80, 0, 4, 0, 0],
        "field pointer, descriptor format"
    );
    // MEDIUM ERROR, UNRECOVERED READ ERROR, with the block.
    let mut r = ScsiResult::check(false, 3, 0x11, 4);
    r.set_information(0x0102_0304);
    check!(
        r.sense[..14] == [0xf0, 0, 3, 1, 2, 3, 4, 10, 0, 0, 0, 0, 0x11, 4],
        "information, fixed format"
    );
    // One that is too large for the field is not valid.
    r.set_information(1 << 32);
    check!(r.sense[0] == 0x70, "a block past 32 bits");
    let mut r = ScsiResult::check(true, 3, 0x11, 4);
    r.set_information(0x0102_0304_0506);
    check!(
        r.sense[7..20] == [12, 0, 10, 0x80, 0, 0, 0, 1, 2, 3, 4, 5, 6],
        "information, descriptor format"
    );
    // A second descriptor goes behind the first, the same one over it.
    r.set_field(1, None, true);
    r.set_information(7);
    check!(
        r.sense[7] == 20 && r.sense[19] == 7 && r.sense[20..22] == [2, 6],
        "two descriptors"
    );

    let header = SenseHeader::parse;
    let is = |response_code, key, asc, ascq| {
        Some(SenseHeader {
            response_code,
            key,
            asc,
            ascq,
        })
    };
    check!(r.sense_len == 28, "two descriptors are 20 bytes");
    check!(
        header(&r.sense) == is(0x72, 3, 0x11, 4),
        "descriptor format, read"
    );
    let fixed = ScsiResult::check(false, 6, 0x28, 1).sense;
    check!(header(&fixed) == is(0x70, 6, 0x28, 1), "fixed format, read");
    check!(
        header(&fixed[..13]) == is(0x70, 6, 0x28, 0) && header(&fixed[..8]) == is(0x70, 6, 0, 0),
        "sense data that are cut"
    );
    let mut old = fixed;
    old[7] = 4;
    old[0] = 0xf1;
    let old = header(&old);
    check!(
        old == is(0x71, 6, 0, 0) && old.is_some_and(|h| h.is_deferred()),
        "no more than the additional length, and an earlier command's"
    );
    check!(
        header(&[]).is_none() && header(&[0; 18]).is_none(),
        "no sense data"
    );
    TestResult::Pass
}
kernel_test_in!("block/scsi-device", smoke_scsi_sense_data);

fn smoke_scsi_command_lists() -> TestResult {
    check!(
        [0x12, 0x28, 0x5a, 0x7f, 0x88, 0xa8, 0xc1, 0xe0].map(command_size)
            == [6, 10, 10, 12, 16, 12, 10, 10],
        "length by the first byte"
    );
    for (opcode, reader, writer) in [
        (0x12, true, true),
        (0x28, true, true),
        (0x1b, true, true),
        (0x2a, false, true),
        (0x15, false, true),
        (0x1e, false, true),
        (0x35, false, true),
        // ATA PASS-THROUGH(16), WRITE BUFFER, PERSISTENT RESERVE OUT, a
        // vendor's.
        (0x85, false, false),
        (0x3b, false, false),
        (0x5f, false, false),
        (0xc1, false, false),
    ] {
        check!(
            command_allowed(&[opcode], false) == reader
                && command_allowed(&[opcode], true) == writer,
            "what a user may send"
        );
    }
    let pass_through = |protocol: u8, flags: u8, feature: u8, command: u8| {
        let mut cdb = [0u8; 16];
        (cdb[0], cdb[1], cdb[2], cdb[4], cdb[14]) = (0x85, protocol << 1, flags, feature, command);
        changes_nothing(DISK, &cdb)
    };
    check!(
        pass_through(4, 0x0e, 0, 0xec)
            && pass_through(3, 0x20, 0xda, 0xb0)
            && pass_through(4, 0x0e, 0xd0, 0xb0),
        "IDENTIFY and SMART change nothing"
    );
    check!(
        // Data to the device; SMART WRITE LOG; SECURITY ERASE; the same
        // command as above with data the other way.
        !pass_through(5, 0x06, 0, 0x30)
            && !pass_through(4, 0x0e, 0xd6, 0xb0)
            && !pass_through(3, 0x20, 0, 0xf4)
            && !pass_through(4, 0x06, 0, 0xec),
        "others do, or may"
    );
    check!(
        changes_nothing(DISK, &[0x4d, 0])
            && !changes_nothing(DISK, &[0x4d, 1])
            && changes_nothing(DISK, &[0xa3, 0x0c])
            && !changes_nothing(DISK, &[0xa3, 0])
            && !changes_nothing(DISK, &[0xa3, 0x1f])
            && !changes_nothing(DISK, &[0xa1, 0x11])
            && !changes_nothing(DISK, &[0x2a])
            && !changes_nothing(DISK, &[0xc1])
            && !changes_nothing(DISK, &[]),
        "commands that change something at times"
    );
    // READ CAPACITY(16) and REMOVE ELEMENT AND TRUNCATE, REPORT ZONES and
    // ZONE ACTIVATE.
    check!(
        changes_nothing(DISK, &[0x9e, 0x10])
            && !changes_nothing(DISK, &[0x9e, 0x18])
            && changes_nothing(DISK, &[0x95, 0])
            && !changes_nothing(DISK, &[0x95, 8]),
        "service actions"
    );
    // BLANK, made up to look like an IDENTIFY DEVICE in ATA PASS-THROUGH(12).
    let blank = [0xa1, 1, 8, 0, 0, 0, 0, 0, 0, 0xec, 0, 0];
    check!(!changes_nothing(CD, &blank), "BLANK");
    // UNMAP and READ SUBCHANNEL, ERASE(12) and GET PERFORMANCE.
    for opcode in [0x42, 0xac] {
        check!(
            changes_nothing(CD, &[opcode]) && !changes_nothing(DISK, &[opcode]),
            "commands that mean another thing to a disk"
        );
    }
    TestResult::Pass
}
kernel_test_in!("block/scsi-device", smoke_scsi_command_lists);

/// Answers INQUIRY after `attentions` UNIT ATTENTIONs, and every command after
/// `busy` times BUSY.
struct Unit {
    busy: IrqSafeSpinLock<u8>,
    attentions: IrqSafeSpinLock<u8>,
    commands: IrqSafeSpinLock<Vec<u8>>,
}

const INQUIRY: [u8; 36] = *b"\x05\x80\x06\x02\x1f\0\0\0VENDOR  PRODUCT ID      REV1";

impl ScsiTransport for Unit {
    fn execute(&self, cdb: &[u8], data: ScsiData<'_>, _: u32) -> ScsiResult {
        self.commands.lock().push(cdb[0]);
        let mut busy = self.busy.lock();
        if *busy != 0 {
            *busy -= 1;
            return ScsiResult::device(8, 0, &[]);
        }
        let mut left = self.attentions.lock();
        if *left != 0 {
            *left -= 1;
            return ScsiResult::check(false, 6, 0x29, 0);
        }
        if let ScsiData::In(to) = data {
            to.copy_from_slice(&INQUIRY[..to.len()]);
        }
        ScsiResult::good(0)
    }

    fn max_transfer(&self) -> u32 {
        4096
    }
}

fn unit(attentions: u8) -> Arc<Unit> {
    Arc::new(Unit {
        busy: IrqSafeSpinLock::new(0),
        attentions: IrqSafeSpinLock::new(attentions),
        commands: IrqSafeSpinLock::new(Vec::new()),
    })
}

fn smoke_scsi_registry() -> TestResult {
    check!(
        scsi_device::inquire(&*unit(2)) == Some(INQUIRY)
            && scsi_device::inquire(&*unit(3)).is_none(),
        "INQUIRY after UNIT ATTENTION"
    );
    let mut info = ScsiInfo {
        host_no: scsi_device::alloc_host_numbers(2),
        id: 4,
        lun: 1,
        disk: Some(String::from("smoke-scsi")),
        ..Default::default()
    };
    check!(
        scsi_device::alloc_host_numbers(1) == info.host_no + 2,
        "host numbers"
    );
    info.set_inquiry(&INQUIRY);
    check!(
        (info.kind, info.removable, info.scsi_level()) == (5, true, 7)
            && info.vendor == *b"VENDOR  "
            && info.product == *b"PRODUCT ID      "
            && info.revision == *b"REV1",
        "what INQUIRY says"
    );
    check!(
        info.name() == alloc::format!("{}:0:4:1", info.host_no),
        "the name"
    );
    let transport = unit(0);
    let device = scsi_device::add(info, transport.clone());
    let known = scsi_device::of_disk("smoke-scsi").is_some_and(|d| TcbArc::ptr_eq(&d, &device))
        && scsi_device::devices()
            .iter()
            .any(|d| TcbArc::ptr_eq(d, &device));

    // A protected disk takes no write, not even with every privilege.
    let write = [0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    __set_policy_for_test(Some(DiskPolicy::All));
    let open = [
        device.check_command(&write, false, true),
        device.check_command(&write, false, false),
        device.check_command(&[0x85; 16], true, false),
    ];
    __set_policy_for_test(Some(DiskPolicy::RootRo));
    let protected = [
        device.check_command(&write, true, true),
        device.check_command(&write, false, false),
        device.check_command(&[0x28; 10], false, false),
    ];
    __set_policy_for_test(None);

    // A busy device is asked again, for as long as the command may take.
    *transport.busy.lock() = 2;
    let patient = device.execute(&[0; 6], ScsiData::None, 10_000);
    *transport.busy.lock() = 2;
    let hurried = device.execute(&[0; 6], ScsiData::None, 0);
    *transport.busy.lock() = 0;
    transport.commands.lock().clear();

    scsi_device::remove(&device);
    let after = device.execute(&[0; 6], ScsiData::Out(&[0; 5]), 0);
    check!(known, "a device that was added");
    check!(
        patient.is_good() && (hurried.host, hurried.status) == (host_status::DID_OK, 8),
        "a device that is busy"
    );
    check!(
        open == [Ok(()), Err(Refusal::NotAllowed), Ok(())]
            && protected == [Err(Refusal::Protected), Err(Refusal::NotAllowed), Ok(())],
        "who may send what"
    );
    check!(
        scsi_device::of_disk("smoke-scsi").is_none()
            && after == ScsiResult::host(host_status::DID_NO_CONNECT, 5)
            && transport.commands.lock().is_empty(),
        "a device that is gone"
    );
    TestResult::Pass
}
kernel_test_in!("block/scsi-device", smoke_scsi_registry);
