// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke for the SMBus OpRegion handler: adapter routing by ACPI
//! companion, the attribute → SMBus protocol mapping and the status
//! byte.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use async_trait::async_trait;
use narf_aml::oregion::{
    FieldAccessAttrib, OpRegionInfo, RegionSpace, SerialAccess, SMBUS_BUFFER_SIZE,
};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{attrib, handle, status};
use crate::smbus::{SmbusOp, SMBUS_BLOCK_MAX};
use crate::{I2cBus, I2cError, I2cOp};

/// What the fake adapter saw: (adapter, addr, op name, cmd, data).
type Seen = (&'static str, u8, &'static str, u8, Vec<u8>);

static SEEN: IrqSafeSpinLock<Vec<Seen>> = IrqSafeSpinLock::new(Vec::new());

#[derive(Debug)]
struct FakeSmbus {
    tag: &'static str,
    companion: &'static str,
}

#[async_trait]
impl I2cBus for FakeSmbus {
    async fn transfer(&self, _addr: u8, _ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        Err(I2cError::Unsupported)
    }

    fn name(&self) -> &str {
        self.tag
    }

    fn acpi_companion(&self) -> Option<String> {
        Some(String::from(self.companion))
    }

    async fn smbus_xfer(&self, addr: u8, op: SmbusOp<'_>) -> Result<(), I2cError> {
        if addr == 0x50 {
            return Err(I2cError::Nack);
        }
        let rec = |name: &'static str, cmd: u8, data: &[u8]| {
            SEEN.lock().push((self.tag, addr, name, cmd, data.to_vec()));
        };
        match op {
            SmbusOp::Quick { read } => rec(if read { "quick-r" } else { "quick-w" }, 0, &[]),
            SmbusOp::SendByte { value } => rec("send", 0, &[value]),
            SmbusOp::ReceiveByte { out } => {
                *out = 0x5A;
                rec("receive", 0, &[]);
            }
            SmbusOp::WriteByteData { cmd, value } => rec("wbyte", cmd, &[value]),
            SmbusOp::ReadByteData { cmd, out } => {
                *out = 0xA5;
                rec("rbyte", cmd, &[]);
            }
            SmbusOp::WriteWordData { cmd, value } => rec("wword", cmd, &value.to_le_bytes()),
            SmbusOp::ReadWordData { cmd, out } => {
                *out = 0x1234;
                rec("rword", cmd, &[]);
            }
            SmbusOp::WriteBlockData { cmd, data } => rec("wblock", cmd, data),
            SmbusOp::ReadBlockData { cmd, out, len } => {
                out[..3].copy_from_slice(&[7, 8, 9]);
                *len = 3;
                rec("rblock", cmd, &[]);
            }
        }
        Ok(())
    }
}

fn region(path: &str) -> OpRegionInfo {
    OpRegionInfo {
        path: narf_lib::tcb_arena::TcbString::from(path),
        space: RegionSpace::SmBus,
        offset: 0,
        length: 0x100,
    }
}

fn access(write: bool, address: u64, attribute: u8) -> SerialAccess {
    SerialAccess {
        write,
        address,
        attrib: FieldAccessAttrib {
            attribute,
            access_length: 0,
        },
    }
}

/// Run one access against a fresh buffer seeded with `seed` from
/// byte 1 (Length, Data...).
fn run(path: &str, a: SerialAccess, seed: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut buf = vec![0u8; SMBUS_BUFFER_SIZE];
    buf[1..1 + seed.len()].copy_from_slice(seed);
    handle(&region(path), a, &mut buf).map_err(|_| "handler returned an error")?;
    Ok(buf)
}

fn take_seen() -> Vec<Seen> {
    core::mem::take(&mut *SEEN.lock())
}

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(what)
    }
}

fn body() -> Result<(), &'static str> {
    // A shallow adapter, the one that owns the battery's scope, and a
    // sibling whose name only shares a prefix.
    crate::registry::__push_for_test(Arc::new(FakeSmbus {
        tag: "pci0",
        companion: "\\_SB.PCI0",
    }));
    crate::registry::__push_for_test(Arc::new(FakeSmbus {
        tag: "sbus",
        companion: "\\_SB.PCI0.SBUS",
    }));
    crate::registry::__push_for_test(Arc::new(FakeSmbus {
        tag: "sbusx",
        companion: "\\_SB.PCI0.SBUSX",
    }));
    let bat = "\\_SB.PCI0.SBUS.BAT0.SMBR";
    take_seen();

    // Read Byte at target 0x0B, command 0x0D: routed to the closest
    // enclosing adapter, data in byte 2, length 1.
    let b = run(bat, access(false, 0x0B0D, attrib::BYTE), &[])?;
    check(b[..3] == [status::OK, 1, 0xA5], "read byte buffer")?;
    // Write Word: data from bytes 2..3, little endian.
    let b = run(bat, access(true, 0x0B0F, attrib::WORD), &[2, 0x34, 0x12])?;
    check(b[..2] == [status::OK, 2], "write word status")?;
    let b = run(bat, access(false, 0x0B0F, attrib::WORD), &[])?;
    check(b[..4] == [status::OK, 2, 0x34, 0x12], "read word buffer")?;
    // Block write takes its count from byte 1; block read reports it.
    let b = run(bat, access(true, 0x0B20, attrib::BLOCK), &[3, 1, 2, 3])?;
    check(b[..2] == [status::OK, 3], "write block status")?;
    let b = run(bat, access(false, 0x0B21, attrib::BLOCK), &[])?;
    check(b[..5] == [status::OK, 3, 7, 8, 9], "read block buffer")?;
    // Send/Receive and Quick ignore the command code.
    run(bat, access(true, 0x0B00, attrib::SEND_RECEIVE), &[1, 0x42])?;
    let b = run(bat, access(false, 0x0B00, attrib::SEND_RECEIVE), &[])?;
    check(b[..3] == [status::OK, 1, 0x5A], "receive byte buffer")?;
    run(bat, access(true, 0x0B00, attrib::QUICK), &[])?;

    let seen = take_seen();
    let expect: Vec<Seen> = vec![
        ("sbus", 0x0B, "rbyte", 0x0D, vec![]),
        ("sbus", 0x0B, "wword", 0x0F, vec![0x34, 0x12]),
        ("sbus", 0x0B, "rword", 0x0F, vec![]),
        ("sbus", 0x0B, "wblock", 0x20, vec![1, 2, 3]),
        ("sbus", 0x0B, "rblock", 0x21, vec![]),
        ("sbus", 0x0B, "send", 0, vec![0x42]),
        ("sbus", 0x0B, "receive", 0, vec![]),
        ("sbus", 0x0B, "quick-w", 0, vec![]),
    ];
    check(seen == expect, "transactions on the enclosing adapter")?;

    // A region under the shallow adapter only goes there.
    run(
        "\\_SB.PCI0.LPCB.SMB1",
        access(false, 0x2000, attrib::BYTE),
        &[],
    )?;
    check(
        take_seen().first().is_some_and(|s| s.0 == "pci0"),
        "shallow companion serves its other children",
    )?;

    // Errors and unsupported requests land in the status byte, with
    // no transfer for the ones the adapter cannot express.
    let b = run(bat, access(false, 0x5000, attrib::BYTE), &[])?;
    check(b[0] == status::ADDRESS_NACK, "NACK status")?;
    let b = run(bat, access(true, 0x0B00, 0x0C), &[])?;
    check(
        b[0] == status::UNSUPPORTED_PROTOCOL,
        "process call unsupported",
    )?;
    let b = run(bat, access(false, 0x0B0D, attrib::BYTE | attrib::PEC), &[])?;
    check(b[0] == status::UNSUPPORTED_PROTOCOL, "PEC unsupported")?;
    let too_long = [SMBUS_BLOCK_MAX as u8 + 1];
    let b = run(bat, access(true, 0x0B20, attrib::BLOCK), &too_long)?;
    check(b[0] == status::UNKNOWN_FAILURE, "over-long block refused")?;
    let b = run("\\_SB.EC0.SMB0", access(false, 0x0B0D, attrib::BYTE), &[])?;
    check(
        b[0] == status::UNKNOWN_FAILURE,
        "region outside every adapter",
    )?;
    check(take_seen().is_empty(), "no transfer for refused requests")?;
    Ok(())
}

fn smoke_i2c_smbus_opregion_handler() -> TestResult {
    let isolation = crate::registry::__isolate_for_test();
    let r = body();
    drop(isolation);
    take_seen();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

kernel_test_in!("drivers-i2c/smbus-region", smoke_i2c_smbus_opregion_handler);
