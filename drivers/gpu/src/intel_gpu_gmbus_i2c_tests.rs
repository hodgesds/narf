// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GMBUS adapter smokes over the fake GMBUS controller: an EDID read as an
//! `i2c_msg` pair, a NAK as `-ENXIO`, and the SMBus path emulated on it.

use alloc::string::String;
use alloc::vec::Vec;

use narf_drivers_i2c::msg_flags::{I2C_M_RD, I2C_M_TEN};
use narf_drivers_i2c::smbus::SmbusOp;
use narf_drivers_i2c::xfer::errno::ENXIO;
use narf_drivers_i2c::{I2cBus, I2cError, I2cMsg};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

use super::*;
use crate::intel_gpu_gmbus::tests::FakeGmbus;

/// The fake controller behind a lock, so the adapter is `Sync`.
#[derive(Debug)]
struct SyncFake(SharedRegistryLock<FakeGmbus>);

impl MmioWindow for SyncFake {
    fn read32(&self, off: u64) -> u32 {
        self.0.lock().read32(off)
    }
    fn write32(&self, off: u64, val: u32) {
        self.0.lock().write32(off, val)
    }
}

fn smoke_gmbus_adapter_edid_and_nak() -> TestResult {
    let mut edid = [0u8; 128];
    edid[..8].copy_from_slice(&[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0]);
    edid[8] = 0x3a;
    let adapter = GmbusAdapter::new(
        String::from("gmbus-test"),
        "dpb",
        PinPair::Pin2Bxt,
        SyncFake(SharedRegistryLock::new(FakeGmbus::with_edid(&edid))),
    );
    if adapter.adapter_name() != "i915 gmbus dpb" {
        return TestResult::Fail("adapter name must be \"i915 gmbus <pin>\"");
    }
    let mut off = [0u8];
    let mut out = [0u8; 9];
    let r = {
        let mut msgs = [
            I2cMsg {
                addr: 0x50,
                flags: 0,
                buf: &mut off,
            },
            I2cMsg {
                addr: 0x50,
                flags: I2C_M_RD,
                buf: &mut out,
            },
        ];
        narf_scheduler::block_on_spin(adapter.master_xfer(&mut msgs))
    };
    if r != Ok(2) || out[..8] != edid[..8] || out[8] != 0x3a {
        return TestResult::Fail("an offset write + read must return the EDID bytes");
    }
    let mut ddcci = [0u8; 4];
    let r = {
        let mut msgs = [I2cMsg {
            addr: 0x37,
            flags: I2C_M_RD,
            buf: &mut ddcci,
        }];
        narf_scheduler::block_on_spin(adapter.master_xfer(&mut msgs))
    };
    if r != Err(I2cError::Nack) || adapter.linux_errno(I2cError::Nack) != ENXIO {
        return TestResult::Fail("an absent target must NAK as -ENXIO (do_gmbus_xfer)");
    }
    let mut ten = [0u8; 1];
    let r = {
        let mut msgs = [I2cMsg {
            addr: 0x50,
            flags: I2C_M_RD | I2C_M_TEN,
            buf: &mut ten,
        }];
        narf_scheduler::block_on_spin(adapter.master_xfer(&mut msgs))
    };
    if r != Err(I2cError::Unsupported) {
        return TestResult::Fail("ten-bit messages are not GMBUS's");
    }
    // SMBus byte data through the default emulation over transfer().
    let mut byte = 0u8;
    let r = narf_scheduler::block_on_spin(adapter.smbus_xfer(
        0x50,
        SmbusOp::ReadByteData {
            cmd: 8,
            out: &mut byte,
        },
    ));
    if r != Ok(()) || byte != 0x3a {
        return TestResult::Fail("SMBus read byte data must run on GMBUS");
    }
    let funcs = adapter.functionality();
    if !funcs.contains(I2cFunc::I2C) || funcs.contains(I2cFunc::SMBUS_QUICK) {
        return TestResult::Fail("functionality: I2C, no quick");
    }
    let _: Vec<u8> = Vec::new();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_gmbus_i2c",
    smoke_gmbus_adapter_edid_and_nak
);
