// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMDGPU DM I2C adapter smokes over a fake DDC owner: the Linux name, an
//! EDID offset write + read as one submitted command, a failure as
//! `-EIO`, and the SMBus path emulated on it.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_drivers_i2c::smbus::SmbusOp;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

use super::*;

/// One submitted message: address, write, the bytes after the transfer.
type Logged = (u8, bool, Vec<u8>);

/// Records each submitted command; reads return 0xA0, 0xA1, ...
#[derive(Debug)]
struct FakeOwner {
    log: SharedRegistryLock<Vec<(usize, Vec<Logged>)>>,
    fail: AtomicBool,
}

#[async_trait]
impl DdcOwner for FakeOwner {
    async fn submit_i2c(&self, index: usize, messages: &mut [Message<'_>]) -> bool {
        if self.fail.load(Ordering::Acquire) {
            return false;
        }
        let mut command = Vec::new();
        for m in messages.iter_mut() {
            if !m.write {
                for (i, b) in m.data.iter_mut().enumerate() {
                    *b = 0xA0 + i as u8;
                }
            }
            command.push((m.address, m.write, m.data.to_vec()));
        }
        self.log.lock().push((index, command));
        true
    }
}

fn smoke_amdgpu_dm_i2c_adapter() -> TestResult {
    let owner = Arc::new(FakeOwner {
        log: SharedRegistryLock::new(Vec::new()),
        fail: AtomicBool::new(false),
    });
    let adapter = DmI2cAdapter::new(String::from("dm-test"), 3, owner.clone(), 1);
    if adapter.adapter_name() != "AMDGPU DM i2c hw bus 3" {
        return TestResult::Fail("adapter name must be \"AMDGPU DM i2c hw bus <link>\"");
    }
    if adapter.functionality() != I2cFunc::I2C | I2cFunc::SMBUS_EMUL {
        return TestResult::Fail("functionality must be amdgpu_dm_i2c_func's");
    }

    // An EDID offset write + read: one command of two payloads.
    let mut off = [0u8];
    let mut out = [0u8; 4];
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
    let want: Vec<(usize, Vec<Logged>)> = vec![(
        1,
        vec![
            (0x50, true, vec![0]),
            (0x50, false, vec![0xA0, 0xA1, 0xA2, 0xA3]),
        ],
    )];
    if r != Ok(2) || out != [0xA0, 0xA1, 0xA2, 0xA3] || *owner.log.lock() != want {
        return TestResult::Fail("an offset write + read must be one two-payload command");
    }

    // SMBus read byte data, emulated over transfer(): command byte, then
    // a one-byte read.
    owner.log.lock().clear();
    let mut byte = 0u8;
    let r = narf_scheduler::block_on_spin(adapter.smbus_xfer(
        0x37,
        SmbusOp::ReadByteData {
            cmd: 0x51,
            out: &mut byte,
        },
    ));
    let want: Vec<(usize, Vec<Logged>)> =
        vec![(1, vec![(0x37, true, vec![0x51]), (0x37, false, vec![0xA0])])];
    if r != Ok(()) || byte != 0xA0 || *owner.log.lock() != want {
        return TestResult::Fail("SMBus read byte data must run as one command");
    }

    // dc_submit_i2c failing is -EIO; so is an address past 7 bits, which
    // never reaches the owner.
    owner.log.lock().clear();
    owner.fail.store(true, Ordering::Release);
    let mut one = [0u8];
    let r = {
        let mut msgs = [I2cMsg {
            addr: 0x37,
            flags: I2C_M_RD,
            buf: &mut one,
        }];
        narf_scheduler::block_on_spin(adapter.master_xfer(&mut msgs))
    };
    let Err(e) = r else {
        return TestResult::Fail("a failed submit must fail the transfer");
    };
    if adapter.linux_errno(e) != EIO {
        return TestResult::Fail("a failed submit must be -EIO");
    }
    owner.fail.store(false, Ordering::Release);
    let r = {
        let mut msgs = [I2cMsg {
            addr: 0x150,
            flags: I2C_M_RD,
            buf: &mut one,
        }];
        narf_scheduler::block_on_spin(adapter.master_xfer(&mut msgs))
    };
    if !r.is_err_and(|e| adapter.linux_errno(e) == EIO) || !owner.log.lock().is_empty() {
        return TestResult::Fail("a ten-bit address must be -EIO without a submit");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/amdgpu_dm_i2c", smoke_amdgpu_dm_i2c_adapter);
