// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DP AUX helper smokes over a fake sink: `drm_dp_i2c_functionality`, the
//! retry counts, the request sequence of an EDID read, the DEFER, short
//! write and NACK rules of `drm_dp_i2c_do_msg`, and `drm_dp_dpcd_access`'s
//! retries and errors.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_drivers_i2c::msg_flags::I2C_M_RD;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

use super::*;

/// One scripted reply, served before the sink's own behaviour.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Step {
    /// The reply nibble and the count the transfer returns.
    Reply(u8, usize),
    /// A transfer error (positive errno).
    Fail(i32),
}

/// A DP sink: a DPCD of `dpcd.len()` bytes (native NACK past it) and an
/// EDID EEPROM at I2C address 0x50 whose bytes are their offset (I2C NACK
/// at every other address).
#[derive(Debug)]
pub(crate) struct FakeSink {
    /// `(address, request, size)` of every transfer.
    pub(crate) log: SharedRegistryLock<Vec<(u32, u8, usize)>>,
    pub(crate) script: SharedRegistryLock<VecDeque<Step>>,
    pub(crate) dpcd: SharedRegistryLock<Vec<u8>>,
    edid_offset: AtomicU8,
}

impl FakeSink {
    pub(crate) fn new(dpcd_len: usize) -> Arc<Self> {
        Arc::new(Self {
            log: SharedRegistryLock::new(Vec::new()),
            script: SharedRegistryLock::new(VecDeque::new()),
            dpcd: SharedRegistryLock::new((0..dpcd_len).map(|i| i as u8).collect()),
            edid_offset: AtomicU8::new(0),
        })
    }

    pub(crate) fn push(&self, steps: &[Step]) {
        self.script.lock().extend(steps.iter().copied());
    }

    pub(crate) fn requests(&self) -> Vec<(u32, u8, usize)> {
        self.log.lock().clone()
    }

    fn serve(&self, msg: &mut AuxMsg<'_>) -> Result<usize, i32> {
        let size = msg.buffer.len();
        self.log.lock().push((msg.address, msg.request, size));
        if let Some(step) = self.script.lock().pop_front() {
            return match step {
                Step::Reply(reply, n) => {
                    msg.reply = reply;
                    Ok(n)
                }
                Step::Fail(e) => Err(e),
            };
        }
        let at = msg.address as usize;
        match msg.request {
            DP_AUX_NATIVE_READ | DP_AUX_NATIVE_WRITE => {
                let mut dpcd = self.dpcd.lock();
                if at + size > dpcd.len() {
                    msg.reply = DP_AUX_NATIVE_REPLY_NACK;
                    return Ok(0);
                }
                if msg.request == DP_AUX_NATIVE_READ {
                    msg.buffer.copy_from_slice(&dpcd[at..at + size]);
                } else {
                    dpcd[at..at + size].copy_from_slice(msg.buffer);
                }
                msg.reply = DP_AUX_NATIVE_REPLY_ACK;
                Ok(size)
            }
            _ if msg.address != 0x50 => {
                msg.reply = DP_AUX_I2C_REPLY_NACK;
                Ok(0)
            }
            _ => {
                msg.reply = DP_AUX_I2C_REPLY_ACK;
                if msg.request & DP_AUX_I2C_READ != 0 {
                    for b in msg.buffer.iter_mut() {
                        *b = self.edid_offset.fetch_add(1, Ordering::Relaxed);
                    }
                } else if let Some(&offset) = msg.buffer.last() {
                    self.edid_offset.store(offset, Ordering::Relaxed);
                }
                Ok(size)
            }
        }
    }
}

struct Held<'a>(&'a FakeSink);

#[async_trait]
impl DpAuxTransfer for Held<'_> {
    async fn transfer(&mut self, msg: &mut AuxMsg<'_>) -> Result<usize, i32> {
        self.0.serve(msg)
    }
}

#[async_trait]
impl DpAuxBus for FakeSink {
    async fn lock(&self) -> Result<Box<dyn DpAuxTransfer + '_>, i32> {
        Ok(Box::new(Held(self)))
    }
}

fn adapter(sink: &Arc<FakeSink>, probe: bool) -> DpAuxI2c {
    let aux = Arc::new(DpAux::new(String::from("AUX test"), sink.clone(), probe));
    DpAuxI2c::new(
        String::from("dp-aux-test"),
        aux,
        Some(String::from("pci0000:00")),
    )
}

const W: u8 = DP_AUX_I2C_WRITE;
const R: u8 = DP_AUX_I2C_READ;
const MOT: u8 = DP_AUX_I2C_MOT;
const WSU: u8 = DP_AUX_I2C_WRITE_STATUS_UPDATE;

fn smoke_dp_aux_i2c_functionality_and_retry_counts() -> TestResult {
    // I2C | 10BIT_ADDR | SMBUS_EMUL | SMBUS_READ_BLOCK_DATA |
    // SMBUS_BLOCK_PROC_CALL.
    if i2c_functionality().bits() != 0x0fff_800b {
        return TestResult::Fail("functionality must be drm_dp_i2c_functionality's");
    }
    // 16-byte read: 15500 us of I2C over 236 + 500 us per try.
    if i2c_retry_count(R, 16) != 22 || i2c_retry_count(W, 1) != 4 || i2c_retry_count(R, 0) != 2 {
        return TestResult::Fail("drm_dp_i2c_retry_count at 10 kHz differs");
    }
    let sink = FakeSink::new(16);
    let a = adapter(&sink, false);
    if a.adapter_name() != "AUX test"
        || a.name() != "dp-aux-test"
        || a.functionality() != i2c_functionality()
        || a.sysfs_parent().as_deref() != Some("pci0000:00")
    {
        return TestResult::Fail("adapter must carry the channel's name and parent");
    }
    let mut byte = 0u8;
    let native = narf_scheduler::block_on_spin(a.smbus_xfer(
        0x50,
        SmbusOp::ReadByteData {
            cmd: 0,
            out: &mut byte,
        },
    ));
    if native != Err(I2cError::Unsupported) || !sink.requests().is_empty() {
        return TestResult::Fail("no native SMBus: the core must emulate every size");
    }
    if a.linux_errno(I2cError::Abort(EREMOTEIO as u32)) != EREMOTEIO {
        return TestResult::Fail("the helper's errno must pass through");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_dp_helper",
    smoke_dp_aux_i2c_functionality_and_retry_counts
);

fn smoke_dp_aux_i2c_edid_read_sequence() -> TestResult {
    let sink = FakeSink::new(16);
    let a = adapter(&sink, false);
    let mut offset = [0x10u8];
    let mut edid = [0u8; 40];
    let mut msgs = [
        I2cMsg {
            addr: 0x50,
            flags: 0,
            buf: &mut offset,
        },
        I2cMsg {
            addr: 0x50,
            flags: I2C_M_RD,
            buf: &mut edid,
        },
    ];
    let r = narf_scheduler::block_on_spin(a.master_xfer(&mut msgs));
    if r != Ok(2) {
        return TestResult::Fail("an ACKed transfer returns the message count");
    }
    if edid.iter().enumerate().any(|(i, b)| *b != 0x10 + i as u8) {
        return TestResult::Fail("the read must return the bytes after the offset");
    }
    let want = vec![
        (0x50, W | MOT, 0),
        (0x50, W | MOT, 1),
        (0x50, R | MOT, 0),
        (0x50, R | MOT, 16),
        (0x50, R | MOT, 16),
        (0x50, R | MOT, 8),
        (0x50, R, 0),
    ];
    if sink.requests() != want {
        return TestResult::Fail(
            "bare address, 16-byte chunks with MOT, and a closing bare read without MOT",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_dp_helper",
    smoke_dp_aux_i2c_edid_read_sequence
);

fn smoke_dp_aux_i2c_defer_and_short_write() -> TestResult {
    let sink = FakeSink::new(16);
    let a = adapter(&sink, false);
    // Bare address: native DEFER, then ACK. Data: I2C DEFER, then a short
    // ACK of one byte of three, then the rest.
    sink.push(&[
        Step::Reply(DP_AUX_NATIVE_REPLY_DEFER, 0),
        Step::Reply(DP_AUX_NATIVE_REPLY_ACK, 0),
        Step::Reply(DP_AUX_I2C_REPLY_DEFER, 0),
        Step::Reply(DP_AUX_I2C_REPLY_ACK, 1),
        Step::Reply(DP_AUX_I2C_REPLY_ACK, 2),
    ]);
    let mut data = [1u8, 2, 3];
    let mut msgs = [I2cMsg {
        addr: 0x50,
        flags: 0,
        buf: &mut data,
    }];
    if narf_scheduler::block_on_spin(a.master_xfer(&mut msgs)) != Ok(1) {
        return TestResult::Fail("a deferred, then short, write must still complete");
    }
    let want = vec![
        (0x50, W | MOT, 0),
        (0x50, W | MOT, 0),
        (0x50, W | MOT, 3),
        // I2C DEFER turns the write into a write status update.
        (0x50, WSU | MOT, 3),
        // A short ACK drains the rest, still as a status update.
        (0x50, WSU | MOT, 2),
        (0x50, W, 0),
    ];
    if sink.requests() != want {
        return TestResult::Fail("DEFER retries and write-status-update requests differ");
    }
    if a.aux().i2c_counts() != (0, 1) {
        return TestResult::Fail("one I2C defer must be counted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_dp_helper",
    smoke_dp_aux_i2c_defer_and_short_write
);

fn smoke_dp_aux_i2c_nack_and_busy() -> TestResult {
    let sink = FakeSink::new(16);
    let a = adapter(&sink, false);
    let mut byte = [0u8];
    let mut msgs = [I2cMsg {
        addr: 0x37,
        flags: I2C_M_RD,
        buf: &mut byte,
    }];
    let r = narf_scheduler::block_on_spin(a.master_xfer(&mut msgs));
    if r.map_err(|e| a.linux_errno(e)) != Err(EREMOTEIO) {
        return TestResult::Fail("an I2C NACK is -EREMOTEIO");
    }
    if sink.requests() != vec![(0x37, R | MOT, 0), (0x37, R, 0)] || a.aux().i2c_counts().0 != 2 {
        return TestResult::Fail("a NACKed address still closes the transaction");
    }
    // -EBUSY is retried without a pause, seven times for a bare address,
    // then -EREMOTEIO.
    sink.log.lock().clear();
    sink.push(&[Step::Fail(EBUSY); 14]);
    let mut byte = [0u8];
    let mut msgs = [I2cMsg {
        addr: 0x50,
        flags: I2C_M_RD,
        buf: &mut byte,
    }];
    let r = narf_scheduler::block_on_spin(a.master_xfer(&mut msgs));
    if r.map_err(|e| a.linux_errno(e)) != Err(EREMOTEIO) || sink.requests().len() != 14 {
        return TestResult::Fail("-EBUSY: seven tries per bare address, then -EREMOTEIO");
    }
    // Any other transfer error ends the transfer at once.
    sink.log.lock().clear();
    sink.script.lock().clear();
    sink.push(&[Step::Fail(ETIMEDOUT)]);
    let r = narf_scheduler::block_on_spin(a.master_xfer(&mut msgs));
    if r.map_err(|e| a.linux_errno(e)) != Err(ETIMEDOUT) || sink.requests().len() != 2 {
        return TestResult::Fail("a transfer error is returned as is");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm_dp_helper", smoke_dp_aux_i2c_nack_and_busy);

fn smoke_dp_aux_dpcd_access() -> TestResult {
    let sink = FakeSink::new(0x200);
    let aux = DpAux::new(String::from("AUX test"), sink.clone(), true);
    let mut buf = [0u8; 4];
    let r = narf_scheduler::block_on_spin(aux.dpcd_read(0x100, &mut buf));
    if r != Ok(4) || buf != [0, 1, 2, 3] {
        return TestResult::Fail("a DPCD read returns the bytes");
    }
    if sink.requests()
        != vec![
            (0x102, DP_AUX_NATIVE_READ, 1),
            (0x100, DP_AUX_NATIVE_READ, 4),
        ]
    {
        return TestResult::Fail("a probing channel reads DP_TRAINING_PATTERN_SET first");
    }
    // A NACK is retried 32 times, then -EIO.
    sink.log.lock().clear();
    let aux = DpAux::new(String::from("AUX test"), sink.clone(), false);
    let r = narf_scheduler::block_on_spin(aux.dpcd_read(0x1ff, &mut buf));
    if r != Err(EIO) || sink.requests().len() != 32 {
        return TestResult::Fail("a NACKed DPCD access: 32 tries, then -EIO");
    }
    // A short ACK is -EPROTO; the first attempt's error is the result.
    sink.log.lock().clear();
    let mut steps = vec![Step::Fail(ETIMEDOUT)];
    steps.extend([Step::Reply(DP_AUX_NATIVE_REPLY_ACK, 1); 31]);
    sink.push(&steps);
    let r = narf_scheduler::block_on_spin(aux.dpcd_read(0, &mut buf));
    if r != Err(ETIMEDOUT) {
        return TestResult::Fail("dpcd_access returns the first error");
    }
    sink.push(&[Step::Reply(DP_AUX_NATIVE_REPLY_ACK, 1); 32]);
    let r = narf_scheduler::block_on_spin(aux.dpcd_write(0, &mut buf));
    if r != Err(EPROTO) {
        return TestResult::Fail("a short native ACK is -EPROTO");
    }
    let mut data = [0xaau8, 0xbb];
    let r = narf_scheduler::block_on_spin(aux.dpcd_write(0x10, &mut data));
    if r != Ok(2) || sink.dpcd.lock()[0x10..0x12] != [0xaa, 0xbb] {
        return TestResult::Fail("a DPCD write lands");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm_dp_helper", smoke_dp_aux_dpcd_access);
