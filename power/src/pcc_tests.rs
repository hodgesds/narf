// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke for a PCC channel against a platform model and for the PCC
//! OpRegion handler.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_acpi::{PccGas, PccReg, PccSubspace};
use narf_aml::oregion::{FieldAccessError, OpRegionInfo, RegionSpace};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

const DOORBELL: u64 = 0x100;
const ACK: u64 = 0x110;
/// Command Complete Check and Update share one register, as on real
/// platforms: bit 0 is "command complete".
const CMD: u64 = 0x120;
const ERR: u64 = 0x140;
const SHMEM_LEN: usize = 0x40;

#[derive(Copy, Clone, PartialEq, Eq)]
enum Mode {
    /// Answer with twice the request's data word.
    Answer,
    /// Flag an error and complete.
    Error,
    /// Never complete.
    Silent,
}

struct State {
    mode: Mode,
    shmem: Vec<u8>,
    regs: Vec<(u64, u64)>,
    doorbells: u32,
    /// The OS rang the doorbell without clearing "command complete".
    stale: bool,
}

impl State {
    fn reg(&self, addr: u64) -> u64 {
        self.regs
            .iter()
            .find(|(a, _)| *a == addr)
            .map_or(0, |(_, v)| *v)
    }
    fn set_reg(&mut self, addr: u64, v: u64) {
        match self.regs.iter_mut().find(|(a, _)| *a == addr) {
            Some(r) => r.1 = v,
            None => self.regs.push((addr, v)),
        }
    }
    fn word(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.shmem[off..off + 4].try_into().unwrap())
    }
    /// The platform's side of a doorbell. Buffer offsets are relative
    /// to the 4-byte signature: command word at 8, data at 12, answer
    /// at 16.
    fn doorbell(&mut self) {
        self.doorbells += 1;
        if self.reg(CMD) & 1 != 0 {
            self.stale = true;
        }
        match self.mode {
            Mode::Answer => {
                let data = self.word(4 + 12);
                self.shmem[4 + 16..4 + 20].copy_from_slice(&(data * 2).to_le_bytes());
                self.set_reg(CMD, self.reg(CMD) | 1);
            }
            Mode::Error => {
                self.set_reg(ERR, self.reg(ERR) | 4);
                self.set_reg(CMD, self.reg(CMD) | 1);
            }
            Mode::Silent => {}
        }
    }
}

struct Model(IrqSafeSpinLock<State>);

impl Model {
    fn new(mode: Mode) -> Arc<Self> {
        let mut shmem = vec![0u8; SHMEM_LEN];
        shmem[..4].copy_from_slice(&0x5043_4300u32.to_le_bytes());
        Arc::new(Self(IrqSafeSpinLock::new(State {
            mode,
            shmem,
            regs: vec![(CMD, 1)],
            doorbells: 0,
            stale: false,
        })))
    }
}

struct ModelIo(Arc<Model>);

impl PccIo for ModelIo {
    fn read_shmem(&self, offset: usize, out: &mut [u8]) {
        let st = self.0 .0.lock();
        out.copy_from_slice(&st.shmem[offset..offset + out.len()]);
    }
    fn write_shmem(&self, offset: usize, data: &[u8]) {
        self.0 .0.lock().shmem[offset..offset + data.len()].copy_from_slice(data);
    }
    fn read_reg(&self, gas: &PccGas) -> Option<u64> {
        Some(self.0 .0.lock().reg(gas.address))
    }
    fn write_reg(&self, gas: &PccGas, value: u64) -> Option<()> {
        let mut st = self.0 .0.lock();
        st.set_reg(gas.address, value);
        if gas.address == DOORBELL && value & 1 != 0 {
            st.doorbell();
        }
        Some(())
    }
}

fn gas(address: u64) -> PccGas {
    PccGas {
        space_id: 0,
        bit_width: 32,
        bit_offset: 0,
        access_size: 3,
        address,
    }
}

fn subspace(latency_us: u32) -> PccSubspace {
    PccSubspace {
        kind: 3,
        shmem_base: 0x1000,
        shmem_length: SHMEM_LEN as u64,
        doorbell: PccReg {
            gas: gas(DOORBELL),
            preserve: 0,
            set: 1,
            status: 0,
        },
        latency_us,
        platform_ack: PccReg {
            gas: gas(ACK),
            preserve: 0,
            set: 2,
            status: 0,
        },
        cmd_complete: PccReg {
            gas: gas(CMD),
            status: 1,
            ..PccReg::default()
        },
        cmd_update: PccReg {
            gas: gas(CMD),
            preserve: !1,
            set: 0,
            status: 0,
        },
        error_status: PccReg {
            gas: gas(ERR),
            preserve: !4,
            set: 0,
            status: 4,
        },
        ..PccSubspace::default()
    }
}

fn channel_with(mode: Mode, latency_us: u32) -> (Arc<Model>, Arc<PccChannel>) {
    let model = Model::new(mode);
    let chan = Arc::new(PccChannel::new(
        subspace(latency_us),
        Box::new(ModelIo(model.clone())),
    ));
    (model, chan)
}

/// A region buffer as AML leaves it: command word 7, data 0x21.
fn request() -> Vec<u8> {
    let mut b = vec![0u8; 0x20];
    b[8] = 7;
    b[12] = 0x21;
    b
}

fn region(offset: u64) -> OpRegionInfo {
    OpRegionInfo {
        path: narf_lib::tcb_arena::TcbString::copy_from_str("\\_SB.PCC0.PCCR"),
        space: RegionSpace::Pcc,
        offset,
        length: 0x20,
    }
}

fn smoke_pcc_channel_and_opregion() -> TestResult {
    // A full exchange: request in after the signature, command marked
    // pending before the doorbell, answer read back, platform acked.
    let (model, chan) = channel_with(Mode::Answer, 100);
    let mut buf = request();
    if chan.send(&mut buf).is_err() {
        return TestResult::Fail("PCC exchange failed");
    }
    {
        let st = model.0.lock();
        if st.doorbells != 1 || st.stale {
            return TestResult::Fail("command not marked pending before the doorbell");
        }
        if st.reg(ACK) != 2 {
            return TestResult::Fail("platform ack not written");
        }
        if st.word(0) != 0x5043_4300 || st.word(4 + 8) != 7 {
            return TestResult::Fail("request not placed after the signature");
        }
    }
    if buf[16] != 0x42 || buf[8] != 7 {
        return TestResult::Fail("answer not copied back into the buffer");
    }
    if chan.timeout_ms() != 50 {
        return TestResult::Fail("timeout is not 500 nominal latencies");
    }

    // A platform error is reported and cleared, and the buffer keeps the
    // request.
    let (model, chan) = channel_with(Mode::Error, 100);
    let mut buf = request();
    if chan.send(&mut buf) != Err(PccError::Platform) {
        return TestResult::Fail("platform error not reported");
    }
    if model.0.lock().reg(ERR) != 0 {
        return TestResult::Fail("error status not cleared");
    }

    // No completion within 500 latencies (here 1 ms) is a timeout.
    let (_, slow) = channel_with(Mode::Silent, 2);
    if slow.timeout_ms() != 1 || slow.send(&mut request()) != Err(PccError::Timeout) {
        return TestResult::Fail("silent platform did not time out");
    }

    // A request larger than the shared memory after its signature is
    // refused before the doorbell.
    let (model, chan) = channel_with(Mode::Answer, 100);
    let mut big = vec![0u8; SHMEM_LEN - PCC_SIGNATURE_SIZE + 1];
    if chan.send(&mut big) != Err(PccError::TooLarge) || model.0.lock().doorbells != 0 {
        return TestResult::Fail("oversized request not refused");
    }

    // A subspace with nothing to poll is not served.
    let model = Model::new(Mode::Answer);
    let mut sub = subspace(100);
    sub.kind = 0;
    sub.cmd_complete = PccReg::default();
    let generic = PccChannel::new(sub, Box::new(ModelIo(model.clone())));
    if generic.send(&mut request()) != Err(PccError::Unsupported) || model.0.lock().doorbells != 0 {
        return TestResult::Fail("subspace without a completion register was used");
    }

    // The OpRegion handler finds the channel by the region offset.
    const ID: u8 = 29;
    let (_, chan) = channel_with(Mode::Answer, 100);
    __set_channel_for_test(ID, Some(chan));
    let mut buf = request();
    let answered = region_handler(&region(u64::from(ID)), &mut buf);
    let (_, slow) = channel_with(Mode::Silent, 2);
    __set_channel_for_test(ID, Some(slow));
    let timed_out = region_handler(&region(u64::from(ID)), &mut request());
    __set_channel_for_test(ID, None);
    if answered.is_err() || buf[16] != 0x42 {
        return TestResult::Fail("handler did not run the exchange");
    }
    if timed_out != Err(FieldAccessError::Timeout) {
        return TestResult::Fail("handler timeout is not AE_TIME");
    }
    if region_handler(&region(0x1_0000), &mut request()) != Err(FieldAccessError::Unsupported) {
        return TestResult::Fail("out-of-range subspace ID accepted");
    }
    if narf_acpi::pcc_subspace(30).is_none()
        && region_handler(&region(30), &mut request()) != Err(FieldAccessError::Unsupported)
    {
        return TestResult::Fail("missing subspace accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform-pcc", smoke_pcc_channel_and_opregion);
