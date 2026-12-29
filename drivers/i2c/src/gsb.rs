// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GenericSerialBus OpRegion dispatcher (audit #5 real impl).
//!
//! AML's `OperationRegion(GSB, GenericSerialBus, 0, ...)` field
//! reads/writes route through `narf_aml::oregion::set_gsb_dispatcher`.
//! `narf-aml` can't depend on this crate (cycle: i2c → aml for
//! namespace walks), so this is the inverted-dependency hook.
//!
//! The dispatcher receives the OpRegion path. From that we walk
//! up to the parent device, evaluate its `_CRS` to find the
//! `I2cSerialBus` resource (carries the parent bus path + slave
//! address), look up the bus in our registry, and issue the I2C
//! transaction via `block_on_any` (`I2cBus::transfer` is async, and
//! an AML method may be evaluated by a task or outside one).
//!
//! Caching: OpRegion path → (bus path, slave address) lookup
//! happens on every call; could cache once per OpRegion path
//! since the _CRS result is stable. Defer that until perf
//! matters — typical Renoir _DSM bodies issue 1-3 GSB accesses
//! per call, so the _CRS evaluation cost is modest.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;

use narf_aml::oregion::GsbOp;
use narf_aml::resource::ResourceItem;

use crate::{I2cBus, I2cOp};

/// The dispatcher fn pointer that `narf-aml` calls. Public via
/// `crate::gsb::dispatch` so `register_initcalls` can install it.
pub fn dispatch(region_path: &str, byte_offset: u64, op: GsbOp) -> u64 {
    // 1. Walk up to the parent device path.
    let device_path = match region_path.rfind('.') {
        Some(i) => &region_path[..i],
        None => return 0,
    };

    // 2. Evaluate the device's _CRS, find the I2cSerialBus item.
    let items = match narf_aml::prt_crs::evaluate_crs_for(device_path) {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let mut bus_path: Option<String> = None;
    let mut slave: Option<u8> = None;
    for it in items {
        if let ResourceItem::I2cSerialBus {
            slave_address,
            resource_source,
            ..
        } = it
        {
            bus_path = Some(resource_source.to_string());
            slave = Some((slave_address & 0x7f) as u8);
            break;
        }
    }
    let (bus_name, addr) = match (bus_path, slave) {
        (Some(b), Some(a)) => (b, a),
        _ => return 0,
    };

    // 3. Look up the bus in the registry.
    let bus: Arc<dyn I2cBus> = match crate::registry::find(&bus_name) {
        Some(b) => b,
        None => return 0,
    };

    // 4. Issue the I2C transaction. aml's read_unit / write_unit
    //    dropped its spin locks before calling us.
    match op {
        GsbOp::Read { width } => i2c_read(&bus, addr, byte_offset as u8, width),
        GsbOp::Write { width, value } => {
            i2c_write(&bus, addr, byte_offset as u8, width, value);
            0
        }
    }
}

fn i2c_read(bus: &Arc<dyn I2cBus>, addr: u8, offset: u8, width: usize) -> u64 {
    // Standard I2C-attached register read: write the offset
    // byte, then read `width` bytes. Most HID-over-I2C and
    // touchpad GSB configurations use this pattern.
    let w = width.min(8);
    let mut buf = [0u8; 8];
    let reg = [offset];
    // `async`, not `async move`: that would read into a copy of `buf`.
    let r = narf_scheduler::block_on_any(async {
        let mut ops = [I2cOp::Write(&reg), I2cOp::Read(&mut buf[..w])];
        bus.transfer(addr, &mut ops).await
    });
    if r.is_err() {
        return 0;
    }
    let mut acc = 0u64;
    for (i, &b) in buf.iter().enumerate().take(w) {
        acc |= (b as u64) << (i * 8);
    }
    acc
}

fn i2c_write(bus: &Arc<dyn I2cBus>, addr: u8, offset: u8, width: usize, value: u64) {
    // Standard I2C register write: prepend offset byte, then
    // `width` bytes of `value` little-endian.
    let w = width.min(8);
    let mut buf = [0u8; 9];
    buf[0] = offset;
    for i in 0..w {
        buf[1 + i] = ((value >> (i * 8)) & 0xff) as u8;
    }
    let mut ops = [I2cOp::Write(&buf[..1 + w])];
    let _ = narf_scheduler::block_on_any(bus.transfer(addr, &mut ops));
}

#[cfg(feature = "kernel-test")]
mod tests {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicU64, Ordering};

    use async_trait::async_trait;
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::I2cError;

    /// A chip that answers a read of a register with its offset, and one more
    /// for each further byte. Not at once, as a real bus does not either.
    #[derive(Debug)]
    struct SlowChip;

    #[async_trait]
    impl I2cBus for SlowChip {
        async fn transfer(&self, _addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
            narf_scheduler::yield_now().await;
            let mut next = 0;
            for op in ops {
                match op {
                    I2cOp::Write(bytes) => next = bytes[0],
                    I2cOp::Read(out) => {
                        for byte in out.iter_mut() {
                            *byte = next;
                            next += 1;
                        }
                    }
                }
            }
            Ok(())
        }

        fn name(&self) -> &str {
            "slow-chip"
        }
    }

    /// The bytes that a GenericSerialBus field reads reach the AML method, also
    /// when a task evaluates it.
    fn smoke_gsb_read_returns_the_chip_s_bytes_inside_a_poll() -> TestResult {
        static SEEN: AtomicU64 = AtomicU64::new(0);
        let read = || i2c_read(&(Arc::new(SlowChip) as Arc<dyn I2cBus>), 0x15, 0x40, 2);
        if read() != 0x4140 {
            return TestResult::Fail("the field did not get the chip's bytes");
        }
        SEEN.store(0, Ordering::Relaxed);
        narf_scheduler::__reset_queues_for_test();
        narf_scheduler::spawn(async move { SEEN.store(read(), Ordering::Relaxed) });
        narf_scheduler::run_until_empty();
        if SEEN.load(Ordering::Relaxed) != 0x4140 {
            return TestResult::Fail("a task's read did not get the chip's bytes");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/i2c/gsb",
        smoke_gsb_read_returns_the_chip_s_bytes_inside_a_poll
    );
}
