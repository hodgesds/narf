// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared module-side runtime for the bcm2835 DT leaf drivers
//! (tracker #3944, Lane 8): the DT/clock/PWM/serial KABI
//! declarations and the small helpers every leaf probe needs.
//! Included by path into each leaf crate's `module` build, the
//! `drivers/net/module_platform.rs` pattern; no kernel crates, so
//! the only undefined symbols in each `.ko` are KSYMTAB exports.

#![allow(dead_code)] // Each leaf uses a different subset.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

pub use narf_module_rt::sync::SpinLock as Lock;

pub mod ffi {
    unsafe extern "C" {
        pub fn narf_register_dt_driver(
            name: *const u8,
            len: usize,
            compatible: *const u8,
            compatible_len: usize,
            probe: usize,
        ) -> i32;
        pub fn narf_dt_property(
            dev: u64,
            name: *const u8,
            name_len: usize,
            out: *mut u8,
            cap: usize,
            out_len: *mut usize,
        ) -> i32;
        pub fn narf_dt_phandle_property(
            dev: u64,
            handle_name: *const u8,
            handle_name_len: usize,
            name: *const u8,
            name_len: usize,
            out: *mut u8,
            cap: usize,
            out_len: *mut usize,
        ) -> i32;
        pub fn narf_dt_phandle(dev: u64, out: *mut u32) -> i32;
        pub fn narf_bar_len(dev: u64, bar: u64, out_len: *mut u64) -> i32;
        pub fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
        pub fn narf_mmio_write32(dev: u64, bar: u64, off: u64, val: u32) -> i32;
        pub fn narf_clk_register_provider(dev: u64, callback: usize, cookie: u64) -> i32;
        pub fn narf_clk_unregister_provider(dev: u64) -> i32;
        pub fn narf_clk_prepare_enable(phandle: u32, spec: *const u32, spec_len: usize) -> i32;
        pub fn narf_clk_disable_unprepare(phandle: u32, spec: *const u32, spec_len: usize) -> i32;
        pub fn narf_clk_get_rate(
            phandle: u32,
            spec: *const u32,
            spec_len: usize,
            out_hz: *mut u64,
        ) -> i32;
        pub fn narf_clk_set_rate(
            phandle: u32,
            spec: *const u32,
            spec_len: usize,
            rate_hz: u64,
            out_hz: *mut u64,
        ) -> i32;
        pub fn narf_pwm_register_controller(
            dev: u64,
            channels: u32,
            callback: usize,
            cookie: u64,
        ) -> i32;
        pub fn narf_pwm_unregister_controller(dev: u64) -> i32;
        pub fn narf_serial_register_dt(
            dev: u64,
            family: u32,
            reg_shift: u32,
            clock_hz: u32,
            baud: u32,
            name: *const u8,
            name_len: usize,
        ) -> i32;
        pub fn narf_serial_unregister_dt(dev: u64) -> i32;
    }
}

pub fn result(rc: i32) -> Result<(), i32> {
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

/// One bound DT node: the probe token plus its pre-mapped `reg`
/// window (BAR handle 1).
#[derive(Debug)]
pub struct DtDevice {
    pub token: u64,
    failed: AtomicBool,
}

impl DtDevice {
    pub fn new(token: u64) -> Self {
        Self {
            token,
            failed: AtomicBool::new(false),
        }
    }

    pub fn reg_len(&self) -> Option<u64> {
        let mut len = 0;
        // SAFETY: live token and writable local output.
        (unsafe { ffi::narf_bar_len(self.token, 1, &mut len) } == 0).then_some(len)
    }

    pub fn read32(&self, off: u64) -> u32 {
        let mut value = u32::MAX;
        // SAFETY: kernel validates token, handle and bounds.
        if unsafe { ffi::narf_mmio_read32(self.token, 1, off, &mut value) } != 0 {
            self.failed.store(true, Ordering::Release);
        }
        value
    }

    pub fn write32(&self, off: u64, value: u32) {
        // SAFETY: as `read32`.
        if unsafe { ffi::narf_mmio_write32(self.token, 1, off, value) } != 0 {
            self.failed.store(true, Ordering::Release);
        }
    }

    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Raw property bytes, capped at 256 bytes (leaf properties
    /// are small; a larger one is a malformed tree for these
    /// bindings, refused rather than truncated).
    pub fn property(&self, name: &str) -> Option<Vec<u8>> {
        let mut buf = [0u8; 256];
        let mut len = 0;
        // SAFETY: name/buf/len live through the call.
        let rc = unsafe {
            ffi::narf_dt_property(
                self.token,
                name.as_ptr(),
                name.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
            )
        };
        (rc == 0 && len <= buf.len()).then(|| Vec::from(&buf[..len]))
    }

    pub fn phandle_property(&self, handle: &str, name: &str) -> Option<Vec<u8>> {
        let mut buf = [0u8; 256];
        let mut len = 0;
        // SAFETY: as `property`.
        let rc = unsafe {
            ffi::narf_dt_phandle_property(
                self.token,
                handle.as_ptr(),
                handle.len(),
                name.as_ptr(),
                name.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
            )
        };
        (rc == 0 && len <= buf.len()).then(|| Vec::from(&buf[..len]))
    }

    pub fn phandle(&self) -> u32 {
        let mut phandle = 0;
        // SAFETY: writable local output.
        let _ = unsafe { ffi::narf_dt_phandle(self.token, &mut phandle) };
        phandle
    }

    /// First cell of a u32 property (`#clock-cells`,
    /// `current-speed`, `assigned-clock-rates`, …).
    pub fn prop_u32(&self, name: &str) -> Option<u32> {
        cells(&self.property(name)?).into_iter().next()
    }

    /// The node's first `clocks` entry as (provider phandle,
    /// specifier cells), sized by the provider's `#clock-cells`
    /// — never assumed. `None` when undeclared or malformed.
    pub fn clock(&self) -> Option<(u32, Vec<u32>)> {
        let clocks = cells(&self.property("clocks")?);
        let phandle = *clocks.first()?;
        let provider_cells = cells(&self.phandle_property("clocks", "#clock-cells")?);
        let count = *provider_cells.first()? as usize;
        if count > 8 || clocks.len() < 1 + count {
            return None;
        }
        Some((phandle, Vec::from(&clocks[1..1 + count])))
    }
}

/// Big-endian DT cells from raw property bytes.
pub fn cells(raw: &[u8]) -> Vec<u32> {
    raw.chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// Clock consumer helpers over the ledgered KABI.
pub mod clk {
    use super::{ffi, result};

    pub fn prepare_enable(phandle: u32, spec: &[u32]) -> Result<(), i32> {
        // SAFETY: spec names spec.len() readable cells.
        result(unsafe { ffi::narf_clk_prepare_enable(phandle, spec.as_ptr(), spec.len()) })
    }

    pub fn disable_unprepare(phandle: u32, spec: &[u32]) -> Result<(), i32> {
        // SAFETY: as above.
        result(unsafe { ffi::narf_clk_disable_unprepare(phandle, spec.as_ptr(), spec.len()) })
    }

    pub fn rate(phandle: u32, spec: &[u32]) -> Result<u64, i32> {
        let mut hz = 0;
        // SAFETY: spec readable, hz writable.
        result(unsafe { ffi::narf_clk_get_rate(phandle, spec.as_ptr(), spec.len(), &mut hz) })?;
        Ok(hz)
    }

    pub fn set_rate(phandle: u32, spec: &[u32], rate_hz: u64) -> Result<u64, i32> {
        let mut hz = 0;
        // SAFETY: as `rate`.
        result(unsafe {
            ffi::narf_clk_set_rate(phandle, spec.as_ptr(), spec.len(), rate_hz, &mut hz)
        })?;
        Ok(hz)
    }
}

/// Register a DT match; the kernel walks the boot tree for this
/// compatible on registration, so a late-loaded leaf still binds.
pub fn register_dt(name: &[u8], compatible: &[u8], probe: extern "C" fn(u64, u64) -> i32) -> i32 {
    // SAFETY: static name/compatible/callback; the kernel removes
    // the match and its contexts before unmapping module text.
    unsafe {
        ffi::narf_register_dt_driver(
            name.as_ptr(),
            name.len(),
            compatible.as_ptr(),
            compatible.len(),
            probe as *const () as usize,
        )
    }
}
