// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/debug/ec/ec0` (Linux 7.4-rc6 `drivers/acpi/ec_sys.c`),
//! created when the platform found a real EC (ECDT or a `PNP0C09` device;
//! not the legacy 0x66/0x62 fallback):
//!
//! - `gpe` (0444, `debugfs_create_x32`): the GPE the EC driver enabled,
//!   `0x%08x`; `0xffffffff` (Linux's `-1`) when it found none.
//! - `use_global_lock` (0444, `debugfs_create_bool`): `Y` when the EC's
//!   `_GLK` asked for the ACPI global lock around every transaction, else
//!   `N` (always `N` for an ECDT boot EC, as in Linux).
//! - `io` (`acpi_ec_read_io` / `acpi_ec_write_io`): the 256-byte EC address
//!   space, read a byte at a time through the EC driver's transaction gate.
//!   Writes take effect only with `ec_sys.write_support=1` on the command
//!   line (the file is then 0600, else 0400); without it a write is
//!   -EINVAL, as Linux's is. LINUX-GAP: the parameter is read once, at
//!   registration; NARF has no `/sys/module/ec_sys/parameters` to flip it
//!   at run time.

use alloc::string::String;
use core::fmt::Write as _;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::FsError;

/// `EC_SPACE_SIZE`.
const EC_SPACE_SIZE: u64 = 256;

/// `module_param(write_support, bool, ...)` as `kstrtobool` reads it; a
/// bare `ec_sys.write_support` is true, as `param_set_bool` takes it.
fn write_support() -> bool {
    let args = narf_boot::args();
    match args.value("ec_sys.write_support") {
        Some(v) => matches!(
            v.as_bytes(),
            [b'y' | b'Y' | b't' | b'T' | b'1', ..] | [b'o' | b'O', b'n' | b'N', ..]
        ),
        None => args.has_flag("ec_sys.write_support"),
    }
}

/// `debugfs_create_bool`'s text.
pub(super) fn bool_text(on: bool) -> &'static str {
    if on {
        "Y\n"
    } else {
        "N\n"
    }
}

/// `debugfs_create_x32`'s text.
pub(super) fn gpe_text(gpe: Option<u32>) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "{:#010x}", gpe.unwrap_or(u32::MAX));
    s
}

/// The bytes `[offset, offset + len)` of the EC space a read or write at
/// `offset` covers (`acpi_ec_read_io`'s clamp to `EC_SPACE_SIZE`).
pub(super) fn span(offset: u64, len: usize) -> core::ops::Range<u64> {
    if offset >= EC_SPACE_SIZE {
        return offset..offset;
    }
    offset..EC_SPACE_SIZE.min(offset.saturating_add(len as u64))
}

fn ec_error(_: super::DriverError) -> FsError {
    // acpi_ec_transaction: -ETIME when the EC does not answer.
    FsError::TimedOut
}

/// `acpi_ec_read_io`: an EC failure fails the read, even part-way.
fn read_io(offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
    let range = span(offset, buf.len());
    let n = (range.end - range.start) as usize;
    for (slot, addr) in buf.iter_mut().zip(range) {
        *slot = super::with_ec(|ec| ec.read_byte(addr as u8))
            .ok_or(FsError::NoDevice)?
            .map_err(ec_error)?;
    }
    Ok(n)
}

/// `acpi_ec_write_io`.
fn write_io(allowed: bool, offset: u64, buf: &[u8]) -> Result<usize, FsError> {
    if !allowed {
        return Err(FsError::InvalidData);
    }
    let range = span(offset, buf.len());
    let n = (range.end - range.start) as usize;
    for (&byte, addr) in buf.iter().zip(range) {
        super::with_ec(|ec| ec.write_byte(addr as u8, byte))
            .ok_or(FsError::NoDevice)?
            .map_err(ec_error)?;
    }
    Ok(n)
}

/// `acpi_ec_add_debugfs(first_ec, 0)`.
pub(super) fn register(gpe: Option<u32>, global_lock: bool) {
    let root = DebugDir::root();
    root.remove("ec");
    let Some(dir) = root
        .create_dir("ec")
        .ok()
        .and_then(|ec| ec.create_dir("ec0").ok())
    else {
        return;
    };
    let _ = dir.create_file(
        "gpe",
        DebugFile::show(0o444, move |out| {
            out.push_str(&gpe_text(gpe));
            Ok(())
        }),
    );
    let _ = dir.create_file(
        "use_global_lock",
        DebugFile::show(0o444, move |out| {
            out.push_str(bool_text(global_lock));
            Ok(())
        }),
    );
    let allowed = write_support();
    let _ = dir.create_file(
        "io",
        DebugFile::binary(if allowed { 0o600 } else { 0o400 }, 0, read_io)
            .write_at(move |offset, buf| write_io(allowed, offset, buf)),
    );
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use narf_filesystem::{FileOps, FsInstance};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn poll_once<F: core::future::Future>(fut: F) -> Option<F::Output> {
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn raw_waker() -> RawWaker {
            unsafe fn no_clone(_: *const ()) -> RawWaker {
                raw_waker()
            }
            unsafe fn no_op(_: *const ()) {}
            const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        // SAFETY: the vtable's functions do nothing, which is sound for one poll.
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        let mut fut = alloc::boxed::Box::pin(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    fn read_text(file: &TcbArc<dyn FileOps>) -> Option<String> {
        let mut buf = [0u8; 32];
        let n = poll_once(file.read(0, &mut buf))?.ok()?;
        Some(String::from_utf8_lossy(&buf[..n]).into_owned())
    }

    /// `ec_sys.c`'s texts and the `io` clamp: `gpe` is `0x%08x` (`-1`
    /// without one), `use_global_lock` is the `_GLK` bool, `io` is 0400 and refuses
    /// writes with EINVAL without `write_support`, and its reads and writes
    /// stop at the 256-byte EC space. The files are looked up through the
    /// mounted debugfs (the registration a real EC makes is restored).
    fn smoke_ec_debugfs_files_follow_ec_sys() -> TestResult {
        if gpe_text(Some(0x6e)) != "0x0000006e\n" || gpe_text(None) != "0xffffffff\n" {
            return TestResult::Fail("gpe text");
        }
        if bool_text(true) != "Y\n" || bool_text(false) != "N\n" {
            return TestResult::Fail("use_global_lock text");
        }
        if span(0, 4) != (0..4)
            || span(250, 10) != (250..256)
            || !span(256, 1).is_empty()
            || !span(300, 0).is_empty()
        {
            return TestResult::Fail("EC_SPACE_SIZE clamp");
        }
        if write_io(false, 0, b"x") != Err(FsError::InvalidData) {
            return TestResult::Fail("write without write_support");
        }
        register(Some(0x17), true);
        let ec0 = narf_filesystem::debugfs::DebugFs::new()
            .root()
            .lookup_dir("ec")
            .and_then(|ec| ec.lookup_dir("ec0"));
        let files = ec0
            .as_ref()
            .map(|d| (d.lookup("gpe"), d.lookup("use_global_lock"), d.lookup("io")));
        let result = match files {
            Some((Some(gpe), Some(lock), Some(io))) => {
                if read_text(&gpe).as_deref() != Some("0x00000017\n")
                    || gpe.stat().mode.perms != 0o444
                    || read_text(&lock).as_deref() != Some("Y\n")
                    || io.stat().mode.perms != if write_support() { 0o600 } else { 0o400 }
                    || (!write_support()
                        && poll_once(io.write(0, b"x")) != Some(Err(FsError::InvalidData)))
                {
                    TestResult::Fail("ec0 files")
                } else {
                    TestResult::Pass
                }
            }
            _ => TestResult::Fail("ec/ec0 files missing"),
        };
        DebugDir::root().remove("ec");
        super::super::reregister_debugfs();
        result
    }
    kernel_test_in!("platform/ec", smoke_ec_debugfs_files_follow_ec_sys);
}
