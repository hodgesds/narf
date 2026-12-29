// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The numbers that are written to files of `net.ipv4.conf` and `net.ipv6`, as
//! `proc_get_long` (kernel/sysctl.c of v7.4) reads them: also in base 16 (`0x`) and in
//! base 8 (`0`), up to white space.

use crate::FsError;

/// `TMPBUFLEN`: a number is shorter than this by at least two.
const TMPBUFLEN: usize = 22;

/// `proc_get_long`: whether there is a sign, and the number behind it.
fn get(text: &str) -> Option<(bool, u64)> {
    let word = text.split_ascii_whitespace().next()?;
    if word.len() >= TMPBUFLEN - 1 {
        return None;
    }
    let (negative, digits) = match word.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, word),
    };
    // `_parse_integer_fixup_radix`.
    let hex = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"));
    let (digits, radix) = match hex {
        Some(hex) => (hex, 16),
        None if digits.starts_with('0') => (digits, 8),
        None => (digits, 10),
    };
    // `from_str_radix` takes a sign.
    if digits.starts_with('+') {
        return None;
    }
    let n = u64::from_str_radix(digits, radix).ok()?;
    Some((negative, n))
}

/// A number with 64 bits and a sign, for files with bounds of their own.
pub(super) fn long(text: &str) -> Result<i64, FsError> {
    let (negative, n) = get(text).ok_or(FsError::InvalidData)?;
    let n = i64::try_from(n).map_err(|_| FsError::InvalidData)?;
    Ok(if negative { -n } else { n })
}

/// `proc_dointvec`.
pub(super) fn int(text: &str) -> Result<i32, FsError> {
    i32::try_from(long(text)?).map_err(|_| FsError::InvalidData)
}

/// `proc_douintvec`.
pub(super) fn uint(text: &str) -> Result<u32, FsError> {
    match get(text) {
        Some((false, n)) => u32::try_from(n).map_err(|_| FsError::InvalidData),
        _ => Err(FsError::InvalidData),
    }
}

/// `proc_get_long`, `strtoul_lenient`: the bases, the sign and the ends of a number.
fn numbers_are_read_as_linux_reads_them() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let taken = [
        ("12", 12),
        ("-12", -12),
        ("0x1F", 31),
        ("-0X10", -16),
        ("017", 15),
        ("0", 0),
        ("5 6", 5),
        ("-2147483648", i32::MIN),
    ];
    if taken.iter().any(|(text, v)| int(text) != Ok(*v)) {
        return TestResult::Fail("a number is not taken for what it is");
    }
    let refused = [
        "",
        "-",
        "+1",
        "0x",
        "0x+1",
        "08",
        "1a",
        "--1",
        "2147483648",
        "000000000000000000001",
    ];
    if refused.iter().any(|text| int(text).is_ok()) {
        return TestResult::Fail("something that is no number is taken for one");
    }
    if uint("0xffffffff") != Ok(u32::MAX) || uint("-0").is_ok() || uint("4294967296").is_ok() {
        return TestResult::Fail("a number without a sign has not 32 bits");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/procfs/sys_net",
    numbers_are_read_as_linux_reads_them
);
