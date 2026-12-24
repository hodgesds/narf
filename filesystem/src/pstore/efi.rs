// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: drivers/firmware/efi/efi-pstore.c,
// drivers/firmware/efi/vars.c, arch/x86/platform/efi/quirks.c

//! The EFI variable backend, in the format of Linux's `efi-pstore`.
//!
//! A record is one variable under `LINUX_EFI_CRASH_GUID`. Its name says what
//! it is: `dump-type<type>-<part>-<count>-<time>-<C|D>`, where `C` is a
//! compressed record and `D` a plain one. Older kernels left names without the
//! last field, or without the count too, and both are still read.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use narf_efi::runtime::{self, EfiStatus, EfiVariableId};
use narf_efi::variable::attr;

use super::{format_into, Record, TYPE_DMESG};
use crate::efivarfs::{LINUX_EFI_CRASH_GUID, MAX_VARIABLES};

/// `PSTORE_EFI_ATTRIBUTES`
const ATTRIBUTES: u32 = attr::NON_VOLATILE | attr::BOOTSERVICE_ACCESS | attr::RUNTIME_ACCESS;
/// `EFI_MIN_RESERVE`: some firmware does not start again with less free.
pub(super) const MIN_RESERVE: u64 = 5 * 1024;
/// The largest variable written when the firmware cannot tell how much is free.
const MAX_UNQUERIED: u64 = 64 * 1024;
/// `DUMP_NAME_LEN`, with the NUL.
const NAME_LEN: usize = 66;

/// The variable store, so that tests can bring their own.
pub(super) trait EfiVars: Send {
    /// The variable after `current`, of any vendor.
    fn next(&mut self, current: Option<&EfiVariableId>)
        -> Result<Option<EfiVariableId>, EfiStatus>;
    /// The value of one of our variables.
    fn get(&mut self, name: &str) -> Result<Vec<u8>, EfiStatus>;
    fn erase(&mut self, name: &str) -> Result<(), EfiStatus>;
    /// The free bytes. Does not allocate or wait.
    fn remaining(&mut self) -> Result<u64, EfiStatus>;
    /// Create one of our variables from its NUL-terminated name. Does not
    /// allocate or wait.
    fn set(&mut self, name: &[u16], data: &[u8]) -> Result<(), EfiStatus>;
}

/// The firmware's own store.
#[derive(Debug)]
pub(super) struct Firmware;

// Each call below fails cleanly when there is no runtime table, or when a
// firmware fault turned it off.
impl EfiVars for Firmware {
    fn next(
        &mut self,
        current: Option<&EfiVariableId>,
    ) -> Result<Option<EfiVariableId>, EfiStatus> {
        // SAFETY: an installed table was validated and stays mapped, and the
        // runtime runs one call at a time.
        unsafe { runtime::get_next_variable(current) }
    }

    fn get(&mut self, name: &str) -> Result<Vec<u8>, EfiStatus> {
        // SAFETY: as in `next`.
        unsafe { runtime::get_variable(name, &LINUX_EFI_CRASH_GUID) }
    }

    fn erase(&mut self, name: &str) -> Result<(), EfiStatus> {
        // SAFETY: as in `next`.
        unsafe { runtime::set_variable(name, &LINUX_EFI_CRASH_GUID, ATTRIBUTES, &[]) }
    }

    fn remaining(&mut self) -> Result<u64, EfiStatus> {
        // SAFETY: as in `next`.
        unsafe { runtime::query_variable_info_nonblocking(ATTRIBUTES) }
            .map(|info| info.remaining_bytes)
    }

    fn set(&mut self, name: &[u16], data: &[u8]) -> Result<(), EfiStatus> {
        // SAFETY: as in `next`.
        unsafe { runtime::set_variable_nonblocking(name, &LINUX_EFI_CRASH_GUID, ATTRIBUTES, data) }
    }
}

/// What a log record's name says about it.
#[derive(Copy, Clone, Debug)]
pub(super) struct RecordId {
    pub(super) part: u32,
    pub(super) count: i32,
    pub(super) time: i64,
    pub(super) compressed: bool,
}

/// `efi_pstore_write`: save one log record. Does not allocate or wait.
pub(super) fn write(vars: &mut dyn EfiVars, id: RecordId, data: &[u8]) -> Result<(), EfiStatus> {
    let RecordId {
        part, count, time, ..
    } = id;
    let form = if id.compressed { 'C' } else { 'D' };
    let mut ascii = [0u8; NAME_LEN];
    let len = format_into(
        &mut ascii[..NAME_LEN - 1],
        format_args!("dump-type{TYPE_DMESG}-{part}-{count}-{time}-{form}"),
    );
    let name = ascii.map(u16::from);
    check_room(vars, (data.len() + 2 * len) as u64)?;
    vars.set(&name, data)
}

/// `check_var_size`: refuse a variable that would leave the store with less
/// than the reserve. Linux checks the reserve on x86 only; it does no harm
/// elsewhere.
fn check_room(vars: &mut dyn EfiVars, size: u64) -> Result<(), EfiStatus> {
    let fits = match vars.remaining() {
        Ok(remaining) => remaining >= size.saturating_add(MIN_RESERVE),
        Err(runtime::EFI_UNSUPPORTED) => size <= MAX_UNQUERIED,
        Err(status) => return Err(status),
    };
    if fits {
        Ok(())
    } else {
        Err(runtime::EFI_OUT_OF_RESOURCES)
    }
}

/// What a variable's name says about its record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct Name {
    pub(super) kind: u32,
    pub(super) part: u32,
    pub(super) count: i32,
    pub(super) time: u64,
    pub(super) compressed: bool,
}

impl Name {
    /// `efi_pstore_read_func`'s three `sscanf` patterns, newest first.
    pub(super) fn parse(name: &str) -> Option<Self> {
        let (kind, rest) = number(name.strip_prefix("dump-type")?)?;
        let (part, rest) = number(rest.strip_prefix('-')?)?;
        let rest = rest.strip_prefix('-')?;
        let current = signed(rest).and_then(|(count, rest)| {
            let (time, rest) = number(rest.strip_prefix('-')?)?;
            Some((count, time, rest.starts_with("-C")))
        });
        let (count, time, compressed) = match current {
            Some(fields) => fields,
            None => (0, number(rest)?.0, false),
        };
        Some(Self {
            kind: kind as u32,
            part: part as u32,
            count,
            time,
            compressed,
        })
    }

    /// `generic_id`
    pub(super) fn id(self) -> u64 {
        self.time
            .wrapping_mul(100)
            .wrapping_add(u64::from(self.part))
            .wrapping_mul(1000)
            .wrapping_add_signed(i64::from(self.count))
    }
}

/// `%llu`: the digits at the start of `text`, and what follows them.
fn number(text: &str) -> Option<(u64, &str)> {
    let end = text
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, rest) = text.split_at(end);
    let value = digits.bytes().fold(0u64, |value, digit| {
        value.wrapping_mul(10).wrapping_add(u64::from(digit - b'0'))
    });
    (!digits.is_empty()).then_some((value, rest))
}

/// `%d`
fn signed(text: &str) -> Option<(i32, &str)> {
    match text.strip_prefix('-') {
        Some(text) => number(text).map(|(value, rest)| ((value as i32).wrapping_neg(), rest)),
        None => number(text).map(|(value, rest)| (value as i32, rest)),
    }
}

/// `pstore_get_backend_records`: every record in the store. Of two with the
/// same type and id the first counts. An error ends the walk and leaves what
/// was read, and a variable that is no record is passed over.
pub(super) fn read_all(vars: &mut dyn EfiVars, record_size: usize) -> Vec<Record> {
    let mut records = Vec::new();
    let mut seen = BTreeSet::new();
    let mut current = None;
    // The bound is for firmware whose list has a loop.
    for _ in 0..MAX_VARIABLES {
        let Ok(Some(variable)) = vars.next(current.as_ref()) else {
            break;
        };
        let name = (variable.vendor == LINUX_EFI_CRASH_GUID)
            .then(|| Name::parse(&variable.name))
            .flatten()
            .filter(|name| seen.insert((name.kind, name.id())));
        if let Some(name) = name {
            let Ok(data) = vars.get(&variable.name) else {
                break;
            };
            let mut record = Record {
                kind: name.kind,
                id: name.id(),
                time: name.time as i64,
                compressed: name.compressed,
                variable: variable.name.clone(),
                data,
            };
            record.decompress(record_size);
            records.push(record);
        }
        current = Some(variable);
    }
    records
}

/// `efi_status_to_err`, and `EBUSY` for a runtime that is in use.
pub(super) fn status_to_errno(status: EfiStatus) -> i32 {
    match status {
        runtime::EFI_OUT_OF_RESOURCES => -28,
        runtime::EFI_DEVICE_ERROR => -5,
        runtime::EFI_WRITE_PROTECTED => -30,
        runtime::EFI_SECURITY_VIOLATION => -13,
        runtime::EFI_NOT_FOUND => -2,
        runtime::EFI_ABORTED => -4,
        runtime::EFI_NOT_READY => -16,
        _ => -22,
    }
}
