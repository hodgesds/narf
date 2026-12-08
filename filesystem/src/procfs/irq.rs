// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/irq` — Linux `kernel/irq/proc.c`.
//!
//! `init_irq_proc` creates `/proc/irq/default_smp_affinity` and one
//! directory per interrupt descriptor (`register_irq_proc`), removed again
//! when the descriptor is freed (`unregister_irq_proc`). NARF's interrupt
//! number is the allocated vector (the number `/proc/interrupts` prints), and
//! its descriptors come and go with [`narf_interrupts::vector`] allocations,
//! which call the hooks [`init`] installs. Each directory holds:
//!
//! - `smp_affinity` / `smp_affinity_list`: the affinity mask (`%*pb` hex
//!   chunks / `%*pbl` ranges); a write parses a mask (`cpumask_parse_user` /
//!   `cpumask_parselist_user`) and moves the interrupt
//!   (`write_irq_affinity` → `irq_set_affinity`): `-EPERM` when the chip
//!   cannot move it, `-EINVAL` for a mask without an online CPU
//!   (`irq_select_affinity_usr` without `CONFIG_AUTO_IRQ_AFFINITY`);
//! - `affinity_hint`, `effective_affinity`, `effective_affinity_list`,
//!   `node` and `spurious`.
//!
//! Masks are `nr_cpu_ids` wide when printed and 64 bits (NARF's CPU mask)
//! when parsed. A handler's own `/proc/irq/N/<name>/` directory
//! (`register_handler_proc`) is not created: the registry has files only, so
//! an empty directory cannot be expressed.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_interrupts::affinity::{self, AffinityError};

use super::{register_proc, unregister_proc, ProcFile};
use crate::FsError;

/// `nr_cpumask_bits` for parsing: NARF's CPU masks are `u64`.
const NR_CPUMASK_BITS: u32 = 64;

/// `nr_cpu_ids`, the printed width of a mask.
fn nr_cpu_ids() -> u32 {
    narf_lib::smp::cpu_count().clamp(1, NR_CPUMASK_BITS)
}

/// `"%*pb"` with `nr_cpu_ids` (`bitmap_string`): 32-bit hex chunks, most
/// significant first, comma separated, each zero-padded to its width; the
/// first chunk holds the `nr_bits % 32` top bits.
pub fn cpumask_hex(mask: u64, nr_bits: u32) -> String {
    let nr_bits = nr_bits.clamp(1, NR_CPUMASK_BITS);
    let mut out = String::new();
    let mut chunksz = nr_bits & 31;
    if chunksz == 0 {
        chunksz = 32;
    }
    let mut i = nr_bits.div_ceil(32) * 32 - 32;
    let mut first = true;
    loop {
        let chunkmask = ((1u64 << chunksz) - 1) as u32;
        let val = ((mask >> i) as u32) & chunkmask;
        if !first {
            out.push(',');
        }
        first = false;
        let width = chunksz.div_ceil(4) as usize;
        let _ = write!(out, "{val:0width$x}");
        chunksz = 32;
        if i == 0 {
            break;
        }
        i -= 32;
    }
    out
}

/// `"%*pbl"` with `nr_cpu_ids` (`bitmap_list_string`): ascending ranges
/// `a` or `a-b`, comma separated; nothing for an empty mask.
pub fn cpumask_list(mask: u64, nr_bits: u32) -> String {
    let nr_bits = nr_bits.clamp(1, NR_CPUMASK_BITS);
    let mask = if nr_bits == 64 {
        mask
    } else {
        mask & ((1u64 << nr_bits) - 1)
    };
    let mut out = String::new();
    let mut cpu = 0u32;
    while cpu < nr_bits {
        if mask & (1 << cpu) == 0 {
            cpu += 1;
            continue;
        }
        let start = cpu;
        while cpu + 1 < nr_bits && mask & (1 << (cpu + 1)) != 0 {
            cpu += 1;
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == cpu {
            let _ = write!(out, "{start}");
        } else {
            let _ = write!(out, "{start}-{cpu}");
        }
        cpu += 1;
    }
    out
}

/// Why a mask did not parse (`bitmap_parse` / `bitmap_parselist` errors).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MaskParseError {
    /// `-EINVAL`: not a mask.
    Invalid,
    /// `-EOVERFLOW` (`bitmap_parse`): set bits beyond `nr_cpumask_bits`.
    Overflow,
    /// `-ERANGE` (`bitmap_parselist`): a CPU beyond `nr_cpumask_bits`.
    Range,
}

impl MaskParseError {
    fn fs(self) -> FsError {
        match self {
            MaskParseError::Range => FsError::OutOfRange,
            // FsError has no EOVERFLOW variant; EINVAL is the nearest.
            MaskParseError::Invalid | MaskParseError::Overflow => FsError::InvalidData,
        }
    }
}

/// The bytes of a user buffer up to the first NUL or newline
/// (`memdup_user_nul` + `strnchrnul(buf, UINT_MAX, '\n')`).
fn user_bytes(buf: &[u8]) -> &[u8] {
    let end = buf
        .iter()
        .position(|&b| b == 0 || b == b'\n')
        .unwrap_or(buf.len());
    &buf[..end]
}

/// `__end_of_region`: whitespace or a comma.
fn sep(c: u8) -> bool {
    c == b',' || c.is_ascii_whitespace()
}

/// `bitmap_parse(buf, UINT_MAX, maskp, nmaskbits)` with 64 bits: chunks of
/// at most 8 hex digits, read from the end and separated by runs of commas
/// or blanks, each defining 32 bits. More chunks than `nmaskbits` holds, or
/// a ninth digit in a chunk, is `-EOVERFLOW`; any other character
/// `-EINVAL`. An empty buffer is the empty mask.
pub fn bitmap_parse(buf: &[u8]) -> Result<u64, MaskParseError> {
    let s = user_bytes(buf);
    let mut chunks = NR_CPUMASK_BITS.div_ceil(32);
    let mut mask = 0u64;
    // `end` is one past the next character to read (bitmap_parse's `end + 1`).
    let mut end = s.len();
    let mut chunk = 0u32;
    loop {
        // bitmap_find_region_reverse.
        while end > 0 && sep(s[end - 1]) {
            end -= 1;
        }
        if end == 0 {
            break;
        }
        if chunks == 0 {
            return Err(MaskParseError::Overflow);
        }
        chunks -= 1;
        // bitmap_get_x32_reverse.
        let mut val = 0u32;
        let mut i = 0;
        loop {
            let c = s[end - 1];
            let d = (c as char).to_digit(16).ok_or(MaskParseError::Invalid)?;
            val |= d << i;
            end -= 1;
            if end == 0 || sep(s[end - 1]) {
                break;
            }
            i += 4;
            if i == 32 {
                return Err(if (s[end - 1] as char).is_ascii_hexdigit() {
                    MaskParseError::Overflow
                } else {
                    MaskParseError::Invalid
                });
            }
        }
        mask |= u64::from(val) << (chunk * 32);
        chunk += 1;
    }
    Ok(mask)
}

/// `bitmap_getnum`: decimal, or `N` for the last bit; no digits is
/// `-EINVAL`, a value beyond `u32` `-EOVERFLOW`. Returns the number and the
/// bytes after it.
fn getnum(s: &[u8]) -> Result<(u32, &[u8]), MaskParseError> {
    if s.first() == Some(&b'N') {
        return Ok((NR_CPUMASK_BITS - 1, &s[1..]));
    }
    let len = s.iter().take_while(|c| c.is_ascii_digit()).count();
    if len == 0 {
        return Err(MaskParseError::Invalid);
    }
    let mut n = 0u64;
    for &c in &s[..len] {
        n = n * 10 + u64::from(c - b'0');
        if n > u64::from(u32::MAX) {
            return Err(MaskParseError::Overflow);
        }
    }
    Ok((n as u32, &s[len..]))
}

/// `end_of_region`: a separator or the end of the string.
fn end_of_region(s: &[u8]) -> bool {
    s.first().is_none_or(|&c| sep(c))
}

/// `bitmap_parselist(buf, maskp, nmaskbits)` with 64 bits: regions `a`,
/// `a-b`, `all`, each optionally `:used/group`, separated by runs of commas
/// or blanks. A bad region is `-EINVAL` (also `start > end`, a zero group or
/// `used > group`, `bitmap_check_region`), a bit at or beyond `nmaskbits`
/// `-ERANGE`.
pub fn bitmap_parselist(buf: &[u8]) -> Result<u64, MaskParseError> {
    let mut s = user_bytes(buf);
    let lastbit = NR_CPUMASK_BITS - 1;
    let mut mask = 0u64;
    loop {
        // bitmap_find_region.
        while s.first().is_some_and(|&c| sep(c)) {
            s = &s[1..];
        }
        if s.is_empty() {
            return Ok(mask);
        }
        // bitmap_parse_region.
        let (start, end, rest) = if s.len() >= 3 && s[..3].eq_ignore_ascii_case(b"all") {
            (0, lastbit, &s[3..])
        } else {
            let (start, rest) = getnum(s)?;
            if end_of_region(rest) {
                (start, start, rest)
            } else if rest[0] != b'-' {
                return Err(MaskParseError::Invalid);
            } else {
                let (end, rest) = getnum(&rest[1..])?;
                (start, end, rest)
            }
        };
        let (off, group_len, rest) = if end_of_region(rest) {
            (end.wrapping_add(1), end.wrapping_add(1), rest)
        } else if rest[0] != b':' {
            return Err(MaskParseError::Invalid);
        } else {
            let (off, rest) = getnum(&rest[1..])?;
            if rest.first() != Some(&b'/') {
                return Err(MaskParseError::Invalid);
            }
            let (group_len, rest) = getnum(&rest[1..])?;
            if !end_of_region(rest) {
                return Err(MaskParseError::Invalid);
            }
            (off, group_len, rest)
        };
        // bitmap_check_region.
        if start > end || group_len == 0 || off > group_len {
            return Err(MaskParseError::Invalid);
        }
        if end >= NR_CPUMASK_BITS {
            return Err(MaskParseError::Range);
        }
        // bitmap_set_region.
        let mut first = start;
        loop {
            let n = (end - first + 1).min(off);
            for bit in first..first + n {
                mask |= 1 << bit;
            }
            match first.checked_add(group_len) {
                Some(f) if f <= end => first = f,
                _ => break,
            }
        }
        s = rest;
    }
}

/// Which file of `/proc/irq/N/` an [`IrqFile`] is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    Affinity,
    AffinityList,
    Hint,
    Effective,
    EffectiveList,
    Node,
    Spurious,
}

#[derive(Debug)]
struct IrqFile {
    vector: u8,
    kind: Kind,
}

impl IrqFile {
    /// `irq_can_set_affinity_usr(irq)`, which also decides the 0644 / 0444
    /// mode `register_irq_proc` gives the two writable files.
    fn settable(&self) -> bool {
        matches!(self.kind, Kind::Affinity | Kind::AffinityList)
            && affinity::irq_can_set_affinity_usr(self.vector)
    }
}

impl ProcFile for IrqFile {
    fn read(&self) -> Vec<u8> {
        let v = self.vector;
        let n = nr_cpu_ids();
        let effective = affinity::irq_effective_cpu(v)
            .filter(|&c| c < 64)
            .map_or(0, |c| 1u64 << c);
        let s = match self.kind {
            // show_irq_affinity(AFFINITY{,_LIST}): desc->irq_common_data.affinity.
            Kind::Affinity => cpumask_hex(affinity::irq_get_affinity(v), n),
            Kind::AffinityList => cpumask_list(affinity::irq_get_affinity(v), n),
            // irq_affinity_hint_proc_show: an unset hint prints the empty mask.
            Kind::Hint => cpumask_hex(affinity::affinity_hint(v).unwrap_or(0), n),
            // irq_data_get_effective_affinity_mask.
            Kind::Effective => cpumask_hex(effective, n),
            Kind::EffectiveList => cpumask_list(effective, n),
            // irq_node_proc_show: one memory node.
            Kind::Node => String::from("0"),
            // irq_spurious_proc_show.
            Kind::Spurious => {
                let st = narf_interrupts::dispatch::spurious_stats(v);
                let ms = if st.last_unhandled_cycles == 0 {
                    0
                } else {
                    narf_time::cycles_to_ns(st.last_unhandled_cycles) / 1_000_000
                };
                return format!(
                    "count {}\nunhandled {}\nlast_unhandled {} ms\n",
                    st.irq_count, st.irqs_unhandled, ms
                )
                .into_bytes();
            }
        };
        let mut s = s;
        s.push('\n');
        s.into_bytes()
    }

    fn writable(&self) -> bool {
        matches!(self.kind, Kind::Affinity | Kind::AffinityList)
    }

    fn perms(&self) -> u16 {
        if self.settable() {
            0o644
        } else {
            0o444
        }
    }

    /// `write_irq_affinity(type, ..)`.
    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        if !self.settable() {
            return Err(FsError::OperationNotPermitted);
        }
        let mask = if self.kind == Kind::AffinityList {
            bitmap_parselist(buf)
        } else {
            bitmap_parse(buf)
        }
        .map_err(MaskParseError::fs)?;
        // At least one online CPU must be targeted; the empty-set special
        // case is irq_select_affinity_usr, -EINVAL without
        // CONFIG_AUTO_IRQ_AFFINITY.
        if mask & narf_lib::smp::online_bitmap() == 0 {
            return Err(FsError::InvalidData);
        }
        match affinity::irq_set_affinity(self.vector, mask) {
            Ok(()) => Ok(buf.len()),
            Err(AffinityError::Chip) => Err(FsError::Io(narf_block::BlockError::IOError)),
            Err(AffinityError::NoSpace) => Err(FsError::NoSpace),
            Err(AffinityError::NotSettable) => Err(FsError::OperationNotPermitted),
            Err(_) => Err(FsError::InvalidData),
        }
    }
}

/// `/proc/irq/default_smp_affinity` (`default_affinity_show` /
/// `default_affinity_write`): the mask new descriptors start with; a write
/// without an online CPU is `-EINVAL`.
#[derive(Debug)]
struct DefaultAffinity;

impl ProcFile for DefaultAffinity {
    fn read(&self) -> Vec<u8> {
        let mut s = cpumask_hex(affinity::irq_default_affinity(), nr_cpu_ids());
        s.push('\n');
        s.into_bytes()
    }
    fn writable(&self) -> bool {
        true
    }
    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        let mask = bitmap_parse(buf).map_err(MaskParseError::fs)?;
        affinity::set_irq_default_affinity(mask).map_err(|_| FsError::InvalidData)?;
        Ok(buf.len())
    }
}

const FILES: [(&str, Kind); 7] = [
    ("smp_affinity", Kind::Affinity),
    ("affinity_hint", Kind::Hint),
    ("smp_affinity_list", Kind::AffinityList),
    ("node", Kind::Node),
    ("effective_affinity", Kind::Effective),
    ("effective_affinity_list", Kind::EffectiveList),
    ("spurious", Kind::Spurious),
];

/// `register_irq_proc(irq, desc)`: `/proc/irq/<irq>/` and its files, and
/// the descriptor's `/sys/kernel/irq/<irq>/` with them.
fn register_irq_proc(vector: u8) {
    for (name, kind) in FILES {
        register_proc(
            &format!("irq/{vector}/{name}"),
            Arc::new(IrqFile { vector, kind }),
        );
    }
    crate::sysfs::kernel_irq::register(vector);
}

/// `unregister_irq_proc(irq, desc)`: the files, then the directory.
fn unregister_irq_proc(vector: u8) {
    crate::sysfs::kernel_irq::unregister(vector);
    for (name, _) in FILES {
        unregister_proc(&format!("irq/{vector}/{name}"));
    }
    unregister_proc(&format!("irq/{vector}"));
}

/// The chip part of a `/proc/interrupts` line, after the counts
/// (`irq_seq_show`): `"  "`, the chip name padded to `chip_width` (`None`
/// without a chip), the hwirq right-aligned in Linux's minimum 4-column
/// `num_prec` (blank without a domain), the trigger on arm64
/// (`CONFIG_GENERIC_IRQ_SHOW_LEVEL`), `-<flow>`, then the actions. The same
/// facts `/sys/kernel/irq/<n>/` shows.
pub(crate) fn interrupts_chip_tail(
    d: &narf_interrupts::irq_desc::IrqDescInfo,
    chip_width: usize,
) -> String {
    let mut s = String::from("  ");
    let _ = write!(
        s,
        "{:<chip_width$} ",
        d.chip_name.as_deref().unwrap_or("None")
    );
    match d.hwirq {
        Some(h) => {
            let _ = write!(s, "{h:>4}");
        }
        None => s.push_str("     "),
    }
    if cfg!(target_arch = "aarch64") {
        let _ = write!(s, " {:<8}", if d.level { "Level" } else { "Edge" });
    }
    if let Some(flow) = d.flow {
        let _ = write!(s, "-{flow:<8}");
    }
    for (i, a) in d.actions.iter().enumerate() {
        s.push_str(if i == 0 { "  " } else { ", " });
        s.push_str(a);
    }
    s
}

/// `init_irq_proc`: `/proc/irq/default_smp_affinity`, then a directory for
/// every existing descriptor; from here on the vector allocator registers
/// and removes them itself.
pub fn init() {
    register_proc("irq/default_smp_affinity", Arc::new(DefaultAffinity));
    affinity::set_irq_proc_hooks(register_irq_proc, unregister_irq_proc);
}

#[path = "irq_tests.rs"]
mod tests;
