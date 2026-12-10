// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): include/linux/cpumask.h, lib/cpumask.c,
// lib/bitmap-str.c (bitmap_parselist, bitmap_parse, bitmap_print_to_pagebuf).
//   https://github.com/torvalds/linux/blob/v7.4-rc5/include/linux/cpumask.h
//   https://github.com/torvalds/linux/blob/v7.4-rc5/lib/bitmap-str.c
// Linux kernel credits: see LICENSES.md.

//! CPU sets wider than one machine word.
//!
//! [`MAX_CPUS`] is 1024, so a set of CPUs no longer fits a `u64`. Three
//! shapes cover what the kernel needs:
//!
//! - [`CpuMask`]: a `Copy` value, `[u64; CPU_MASK_WORDS]`, for affinity,
//!   topology spans, IPI target lists and anything passed around by value.
//!   Linux's `struct cpumask` / `cpumask_t`.
//! - [`AtomicCpuMask`]: the same bits in `AtomicU64` words. Single-bit
//!   updates are atomic; a whole-mask [`load`](AtomicCpuMask::load) is a
//!   per-word snapshot, not one atomic read, exactly like Linux's
//!   `cpumask_*` on a shared mask. Code that needs "did the WHOLE set go
//!   from empty to non-empty" must use [`PendingCpus`] instead.
//! - [`PendingCpus`]: a many-poster / one-drainer set with a summary word.
//!   [`post`](PendingCpus::post) reports the set's empty → non-empty
//!   transition with the same one-RMW precision a single `fetch_or(..) == 0`
//!   gave on a `u64` mask, so the "first poster sends the IPI" protocols
//!   (membarrier rendezvous, TLB shootdown, `smp_call`) keep their shape.
//!
//! Bits at or above [`MAX_CPUS`] never exist: constructors and setters drop
//! them, and [`Not`](core::ops::Not) masks the tail word. Iteration and the
//! text forms walk set bits, so their cost tracks the CPUs present, not the
//! capacity; loops over every possible CPU should use
//! `0..narf_lib::smp::cpu_count()`, not `0..MAX_CPUS`.

use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Not};
use core::sync::atomic::{AtomicU64, Ordering};

pub use crate::percpu::MAX_CPUS;

/// `u64` words backing one [`CpuMask`].
pub const CPU_MASK_WORDS: usize = MAX_CPUS.div_ceil(64);

/// Bytes a full [`CpuMask`] occupies in Linux's `unsigned long` bitmap ABI
/// (`sched_getaffinity`'s return value on 64-bit).
pub const CPU_MASK_BYTES: usize = CPU_MASK_WORDS * 8;

/// Valid bits of the last word.
const TAIL_MASK: u64 = if MAX_CPUS % 64 == 0 {
    u64::MAX
} else {
    (1u64 << (MAX_CPUS % 64)) - 1
};

// The summary word of `PendingCpus` has one bit per mask word.
const _: () = assert!(CPU_MASK_WORDS <= 64);
const _: () = assert!(MAX_CPUS > 0);

/// A set of logical CPU ids in `0..MAX_CPUS`.
#[derive(Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct CpuMask {
    words: [u64; CPU_MASK_WORDS],
}

impl CpuMask {
    /// The empty set.
    pub const EMPTY: Self = Self {
        words: [0; CPU_MASK_WORDS],
    };

    /// Every CPU id the kernel can represent (`0..MAX_CPUS`).
    pub const FULL: Self = Self::first_n(MAX_CPUS);

    /// The empty set.
    #[inline]
    pub const fn new() -> Self {
        Self::EMPTY
    }

    /// CPUs `0..n` (clamped to [`MAX_CPUS`]). `first_n(cpu_count())` is
    /// Linux's `cpu_possible_mask` for a densely numbered system.
    pub const fn first_n(n: usize) -> Self {
        let n = if n > MAX_CPUS { MAX_CPUS } else { n };
        let mut words = [0u64; CPU_MASK_WORDS];
        let full = n / 64;
        let mut i = 0;
        while i < full {
            words[i] = u64::MAX;
            i += 1;
        }
        if n % 64 != 0 {
            words[full] = (1u64 << (n % 64)) - 1;
        }
        Self { words }
    }

    /// `{cpu}`, or the empty set when `cpu >= MAX_CPUS`.
    #[inline]
    pub const fn single(cpu: usize) -> Self {
        let mut m = Self::EMPTY;
        if cpu < MAX_CPUS {
            m.words[cpu / 64] = 1u64 << (cpu % 64);
        }
        m
    }

    /// CPUs 0..64 from a legacy `u64` bitmap (bit `i` = CPU `i`).
    #[inline]
    pub const fn from_u64(low: u64) -> Self {
        let mut m = Self::EMPTY;
        m.words[0] = if CPU_MASK_WORDS == 1 {
            low & TAIL_MASK
        } else {
            low
        };
        m
    }

    /// CPUs 0..64 as a `u64` bitmap. Lossy: higher CPUs are dropped. Only
    /// for interfaces that are themselves 64 bits wide (a register, a
    /// legacy ABI field); everything else keeps the full mask.
    #[inline]
    pub const fn low_u64(&self) -> u64 {
        self.words[0]
    }

    /// Build from raw words; bits at or above [`MAX_CPUS`] are dropped.
    #[inline]
    pub const fn from_words(mut words: [u64; CPU_MASK_WORDS]) -> Self {
        words[CPU_MASK_WORDS - 1] &= TAIL_MASK;
        Self { words }
    }

    /// The backing words, least significant (CPUs 0..64) first.
    #[inline]
    pub const fn words(&self) -> &[u64; CPU_MASK_WORDS] {
        &self.words
    }

    /// `true` iff `cpu` is in the set. Out-of-range ids are never members.
    #[inline]
    pub const fn contains(&self, cpu: usize) -> bool {
        cpu < MAX_CPUS && self.words[cpu / 64] & (1u64 << (cpu % 64)) != 0
    }

    /// Add `cpu`. Out-of-range ids are ignored.
    #[inline]
    pub fn set(&mut self, cpu: usize) {
        if cpu < MAX_CPUS {
            self.words[cpu / 64] |= 1u64 << (cpu % 64);
        }
    }

    /// Remove `cpu`. Out-of-range ids are ignored.
    #[inline]
    pub fn clear(&mut self, cpu: usize) {
        if cpu < MAX_CPUS {
            self.words[cpu / 64] &= !(1u64 << (cpu % 64));
        }
    }

    /// Set or clear `cpu` per `on`.
    #[inline]
    pub fn assign(&mut self, cpu: usize, on: bool) {
        if on {
            self.set(cpu);
        } else {
            self.clear(cpu);
        }
    }

    /// `self` with `cpu` added.
    #[inline]
    #[must_use]
    pub fn with(mut self, cpu: usize) -> Self {
        self.set(cpu);
        self
    }

    /// `self` with `cpu` removed.
    #[inline]
    #[must_use]
    pub fn without(mut self, cpu: usize) -> Self {
        self.clear(cpu);
        self
    }

    /// `true` iff no CPU is set.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        let mut i = 0;
        while i < CPU_MASK_WORDS {
            if self.words[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Number of CPUs in the set.
    #[inline]
    pub fn count(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Lowest CPU in the set.
    #[inline]
    pub fn first(&self) -> Option<usize> {
        self.next_set(0)
    }

    /// Highest CPU in the set.
    pub fn last(&self) -> Option<usize> {
        for (i, &w) in self.words.iter().enumerate().rev() {
            if w != 0 {
                return Some(i * 64 + 63 - w.leading_zeros() as usize);
            }
        }
        None
    }

    /// Lowest set CPU `>= from`.
    pub fn next_set(&self, from: usize) -> Option<usize> {
        if from >= MAX_CPUS {
            return None;
        }
        let mut wi = from / 64;
        let mut w = self.words[wi] & (u64::MAX << (from % 64));
        loop {
            if w != 0 {
                return Some(wi * 64 + w.trailing_zeros() as usize);
            }
            wi += 1;
            if wi == CPU_MASK_WORDS {
                return None;
            }
            w = self.words[wi];
        }
    }

    /// Lowest set CPU strictly after `after`, wrapping to the start: the
    /// round-robin successor (Linux `cpumask_next_wrap`). Returns `after`
    /// itself when it is the only member.
    pub fn next_wrap(&self, after: usize) -> Option<usize> {
        after
            .checked_add(1)
            .and_then(|from| self.next_set(from))
            .or_else(|| self.first())
    }

    /// The `n`th set CPU in ascending order (0-based), e.g. to spread a hash
    /// over a set (Linux `cpumask_nth`).
    pub fn nth(&self, mut n: usize) -> Option<usize> {
        for (i, &w) in self.words.iter().enumerate() {
            let c = w.count_ones() as usize;
            if n < c {
                let mut w = w;
                for _ in 0..n {
                    w &= w - 1;
                }
                return Some(i * 64 + w.trailing_zeros() as usize);
            }
            n -= c;
        }
        None
    }

    /// Ascending iterator over the set's CPUs.
    #[inline]
    pub fn iter(&self) -> CpuMaskIter {
        CpuMaskIter {
            words: self.words,
            word: 0,
        }
    }

    /// Every set CPU once, ascending from `start` and wrapping to the
    /// start of the mask: the scan order of Linux's `for_each_cpu_wrap`.
    /// `start >= MAX_CPUS` scans from CPU 0.
    #[inline]
    pub fn iter_wrap(&self, start: usize) -> core::iter::Chain<CpuMaskIter, CpuMaskIter> {
        let low = self.below(start);
        self.and_not(&low).iter().chain(low.iter())
    }

    /// `true` iff the sets share a CPU.
    #[inline]
    pub fn intersects(&self, other: &Self) -> bool {
        self.words
            .iter()
            .zip(other.words.iter())
            .any(|(a, b)| a & b != 0)
    }

    /// `true` iff every CPU of `self` is in `other`.
    #[inline]
    pub fn is_subset_of(&self, other: &Self) -> bool {
        self.words
            .iter()
            .zip(other.words.iter())
            .all(|(a, b)| a & !b == 0)
    }

    /// `self ∖ other`.
    #[inline]
    #[must_use]
    pub fn and_not(mut self, other: &Self) -> Self {
        for (a, b) in self.words.iter_mut().zip(other.words.iter()) {
            *a &= !b;
        }
        self
    }

    /// Only CPUs `< n` (Linux masks clipped to `nr_cpu_ids`).
    #[inline]
    #[must_use]
    pub fn below(self, n: usize) -> Self {
        self & Self::first_n(n)
    }

    /// Decode a Linux `unsigned long` bitmap in native (little-endian) byte
    /// order, as `sched_setaffinity` passes it. Returns the mask and whether
    /// any set bit lay beyond [`MAX_CPUS`] (dropped).
    pub fn from_le_bytes(bytes: &[u8]) -> (Self, bool) {
        let mut m = Self::EMPTY;
        let mut dropped = false;
        for (i, &b) in bytes.iter().enumerate() {
            if b == 0 {
                continue;
            }
            let bit = i * 8;
            if bit >= MAX_CPUS {
                dropped = true;
                continue;
            }
            m.words[bit / 64] |= u64::from(b) << (bit % 64);
        }
        let kept = m.words[CPU_MASK_WORDS - 1] & TAIL_MASK;
        if kept != m.words[CPU_MASK_WORDS - 1] {
            dropped = true;
            m.words[CPU_MASK_WORDS - 1] = kept;
        }
        (m, dropped)
    }

    /// Encode into `out` as a Linux little-endian bitmap, zero-filling any
    /// bytes past the mask. Returns the bytes needed to hold every set CPU
    /// (so a caller can reject a user buffer that is too short).
    pub fn write_le_bytes(&self, out: &mut [u8]) -> usize {
        for (i, b) in out.iter_mut().enumerate() {
            let bit = i * 8;
            *b = if bit < MAX_CPUS {
                (self.words[bit / 64] >> (bit % 64)) as u8
            } else {
                0
            };
        }
        self.last().map_or(0, |c| c / 8 + 1)
    }

    /// Linux "cpulist" text (`"0-3,8,10-11"`; empty set → empty string),
    /// the format of `/sys/devices/system/cpu/online` and `cpuset.cpus`.
    #[inline]
    pub fn list(&self) -> CpuList<'_> {
        CpuList(self)
    }

    /// Linux `%*pb` hex text: 32-bit chunks, most significant first,
    /// comma-separated, the first chunk holding `nr_bits % 32` bits. The
    /// format of `/proc/irq/N/smp_affinity` and `cpumap` files. `nr_bits`
    /// is capped at `MAX_CPUS`; bits at or above it are not printed, and
    /// zero bits print nothing (as `bitmap_string` does).
    #[inline]
    pub fn hex(&self, nr_bits: usize) -> CpuMaskHex<'_> {
        CpuMaskHex {
            mask: self,
            nr_bits: nr_bits.min(MAX_CPUS),
        }
    }

    /// Parse Linux cpulist syntax (`bitmap_parselist`): comma-separated `n`,
    /// `a-b` or `a-b:used/group` items, surrounding whitespace ignored, the
    /// empty string the empty set. Ids at or above `nr_bits` (and above
    /// [`MAX_CPUS`]) are an error, as Linux returns `-ERANGE`.
    pub fn parse_list(s: &str, nr_bits: usize) -> Result<Self, CpuMaskParseError> {
        let nr_bits = nr_bits.min(MAX_CPUS);
        let s = s.trim();
        let mut m = Self::EMPTY;
        if s.is_empty() {
            return Ok(m);
        }
        for part in s.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(CpuMaskParseError::Syntax);
            }
            let (range, stride) = match part.split_once(':') {
                Some((r, g)) => {
                    let (used, group) = g.split_once('/').ok_or(CpuMaskParseError::Syntax)?;
                    let used = parse_num(used)?;
                    let group = parse_num(group)?;
                    if used == 0 || group == 0 || used > group {
                        return Err(CpuMaskParseError::Syntax);
                    }
                    (r, Some((used, group)))
                }
                None => (part, None),
            };
            let (lo, hi) = match range.split_once('-') {
                Some((lo, hi)) => (parse_num(lo)?, parse_num(hi)?),
                None => {
                    if stride.is_some() {
                        return Err(CpuMaskParseError::Syntax);
                    }
                    let n = parse_num(range)?;
                    (n, n)
                }
            };
            if lo > hi {
                return Err(CpuMaskParseError::Syntax);
            }
            if hi >= nr_bits {
                return Err(CpuMaskParseError::OutOfRange);
            }
            let (used, group) = stride.unwrap_or((1, 1));
            let mut cpu = lo;
            while cpu <= hi {
                if (cpu - lo) % group < used {
                    m.set(cpu);
                }
                cpu += 1;
            }
        }
        Ok(m)
    }

    /// Parse Linux `%*pb` hex syntax (`bitmap_parse`): comma-separated
    /// 32-bit hex chunks, most significant first, optional `0x` on none,
    /// trailing newline allowed. Set bits at or above `nr_bits` are an
    /// error (`-EOVERFLOW` in Linux).
    pub fn parse_hex(s: &str, nr_bits: usize) -> Result<Self, CpuMaskParseError> {
        let nr_bits = nr_bits.min(MAX_CPUS);
        let s = s.trim();
        if s.is_empty() {
            return Err(CpuMaskParseError::Syntax);
        }
        let mut m = Self::EMPTY;
        // Walk chunks from the least significant (last) one.
        for (chunk_idx, chunk) in s.rsplit(',').enumerate() {
            let chunk = chunk.trim();
            if chunk.is_empty() || chunk.len() > 8 {
                return Err(CpuMaskParseError::Syntax);
            }
            let v = u32::from_str_radix(chunk, 16).map_err(|_| CpuMaskParseError::Syntax)?;
            if v == 0 {
                continue;
            }
            for b in 0..32 {
                if v & (1 << b) != 0 {
                    let cpu = chunk_idx * 32 + b;
                    if cpu >= nr_bits {
                        return Err(CpuMaskParseError::OutOfRange);
                    }
                    m.set(cpu);
                }
            }
        }
        Ok(m)
    }
}

fn parse_num(s: &str) -> Result<usize, CpuMaskParseError> {
    let s = s.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CpuMaskParseError::Syntax);
    }
    s.parse::<usize>()
        .map_err(|_| CpuMaskParseError::OutOfRange)
}

/// Why [`CpuMask::parse_list`] / [`CpuMask::parse_hex`] rejected input.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CpuMaskParseError {
    /// Malformed text (Linux `-EINVAL`).
    Syntax,
    /// A CPU id at or above the bit limit (Linux `-ERANGE` / `-EOVERFLOW`).
    OutOfRange,
}

impl fmt::Debug for CpuMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CpuMask{{{}}}", self.list())
    }
}

impl FromIterator<usize> for CpuMask {
    fn from_iter<I: IntoIterator<Item = usize>>(iter: I) -> Self {
        let mut m = Self::EMPTY;
        for cpu in iter {
            m.set(cpu);
        }
        m
    }
}

impl Extend<usize> for CpuMask {
    fn extend<I: IntoIterator<Item = usize>>(&mut self, iter: I) {
        for cpu in iter {
            self.set(cpu);
        }
    }
}

impl<'a> IntoIterator for &'a CpuMask {
    type Item = usize;
    type IntoIter = CpuMaskIter;
    fn into_iter(self) -> CpuMaskIter {
        self.iter()
    }
}

macro_rules! cpumask_binop {
    ($tr:ident, $f:ident, $tra:ident, $fa:ident, $op:tt) => {
        impl $tr for CpuMask {
            type Output = Self;
            #[inline]
            fn $f(mut self, rhs: Self) -> Self {
                for (a, b) in self.words.iter_mut().zip(rhs.words.iter()) {
                    *a $op *b;
                }
                self
            }
        }
        impl $tr<&CpuMask> for CpuMask {
            type Output = Self;
            #[inline]
            fn $f(mut self, rhs: &CpuMask) -> Self {
                for (a, b) in self.words.iter_mut().zip(rhs.words.iter()) {
                    *a $op *b;
                }
                self
            }
        }
        impl $tra for CpuMask {
            #[inline]
            fn $fa(&mut self, rhs: Self) {
                for (a, b) in self.words.iter_mut().zip(rhs.words.iter()) {
                    *a $op *b;
                }
            }
        }
        impl $tra<&CpuMask> for CpuMask {
            #[inline]
            fn $fa(&mut self, rhs: &CpuMask) {
                for (a, b) in self.words.iter_mut().zip(rhs.words.iter()) {
                    *a $op *b;
                }
            }
        }
    };
}

cpumask_binop!(BitAnd, bitand, BitAndAssign, bitand_assign, &=);
cpumask_binop!(BitOr, bitor, BitOrAssign, bitor_assign, |=);
cpumask_binop!(BitXor, bitxor, BitXorAssign, bitxor_assign, ^=);

impl Not for CpuMask {
    type Output = Self;
    /// Complement within `0..MAX_CPUS`.
    #[inline]
    fn not(mut self) -> Self {
        for w in self.words.iter_mut() {
            *w = !*w;
        }
        self.words[CPU_MASK_WORDS - 1] &= TAIL_MASK;
        self
    }
}

/// Ascending iterator over a [`CpuMask`] (owns a copy of the words).
#[derive(Clone, Debug)]
pub struct CpuMaskIter {
    words: [u64; CPU_MASK_WORDS],
    word: usize,
}

impl Iterator for CpuMaskIter {
    type Item = usize;
    #[inline]
    fn next(&mut self) -> Option<usize> {
        while self.word < CPU_MASK_WORDS {
            let w = self.words[self.word];
            if w != 0 {
                self.words[self.word] = w & (w - 1);
                return Some(self.word * 64 + w.trailing_zeros() as usize);
            }
            self.word += 1;
        }
        None
    }
}

/// [`Display`](fmt::Display) adapter for [`CpuMask::list`].
#[derive(Clone, Copy)]
pub struct CpuList<'a>(&'a CpuMask);

impl fmt::Display for CpuList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.0;
        let mut first = true;
        let mut next = m.first();
        while let Some(lo) = next {
            let mut hi = lo;
            while hi + 1 < MAX_CPUS && m.contains(hi + 1) {
                hi += 1;
            }
            if !first {
                f.write_str(",")?;
            }
            first = false;
            if lo == hi {
                write!(f, "{lo}")?;
            } else {
                write!(f, "{lo}-{hi}")?;
            }
            next = m.next_set(hi + 1);
        }
        Ok(())
    }
}

impl fmt::Debug for CpuList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// [`Display`](fmt::Display) adapter for [`CpuMask::hex`].
#[derive(Clone, Copy)]
pub struct CpuMaskHex<'a> {
    mask: &'a CpuMask,
    nr_bits: usize,
}

impl fmt::Display for CpuMaskHex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nr_bits = self.nr_bits;
        if nr_bits == 0 {
            return Ok(());
        }
        let mut chunksz = nr_bits % 32;
        if chunksz == 0 {
            chunksz = 32;
        }
        let mut i = nr_bits.div_ceil(32) * 32 - 32;
        let mut first = true;
        loop {
            let word = self.mask.words[i / 64] >> (i % 64);
            let chunkmask = if chunksz == 32 {
                u32::MAX
            } else {
                (1u32 << chunksz) - 1
            };
            let val = (word as u32) & chunkmask;
            if !first {
                f.write_str(",")?;
            }
            first = false;
            let width = chunksz.div_ceil(4);
            write!(f, "{val:0width$x}")?;
            chunksz = 32;
            if i == 0 {
                break;
            }
            i -= 32;
        }
        Ok(())
    }
}

impl fmt::Debug for CpuMaskHex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A [`CpuMask`] in atomic words. Each single-CPU operation is one atomic
/// RMW on the CPU's word; whole-mask reads and writes go word by word and
/// are NOT a single atomic snapshot (Linux's shared `cpumask` has the same
/// contract). For "first poster kicks" protocols use [`PendingCpus`].
///
/// Per-CPU protocols carry over from a `u64` mask unchanged: a CPU's bit
/// lives in exactly one word, so every access to that bit is still one
/// atomic access at the caller's ordering. Whole-mask RMWs
/// ([`fetch_or`](Self::fetch_or), [`fetch_and_not`](Self::fetch_and_not))
/// skip words with nothing to change and only load them, so the returned
/// "previous" value is a load for those words, not an RMW result.
pub struct AtomicCpuMask {
    words: [AtomicU64; CPU_MASK_WORDS],
}

impl AtomicCpuMask {
    /// The empty set.
    #[inline]
    pub const fn new() -> Self {
        Self {
            words: [const { AtomicU64::new(0) }; CPU_MASK_WORDS],
        }
    }

    /// Start as `m` (usable in `static` initialisers).
    pub const fn from_mask(m: CpuMask) -> Self {
        let mut words = [const { AtomicU64::new(0) }; CPU_MASK_WORDS];
        let mut i = 0;
        while i < CPU_MASK_WORDS {
            words[i] = AtomicU64::new(m.words[i]);
            i += 1;
        }
        Self { words }
    }

    /// Add `cpu`; returns whether it was already set. Out of range: no-op,
    /// returns `false`.
    #[inline]
    pub fn set(&self, cpu: usize, order: Ordering) -> bool {
        if cpu >= MAX_CPUS {
            return false;
        }
        let bit = 1u64 << (cpu % 64);
        self.words[cpu / 64].fetch_or(bit, order) & bit != 0
    }

    /// Remove `cpu`; returns whether it was set. Out of range: no-op,
    /// returns `false`.
    #[inline]
    pub fn clear(&self, cpu: usize, order: Ordering) -> bool {
        if cpu >= MAX_CPUS {
            return false;
        }
        let bit = 1u64 << (cpu % 64);
        self.words[cpu / 64].fetch_and(!bit, order) & bit != 0
    }

    /// Set or clear `cpu` per `on`; returns its previous state.
    #[inline]
    pub fn assign(&self, cpu: usize, on: bool, order: Ordering) -> bool {
        if on {
            self.set(cpu, order)
        } else {
            self.clear(cpu, order)
        }
    }

    /// `true` iff `cpu` is set.
    #[inline]
    pub fn contains(&self, cpu: usize, order: Ordering) -> bool {
        cpu < MAX_CPUS && self.words[cpu / 64].load(order) & (1u64 << (cpu % 64)) != 0
    }

    /// Per-word snapshot.
    #[inline]
    pub fn load(&self, order: Ordering) -> CpuMask {
        let mut m = CpuMask::EMPTY;
        for (d, s) in m.words.iter_mut().zip(self.words.iter()) {
            *d = s.load(order);
        }
        m
    }

    /// Per-word store of `m`.
    #[inline]
    pub fn store(&self, m: &CpuMask, order: Ordering) {
        for (d, s) in self.words.iter().zip(m.words.iter()) {
            d.store(*s, order);
        }
    }

    /// Per-word `fetch_or(m)`; returns the previous words.
    #[inline]
    pub fn fetch_or(&self, m: &CpuMask, order: Ordering) -> CpuMask {
        let mut prev = CpuMask::EMPTY;
        for ((p, d), s) in prev
            .words
            .iter_mut()
            .zip(self.words.iter())
            .zip(m.words.iter())
        {
            *p = if *s == 0 {
                d.load(load_order(order))
            } else {
                d.fetch_or(*s, order)
            };
        }
        prev
    }

    /// Per-word `fetch_and(!m)`; returns the previous words.
    #[inline]
    pub fn fetch_and_not(&self, m: &CpuMask, order: Ordering) -> CpuMask {
        let mut prev = CpuMask::EMPTY;
        for ((p, d), s) in prev
            .words
            .iter_mut()
            .zip(self.words.iter())
            .zip(m.words.iter())
        {
            *p = if *s == 0 {
                d.load(load_order(order))
            } else {
                d.fetch_and(!*s, order)
            };
        }
        prev
    }

    /// Per-word `swap(0)`: take every set bit. A bit set concurrently is
    /// either taken now or left for the next call, never lost. Words that
    /// read as zero (at `order`'s load strength) are not swapped, so an
    /// empty word costs a shared read, not an exclusive cache-line grab.
    #[inline]
    pub fn take(&self, order: Ordering) -> CpuMask {
        let mut m = CpuMask::EMPTY;
        for (d, s) in m.words.iter_mut().zip(self.words.iter()) {
            *d = if s.load(load_order(order)) == 0 {
                0
            } else {
                s.swap(0, order)
            };
        }
        m
    }

    /// `true` iff no bit is set (per-word snapshot).
    #[inline]
    pub fn is_empty(&self, order: Ordering) -> bool {
        self.words.iter().all(|w| w.load(order) == 0)
    }

    /// Number of set bits (per-word snapshot).
    #[inline]
    pub fn count(&self, order: Ordering) -> usize {
        self.words
            .iter()
            .map(|w| w.load(order).count_ones() as usize)
            .sum()
    }

    /// `true` iff every CPU of `m` is set (e.g. "every target acked").
    #[inline]
    pub fn contains_all(&self, m: &CpuMask, order: Ordering) -> bool {
        self.words
            .iter()
            .zip(m.words.iter())
            .all(|(d, s)| *s == 0 || d.load(order) & s == *s)
    }

    /// `true` iff any CPU of `m` is set.
    #[inline]
    pub fn intersects(&self, m: &CpuMask, order: Ordering) -> bool {
        self.words
            .iter()
            .zip(m.words.iter())
            .any(|(d, s)| *s != 0 && d.load(order) & s != 0)
    }
}

impl Default for AtomicCpuMask {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for AtomicCpuMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AtomicCpuMask{{{}}}",
            self.load(Ordering::Relaxed).list()
        )
    }
}

/// The load ordering valid for an RMW ordering (loads cannot be Release).
#[inline]
fn load_order(order: Ordering) -> Ordering {
    match order {
        Ordering::Release => Ordering::Relaxed,
        Ordering::AcqRel => Ordering::Acquire,
        o => o,
    }
}

/// A set of CPUs that many CPUs post into and one owner drains, with the
/// set's empty → non-empty transition reported exactly once.
///
/// On a `u64` mask the protocol "`if pending.fetch_or(me) == 0 { kick() }`
/// … owner: `pending.swap(0)`" needs one RMW per side. Across several words
/// that test is no longer atomic, so a summary word (bit `w` = word `w` may
/// be non-empty) carries it instead:
///
/// - [`post`](Self::post) sets the CPU's bit; only the poster that moves a
///   word from 0 to non-zero sets the word's summary bit, and only the one
///   that moves the summary from 0 to non-zero is told to kick.
/// - [`take`](Self::take) claims the summary first, then drains just the
///   words it names.
///
/// A word can only be non-zero with its summary bit clear while its 0 →
/// non-zero poster is between its two RMWs, or after the owner claimed the
/// summary bit and before it drains the word — both resolve without losing
/// a bit, and a word refilled after its drain re-arms the summary. All RMWs
/// are `AcqRel`, so a `take` that observes a summary bit also observes the
/// posts that set it.
pub struct PendingCpus {
    summary: AtomicU64,
    words: [AtomicU64; CPU_MASK_WORDS],
}

impl PendingCpus {
    /// The empty set.
    #[inline]
    pub const fn new() -> Self {
        Self {
            summary: AtomicU64::new(0),
            words: [const { AtomicU64::new(0) }; CPU_MASK_WORDS],
        }
    }

    /// Add `cpu`. Returns `true` iff the whole set was empty before (the
    /// caller is the one that must notify the owner). Out-of-range ids are
    /// ignored and return `false`.
    #[inline]
    pub fn post(&self, cpu: usize) -> bool {
        if cpu >= MAX_CPUS {
            return false;
        }
        let w = cpu / 64;
        let bit = 1u64 << (cpu % 64);
        if self.words[w].fetch_or(bit, Ordering::AcqRel) != 0 {
            return false;
        }
        self.summary.fetch_or(1u64 << w, Ordering::AcqRel) == 0
    }

    /// Take every posted CPU (the owner's drain).
    #[inline]
    pub fn take(&self) -> CpuMask {
        let mut m = CpuMask::EMPTY;
        let mut s = self.summary.swap(0, Ordering::AcqRel);
        while s != 0 {
            let w = s.trailing_zeros() as usize;
            s &= s - 1;
            m.words[w] = self.words[w].swap(0, Ordering::AcqRel);
        }
        m
    }

    /// `true` iff nothing is posted (racy hint, as a `load() == 0` was).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.summary.load(Ordering::Acquire) == 0
    }

    /// Snapshot without draining (diagnostics).
    pub fn peek(&self) -> CpuMask {
        let mut m = CpuMask::EMPTY;
        for (d, s) in m.words.iter_mut().zip(self.words.iter()) {
            *d = s.load(Ordering::Acquire);
        }
        m
    }
}

impl Default for PendingCpus {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PendingCpus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PendingCpus{{{}}}", self.peek().list())
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use alloc::format;
    use alloc::vec::Vec;

    /// Highest id, and ids in the first, a middle and the last word (they
    /// coincide while `MAX_CPUS` is one word).
    const TOP: usize = MAX_CPUS - 1;
    const MID: usize = MAX_CPUS / 2 + 3;

    #[test]
    fn capacity_matches_max_cpus() {
        assert_eq!(CPU_MASK_WORDS * 64, MAX_CPUS.next_multiple_of(64));
        assert_eq!(CpuMask::FULL.count(), MAX_CPUS);
        assert_eq!(CpuMask::FULL.last(), Some(TOP));
    }

    #[test]
    fn set_clear_contains_across_words() {
        let mut m = CpuMask::new();
        for cpu in [0, 5, MID, TOP] {
            m.set(cpu);
        }
        m.set(MAX_CPUS); // out of range: dropped
        assert_eq!(m.count(), 4);
        assert!(m.contains(MID) && m.contains(TOP) && !m.contains(MAX_CPUS));
        m.clear(5);
        assert!(!m.contains(5));
        assert_eq!(m.iter().collect::<Vec<_>>(), [0, MID, TOP]);
        assert_eq!(m.first(), Some(0));
        assert_eq!(m.last(), Some(TOP));
        assert_eq!(m.next_set(1), Some(MID));
        assert_eq!(m.next_set(MAX_CPUS), None);
        assert_eq!(m.next_wrap(TOP), Some(0));
        assert_eq!(m.next_wrap(0), Some(MID));
        assert_eq!(m.nth(2), Some(TOP));
        assert_eq!(m.nth(3), None);
        assert_eq!(m.iter_wrap(MID).collect::<Vec<_>>(), [MID, TOP, 0]);
        assert_eq!(m.iter_wrap(MID + 1).collect::<Vec<_>>(), [TOP, 0, MID]);
        assert_eq!(m.iter_wrap(MAX_CPUS).collect::<Vec<_>>(), [0, MID, TOP]);
    }

    #[test]
    fn first_n_and_not_stay_in_range() {
        assert_eq!(CpuMask::first_n(0), CpuMask::EMPTY);
        assert_eq!(CpuMask::first_n(MID).count(), MID);
        assert_eq!(CpuMask::first_n(MAX_CPUS + 5), CpuMask::FULL);
        assert_eq!(!CpuMask::EMPTY, CpuMask::FULL);
        let m = CpuMask::first_n(MID);
        assert_eq!((!m).count(), MAX_CPUS - MID);
        assert_eq!((!m).first(), Some(MID));
        assert_eq!(m.below(3), CpuMask::from_u64(0b111));
        assert!(CpuMask::single(MID - 1).is_subset_of(&m));
        assert!(!CpuMask::single(TOP).is_subset_of(&m));
        assert!(m.intersects(&CpuMask::single(0)));
        assert_eq!(m.and_not(&CpuMask::first_n(3)).first(), Some(3));
    }

    #[test]
    fn cpulist_round_trip() {
        let m: CpuMask = [0, 1, 2, 3, 8, MID, MID + 1, TOP].into_iter().collect();
        let s = format!("{}", m.list());
        assert_eq!(s, format!("0-3,8,{}-{},{}", MID, MID + 1, TOP));
        assert_eq!(CpuMask::parse_list(&s, MAX_CPUS), Ok(m));
        assert_eq!(format!("{}", CpuMask::EMPTY.list()), "");
        assert_eq!(format!("{}", CpuMask::FULL.list()), format!("0-{TOP}"));
        assert_eq!(CpuMask::parse_list("", 8), Ok(CpuMask::EMPTY));
        assert_eq!(
            CpuMask::parse_list(" 0-7:2/4 \n", 8)
                .unwrap()
                .iter()
                .collect::<Vec<_>>(),
            [0, 1, 4, 5]
        );
        assert_eq!(
            CpuMask::parse_list("8", 8),
            Err(CpuMaskParseError::OutOfRange)
        );
        assert_eq!(
            CpuMask::parse_list(&format!("{MAX_CPUS}"), usize::MAX),
            Err(CpuMaskParseError::OutOfRange)
        );
        assert_eq!(
            CpuMask::parse_list("3-1", 8),
            Err(CpuMaskParseError::Syntax)
        );
        assert_eq!(
            CpuMask::parse_list("1,,2", 8),
            Err(CpuMaskParseError::Syntax)
        );
        assert_eq!(CpuMask::parse_list("x", 8), Err(CpuMaskParseError::Syntax));
    }

    #[test]
    fn hex_matches_linux_bitmap_string() {
        let m: CpuMask = [0, 4, 33].into_iter().collect();
        assert_eq!(format!("{}", m.hex(8)), "11");
        assert_eq!(format!("{}", m.hex(36)), "2,00000011");
        assert_eq!(format!("{}", m.hex(64)), "00000002,00000011");
        assert_eq!(format!("{}", m.hex(0)), "");
        assert_eq!(CpuMask::parse_hex("2,00000011", 36), Ok(m));
        assert_eq!(CpuMask::parse_hex("11\n", 8), Ok(CpuMask::from_u64(0x11)));
        assert_eq!(
            CpuMask::parse_hex("100", 8),
            Err(CpuMaskParseError::OutOfRange)
        );
        assert_eq!(
            CpuMask::parse_hex("1,,2", 64),
            Err(CpuMaskParseError::Syntax)
        );
        // Full width: one 8-digit chunk per 32 CPUs, the top one first.
        let full = format!("{}", CpuMask::FULL.hex(MAX_CPUS));
        assert_eq!(full.len(), MAX_CPUS / 32 * 9 - 1);
        assert_eq!(CpuMask::parse_hex(&full, MAX_CPUS), Ok(CpuMask::FULL));
        let top = format!("{}", CpuMask::single(TOP).hex(MAX_CPUS));
        assert!(top.starts_with("80000000"));
        assert_eq!(CpuMask::parse_hex(&top, MAX_CPUS), Ok(CpuMask::single(TOP)));
    }

    #[test]
    fn le_bytes_match_linux_affinity_abi() {
        let m: CpuMask = [1, 9, MID, TOP].into_iter().collect();
        let mut buf = [0xAAu8; CPU_MASK_BYTES + 8];
        assert_eq!(m.write_le_bytes(&mut buf), CPU_MASK_BYTES);
        assert_eq!(buf[0], 0b10);
        assert_eq!(buf[1], 0b10);
        assert_eq!(buf[MID / 8], 1 << (MID % 8));
        assert_eq!(buf[CPU_MASK_BYTES - 1], 0x80);
        assert!(buf[CPU_MASK_BYTES..].iter().all(|&b| b == 0));
        assert_eq!(CpuMask::from_le_bytes(&buf), (m, false));
        let mut big = [0u8; CPU_MASK_BYTES + 1];
        big[CPU_MASK_BYTES] = 1;
        big[0] = 1;
        assert_eq!(CpuMask::from_le_bytes(&big), (CpuMask::single(0), true));
        assert_eq!(CpuMask::from_le_bytes(&[0x3]), (CpuMask::first_n(2), false));
        let mut short = [0u8; 1];
        assert_eq!(CpuMask::single(9).write_le_bytes(&mut short), 2);
    }

    #[test]
    fn atomic_mask_ops() {
        static M: AtomicCpuMask = AtomicCpuMask::from_mask(CpuMask::single(0));
        assert!(M.contains(0, Ordering::Relaxed));
        assert!(!M.set(TOP, Ordering::Relaxed));
        assert!(M.set(TOP, Ordering::Relaxed));
        assert_eq!(M.count(Ordering::Relaxed), 2);
        assert!(M.contains_all(&CpuMask::single(TOP), Ordering::Relaxed));
        assert!(!M.contains_all(&CpuMask::first_n(2), Ordering::Relaxed));
        assert!(M.clear(0, Ordering::Relaxed));
        let prev = M.fetch_or(&CpuMask::first_n(3), Ordering::AcqRel);
        assert_eq!(prev, CpuMask::single(TOP));
        assert_eq!(
            M.fetch_and_not(&CpuMask::single(1), Ordering::AcqRel)
                .count(),
            4
        );
        assert_eq!(M.take(Ordering::AcqRel).count(), 3);
        assert!(M.is_empty(Ordering::Relaxed));
    }

    #[test]
    fn pending_reports_first_post_only() {
        let p = PendingCpus::new();
        assert!(p.post(MID));
        assert!(!p.post(3));
        assert!(!p.post(TOP));
        assert!(!p.post(MAX_CPUS));
        let got = p.take();
        assert_eq!(got.iter().collect::<Vec<_>>(), [3, MID, TOP]);
        assert!(p.is_empty());
        assert!(p.post(5));
        assert_eq!(p.take(), CpuMask::single(5));
    }
}
