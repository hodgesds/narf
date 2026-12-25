// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2016 Facebook
// Copyright (C) 2006 Bob Jenkins (bob_jenkins@burtleburtle.net)
// Copyright (C) 2009-2010 Jozsef Kadlecsik (kadlec@netfilter.org)
// Linux sources for portions of this file:
// - kernel/bpf/stackmap.c (GPL-2.0-only)
// - include/linux/jhash.h (public domain)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The checks of a new map, the key of a stack and
// when it replaces another, and what user space reads (stack_map_alloc,
// __bpf_get_stackid, stackid_install, bpf_stackmap_extract,
// stack_map_get_next_key) are adapted from those files. NARF's list of free
// elements is one for all CPUs, and a stack is walked into an element of its own.

//! `BPF_MAP_TYPE_STACK_TRACE`: call stacks by a hash of their addresses.
//!
//! [`StackMap::keep`] runs in any context, an NMI too, so it takes no lock. All
//! elements exist from the start. A stack is walked into a free one, which then
//! goes into the stack's bucket or back to the free ones. There are a few more
//! elements than the map may hold, for the walks that are going on.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_filesystem::procfs::sys_kernel::{perf_event_max_stack, PerfCallchainUser};

use crate::map::{BpfMapOps, MapAttr, MapError, MAX_MAP_BYTES};
use crate::perf::{
    Stack, BUILD_ID_BYTES, BUILD_ID_IP, EEXIST, EFAULT, ENOMEM, FAST_STACK_CMP, REUSE_STACKID,
};

/// The walks that go on at a time on a CPU: of a task, an interrupt and an NMI,
/// and one that user space reads.
const SPARE_PER_CPU: usize = 4;

/// What an element holds beside its stack.
struct Head {
    hash: AtomicU32,
    /// Addresses.
    len: AtomicU32,
    /// The next free element, as in [`Elements::free`].
    next: AtomicU32,
}

/// The elements, in one piece. Their places are named by index plus one, 0 for
/// none.
struct Elements {
    heads: Vec<Head>,
    data: Vec<AtomicU64>,
    /// Words of `data` for each.
    words: usize,
    /// The first free one, below a count of the changes.
    free: AtomicU64,
}

impl Elements {
    fn new(count: usize, words: usize) -> Result<Self, MapError> {
        let mut heads = Vec::new();
        let mut data = Vec::new();
        let total = count.checked_mul(words).ok_or(MapError::TooBig)?;
        heads
            .try_reserve_exact(count)
            .map_err(|_| MapError::NoMemory)?;
        data.try_reserve_exact(total)
            .map_err(|_| MapError::NoMemory)?;
        data.resize_with(total, || AtomicU64::new(0));
        // Each is followed by the next one, the last by none.
        for next in 2..=count as u32 + 1 {
            heads.push(Head {
                hash: AtomicU32::new(0),
                len: AtomicU32::new(0),
                next: AtomicU32::new(if next as usize <= count { next } else { 0 }),
            });
        }
        Ok(Self {
            heads,
            data,
            words,
            free: AtomicU64::new(1),
        })
    }

    fn head(&self, place: u32) -> &Head {
        &self.heads[place as usize - 1]
    }

    fn data(&self, place: u32) -> &[AtomicU64] {
        &self.data[(place as usize - 1) * self.words..][..self.words]
    }

    /// Take a free element.
    fn take(&self) -> Option<u32> {
        let mut free = self.free.load(Ordering::Acquire);
        loop {
            let place = free as u32;
            if place == 0 {
                return None;
            }
            // If it is taken by another meanwhile, this may be anything, and the
            // count tells.
            let next = self.head(place).next.load(Ordering::Relaxed);
            match self.free.compare_exchange_weak(
                free,
                changed(free, next),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(place),
                Err(now) => free = now,
            }
        }
    }

    /// Give back the element at `place`.
    fn give(&self, place: u32) {
        let mut free = self.free.load(Ordering::Relaxed);
        loop {
            self.head(place).next.store(free as u32, Ordering::Relaxed);
            match self.free.compare_exchange_weak(
                free,
                changed(free, place),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(now) => free = now,
            }
        }
    }
}

/// [`Elements::free`] after another change, with `first` as the first one.
fn changed(free: u64, first: u32) -> u64 {
    (((free >> 32) + 1) << 32) | u64::from(first)
}

/// The storage of a stack map.
pub struct StackMap {
    attr: MapAttr,
    /// `BPF_F_STACK_BUILD_ID`.
    build_id: bool,
    /// `kernel.perf_event_max_stack`, which stays what it is with `_limit`.
    max_stack: u32,
    _limit: PerfCallchainUser,
    /// The place of each bucket's element. A power of two of them.
    buckets: Vec<AtomicU32>,
    elements: Elements,
    /// How many elements are in a bucket, or on their way to one.
    used: AtomicU32,
}

impl core::fmt::Debug for StackMap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StackMap")
            .field("attr", &self.attr)
            .field("build_id", &self.build_id)
            .field("used", &self.used)
            .finish_non_exhaustive()
    }
}

/// How many elements a map of this shape has.
fn element_count(attr: MapAttr) -> usize {
    attr.max_entries as usize + SPARE_PER_CPU * narf_lib::smp::cpu_id_bound().max(1)
}

impl StackMap {
    /// The checks of `stack_map_alloc`.
    pub(crate) fn check_attr(attr: MapAttr, build_id: bool) -> Result<(), MapError> {
        let value_size = attr.value_size as usize;
        if attr.max_entries == 0 || attr.key_size != 4 || value_size < 8 || value_size % 8 != 0 {
            return Err(MapError::Invalid);
        }
        let entry = if build_id { BUILD_ID_BYTES } else { 8 };
        if value_size % entry != 0
            || value_size / entry > usize::try_from(perf_event_max_stack()).unwrap_or(0)
        {
            return Err(MapError::Invalid);
        }
        if attr.max_entries > 1 << 31 || Self::footprint(attr) > MAX_MAP_BYTES {
            return Err(MapError::TooBig);
        }
        Ok(())
    }

    /// The bytes that a map of this shape takes.
    pub(crate) fn footprint(attr: MapAttr) -> u64 {
        let elements = element_count(attr) as u64;
        let buckets = u64::from(attr.max_entries).next_power_of_two();
        elements * (core::mem::size_of::<Head>() as u64 + u64::from(attr.value_size)) + 4 * buckets
    }

    /// For a shape that [`Self::check_attr`] took.
    pub(crate) fn new(attr: MapAttr, build_id: bool) -> Result<Self, MapError> {
        // get_callchain_buffers(sysctl_perf_event_max_stack).
        let max_stack = perf_event_max_stack();
        let limit = PerfCallchainUser::new(max_stack).ok_or(MapError::Invalid)?;
        let count = (attr.max_entries as usize).next_power_of_two();
        let mut buckets = Vec::new();
        buckets
            .try_reserve_exact(count)
            .map_err(|_| MapError::NoMemory)?;
        buckets.resize_with(count, || AtomicU32::new(0));
        Ok(Self {
            attr,
            build_id,
            max_stack: u32::try_from(max_stack).unwrap_or(0),
            _limit: limit,
            buckets,
            elements: Elements::new(element_count(attr), attr.value_size as usize / 8)?,
            used: AtomicU32::new(0),
        })
    }

    /// Whether the map was made with `BPF_F_STACK_BUILD_ID`.
    pub(crate) fn has_build_ids(&self) -> bool {
        self.build_id
    }

    /// The longest stack, with the entries that a program leaves out.
    pub(crate) fn max_stack(&self) -> u32 {
        self.max_stack
    }

    /// Words of an address in an element.
    fn entry_words(&self) -> usize {
        if self.build_id {
            BUILD_ID_BYTES / 8
        } else {
            1
        }
    }

    /// The `index`th address of the element at `place`.
    fn address(&self, place: u32, index: usize) -> &AtomicU64 {
        let words = self.entry_words();
        &self.elements.data(place)[index * words + words - 1]
    }

    /// `__bpf_get_stackid`: keep `stack` and return its key. `flags` are
    /// checked.
    ///
    /// # Errors
    ///
    /// `EFAULT` for an empty stack, `EEXIST` if another one has the bucket and
    /// is to stay, and `ENOMEM` when the map is full.
    pub(crate) fn keep(&self, stack: &Stack<'_>, flags: u64) -> Result<u32, i64> {
        let place = self.elements.take().ok_or(ENOMEM)?;
        let result = self.keep_at(place, stack, flags);
        match result {
            Ok((key, true)) => Ok(key),
            Ok((key, false)) => {
                self.elements.give(place);
                Ok(key)
            }
            Err(errno) => {
                self.elements.give(place);
                Err(errno)
            }
        }
    }

    /// [`Self::keep`] with the free element at `place`; the key, and whether the
    /// element is in its bucket.
    fn keep_at(&self, place: u32, stack: &Stack<'_>, flags: u64) -> Result<(u32, bool), i64> {
        let words = self.entry_words();
        let room = self.elements.words / words;
        let data = self.elements.data(place);
        let found = stack
            .walk(room, &mut |index, address| {
                if index >= room {
                    return;
                }
                if words > 1 {
                    // stack_map_get_build_id_offset, for a mapping that it
                    // cannot look at.
                    let entry = &data[index * words..][..words];
                    entry[0].store(u64::from(BUILD_ID_IP), Ordering::Relaxed);
                    entry[1].store(0, Ordering::Relaxed);
                    entry[2].store(0, Ordering::Relaxed);
                }
                self.address(place, index).store(address, Ordering::Relaxed);
            })
            .unwrap_or(0)
            .min(room);
        if found == 0 {
            // "skipping more than usable stack trace".
            return Err(EFAULT);
        }
        let hash = jhash2(
            (0..found).flat_map(|index| {
                let address = self.address(place, index).load(Ordering::Relaxed);
                [address as u32, (address >> 32) as u32]
            }),
            found as u32 * 2,
        );
        let key = hash & (self.buckets.len() as u32 - 1);
        let bucket = &self.buckets[key as usize];
        let known = bucket.load(Ordering::Acquire);
        if known != 0 {
            let head = self.elements.head(known);
            let same = head.hash.load(Ordering::Relaxed) == hash
                && (flags & FAST_STACK_CMP != 0
                    || (head.len.load(Ordering::Relaxed) as usize == found
                        && (0..found).all(|index| {
                            self.address(known, index).load(Ordering::Relaxed)
                                == self.address(place, index).load(Ordering::Relaxed)
                        })));
            if same {
                return Ok((key, false));
            }
            if flags & REUSE_STACKID == 0 {
                return Err(EEXIST);
            }
        }
        // pcpu_freelist_pop: the new one needs an element beside the old one.
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |used| {
                (used < self.attr.max_entries).then_some(used + 1)
            })
            .map_err(|_| ENOMEM)?;
        let head = self.elements.head(place);
        head.hash.store(hash, Ordering::Relaxed);
        head.len.store(found as u32, Ordering::Relaxed);
        self.free(bucket.swap(place, Ordering::AcqRel));
        Ok((key, true))
    }

    /// An element that was in a bucket, if any, is not any more.
    fn free(&self, place: u32) {
        if place != 0 {
            self.elements.give(place);
            self.used.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// `bpf_stackmap_extract`: copy the stack `key` to `out`, and keep it or not.
    fn extract(&self, key: &[u8], out: &mut [u8], delete: bool) -> Result<(), MapError> {
        let key = index_of(key)?;
        if out.len() != self.attr.value_size as usize {
            return Err(MapError::Invalid);
        }
        let bucket = self.buckets.get(key as usize).ok_or(MapError::NotFound)?;
        // Out of its bucket, so that no program changes it meanwhile.
        let place = bucket.swap(0, Ordering::AcqRel);
        if place == 0 {
            return Err(MapError::NotFound);
        }
        let used = self.elements.head(place).len.load(Ordering::Relaxed) as usize;
        let used = used * self.entry_words();
        let words = self.elements.data(place).iter().take(used);
        let mut chunks = out.chunks_exact_mut(8);
        for (word, to) in words.zip(&mut chunks) {
            to.copy_from_slice(&word.load(Ordering::Relaxed).to_ne_bytes());
        }
        for rest in chunks {
            rest.fill(0);
        }
        if delete {
            self.free(place);
        } else {
            self.free(bucket.swap(place, Ordering::AcqRel));
        }
        Ok(())
    }
}

fn index_of(key: &[u8]) -> Result<u32, MapError> {
    <[u8; 4]>::try_from(key)
        .map(u32::from_ne_bytes)
        .map_err(|_| MapError::Invalid)
}

impl BpfMapOps for StackMap {
    fn attr(&self) -> MapAttr {
        self.attr
    }

    fn syscall_value_bytes(&self) -> usize {
        self.attr.value_size as usize
    }

    fn lookup(&self, key: &[u8], out: &mut [u8]) -> Result<(), MapError> {
        self.extract(key, out, false)
    }

    /// `stack_map_update_elem`.
    fn update(&self, _key: &[u8], _value: &[u8], _flags: u64) -> Result<(), MapError> {
        Err(MapError::Invalid)
    }

    /// `stack_map_delete_elem`.
    fn delete(&self, key: &[u8]) -> Result<(), MapError> {
        let bucket = self
            .buckets
            .get(index_of(key)? as usize)
            .ok_or(MapError::TooBig)?;
        let place = bucket.swap(0, Ordering::AcqRel);
        if place == 0 {
            return Err(MapError::NotFound);
        }
        self.free(place);
        Ok(())
    }

    fn lookup_and_delete(&self, key: &[u8], out: &mut [u8]) -> Result<(), MapError> {
        self.extract(key, out, true)
    }

    /// `stack_map_get_next_key`.
    fn next_key(&self, key: Option<&[u8]>, out: &mut [u8]) -> Result<(), MapError> {
        let held = |at: usize| {
            self.buckets
                .get(at)
                .is_some_and(|bucket| bucket.load(Ordering::Relaxed) != 0)
        };
        let from = match key {
            None => 0,
            Some(key) => match index_of(key)? as usize {
                at if held(at) => at + 1,
                _ => 0,
            },
        };
        let next = (from..self.buckets.len())
            .find(|&at| held(at))
            .ok_or(MapError::NotFound)?;
        if out.len() != 4 {
            return Err(MapError::Invalid);
        }
        out.copy_from_slice(&(next as u32).to_ne_bytes());
        Ok(())
    }

    /// No program can look into one (`check_map_func_compatibility`).
    fn lookup_local(&self, _key: &[u8], _out: &mut [u8]) -> Result<(), MapError> {
        Err(MapError::Unsupported)
    }

    fn update_local(&self, _key: &[u8], _value: &[u8], _flags: u64) -> Result<(), MapError> {
        Err(MapError::Invalid)
    }
}

/// `jhash2(key, len, 0)` of the `len` words that `key` has.
pub(crate) fn jhash2(mut key: impl Iterator<Item = u32>, len: u32) -> u32 {
    /// `JHASH_INITVAL`.
    const INITVAL: u32 = 0xdead_beef;
    let mut a = INITVAL.wrapping_add(len << 2);
    let (mut b, mut c) = (a, a);
    let mut left = len;
    let mut next = || key.next().unwrap_or(0);
    // "Handle most of the key".
    while left > 3 {
        a = a.wrapping_add(next());
        b = b.wrapping_add(next());
        c = c.wrapping_add(next());
        // __jhash_mix.
        a = a.wrapping_sub(c) ^ c.rotate_left(4);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a) ^ a.rotate_left(6);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b) ^ b.rotate_left(8);
        b = b.wrapping_add(a);
        a = a.wrapping_sub(c) ^ c.rotate_left(16);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a) ^ a.rotate_left(19);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b) ^ b.rotate_left(4);
        b = b.wrapping_add(a);
        left -= 3;
    }
    if left == 0 {
        // "Nothing left to add".
        return c;
    }
    // "Handle the last 3 u32's".
    a = a.wrapping_add(next());
    if left > 1 {
        b = b.wrapping_add(next());
    }
    if left > 2 {
        c = c.wrapping_add(next());
    }
    // __jhash_final.
    c = (c ^ b).wrapping_sub(b.rotate_left(14));
    a = (a ^ c).wrapping_sub(c.rotate_left(11));
    b = (b ^ a).wrapping_sub(a.rotate_left(25));
    c = (c ^ b).wrapping_sub(b.rotate_left(16));
    a = (a ^ c).wrapping_sub(c.rotate_left(4));
    b = (b ^ a).wrapping_sub(a.rotate_left(14));
    (c ^ b).wrapping_sub(b.rotate_left(24))
}
