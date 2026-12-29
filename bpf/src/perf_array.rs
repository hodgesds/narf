// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2011-2014 PLUMgrid, http://plumgrid.com
// Copyright (c) 2016,2017 Facebook
// Linux sources for portions of this file:
// - kernel/bpf/arraymap.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The checks, their order and errors, and what a
// closed map file takes with it (fd_array_map_alloc_check,
// bpf_fd_array_map_update_elem, __fd_array_map_delete_elem,
// perf_event_fd_array_release) are adapted from that file.

//! `BPF_MAP_TYPE_PERF_EVENT_ARRAY`: perf events that a program writes samples to
//! or reads.
//!
//! An element is a file of `perf_event_open`. User space puts it there by its
//! descriptor and cannot get it back. It goes when the file that the map was
//! accessed through is closed ([`crate::map::MapFile`]), unless the map has
//! `BPF_F_PRESERVE_ELEMS`.
//!
//! A program finds an element without a lock ([`PerfEventArray::with`]); one that
//! is taken out is dropped after the last look ([`crate::inflight`]).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::FileOps;
use narf_lib::sync::with_shared_alloc;

use crate::map::{BpfMapOps, MapAttr, MapError, MAX_MAP_BYTES};

/// `struct bpf_event_entry`.
struct Entry {
    event: TcbArc<dyn FileOps>,
    /// [`crate::map::MapFile::token`] of the file that it was set through.
    setter: u64,
}

/// The storage of a perf event array.
pub struct PerfEventArray {
    attr: MapAttr,
    /// `BPF_F_PRESERVE_ELEMS`.
    preserve: bool,
    /// Each a pointer out of a `KeyedBox`, or null. BPF-keyed
    /// storage like every map kind; see [`crate::storage`].
    slots: crate::storage::KeyedVec<AtomicPtr<Entry>>,
}

impl core::fmt::Debug for PerfEventArray {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PerfEventArray")
            .field("attr", &self.attr)
            .field("preserve", &self.preserve)
            .finish_non_exhaustive()
    }
}

impl PerfEventArray {
    /// `fd_array_map_alloc_check`.
    pub(crate) fn check_attr(attr: MapAttr) -> Result<(), MapError> {
        if attr.value_size != 4 || attr.max_entries == 0 || attr.key_size != 4 {
            return Err(MapError::Invalid);
        }
        if Self::footprint(attr) > MAX_MAP_BYTES {
            return Err(MapError::TooBig);
        }
        Ok(())
    }

    /// The bytes that a map of this shape takes without its elements.
    pub(crate) fn footprint(attr: MapAttr) -> u64 {
        u64::from(attr.max_entries) * core::mem::size_of::<AtomicPtr<Entry>>() as u64
    }

    pub(crate) fn new(attr: MapAttr, preserve: bool) -> Result<Self, MapError> {
        let slots =
            crate::storage::KeyedVec::<AtomicPtr<Entry>>::zeroed(attr.max_entries as usize)?;
        Ok(Self {
            attr,
            preserve,
            slots,
        })
    }

    /// Whether the map keeps its elements when a file of it is closed.
    pub(crate) fn preserves(&self) -> bool {
        self.preserve
    }

    /// Put `event`, or nothing, at `index` and drop what was there. Whether
    /// something was.
    fn replace(&self, index: u32, event: Option<Entry>) -> Result<bool, MapError> {
        let slot = self.slots.get(index as usize).ok_or(MapError::TooBig)?;
        let new = match event {
            Some(event) => crate::storage::KeyedBox::new(event)?.into_raw(),
            None => core::ptr::null_mut(),
        };
        let old = {
            let _storage = crate::storage::enter_storage();
            slot.swap(new, Ordering::SeqCst)
        };
        if old.is_null() {
            return Ok(false);
        }
        crate::inflight::quiesce();
        // SAFETY: it came out of a `KeyedBox`, the swap took it out of the only
        // place that names it, and nobody looks at it any more.
        drop(unsafe { crate::storage::KeyedBox::from_raw(old) });
        Ok(true)
    }

    /// `bpf_fd_array_map_update_elem`: put the event `file` at the index `key`,
    /// for the map file `setter`.
    ///
    /// # Errors
    ///
    /// A positive errno: `EINVAL` for a flag, `E2BIG` for an index past the end,
    /// and what [`crate::perf::PerfOps::admit`] says of the file. `file` is
    /// asked for last.
    pub fn set(
        &self,
        key: &[u8],
        flags: u64,
        file: impl FnOnce() -> Result<TcbArc<dyn FileOps>, i64>,
        setter: u64,
    ) -> Result<(), i64> {
        if flags != crate::map::BPF_ANY {
            return Err(crate::perf::EINVAL);
        }
        let index = index_of(key).ok_or(crate::perf::EINVAL)?;
        if index >= self.attr.max_entries {
            return Err(crate::perf::E2BIG);
        }
        let event = file()?;
        crate::perf::ops()
            .ok_or(crate::perf::EINVAL)?
            .admit(&event)?;
        self.replace(index, Some(Entry { event, setter }))
            .map(|_| ())
            .map_err(|error| i64::from(error.errno()))
    }

    /// `perf_event_fd_array_release`: the map file `setter` is closed.
    pub(crate) fn release(&self, setter: u64) {
        if self.preserve {
            return;
        }
        let mut gone = Vec::new();
        // In parts, for whoever waits for the look to end.
        let n = self.slots.len();
        for base in (0..n).step_by(1024) {
            let _storage = crate::storage::enter_storage();
            let slots = &self.slots[base..(base + 1024).min(n)];
            // Another task may take out and free what this looks at.
            let _here = narf_scheduler::preempt_disable();
            let _look = crate::inflight::enter();
            for slot in slots {
                let entry = slot.load(Ordering::SeqCst);
                // SAFETY: not null, so out of a `KeyedBox`, freed no sooner
                // than the look ends; storage scope is open.
                if unsafe { entry.as_ref() }.is_none_or(|entry| entry.setter != setter) {
                    continue;
                }
                let null = core::ptr::null_mut();
                if slot
                    .compare_exchange(entry, null, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
                {
                    // Read after the scope, so not the scope's own memory.
                    with_shared_alloc(|| gone.push(entry));
                }
            }
        }
        if gone.is_empty() {
            return;
        }
        crate::inflight::quiesce();
        for entry in gone {
            // SAFETY: as in `replace`.
            drop(unsafe { crate::storage::KeyedBox::from_raw(entry) });
        }
    }

    /// Pass `f` the event at `index`; `None` if there is none. For a program
    /// that runs, in any context.
    pub(crate) fn with<R>(&self, index: u32, f: impl FnOnce(&dyn FileOps) -> R) -> Option<R> {
        let slot = self.slots.get(index as usize)?;
        let _look = crate::inflight::enter();
        // Clone the event out under the storage scope; `f` then runs
        // on the clone, outside the scope, so perf-event state is
        // never touched from inside the BPF domain by this accessor.
        let event = {
            let _storage = crate::storage::enter_storage();
            // SAFETY: as in `release`, and `_look` lasts until the
            // clone is taken.
            let entry = unsafe { slot.load(Ordering::SeqCst).as_ref() }?;
            TcbArc::clone(&entry.event)
        };
        Some(f(&*event))
    }
}

/// `perf_event_fd_array_map_free`.
impl Drop for PerfEventArray {
    fn drop(&mut self) {
        let mut gone = Vec::new();
        {
            let _storage = crate::storage::enter_storage();
            for slot in self.slots.iter_mut() {
                let entry = *slot.get_mut();
                if !entry.is_null() {
                    // Read after the scope, so not the scope's own memory.
                    with_shared_alloc(|| gone.push(entry));
                }
            }
        }
        for entry in gone {
            // SAFETY: out of a `KeyedBox`, and a map that goes away is one
            // that no program refers to.
            drop(unsafe { crate::storage::KeyedBox::from_raw(entry) });
        }
    }
}

/// A 4-byte key.
fn index_of(key: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(key).ok().map(u32::from_ne_bytes)
}

impl BpfMapOps for PerfEventArray {
    fn attr(&self) -> MapAttr {
        self.attr
    }

    fn syscall_value_bytes(&self) -> usize {
        self.attr.value_size as usize
    }

    /// `bpf_fd_array_map_lookup_elem`: "if (!map->ops->map_fd_sys_lookup_elem)
    /// return -ENOTSUPP;".
    fn lookup(&self, _key: &[u8], _out: &mut [u8]) -> Result<(), MapError> {
        Err(MapError::NotSupported)
    }

    /// An element is a file, not bytes: [`Self::set`].
    fn update(&self, _key: &[u8], _value: &[u8], _flags: u64) -> Result<(), MapError> {
        Err(MapError::Invalid)
    }

    /// `__fd_array_map_delete_elem`.
    fn delete(&self, key: &[u8]) -> Result<(), MapError> {
        let index = index_of(key).ok_or(MapError::Invalid)?;
        if self.replace(index, None)? {
            Ok(())
        } else {
            Err(MapError::NotFound)
        }
    }

    fn lookup_and_delete(&self, _key: &[u8], _out: &mut [u8]) -> Result<(), MapError> {
        Err(MapError::NotSupported)
    }

    /// `bpf_array_get_next_key`.
    fn next_key(&self, key: Option<&[u8]>, out: &mut [u8]) -> Result<(), MapError> {
        let after = match key {
            None => None,
            Some(key) => Some(index_of(key).ok_or(MapError::Invalid)?),
        };
        let next = match after {
            Some(index) if index == self.attr.max_entries - 1 => return Err(MapError::NotFound),
            Some(index) if index < self.attr.max_entries => index + 1,
            _ => 0,
        };
        if out.len() != 4 {
            return Err(MapError::Invalid);
        }
        out.copy_from_slice(&next.to_ne_bytes());
        Ok(())
    }

    /// No program can look into one (`check_map_func_compatibility`).
    fn lookup_local(&self, _key: &[u8], _out: &mut [u8]) -> Result<(), MapError> {
        Err(MapError::Invalid)
    }

    fn update_local(&self, _key: &[u8], _value: &[u8], _flags: u64) -> Result<(), MapError> {
        Err(MapError::Invalid)
    }
}
