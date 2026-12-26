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

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, Ordering};

use narf_filesystem::FileOps;

use crate::map::{BpfMapOps, MapAttr, MapError, MAX_MAP_BYTES};

/// `struct bpf_event_entry`.
struct Entry {
    event: Arc<dyn FileOps>,
    /// [`crate::map::MapFile::token`] of the file that it was set through.
    setter: u64,
}

/// The storage of a perf event array.
pub struct PerfEventArray {
    attr: MapAttr,
    /// `BPF_F_PRESERVE_ELEMS`.
    preserve: bool,
    /// Each a pointer out of a `Box`, or null.
    slots: Vec<AtomicPtr<Entry>>,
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
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(attr.max_entries as usize)
            .map_err(|_| MapError::NoMemory)?;
        slots.resize_with(attr.max_entries as usize, || {
            AtomicPtr::new(core::ptr::null_mut())
        });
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
        let new = event.map_or(core::ptr::null_mut(), |event| {
            Box::into_raw(Box::new(event))
        });
        let old = slot.swap(new, Ordering::SeqCst);
        if old.is_null() {
            return Ok(false);
        }
        crate::inflight::quiesce();
        // SAFETY: it came out of a `Box`, the swap took it out of the only place
        // that names it, and nobody looks at it any more.
        drop(unsafe { Box::from_raw(old) });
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
        file: impl FnOnce() -> Result<Arc<dyn FileOps>, i64>,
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
        for slots in self.slots.chunks(1024) {
            // Another task may take out and free what this looks at.
            let _here = narf_scheduler::preempt_disable();
            let _look = crate::inflight::enter();
            for slot in slots {
                let entry = slot.load(Ordering::SeqCst);
                // SAFETY: not null, so out of a `Box`, and freed no sooner than
                // the look ends.
                if unsafe { entry.as_ref() }.is_none_or(|entry| entry.setter != setter) {
                    continue;
                }
                let null = core::ptr::null_mut();
                if slot
                    .compare_exchange(entry, null, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
                {
                    gone.push(entry);
                }
            }
        }
        if gone.is_empty() {
            return;
        }
        crate::inflight::quiesce();
        for entry in gone {
            // SAFETY: as in `replace`.
            drop(unsafe { Box::from_raw(entry) });
        }
    }

    /// Pass `f` the event at `index`; `None` if there is none. For a program
    /// that runs, in any context.
    pub(crate) fn with<R>(&self, index: u32, f: impl FnOnce(&dyn FileOps) -> R) -> Option<R> {
        let slot = self.slots.get(index as usize)?;
        let _look = crate::inflight::enter();
        // SAFETY: as in `release`, and `_look` lasts until `f` is done.
        let entry = unsafe { slot.load(Ordering::SeqCst).as_ref() }?;
        Some(f(&*entry.event))
    }
}

/// `perf_event_fd_array_map_free`.
impl Drop for PerfEventArray {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            let entry = *slot.get_mut();
            if !entry.is_null() {
                // SAFETY: out of a `Box`, and a map that goes away is one that no
                // program refers to.
                drop(unsafe { Box::from_raw(entry) });
            }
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
