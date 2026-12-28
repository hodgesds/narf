// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `DRM_IOCTL_AMDGPU_BO_LIST` — `amdgpu_bo_list.c`.
//!
//! A BO list names the buffers a submission touches, created ahead of the
//! submission and passed as `drm_amdgpu_cs.in.bo_list_handle` — the pre-
//! `AMDGPU_CHUNK_ID_BO_HANDLES` interface (libdrm `amdgpu_bo_list_create`,
//! still exported). Mesa 26.2.4 sends the BO_HANDLES chunk instead; both
//! reach the same list here.
//!
//! A list holds its own reference to each buffer (`amdgpu_bo_ref`), so
//! closing a handle after listing it keeps the buffer alive for the list.
//! Entries are kept in priority order (`amdgpu_bo_list_entry_cmp`, a stable
//! sort on `min(priority, 32)`); with no eviction here the order only fixes
//! the order a submission visits its buffers.
//!
//! LINUX-GAP: userptr placement and GDS/GWS/OA resources are not part of a
//! list (neither buffer kind exists on this path).
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::{TcbMap, TcbSet};

use crate::amdgpu_gem::{GemObject, GemState};
use crate::amdgpu_uapi as uapi;
use crate::drm_ioctl_bridge::{copy_in, copy_out};
use crate::drm_uapi;

/// `AMDGPU_BO_LIST_MAX_PRIORITY`.
const MAX_PRIORITY: u32 = 32;
/// `AMDGPU_BO_LIST_MAX_ENTRIES`.
pub const MAX_ENTRIES: u32 = 128 * 1024;
/// `sizeof(struct drm_amdgpu_bo_list_entry)`: { bo_handle, bo_priority }.
const ENTRY_SIZE: u32 = 8;

/// One validated list: its buffers in priority order.
pub type BoList = Arc<Vec<narf_lib::tcb_arena::TcbArc<GemObject>>>;

/// `amdgpu_bo_create_list_entry_array`: `bo_number` entries of
/// `bo_info_size` bytes each at `ptr`. More than 128 Ki entries, or another
/// size than 8, is EINVAL; an unreadable array EFAULT.
pub fn read_entries(
    bo_number: u32,
    bo_info_size: u32,
    ptr: u64,
) -> Result<Vec<(u32, u32)>, FsError> {
    if bo_number > MAX_ENTRIES || bo_info_size != ENTRY_SIZE {
        return Err(FsError::InvalidData);
    }
    if bo_number == 0 {
        return Ok(Vec::new());
    }
    // SAFETY: `ptr` is the caller's entry array; copy_in bounds the
    // length (at most 1 MiB here) and SMAP-brackets the read.
    let raw = unsafe { copy_in(ptr as usize, bo_number as usize * 8)? };
    let word = |bytes: &[u8]| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let mut out = Vec::new();
    out.try_reserve_exact(bo_number as usize)
        .map_err(|_| FsError::OutOfMemory)?;
    out.extend(raw.chunks_exact(8).map(|e| (word(e), word(&e[4..]))));
    Ok(out)
}

/// `amdgpu_bo_list_create`: every handle is one `gem` holds (ENOENT), in
/// priority order.
pub fn create(gem: &GemState, entries: &[(u32, u32)]) -> Result<BoList, FsError> {
    let mut list: Vec<(u32, narf_lib::tcb_arena::TcbArc<GemObject>)> =
        Vec::with_capacity(entries.len());
    for &(handle, priority) in entries {
        let object = gem.lookup(handle).ok_or(FsError::NotFound)?;
        list.push((priority.min(MAX_PRIORITY), object));
    }
    list.sort_by_key(|(p, _)| *p);
    Ok(Arc::new(list.into_iter().map(|(_, o)| o).collect()))
}

/// Per-open BO lists (`fpriv->bo_list_handles`, an xarray that hands out
/// indices from 1).
#[derive(Debug)]
pub struct BoListTable {
    lists: IrqSafeSpinLock<Lists>,
}

#[derive(Debug)]
struct Lists {
    held: TcbMap<u32, BoList>,
    /// No handle was given out from here on.
    next: u32,
    /// Those before that are free again.
    free: TcbSet<u32>,
}

impl Default for BoListTable {
    fn default() -> Self {
        Self::new()
    }
}

impl BoListTable {
    pub const fn new() -> Self {
        BoListTable {
            lists: IrqSafeSpinLock::new(Lists {
                held: TcbMap::new(),
                next: 1,
                free: TcbSet::new(),
            }),
        }
    }

    /// `amdgpu_bo_list_get` (ENOENT for an unknown handle).
    pub fn get(&self, handle: u32) -> Result<BoList, FsError> {
        let lists = self.lists.lock();
        lists.held.get(&handle).cloned().ok_or(FsError::NotFound)
    }

    /// `xa_alloc`: the lowest free handle.
    fn insert(&self, list: BoList) -> Result<u32, FsError> {
        let mut lists = self.lists.lock();
        let handle = match lists.free.pop_first() {
            Some(handle) => handle,
            None => {
                let handle = lists.next;
                lists.next = handle.checked_add(1).ok_or(FsError::Busy)?;
                handle
            }
        };
        lists.held.insert(handle, list);
        Ok(handle)
    }

    /// `xa_cmpxchg` over the list that is there: ENOENT when `handle` names
    /// none.
    fn replace(&self, handle: u32, list: BoList) -> Result<(), FsError> {
        let old = {
            let mut lists = self.lists.lock();
            let slot = lists.held.get_mut(&handle).ok_or(FsError::NotFound)?;
            core::mem::replace(slot, list)
        };
        drop(old);
        Ok(())
    }

    /// `xa_erase`: removing an unknown handle is not an error.
    fn remove(&self, handle: u32) {
        let old = {
            let mut lists = self.lists.lock();
            let old = lists.held.remove(&handle);
            if old.is_some() {
                lists.free.insert(handle);
            }
            old
        };
        drop(old);
    }

    /// Live lists.
    pub fn len(&self) -> usize {
        self.lists.lock().held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `amdgpu_bo_list_ioctl` for one open; `Unsupported` for any other ioctl.
///
/// `union drm_amdgpu_bo_list`: in { operation, list_handle, bo_number,
/// bo_info_size, bo_info_ptr } (24 bytes); out { list_handle }, with the
/// whole union cleared first.
pub fn dispatch(cmd: u32, arg: usize, table: &BoListTable, gem: &GemState) -> Result<u64, FsError> {
    if drm_uapi::ioc_nr(cmd) != drm_uapi::DRM_COMMAND_BASE + uapi::DRM_AMDGPU_BO_LIST {
        return Err(FsError::Unsupported);
    }
    // SAFETY: `arg` is the ioctl struct pointer; 24 bytes.
    let b = unsafe { copy_in(arg, 24)? };
    let word = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let (operation, mut handle) = (word(0), word(4));
    let ptr = u64::from_le_bytes(b[16..24].try_into().unwrap());
    let list = || create(gem, &read_entries(word(8), word(12), ptr)?);
    match operation {
        uapi::AMDGPU_BO_LIST_OP_CREATE => handle = table.insert(list()?)?,
        uapi::AMDGPU_BO_LIST_OP_DESTROY => {
            table.remove(handle);
            handle = 0;
        }
        uapi::AMDGPU_BO_LIST_OP_UPDATE => table.replace(handle, list()?)?,
        _ => return Err(FsError::InvalidData),
    }
    let mut out = [0u8; 24];
    out[0..4].copy_from_slice(&handle.to_le_bytes());
    // SAFETY: as above.
    unsafe { copy_out(arg, &out)? };
    Ok(0)
}
