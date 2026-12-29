// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! GEM — Graphics Execution Manager buffer-object lifecycle.
//!
//! GEM is the kernel-side buffer-object (BO) framework used by DRM.
//! Each GPU driver creates GEM objects for GPU-accessible allocations;
//! userspace identifies them by opaque 32-bit handles that are
//! per-open-file in Linux. Here a card's objects have one number each, which
//! names a dumb buffer only in the opens that hold its handle
//! ([`Card::holds_dumb_handle`](super::card::Card::holds_dumb_handle)).
//!
//! ## Linux reference
//!
//! - `drivers/gpu/drm/drm_gem.c` — allocation + handle table.
//! - `include/drm/drm_gem.h` — `struct drm_gem_object`.
//! - `drivers/gpu/drm/drm_gem_shmem_helper.c` — shmem backing (we
//!   use a physical address instead as we have no paging layer yet).
//!
//! ## What is implemented
//!
//! - `GemObject` — kernel descriptor for one GPU buffer.
//! - `GemTable` — per-card handle → object table.
//! - Alloc / free / lookup by handle, of as many as there is memory for.
//! - No mmap / prime / fence integration yet.

use super::objects::ObjectTable;

// ── Handle ─────────────────────────────────────────────────────────────

/// Opaque 32-bit GEM handle given to userspace.
///
/// Linux: `uint32_t handle` in `struct drm_gem_open` etc.
pub type GemHandle = u32;

// ── GemObject ─────────────────────────────────────────────────────────

/// Errors from GEM operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GemError {
    /// Handle not found in this card's table.
    NotFound,
    /// The handle is taken, or there is no memory for one more.
    TableFull,
    /// Requested size is zero.
    ZeroSize,
}

/// A single GEM buffer object.
///
/// In the Linux driver model this would embed `struct drm_gem_object`
/// and include a `struct dma_resv` for implicit-sync fences.  We
/// carry just the physical backing information for now; the dma-buf
/// integration is deferred until the page-table layer is ready.
///
/// Linux analogue: `struct drm_gem_object` + driver sub-struct.
#[derive(Clone, Debug)]
pub struct GemObject {
    /// Handle by which userspace references this object.
    pub handle: GemHandle,
    /// Physical base address of the backing allocation.
    pub phys: u64,
    /// Byte size of the allocation (always > 0).
    pub size: usize,
    /// True once the object has been exported as a dma-buf.
    pub exported: bool,
    /// Driver-private tag (e.g. GTT offset for Intel, VRAM page for AMD).
    pub driver_priv: u64,
}

// ── GemTable ──────────────────────────────────────────────────────────

/// Per-card handle-to-object table (`drm_file::object_idr`).
#[derive(Debug, Default)]
pub struct GemTable {
    objects: ObjectTable<GemObject>,
}

impl GemTable {
    /// Create an empty handle table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocate a new GEM object backed by the given physical address.
    ///
    /// Returns the handle userspace will use to refer to this buffer.
    ///
    /// Linux equivalent: `drm_gem_object_alloc` + `drm_gem_handle_create`.
    pub fn alloc(&mut self, phys: u64, size: usize) -> Result<GemHandle, GemError> {
        if size == 0 {
            return Err(GemError::ZeroSize);
        }
        self.objects
            .insert_with(|handle| GemObject {
                handle,
                phys,
                size,
                exported: false,
                driver_priv: 0,
            })
            .map_err(|()| GemError::TableFull)
    }

    /// Register an object under a caller-selected handle. VirtIO-GPU PRIME
    /// import uses this to keep the per-open render handle and the KMS GEM
    /// handle identical, as Linux's single `drm_file` handle namespace does.
    pub fn alloc_at(
        &mut self,
        handle: GemHandle,
        phys: u64,
        size: usize,
    ) -> Result<GemHandle, GemError> {
        if handle == 0 || size == 0 {
            return Err(GemError::ZeroSize);
        }
        let object = GemObject {
            handle,
            phys,
            size,
            exported: false,
            driver_priv: 0,
        };
        self.objects
            .insert(handle, object)
            .map_err(|()| GemError::TableFull)?;
        Ok(handle)
    }

    /// Free a GEM object by handle.
    ///
    /// Linux equivalent: `drm_gem_handle_delete` + `drm_gem_object_put`.
    pub fn free(&mut self, handle: GemHandle) -> Result<(), GemError> {
        self.objects
            .remove(handle)
            .map(drop)
            .ok_or(GemError::NotFound)
    }

    /// Look up an object by handle (immutable).
    pub fn lookup(&self, handle: GemHandle) -> Option<&GemObject> {
        self.objects.get(handle)
    }

    /// Look up an object by handle (mutable).
    pub fn lookup_mut(&mut self, handle: GemHandle) -> Option<&mut GemObject> {
        self.objects.get_mut(handle)
    }

    /// Number of live objects in the table.
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Returns `true` if there are no live objects.
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }
}
