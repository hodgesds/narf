// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Read-mostly shared-futex identity lookup. Snapshots contain only scalar
//! identities and weak owner-table references: retiring one cannot keep a
//! mapped file or device allocation alive. No RCU borrow crosses a fault,
//! callback, allocation, or scheduler boundary.

use super::{MappingOwner, MappingOwnerTable, MappingOwners};
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};
use narf_filesystem::FileOps;
use narf_lib::tcb_map::TcbChunks;

const COLD: u8 = 0;
const LIVE: u8 = 1;
const DISABLED: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Identity {
    Inode { device: u64, inode: u64 },
    Object(u64),
}

impl Identity {
    /// File identity is immutable for the mapping's lifetime, like its
    /// MappingProvenance. Capture before taking VMA or owner-table locks.
    pub(crate) fn of(ops: &dyn FileOps) -> Self {
        let inode = ops.ino();
        if inode == 0 {
            Self::Object(ops.mmap_backing_identity() as u64)
        } else {
            Self::Inode {
                device: ops.inode_attrs().dev,
                inode,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Key {
    pub identity: Identity,
    pub offset: u64,
}

struct Row {
    base: u64,
    len: u64,
    file_offset: u64,
    identity: Identity,
}

struct Rows(Vec<Row>);

impl Rows {
    fn snapshot(owners: &TcbChunks<MappingOwner>) -> Option<Self> {
        let mut rows = Vec::new();
        rows.try_reserve_exact(owners.iter().filter(|m| m.futex_identity.is_some()).count())
            .ok()?;
        rows.extend(owners.iter().filter_map(|m| {
            Some(Row {
                base: m.base,
                len: m.len,
                file_offset: m.file_offset,
                identity: m.futex_identity?,
            })
        }));
        Some(Self(rows))
    }

    fn lookup(&self, address: u64) -> Option<Key> {
        let index = self.0.partition_point(|row| row.base <= address);
        let row = self.0.get(index.checked_sub(1)?)?;
        let offset = address - row.base;
        if offset >= row.len {
            return None;
        }
        Some(Key {
            identity: row.identity,
            offset: row.file_offset.checked_add(offset)?,
        })
    }
}

pub(super) struct View {
    state: AtomicU8,
    rows: narf_rcu::Atomic<Rows>,
}

impl View {
    pub(super) const fn new() -> Self {
        Self {
            state: AtomicU8::new(COLD),
            rows: narf_rcu::Atomic::null(),
        }
    }

    /// Called under the owner-table writer lock, before exposing &mut rows.
    /// Old immutable snapshots remain allocated but cannot be used again.
    pub(super) fn invalidate(&self) {
        if self.state.load(Ordering::Acquire) == LIVE {
            self.state.store(COLD, Ordering::Release);
        }
    }

    /// Caller holds the owner table. All allocation precedes the RCU pin.
    pub(super) fn prepare(&self, owners: &TcbChunks<MappingOwner>) {
        if self.state.load(Ordering::Acquire) != COLD {
            return;
        }
        if narf_lib::context::in_irq() {
            self.state.store(DISABLED, Ordering::Release);
            return;
        }
        let Some(rows) = Rows::snapshot(owners) else {
            self.state.store(DISABLED, Ordering::Release);
            return;
        };
        let Ok(owned) = narf_rcu::Owned::try_new(rows) else {
            self.state.store(DISABLED, Ordering::Release);
            return;
        };
        let guard = narf_rcu::pin();
        self.rows.store(owned, &guard);
        self.state.store(LIVE, Ordering::Release);
    }

    /// Outer None asks for the authoritative locked lookup. Inner None is a
    /// validated hole. A replacement cannot ABA while this pin is held.
    fn lookup(&self, address: u64, guard: &narf_rcu::ReadGuard<'_>) -> Option<Option<Key>> {
        if self.state.load(Ordering::Acquire) != LIVE {
            return None;
        }
        let rows = self.rows.load(guard);
        let rows = rows.as_ref()?;
        let result = rows.lookup(address);
        if self.state.load(Ordering::Acquire) != LIVE
            || !self
                .rows
                .load(guard)
                .as_ref()
                .is_some_and(|current| core::ptr::eq(current, rows))
        {
            return None;
        }
        Some(result)
    }
}

struct Directory(Vec<(u64, Weak<MappingOwnerTable>)>);

pub(super) struct Owners {
    state: AtomicU8,
    directory: narf_rcu::Atomic<Directory>,
}

impl Owners {
    pub(super) const fn new() -> Self {
        Self {
            state: AtomicU8::new(COLD),
            directory: narf_rcu::Atomic::null(),
        }
    }

    /// Caller serializes insert/remove under the existing shard lock. A failed
    /// publication disables this optional view before that lock is released.
    /// IRQ mutation does the same without entering RCU.
    pub(super) fn publish(&self, buckets: &BTreeMap<u64, MappingOwners>) {
        if self.state.load(Ordering::Acquire) == DISABLED {
            return;
        }
        if narf_lib::context::in_irq() {
            self.state.store(DISABLED, Ordering::Release);
            return;
        }
        let mut entries = Vec::new();
        if entries.try_reserve_exact(buckets.len()).is_err() {
            self.state.store(DISABLED, Ordering::Release);
            return;
        }
        entries.extend(
            buckets
                .iter()
                .map(|(&id, table)| (id, Arc::downgrade(table))),
        );
        let Ok(owned) = narf_rcu::Owned::try_new(Directory(entries)) else {
            self.state.store(DISABLED, Ordering::Release);
            return;
        };
        let guard = narf_rcu::pin();
        self.directory.store(owned, &guard);
        self.state.store(LIVE, Ordering::Release);
    }

    pub(super) fn lookup(&self, id: u64, address: u64) -> Option<Option<Key>> {
        if narf_lib::context::in_irq() || self.state.load(Ordering::Acquire) != LIVE {
            return None;
        }
        // A successful upgrade can become the last owner during teardown.
        // Keep it outside the pin scope so file/device destructors run unpinned.
        let owner;
        let answer = {
            let guard = narf_rcu::pin();
            let directory = self.directory.load(&guard);
            let directory = directory.as_ref()?;
            let answer = match directory.0.binary_search_by_key(&id, |entry| entry.0) {
                Ok(index) => {
                    owner = Some(directory.0[index].1.upgrade()?);
                    owner.as_ref()?.futex_view.lookup(address, &guard)
                }
                Err(_) => {
                    owner = None;
                    Some(None)
                }
            };
            if self.state.load(Ordering::Acquire) != LIVE
                || !self
                    .directory
                    .load(&guard)
                    .as_ref()
                    .is_some_and(|current| core::ptr::eq(current, directory))
            {
                None
            } else {
                answer
            }
        };
        drop(owner);
        answer
    }
}
