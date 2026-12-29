// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tables that each network namespace has for itself, as `struct net` has its
//! own FIB tables, rules and addresses: how much one namespace configures costs
//! the others no time.

use narf_lib::tcb_arena::TcbArc;

use crate::tcb_map::TcbMap;
use alloc::vec::Vec;
use core::ops::Deref;

use narf_lib::sync::IrqSafeSpinLock;

/// A `T` for each network namespace.
pub(crate) struct PerNet<T> {
    initial: IrqSafeSpinLock<T>,
    /// Those of the other namespaces, made with their first entry. The lock is
    /// not held while one of them is.
    others: IrqSafeSpinLock<TcbMap<u64, TcbArc<IrqSafeSpinLock<T>>>>,
}

/// The `T` of one namespace.
pub(crate) enum Table<'a, T> {
    Initial(&'a IrqSafeSpinLock<T>),
    Other(TcbArc<IrqSafeSpinLock<T>>),
    /// The namespace has none.
    Empty(IrqSafeSpinLock<T>),
}

impl<T> Deref for Table<'_, T> {
    type Target = IrqSafeSpinLock<T>;
    fn deref(&self) -> &IrqSafeSpinLock<T> {
        match self {
            Self::Initial(table) => table,
            Self::Other(table) => table,
            Self::Empty(table) => table,
        }
    }
}

impl<T: Default> PerNet<T> {
    /// With what the initial namespace starts with.
    #[track_caller]
    pub(crate) const fn new(initial: T) -> Self {
        Self {
            initial: IrqSafeSpinLock::new(initial),
            // Not made by the caller, or the two would be of one class.
            others: const { IrqSafeSpinLock::new(TcbMap::new()) },
        }
    }

    /// That of namespace `net_ns_id` to read or to take from: an empty one of
    /// its own when the namespace has none.
    pub(crate) fn of(&self, net_ns_id: u64) -> Table<'_, T> {
        if net_ns_id == 0 {
            return Table::Initial(&self.initial);
        }
        let table = self.others.lock().get(&net_ns_id).cloned();
        match table {
            Some(table) => Table::Other(table),
            None => Table::Empty(IrqSafeSpinLock::new_like(&self.initial, T::default())),
        }
    }

    /// That of namespace `net_ns_id` to add to.
    pub(crate) fn of_mut(&self, net_ns_id: u64) -> Table<'_, T> {
        if net_ns_id == 0 {
            return Table::Initial(&self.initial);
        }
        let mut others = self.others.lock();
        let table = others
            .entry(net_ns_id)
            .or_insert_with(|| TcbArc::new(IrqSafeSpinLock::new_like(&self.initial, T::default())));
        Table::Other(table.clone())
    }

    /// Run `f` on that of every namespace, one after another.
    pub(crate) fn for_each(&self, mut f: impl FnMut(&mut T)) {
        f(&mut self.initial.lock());
        let others: Vec<TcbArc<IrqSafeSpinLock<T>>> = narf_lib::sync::snapshot_pre_reserved(
            || self.others.lock(),
            |others| others.len(),
            |others, tables| tables.extend(others.values().cloned()),
        );
        for table in others {
            f(&mut table.lock());
        }
    }

    /// Namespace `net_ns_id` ended.
    pub(crate) fn remove(&self, net_ns_id: u64) {
        let table = self.others.lock().remove(&net_ns_id);
        // Freed without the lock.
        drop(table);
    }
}
