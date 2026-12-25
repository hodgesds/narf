// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tables that each network namespace has for itself, as `struct net` has its
//! own FIB tables, rules and addresses: how much one namespace configures costs
//! the others no time.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Deref;

use narf_lib::sync::IrqSafeSpinLock;

type Entries<T> = IrqSafeSpinLock<Vec<T>>;

/// A list of `T` for each network namespace.
pub(crate) struct PerNet<T> {
    initial: Entries<T>,
    /// Those of the other namespaces, made with their first entry. The lock is
    /// not held while a list is.
    others: IrqSafeSpinLock<BTreeMap<u64, Arc<Entries<T>>>>,
}

/// The list of one namespace.
pub(crate) enum Table<'a, T> {
    Initial(&'a Entries<T>),
    Other(Arc<Entries<T>>),
    /// The namespace has none.
    Empty(Entries<T>),
}

impl<T> Deref for Table<'_, T> {
    type Target = Entries<T>;
    fn deref(&self) -> &Entries<T> {
        match self {
            Self::Initial(table) => table,
            Self::Other(table) => table,
            Self::Empty(table) => table,
        }
    }
}

impl<T> PerNet<T> {
    pub(crate) const fn new() -> Self {
        Self {
            initial: IrqSafeSpinLock::new(Vec::new()),
            others: IrqSafeSpinLock::new(BTreeMap::new()),
        }
    }

    /// The list of namespace `net_ns_id` to read or to shorten: an empty one of
    /// its own when the namespace has none.
    pub(crate) fn of(&self, net_ns_id: u64) -> Table<'_, T> {
        if net_ns_id == 0 {
            return Table::Initial(&self.initial);
        }
        let table = self.others.lock().get(&net_ns_id).cloned();
        match table {
            Some(table) => Table::Other(table),
            None => Table::Empty(IrqSafeSpinLock::new(Vec::new())),
        }
    }

    /// The list of namespace `net_ns_id` to add to.
    pub(crate) fn of_mut(&self, net_ns_id: u64) -> Table<'_, T> {
        if net_ns_id == 0 {
            return Table::Initial(&self.initial);
        }
        let mut others = self.others.lock();
        let table = others
            .entry(net_ns_id)
            .or_insert_with(|| Arc::new(IrqSafeSpinLock::new(Vec::new())));
        Table::Other(table.clone())
    }

    /// Run `f` on the list of every namespace, one after another.
    pub(crate) fn for_each(&self, mut f: impl FnMut(&mut Vec<T>)) {
        f(&mut self.initial.lock());
        let others: Vec<Arc<Entries<T>>> = self.others.lock().values().cloned().collect();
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
