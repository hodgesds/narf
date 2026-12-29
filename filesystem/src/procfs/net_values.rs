// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/net_namespace.c (preinit_net_sysctl),
// net/core/sysctl_net_core.c (netns_core_table), net/unix/sysctl_net_unix.c.
// Linux kernel credits: see LICENSES.md.

//! `net.core.optmem_max` and `net.unix.max_dgram_qlen`: numbers that every network
//! namespace has for itself and that begin in each with Linux's, whatever the others
//! have.

use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::sync::SharedRegistryLock;
use narf_lib::tcb_arena::TcbVec;

use super::sys_net::{OPTMEM_MAX, UNIX_MAX_DGRAM_QLEN};
use crate::FsError;

/// One of the numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetValue {
    /// What a socket's option memory (`sk_omem_alloc`) stays below, by `sock_kmalloc`
    /// and `sk_filter_charge`.
    OptmemMax,
    /// How many datagrams wait at a new AF_UNIX socket before a send has to.
    UnixMaxDgramQlen,
}

#[derive(Clone, Copy, Debug)]
struct Changed {
    net_ns: u64,
    which: NetValue,
    value: u32,
}

/// The numbers of the namespaces but the initial one that somebody has written.
static CHANGED: SharedRegistryLock<TcbVec<Changed>> = SharedRegistryLock::new(TcbVec::new());

impl NetValue {
    /// `preinit_net_sysctl`, `unix_net_init`.
    pub(super) const fn at_first(self) -> u32 {
        match self {
            Self::OptmemMax => 128 * 1024,
            Self::UnixMaxDgramQlen => 10,
        }
    }

    fn of_initial(self) -> &'static AtomicU32 {
        match self {
            Self::OptmemMax => &OPTMEM_MAX,
            Self::UnixMaxDgramQlen => &UNIX_MAX_DGRAM_QLEN,
        }
    }

    /// The number in network namespace `net_ns`.
    #[must_use]
    pub fn get(self, net_ns: u64) -> u32 {
        if net_ns == 0 {
            return self.of_initial().load(Ordering::Relaxed);
        }
        let changed = CHANGED.lock();
        let own = changed
            .iter()
            .find(|entry| entry.net_ns == net_ns && entry.which == self);
        own.map_or(self.at_first(), |entry| entry.value)
    }

    /// `proc_dointvec_minmax` with `SYSCTL_ZERO`: set it from `text`.
    pub fn write(self, net_ns: u64, text: &str) -> Result<(), FsError> {
        let value = text.parse::<i32>().ok();
        let value = value.and_then(|value| u32::try_from(value).ok());
        let value = value.ok_or(FsError::InvalidData)?;
        if net_ns == 0 {
            self.of_initial().store(value, Ordering::Relaxed);
            return Ok(());
        }
        let mut changed = CHANGED.lock();
        let own = changed
            .iter_mut()
            .find(|entry| entry.net_ns == net_ns && entry.which == self);
        match own {
            Some(entry) => entry.value = value,
            None => changed.push(Changed {
                net_ns,
                which: self,
                value,
            }),
        }
        Ok(())
    }
}

/// The network namespace `net_ns` ended.
pub(crate) fn forget(net_ns: u64) {
    CHANGED.lock().retain(|entry| entry.net_ns != net_ns);
}
