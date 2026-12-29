// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net` keys that have a value for each network namespace (Linux
//! `register_net_sysctl`, net/sysctl_net.c).
//!
//! A path lookup finds the key of the caller's namespace, and a descriptor
//! stays with it, whoever uses it afterwards. The key belongs to root of the
//! user namespace that owns the network namespace (`net_ctl_set_ownership`),
//! and CAP_NET_ADMIN over it is as good as being its owner
//! (`net_ctl_permissions`).

use alloc::string::String;
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;
#[cfg(feature = "container")]
use alloc::sync::Weak;
use alloc::vec::Vec;

use narf_filesystem::procfs::{register_proc, ProcFile};
use narf_filesystem::{FileOps, FsError};

use crate::handlers::{current_task_id, CAP_NET_ADMIN};
#[cfg(feature = "container")]
use crate::namespaces::NetNamespace;

/// How much of one write counts, `PAGE_SIZE - 1` (`do_proc_dointvec`).
const WRITE_MAX: usize = 4095;

/// Takes a written value, in the network namespace with this id.
pub(crate) type SetValue = fn(u64, &str) -> Result<(), FsError>;

/// One key.
#[derive(Clone, Copy)]
pub(crate) struct NetSysctl {
    /// Below `/proc/sys`.
    pub(crate) path: &'static str,
    /// What the key shows in the network namespace with this id.
    pub(crate) read: fn(u64) -> String,
    /// Set it there.
    pub(crate) write: SetValue,
    /// What a write behind the start of the file does, for a list that may
    /// take several (`proc_do_large_bitmap`). `None` lets it do nothing
    /// (`proc_first_pos_non_zero_ignore`).
    pub(crate) append: Option<SetValue>,
}

impl core::fmt::Debug for NetSysctl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("NetSysctl").field(&self.path).finish()
    }
}

impl NetSysctl {
    pub(crate) fn register(self) {
        register_proc(&alloc::format!("sys/{}", self.path), Arc::new(self));
    }

    /// Register a key that only `writers` may change.
    pub(crate) fn register_for(self, writers: Writers) {
        let file = RestrictedKey { key: self, writers };
        register_proc(&alloc::format!("sys/{}", self.path), Arc::new(file));
    }

    /// The key in the calling task's namespace.
    fn here(self) -> NamespaceKey {
        NamespaceKey {
            key: self,
            writers: Writers::Everywhere,
            #[cfg(feature = "container")]
            namespace: crate::namespaces::current_net_ns(current_task_id())
                .map(|ns| Arc::downgrade(&ns)),
        }
    }
}

/// Where a key can be changed. Elsewhere its mode is 0444, which holds for root too
/// (`sysctl_perm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Writers {
    Everywhere,
    /// Of a value that the machine has once: the other namespaces read it
    /// (`ipv4_sysctl_init_net`).
    InitialNamespace,
    Nowhere,
}

/// A key that is not to be changed everywhere.
#[derive(Clone, Copy, Debug)]
struct RestrictedKey {
    key: NetSysctl,
    writers: Writers,
}

impl RestrictedKey {
    fn here(self) -> NamespaceKey {
        NamespaceKey {
            writers: self.writers,
            ..self.key.here()
        }
    }
}

impl ProcFile for RestrictedKey {
    fn net_view(&self, target: Option<u64>) -> Option<Arc<dyn ProcFile>> {
        target
            .is_none()
            .then(|| Arc::new(self.here()) as Arc<dyn ProcFile>)
    }

    fn read(&self) -> Vec<u8> {
        self.here().read()
    }

    fn writable(&self) -> bool {
        self.here().writable()
    }

    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        self.here().write(buf)
    }
}

impl ProcFile for NetSysctl {
    fn net_view(&self, target: Option<u64>) -> Option<Arc<dyn ProcFile>> {
        target
            .is_none()
            .then(|| Arc::new(self.here()) as Arc<dyn ProcFile>)
    }

    fn read(&self) -> Vec<u8> {
        self.here().read()
    }

    fn writable(&self) -> bool {
        true
    }

    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        self.here().write(buf)
    }
}

/// A key in one namespace, which it does not keep alive.
#[derive(Debug)]
struct NamespaceKey {
    key: NetSysctl,
    writers: Writers,
    /// `None` is the initial one.
    #[cfg(feature = "container")]
    namespace: Option<Weak<NetNamespace>>,
}

impl NamespaceKey {
    /// `f` of the namespace's id, with the namespace held; ENOENT once it is
    /// gone (`grab_header`).
    fn with_namespace<R>(&self, f: impl FnOnce(u64) -> R) -> Result<R, FsError> {
        #[cfg(feature = "container")]
        if let Some(namespace) = &self.namespace {
            let namespace = namespace.upgrade().ok_or(FsError::NotFound)?;
            return Ok(f(namespace.id()));
        }
        Ok(f(0))
    }

    #[cfg(feature = "container")]
    fn owner(&self) -> Option<Arc<crate::namespaces::UserNamespace>> {
        Some(self.namespace.as_ref()?.upgrade()?.owner_user_ns())
    }
}

impl ProcFile for NamespaceKey {
    fn read(&self) -> Vec<u8> {
        self.with_namespace(self.key.read)
            .map(String::into_bytes)
            .unwrap_or_default()
    }

    fn writable(&self) -> bool {
        match self.writers {
            Writers::Everywhere => true,
            Writers::InitialNamespace => self.with_namespace(|ns| ns == 0) == Ok(true),
            Writers::Nowhere => false,
        }
    }

    fn open(&self, _ino: u64, write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        if write && !self.writable() {
            return Err(FsError::PermissionDenied);
        }
        Ok(None)
    }

    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        self.write_at(0, buf)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, FsError> {
        let store = match (offset, self.key.append) {
            (0, _) => self.key.write,
            (_, Some(append)) => append,
            (_, None) => return Ok(buf.len()),
        };
        let mut text = &buf[..buf.len().min(WRITE_MAX)];
        let mut taken = buf.len();
        if text.len() < buf.len() && self.key.append.is_some() {
            // The rest of a list comes with the next write, whole items each.
            let end = text.iter().rposition(|b| *b == b',');
            text = &text[..end.ok_or(FsError::InvalidData)?];
            taken = text.len() + 1;
        }
        let text = core::str::from_utf8(text).map_err(|_| FsError::InvalidData)?;
        self.with_namespace(|ns| store(ns, text.trim()))??;
        Ok(taken)
    }

    fn owners(&self) -> (u32, u32) {
        // A user namespace without a root leaves the key to the host's.
        #[cfg(feature = "container")]
        if let Some(owner) = self.owner() {
            return (
                owner.translate_uid_range_to_host(0, 1).unwrap_or(0),
                owner.translate_gid_range_to_host(0, 1).unwrap_or(0),
            );
        }
        (0, 0)
    }

    fn grants_owner_mode(&self) -> bool {
        let task = current_task_id();
        #[cfg(feature = "container")]
        if let Some(owner) = self.owner() {
            return crate::handlers::task_ns_capable(task, &owner, CAP_NET_ADMIN);
        }
        crate::handlers::task_capable(task, CAP_NET_ADMIN)
    }
}
