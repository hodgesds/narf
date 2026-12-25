// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/rtnetlink.c (rtnl_link_get_net_capable),
// net/core/net_namespace.c (get_net_ns_by_pid, get_net_ns_by_fd).
// Linux kernel credits: see LICENSES.md.

//! The network namespaces that an rtnetlink request names, by a process, by an
//! open namespace file of the sending task or by an id of the socket's namespace.

use super::SocketFile;
use crate::handlers::{current_task_id, find_task_by_vpid};
use alloc::sync::Arc;
use narf_net::netlink_route::link_ops::{LinkNet, LinkNets, NetNsRef};

const EPERM: i32 = 1;
const ESRCH: i32 = 3;
const EBADF: i32 = 9;
const EINVAL: i32 = 22;

impl LinkNets for SocketFile {
    fn link_net(&self, which: NetNsRef) -> Result<LinkNet, i32> {
        let sender = current_task_id();
        match which {
            NetNsRef::Pid(pid) => {
                let task = find_task_by_vpid(sender, pid as i32).ok_or(ESRCH)?;
                self.net_of_task(sender, task)
            }
            NetNsRef::Fd(fd) => {
                let file =
                    crate::fd::with_table(sender, |t| t.get(fd).map(|entry| entry.ops.clone()))
                        .flatten()
                        .ok_or(EBADF)?;
                self.net_of_file(sender, &*file).ok_or(EINVAL)
            }
            NetNsRef::Net(net_ns_id) => self.net_of_stack(sender, net_ns_id).ok_or(EINVAL),
        }
    }

    fn uid_from_user(&self, uid: u32) -> Result<Option<u32>, i32> {
        let sender = current_task_id();
        if !self.owned_by_user_ns_of(sender) {
            return Err(EPERM);
        }
        Ok(crate::handlers::uid_from_user(sender, uid))
    }

    fn sender_uid(&self) -> u32 {
        crate::handlers::current_fsuid()
    }

    fn uid_to_user(&self, uid: u32) -> u32 {
        crate::handlers::uid_to_user(current_task_id(), uid)
    }
}

fn has_exited(sender: u64, task: u64) -> bool {
    task != sender && crate::task::task_has_exited(task)
}

#[cfg(feature = "container")]
impl SocketFile {
    /// Whether the user namespace of `task` is the one that the socket's network
    /// namespace belongs to.
    fn owned_by_user_ns_of(&self, task: u64) -> bool {
        let net = self.net_namespace.lock().clone();
        let net = net.unwrap_or_else(|| crate::namespaces::initial_net_ns().clone());
        net.owner_user_ns().id() == crate::namespaces::current_user_ns(task).id()
    }

    fn net_of_task(&self, sender: u64, task: u64) -> Result<LinkNet, i32> {
        let ns = match crate::namespaces::current_net_ns(task) {
            Some(ns) => ns,
            // Exit marks the task before it gives up its namespace, so this
            // sees every task that no longer has one (`nsproxy` is NULL).
            None if has_exited(sender, task) => return Err(ESRCH),
            None => crate::namespaces::initial_net_ns().clone(),
        };
        Ok(self.resolved_net(sender, ns))
    }

    fn net_of_file(&self, sender: u64, file: &dyn narf_filesystem::FileOps) -> Option<LinkNet> {
        let held = file
            .as_any()?
            .downcast_ref::<crate::namespaces::NsFd>()?
            .held();
        match held {
            crate::namespaces::HeldNs::Net(ns) => Some(self.resolved_net(sender, ns.clone())),
            _ => None,
        }
    }

    /// The live namespace that the network stack calls `net_ns_id`.
    fn net_of_stack(&self, sender: u64, net_ns_id: u64) -> Option<LinkNet> {
        let ns = if net_ns_id == 0 {
            crate::namespaces::initial_net_ns().clone()
        } else {
            let live = crate::namespaces::ns_tree_lookup_object(net_ns_id)?;
            live.object
                .into_any_arc()
                .downcast::<crate::namespaces::NetNamespace>()
                .ok()?
        };
        Some(self.resolved_net(sender, ns))
    }

    fn resolved_net(&self, sender: u64, ns: Arc<crate::namespaces::NetNamespace>) -> LinkNet {
        let owner = ns.owner_user_ns();
        let opener = *self.opener_cred.lock();
        LinkNet {
            // The network stack calls the initial namespace 0.
            net_ns_id: if ns.id() == crate::namespaces::initial_net_ns_id() {
                0
            } else {
                ns.id()
            },
            net_admin: opener.has_net_admin_over(&owner)
                && crate::handlers::task_ns_capable(sender, &owner, crate::handlers::CAP_NET_ADMIN),
            hold: ns,
        }
    }
}

/// A build without namespaces has the initial one only.
#[cfg(not(feature = "container"))]
impl SocketFile {
    fn owned_by_user_ns_of(&self, _task: u64) -> bool {
        true
    }

    fn net_of_task(&self, sender: u64, task: u64) -> Result<LinkNet, i32> {
        if has_exited(sender, task) {
            return Err(ESRCH);
        }
        Ok(LinkNet {
            net_ns_id: 0,
            net_admin: self.netlink_net_admin(),
            hold: Arc::new(()),
        })
    }

    fn net_of_file(&self, _sender: u64, _file: &dyn narf_filesystem::FileOps) -> Option<LinkNet> {
        None
    }

    fn net_of_stack(&self, _sender: u64, _net_ns_id: u64) -> Option<LinkNet> {
        None
    }
}
