// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: lib/kobject_uevent.c (uevent_net_rcv,
// uevent_net_broadcast, uevent_net_broadcast_tagged).
// Linux kernel credits: see LICENSES.md.

//! The uevents that a program sends to the listeners of its network namespace, and
//! who a uevent is from.

use super::netlink_queue::{acknowledge, requests, type_and_flags};
use super::{NetlinkUserPacket, SocketFile, Ucred};
use crate::errno;
use crate::handlers::{current_task_id, CAP_SYS_ADMIN};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use narf_filesystem::uevent::{self, UeventEnv};
use narf_filesystem::{net_owner, POLL_IN};

const NLMSG_HDRLEN: usize = 16;
const NLM_F_ACK: u16 = 4;

impl SocketFile {
    /// `uevent_net_rcv`: a `datagram` for the kernel, sent as `cred`. Each message in
    /// it is a uevent for the namespace of the socket; the answers wait here.
    /// `addressed` is whether the sender gave an address (`NETLINK_SKB_DST`).
    pub(super) fn uevent_net_rcv(&self, datagram: &[u8], cred: Ucred, addressed: bool) {
        let portid = self.ensure_netlink_portid();
        let mut rest = datagram;
        for (request, answer) in requests(datagram, portid, false) {
            // `skb->len` counts what is behind a message as well.
            let message = rest;
            rest = &rest[request.len()..];
            if let Some(answer) = answer {
                for message in answer {
                    self.queue_uevent_answer(message);
                }
                continue;
            }
            let failed = if !self.may_send_uevents(addressed) {
                Some((errno::EPERM, "missing CAP_SYS_ADMIN capability"))
            } else {
                let creds = (cred.pid, cred.uid, cred.gid);
                let (header, event) = message.split_at(NLMSG_HDRLEN);
                let sent = uevent::send(self.net_ns_id(), event, header.len(), creds);
                (!sent).then_some((errno::EINVAL, "uevent message too big"))
            };
            let (errno, why) = failed.unwrap_or((0, ""));
            if errno == 0 && type_and_flags(request).1 & NLM_F_ACK == 0 {
                continue;
            }
            let cap = self.netlink_cap_ack.load(Ordering::Acquire);
            let mut answer = acknowledge(request, errno, cap, portid);
            if errno != 0 && self.netlink_ext_ack.load(Ordering::Acquire) {
                narf_net::netlink_route::append_extended_ack(&mut answer, why);
            }
            self.queue_uevent_answer(answer);
        }
    }

    /// `netlink_ns_capable(skb, net->user_ns, CAP_SYS_ADMIN)`: whether the sender
    /// has the capability over the socket's network namespace, and its opener as
    /// well unless the sender gave an address.
    fn may_send_uevents(&self, addressed: bool) -> bool {
        self.task_net_capable(current_task_id(), CAP_SYS_ADMIN)
            && (addressed || self.opener_is_sys_admin())
    }

    #[cfg(feature = "container")]
    fn opener_is_sys_admin(&self) -> bool {
        let opener = *self.opener_cred.lock();
        crate::namespaces::net_ns_owner(self.net_ns_id())
            .is_some_and(|owner| opener.ns_capable(&owner, CAP_SYS_ADMIN))
    }

    /// A build without namespaces has the initial one only.
    #[cfg(not(feature = "container"))]
    fn opener_is_sys_admin(&self) -> bool {
        self.opener_init_sys_admin.load(Ordering::Acquire)
    }

    /// `netlink_unicast` of the kernel's answer to this socket.
    fn queue_uevent_answer(&self, message: Vec<u8>) {
        if !self.netlink_charge(message.len()) {
            self.netlink_overrun();
            return;
        }
        self.netlink_user_inbox.lock().push_back(NetlinkUserPacket {
            payload: message,
            sender_portid: 0,
            sender_cred: Ucred::default(),
            group: 0,
            group_mask: 0,
            nsid: None,
        });
        self.uevent_readiness.set(POLL_IN, 0);
        self.uevent_readiness.notify(POLL_IN);
        narf_net::readiness::notify(0);
    }

    /// Who the `event` that this task just received is from: the program that sent
    /// it, or the kernel, as root of the user namespace that the event's network
    /// namespace belongs to.
    pub(crate) fn record_uevent_sender(&self, event: &UeventEnv) {
        let (pid, uid, gid) = match (&event.sent, event.net_ns) {
            (Some(sent), _) => sent.creds,
            (None, Some(net_ns)) => {
                let (uid, gid) = net_owner::root_of(net_ns);
                (0, uid, gid)
            }
            (None, None) => (0, 0, 0),
        };
        self.netlink_user_recv_creds
            .lock()
            .insert(current_task_id(), Ucred { pid, uid, gid });
    }
}
