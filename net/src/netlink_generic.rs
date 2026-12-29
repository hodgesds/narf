// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux generic-netlink control-family responder.
//!
//! `libnl` and tools such as `iw` discover generic-netlink families by
//! sending `CTRL_CMD_GETFAMILY` to `GENL_ID_CTRL`. NARF currently publishes
//! only the mandatory `nlctrl` family; unknown names receive `ENOENT`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::netlink_dump::{Answer, Callback, Dump, NoSocket, Reader, Skb, Walk, EMSGSIZE};

#[path = "netlink_generic_deferred.rs"]
mod deferred;
pub use deferred::{
    register_deferred_context_handler, DeferredAckFuture, DeferredAuthority,
    DeferredContextHandler, DeferredReplyFuture, DeferredReplySink, DeferredRequest,
};

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
#[cfg(any(test, feature = "kernel-test"))]
const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_CAPPED: u16 = 0x100;
const NLM_F_ACK_TLVS: u16 = 0x200;
const NLM_F_DUMP: u16 = 0x300;

pub const GENL_ID_CTRL: u16 = 0x10;
pub const CTRL_CMD_NEWFAMILY: u8 = 1;
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_VERSION: u8 = 2;

const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;
const CTRL_ATTR_HDRSIZE: u16 = 4;
const CTRL_ATTR_MAXATTR: u16 = 5;
const CTRL_ATTR_OPS: u16 = 6;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_OP_ID: u16 = 1;
const CTRL_ATTR_OP_FLAGS: u16 = 2;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;
const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(3 << 14);
/// `GENL_ADMIN_PERM`: the op needs `netlink_capable(skb, CAP_NET_ADMIN)` —
/// CAP_NET_ADMIN in the initial user namespace.
pub const GENL_ADMIN_PERM: u32 = 0x01;
const GENL_CMD_CAP_DO: u32 = 1 << 1;
const GENL_CMD_CAP_DUMP: u32 = 1 << 2;
/// `GENL_UNS_ADMIN_PERM`: the op needs
/// `netlink_ns_capable(skb, net->user_ns, CAP_NET_ADMIN)` — CAP_NET_ADMIN
/// over the user namespace owning the socket's network namespace.
pub const GENL_UNS_ADMIN_PERM: u32 = 0x10;
const CTRL_MCAST_GRP_NOTIFY: u32 = 16;
const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;
const NLMSGERR_ATTR_MSG: u16 = 1;
/// `NLMSGERR_ATTR_COOKIE`.
const NLMSGERR_ATTR_COOKIE: u16 = 4;

/// One command advertised by a registered generic-netlink family. `flags`
/// carries the Linux op flags verbatim — `GENL_CMD_CAP_DO` / `_DUMP` and the
/// permission bits [`GENL_ADMIN_PERM`] / [`GENL_UNS_ADMIN_PERM`] — and is what
/// `CTRL_ATTR_OP_FLAGS` reports, as `ctrl_fill_info` does.
#[derive(Copy, Clone, Debug)]
pub struct GenlOperation {
    pub command: u8,
    pub flags: u32,
}

/// One multicast group advertised by a registered generic-netlink family.
#[derive(Copy, Clone, Debug)]
pub struct GenlMulticastGroup {
    pub name: &'static str,
    pub id: u32,
}

/// One family response before generic-netlink framing.
#[derive(Clone, Debug)]
pub struct GenlReply {
    pub command: u8,
    pub attrs: Vec<u8>,
}

/// Family callback. The generic-netlink layer adds the version header and
/// netlink framing to each returned response.
pub type GenlHandler = fn(command: u8, attrs: &[u8], dump: bool) -> Result<Vec<GenlReply>, i32>;

/// Who sent a request. Authority comes from the socket layer — the sender's
/// and the socket opener's capabilities, or the socket's kernel-held
/// delegated handle — never from an attribute or a userspace UID.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestContext<'a> {
    pub net_ns_id: u64,
    /// NARF's delegated, interface-bound admin handle (a stack daemon's
    /// grant). Authorises mutations of exactly its one interface.
    pub admin: Option<&'a crate::AdminHandle>,
    /// `netlink_capable(skb, CAP_NET_ADMIN)`: the socket's opener (its
    /// `f_cred`) and the sending task both hold CAP_NET_ADMIN in the initial
    /// user namespace.
    pub init_net_admin: bool,
    /// `netlink_ns_capable(skb, net->user_ns, CAP_NET_ADMIN)`: opener and
    /// sender both hold CAP_NET_ADMIN over the user namespace that owns the
    /// socket's network namespace.
    pub net_admin: bool,
    /// `netlink_capable(skb, CAP_SYS_ADMIN)`, for a family whose requests
    /// need that instead.
    pub init_sys_admin: bool,
    /// Set by the generic-netlink layer before a family handler runs: the
    /// sender passed the Linux permission check of the dispatched op's flags
    /// (always true for an op without `GENL_*ADMIN_PERM`). A handler that
    /// finds it false was reached on the strength of `admin` alone and must
    /// check that the handle covers the object it changes.
    pub capable: bool,
    /// `info->snd_portid`: the sending socket's netlink port id (0 = none).
    /// A family keys per-socket state on it — nl80211's
    /// `conn_owner_nlportid` — and unicasts to it ([`unicast_event`]).
    pub portid: u32,
    /// Where a doit leaves the cookie `nl_set_extack_cookie_u64` puts in
    /// the extended ACK (`NLMSGERR_ATTR_COOKIE`). Set by the
    /// generic-netlink layer for the duration of the call.
    pub ack_cookie: Option<&'a core::cell::Cell<Option<u64>>>,
}

impl RequestContext<'_> {
    /// `genl_family_rcv_msg`'s permission check for an op with `flags`.
    pub fn capable_for(&self, flags: u32) -> bool {
        (flags & GENL_ADMIN_PERM == 0 || self.init_net_admin)
            && (flags & GENL_UNS_ADMIN_PERM == 0 || self.net_admin)
    }
}

pub type ContextHandler = fn(u8, &[u8], bool, RequestContext<'_>) -> Result<Vec<GenlReply>, i32>;
type EventSink = fn(net_ns_id: u64, group: u32, message: &[u8]);
/// Delivers a kernel message to one socket (`netlink_unicast`); `false` when
/// no generic-netlink socket of that namespace holds the port id.
type UnicastSink = fn(net_ns_id: u64, portid: u32, message: &[u8]) -> bool;
/// A `NETLINK_URELEASE` notifier: a bound generic-netlink socket closed.
pub type ReleaseNotifier = fn(net_ns_id: u64, portid: u32);
/// What a family's dumpit keeps between the passes of one dump (`cb->args`),
/// and the generation that it lists (`cb->seq`).
#[derive(Clone, Copy, Debug, Default)]
pub struct NetlinkCallback {
    pub args: [u64; 6],
    pub seq: u32,
}

/// One pass of a dump: the skb `netlink_dump` hands the dumpit, for messages of
/// one family.
#[derive(Debug)]
pub struct DumpSkb<'a> {
    skb: &'a mut Skb,
    callback: &'a mut Callback,
    family: u16,
    version: u8,
    seq: u32,
    /// A message did not fit.
    full: bool,
}

impl DumpSkb<'_> {
    /// `genlmsg_put` .. `genlmsg_end`, with `genl_dump_check_consistent`
    /// when `check`: `false` (the dumpit's -EMSGSIZE, `genlmsg_cancel`)
    /// when the message does not fit what is left of this skb.
    pub fn put(&mut self, cb: &NetlinkCallback, reply: &GenlReply, check: bool) -> bool {
        let mut body = vec![reply.command, self.version, 0, 0];
        body.extend_from_slice(&reply.attrs);
        let message = frame(self.family, NLM_F_MULTI, self.seq, &body);
        let put = if check {
            self.callback.seq = cb.seq;
            self.skb.put_checked(self.callback, &message, 0)
        } else {
            self.skb.put(&message, 0)
        };
        self.full |= put.is_err();
        put.is_ok()
    }

    /// The attribute bytes one more message may still carry in this skb
    /// (`skb_tailroom` less the netlink and generic-netlink headers), for
    /// a dumpit that sizes a message to fit (`nla_nest_start` failing).
    pub fn tailroom(&self) -> usize {
        self.skb.tailroom().saturating_sub(NLMSG_HDRLEN + 4)
    }

    /// `skb->len`: what a dumpit returns; 0 ends the dump.
    pub fn len(&self) -> usize {
        self.skb.len()
    }

    pub fn is_empty(&self) -> bool {
        self.skb.is_empty()
    }
}

/// A family's dumpit for one command (`genl_ops.dumpit`), run once per
/// dump skb until a pass adds nothing (`netlink_dump`). An error ends the
/// dump, in its `NLMSG_DONE`.
pub type DumpHandler =
    fn(u8, &[u8], &mut DumpSkb<'_>, &mut NetlinkCallback, RequestContext<'_>) -> Result<(), i32>;
/// `genl_ops.start`, before the first pass: an error is the answer to the
/// request, and there is no dump.
pub type DumpStart = fn(u8, &[u8], &mut NetlinkCallback, RequestContext<'_>) -> Result<(), i32>;

#[derive(Clone, Copy)]
struct Dumpit {
    family: u16,
    command: u8,
    start: Option<DumpStart>,
    pass: DumpHandler,
}

static DUMP_HANDLERS: IrqSafeSpinLock<TcbVec<Dumpit>> = IrqSafeSpinLock::new(TcbVec::new());

/// Run `command`'s dumps of family `id` through `handler`, one pass per
/// dump skb. `false` when the family is not registered or the command already
/// has one. A command that `GENL_CMD_CAP_DUMP` is advertised for needs one.
pub fn register_dump_handler(id: u16, command: u8, handler: DumpHandler) -> bool {
    register_dump(id, command, None, handler)
}

/// [`register_dump_handler`] for a command with a `start`.
pub fn register_dump(id: u16, command: u8, start: Option<DumpStart>, handler: DumpHandler) -> bool {
    if !FAMILIES.lock().iter().any(|family| family.id == id) {
        return false;
    }
    let mut handlers = DUMP_HANDLERS.lock();
    if handlers
        .iter()
        .any(|known| known.family == id && known.command == command)
    {
        return false;
    }
    handlers.push(Dumpit {
        family: id,
        command,
        start,
        pass: handler,
    });
    true
}

/// Set the dump skb size of [`build_replies`] and its like, and what they run
/// between two passes of a dump (tests that change the dumped state while a dump is
/// in progress, as another CPU may); `None` restores the defaults.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __dump_test_knobs(skb_size: Option<usize>, between: Option<fn()>) {
    *crate::netlink_dump::TEST_KNOBS.lock() = (skb_size, between);
}

/// A dump of a family (`genl_dumpit`): its request, of whom, and how far it is.
struct FamilyDump {
    family: GenlFamily,
    dumpit: Dumpit,
    attrs: Vec<u8>,
    seq: u32,
    cb: NetlinkCallback,
    sender: DumpSender,
}

/// The [`RequestContext`] that a dump keeps.
struct DumpSender {
    net_ns_id: u64,
    admin: Option<crate::AdminHandle>,
    init_net_admin: bool,
    init_sys_admin: bool,
    net_admin: bool,
    capable: bool,
    portid: u32,
}

impl DumpSender {
    fn context(&self) -> RequestContext<'_> {
        RequestContext {
            net_ns_id: self.net_ns_id,
            admin: self.admin.as_ref(),
            init_net_admin: self.init_net_admin,
            init_sys_admin: self.init_sys_admin,
            net_admin: self.net_admin,
            capable: self.capable,
            portid: self.portid,
            ack_cookie: None,
        }
    }
}

impl FamilyDump {
    fn refused(&self, errno: i32) -> i32 {
        let portid = self.sender.portid;
        note_refusal(&self.family, self.dumpit.command, true, portid, errno);
        errno
    }
}

impl Walk for FamilyDump {
    fn min_dump_alloc(&self) -> usize {
        // The family's largest message: a WireGuard device with its
        // peers, an nl80211 scan, are as large as a datagram gets.
        match self.family.name {
            "wireguard" | "nl80211" => crate::netlink_dump::LARGE,
            "ethtool" | "netdev" => 8192,
            _ => 4096,
        }
    }

    fn start(&mut self, _reader: &dyn Reader) -> Result<(), i32> {
        let Some(start) = self.dumpit.start else {
            return Ok(());
        };
        start(
            self.dumpit.command,
            &self.attrs,
            &mut self.cb,
            self.sender.context(),
        )
        .map_err(|errno| self.refused(errno))
    }

    fn pass(&mut self, skb: &mut Skb, cb: &mut Callback, _reader: &dyn Reader) -> Result<(), i32> {
        let context = self.sender.context();
        let mut skb = DumpSkb {
            skb,
            callback: cb,
            family: self.family.id,
            version: self.family.version,
            seq: self.seq,
            full: false,
        };
        let command = self.dumpit.command;
        let result = (self.dumpit.pass)(command, &self.attrs, &mut skb, &mut self.cb, context);
        skb.callback.seq = self.cb.seq;
        // It has more to list while it adds something.
        let more = skb.full || !skb.is_empty();
        match result {
            Ok(()) if more => Err(EMSGSIZE),
            Ok(()) => Ok(()),
            Err(EMSGSIZE) => Err(EMSGSIZE),
            Err(errno) => Err(self.refused(errno)),
        }
    }
}

/// `ctrl_dumpfamily`: a message for each family from number `next` on.
struct Families {
    seq: u32,
    next: usize,
}

impl Walk for Families {
    fn min_dump_alloc(&self) -> usize {
        // A family with its operations and groups.
        8192
    }

    fn pass(&mut self, skb: &mut Skb, _cb: &mut Callback, _reader: &dyn Reader) -> Result<(), i32> {
        loop {
            let family = match self.next.checked_sub(1) {
                None => Some(CONTROL_FAMILY),
                // Families stay, and new ones come behind them.
                Some(at) => FAMILIES.lock().get(at).copied(),
            };
            let Some(family) = family else {
                return Ok(());
            };
            skb.put(&family_description(&family, self.seq, true), 0)?;
            self.next += 1;
        }
    }
}

static CONTEXT_HANDLERS: IrqSafeSpinLock<TcbVec<(u16, ContextHandler)>> =
    IrqSafeSpinLock::new(TcbVec::new());
static EVENT_SINK: IrqSafeSpinLock<Option<EventSink>> = IrqSafeSpinLock::new(None);
static UNICAST_SINK: IrqSafeSpinLock<Option<UnicastSink>> = IrqSafeSpinLock::new(None);
static RELEASE_NOTIFIERS: IrqSafeSpinLock<TcbVec<ReleaseNotifier>> =
    IrqSafeSpinLock::new(TcbVec::new());
const ECONNREFUSED: i32 = 111;

/// Install the unicast delivery sink, returning the previous one.
pub fn install_unicast_sink(sink: UnicastSink) -> Option<UnicastSink> {
    UNICAST_SINK.lock().replace(sink)
}

/// `genlmsg_unicast(net, msg, portid)`: send a family message to one
/// socket. `-ECONNREFUSED` when no socket of the namespace has the port id
/// (`netlink_unicast` → `netlink_getsockbyportid`).
pub fn unicast_event(id: u16, net_ns_id: u64, portid: u32, reply: GenlReply) -> Result<(), i32> {
    let family = FAMILIES.lock().iter().find(|f| f.id == id).copied();
    let Some(family) = family else {
        return Err(ENOENT);
    };
    let sink = *UNICAST_SINK.lock();
    let Some(sink) = sink else {
        return Err(ECONNREFUSED);
    };
    let mut body = vec![reply.command, family.version, 0, 0];
    body.extend_from_slice(&reply.attrs);
    if sink(net_ns_id, portid, &frame(id, 0, 0, &body)) {
        Ok(())
    } else {
        Err(ECONNREFUSED)
    }
}

/// Register a `NETLINK_URELEASE` notifier (`netlink_register_notifier`).
/// Idempotent per function.
pub fn register_release_notifier(notifier: ReleaseNotifier) {
    let mut notifiers = RELEASE_NOTIFIERS.lock();
    if !notifiers
        .iter()
        .any(|known| *known as usize == notifier as usize)
    {
        notifiers.push(notifier);
    }
}

/// `netlink_release` of a bound `NETLINK_GENERIC` socket: run every
/// notifier (outside the registry lock).
pub fn notify_release(net_ns_id: u64, portid: u32) {
    if portid == 0 {
        return;
    }
    let notifiers: Vec<ReleaseNotifier> = RELEASE_NOTIFIERS.lock().iter().cloned().collect();
    for notifier in notifiers {
        notifier(net_ns_id, portid);
    }
}

/// Add an authority-aware callback to an already registered family.
pub fn register_context_handler(id: u16, handler: ContextHandler) -> bool {
    if !FAMILIES.lock().iter().any(|family| family.id == id) {
        return false;
    }
    let mut handlers = CONTEXT_HANDLERS.lock();
    if handlers.iter().any(|(known, _)| *known == id) {
        return false;
    }
    handlers.push((id, handler));
    true
}

/// Install the multicast delivery sink, returning the previously installed
/// one (if any). Returning the prior sink lets a caller restore it afterward,
/// which an in-kernel test that temporarily captures events relies on so the
/// production socket sink keeps delivering once the test finishes.
pub fn install_event_sink(sink: EventSink) -> Option<EventSink> {
    EVENT_SINK.lock().replace(sink)
}

/// Deliver a kernel notification to a registered multicast group.
/// The sink filters subscribers by protocol, membership and namespace.
pub fn publish_event(id: u16, group: u32, net_ns_id: u64, reply: GenlReply) {
    let family = FAMILIES.lock().iter().find(|f| f.id == id).copied();
    let Some(family) = family else { return };
    if !family.groups.iter().any(|g| g.id == group) {
        return;
    }
    note_first_event(&family, reply.command, group);
    let sink = *EVENT_SINK.lock();
    if let Some(sink) = sink {
        let mut body = vec![reply.command, family.version, 0, 0];
        body.extend_from_slice(&reply.attrs);
        sink(net_ns_id, group, &frame(id, 0, 0, &body));
    }
}

/// Static description of a generic-netlink family supplied by a subsystem.
#[derive(Copy, Clone, Debug)]
pub struct GenlFamily {
    pub id: u16,
    pub name: &'static str,
    pub version: u8,
    pub max_attr: u32,
    pub operations: &'static [GenlOperation],
    pub groups: &'static [GenlMulticastGroup],
    pub handler: GenlHandler,
}

static FAMILIES: IrqSafeSpinLock<TcbVec<GenlFamily>> = IrqSafeSpinLock::new(TcbVec::new());

/// Register a non-control generic-netlink family. Duplicate names or IDs are
/// rejected, making repeated init calls harmless and family routing unambiguous.
pub fn register_family(family: GenlFamily) -> bool {
    if family.id <= GENL_ID_CTRL || family.name.is_empty() {
        return false;
    }
    let mut families = FAMILIES.lock();
    if families
        .iter()
        .any(|known| known.id == family.id || known.name == family.name)
    {
        return false;
    }
    families.push(family);
    true
}

/// How many multicast groups generic netlink has: Linux numbers those of its
/// families in a bitmap of `mc_groups_longs` words of 64, whose size is that of
/// the protocol (`netlink_change_ngroups`).
pub fn multicast_groups() -> u32 {
    let last_of = |family: &GenlFamily| family.groups.iter().map(|group| group.id).max();
    let families = FAMILIES.lock().iter().filter_map(last_of).max();
    let last = families.max(last_of(&CONTROL_FAMILY)).unwrap_or(0);
    (last + 1).next_multiple_of(64)
}

fn align(len: usize) -> usize {
    (len + 3) & !3
}

fn push_attr(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    body.extend_from_slice(&len.to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize(align(body.len()), 0);
}

fn frame(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let mut out = Vec::with_capacity(align(len));
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(align(len), 0);
    out
}

fn error(errno: i32, seq: u32, request: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(-errno).to_ne_bytes());
    body.extend_from_slice(request);
    if request.len() < NLMSG_HDRLEN {
        body.resize(4 + NLMSG_HDRLEN, 0);
    }
    frame(NLMSG_ERROR, 0, seq, &body)
}

fn family_description(family: &GenlFamily, seq: u32, multipart: bool) -> Vec<u8> {
    let mut body = vec![CTRL_CMD_NEWFAMILY, CTRL_VERSION, 0, 0];
    push_attr(&mut body, CTRL_ATTR_FAMILY_ID, &family.id.to_ne_bytes());
    let mut name = family.name.as_bytes().to_vec();
    name.push(0);
    push_attr(&mut body, CTRL_ATTR_FAMILY_NAME, &name);
    push_attr(
        &mut body,
        CTRL_ATTR_VERSION,
        &(family.version as u32).to_ne_bytes(),
    );
    push_attr(&mut body, CTRL_ATTR_HDRSIZE, &0u32.to_ne_bytes());
    push_attr(&mut body, CTRL_ATTR_MAXATTR, &family.max_attr.to_ne_bytes());

    let mut operations = Vec::new();
    for (index, descriptor) in family.operations.iter().enumerate() {
        let mut operation = Vec::new();
        push_attr(
            &mut operation,
            CTRL_ATTR_OP_ID,
            &(descriptor.command as u32).to_ne_bytes(),
        );
        push_attr(
            &mut operation,
            CTRL_ATTR_OP_FLAGS,
            &descriptor.flags.to_ne_bytes(),
        );
        push_attr(
            &mut operations,
            (index as u16 + 1) | NLA_F_NESTED,
            &operation,
        );
    }
    push_attr(&mut body, CTRL_ATTR_OPS | NLA_F_NESTED, &operations);

    let mut groups = Vec::new();
    for (index, descriptor) in family.groups.iter().enumerate() {
        let mut group = Vec::new();
        let mut name = descriptor.name.as_bytes().to_vec();
        name.push(0);
        push_attr(&mut group, CTRL_ATTR_MCAST_GRP_NAME, &name);
        push_attr(
            &mut group,
            CTRL_ATTR_MCAST_GRP_ID,
            &descriptor.id.to_ne_bytes(),
        );
        push_attr(&mut groups, (index as u16 + 1) | NLA_F_NESTED, &group);
    }
    push_attr(&mut body, CTRL_ATTR_MCAST_GROUPS | NLA_F_NESTED, &groups);
    frame(
        GENL_ID_CTRL,
        if multipart { NLM_F_MULTI } else { 0 },
        seq,
        &body,
    )
}

fn unsupported_control(_: u8, _: &[u8], _: bool) -> Result<Vec<GenlReply>, i32> {
    Err(EOPNOTSUPP)
}

const CONTROL_OPERATIONS: &[GenlOperation] = &[GenlOperation {
    command: CTRL_CMD_GETFAMILY,
    flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
}];
const CONTROL_GROUPS: &[GenlMulticastGroup] = &[GenlMulticastGroup {
    name: "notify",
    id: CTRL_MCAST_GRP_NOTIFY,
}];
const CONTROL_FAMILY: GenlFamily = GenlFamily {
    id: GENL_ID_CTRL,
    name: "nlctrl",
    version: CTRL_VERSION,
    max_attr: CTRL_ATTR_MAXATTR as u32,
    operations: CONTROL_OPERATIONS,
    groups: CONTROL_GROUPS,
    handler: unsupported_control,
};

/// The distinct `(family, command, dump, errno)` refusals already reported
/// by [`note_refusal`] this boot.
static REFUSALS_SEEN: IrqSafeSpinLock<TcbVec<(u16, u8, bool, i32)>> =
    IrqSafeSpinLock::new(TcbVec::new());
/// Upper bound on the lines [`note_refusal`] prints in one boot.
const REFUSALS_REPORTED: usize = 128;

/// Name each distinct request a family refused, once. NetworkManager
/// reports a refused nl80211 probe at debug level or not at all, so
/// without this line neither the journal nor the kernel log can say which
/// command stopped a bring-up: a command missing from
/// the op table (-EOPNOTSUPP), a failed permission check (-EPERM) or the
/// family's own errno. One line per `(family, command, do/dump, errno)`,
/// bounded for the boot, and printed outside the bookkeeping lock.
fn note_refusal(family: &GenlFamily, command: u8, dump: bool, portid: u32, errno: i32) {
    let key = (family.id, command, dump, errno);
    let first = {
        let mut seen = REFUSALS_SEEN.lock();
        if seen.len() >= REFUSALS_REPORTED || seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    };
    if first {
        narf_console::klog!(
            "  genl: {} cmd={} {} from portid {:#x} refused with errno {} (reported once)",
            family.name,
            command,
            if dump { "dump" } else { "do" },
            portid,
            errno
        );
    }
}

/// The distinct `(family, event command)` notifications already reported by
/// [`note_first_event`] this boot.
static EVENTS_SEEN: IrqSafeSpinLock<TcbVec<(u16, u8)>> = IrqSafeSpinLock::new(TcbVec::new());
/// Upper bound on the lines [`note_first_event`] prints in one boot.
const EVENTS_REPORTED: usize = 64;

/// Name the first notification of each kind a family multicasts. For nl80211
/// this is a record of how far a bring-up got — NEW_SCAN_RESULTS (34) or
/// SCAN_ABORTED (35), CONNECT (46), PORT_AUTHORIZED (125), DISCONNECT (48),
/// REG_CHANGE (36) — independent of whether any daemon was listening. One
/// line per `(family, command)`, bounded for the boot, printed outside the
/// bookkeeping lock.
fn note_first_event(family: &GenlFamily, command: u8, group: u32) {
    let key = (family.id, command);
    let first = {
        let mut seen = EVENTS_SEEN.lock();
        if seen.len() >= EVENTS_REPORTED || seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    };
    if first {
        narf_console::klog!(
            "  genl: {} first event cmd={} on group {}",
            family.name,
            command,
            group
        );
    }
}

fn requested_attr(request: &[u8], requested_kind: u16) -> Option<&[u8]> {
    let mut off = NLMSG_HDRLEN + 4;
    while off + 4 <= request.len() {
        let len = u16::from_ne_bytes(request[off..off + 2].try_into().ok()?) as usize;
        let kind = u16::from_ne_bytes(request[off + 2..off + 4].try_into().ok()?) & NLA_TYPE_MASK;
        if len < 4 || off + len > request.len() {
            return None;
        }
        if kind == requested_kind {
            return Some(&request[off + 4..off + len]);
        }
        off += align(len);
    }
    None
}

fn build_one(
    request: &[u8],
    context: RequestContext<'_>,
    options: ReplyOptions,
    endpoint: Option<&alloc::sync::Arc<dyn DeferredReplySink>>,
) -> Result<Answer, ()> {
    crate::ethtool::ensure_genl_registered();
    crate::macsec::genl::ensure_registered();
    crate::netdev_genl::ensure_registered();
    crate::tcp::metrics_genl::ensure_registered();
    crate::wireguard::netlink::ensure_registered();
    crate::ipv6::seg6::ensure_registered();
    crate::ipv6::ioam6::ensure_registered();
    if request.len() < NLMSG_HDRLEN {
        return Err(());
    }
    let len = u32::from_ne_bytes(request[0..4].try_into().map_err(|_| ())?) as usize;
    if len < NLMSG_HDRLEN || len > request.len() {
        return Err(());
    }
    let kind = u16::from_ne_bytes(request[4..6].try_into().map_err(|_| ())?);
    let flags = u16::from_ne_bytes(request[6..8].try_into().map_err(|_| ())?);
    let seq = u32::from_ne_bytes(request[8..12].try_into().map_err(|_| ())?);
    let request = &request[..len];
    // `genl_family_rcv_msg`: once the family is known, a message without a
    // whole `genlmsghdr` is -EINVAL.
    let whole = len >= NLMSG_HDRLEN + 4;
    let command = request.get(NLMSG_HDRLEN).copied().unwrap_or(0);
    if kind != GENL_ID_CTRL {
        let family = FAMILIES
            .lock()
            .iter()
            .find(|family| family.id == kind)
            .copied();
        // `genl_rcv_msg`: `genl_family_find_byid()` miss → -ENOENT.
        let Some(family) = family else {
            return Ok(Answer::Messages(vec![error(ENOENT, seq, request)]));
        };
        if !whole {
            return Ok(Answer::Messages(vec![error(EINVAL, seq, request)]));
        }
        let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
        // `genl_family_rcv_msg` → `genl_get_cmd()`: the command must be in
        // the family's op table with the DO or DUMP capability the request
        // asks for, else -EOPNOTSUPP before the family sees it.
        let wanted = if dump {
            GENL_CMD_CAP_DUMP
        } else {
            GENL_CMD_CAP_DO
        };
        let Some(op) = family
            .operations
            .iter()
            .find(|op| op.command == command && op.flags & wanted != 0)
            .copied()
        else {
            note_refusal(&family, command, dump, context.portid, EOPNOTSUPP);
            return Ok(Answer::Messages(vec![error(EOPNOTSUPP, seq, request)]));
        };
        // Then the op's permission flags, before any attribute is parsed or
        // the family's pre_doit resolves an object: GENL_ADMIN_PERM needs
        // `netlink_capable`, GENL_UNS_ADMIN_PERM `netlink_ns_capable` over
        // the socket's namespace, each -EPERM. NARF's delegated per-interface
        // handle is the alternative; the handler confirms it covers the
        // object (`RequestContext::capable` tells it which applied).
        let capable = context.capable_for(op.flags);
        if !capable && context.admin.is_none() {
            note_refusal(&family, command, dump, context.portid, EPERM);
            return Ok(Answer::Messages(vec![error(EPERM, seq, request)]));
        }
        let cookie = core::cell::Cell::new(None);
        let context = RequestContext {
            capable,
            ack_cookie: Some(&cookie),
            ..context
        };
        if dump {
            let dumpit = DUMP_HANDLERS
                .lock()
                .iter()
                .find(|known| known.family == kind && known.command == command)
                .copied();
            let Some(dumpit) = dumpit else {
                note_refusal(&family, command, dump, context.portid, EOPNOTSUPP);
                return Ok(Answer::Messages(vec![error(EOPNOTSUPP, seq, request)]));
            };
            let walk = FamilyDump {
                family,
                dumpit,
                attrs: request[NLMSG_HDRLEN + 4..].to_vec(),
                seq,
                cb: NetlinkCallback::default(),
                sender: DumpSender {
                    net_ns_id: context.net_ns_id,
                    admin: context.admin.cloned(),
                    init_net_admin: context.init_net_admin,
                    init_sys_admin: context.init_sys_admin,
                    net_admin: context.net_admin,
                    capable: context.capable,
                    portid: context.portid,
                },
            };
            // `genl_family_rcv_msg_dumpit` returns `__netlink_dump_start`'s
            // -EINTR ("we successfully started a dump, signal not to send ACK
            // even if it was requested") and `netlink_rcv_skb` then skips
            // `netlink_ack`: NLMSG_DONE is the only terminator a dump has.
            return Ok(Answer::Dump(Dump::new(seq, Box::new(walk))));
        }
        let contextual = CONTEXT_HANDLERS
            .lock()
            .iter()
            .find(|(id, _)| *id == kind)
            .map(|(_, handler)| *handler);
        let deferred = endpoint.map(|sink| DeferredRequest::new(sink.clone(), false));
        let result = if let (Some(slot), Some(handler)) = (&deferred, deferred::handler(kind)) {
            handler(command, &request[NLMSG_HDRLEN + 4..], false, context, slot)
        } else if let Some(handler) = contextual {
            handler(command, &request[NLMSG_HDRLEN + 4..], false, context)
        } else {
            (family.handler)(command, &request[NLMSG_HDRLEN + 4..], false)
        };
        if let Err(errno) = &result {
            note_refusal(&family, command, false, context.portid, *errno);
        }
        if let Some(job) = deferred.as_ref().and_then(DeferredRequest::take) {
            if matches!(&result, Ok(replies) if replies.is_empty()) {
                deferred::spawn_ack(
                    job,
                    deferred.as_ref().unwrap().reply_sink(),
                    zeroize::Zeroizing::new(request.to_vec()),
                    options,
                    cookie.get(),
                    family.version,
                );
                return Ok(Answer::Messages(Vec::new()));
            }
            // A rejected/mixed response must never start native work or
            // acknowledge a queued command as though it had completed.
            drop(job);
            if result.is_ok() {
                return Ok(Answer::Messages(vec![error(EINVAL, seq, request)]));
            }
        }
        let mut out = match result {
            Ok(payloads) => payloads
                .into_iter()
                .map(|reply| {
                    let mut body = vec![reply.command, family.version, 0, 0];
                    body.extend_from_slice(&reply.attrs);
                    frame(family.id, 0, seq, &body)
                })
                .collect::<Vec<_>>(),
            Err(errno) => vec![error(errno, seq, request)],
        };
        if flags & NLM_F_ACK != 0
            && !out
                .iter()
                .any(|message| message.get(4..6) == Some(&NLMSG_ERROR.to_ne_bytes()))
        {
            let mut ack = error(0, seq, request);
            // netlink_ack_tlv_fill: the cookie rides in the extended ACK.
            if let (true, Some(value)) = (options.ext_ack, cookie.get()) {
                push_attr(&mut ack, NLMSGERR_ATTR_COOKIE, &value.to_ne_bytes());
                let new_len = ack.len() as u32;
                ack[0..4].copy_from_slice(&new_len.to_ne_bytes());
                let flags =
                    u16::from_ne_bytes(ack[6..8].try_into().unwrap_or([0; 2])) | NLM_F_ACK_TLVS;
                ack[6..8].copy_from_slice(&flags.to_ne_bytes());
            }
            out.push(ack);
        }
        return Ok(Answer::Messages(out));
    }
    if !whole {
        return Ok(Answer::Messages(vec![error(EINVAL, seq, request)]));
    }
    if command != CTRL_CMD_GETFAMILY {
        return Ok(Answer::Messages(vec![error(EOPNOTSUPP, seq, request)]));
    }

    if flags & NLM_F_DUMP == NLM_F_DUMP {
        let families = Families { seq, next: 0 };
        return Ok(Answer::Dump(Dump::new(seq, Box::new(families))));
    }
    let mut out = Vec::new();
    let name = requested_attr(request, CTRL_ATTR_FAMILY_NAME);
    let family_id = requested_attr(request, CTRL_ATTR_FAMILY_ID)
        .filter(|raw| raw.len() == 2)
        .map(|raw| u16::from_ne_bytes(raw.try_into().unwrap_or([0; 2])));
    let registered = FAMILIES
        .lock()
        .iter()
        .find(|family| {
            family_id == Some(family.id)
                || name.is_some_and(|requested| {
                    requested.strip_suffix(&[0]).unwrap_or(requested) == family.name.as_bytes()
                })
        })
        .copied();
    if name.is_none() && family_id.is_none() {
        out.push(error(EINVAL, seq, request));
        return Ok(Answer::Messages(out));
    }
    if name.is_some_and(|name| name == b"nlctrl" || name == b"nlctrl\0")
        || family_id == Some(GENL_ID_CTRL)
    {
        out.push(family_description(&CONTROL_FAMILY, seq, false));
    } else if let Some(family) = registered {
        out.push(family_description(&family, seq, false));
    } else {
        out.push(error(ENOENT, seq, request));
    }
    if flags & NLM_F_ACK != 0
        && !out
            .iter()
            .any(|message| message.get(4..6) == Some(&NLMSG_ERROR.to_ne_bytes()))
    {
        out.push(error(0, seq, request));
    }
    Ok(Answer::Messages(out))
}

/// The answer to `request`, one whole message, for the socket that `endpoint`
/// is: it reads a dump as it has room (`netlink_dump_start`).
pub fn answer(
    request: &[u8],
    options: ReplyOptions,
    context: RequestContext<'_>,
    endpoint: &alloc::sync::Arc<dyn DeferredReplySink>,
) -> Result<Answer, ()> {
    let mut answer = build_one(request, context, options, Some(endpoint))?;
    if let Answer::Messages(replies) = &mut answer {
        finish(replies, options);
    }
    Ok(answer)
}

/// `netlink_ack` as the sender's `NETLINK_CAP_ACK` and `NETLINK_EXT_ACK` ask.
fn finish(replies: &mut [Vec<u8>], options: ReplyOptions) {
    for reply in replies {
        if options.cap_ack {
            cap_acknowledgement(reply);
        }
        if options.ext_ack {
            append_extended_ack(reply);
        }
    }
}

/// Handle every aligned generic-netlink request in one datagram.
pub fn build_replies(datagram: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    build_replies_with_options(datagram, ReplyOptions::default())
}

/// What a dump of `command` of family `id` lists, or the error that it ends with.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __dump(
    id: u16,
    command: u8,
    attrs: &[u8],
    context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    let mut body = vec![command, 1, 0, 0];
    body.extend_from_slice(attrs);
    let request = frame(id, 1 | NLM_F_DUMP, 1, &body);
    let answer = build_replies_with_context(&request, ReplyOptions::default(), context);
    let mut listed = Vec::new();
    for message in answer.map_err(|()| EINVAL)? {
        let kind = u16::from_ne_bytes([message[4], message[5]]);
        if kind == id {
            listed.push(GenlReply {
                command: message[NLMSG_HDRLEN],
                attrs: message[NLMSG_HDRLEN + 4..].to_vec(),
            });
            continue;
        }
        let errno = message[NLMSG_HDRLEN..].first_chunk::<4>();
        match errno.map_or(0, |errno| -i32::from_ne_bytes(*errno)) {
            0 => {}
            errno => return Err(errno),
        }
    }
    Ok(listed)
}

#[derive(Copy, Clone, Debug, Default)]
pub struct ReplyOptions {
    pub ext_ack: bool,
    pub cap_ack: bool,
}

pub fn build_replies_with_options(
    datagram: &[u8],
    options: ReplyOptions,
) -> Result<Vec<Vec<u8>>, ()> {
    build_replies_with_context(datagram, options, RequestContext::default())
}

pub fn build_replies_with_context(
    datagram: &[u8],
    options: ReplyOptions,
    context: RequestContext<'_>,
) -> Result<Vec<Vec<u8>>, ()> {
    build_routed_replies(datagram, options, context, None)
}

/// Socket-owned asynchronous control path. The sink must hold only the
/// exact sender's weak identity and must never resolve a reused port id.
/// Families still obtain and invoke their own current object authority.
pub fn build_replies_with_endpoint(
    datagram: &[u8],
    options: ReplyOptions,
    context: RequestContext<'_>,
    endpoint: alloc::sync::Arc<dyn DeferredReplySink>,
) -> Result<Vec<Vec<u8>>, ()> {
    build_routed_replies(datagram, options, context, Some(endpoint))
}

fn build_routed_replies(
    datagram: &[u8],
    options: ReplyOptions,
    context: RequestContext<'_>,
    endpoint: Option<alloc::sync::Arc<dyn DeferredReplySink>>,
) -> Result<Vec<Vec<u8>>, ()> {
    let mut offset = 0usize;
    let mut replies = Vec::new();
    while offset < datagram.len() {
        let remaining = &datagram[offset..];
        if remaining.len() < NLMSG_HDRLEN {
            return Err(());
        }
        let len = u32::from_ne_bytes(remaining[0..4].try_into().map_err(|_| ())?) as usize;
        if len < NLMSG_HDRLEN || len > remaining.len() {
            return Err(());
        }
        let answer = build_one(&remaining[..len], context, options, endpoint.as_ref())?;
        replies.append(&mut match answer {
            Answer::Messages(messages) => messages,
            // A `start` that fails is an error like that of a doit.
            Answer::Dump(mut dump) => match dump.start(&NoSocket) {
                Ok(()) => dump.into_messages(options.ext_ack, &NoSocket),
                Err(errno) => {
                    let request = &remaining[..len];
                    let seq = u32::from_ne_bytes(request[8..12].try_into().map_err(|_| ())?);
                    vec![error(errno, seq, request)]
                }
            },
        });
        let step = align(len);
        if step > remaining.len() {
            if len == remaining.len() {
                offset = datagram.len();
            } else {
                return Err(());
            }
        } else {
            offset += step;
        }
    }
    finish(&mut replies, options);
    Ok(replies)
}

fn cap_acknowledgement(message: &mut Vec<u8>) {
    if message.len() < NLMSG_HDRLEN + 4 + NLMSG_HDRLEN {
        return;
    }
    let kind = u16::from_ne_bytes(message[4..6].try_into().unwrap_or([0; 2]));
    if kind != NLMSG_ERROR {
        return;
    }
    let len = NLMSG_HDRLEN + 4 + NLMSG_HDRLEN;
    message.truncate(len);
    message[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
    let flags = u16::from_ne_bytes(message[6..8].try_into().unwrap_or([0; 2])) | NLM_F_CAPPED;
    message[6..8].copy_from_slice(&flags.to_ne_bytes());
}

fn append_extended_ack(message: &mut Vec<u8>) {
    if message.len() < NLMSG_HDRLEN + 4 {
        return;
    }
    let kind = u16::from_ne_bytes(message[4..6].try_into().unwrap_or([0; 2]));
    let errno = i32::from_ne_bytes(
        message[NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
            .try_into()
            .unwrap_or([0; 4]),
    );
    if kind != NLMSG_ERROR || errno >= 0 {
        return;
    }
    let text: &[u8] = match -errno {
        ENOENT => b"generic-netlink family does not exist\0",
        EOPNOTSUPP => b"generic-netlink command not supported\0",
        _ => b"generic-netlink request failed\0",
    };
    let declared = u32::from_ne_bytes(message[0..4].try_into().unwrap_or([0; 4])) as usize;
    message.truncate(declared);
    message.resize(align(message.len()), 0);
    push_attr(message, NLMSGERR_ATTR_MSG, text);
    let new_len = message.len() as u32;
    message[0..4].copy_from_slice(&new_len.to_ne_bytes());
    let flags = u16::from_ne_bytes(message[6..8].try_into().unwrap_or([0; 2])) | NLM_F_ACK_TLVS;
    message[6..8].copy_from_slice(&flags.to_ne_bytes());
}

mod authority_tests {
    use super::*;
    use narf_capabilities::{Cap, Invoke};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn handle(
        _: u8,
        _: &[u8],
        _: bool,
        context: RequestContext<'_>,
    ) -> Result<Vec<GenlReply>, i32> {
        let admin = context.admin.ok_or(1)?;
        if admin.authorize_interface("lo", context.net_ns_id).is_err() {
            return Err(1);
        }
        Ok(Vec::new())
    }

    fn smoke_generic_netlink_explicit_authority() -> TestResult {
        const ID: u16 = 0x3d;
        const OPS: &[GenlOperation] = &[GenlOperation {
            command: 7,
            flags: 2,
        }];
        let _ = register_family(GenlFamily {
            id: ID,
            name: "narf-ctx-test",
            version: 1,
            max_attr: 0,
            operations: OPS,
            groups: &[],
            handler: unsupported_control,
        });
        let _ = register_context_handler(ID, handle);
        let request = frame(ID, 5, 81, &[7, 1, 0, 0]);
        let options = ReplyOptions {
            ext_ack: false,
            cap_ack: true,
        };
        let errno = |admin, net_ns_id| {
            let replies = build_replies_with_context(
                &request,
                options,
                RequestContext {
                    net_ns_id,
                    admin,
                    ..RequestContext::default()
                },
            )
            .unwrap();
            i32::from_ne_bytes(replies[0][16..20].try_into().unwrap())
        };
        let cap = Cap::<crate::AdminCap, Invoke>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        let admin = crate::AdminHandle::new(cap, "lo".into());
        if errno(None, 0) != -1 || errno(Some(&admin), 1) != -1 || errno(Some(&admin), 0) != 0 {
            return TestResult::Fail("generic netlink lost capability/namespace context");
        }
        cap.revoke();
        if errno(Some(&admin), 0) != -1 {
            return TestResult::Fail("revoked generic netlink authority accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/netlink_generic",
        smoke_generic_netlink_explicit_authority
    );

    /// Commands of the permission-test family, one per Linux op-flag class.
    // Distinct from every other test family id (0x30, 0x3d, errno tests 0x3e).
    const PERM_FAMILY: u16 = 0x3c;
    const OPEN_CMD: u8 = 1;
    const ADMIN_CMD: u8 = 2;
    const UNS_CMD: u8 = 3;
    const DUMP_ONLY_CMD: u8 = 4;
    static PERM_HANDLER_RUNS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

    /// Records that it ran and what the layer told it about the sender.
    fn perm_handle(
        _: u8,
        _: &[u8],
        _: bool,
        context: RequestContext<'_>,
    ) -> Result<Vec<GenlReply>, i32> {
        PERM_HANDLER_RUNS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if context.capable {
            Ok(Vec::new())
        } else {
            // Reached on a delegated handle alone.
            Err(EINVAL)
        }
    }

    fn perm_errno(command: u8, flags: u16, context: RequestContext<'_>) -> (i32, u32) {
        const OPS: &[GenlOperation] = &[
            GenlOperation {
                command: OPEN_CMD,
                flags: GENL_CMD_CAP_DO,
            },
            GenlOperation {
                command: ADMIN_CMD,
                flags: GENL_CMD_CAP_DO | GENL_ADMIN_PERM,
            },
            GenlOperation {
                command: UNS_CMD,
                flags: GENL_CMD_CAP_DO | GENL_UNS_ADMIN_PERM,
            },
            GenlOperation {
                command: DUMP_ONLY_CMD,
                flags: GENL_CMD_CAP_DUMP | GENL_UNS_ADMIN_PERM,
            },
        ];
        let _ = register_family(GenlFamily {
            id: PERM_FAMILY,
            name: "narf-perm-test",
            version: 1,
            max_attr: 0,
            operations: OPS,
            groups: &[],
            handler: unsupported_control,
        });
        let _ = register_context_handler(PERM_FAMILY, perm_handle);
        let _ = register_dump_handler(PERM_FAMILY, DUMP_ONLY_CMD, |_, _, _, _, _| {
            PERM_HANDLER_RUNS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            Ok(())
        });
        let before = PERM_HANDLER_RUNS.load(core::sync::atomic::Ordering::Relaxed);
        let request = frame(PERM_FAMILY, flags, 91, &[command, 1, 0, 0]);
        let options = ReplyOptions {
            ext_ack: false,
            cap_ack: true,
        };
        let replies = build_replies_with_context(&request, options, context).unwrap();
        let errno = i32::from_ne_bytes(replies[0][16..20].try_into().unwrap());
        let runs = PERM_HANDLER_RUNS.load(core::sync::atomic::Ordering::Relaxed) - before;
        (errno, runs)
    }

    /// `genl_family_rcv_msg`: op lookup (-EOPNOTSUPP), then GENL_ADMIN_PERM
    /// against the initial user namespace and GENL_UNS_ADMIN_PERM against the
    /// socket's (-EPERM), and only then the family's handler.
    fn smoke_generic_netlink_op_permission_flags() -> TestResult {
        const DO_ACK: u16 = 5; // NLM_F_REQUEST | NLM_F_ACK
        const DUMP: u16 = 1 | NLM_F_DUMP;
        let nobody = RequestContext::default();
        let root = RequestContext {
            init_net_admin: true,
            net_admin: true,
            ..RequestContext::default()
        };
        // CAP_NET_ADMIN only inside a child user namespace that owns the
        // socket's network namespace.
        let child_ns_root = RequestContext {
            net_ns_id: 7,
            net_admin: true,
            ..RequestContext::default()
        };
        let cases: &[(&'static str, u8, u16, RequestContext<'_>, i32, u32)] = &[
            (
                "no-flag op without a capability",
                OPEN_CMD,
                DO_ACK,
                nobody,
                0,
                1,
            ),
            (
                "ADMIN_PERM op without a capability",
                ADMIN_CMD,
                DO_ACK,
                nobody,
                -EPERM,
                0,
            ),
            (
                "UNS_ADMIN_PERM op without a capability",
                UNS_CMD,
                DO_ACK,
                nobody,
                -EPERM,
                0,
            ),
            (
                "ADMIN_PERM op with CAP_NET_ADMIN",
                ADMIN_CMD,
                DO_ACK,
                root,
                0,
                1,
            ),
            (
                "UNS_ADMIN_PERM op with CAP_NET_ADMIN",
                UNS_CMD,
                DO_ACK,
                root,
                0,
                1,
            ),
            (
                "ADMIN_PERM op, child-userns capability",
                ADMIN_CMD,
                DO_ACK,
                child_ns_root,
                -EPERM,
                0,
            ),
            (
                "UNS_ADMIN_PERM op, child-userns capability",
                UNS_CMD,
                DO_ACK,
                child_ns_root,
                0,
                1,
            ),
            // Unknown command and wrong do/dump kind: -EOPNOTSUPP precedes
            // the permission check.
            (
                "unknown command without a capability",
                9,
                DO_ACK,
                nobody,
                -EOPNOTSUPP,
                0,
            ),
            (
                "dump-only op sent as do",
                DUMP_ONLY_CMD,
                DO_ACK,
                nobody,
                -EOPNOTSUPP,
                0,
            ),
            (
                "dump-only op dumped without a capability",
                DUMP_ONLY_CMD,
                DUMP,
                nobody,
                -EPERM,
                0,
            ),
        ];
        for (what, command, flags, context, want, runs) in cases {
            let (errno, ran) = perm_errno(*command, *flags, *context);
            // Each case names itself: a wrong errno, or a handler that ran
            // when the layer should have refused first.
            if errno != *want || ran != *runs {
                return TestResult::Fail(what);
            }
        }
        // A delegated handle passes the layer without a capability; the
        // handler is told the capability check did not apply.
        let cap = Cap::<crate::AdminCap, Invoke>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        let admin = crate::AdminHandle::new(cap, "lo".into());
        let delegated = RequestContext {
            admin: Some(&admin),
            ..RequestContext::default()
        };
        if perm_errno(ADMIN_CMD, DO_ACK, delegated) != (-EINVAL, 1)
            || perm_errno(OPEN_CMD, DO_ACK, delegated) != (0, 1)
        {
            return TestResult::Fail("delegated handle lost or mislabelled at the genl layer");
        }
        cap.revoke();
        TestResult::Pass
    }
    kernel_test_in!(
        "net/netlink_generic",
        smoke_generic_netlink_op_permission_flags
    );

    // Distinct from every other test family id (0x30, 0x3c, 0x3d, 0x3e).
    const UNICAST_FAMILY: u16 = 0x3b;
    static SEEN_PORTID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    static UNICAST_SEEN: IrqSafeSpinLock<Vec<(u64, u32, Vec<u8>)>> =
        IrqSafeSpinLock::new(Vec::new());
    static RELEASED: IrqSafeSpinLock<Vec<(u64, u32)>> = IrqSafeSpinLock::new(Vec::new());

    /// Records the sender's port id and leaves a cookie for the ACK.
    fn cookie_handle(
        _: u8,
        _: &[u8],
        _: bool,
        context: RequestContext<'_>,
    ) -> Result<Vec<GenlReply>, i32> {
        SEEN_PORTID.store(context.portid, core::sync::atomic::Ordering::Relaxed);
        if let Some(cell) = context.ack_cookie {
            cell.set(Some(0x1122_3344_5566_7788));
        }
        Ok(Vec::new())
    }

    fn unicast_capture(ns: u64, portid: u32, msg: &[u8]) -> bool {
        if portid != 77 {
            return false;
        }
        UNICAST_SEEN.lock().push((ns, portid, msg.to_vec()));
        true
    }

    fn released(ns: u64, portid: u32) {
        RELEASED.lock().push((ns, portid));
    }

    /// `info->snd_portid` reaches the family, `nl_set_extack_cookie_u64`
    /// rides in the extended ACK (`NLMSGERR_ATTR_COOKIE` + NLM_F_ACK_TLVS,
    /// only with NETLINK_EXT_ACK), `genlmsg_unicast` reaches one socket
    /// (`-ECONNREFUSED` for a missing one), and `NETLINK_URELEASE`
    /// notifiers run once per registration, never for an unbound socket.
    fn smoke_generic_netlink_unicast_release_cookie() -> TestResult {
        const OPS: &[GenlOperation] = &[GenlOperation {
            command: 1,
            flags: GENL_CMD_CAP_DO,
        }];
        let _ = register_family(GenlFamily {
            id: UNICAST_FAMILY,
            name: "narf-unicast-test",
            version: 2,
            max_attr: 0,
            operations: OPS,
            groups: &[],
            handler: unsupported_control,
        });
        let _ = register_context_handler(UNICAST_FAMILY, cookie_handle);
        let request = frame(UNICAST_FAMILY, 5, 61, &[1, 2, 0, 0]);
        let context = RequestContext {
            portid: 4242,
            ..RequestContext::default()
        };
        let ack = |ext_ack: bool| {
            build_replies_with_context(
                &request,
                ReplyOptions {
                    ext_ack,
                    cap_ack: false,
                },
                context,
            )
            .unwrap()
            .pop()
            .unwrap()
        };
        let with = ack(true);
        if SEEN_PORTID.load(core::sync::atomic::Ordering::Relaxed) != 4242 {
            return TestResult::Fail("sender port id not passed to the family");
        }
        let flags = u16::from_ne_bytes(with[6..8].try_into().unwrap());
        let errno = i32::from_ne_bytes(with[16..20].try_into().unwrap());
        let tlvs = &with[20 + request.len()..];
        let cookie_ok = tlvs.len() == 12
            && u16::from_ne_bytes(tlvs[2..4].try_into().unwrap()) == NLMSGERR_ATTR_COOKIE
            && tlvs[4..12] == 0x1122_3344_5566_7788u64.to_ne_bytes();
        if errno != 0 || flags & NLM_F_ACK_TLVS == 0 || !cookie_ok {
            return TestResult::Fail("extended ACK cookie");
        }
        let without = ack(false);
        if u16::from_ne_bytes(without[6..8].try_into().unwrap()) & NLM_F_ACK_TLVS != 0
            || without.len() != 20 + request.len()
        {
            return TestResult::Fail("cookie without NETLINK_EXT_ACK");
        }
        let previous = install_unicast_sink(unicast_capture);
        UNICAST_SEEN.lock().clear();
        let sent = unicast_event(
            UNICAST_FAMILY,
            3,
            77,
            GenlReply {
                command: 9,
                attrs: vec![4, 0, 1, 0],
            },
        );
        let missing = unicast_event(
            UNICAST_FAMILY,
            3,
            78,
            GenlReply {
                command: 9,
                attrs: Vec::new(),
            },
        );
        let unknown = unicast_event(
            0x7e,
            3,
            77,
            GenlReply {
                command: 9,
                attrs: Vec::new(),
            },
        );
        if let Some(p) = previous {
            install_unicast_sink(p);
        }
        let seen = UNICAST_SEEN.lock().clone();
        let layout = seen.len() == 1
            && seen[0].0 == 3
            && u16::from_ne_bytes(seen[0].2[4..6].try_into().unwrap()) == UNICAST_FAMILY
            && seen[0].2[12..16] == [0; 4]
            && seen[0].2[16..20] == [9, 2, 0, 0]
            && seen[0].2[20..] == [4, 0, 1, 0];
        if sent != Ok(()) || missing != Err(ECONNREFUSED) || unknown != Err(ENOENT) || !layout {
            return TestResult::Fail("genlmsg_unicast delivery / errnos");
        }
        RELEASED.lock().clear();
        register_release_notifier(released);
        register_release_notifier(released);
        notify_release(5, 0);
        notify_release(5, 31);
        if *RELEASED.lock() != [(5, 31)] {
            return TestResult::Fail("NETLINK_URELEASE notifier");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/netlink_generic",
        smoke_generic_netlink_unicast_release_cookie
    );
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    fn request(name: Option<&[u8]>, flags: u16) -> Vec<u8> {
        let mut body = vec![CTRL_CMD_GETFAMILY, CTRL_VERSION, 0, 0];
        if let Some(name) = name {
            push_attr(&mut body, CTRL_ATTR_FAMILY_NAME, name);
        }
        let mut msg = frame(GENL_ID_CTRL, flags, 77, &body);
        let exact = u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize;
        msg.truncate(exact);
        msg
    }

    fn resolves_control_family_by_name() -> narf_kernel_test::TestResult {
        let replies = build_replies(&request(Some(b"nlctrl\0"), 1)).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][4..6].try_into().unwrap()),
            GENL_ID_CTRL
        );
        narf_kernel_test::kt_assert!(replies[0].windows(7).any(|w| w == b"nlctrl\0"));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_generic", resolves_control_family_by_name);

    fn unknown_family_returns_enoent() -> narf_kernel_test::TestResult {
        let replies = build_replies(&request(Some(b"narf-no-such-family\0"), 1)).unwrap();
        narf_kernel_test::kt_assert_eq!(
            i32::from_ne_bytes(
                replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                    .try_into()
                    .unwrap()
            ),
            -ENOENT
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_generic", unknown_family_returns_enoent);

    fn resolves_control_family_by_id() -> narf_kernel_test::TestResult {
        let mut body = vec![CTRL_CMD_GETFAMILY, CTRL_VERSION, 0, 0];
        push_attr(&mut body, CTRL_ATTR_FAMILY_ID, &GENL_ID_CTRL.to_ne_bytes());
        let request = frame(GENL_ID_CTRL, 1, 78, &body);
        let replies = build_replies(&request).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][4..6].try_into().unwrap()),
            GENL_ID_CTRL
        );
        narf_kernel_test::kt_assert!(replies[0].windows(7).any(|window| window == b"nlctrl\0"));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_generic", resolves_control_family_by_id);

    fn family_description_advertises_ops_and_notify_group() -> narf_kernel_test::TestResult {
        let replies = build_replies(&request(Some(b"nlctrl\0"), 1)).unwrap();
        let reply = &replies[0];
        narf_kernel_test::kt_assert!(reply.windows(7).any(|window| window == b"notify\0"));

        let attrs = &reply[NLMSG_HDRLEN + 4..];
        let mut off = 0;
        let mut saw_ops = false;
        let mut saw_groups = false;
        while off + 4 <= attrs.len() {
            let len = u16::from_ne_bytes(attrs[off..off + 2].try_into().unwrap()) as usize;
            if len < 4 || off + len > attrs.len() {
                break;
            }
            let kind = u16::from_ne_bytes(attrs[off + 2..off + 4].try_into().unwrap());
            saw_ops |= kind == CTRL_ATTR_OPS | NLA_F_NESTED;
            saw_groups |= kind == CTRL_ATTR_MCAST_GROUPS | NLA_F_NESTED;
            off += align(len);
        }
        narf_kernel_test::kt_assert!(saw_ops);
        narf_kernel_test::kt_assert!(saw_groups);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_generic",
        family_description_advertises_ops_and_notify_group
    );

    fn unknown_family_supports_capped_extended_ack() -> narf_kernel_test::TestResult {
        // nl80211 is a registered family in the test kernel; use a name nothing
        // registers.
        let request = request(Some(b"narf-no-such-family\0"), 1);
        let replies = build_replies_with_options(
            &request,
            ReplyOptions {
                ext_ack: true,
                cap_ack: true,
            },
        )
        .unwrap();
        let flags = u16::from_ne_bytes(replies[0][6..8].try_into().unwrap());
        narf_kernel_test::kt_assert_ne!(flags & NLM_F_CAPPED, 0);
        narf_kernel_test::kt_assert_ne!(flags & NLM_F_ACK_TLVS, 0);
        narf_kernel_test::kt_assert!(replies[0]
            .windows(b"generic-netlink family does not exist\0".len())
            .any(|window| window == b"generic-netlink family does not exist\0"));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_generic",
        unknown_family_supports_capped_extended_ack
    );

    fn dump_terminates() -> narf_kernel_test::TestResult {
        // One CTRL_CMD_NEWFAMILY per registered family (nlctrl at least; the
        // test kernel registers more), then exactly one NLMSG_DONE.
        let replies = build_replies(&request(None, 1 | NLM_F_DUMP)).unwrap();
        narf_kernel_test::kt_assert!(replies.len() >= 2);
        let kind = |m: &Vec<u8>| u16::from_ne_bytes([m[4], m[5]]);
        narf_kernel_test::kt_assert_eq!(kind(replies.last().unwrap()), NLMSG_DONE);
        narf_kernel_test::kt_assert!(replies[..replies.len() - 1]
            .iter()
            .all(|m| kind(m) == GENL_ID_CTRL));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_generic", dump_terminates);

    /// Linux never acknowledges a dump that started: `genl_family_rcv_msg`
    /// returns `__netlink_dump_start`'s -EINTR and `netlink_rcv_skb` skips
    /// `netlink_ack` even when the request carried NLM_F_ACK. libnl-style
    /// clients (NetworkManager's `nl_send_auto`) set NLM_F_ACK on every
    /// request and advance their expected sequence number at NLMSG_DONE, so
    /// a trailing ACK is left queued under the old sequence number and makes
    /// the socket's *next* exchange fail with a sequence mismatch.
    fn dump_is_never_acknowledged() -> narf_kernel_test::TestResult {
        fn handler(_: u8, _: &[u8], _: bool) -> Result<Vec<GenlReply>, i32> {
            Ok(vec![GenlReply {
                command: 6,
                attrs: vec![8, 0, 1, 0, 42, 0, 0, 0],
            }])
        }
        // Distinct from every other test family id (0x30, 0x3b..=0x3e).
        const DUMP_FAMILY: u16 = 0x3a;
        static OPS: &[GenlOperation] = &[
            GenlOperation {
                command: 5,
                flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
            },
            GenlOperation {
                command: 8,
                flags: GENL_CMD_CAP_DO,
            },
        ];
        let _ = register_family(GenlFamily {
            id: DUMP_FAMILY,
            name: "narf-dump-ack",
            version: 1,
            max_attr: 1,
            operations: OPS,
            groups: &[],
            handler,
        });
        let _ = register_dump_handler(DUMP_FAMILY, 5, |command, attrs, skb, cb, _| {
            if cb.args[0] == 0 {
                for reply in handler(command, attrs, true)? {
                    skb.put(cb, &reply, false);
                }
                cb.args[0] = 1;
            }
            Ok(())
        });
        let kind = |m: &Vec<u8>| u16::from_ne_bytes([m[4], m[5]]);
        let seq = |m: &Vec<u8>| u32::from_ne_bytes(m[8..12].try_into().unwrap());

        // nlctrl's own dump, as NetworkManager's platform requests it.
        let replies = build_replies(&request(None, 1 | NLM_F_ACK | NLM_F_DUMP)).unwrap();
        narf_kernel_test::kt_assert_eq!(kind(replies.last().unwrap()), NLMSG_DONE);
        narf_kernel_test::kt_assert!(replies.iter().all(|m| kind(m) != NLMSG_ERROR));
        narf_kernel_test::kt_assert!(replies.iter().all(|m| seq(m) == 77));

        // A registered family's dumpit.
        let dump = frame(DUMP_FAMILY, 1 | NLM_F_ACK | NLM_F_DUMP, 404, &[5, 1, 0, 0]);
        let replies = build_replies(&dump).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 2);
        narf_kernel_test::kt_assert_eq!(kind(&replies[0]), DUMP_FAMILY);
        narf_kernel_test::kt_assert_eq!(kind(&replies[1]), NLMSG_DONE);

        // A dump request for a command without a dumpit never starts a dump:
        // its -EOPNOTSUPP is the one message (`netlink_ack` with the error).
        let no_dumpit = frame(DUMP_FAMILY, 1 | NLM_F_ACK | NLM_F_DUMP, 405, &[8, 1, 0, 0]);
        let replies = build_replies(&no_dumpit).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert_eq!(kind(&replies[0]), NLMSG_ERROR);

        // A doit keeps its reply followed by the requested ACK.
        let doit = frame(DUMP_FAMILY, 1 | NLM_F_ACK, 406, &[5, 1, 0, 0]);
        let replies = build_replies(&doit).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 2);
        narf_kernel_test::kt_assert_eq!(kind(&replies[0]), DUMP_FAMILY);
        narf_kernel_test::kt_assert_eq!(kind(&replies[1]), NLMSG_ERROR);
        narf_kernel_test::kt_assert_eq!(
            i32::from_ne_bytes(replies[1][16..20].try_into().unwrap()),
            0
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_generic", dump_is_never_acknowledged);

    fn batched_requests_preserve_sequences() -> narf_kernel_test::TestResult {
        let mut first = request(Some(b"nlctrl\0"), 1);
        first[8..12].copy_from_slice(&101u32.to_ne_bytes());
        first.resize(align(first.len()), 0);
        let mut second = request(Some(b"nlctrl\0"), 1);
        second[8..12].copy_from_slice(&202u32.to_ne_bytes());
        first.extend_from_slice(&second);

        let replies = build_replies(&first).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 2);
        narf_kernel_test::kt_assert_eq!(
            u32::from_ne_bytes(replies[0][8..12].try_into().unwrap()),
            101
        );
        narf_kernel_test::kt_assert_eq!(
            u32::from_ne_bytes(replies[1][8..12].try_into().unwrap()),
            202
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_generic", batched_requests_preserve_sequences);

    fn malformed_batch_length_is_rejected() -> narf_kernel_test::TestResult {
        let mut request = request(Some(b"nlctrl\0"), 1);
        request[0..4].copy_from_slice(&15u32.to_ne_bytes());
        narf_kernel_test::kt_assert!(build_replies(&request).is_err());
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_generic", malformed_batch_length_is_rejected);

    /// `genl_rcv_msg` looks for the family before it looks for the
    /// `genlmsghdr`.
    fn a_message_without_genlmsghdr_is_answered() -> narf_kernel_test::TestResult {
        let mut request = request(Some(b"nlctrl\0"), 1);
        request.truncate(NLMSG_HDRLEN + 1);
        request[0..4].copy_from_slice(&(NLMSG_HDRLEN as u32 + 1).to_ne_bytes());
        for (family, errno) in [(GENL_ID_CTRL, EINVAL), (u16::MAX, ENOENT)] {
            request[4..6].copy_from_slice(&family.to_ne_bytes());
            let replies = build_replies(&request).unwrap();
            narf_kernel_test::kt_assert_eq!(replies.len(), 1);
            narf_kernel_test::kt_assert_eq!(
                i32::from_ne_bytes(
                    replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                        .try_into()
                        .unwrap()
                ),
                -errno
            );
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_generic",
        a_message_without_genlmsghdr_is_answered
    );

    fn registered_family_is_discoverable_and_dispatched() -> narf_kernel_test::TestResult {
        fn handler(command: u8, _: &[u8], _: bool) -> Result<Vec<GenlReply>, i32> {
            Ok(vec![GenlReply {
                command: command + 1,
                attrs: vec![8, 0, 1, 0, 42, 0, 0, 0],
            }])
        }
        static OPS: &[GenlOperation] = &[GenlOperation {
            command: 9,
            flags: GENL_CMD_CAP_DO,
        }];
        let _ = register_family(GenlFamily {
            id: 0x30,
            name: "narf-test",
            version: 1,
            max_attr: 1,
            operations: OPS,
            groups: &[],
            handler,
        });

        let lookup = request(Some(b"narf-test\0"), 1);
        let replies = build_replies(&lookup).unwrap();
        narf_kernel_test::kt_assert!(replies[0]
            .windows(10)
            .any(|window| window == b"narf-test\0"));

        let mut body = vec![9, 1, 0, 0];
        push_attr(&mut body, 1, &7u32.to_ne_bytes());
        let family_request = frame(0x30, 1, 303, &body);
        let replies = build_replies(&family_request).unwrap();
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][4..6].try_into().unwrap()),
            0x30
        );
        narf_kernel_test::kt_assert_eq!(replies[0][NLMSG_HDRLEN], 10);
        narf_kernel_test::kt_assert_eq!(
            u32::from_ne_bytes(replies[0][8..12].try_into().unwrap()),
            303
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_generic",
        registered_family_is_discoverable_and_dispatched
    );
}
