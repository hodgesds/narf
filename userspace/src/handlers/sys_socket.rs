// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_socket(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // The type argument carries optional SOCK_CLOEXEC / SOCK_NONBLOCK flags
    // ORed onto the base type; strip them before categorising the socket
    // (libwayland creates sockets as SOCK_STREAM|SOCK_CLOEXEC, which an
    // unmasked compare reads as an unknown type → bind() fails).
    //
    // `net/socket.c::__sys_socket_create`:
    //
    // ```text
    //     if ((type & ~SOCK_TYPE_MASK) & ~(SOCK_CLOEXEC | SOCK_NONBLOCK))
    //             return ERR_PTR(-EINVAL);
    //     type &= SOCK_TYPE_MASK;
    // ```
    //
    // This runs BEFORE `sock_create`, so -EINVAL for an undefined flag bit
    // beats the -EAFNOSUPPORT an unknown family would otherwise report.
    // SOCK_CLOEXEC/SOCK_NONBLOCK are defined as O_CLOEXEC/O_NONBLOCK
    // (include/linux/net.h), so use the shared fd flags rather than
    // restating their values here.
    const SOCK_TYPE_MASK: u32 = 0xf; // include/linux/net.h
    let raw_kind = args.arg1 as u32;
    let type_flags = raw_kind & !SOCK_TYPE_MASK;
    if type_flags & !(crate::fd::O_CLOEXEC | crate::fd::O_NONBLOCK) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let sock_cloexec = (type_flags & crate::fd::O_CLOEXEC) != 0;
    let sock_nonblock = (type_flags & crate::fd::O_NONBLOCK) != 0;
    let kind = raw_kind & SOCK_TYPE_MASK;
    let (domain, kind, proto) =
        match validate_socket_create(args.arg0, kind, args.arg2, current_task_id()) {
            Ok(v) => v,
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        };
    let Some(memory) = crate::socket::SocketFile::memory() else {
        use crate::socket::{AF_INET6, AF_PACKET, AF_XDP};
        // Without memory for `sk_alloc`: `inet6_create`, `packet_create` and
        // `xsk_create` have an errno of their own.
        ctx.set_return(errno_ret(match domain {
            AF_INET6 | AF_PACKET | AF_XDP => ENOBUFS,
            _ => ENOMEM,
        }));
        return;
    };
    // `sock_alloc_file`.
    if !fd::room_to_open(current_task_id(), 1) {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    let sock = crate::socket::SocketFile::with_protocol(domain, kind, proto);
    sock.set_memory(memory);
    if sock_nonblock {
        // SocketFile carries the shared open-file-description view used by
        // F_GETFL/F_SETFL across dup and SCM_RIGHTS. Keep it in sync with the
        // fd-table status word installed below.
        sock.set_nonblock(true);
    }
    // Stamp the creator's credentials so SO_PEERCRED / SCM_CREDENTIALS on
    // the peer end report this process's real (pid, uid, gid).
    sock.set_local_cred(current_ucred());
    sock.set_local_groups(current_groups());
    // Net-namespace scoping: stamp the creator's net-ns id so the
    // AF_INET bind/port tables are keyed per-ns (two processes in
    // different net-ns can both bind the same addr:port). 0 = host ns.
    let task = current_task_id();
    #[cfg(feature = "container")]
    {
        if let Some(ns) = crate::namespaces::current_net_ns(task) {
            sock.set_net_namespace(ns);
        }
    }
    if domain == crate::socket::AF_PACKET {
        // packet_create registers its protocol hook in the creator's network
        // namespace, so initialise only after the namespace object/id above
        // has been attached to the socket.
        sock.init_packet(proto);
    }
    if domain == crate::socket::AF_KEY {
        // pfkey_create links the socket into its network namespace's
        // table, so (as for AF_PACKET) only once the namespace is set.
        sock.init_pfkey();
    }
    if domain == crate::socket::AF_CAN {
        // The protocol create joins the CAN framework's
        // fan-out in the creator's network namespace.
        sock.init_can();
    }
    if domain == crate::socket::AF_NETLINK {
        if let Some(owner) = crate::task::task_get(task) {
            crate::network_daemon::delegate_socket(&owner, &sock);
        }
        // The socket's `f_cred` half of `netlink_net_capable`: rtnetlink
        // changes need CAP_NET_ADMIN from the opener as well as the sender.
        sock.record_opener_net_admin(task);
    }
    let new_fd = match fd::install(
        task,
        crate::fd::FdEntry {
            ops: sock.clone(),
            offset: 0,
            flags: if sock_cloexec {
                crate::fd::FD_CLOEXEC
            } else {
                0
            },
            status_flags: crate::fd::O_RDWR
                | if sock_nonblock {
                    crate::fd::O_NONBLOCK
                } else {
                    0
                },
        },
    ) {
        Some(n) => n,
        None => {
            // Linux socket() → sock_map_fd → get_unused_fd_flags: a full
            // per-process descriptor table is -EMFILE.
            ctx.set_return(errno_ret(EMFILE));
            return;
        }
    };
    ctx.set_return(SyscallReturn::ok(new_fd as u64));
}

/// Linux raw-socket creation asks `ns_capable(net->user_ns, CAP_NET_RAW)`,
/// not whether the caller has CAP_NET_RAW in its own user namespace.  A task
/// that unshared only CLONE_NEWUSER must not gain raw access to the initial
/// network namespace; once it also creates a network namespace, that new
/// namespace is owned by its current user namespace and the same check passes.
fn task_net_raw_capable(task: u64) -> bool {
    #[cfg(feature = "container")]
    {
        if let Some(net) = crate::namespaces::current_net_ns(task) {
            return task_ns_capable(task, &net.owner_user_ns(), CAP_NET_RAW);
        }
    }
    task_capable(task, CAP_NET_RAW)
}

/// `ns_capable(net->user_ns, CAP_NET_ADMIN)` for the creator's network
/// namespace (`pfkey_create`), as [`task_net_raw_capable`] is for
/// CAP_NET_RAW.
fn task_net_admin_capable(task: u64) -> bool {
    #[cfg(feature = "container")]
    {
        if let Some(net) = crate::namespaces::current_net_ns(task) {
            return task_ns_capable(task, &net.owner_user_ns(), CAP_NET_ADMIN);
        }
    }
    task_capable(task, CAP_NET_ADMIN)
}

/// `sock_create` validation shared by `socket(2)` and `socketpair(2)`, in the
/// order Linux applies it. `kind` has already had SOCK_CLOEXEC/SOCK_NONBLOCK
/// stripped. Returns the (family, type, protocol) the socket is built with:
/// AF_UNIX SOCK_RAW is remapped to SOCK_DGRAM and an INET protocol of 0 is
/// resolved to the type's default, as the family `create` hooks do.
///
/// `net/socket.c::__sock_create`:
///   - `family < 0 || family >= NPROTO` → -EAFNOSUPPORT
///   - `type < 0 || type >= SOCK_MAX`   → -EINVAL
///   - no registered family             → -EAFNOSUPPORT
///
/// then the family's `create`:
///   - `unix_create`: protocol not 0/PF_UNIX → -EPROTONOSUPPORT; a type other
///     than STREAM/SEQPACKET/DGRAM/RAW → -ESOCKTNOSUPPORT.
///   - `inet_create`: protocol outside `[0, IPPROTO_MAX)` → -EINVAL; no
///     `inetsw` entry for the type → -ESOCKTNOSUPPORT; no entry for the
///     protocol (STREAM+UDP, RAW with protocol 0, …) → -EPROTONOSUPPORT;
///     SOCK_RAW without CAP_NET_RAW → -EPERM; DGRAM+ICMP by a task with no
///     group in `net.ipv4.ping_group_range` → -EACCES.
///   - `netlink_create`: a type other than RAW/DGRAM → -ESOCKTNOSUPPORT;
///     protocol outside `[0, MAX_LINKS)` → -EPROTONOSUPPORT.
///   - `pfkey_create`: no CAP_NET_ADMIN over the network namespace →
///     -EPERM; a type other than RAW → -ESOCKTNOSUPPORT; a protocol other
///     than PF_KEY_V2 → -EPROTONOSUPPORT.
///
/// AF_INET6 registers TCP and UDP. Raw IPv6 remains unavailable until its
/// checksum and ICMPv6 filtering ABI is implemented; unlike UDP, it must not
/// be advertised as a socket whose operations cannot work.
///
/// The alternative protocols (#4092) register here too, over the
/// `narf_net::alt_proto` endpoint registry (`socket/alt.rs`):
///   - `vsock_create`: STREAM/DGRAM/SEQPACKET, protocol 0; another
///     type → -ESOCKTNOSUPPORT, another protocol → -EPROTONOSUPPORT.
///   - SCTP: SEQPACKET (one-to-many) or STREAM (one-to-one) with
///     IPPROTO_SCTP; SEQPACKET with protocol 0 resolves to SCTP,
///     the only seqpacket protocol `inetsw` registers.
///   - DCCP: DGRAM with IPPROTO_DCCP. MPTCP: STREAM with
///     IPPROTO_MPTCP.
pub(super) fn validate_socket_create(
    raw_domain: u64,
    kind: u32,
    raw_proto: u64,
    task: u64,
) -> Result<(u16, u32, u32), i64> {
    use crate::socket::{
        AF_ALG, AF_BLUETOOTH, AF_BYPASS, AF_CAN, AF_INET, AF_INET6, AF_KEY, AF_NETLINK, AF_PACKET,
        AF_UNIX, AF_VSOCK, AF_XDP, BTPROTO_BNEP, BTPROTO_HCI, BTPROTO_ISO, BTPROTO_L2CAP,
        BTPROTO_RFCOMM, BTPROTO_SCO, BT_MAX_PROTO, CAN_BCM, CAN_ISOTP, CAN_J1939, CAN_NPROTO,
        CAN_RAW, IPPROTO_DCCP, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_MPTCP, IPPROTO_SCTP, IPPROTO_TCP, IPPROTO_UDP,
        PF_KEY_V2, SOCK_DGRAM, SOCK_PACKET, SOCK_RAW, SOCK_SEQPACKET, SOCK_STREAM,
    };
    const NPROTO: i32 = 46; // AF_MAX, include/linux/socket.h
    const SOCK_MAX: u32 = 11; // SOCK_PACKET + 1, include/linux/net.h
    const IPPROTO_MAX: i32 = 263; // include/uapi/linux/in.h
    const MAX_LINKS: i32 = 32; // include/uapi/linux/netlink.h
    let family = raw_domain as i32;
    if !(0..NPROTO).contains(&family) {
        return Err(EAFNOSUPPORT);
    }
    if kind >= SOCK_MAX {
        return Err(EINVAL);
    }
    let domain = family as u16;
    let protocol = raw_proto as i32;
    // `__sock_create`: PF_INET + SOCK_PACKET is redirected to PF_PACKET
    // before the family lookup.
    let domain = if domain == AF_INET && kind == SOCK_PACKET {
        AF_PACKET
    } else {
        domain
    };
    match domain {
        AF_UNIX => {
            if protocol != 0 && protocol != AF_UNIX as i32 {
                return Err(EPROTONOSUPPORT);
            }
            match kind {
                SOCK_STREAM | SOCK_SEQPACKET | SOCK_DGRAM => Ok((domain, kind, protocol as u32)),
                // `unix_create`: "Believe it or not BSD has AF_UNIX, SOCK_RAW".
                SOCK_RAW => Ok((domain, SOCK_DGRAM, protocol as u32)),
                _ => Err(ESOCKTNOSUPPORT),
            }
        }
        AF_INET | AF_INET6 => {
            if !(0..IPPROTO_MAX).contains(&protocol) {
                return Err(EINVAL);
            }
            let protocol = protocol as u32;
            match kind {
                SOCK_STREAM => match protocol {
                    0 | IPPROTO_TCP => Ok((domain, kind, IPPROTO_TCP)),
                    IPPROTO_SCTP | IPPROTO_MPTCP => Ok((domain, kind, protocol)),
                    _ => Err(EPROTONOSUPPORT),
                },
                SOCK_SEQPACKET => match protocol {
                    0 | IPPROTO_SCTP => Ok((domain, kind, IPPROTO_SCTP)),
                    _ => Err(EPROTONOSUPPORT),
                },
                SOCK_DGRAM if domain == AF_INET6 => match protocol {
                    0 | IPPROTO_UDP => Ok((domain, kind, IPPROTO_UDP)),
                    // `ping_init_sock`, privileged or not.
                    IPPROTO_ICMPV6 if !crate::ping_group::may_open_ping_socket() => Err(EACCES),
                    IPPROTO_ICMPV6 | IPPROTO_DCCP => Ok((domain, kind, protocol)),
                    _ => Err(EPROTONOSUPPORT),
                },
                SOCK_DGRAM => match protocol {
                    0 | IPPROTO_UDP => Ok((domain, kind, IPPROTO_UDP)),
                    // `ping_init_sock`, privileged or not.
                    IPPROTO_ICMP if !crate::ping_group::may_open_ping_socket() => Err(EACCES),
                    IPPROTO_ICMP | IPPROTO_DCCP => Ok((domain, kind, protocol)),
                    _ => Err(EPROTONOSUPPORT),
                },
                SOCK_RAW => {
                    if protocol == 0 {
                        return Err(EPROTONOSUPPORT);
                    }
                    if !task_net_raw_capable(task) {
                        return Err(EPERM);
                    }
                    Ok((domain, kind, protocol))
                }
                _ => Err(ESOCKTNOSUPPORT),
            }
        }
        AF_NETLINK => {
            if kind != SOCK_RAW && kind != SOCK_DGRAM {
                return Err(ESOCKTNOSUPPORT);
            }
            if !(0..MAX_LINKS).contains(&protocol) {
                return Err(EPROTONOSUPPORT);
            }
            Ok((domain, kind, protocol as u32))
        }
        AF_ALG => {
            // `alg_create`: `crypto.af_alg_restrict = 2` disables the
            // family outright.
            if narf_filesystem::procfs::sys_crypto::af_alg_restrict() == 2 {
                return Err(EAFNOSUPPORT);
            }
            if kind != SOCK_SEQPACKET {
                return Err(ESOCKTNOSUPPORT);
            }
            if protocol != 0 {
                return Err(EPROTONOSUPPORT);
            }
            Ok((domain, kind, 0))
        }
        AF_KEY => {
            if !task_net_admin_capable(task) {
                return Err(EPERM);
            }
            if kind != SOCK_RAW {
                return Err(ESOCKTNOSUPPORT);
            }
            if protocol != PF_KEY_V2 as i32 {
                return Err(EPROTONOSUPPORT);
            }
            Ok((domain, kind, PF_KEY_V2))
        }
        AF_CAN => {
            // `can_create`: protocol at or above CAN_NPROTO
            // is -EINVAL; a reserved protocol with no
            // registered implementation (TP16, TP20, MCNET,
            // protocol 0) is -EPROTONOSUPPORT. The
            // registered protocols then check their type:
            // `raw_create` requires SOCK_RAW, the BCM /
            // ISO-TP / J1939 creates require SOCK_DGRAM.
            if !(0..CAN_NPROTO as i32).contains(&protocol) {
                return Err(EINVAL);
            }
            let want_kind = match protocol as u32 {
                CAN_RAW => SOCK_RAW,
                CAN_BCM | CAN_ISOTP | CAN_J1939 => SOCK_DGRAM,
                _ => return Err(EPROTONOSUPPORT),
            };
            if kind != want_kind {
                return Err(ESOCKTNOSUPPORT);
            }
            Ok((domain, kind, protocol as u32))
        }
        AF_PACKET => {
            // packet_create checks authority before type, and treats protocol
            // as an opaque truncated __be16 rather than validating its range.
            if !task_net_raw_capable(task) {
                return Err(EPERM);
            }
            if !matches!(kind, SOCK_DGRAM | SOCK_RAW | SOCK_PACKET) {
                return Err(ESOCKTNOSUPPORT);
            }
            Ok((domain, kind, raw_proto as u32))
        }
        AF_BLUETOOTH => {
            // `bt_sock_create`: the controllers belong to the initial network
            // namespace, and the family exists only there.
            #[cfg(feature = "container")]
            if crate::namespaces::current_net_ns(task)
                .is_some_and(|ns| ns.id() != crate::namespaces::initial_net_ns_id())
            {
                return Err(EAFNOSUPPORT);
            }
            // Protocol outside [0, BT_MAX_PROTO) → -EINVAL;
            // an unregistered protocol → -EPROTONOSUPPORT. Then the per-proto
            // `create`: `hci_sock_create` accepts only SOCK_RAW → otherwise
            // -ESOCKTNOSUPPORT. HCI, L2CAP, SCO and RFCOMM are registered;
            // BNEP and ISO are registered once the Bluetooth stack
            // installs them; CMTP, HIDP and AVDTP are not.
            if !(0..BT_MAX_PROTO).contains(&protocol) {
                return Err(EINVAL);
            }
            // Per-protocol socket-type rules (net/bluetooth/*_sock.c create):
            //   HCI    → SOCK_RAW
            //   L2CAP  → SOCK_SEQPACKET/STREAM/DGRAM/RAW
            //   RFCOMM → SOCK_STREAM
            //   SCO    → SOCK_SEQPACKET
            //   BNEP   → SOCK_RAW (bnep_sock_create)
            //   ISO    → SOCK_SEQPACKET (iso_sock_create, #4062)
            match protocol as u32 {
                BTPROTO_HCI if kind == SOCK_RAW => Ok((domain, kind, BTPROTO_HCI)),
                BTPROTO_L2CAP
                    if matches!(kind, SOCK_SEQPACKET | SOCK_STREAM | SOCK_DGRAM | SOCK_RAW) =>
                {
                    Ok((domain, kind, BTPROTO_L2CAP))
                }
                BTPROTO_RFCOMM if kind == SOCK_STREAM => Ok((domain, kind, BTPROTO_RFCOMM)),
                BTPROTO_SCO if kind == SOCK_SEQPACKET => Ok((domain, kind, BTPROTO_SCO)),
                BTPROTO_BNEP if !narf_filesystem::bluetooth::bnep_available() => {
                    Err(EPROTONOSUPPORT)
                }
                BTPROTO_BNEP if kind == SOCK_RAW => Ok((domain, kind, BTPROTO_BNEP)),
                BTPROTO_ISO if !narf_filesystem::bluetooth::bt_iso_available() => {
                    Err(EPROTONOSUPPORT)
                }
                BTPROTO_ISO if kind == SOCK_SEQPACKET => Ok((domain, kind, BTPROTO_ISO)),
                BTPROTO_HCI | BTPROTO_L2CAP | BTPROTO_RFCOMM | BTPROTO_SCO | BTPROTO_BNEP
                | BTPROTO_ISO => Err(ESOCKTNOSUPPORT),
                _ => Err(EPROTONOSUPPORT),
            }
        }
        AF_XDP => {
            if !task_net_raw_capable(task) {
                return Err(EPERM);
            }
            if kind != SOCK_RAW {
                return Err(ESOCKTNOSUPPORT);
            }
            if protocol != 0 {
                return Err(EPROTONOSUPPORT);
            }
            Ok((domain, kind, raw_proto as u32))
        }
        AF_VSOCK => {
            if protocol != 0 {
                return Err(EPROTONOSUPPORT);
            }
            match kind {
                SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET => Ok((domain, kind, 0)),
                _ => Err(ESOCKTNOSUPPORT),
            }
        }
        AF_BYPASS => {
            // The same frames and queues as AF_XDP, so the same authority.
            if !task_net_raw_capable(task) {
                return Err(EPERM);
            }
            Ok((domain, kind, raw_proto as u32))
        }
        _ => Err(EAFNOSUPPORT),
    }
}
