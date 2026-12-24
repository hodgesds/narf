// SPDX-License-Identifier: MIT OR Apache-2.0
//! CRIU sockets — `inetsk.img` / `unixsk.img` decode and the
//! socket restore plan (#4262, remainder of #4054/#4157).
//!
//! Policy, decided before any tree is built (all-or-nothing):
//!
//! - **Connected TCP refuses by name (v1 stands).** Recreating a
//!   live TCP connection needs a TCP-repair seam (sequence numbers,
//!   windows, queues — `tcp-stream.img`) that NARF does not have;
//!   silently restoring a fresh socket would corrupt the peer's
//!   view. Any TCP state other than LISTEN/CLOSE refuses, whatever
//!   the recorded ports say.
//! - **Listening/bound TCP, bound/unconnected UDP, and
//!   bound/listening unix sockets are plannable**: bind address,
//!   port, backlog, shutdown mask, `SOCK_NONBLOCK`/`SOCK_CLOEXEC`
//!   type flags, `IPV6_V6ONLY`, and (for unix) pathname/abstract
//!   name are all in the image and recreation is create+bind+
//!   listen with no peer state ([`crate::socket_exec`] executes
//!   the plan against a real OS binding).
//! - **Connected unix and connected UDP refuse by name** until
//!   peer-pair reconstruction and `sk-queues` (queued datagrams /
//!   stream bytes, not in the pinned subset) land — restoring the
//!   socket without its queue would silently drop data.
//! - A unix peer outside the image, a pathname socket deleted
//!   after bind, duplicate ids/inos, an fd whose socket entry is
//!   missing, and an ephemeral (port 0) listener whose assigned
//!   port cannot be recreated all refuse by name.
//!
//! This also tightens the slice-0 classifier contract: an INETSK
//! fd with no resolved inet head is *not* restorable (see
//! [`crate::classify_fd`]) — a missing head is a corrupt or
//! incomplete image set, not a socket to approximate.
//!
//! This module decodes and plans; [`crate::socket_exec`]
//! executes the plan (create at the exact fd, v6only, bind,
//! sockname verification, listen, recorded shutdown, reverse
//! unwind).
//!
//! Format grounding: upstream CRIU `images/sk-inet.proto`
//! (`inet_sk_entry { id = 1, ino = 2, family = 3, type = 4,
//! proto = 5, state = 6, src_port = 7, dst_port = 8, flags = 9,
//! backlog = 10, src_addr = 11, dst_addr = 12, fown = 13,
//! opts = 14, v6only = 15, ip_opts = 16, ifname = 17, ns_id = 18,
//! shutdown = 19, tcp_opts = 20, uid = 21 }`),
//! `images/sk-unix.proto` (`unix_sk_entry { id = 1, ino = 2,
//! type = 3, state = 4, flags = 5, uflags = 6, backlog = 7,
//! peer = 8, fown = 9, opts = 10, name = 11, shutdown = 12,
//! file_perms = 13, name_dir = 14, deleted = 15, ns_id = 16,
//! mnt_id = 17 }`, unix state uses the TCP state values
//! LISTEN/ESTABLISHED/CLOSE per `criu/sk-unix.c`), and
//! `sk_shutdown { NONE = 0, READ = 1, WRITE = 2, BOTH = 3 }`
//! from `images/sk-opts.proto`, checkpoint-restore/criu @
//! b4ebcc721708 (the slice-0 pin). Nothing is guessed; unknown
//! fields refuse (refuse-unknown).

use alloc::string::String;
use alloc::vec::Vec;

use crate::{
    as_bool, as_str, as_u32, expect_kind, FdType, FdinfoEntry, ImageKind, Refusal, Result, Value,
    Wire, IPPROTO_TCP, TCP_CLOSE, TCP_ESTABLISHED, TCP_LISTEN,
};

/// `IPPROTO_UDP` (Linux).
pub const IPPROTO_UDP: u32 = 17;
pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 10;
pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_SEQPACKET: u32 = 5;
/// `AF_UNIX` (Linux).
pub const AF_UNIX: u32 = 1;
/// `SOCK_NONBLOCK` type flag (Linux).
pub const SOCK_NONBLOCK: u32 = 0x800;
/// `SOCK_CLOEXEC` type flag (Linux).
pub const SOCK_CLOEXEC: u32 = 0x8_0000;
/// `SOCK_NONBLOCK` / `SOCK_CLOEXEC` bits that may ride in `type`.
const SOCK_TYPE_FLAGS: u32 = 0x800 | 0x8_0000;
/// Cap for untrusted socket input (see crate-level caps).
pub const MAX_SOCKETS: usize = 65_536;

fn unsupported(what: String) -> Refusal {
    Refusal::UnsupportedImage { what }
}

fn invalid(what: String) -> Refusal {
    Refusal::InvalidImage { what }
}

/// Wire-validate a submessage field, returning its byte length
/// (0 = empty/default options).
fn submessage(message: &'static str, field: u32, value: Value<'_>) -> Result<usize> {
    match value {
        Value::Bytes(b) => Ok(b.len()),
        _ => Err(Refusal::UnknownField { message, field }),
    }
}

/// Repeated uint32 (packed or unpacked) — address words.
fn repeated_u32(
    message: &'static str,
    field: u32,
    value: Value<'_>,
    out: &mut Vec<u32>,
) -> Result<()> {
    match value {
        Value::Varint(v) => out.push(u32::try_from(v).map_err(|_| Refusal::BadWire {
            reason: "repeated uint32 element overflows",
        })?),
        Value::Bytes(packed) => {
            let mut inner = Wire::new(packed);
            while inner.at < packed.len() {
                let v = inner.varint()?;
                out.push(u32::try_from(v).map_err(|_| Refusal::BadWire {
                    reason: "repeated uint32 element overflows",
                })?);
            }
        }
        _ => return Err(Refusal::UnknownField { message, field }),
    }
    Ok(())
}

/// One decoded `inet_sk_entry`, with the bind/peer addressing the
/// slice-0 head decode dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InetSkEntry {
    pub id: u32,
    pub ino: u32,
    pub family: u32,
    pub sock_type: u32,
    pub proto: u32,
    pub state: u32,
    pub src_port: u32,
    pub dst_port: u32,
    pub flags: u32,
    pub backlog: u32,
    /// Address words as recorded (1 for IPv4, 4 for IPv6, empty
    /// for wildcard); byte order is the executor seam's concern.
    pub src_addr: Vec<u32>,
    pub dst_addr: Vec<u32>,
    pub v6only: Option<bool>,
    pub ifname: Option<String>,
    pub ns_id: Option<u32>,
    /// `sk_shutdown` mask (0 none, 1 read, 2 write, 3 both).
    pub shutdown: u32,
    pub uid: Option<u32>,
    /// Byte lengths of the `fown`/`opts`/`ip_opts`/`tcp_opts`
    /// submessages (0 = absent or empty/default). Non-empty means
    /// recorded socket options the executor cannot yet restore;
    /// the planner refuses those by name instead of silently
    /// dropping them (#4262).
    pub fown_len: usize,
    pub opts_len: usize,
    pub ip_opts_len: usize,
    pub tcp_opts_len: usize,
}

/// Decode `inetsk.img`.
pub fn parse_inet_sk(bytes: &[u8]) -> Result<Vec<InetSkEntry>> {
    let image = expect_kind(bytes, ImageKind::InetSk)?;
    if image.entries.len() > MAX_SOCKETS {
        return Err(Refusal::TooManyEntries);
    }
    let mut out = Vec::with_capacity(image.entries.len());
    for entry in image.entries {
        let mut wire = Wire::new(entry);
        let mut e = InetSkEntry {
            id: 0,
            ino: 0,
            family: 0,
            sock_type: 0,
            proto: 0,
            state: 0,
            src_port: 0,
            dst_port: 0,
            flags: 0,
            backlog: 0,
            src_addr: Vec::new(),
            dst_addr: Vec::new(),
            v6only: None,
            ifname: None,
            ns_id: None,
            shutdown: 0,
            uid: None,
            fown_len: 0,
            opts_len: 0,
            ip_opts_len: 0,
            tcp_opts_len: 0,
        };
        let mut seen = [false; 22];
        while let Some((field, value)) = wire.next()? {
            if (1..=21).contains(&field) {
                seen[field as usize] = true;
            }
            match field {
                1 => e.id = as_u32("inet_sk_entry", field, value)?,
                2 => e.ino = as_u32("inet_sk_entry", field, value)?,
                3 => e.family = as_u32("inet_sk_entry", field, value)?,
                4 => e.sock_type = as_u32("inet_sk_entry", field, value)?,
                5 => e.proto = as_u32("inet_sk_entry", field, value)?,
                6 => e.state = as_u32("inet_sk_entry", field, value)?,
                7 => e.src_port = as_u32("inet_sk_entry", field, value)?,
                8 => e.dst_port = as_u32("inet_sk_entry", field, value)?,
                9 => e.flags = as_u32("inet_sk_entry", field, value)?,
                10 => e.backlog = as_u32("inet_sk_entry", field, value)?,
                11 => repeated_u32("inet_sk_entry", field, value, &mut e.src_addr)?,
                12 => repeated_u32("inet_sk_entry", field, value, &mut e.dst_addr)?,
                // 13 fown, 14 opts, 16 ip_opts, 20 tcp_opts:
                // submessages, wire-validated, lengths recorded.
                // Socket-options restore is an executor remainder
                // (#4262); the planner refuses a plannable socket
                // carrying non-empty options by name.
                13 => e.fown_len = submessage("inet_sk_entry", field, value)?,
                14 => e.opts_len = submessage("inet_sk_entry", field, value)?,
                16 => e.ip_opts_len = submessage("inet_sk_entry", field, value)?,
                20 => e.tcp_opts_len = submessage("inet_sk_entry", field, value)?,
                15 => e.v6only = Some(as_bool("inet_sk_entry", field, value)?),
                17 => e.ifname = Some(String::from(as_str("inet_sk_entry", field, value)?)),
                18 => e.ns_id = Some(as_u32("inet_sk_entry", field, value)?),
                19 => e.shutdown = as_u32("inet_sk_entry", field, value)?,
                21 => e.uid = Some(as_u32("inet_sk_entry", field, value)?),
                _ => {
                    return Err(Refusal::UnknownField {
                        message: "inet_sk_entry",
                        field,
                    })
                }
            }
        }
        for field in 1..=10u32 {
            if !seen[field as usize] {
                return Err(Refusal::MissingField {
                    message: "inet_sk_entry",
                    field,
                });
            }
        }
        if out
            .iter()
            .any(|s: &InetSkEntry| s.id == e.id || s.ino == e.ino)
        {
            return Err(invalid(alloc::format!(
                "inetsk image carries socket id {} / ino {} twice",
                e.id,
                e.ino
            )));
        }
        out.push(e);
    }
    Ok(out)
}

/// One decoded `unix_sk_entry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixSkEntry {
    pub id: u32,
    pub ino: u32,
    pub sock_type: u32,
    /// TCP-state values: LISTEN / ESTABLISHED / CLOSE.
    pub state: u32,
    pub flags: u32,
    pub uflags: u32,
    pub backlog: u32,
    /// Peer socket ino, 0 if none.
    pub peer: u32,
    /// Raw name bytes: empty = unnamed, leading NUL = abstract,
    /// otherwise a filesystem pathname.
    pub name: Vec<u8>,
    pub shutdown: u32,
    pub name_dir: Option<String>,
    /// Pathname unlinked after bind.
    pub deleted: bool,
    pub ns_id: Option<u32>,
    /// Byte lengths of the `fown`/`opts`/`file_perms`
    /// submessages; non-empty options/perms the executor cannot
    /// yet restore refuse by name in the planner (#4262).
    pub fown_len: usize,
    pub opts_len: usize,
    pub file_perms_len: usize,
}

/// Decode `unixsk.img`.
pub fn parse_unix_sk(bytes: &[u8]) -> Result<Vec<UnixSkEntry>> {
    let image = expect_kind(bytes, ImageKind::UnixSk)?;
    if image.entries.len() > MAX_SOCKETS {
        return Err(Refusal::TooManyEntries);
    }
    let mut out = Vec::with_capacity(image.entries.len());
    for entry in image.entries {
        let mut wire = Wire::new(entry);
        let mut e = UnixSkEntry {
            id: 0,
            ino: 0,
            sock_type: 0,
            state: 0,
            flags: 0,
            uflags: 0,
            backlog: 0,
            peer: 0,
            name: Vec::new(),
            shutdown: 0,
            name_dir: None,
            deleted: false,
            ns_id: None,
            fown_len: 0,
            opts_len: 0,
            file_perms_len: 0,
        };
        let mut seen = [false; 18];
        while let Some((field, value)) = wire.next()? {
            if (1..=17).contains(&field) {
                seen[field as usize] = true;
            }
            match field {
                1 => e.id = as_u32("unix_sk_entry", field, value)?,
                2 => e.ino = as_u32("unix_sk_entry", field, value)?,
                3 => e.sock_type = as_u32("unix_sk_entry", field, value)?,
                4 => e.state = as_u32("unix_sk_entry", field, value)?,
                5 => e.flags = as_u32("unix_sk_entry", field, value)?,
                6 => e.uflags = as_u32("unix_sk_entry", field, value)?,
                7 => e.backlog = as_u32("unix_sk_entry", field, value)?,
                8 => e.peer = as_u32("unix_sk_entry", field, value)?,
                // 9 fown, 10 opts, 13 file_perms: submessages,
                // wire-validated, lengths recorded; perms/opts
                // restore is an executor remainder (#4262) and
                // non-empty ones refuse by name in the planner.
                9 => e.fown_len = submessage("unix_sk_entry", field, value)?,
                10 => e.opts_len = submessage("unix_sk_entry", field, value)?,
                13 => e.file_perms_len = submessage("unix_sk_entry", field, value)?,
                11 => match value {
                    Value::Bytes(b) => e.name = b.to_vec(),
                    _ => {
                        return Err(Refusal::UnknownField {
                            message: "unix_sk_entry",
                            field,
                        })
                    }
                },
                12 => e.shutdown = as_u32("unix_sk_entry", field, value)?,
                14 => e.name_dir = Some(String::from(as_str("unix_sk_entry", field, value)?)),
                15 => e.deleted = as_bool("unix_sk_entry", field, value)?,
                16 => e.ns_id = Some(as_u32("unix_sk_entry", field, value)?),
                17 => {
                    as_u32("unix_sk_entry", field, value)?;
                }
                _ => {
                    return Err(Refusal::UnknownField {
                        message: "unix_sk_entry",
                        field,
                    })
                }
            }
        }
        for field in 1..=11u32 {
            if !seen[field as usize] {
                return Err(Refusal::MissingField {
                    message: "unix_sk_entry",
                    field,
                });
            }
        }
        if out
            .iter()
            .any(|s: &UnixSkEntry| s.id == e.id || s.ino == e.ino)
        {
            return Err(invalid(alloc::format!(
                "unixsk image carries socket id {} / ino {} twice",
                e.id,
                e.ino
            )));
        }
        out.push(e);
    }
    Ok(out)
}

/// What the executor will recreate for one socket fd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedSocketKind {
    TcpListener {
        family: u32,
        addr: Vec<u32>,
        port: u32,
        backlog: u32,
        shutdown: u32,
    },
    /// Bound to an address/port but never listened/connected.
    TcpBound {
        family: u32,
        addr: Vec<u32>,
        port: u32,
        shutdown: u32,
    },
    /// Created but never bound/connected.
    TcpUnconnected {
        family: u32,
        shutdown: u32,
    },
    UdpBound {
        family: u32,
        addr: Vec<u32>,
        port: u32,
        shutdown: u32,
    },
    UdpUnbound {
        family: u32,
        shutdown: u32,
    },
    UnixListener {
        sock_type: u32,
        name: Vec<u8>,
        backlog: u32,
        shutdown: u32,
    },
    /// Bound (named) but not listening/connected, or unnamed and
    /// unconnected.
    UnixBound {
        sock_type: u32,
        name: Vec<u8>,
        shutdown: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedSocket {
    pub fd: u32,
    pub id: u32,
    pub kind: PlannedSocketKind,
    /// Recorded `SOCK_NONBLOCK`/`SOCK_CLOEXEC` type flags,
    /// applied at create; dropping them would restore a
    /// socket with different blocking/exec semantics.
    pub sock_flags: u32,
    /// Recorded `IPV6_V6ONLY` for AF_INET6 inet sockets,
    /// applied before bind; `None` = not recorded (kernel
    /// default stands). Always `None` for unix sockets.
    pub v6only: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketPlan {
    pub sockets: Vec<PlannedSocket>,
}

fn check_shutdown(fd: u32, shutdown: u32) -> Result<()> {
    if shutdown > 3 {
        return Err(invalid(alloc::format!(
            "fd {fd}: sk_shutdown value {shutdown} outside NONE/READ/WRITE/BOTH"
        )));
    }
    Ok(())
}

fn base_type(fd: u32, sock_type: u32) -> Result<u32> {
    let base = sock_type & !SOCK_TYPE_FLAGS;
    if sock_type & !(SOCK_TYPE_FLAGS | 0xf) != 0 || base == 0 {
        return Err(invalid(alloc::format!(
            "fd {fd}: socket type {sock_type:#x} outside the known set"
        )));
    }
    Ok(base)
}

fn check_addr(fd: u32, family: u32, addr: &[u32], which: &str) -> Result<()> {
    let want = match family {
        AF_INET => 1,
        AF_INET6 => 4,
        other => {
            return Err(unsupported(alloc::format!(
                "fd {fd}: inet socket family {other}; only AF_INET/AF_INET6 \
                 are in this slice"
            )))
        }
    };
    if !addr.is_empty() && addr.len() != want {
        return Err(invalid(alloc::format!(
            "fd {fd}: {which} address has {} words, family {family} wants {want}",
            addr.len()
        )));
    }
    Ok(())
}

fn plan_inet(fd: u32, e: &InetSkEntry) -> Result<PlannedSocketKind> {
    check_shutdown(fd, e.shutdown)?;
    // Recorded socket options the executor cannot yet restore
    // refuse by name; recreating the socket without them would
    // silently change its semantics (reuseaddr, buffers, owner
    // signalling, IP/TCP options). Empty submessages are the
    // defaults and plan normally. Connected TCP still refuses
    // below on its own name either way.
    for (what, len) in [
        ("fown", e.fown_len),
        ("sk_opts", e.opts_len),
        ("ip_opts", e.ip_opts_len),
        ("tcp_opts", e.tcp_opts_len),
    ] {
        if len != 0 {
            return Err(unsupported(alloc::format!(
                "fd {fd}: inet socket carries {what} ({len} bytes); \
                 socket-options restore is not in this slice"
            )));
        }
    }
    // Recorded placement the planner cannot recreate must
    // refuse by name, never drop: a socket bound to a device
    // (ifname, SO_BINDTODEVICE) or living in another network
    // namespace (ns_id) restored in the caller's namespace on
    // every interface is a different socket than the image
    // recorded (#4262).
    if let Some(ifname) = &e.ifname {
        if !ifname.is_empty() {
            return Err(unsupported(alloc::format!(
                "fd {fd}: inet socket bound to device {ifname:?}; \
                 device-bound restore is not in this slice"
            )));
        }
    }
    if let Some(ns_id) = e.ns_id {
        return Err(unsupported(alloc::format!(
            "fd {fd}: inet socket in network namespace id {ns_id}; \
             namespace restore is not in this slice"
        )));
    }
    if e.v6only.is_some() && e.family != AF_INET6 {
        return Err(invalid(alloc::format!(
            "fd {fd}: v6only recorded on a non-AF_INET6 socket (family {})",
            e.family
        )));
    }
    check_addr(fd, e.family, &e.src_addr, "src")?;
    check_addr(fd, e.family, &e.dst_addr, "dst")?;
    if e.src_port > 65_535 || e.dst_port > 65_535 {
        return Err(invalid(alloc::format!(
            "fd {fd}: inet port {} -> {} outside 0..=65535",
            e.src_port,
            e.dst_port
        )));
    }
    let base = base_type(fd, e.sock_type)?;
    match e.proto {
        IPPROTO_TCP => {
            if base != SOCK_STREAM {
                return Err(invalid(alloc::format!(
                    "fd {fd}: TCP socket with type {base}, not SOCK_STREAM"
                )));
            }
            match e.state {
                TCP_LISTEN => {
                    if e.dst_addr.iter().any(|w| *w != 0) {
                        return Err(invalid(alloc::format!(
                            "fd {fd}: listening TCP socket with a peer address"
                        )));
                    }
                    if e.dst_port != 0 {
                        return Err(invalid(alloc::format!(
                            "fd {fd}: listening TCP socket with peer port {}",
                            e.dst_port
                        )));
                    }
                    if e.src_port == 0 {
                        return Err(unsupported(alloc::format!(
                            "fd {fd}: listening TCP socket on ephemeral port 0; \
                             the assigned port is not in the image and cannot \
                             be recreated"
                        )));
                    }
                    Ok(PlannedSocketKind::TcpListener {
                        family: e.family,
                        addr: e.src_addr.clone(),
                        port: e.src_port,
                        backlog: e.backlog,
                        shutdown: e.shutdown,
                    })
                }
                TCP_CLOSE if e.dst_port == 0 => {
                    if e.dst_addr.iter().any(|w| *w != 0) {
                        return Err(invalid(alloc::format!(
                            "fd {fd}: unconnected TCP socket with a peer address"
                        )));
                    }
                    // Bound-but-not-listening is real state:
                    // bind without listen recreates it exactly.
                    // A recorded address with port 0 cannot be
                    // a bound socket (bind assigns a port), so
                    // that shape is a corrupt image, not an
                    // ephemeral bind to approximate.
                    if e.src_port == 0 && e.src_addr.iter().any(|w| *w != 0) {
                        return Err(invalid(alloc::format!(
                            "fd {fd}: TCP socket with a bind address but port 0"
                        )));
                    }
                    if e.src_port != 0 {
                        Ok(PlannedSocketKind::TcpBound {
                            family: e.family,
                            addr: e.src_addr.clone(),
                            port: e.src_port,
                            shutdown: e.shutdown,
                        })
                    } else {
                        Ok(PlannedSocketKind::TcpUnconnected {
                            family: e.family,
                            shutdown: e.shutdown,
                        })
                    }
                }
                // Connected TCP refuse-by-name v1 stands: no
                // TCP-repair seam, whatever the ports claim.
                state => Err(unsupported(alloc::format!(
                    "fd {fd}: connected TCP socket (state {state}, {} -> {}); \
                     no TCP-repair seam yet",
                    e.src_port,
                    e.dst_port
                ))),
            }
        }
        IPPROTO_UDP => {
            if base != SOCK_DGRAM {
                return Err(invalid(alloc::format!(
                    "fd {fd}: UDP socket with type {base}, not SOCK_DGRAM"
                )));
            }
            let peered = e.dst_port != 0 || e.dst_addr.iter().any(|w| *w != 0);
            if peered {
                return Err(unsupported(alloc::format!(
                    "fd {fd}: connected UDP socket ({} -> {}); peer and \
                     queued datagrams (sk-queues) are not in this slice",
                    e.src_port,
                    e.dst_port
                )));
            }
            if e.src_port == 0 && e.src_addr.iter().any(|w| *w != 0) {
                // bind() assigns a port immediately; a recorded
                // address with port 0 is corrupt, and planning
                // UdpUnbound would silently drop the address.
                return Err(invalid(alloc::format!(
                    "fd {fd}: UDP socket with a bind address but port 0"
                )));
            }
            if e.src_port == 0 {
                Ok(PlannedSocketKind::UdpUnbound {
                    family: e.family,
                    shutdown: e.shutdown,
                })
            } else {
                Ok(PlannedSocketKind::UdpBound {
                    family: e.family,
                    addr: e.src_addr.clone(),
                    port: e.src_port,
                    shutdown: e.shutdown,
                })
            }
        }
        proto => Err(unsupported(alloc::format!(
            "fd {fd}: inet socket protocol {proto}; only TCP/UDP are in this slice"
        ))),
    }
}

fn plan_unix(fd: u32, e: &UnixSkEntry, all: &[UnixSkEntry]) -> Result<PlannedSocketKind> {
    check_shutdown(fd, e.shutdown)?;
    for (what, len) in [
        ("fown", e.fown_len),
        ("sk_opts", e.opts_len),
        ("file_perms", e.file_perms_len),
    ] {
        if len != 0 {
            return Err(unsupported(alloc::format!(
                "fd {fd}: unix socket carries {what} ({len} bytes); \
                 socket-options/perms restore is not in this slice"
            )));
        }
    }
    // Same rule as inet: a recorded namespace or name
    // directory the planner cannot recreate refuses by name
    // instead of rebinding the path in the wrong place.
    if let Some(ns_id) = e.ns_id {
        return Err(unsupported(alloc::format!(
            "fd {fd}: unix socket in network namespace id {ns_id}; \
             namespace restore is not in this slice"
        )));
    }
    if let Some(name_dir) = &e.name_dir {
        if !name_dir.is_empty() {
            return Err(unsupported(alloc::format!(
                "fd {fd}: unix socket name under directory {name_dir:?}; \
                 name-directory restore is not in this slice"
            )));
        }
    }
    let base = base_type(fd, e.sock_type)?;
    if !matches!(base, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) {
        return Err(unsupported(alloc::format!(
            "fd {fd}: unix socket type {base}; only stream/dgram/seqpacket \
             are in this slice"
        )));
    }
    if e.deleted && !e.name.is_empty() && e.name[0] != 0 {
        return Err(unsupported(alloc::format!(
            "fd {fd}: unix pathname socket deleted after bind ({}); \
             rebinding the path would create a different socket",
            String::from_utf8_lossy(&e.name)
        )));
    }
    // sun_path is 108 bytes including the NUL: a longer name
    // cannot be rebound as recorded. A relative pathname would
    // rebind under the restorer's cwd, a different socket.
    // Abstract names may fill all 108 sun_path bytes (no NUL
    // terminator); a pathname needs room for the terminator.
    let name_max = if e.name.first() == Some(&0) { 108 } else { 107 };
    if e.name.len() > name_max {
        return Err(invalid(alloc::format!(
            "fd {fd}: unix socket name is {} bytes, over the sun_path bound",
            e.name.len()
        )));
    }
    if !e.name.is_empty() && e.name[0] != 0 && e.name[0] != b'/' {
        return Err(unsupported(alloc::format!(
            "fd {fd}: unix pathname socket with relative name {}; \
             rebinding it would depend on the restorer cwd",
            String::from_utf8_lossy(&e.name)
        )));
    }
    match e.state {
        TCP_LISTEN => {
            if e.peer != 0 {
                return Err(invalid(alloc::format!(
                    "fd {fd}: listening unix socket naming peer ino {}",
                    e.peer
                )));
            }
            if e.name.is_empty() {
                return Err(invalid(alloc::format!(
                    "fd {fd}: listening unix socket with no name to rebind"
                )));
            }
            Ok(PlannedSocketKind::UnixListener {
                sock_type: base,
                name: e.name.clone(),
                backlog: e.backlog,
                shutdown: e.shutdown,
            })
        }
        TCP_CLOSE => {
            if e.peer != 0 {
                return Err(invalid(alloc::format!(
                    "fd {fd}: unconnected unix socket naming peer ino {}",
                    e.peer
                )));
            }
            Ok(PlannedSocketKind::UnixBound {
                sock_type: base,
                name: e.name.clone(),
                shutdown: e.shutdown,
            })
        }
        TCP_ESTABLISHED => {
            // Name the peer situation precisely; all refuse until
            // peer-pair + sk-queues land.
            if e.peer == 0 {
                Err(unsupported(alloc::format!(
                    "fd {fd}: connected unix socket with no peer in the image; \
                     peer-pair reconstruction and sk-queues are not in this slice"
                )))
            } else if all.iter().any(|s| s.ino == e.peer) {
                Err(unsupported(alloc::format!(
                    "fd {fd}: connected unix socket pair (peer ino {} in image); \
                     peer-pair reconstruction and sk-queues are not in this slice",
                    e.peer
                )))
            } else {
                Err(unsupported(alloc::format!(
                    "fd {fd}: connected unix socket whose peer ino {} is \
                     outside the image; the peer cannot be recreated",
                    e.peer
                )))
            }
        }
        state => Err(invalid(alloc::format!(
            "fd {fd}: unix socket state {state} outside LISTEN/ESTABLISHED/CLOSE"
        ))),
    }
}

/// Build the socket restore plan over an fd table, or refuse
/// naming the first socket outside the slice. Non-socket fds are
/// other slices' business and are skipped here; socket fds whose
/// entry is missing refuse (never approximated).
pub fn plan_sockets(
    fdinfo: &[FdinfoEntry],
    inet: &[InetSkEntry],
    unix: &[UnixSkEntry],
) -> Result<SocketPlan> {
    let mut sockets = Vec::new();
    let mut seen_fds: Vec<u32> = Vec::new();
    for entry in fdinfo {
        // Duplicate fd numbers refuse across every fd type, not
        // only socket-vs-socket: a REG entry and a socket entry
        // at one fd would clobber each other at restore.
        if seen_fds.contains(&entry.fd) {
            return Err(invalid(alloc::format!(
                "fd {} appears twice in fdinfo",
                entry.fd
            )));
        }
        seen_fds.push(entry.fd);
        // One socket id at two fds is a dup()ed open description;
        // planning it twice would bind/listen twice. Dup-fd
        // restore is a later slice, refused by name here.
        if matches!(entry.fd_type, FdType::InetSk | FdType::UnixSk)
            && sockets.iter().any(|s: &PlannedSocket| s.id == entry.id)
        {
            return Err(unsupported(alloc::format!(
                "fd {}: socket id {} already planned at another fd \
                 (dup fd); dup-fd restore is not in this slice",
                entry.fd,
                entry.id
            )));
        }
        let (kind, sock_flags, v6only) = match entry.fd_type {
            FdType::InetSk => {
                let e = inet.iter().find(|s| s.id == entry.id).ok_or_else(|| {
                    invalid(alloc::format!(
                        "fd {}: INETSK id {} has no inet_sk_entry in the image set",
                        entry.fd,
                        entry.id
                    ))
                })?;
                (
                    plan_inet(entry.fd, e)?,
                    e.sock_type & SOCK_TYPE_FLAGS,
                    e.v6only,
                )
            }
            FdType::UnixSk => {
                let e = unix.iter().find(|s| s.id == entry.id).ok_or_else(|| {
                    invalid(alloc::format!(
                        "fd {}: UNIXSK id {} has no unix_sk_entry in the image set",
                        entry.fd,
                        entry.id
                    ))
                })?;
                (
                    plan_unix(entry.fd, e, unix)?,
                    e.sock_type & SOCK_TYPE_FLAGS,
                    None,
                )
            }
            _ => continue,
        };
        sockets.push(PlannedSocket {
            fd: entry.fd,
            id: entry.id,
            kind,
            sock_flags,
            v6only,
        });
    }
    Ok(SocketPlan { sockets })
}

/// Why an inet socket image cannot be recreated, named so the
/// restore log says exactly which peer state would be lost
/// (#4054). Connected TCP is the standing v1 refusal: without
/// a TCP-repair seam (sequence numbers, windows, queues from
/// `tcp-stream.img`) a recreated socket would corrupt the
/// peer's view, so it refuses by name whatever the ports say.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InetRefusal {
    /// TCP in a state other than LISTEN/CLOSE, or with a peer
    /// destination recorded: a live connection.
    ConnectedTcp,
    /// UDP with a peer destination recorded: connected UDP,
    /// whose queued datagrams are not in the pinned subset.
    ConnectedUdp,
    /// A protocol/family pair outside the pinned subset.
    UnsupportedProto,
}

impl InetRefusal {
    pub const fn name(self) -> &'static str {
        match self {
            InetRefusal::ConnectedTcp => {
                "connected TCP socket (no TCP-repair seam; tcp-stream.img not restored)"
            }
            InetRefusal::ConnectedUdp => "connected UDP socket (peer queue not restored)",
            InetRefusal::UnsupportedProto => "inet socket protocol outside the pinned subset",
        }
    }
}

/// Classify one decoded `inet_sk_entry` before planning:
/// `None` means plannable (listening TCP, unconnected UDP),
/// `Some(refusal)` names why it must not be recreated. A peer
/// destination (`dst_port != 0`) on TCP refuses even if the
/// recorded state claims LISTEN/CLOSE — the image is then
/// inconsistent, and approximating it would drop peer state.
pub fn inet_socket_refusal(entry: &InetSkEntry) -> Option<InetRefusal> {
    if entry.family != AF_INET && entry.family != AF_INET6 {
        return Some(InetRefusal::UnsupportedProto);
    }
    match entry.proto {
        IPPROTO_TCP => {
            if entry.state != TCP_LISTEN && entry.state != TCP_CLOSE {
                return Some(InetRefusal::ConnectedTcp);
            }
            if entry.dst_port != 0 {
                return Some(InetRefusal::ConnectedTcp);
            }
            None
        }
        IPPROTO_UDP => {
            if entry.dst_port != 0 {
                return Some(InetRefusal::ConnectedUdp);
            }
            None
        }
        _ => Some(InetRefusal::UnsupportedProto),
    }
}

#[cfg(test)]
mod w2l5_connected_tcp_tests {
    use super::*;

    fn entry(proto: u32, state: u32, dst_port: u32) -> InetSkEntry {
        InetSkEntry {
            id: 1,
            ino: 2,
            family: AF_INET,
            sock_type: SOCK_STREAM,
            proto,
            state,
            src_port: 8080,
            dst_port,
            flags: 0,
            backlog: 128,
            src_addr: Vec::new(),
            dst_addr: Vec::new(),
            v6only: None,
            ifname: None,
            ns_id: None,
            shutdown: 0,
            uid: None,
            fown_len: 0,
            opts_len: 0,
            ip_opts_len: 0,
            tcp_opts_len: 0,
        }
    }

    #[test]
    fn connected_tcp_refuses_by_name() {
        let e = entry(IPPROTO_TCP, TCP_ESTABLISHED, 443);
        assert_eq!(inet_socket_refusal(&e), Some(InetRefusal::ConnectedTcp));
        assert!(InetRefusal::ConnectedTcp.name().contains("connected TCP"));
        // Peer recorded under a LISTEN claim still refuses.
        let e = entry(IPPROTO_TCP, TCP_LISTEN, 443);
        assert_eq!(inet_socket_refusal(&e), Some(InetRefusal::ConnectedTcp));
    }

    fn fdinfo(id: u32, fd: u32) -> FdinfoEntry {
        FdinfoEntry {
            id,
            flags: 0,
            fd_type: FdType::InetSk,
            fd,
        }
    }

    #[test]
    fn bound_tcp_plans_with_flags_and_v6only_carried() {
        // Bound-but-not-listening TCP is plannable (bind, no
        // listen), and the recorded type flags / v6only reach
        // the executor instead of being dropped.
        let mut e = entry(IPPROTO_TCP, TCP_CLOSE, 0);
        e.family = AF_INET6;
        e.sock_type = SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC;
        e.src_addr = alloc::vec![0, 0, 0, 0x0100_0000];
        e.v6only = Some(true);
        let plan = plan_sockets(&[fdinfo(1, 5)], &[e], &[]).expect("bound tcp plans");
        assert_eq!(plan.sockets.len(), 1);
        assert!(matches!(
            plan.sockets[0].kind,
            PlannedSocketKind::TcpBound { port: 8080, .. }
        ));
        assert_eq!(plan.sockets[0].sock_flags, SOCK_NONBLOCK | SOCK_CLOEXEC);
        assert_eq!(plan.sockets[0].v6only, Some(true));
    }

    #[test]
    fn address_with_port_zero_refuses_instead_of_dropping() {
        for proto in [IPPROTO_TCP, IPPROTO_UDP] {
            let mut e = entry(proto, TCP_CLOSE, 0);
            e.sock_type = if proto == IPPROTO_TCP {
                SOCK_STREAM
            } else {
                SOCK_DGRAM
            };
            e.src_port = 0;
            e.src_addr = alloc::vec![0x0100_007f];
            let err =
                plan_sockets(&[fdinfo(1, 5)], &[e], &[]).expect_err("addr with port 0 refuses");
            assert!(alloc::format!("{err}").contains("port 0"), "{err}");
        }
    }

    #[test]
    fn listener_and_unconnected_udp_are_plannable() {
        assert_eq!(
            inet_socket_refusal(&entry(IPPROTO_TCP, TCP_LISTEN, 0)),
            None
        );
        assert_eq!(inet_socket_refusal(&entry(IPPROTO_UDP, TCP_CLOSE, 0)), None);
        assert_eq!(
            inet_socket_refusal(&entry(IPPROTO_UDP, TCP_CLOSE, 53)),
            Some(InetRefusal::ConnectedUdp)
        );
    }
}
