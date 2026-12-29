// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — `SO_TIMESTAMPING` on inet sockets
//! (`syscall_abi/tstamp`): the option (`sock_set_timestamping`,
//! `sk_getsockopt`), a send's `SO_TIMESTAMPING` / `SCM_TS_OPT_ID` control
//! messages (`__sock_cmsg_send`), the transmit reports on the error queue
//! (`__skb_tstamp_tx`, `ip_recv_error`) for UDP and TCP over loopback, and
//! the receive timestamps (`__sock_recv_timestamp`). Expected values are
//! Linux 7.4's.
use crate::abi_test_support::*;

const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOL_SOCKET: u64 = 1;
const SO_TIMESTAMPING_OLD: u64 = 37;
const SO_TIMESTAMPING_NEW: u64 = 65;
const SCM_TS_OPT_ID: i32 = 81;
const MSG_ERRQUEUE: u64 = 0x2000;
const EINVAL: i64 = -22;
const EAGAIN: i64 = -11;
const EOPNOTSUPP: i64 = -95;

const TX_SOFTWARE: u32 = 1 << 1;
const RX_SOFTWARE: u32 = 1 << 3;
const SOFTWARE: u32 = 1 << 4;
const OPT_ID: u32 = 1 << 7;
const TX_SCHED: u32 = 1 << 8;
const TX_ACK: u32 = 1 << 9;
const OPT_TSONLY: u32 = 1 << 11;
const OPT_STATS: u32 = 1 << 12;
const BIND_PHC: u32 = 1 << 15;

const LO: [u8; 4] = [127, 0, 0, 1];

struct Fd(u64);

impl Drop for Fd {
    fn drop(&mut self) {
        let _ = call(Syscall::Close.raw(), a0(self.0));
    }
}

fn open(kind: u64) -> Result<Fd, &'static str> {
    match call(
        Syscall::SocketOpen.raw(),
        a2(AF_INET, kind | SOCK_NONBLOCK, 0),
    ) {
        Some(fd) if fd >= 0 => Ok(Fd(fd as u64)),
        _ => Err("socket(AF_INET) failed"),
    }
}

fn sa(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip);
    b
}

fn bind(fd: &Fd, port: u16) -> Result<(), &'static str> {
    let a = sa(LO, port);
    match call(Syscall::SocketBind.raw(), a2(fd.0, a.as_ptr() as u64, 16)) {
        Some(0) => Ok(()),
        _ => Err("bind failed"),
    }
}

fn setsockopt(fd: &Fd, name: u64, val: &[u8]) -> Option<i64> {
    call(
        Syscall::SocketSetSockOpt.raw(),
        a4(
            fd.0,
            SOL_SOCKET,
            name,
            val.as_ptr() as u64,
            val.len() as u64,
        ),
    )
}

fn set_ts(fd: &Fd, flags: u32) -> Option<i64> {
    setsockopt(fd, SO_TIMESTAMPING_OLD, &flags.to_ne_bytes())
}

fn getsockopt(fd: &Fd, name: u64) -> (Option<i64>, [u8; 8], i32) {
    let mut out = [0xAAu8; 8];
    let mut len = 8i32.to_ne_bytes();
    let r = call(
        Syscall::SocketGetSockOpt.raw(),
        a4(
            fd.0,
            SOL_SOCKET,
            name,
            out.as_mut_ptr() as u64,
            len.as_mut_ptr() as u64,
        ),
    );
    (r, out, i32::from_ne_bytes(len))
}

/// `sendmsg` of `buf` to `to` with a control buffer.
fn sendmsg(fd: &Fd, buf: &[u8], to: Option<[u8; 16]>, control: &[u8]) -> Option<i64> {
    let mut iov = [0u8; 16];
    iov[..8].copy_from_slice(&(buf.as_ptr() as u64).to_ne_bytes());
    iov[8..].copy_from_slice(&(buf.len() as u64).to_ne_bytes());
    let name = to.unwrap_or([0; 16]);
    let mut hdr = [0u8; 56];
    if to.is_some() {
        hdr[0..8].copy_from_slice(&(name.as_ptr() as u64).to_ne_bytes());
        hdr[8..12].copy_from_slice(&16u32.to_ne_bytes());
    }
    hdr[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
    hdr[24..32].copy_from_slice(&1u64.to_ne_bytes());
    if !control.is_empty() {
        hdr[32..40].copy_from_slice(&(control.as_ptr() as u64).to_ne_bytes());
        hdr[40..48].copy_from_slice(&(control.len() as u64).to_ne_bytes());
    }
    call(
        Syscall::SocketSendMsg.raw(),
        a2(fd.0, hdr.as_ptr() as u64, 0),
    )
}

/// One `cmsghdr` + payload, `CMSG_SPACE`-padded.
fn cmsg(level: i32, kind: i32, data: &[u8]) -> alloc::vec::Vec<u8> {
    let mut v = alloc::vec::Vec::new();
    v.extend_from_slice(&((16 + data.len()) as u64).to_ne_bytes());
    v.extend_from_slice(&level.to_ne_bytes());
    v.extend_from_slice(&kind.to_ne_bytes());
    v.extend_from_slice(data);
    v.resize(v.len().next_multiple_of(8), 0);
    v
}

/// The outcome of one `recvmsg`.
struct Msg {
    ret: i64,
    flags: u32,
    namelen: u32,
    cmsgs: alloc::vec::Vec<(i32, i32, alloc::vec::Vec<u8>)>,
}

fn recvmsg(fd: &Fd, buf: &mut [u8], flags: u64) -> Result<Msg, &'static str> {
    let mut name = [0u8; 32];
    let mut control = [0u8; 512];
    let mut iov = [0u8; 16];
    iov[..8].copy_from_slice(&(buf.as_mut_ptr() as u64).to_ne_bytes());
    iov[8..].copy_from_slice(&(buf.len() as u64).to_ne_bytes());
    let mut hdr = [0u8; 56];
    hdr[0..8].copy_from_slice(&(name.as_mut_ptr() as u64).to_ne_bytes());
    hdr[8..12].copy_from_slice(&32u32.to_ne_bytes());
    hdr[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
    hdr[24..32].copy_from_slice(&1u64.to_ne_bytes());
    hdr[32..40].copy_from_slice(&(control.as_mut_ptr() as u64).to_ne_bytes());
    hdr[40..48].copy_from_slice(&(control.len() as u64).to_ne_bytes());
    let ret = call(
        Syscall::SocketRecvMsg.raw(),
        a2(fd.0, hdr.as_mut_ptr() as u64, flags),
    )
    .ok_or("recvmsg status")?;
    let controllen = u64::from_ne_bytes(hdr[40..48].try_into().unwrap()) as usize;
    let mut cmsgs = alloc::vec::Vec::new();
    let mut off = 0usize;
    let end = controllen.min(control.len());
    while off + 16 <= end {
        let len = u64::from_ne_bytes(control[off..off + 8].try_into().unwrap()) as usize;
        if len < 16 || off + len > end {
            break;
        }
        let level = i32::from_ne_bytes(control[off + 8..off + 12].try_into().unwrap());
        let kind = i32::from_ne_bytes(control[off + 12..off + 16].try_into().unwrap());
        cmsgs.push((level, kind, control[off + 16..off + len].to_vec()));
        off += len.next_multiple_of(8);
    }
    Ok(Msg {
        ret,
        flags: u32::from_ne_bytes(hdr[48..52].try_into().unwrap()),
        namelen: u32::from_ne_bytes(hdr[8..12].try_into().unwrap()),
        cmsgs,
    })
}

/// A timestamp report's `(ee_info, ee_data, software ts[0] seconds)`, after
/// checking its `SCM_TIMESTAMPING` + `IP_RECVERR` shape.
fn report(m: &Msg) -> Result<(u32, u32, i64), &'static str> {
    if m.flags & MSG_ERRQUEUE as u32 == 0 || m.namelen != 0 {
        return Err("an error-queue read lacks MSG_ERRQUEUE or names an address");
    }
    let (Some(ts), Some(ee)) = (
        m.cmsgs.iter().find(|c| (c.0, c.1) == (1, 37)),
        m.cmsgs.iter().find(|c| (c.0, c.1) == (0, 11)),
    ) else {
        return Err("no SCM_TIMESTAMPING / IP_RECVERR pair");
    };
    if ts.2.len() != 48 || ee.2.len() != 32 {
        return Err("SCM_TIMESTAMPING or IP_RECVERR has the wrong size");
    }
    let u32_at = |o: usize| u32::from_ne_bytes(ee.2[o..o + 4].try_into().unwrap());
    if u32_at(0) != 42 || ee.2[4] != 4 {
        return Err("sock_extended_err is not ENOMSG / SO_EE_ORIGIN_TIMESTAMPING");
    }
    let secs = i64::from_ne_bytes(ts.2[0..8].try_into().unwrap());
    Ok((u32_at(8), u32_at(12), secs))
}

/// The attribute `kind` of the statistics in `m` (`SCM_TIMESTAMPING_OPT_STATS`).
fn stat(m: &Msg, kind: u16) -> Option<alloc::vec::Vec<u8>> {
    let stats = m.cmsgs.iter().find(|c| (c.0, c.1) == (1, 54))?;
    let mut rest = &stats.2[..];
    while let [a, b, c, d, ..] = *rest {
        let len = usize::from(u16::from_ne_bytes([a, b]));
        if u16::from_ne_bytes([c, d]) == kind {
            return rest.get(4..len).map(<[u8]>::to_vec);
        }
        rest = rest.get(len.next_multiple_of(4)..)?;
    }
    None
}

/// `sock_set_timestamping` through `setsockopt`: unknown bits are EINVAL,
/// `BIND_PHC` on an unbound socket EOPNOTSUPP, `OPT_ID` on an unconnected
/// TCP socket EINVAL; `getsockopt` returns `struct so_timestamping`, and
/// only to the option that set it for `SO_TIMESTAMPING_NEW`.
fn smoke_abi_tstamp_option_rules() -> TestResult {
    with_setup(|| {
        let udp = open(SOCK_DGRAM)?;
        if set_ts(&udp, 1 << 19) != Some(EINVAL) {
            return Err("an unknown SOF_TIMESTAMPING bit was accepted");
        }
        let mut phc = [0u8; 8];
        phc[..4].copy_from_slice(&BIND_PHC.to_ne_bytes());
        if setsockopt(&udp, SO_TIMESTAMPING_OLD, &phc) != Some(EOPNOTSUPP) {
            return Err("BIND_PHC on an unbound socket is not EOPNOTSUPP");
        }
        let on = OPT_ID | TX_SOFTWARE | SOFTWARE;
        if set_ts(&udp, on) != Some(0) {
            return Err("setsockopt(SO_TIMESTAMPING) failed");
        }
        let (r, v, len) = getsockopt(&udp, SO_TIMESTAMPING_OLD);
        if r != Some(0) || len != 8 || v[..4] != on.to_ne_bytes() || v[4..] != [0; 4] {
            return Err("getsockopt(SO_TIMESTAMPING_OLD) is not the flags + bind_phc 0");
        }
        let (_, v, _) = getsockopt(&udp, SO_TIMESTAMPING_NEW);
        if v != [0; 8] {
            return Err("SO_TIMESTAMPING_NEW returned flags set through _OLD");
        }
        let tcp = open(SOCK_STREAM)?;
        if set_ts(&tcp, OPT_ID) != Some(EINVAL) {
            return Err("OPT_ID on an unconnected TCP socket was accepted");
        }
        if set_ts(&tcp, TX_SOFTWARE) != Some(0) {
            return Err("SO_TIMESTAMPING on a TCP socket failed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tstamp", smoke_abi_tstamp_option_rules);

/// UDP over loopback: `lo` stamps each datagram when it enters the qdisc
/// (`SCM_TSTAMP_SCHED`) and when `loopback_xmit` takes it
/// (`SCM_TSTAMP_SND`); with `OPT_ID` each datagram's key counts from 0;
/// `OPT_TSONLY` reports carry no bytes, the others the frame from its
/// Ethernet header.
fn smoke_abi_tstamp_udp_loopback_reports() -> TestResult {
    with_setup(|| {
        let rx = open(SOCK_DGRAM)?;
        bind(&rx, 47210)?;
        let tx = open(SOCK_DGRAM)?;
        if set_ts(&tx, TX_SCHED | TX_SOFTWARE | SOFTWARE | OPT_ID | OPT_TSONLY) != Some(0) {
            return Err("setsockopt(SO_TIMESTAMPING) failed");
        }
        let to = sa(LO, 47210);
        for _ in 0..2 {
            if sendmsg(&tx, b"hello", Some(to), &[]) != Some(5) {
                return Err("sendmsg failed");
            }
        }
        let mut buf = [0u8; 128];
        let mut seen = alloc::vec::Vec::new();
        for _ in 0..4 {
            let m = recvmsg(&tx, &mut buf, MSG_ERRQUEUE)?;
            if m.ret != 0 {
                return Err("an OPT_TSONLY report carried bytes");
            }
            let (info, key, secs) = report(&m)?;
            if secs == 0 {
                return Err("no software timestamp");
            }
            seen.push((info, key));
        }
        if seen != [(1, 0), (0, 0), (1, 1), (0, 1)] {
            return Err("the reports are not SCHED/SND with keys 0, 1");
        }
        if recvmsg(&tx, &mut buf, MSG_ERRQUEUE)?.ret != EAGAIN {
            return Err("more reports than timestamps");
        }
        // Without OPT_TSONLY the report is the looped frame.
        if set_ts(&tx, TX_SOFTWARE | SOFTWARE) != Some(0) {
            return Err("setsockopt(SO_TIMESTAMPING) failed");
        }
        sendmsg(&tx, b"hello", Some(to), &[]);
        let m = recvmsg(&tx, &mut buf, MSG_ERRQUEUE)?;
        if m.ret != 14 + 20 + 8 + 5 || &buf[42..47] != b"hello" {
            return Err("the report is not Ethernet + IPv4 + UDP + payload");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tstamp", smoke_abi_tstamp_udp_loopback_reports);

/// `__sock_cmsg_send`: an `SO_TIMESTAMPING` record turns on this send's
/// record flags alone; `SCM_TS_OPT_ID` names the send's key; a record flag
/// outside `SOF_TIMESTAMPING_TX_RECORD_MASK` is EINVAL.
fn smoke_abi_tstamp_send_cmsgs() -> TestResult {
    with_setup(|| {
        let rx = open(SOCK_DGRAM)?;
        bind(&rx, 47211)?;
        let tx = open(SOCK_DGRAM)?;
        set_ts(&tx, SOFTWARE | OPT_ID | OPT_TSONLY);
        let to = sa(LO, 47211);
        let mut buf = [0u8; 64];
        sendmsg(&tx, b"x", Some(to), &[]);
        if recvmsg(&tx, &mut buf, MSG_ERRQUEUE)?.ret != EAGAIN {
            return Err("a send without record flags was stamped");
        }
        let mut control = cmsg(1, 37, &TX_SOFTWARE.to_ne_bytes());
        control.extend_from_slice(&cmsg(1, SCM_TS_OPT_ID, &99u32.to_ne_bytes()));
        if sendmsg(&tx, b"x", Some(to), &control) != Some(1) {
            return Err("sendmsg with SO_TIMESTAMPING + SCM_TS_OPT_ID failed");
        }
        let (info, key, _) = report(&recvmsg(&tx, &mut buf, MSG_ERRQUEUE)?)?;
        if (info, key) != (0, 99) {
            return Err("the cmsg request is not SND with key 99");
        }
        if recvmsg(&tx, &mut buf, MSG_ERRQUEUE)?.ret != EAGAIN {
            return Err("the control message's flags outlived its send");
        }
        let bad = cmsg(1, 37, &SOFTWARE.to_ne_bytes());
        if sendmsg(&tx, b"x", Some(to), &bad) != Some(EINVAL) {
            return Err("a non-record flag in the cmsg was accepted");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tstamp", smoke_abi_tstamp_send_cmsgs);

/// `__sock_recv_timestamp` for a received datagram: `SOFTWARE |
/// RX_SOFTWARE` reports `SCM_TIMESTAMPING` with the arrival time in
/// `ts[0]`.
fn smoke_abi_tstamp_udp_receive() -> TestResult {
    with_setup(|| {
        let rx = open(SOCK_DGRAM)?;
        bind(&rx, 47212)?;
        set_ts(&rx, SOFTWARE | RX_SOFTWARE);
        let tx = open(SOCK_DGRAM)?;
        sendmsg(&tx, b"ping", Some(sa(LO, 47212)), &[]);
        let mut buf = [0u8; 16];
        let m = recvmsg(&rx, &mut buf, 0)?;
        let Some(ts) = m.cmsgs.iter().find(|c| (c.0, c.1) == (1, 37)) else {
            return Err("no SCM_TIMESTAMPING on a received datagram");
        };
        if m.ret != 4 || i64::from_ne_bytes(ts.2[0..8].try_into().unwrap()) == 0 {
            return Err("SCM_TIMESTAMPING ts[0] is empty");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tstamp", smoke_abi_tstamp_udp_receive);

/// TCP over loopback: `tcp_tx_timestamp` keys the request on the send's
/// last byte; `OPT_ID` counts from `snd_una` at the setsockopt, so a
/// 10-byte send reports key 9 — once for `SCM_TSTAMP_SND`, once for
/// `SCM_TSTAMP_ACK` — and `recvmsg(MSG_ERRQUEUE)` reaches it on a stream.
fn smoke_abi_tstamp_tcp_loopback_send_and_ack() -> TestResult {
    with_setup(|| {
        let listener = open(SOCK_STREAM)?;
        bind(&listener, 47213)?;
        if call(Syscall::SocketListen.raw(), a1(listener.0, 4)) != Some(0) {
            return Err("listen failed");
        }
        let client = open(SOCK_STREAM)?;
        let to = sa(LO, 47213);
        let _ = call(
            Syscall::SocketConnect.raw(),
            a2(client.0, to.as_ptr() as u64, 16),
        );
        let accepted = call(Syscall::SocketAccept.raw(), a2(listener.0, 0, 0))
            .filter(|fd| *fd >= 0)
            .map(|fd| Fd(fd as u64))
            .ok_or("accept failed")?;
        if set_ts(
            &client,
            TX_SOFTWARE | TX_ACK | SOFTWARE | OPT_ID | OPT_TSONLY | OPT_STATS,
        ) != Some(0)
        {
            return Err("SO_TIMESTAMPING with OPT_ID on a connected socket failed");
        }
        if sendmsg(&client, b"0123456789", None, &[]) != Some(10) {
            return Err("send failed");
        }
        let mut buf = [0u8; 64];
        let sent = recvmsg(&client, &mut buf, MSG_ERRQUEUE)?;
        let acked = recvmsg(&client, &mut buf, MSG_ERRQUEUE)?;
        let (snd, ack) = (report(&sent)?, report(&acked)?);
        if (snd.0, snd.1, ack.0, ack.1) != (0, 9, 2, 9) {
            return Err("the reports are not SND then ACK with key 9");
        }
        // TCP_NLA_BYTES_SENT, TCP_NLA_EDT and TCP_NLA_TTL.
        let ten = Some(10u64.to_ne_bytes().to_vec());
        if stat(&sent, 18) != ten || stat(&acked, 18) != ten {
            return Err("the reports do not have the statistics of the connection");
        }
        if stat(&sent, 25).is_none_or(|edt| edt == [0; 8]) || stat(&sent, 25) != stat(&acked, 25) {
            return Err("the reports do not tell when the segment left");
        }
        if stat(&sent, 26).is_some() || stat(&acked, 26) != Some(alloc::vec![64]) {
            return Err("the report about the ACK alone does not tell its TTL");
        }
        // It is the TTL of the socket that sends the ACK (`IP_TTL`).
        let ttl = 9i32.to_ne_bytes();
        let set = SyscallArgs {
            arg0: accepted.0,
            arg2: 2,
            arg3: ttl.as_ptr() as u64,
            arg4: 4,
            ..SyscallArgs::default()
        };
        if call(Syscall::SocketSetSockOpt.raw(), set) != Some(0)
            || sendmsg(&client, b"0123456789", None, &[]) != Some(10)
        {
            return Err("IP_TTL of the other end or a second send failed");
        }
        let _ = recvmsg(&client, &mut buf, MSG_ERRQUEUE)?;
        let acked = recvmsg(&client, &mut buf, MSG_ERRQUEUE)?;
        if stat(&acked, 26) != Some(alloc::vec![9]) {
            return Err("the TTL of the ACK is not that of the other socket");
        }
        let mut data = [0u8; 16];
        let m = recvmsg(&accepted, &mut data, 0)?;
        // Of both sends, as many as there is room for.
        if m.ret != 16 {
            return Err("the peer did not receive the bytes");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/tstamp",
    smoke_abi_tstamp_tcp_loopback_send_and_ack
);
