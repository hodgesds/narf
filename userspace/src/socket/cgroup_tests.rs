// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.1-rc5): net/unix/af_unix.c (unix_create1,
// unix_stream_sendmsg, unix_dgram_sendmsg), mm/memcontrol.c
// Linux kernel credits: see LICENSES.md.

//! The memory of a queued AF_UNIX message is charged to the memory cgroup of
//! the task that sent it.

use alloc::sync::Arc;
use alloc::vec;

use crate::abi_test_support::*;
use crate::socket::{
    SockAddr, SockError, SocketFile, SocketOp, SocketOpResult, AF_UNIX, SOCK_DGRAM, SOCK_SEQPACKET,
    SOCK_STREAM,
};

const GROUP: &[u8] = b"/sys/fs/cgroup/t_sockmem\0";
const CONTROL: &[u8] = b"/sys/fs/cgroup/cgroup.subtree_control\0";
const CURRENT: &[u8] = b"/sys/fs/cgroup/t_sockmem/memory.current\0";
const MAX: &[u8] = b"/sys/fs/cgroup/t_sockmem/memory.max\0";

fn check(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(msg)
}

fn write_file(path: &[u8], text: &[u8]) -> Result<(), &'static str> {
    let fd = call_open(path.as_ptr() as u64, u64::from(crate::fd::O_WRONLY))
        .filter(|fd| *fd >= 0)
        .ok_or("opening a cgroup file for writing failed")?;
    let written = call(
        Syscall::Write.raw(),
        a2(fd as u64, text.as_ptr() as u64, text.len() as u64),
    );
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    check(
        written == Some(text.len() as i64),
        "writing a cgroup file failed",
    )
}

/// `memory.current` of the test cgroup.
fn current() -> Result<usize, &'static str> {
    let fd = call_open(CURRENT.as_ptr() as u64, u64::from(crate::fd::O_RDONLY))
        .filter(|fd| *fd >= 0)
        .ok_or("opening memory.current failed")?;
    let mut buf = [0u8; 32];
    let read = call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
    );
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    let len = read
        .filter(|len| *len > 0)
        .ok_or("reading memory.current failed")? as usize;
    core::str::from_utf8(&buf[..len])
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .ok_or("memory.current did not hold a number")
}

/// Send as the task in the test cgroup. All else here is done by no task.
fn send(socket: &Arc<SocketFile>, buf: &[u8], addr: Option<&SockAddr>) -> Result<u64, SockError> {
    narf_memory::install_cgroup_pid_provider(|| Some(FAKE_TASK));
    let sent = socket.dispatch_op(SocketOp::Send {
        buf,
        flags: 0,
        addr: addr.cloned(),
    });
    narf_memory::install_cgroup_pid_provider(|| None);
    match sent {
        SocketOpResult::Ok(n) => Ok(n),
        SocketOpResult::Err(error) => Err(error),
        _ => Err(SockError::InvalidArg),
    }
}

fn receive(socket: &Arc<SocketFile>, buf: &mut [u8]) -> Result<usize, SockError> {
    match socket.dispatch_op(SocketOp::Recv { buf, flags: 0 }) {
        SocketOpResult::Received { n, .. } => Ok(n),
        SocketOpResult::Err(error) => Err(error),
        _ => Err(SockError::InvalidArg),
    }
}

/// `from` sends to `to`: charged while it waits, given back when it is
/// received, and refused with nothing queued when the cgroup has no memory.
fn charged_while_queued(
    from: &Arc<SocketFile>,
    to: &Arc<SocketFile>,
    addr: Option<&SockAddr>,
) -> Result<(), &'static str> {
    const LEN: usize = 10_000;
    // What a pair may keep for the next message.
    const KEPT: usize = 8192;
    let before = current()?;
    let mut buf = vec![0x5au8; LEN];
    check(
        send(from, &buf, addr).ok() == Some(LEN as u64),
        "a message was not sent below memory.max",
    )?;
    check(
        current()? >= before + LEN,
        "a queued message is not charged to the cgroup of its sender",
    )?;
    check(
        receive(to, &mut buf).ok() == Some(LEN),
        "the message was not received whole",
    )?;
    let after = current()?;
    check(
        after <= before + KEPT,
        "a received message is still charged to the cgroup",
    )?;
    write_file(MAX, b"0")?;
    let refused = send(from, &buf, addr);
    write_file(MAX, b"max")?;
    check(
        refused == Err(SockError::NoBufs),
        "a message past memory.max is not ENOBUFS",
    )?;
    check(
        receive(to, &mut buf) == Err(SockError::WouldBlock) && current()? == after,
        "a refused message was queued or stayed charged",
    )
}

fn unix_messages() -> Result<(), &'static str> {
    let before = current()?;
    for kind in [SOCK_STREAM, SOCK_SEQPACKET, SOCK_DGRAM] {
        let (a, b) = SocketFile::unix_pair(kind);
        charged_while_queued(&a, &b, None)?;
        // What nobody receives goes with the sockets.
        check(send(&a, b"x", None) == Ok(1), "a small message failed")?;
        drop((a, b));
        check(
            current()? == before,
            "a closed pair stayed charged to the cgroup",
        )?;
    }

    // A stream sends as much as there is memory for.
    let (a, b) = SocketFile::unix_pair(SOCK_STREAM);
    write_file(MAX, b"65536")?;
    let sent = send(&a, &vec![0u8; 100_000], None);
    write_file(MAX, b"max")?;
    check(
        matches!(sent, Ok(1..=65_536)),
        "a stream did not send what memory.max has room for",
    )?;
    drop((a, b));

    let receiver = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let addr = SockAddr {
        family: AF_UNIX,
        body: b"\0narf-test-dgram-memory".to_vec(),
    };
    check(
        matches!(
            receiver.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
            SocketOpResult::Ok(0)
        ),
        "could not bind the receiver",
    )?;
    let sender = SocketFile::new(AF_UNIX, SOCK_DGRAM);
    let outcome = charged_while_queued(&sender, &receiver, Some(&addr));
    receiver.unregister();
    outcome?;
    check(
        current()? == before,
        "a datagram stayed charged to the cgroup",
    )
}

/// `GFP_KERNEL_ACCOUNT` of an AF_UNIX socket: what its messages take is charged
/// to the cgroup of the sender until they are received, whoever does that, and
/// a send that the cgroup has no memory for is -ENOBUFS.
fn smoke_unix_messages_are_charged_to_the_senders_cgroup() -> TestResult {
    let mut built_in = true;
    let result = with_setup(|| {
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
        let _ = call_rmdir(GROUP.as_ptr() as u64);
        check(
            call_mkdir(GROUP.as_ptr() as u64, 0o755) == Some(0),
            "mkdir of the test cgroup failed",
        )?;
        let outcome = if write_file(CONTROL, b"+memory").is_ok() {
            let outcome = narf_filesystem::cgroupfs::attach_by_path("/t_sockmem", FAKE_TASK)
                .map_err(|_| "moving the test task into the cgroup failed")
                .and_then(|()| {
                    narf_memory::install_cgroup_pid_provider(|| None);
                    unix_messages()
                });
            narf_scheduler::install_memory_pid_provider();
            narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
            let _ = write_file(CONTROL, b"-memory");
            outcome
        } else {
            built_in = false;
            Ok(())
        };
        let _ = call_rmdir(GROUP.as_ptr() as u64);
        outcome
    });
    if built_in {
        result
    } else {
        TestResult::Skip("the memory controller is not built in")
    }
}
kernel_test_in!(
    "userspace/socket",
    smoke_unix_messages_are_charged_to_the_senders_cgroup
);
