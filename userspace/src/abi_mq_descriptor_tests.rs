// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — what the mq_* calls ask of a descriptor
//! that open(2) gave for a queue on a mounted mqueue filesystem (`fdget` and
//! `f_mode` in `ipc/mqueue.c`).

use core::ffi::CStr;

use crate::abi_test_support::*;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 0o1;
const O_RDWR: u64 = 0o2;
const O_CREAT: u64 = 0o100;
const O_NONBLOCK: u64 = 0o4000;
const O_PATH: u64 = 0o10_000_000;
const F_GETFL: u64 = 3;
const CLONE_NEWNS: u64 = 0x0002_0000;

const NAME: &CStr = c"abi_mq_descriptor";
const MOUNT: &CStr = c"/abi-mq-descriptor";
const FILE: &CStr = c"/abi-mq-descriptor/abi_mq_descriptor";

fn at(text: &CStr) -> u64 {
    text.as_ptr() as u64
}

fn open_queue_file(flags: u64) -> Result<u64, &'static str> {
    match call_open(at(FILE), flags) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("the queue's file could not be opened"),
    }
}

/// Send one message of four bytes.
fn send(fd: u64) -> Option<i64> {
    call(Syscall::MqTimedsend.raw(), a3(fd, at(c"mesg"), 4, 0))
}

/// Receive one message; its length.
fn receive(fd: u64) -> Option<i64> {
    let mut message = [0u8; 16];
    call(
        Syscall::MqTimedreceive.raw(),
        a3(fd, message.as_mut_ptr() as u64, message.len() as u64, 0),
    )
}

/// An O_PATH descriptor names the queue and gives no access to it. The others
/// send and receive as they were opened for.
fn smoke_abi_mq_descriptor_access_is_the_open_files() -> TestResult {
    with_setup(|| {
        // mq_flags, mq_maxmsg, mq_msgsize, mq_curmsgs, reserved.
        let mut attr = [0i64, 4, 16, 0, 0, 0, 0, 0];
        let args = a3(at(NAME), O_CREAT | O_RDWR, 0o600, attr.as_ptr() as u64);
        let queue = match call(Syscall::MqOpen.raw(), args) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("mq_open failed"),
        };
        // The mount goes with the namespace.
        root_mount_points(&["/abi-mq-descriptor"]);
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        let args = a4(at(c"none"), at(MOUNT), at(c"mqueue"), 0, 0);
        if call(Syscall::Mount.raw(), args) != Some(0) {
            return Err("the mqueue filesystem was not mounted");
        }
        let named = open_queue_file(O_PATH)?;
        let (reader, writer) = (open_queue_file(O_RDONLY)?, open_queue_file(O_WRONLY)?);
        // What is wrong with the message, the time or the flags comes first.
        let bad_time = [0i64, -1];
        let bad_time = bad_time.as_ptr() as u64;
        let bad_flags = [1i64, 0, 0, 0, 0, 0, 0, 0];
        let bad_flags = bad_flags.as_ptr() as u64;
        // sigev_signo 0, sigev_notify -1.
        let bad_method = [0i32, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let bad_method = bad_method.as_ptr() as u64;
        const NO_PRIORITY: u64 = 32768;
        let mesg = at(c"mesg");
        if call(
            Syscall::MqTimedsend.raw(),
            a4(named, mesg, 4, NO_PRIORITY, 0),
        ) != Some(EINVAL)
            || call(Syscall::MqTimedsend.raw(), a4(named, mesg, 4, 0, bad_time)) != Some(EINVAL)
            || call(
                Syscall::MqTimedreceive.raw(),
                a4(named, mesg, 4, 0, bad_time),
            ) != Some(EINVAL)
            || call(Syscall::MqGetsetattr.raw(), a2(named, bad_flags, 0)) != Some(EINVAL)
            || call(Syscall::MqNotify.raw(), a1(named, bad_method)) != Some(EINVAL)
        {
            return Err("the descriptor was looked at before the other arguments");
        }
        // O_NONBLOCK is the open file's too: this one alone does not wait.
        let old = attr.as_mut_ptr() as u64;
        let polling = open_queue_file(O_RDONLY | O_NONBLOCK)?;
        let flags = |fd| call(Syscall::Fcntl.raw(), a2(fd, F_GETFL, 0));
        if receive(polling) != Some(EAGAIN)
            || flags(polling).is_none_or(|flags| flags as u64 & O_NONBLOCK == 0)
            || flags(reader).is_none_or(|flags| flags as u64 & O_NONBLOCK != 0)
        {
            return Err("the open file does not say whether it waits");
        }
        if call(Syscall::MqGetsetattr.raw(), a2(polling, 0, old)) != Some(0)
            || attr[0] as u64 != O_NONBLOCK
        {
            return Err("mq_getsetattr does not tell of O_NONBLOCK");
        }
        let waits = [0i64; 8];
        let waits = waits.as_ptr() as u64;
        // The old flags come back, and the new ones stay.
        if call(Syscall::MqGetsetattr.raw(), a2(polling, waits, old)) != Some(0)
            || attr[0] as u64 != O_NONBLOCK
            || flags(polling).is_none_or(|flags| flags as u64 & O_NONBLOCK != 0)
            || call(Syscall::MqGetsetattr.raw(), a2(polling, 0, old)) != Some(0)
            || attr[0] != 0
        {
            return Err("mq_getsetattr did not take O_NONBLOCK away");
        }
        // The descriptors keep the queue.
        if call(Syscall::MqUnlink.raw(), a0(at(NAME))) != Some(0) {
            return Err("mq_unlink failed");
        }

        if send(queue) != Some(0) {
            return Err("mq_timedsend failed");
        }
        if send(named) != Some(EBADF)
            || receive(named) != Some(EBADF)
            || call(Syscall::MqNotify.raw(), a1(named, 0)) != Some(EBADF)
            || call(Syscall::MqGetsetattr.raw(), a2(named, 0, old)) != Some(EBADF)
        {
            return Err("an O_PATH descriptor was taken for an open queue");
        }
        if send(writer) != Some(0) || receive(writer) != Some(EBADF) {
            return Err("a descriptor open for writing does not send alone");
        }
        if receive(reader) != Some(4) || send(reader) != Some(EBADF) {
            return Err("a descriptor open for reading does not receive alone");
        }
        if call(Syscall::MqGetsetattr.raw(), a2(reader, 0, old)) != Some(0) || attr[3] != 1 {
            return Err("the queue does not hold what was sent and not received");
        }
        if receive(queue) != Some(4) {
            return Err("the message sent through the mount did not arrive");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/mqueue",
    smoke_abi_mq_descriptor_access_is_the_open_files
);
