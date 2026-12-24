// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/trace/trace_syscalls.c (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The fields and print formats of the events
// (syscall_enter_define_fields, sys_enter_openat_print_fmt,
// __set_enter_print_fmt) and the copy of the text that arguments point to
// (sys_fault_user, syscall_put_data) are adapted from that file. NARF computes
// a print format when it is read, and reads the user's text into the record.

//! `syscalls:sys_enter_*` and `syscalls:sys_exit_*`, two events for each system
//! call, and the records of all system calls.

use super::format::{Format, Placed};
use super::{align_up, submit, syscall_table, Delivery, Record, Tp, COMMON_BYTES, DATA_LOC};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, Ordering};

/// One system call (`struct syscall_metadata`).
#[derive(Clone, Copy, Debug)]
pub struct Call {
    pub nr: u16,
    /// The name in `SYSCALL_DEFINE`.
    pub name: &'static str,
    /// The type and the name of each argument.
    pub args: &'static [(&'static str, &'static str)],
    /// The arguments that point to user memory which the entry event shows.
    pub user_mask: u8,
    /// The argument with the length of that memory, or -1 for text.
    pub user_size: i8,
    /// What has a length is shown as text all the same.
    pub user_string: bool,
}

/// The ids of these events: two for each number, the entry's first.
const FIRST_ID: u16 = 512;
/// No system call has a number this high.
const MAX_CALLS: usize = 512;

/// How many use each event, by `id - FIRST_ID`.
static USERS: [AtomicU32; 2 * MAX_CALLS] = [const { AtomicU32::new(0) }; 2 * MAX_CALLS];
/// The users of all these events together.
static ANY: AtomicU32 = AtomicU32::new(0);

/// `CONFIG_TRACE_SYSCALL_BUF_SIZE_DEFAULT`: the bytes of user memory shown.
const USER_BYTES: usize = 63;
/// `EXTRA`, which marks text that was cut.
const EXTRA: &[u8; 4] = b"...\0";
/// `SYSCALL_FAULT_ARG_SZ - 1`: the bytes read to tell whether text is longer.
const FAULT_BYTES: usize = 169;
/// `offsetof(struct syscall_trace_enter, args)`.
const ARGS_OFFSET: usize = 16;

/// The system call `nr` of this architecture's own table.
pub fn call(nr: u32) -> Option<&'static Call> {
    let nr = u16::try_from(nr).ok()?;
    let calls = syscall_table::CALLS;
    let index = calls.binary_search_by_key(&nr, |call| call.nr).ok()?;
    calls.get(index)
}

/// The id of the entry event of the system call `nr`.
pub const fn enter_id(nr: u16) -> u16 {
    FIRST_ID + 2 * nr
}

/// The id of the exit event of the system call `nr`.
pub const fn exit_id(nr: u16) -> u16 {
    FIRST_ID + 2 * nr + 1
}

/// The system call of the event `id`, and whether it is the entry's.
fn of_id(id: u16) -> Option<(&'static Call, bool)> {
    let index = id.checked_sub(FIRST_ID)?;
    Some((call(u32::from(index / 2))?, index % 2 == 0))
}

/// Whether `id` is that of a single system call's event.
pub fn is_id(id: u16) -> bool {
    of_id(id).is_some()
}

pub(super) fn users(id: u16) -> Option<&'static AtomicU32> {
    of_id(id)?;
    USERS.get(usize::from(id - FIRST_ID))
}

/// Keep the sum of the users in step with those of the event `id`.
pub(super) fn count_users(id: u16, on: bool) {
    if of_id(id).is_some() {
        ANY.fetch_add(if on { 1 } else { u32::MAX }, Ordering::SeqCst);
    }
}

pub(super) fn ids() -> impl Iterator<Item = u16> {
    syscall_table::CALLS
        .iter()
        .flat_map(|call| [enter_id(call.nr), exit_id(call.nr)])
}

pub(super) fn name_of(id: u16) -> Option<String> {
    let (call, enter) = of_id(id)?;
    Some(if enter {
        format!("sys_enter_{}", call.name)
    } else {
        format!("sys_exit_{}", call.name)
    })
}

pub(super) fn find(name: &str) -> Option<u16> {
    let (name, id_of): (&str, fn(u16) -> u16) = match name.strip_prefix("sys_enter_") {
        Some(name) => (name, enter_id),
        None => (name.strip_prefix("sys_exit_")?, exit_id),
    };
    syscall_table::CALLS
        .iter()
        .find(|call| call.name == name)
        .map(|call| id_of(call.nr))
}

fn placed(ty: &'static str, name: String, offset: usize, size: usize, signed: bool) -> Placed {
    Placed {
        ty,
        name,
        offset,
        size,
        signed,
        len: 0,
    }
}

pub(super) fn describe(id: u16) -> Option<Format> {
    let (call, enter) = of_id(id)?;
    let mut fields = Vec::new();
    fields.push(placed(
        "int",
        String::from("__syscall_nr"),
        COMMON_BYTES,
        4,
        true,
    ));
    let print_fmt = if enter {
        let mut offset = ARGS_OFFSET;
        for &(ty, name) in call.args {
            fields.push(placed(ty, String::from(name), offset, 8, false));
            offset += 8;
        }
        for (_, name) in call.user_args() {
            fields.push(placed(DATA_LOC, format!("__{name}_val"), offset, 4, false));
            offset += 4;
        }
        call.enter_print_fmt()
    } else {
        fields.push(placed("long", String::from("ret"), ARGS_OFFSET, 8, true));
        String::from("\"0x%lx\", REC->ret")
    };
    Some(Format {
        id,
        system: "syscalls",
        name: name_of(id)?,
        fields,
        print_fmt,
    })
}

/// `O_*` as `sys_enter_openat_print_fmt` lists them.
#[cfg(target_arch = "x86_64")]
const OPEN_FLAGS: [(u32, &str); 15] = [
    (0o1, "O_WRONLY"),
    (0o2, "O_RDWR"),
    (0o100, "O_CREAT"),
    (0o200, "O_EXCL"),
    (0o400, "O_NOCTTY"),
    (0o1000, "O_TRUNC"),
    (0o2000, "O_APPEND"),
    (0o4000, "O_NONBLOCK"),
    (0o1_0000, "O_DSYNC"),
    (0o4_0000, "O_DIRECT"),
    (0o10_0000, "O_LARGEFILE"),
    (0o20_0000, "O_DIRECTORY"),
    (0o40_0000, "O_NOFOLLOW"),
    (0o100_0000, "O_NOATIME"),
    (0o200_0000, "O_CLOEXEC"),
];
/// As above; four of them have other values on arm64.
#[cfg(target_arch = "aarch64")]
const OPEN_FLAGS: [(u32, &str); 15] = [
    (0o1, "O_WRONLY"),
    (0o2, "O_RDWR"),
    (0o100, "O_CREAT"),
    (0o200, "O_EXCL"),
    (0o400, "O_NOCTTY"),
    (0o1000, "O_TRUNC"),
    (0o2000, "O_APPEND"),
    (0o4000, "O_NONBLOCK"),
    (0o1_0000, "O_DSYNC"),
    (0o20_0000, "O_DIRECT"),
    (0o40_0000, "O_LARGEFILE"),
    (0o4_0000, "O_DIRECTORY"),
    (0o10_0000, "O_NOFOLLOW"),
    (0o100_0000, "O_NOATIME"),
    (0o200_0000, "O_CLOEXEC"),
];

impl Call {
    /// Whether what the arguments of `user_mask` point to is shown as text.
    const fn shows_text(&self) -> bool {
        self.user_size < 0 || self.user_string
    }

    /// The position and the name of each argument in `user_mask`.
    fn user_args(&self) -> impl Iterator<Item = (usize, &'static str)> + '_ {
        self.args
            .iter()
            .enumerate()
            .filter(|(index, _)| self.user_mask & (1 << index) != 0)
            .map(|(index, &(_, name))| (index, name))
    }

    /// `__set_enter_print_fmt`.
    fn enter_print_fmt(&self) -> String {
        // Writing to a String does not fail.
        let mut out = String::new();
        if self.name == "openat" {
            out.push_str(concat!(
                r#""dfd: 0x%08lx, filename: 0x%08lx \"%s\", flags: %s%s, mode: 0%03o","#,
                r#" ((unsigned long)(REC->dfd)), ((unsigned long)(REC->filename)),"#,
                r#" __get_str(__filename_val),"#,
                r#" (REC->flags & ~3) && !(REC->flags & 3) ? "O_RDONLY|" : "","#,
                r#"  REC->flags ? __print_flags(REC->flags, "|", "#,
            ));
            for (index, (value, name)) in OPEN_FLAGS.iter().enumerate() {
                let end = if index + 1 == OPEN_FLAGS.len() {
                    ") : \"O_RDONLY\", "
                } else {
                    ", "
                };
                let _ = write!(out, "{{ 0x{value:x}, \"{name}\" }}{end}");
            }
            out.push_str(" ((unsigned long)(REC->mode))");
            return out;
        }
        out.push('"');
        for (index, (_, name)) in self.args.iter().enumerate() {
            if index != 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{name}: 0x%08lx");
            if self.user_mask & (1 << index) != 0 {
                out.push_str(if self.shows_text() {
                    " \\\"%s\\\""
                } else {
                    " (%s)"
                });
            }
        }
        out.push('"');
        for (index, (_, name)) in self.args.iter().enumerate() {
            let _ = write!(out, ", ((unsigned long)(REC->{name}))");
            if self.user_mask & (1 << index) != 0 {
                let _ = if self.shows_text() {
                    write!(out, ", __get_str(__{name}_val)")
                } else {
                    write!(out, ", __print_dynamic_array(__{name}_val, 1)")
                };
            }
        }
        out
    }
}

/// Copies from the running task's memory: `true` when all of the buffer is
/// filled in.
pub type ReadUser = fn(address: u64, to: &mut [u8]) -> bool;

/// Whether any event wants to know of system calls (`TIF_SYSCALL_TRACEPOINT`).
#[inline(always)]
pub fn enabled() -> bool {
    super::enabled(Tp::SysEnter) || super::enabled(Tp::SysExit) || any_single()
}

/// Whether an event of a single system call is in use.
#[inline(always)]
fn any_single() -> bool {
    ANY.load(Ordering::Relaxed) != 0
}

fn single_enabled(id: u16) -> bool {
    USERS
        .get(usize::from(id - FIRST_ID))
        .is_some_and(|users| users.load(Ordering::Relaxed) != 0)
}

/// `perf_syscall_enter` hands on the registers of the task's user mode.
const FROM_USER: Delivery<'static> = Delivery {
    count: 1,
    target: 0,
    current: None,
    user_mode: true,
};

/// The running task enters the system call `nr`. `native`: by the number of
/// this architecture's own table; only those have events of their own.
#[inline(never)]
pub fn enter(nr: i64, args: &[u64; 6], native: bool, read: ReadUser) {
    if super::enabled(Tp::SysEnter) {
        let mut record = Record::<72>::new();
        record.i64(nr);
        for &arg in args {
            record.u64(arg);
        }
        submit(Tp::SysEnter.id(), &mut record, Delivery::PLAIN);
    }
    if !native || !any_single() {
        return;
    }
    let Some(call) = u32::try_from(nr).ok().and_then(call) else {
        return;
    };
    let id = enter_id(call.nr);
    if single_enabled(id) {
        let mut record = enter_record(call, args, read);
        submit(id, &mut record, FROM_USER);
    }
}

/// The most that the record of a system call's entry has: the arguments, and
/// three times the text of one.
type EnterRecord = Record<{ ARGS_OFFSET + 6 * 8 + 3 * (4 + USER_BYTES + 5) + 16 }>;

/// The record of `call` with `args`.
pub fn enter_record(call: &Call, args: &[u64; 6], read: ReadUser) -> EnterRecord {
    let mut record = EnterRecord::new();
    record.i32(i32::from(call.nr));
    // A call without arguments has a record of the same head.
    record.len = align_up(record.len, 8);
    record.align = 8;
    for &arg in args.iter().take(call.args.len()) {
        record.u64(arg);
    }
    for _ in call.user_args() {
        record.string();
    }
    for (string, (index, _)) in call.user_args().enumerate() {
        let mut bytes = [0u8; FAULT_BYTES + 1];
        let size = usize::try_from(call.user_size).ok().map(|size| args[size]);
        let len = read_user(args[index], size, &mut bytes, read);
        // Nothing of memory that could not be read.
        record.data(string, &bytes[..len], 0);
    }
    // syscall_put_data puts the text right behind the words that name it.
    record.align = 4;
    record
}

/// `sys_fault_user` for one pointer: how many of `to`'s bytes to show.
fn read_user(
    address: u64,
    size: Option<u64>,
    to: &mut [u8; FAULT_BYTES + 1],
    read: ReadUser,
) -> usize {
    if let Some(size) = size {
        let size = usize::try_from(size).unwrap_or(usize::MAX).min(FAULT_BYTES);
        return if read(address, &mut to[..size]) {
            size.min(USER_BYTES)
        } else {
            0
        };
    }
    // strncpy_from_user. A string may end right before memory that is not there.
    let mut len = 0;
    while len < FAULT_BYTES {
        let at = address.wrapping_add(len as u64);
        let aligned = (8 - (at & 7) as usize).min(FAULT_BYTES - len);
        if !read(at, &mut to[len..len + aligned]) {
            return 0;
        }
        if let Some(end) = to[len..len + aligned].iter().position(|&byte| byte == 0) {
            len += end;
            break;
        }
        len += aligned;
    }
    for byte in &mut to[..len] {
        // isprint() of Latin-1.
        if !matches!(*byte, 0x20..=0x7E | 0xA0..) {
            *byte = b'.';
        }
    }
    if len > USER_BYTES {
        to[USER_BYTES..USER_BYTES + EXTRA.len()].copy_from_slice(EXTRA);
        USER_BYTES + EXTRA.len()
    } else {
        to[len] = 0;
        len + 1
    }
}

/// The running task leaves the system call `nr` with `ret`.
#[inline(never)]
pub fn exit(nr: i64, ret: i64, native: bool) {
    if native && any_single() {
        if let Some(call) = u32::try_from(nr).ok().and_then(call) {
            let id = exit_id(call.nr);
            if single_enabled(id) {
                let mut record = Record::<32>::new();
                record.i32(i32::from(call.nr)).i64(ret);
                submit(id, &mut record, FROM_USER);
            }
        }
    }
    if super::enabled(Tp::SysExit) {
        let mut record = Record::<32>::new();
        record.i64(nr).i64(ret);
        submit(Tp::SysExit.id(), &mut record, Delivery::PLAIN);
    }
}
