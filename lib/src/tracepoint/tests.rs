// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/trace/events/sched.h (GPL-2.0)
// - include/trace/events/syscalls.h (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The expected layouts are what Linux's macros
// make of those headers on a 64-bit machine.

//! Smokes for the tables, the records and the filters.

use super::filter::{Context, Filter, FilterError};
use super::format::{describe, find, Format};
use super::{comm_bytes, ids, syscalls, Record, TaskInfo, Tp, COMM_LEN, MAX_RECORD};
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

/// `(name, offset, size, signed)` of the fields of some events, as the `format`
/// files of a 64-bit Linux have them.
type Layout = &'static [(&'static str, usize, usize, bool)];
const LAYOUTS: &[(&str, &str, Layout)] = &[
    (
        "sched",
        "sched_switch",
        &[
            ("prev_comm", 8, 16, false),
            ("prev_pid", 24, 4, true),
            ("prev_prio", 28, 4, true),
            ("prev_state", 32, 8, true),
            ("next_comm", 40, 16, false),
            ("next_pid", 56, 4, true),
            ("next_prio", 60, 4, true),
        ],
    ),
    (
        "sched",
        "sched_wakeup",
        &[
            ("comm", 8, 16, false),
            ("pid", 24, 4, true),
            ("prio", 28, 4, true),
            ("target_cpu", 32, 4, true),
        ],
    ),
    (
        "sched",
        "sched_stat_runtime",
        &[
            ("comm", 8, 4, false),
            ("pid", 12, 4, true),
            ("runtime", 16, 8, false),
        ],
    ),
    (
        "sched",
        "sched_process_fork",
        &[
            ("parent_comm", 8, 4, false),
            ("parent_pid", 12, 4, true),
            ("child_comm", 16, 4, false),
            ("child_pid", 20, 4, true),
        ],
    ),
    (
        "raw_syscalls",
        "sys_enter",
        &[("id", 8, 8, true), ("args", 16, 48, false)],
    ),
    (
        "raw_syscalls",
        "sys_exit",
        &[("id", 8, 8, true), ("ret", 16, 8, true)],
    ),
    (
        "timer",
        "hrtimer_start",
        &[
            ("hrtimer", 8, 8, false),
            ("function", 16, 8, false),
            ("expires", 24, 8, true),
            ("softexpires", 32, 8, true),
            ("mode", 40, 4, false),
            ("was_armed", 44, 1, false),
        ],
    ),
    (
        "task",
        "task_newtask",
        &[
            ("pid", 8, 4, true),
            ("comm", 12, 16, false),
            ("clone_flags", 32, 8, false),
            ("oom_score_adj", 40, 2, true),
        ],
    ),
    (
        "signal",
        "signal_deliver",
        &[
            ("sig", 8, 4, true),
            ("errno", 12, 4, true),
            ("code", 16, 4, true),
            ("sa_handler", 24, 8, false),
            ("sa_flags", 32, 8, false),
        ],
    ),
    (
        "lock",
        "contention_begin",
        &[("lock_addr", 8, 8, false), ("flags", 16, 4, false)],
    ),
    (
        "syscalls",
        "sys_exit_openat",
        &[("__syscall_nr", 8, 4, true), ("ret", 16, 8, true)],
    ),
    (
        "syscalls",
        "sys_enter_openat",
        &[
            ("__syscall_nr", 8, 4, true),
            ("dfd", 16, 8, false),
            ("filename", 24, 8, false),
            ("flags", 32, 8, false),
            ("mode", 40, 8, false),
            ("__filename_val", 48, 4, false),
        ],
    ),
];

fn format_of(system: &str, name: &str) -> Option<Format> {
    describe(find(system, name)?)
}

fn smoke_tracepoint_layouts_match_linux() -> TestResult {
    for &(system, name, layout) in LAYOUTS {
        let Some(format) = format_of(system, name) else {
            return TestResult::Fail("an event has no format");
        };
        if format.fields.len() != layout.len() {
            return TestResult::Fail("an event has more or fewer fields than in Linux");
        }
        for (field, &(name, offset, size, signed)) in format.fields.iter().zip(layout) {
            if field.name != name
                || field.offset != offset
                || field.size != size
                || field.signed != signed
            {
                return TestResult::Fail("a field is not where Linux has it");
            }
        }
    }
    let mut seen = Vec::new();
    for id in ids() {
        let Some(format) = describe(id) else {
            return TestResult::Fail("a listed id names no event");
        };
        if format.id != id || find(format.system, &format.name) != Some(id) || seen.contains(&id) {
            return TestResult::Fail("an event's id or name is not its own");
        }
        if format.fields_end() > MAX_RECORD {
            return TestResult::Fail("an event has fields behind the end of any record");
        }
        seen.push(id);
    }
    TestResult::Pass
}
kernel_test_in!("lib/tracepoint", smoke_tracepoint_layouts_match_linux);

fn smoke_tracepoint_format_text_is_linux() -> TestResult {
    let Some(format) = format_of("raw_syscalls", "sys_exit") else {
        return TestResult::Fail("raw_syscalls:sys_exit is missing");
    };
    let expected = alloc::format!(
        "name: sys_exit\n\
         ID: {}\n\
         format:\n\
         \tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n\
         \tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;\n\
         \tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;\n\
         \tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n\
         \n\
         \tfield:long id;\toffset:8;\tsize:8;\tsigned:1;\n\
         \tfield:long ret;\toffset:16;\tsize:8;\tsigned:1;\n\
         \n\
         print fmt: \"NR %ld = %ld\", REC->id, REC->ret\n",
        Tp::SysExit.id()
    );
    if format.text() != expected {
        return TestResult::Fail("the format file differs from Linux's");
    }
    let lines = [
        ("raw_syscalls", "sys_enter", "\tfield:unsigned long args[6];\toffset:16;\tsize:48;\tsigned:0;\n"),
        ("sched", "sched_switch", "\tfield:char prev_comm[16];\toffset:8;\tsize:16;\tsigned:0;\n"),
        ("sched", "sched_stat_wait", "\tfield:__data_loc char[] comm;\toffset:8;\tsize:4;\tsigned:0;\n"),
        ("syscalls", "sys_enter_write", "\nprint fmt: \"fd: 0x%08lx, buf: 0x%08lx (%s), count: 0x%08lx\", ((unsigned long)(REC->fd)), ((unsigned long)(REC->buf)), __print_dynamic_array(__buf_val, 1), ((unsigned long)(REC->count))\n"),
        ("syscalls", "sys_enter_sethostname", "\nprint fmt: \"name: 0x%08lx \\\"%s\\\", len: 0x%08lx\", ((unsigned long)(REC->name)), __get_str(__name_val), ((unsigned long)(REC->len))\n"),
        ("syscalls", "sys_exit_write", "\nprint fmt: \"0x%lx\", REC->ret\n"),
        ("timer", "hrtimer_start", " softexpires=%llu mode=%s was_armed=%d\", REC->hrtimer, "),
        ("lock", "contention_begin", ", { (1U << 5), \"MUTEX\" } )\n"),
    ];
    for (system, name, line) in lines {
        match format_of(system, name) {
            Some(format) if format.text().contains(line) => {}
            _ => return TestResult::Fail("a line of a format file differs from Linux's"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("lib/tracepoint", smoke_tracepoint_format_text_is_linux);

/// The number that a record has in one of its fields.
fn field(format: &Format, record: &[u8], name: &str) -> Option<u64> {
    let field = format.fields.iter().find(|field| field.name == name)?;
    let mut bytes = [0u8; 8];
    bytes
        .get_mut(..field.size)?
        .copy_from_slice(record.get(field.offset..field.offset + field.size)?);
    Some(u64::from_ne_bytes(bytes))
}

/// The text of a `__data_loc` field, with the zero that ends it.
fn text<'a>(format: &Format, record: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let place = field(format, record, name)? as usize;
    record.get(place & 0xFFFF..(place & 0xFFFF) + (place >> 16))
}

const TASK: TaskInfo = TaskInfo {
    task: 77,
    pid: 1234,
    tgid: 1200,
    prio: 120,
    comm: *b"worker\0\0\0\0\0\0\0\0\0\0",
};

fn smoke_tracepoint_records_have_linux_layout() -> TestResult {
    let mut record = Record::<64>::new();
    super::stat_record(&mut record, &TASK, 0x1122_3344_5566);
    let bytes = record.finish();
    let Some(format) = format_of("sched", "sched_stat_runtime") else {
        return TestResult::Fail("sched_stat_runtime is missing");
    };
    // 24 bytes of fields and "worker", which with the u32 before it is 40.
    if bytes.len() != 36
        || field(&format, bytes, "pid") != Some(1234)
        || field(&format, bytes, "runtime") != Some(0x1122_3344_5566)
        || text(&format, bytes, "comm") != Some(&b"worker\0"[..])
    {
        return TestResult::Fail("a record with a string is laid out wrongly");
    }
    let mut record = Record::<64>::new();
    super::wakeup_record(&mut record, &TASK, 3);
    let bytes = record.finish();
    if bytes.len() != 36
        || bytes[8..24] != TASK.comm
        || bytes[32..36] != 3i32.to_ne_bytes()
        || bytes[..8] != [0; 8]
    {
        return TestResult::Fail("a record without a string is laid out wrongly");
    }
    // A padding hole before a long and the padding at the end of the struct.
    let mut record = Record::<64>::new();
    record.i32(1).comm(&TASK.comm).u64(5).i16(-3);
    let bytes = record.finish();
    if bytes.len() != 52
        || bytes[32..40] != 5u64.to_ne_bytes()
        || bytes[40..42] != (-3i16).to_ne_bytes()
    {
        return TestResult::Fail("a struct with holes is laid out wrongly");
    }
    // Text that does not fit is cut, not written past the end.
    let mut record = Record::<64>::new();
    record.string().i32(1).text(0, &[b'x'; 200]);
    let bytes = record.finish();
    let place = u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let (start, len) = (place & 0xFFFF, place >> 16);
    if bytes.len() > 64 || start + len > bytes.len() || bytes[start + len - 1] != 0 {
        return TestResult::Fail("a long string runs out of its record");
    }
    // A path is as long as Linux lets it be.
    let Some(format) = format_of("sched", "sched_process_exec") else {
        return TestResult::Fail("sched_process_exec is missing");
    };
    let mut path = alloc::vec![b'p'; 5000];
    let long = super::exec_record(&path, 7, 8);
    path[3] = 0;
    let short = super::exec_record(&path, 7, 8);
    // 20 bytes of fields and "ppp", which with the u32 before it is 32.
    if short.len() != 28
        || field(&format, &short, "pid") != Some(7)
        || field(&format, &short, "old_pid") != Some(8)
        || text(&format, &short, "filename") != Some(&b"ppp\0"[..])
        || long.len() != 4116
        || text(&format, &long, "filename").map(<[u8]>::len) != Some(4096)
    {
        return TestResult::Fail("the record of an exec is laid out wrongly");
    }
    if comm_bytes(b"a name that is too long") != *b"a name that is \0" {
        return TestResult::Fail("a task's name is not cut to 15 bytes");
    }
    TestResult::Pass
}
kernel_test_in!("lib/tracepoint", smoke_tracepoint_records_have_linux_layout);

/// Memory in which address 0x1000 and up holds text and the page behind it
/// is not there.
fn fake_user(address: u64, to: &mut [u8]) -> bool {
    const SHORT: &[u8] = b"/etc/\x01hosts\0";
    if (0x1000..0x1100).contains(&address) {
        for (index, byte) in to.iter_mut().enumerate() {
            let at = (address - 0x1000) as usize + index;
            *byte = SHORT.get(at).copied().unwrap_or(0);
        }
        return true;
    }
    if (0x2000..0x3000).contains(&address) {
        to.fill(b'y');
        return true;
    }
    false
}

fn smoke_tracepoint_syscall_records_show_user_text() -> TestResult {
    let number = |name: &str| -> Option<(&'static syscalls::Call, Format)> {
        let format = format_of("syscalls", name)?;
        let call = (0..512)
            .filter_map(syscalls::call)
            .find(|call| syscalls::enter_id(call.nr) == format.id)?;
        Some((call, format))
    };
    let Some((openat, format)) = number("sys_enter_openat") else {
        return TestResult::Fail("openat has no event");
    };
    let mut record = syscalls::enter_record(openat, &[7, 0x1000, 2, 0o644, 9, 9], fake_user);
    let bytes = record.finish();
    if field(&format, bytes, "__syscall_nr") != Some(u64::from(openat.nr))
        || field(&format, bytes, "dfd") != Some(7)
        || field(&format, bytes, "mode") != Some(0o644)
        || text(&format, bytes, "__filename_val") != Some(&b"/etc/.hosts\0"[..])
        // 48 + 4 + 12, and a multiple of 8 with the u32 before it.
        || bytes.len() != 68
    {
        return TestResult::Fail("openat's record does not show the file name");
    }
    let mut record = syscalls::enter_record(openat, &[7, 0x2000, 0, 0, 0, 0], fake_user);
    let bytes = record.finish();
    match text(&format, bytes, "__filename_val") {
        Some(shown) if shown.len() == 67 && shown.ends_with(b"yyy...\0") => {}
        _ => return TestResult::Fail("a long file name is not cut as in Linux"),
    }
    let mut record = syscalls::enter_record(openat, &[7, 0x9000, 0, 0, 0, 0], fake_user);
    let bytes = record.finish();
    if text(&format, bytes, "__filename_val") != Some(&[][..]) {
        return TestResult::Fail("a file name that cannot be read is not empty");
    }
    let Some((write, format)) = number("sys_enter_write") else {
        return TestResult::Fail("write has no event");
    };
    let mut record = syscalls::enter_record(write, &[1, 0x1000, 6, 0, 0, 0], fake_user);
    let bytes = record.finish();
    if text(&format, bytes, "__buf_val") != Some(&b"/etc/\x01"[..]) {
        return TestResult::Fail("write's record does not show the bytes written");
    }
    let mut record = syscalls::enter_record(write, &[1, 0x2000, 1 << 40, 0, 0, 0], fake_user);
    let bytes = record.finish();
    if text(&format, bytes, "__buf_val").map(<[u8]>::len) != Some(63) {
        return TestResult::Fail("a large write shows more or less than Linux does");
    }
    TestResult::Pass
}
kernel_test_in!(
    "lib/tracepoint",
    smoke_tracepoint_syscall_records_show_user_text
);

fn no_symbols(_: super::filter::Symbol<'_>) -> Option<(u64, u64)> {
    None
}

fn read_user(address: u64, to: &mut [u8]) -> usize {
    if fake_user(address, to) {
        to.len()
    } else {
        0
    }
}

/// Whether `filter` keeps a `sched_wakeup` record of [`TASK`] for CPU 3.
fn keeps(filter: &str) -> Result<bool, FilterError> {
    let Some(format) = format_of("sched", "sched_wakeup") else {
        return Err(FilterError(0));
    };
    let filter = Filter::compile(&format, filter, no_symbols)?;
    let mut record = Record::<64>::new();
    super::wakeup_record(&mut record, &TASK, 3);
    let comm: [u8; COMM_LEN] = comm_bytes(b"caller");
    let context = Context {
        cpu: 1,
        comm: &comm,
        read_user,
    };
    Ok(filter.matches(record.finish(), &context))
}

fn smoke_tracepoint_filters_follow_linux() -> TestResult {
    let kept = [
        "pid == 1234",
        "pid==0x4d2",
        "pid != 7",
        "pid > 1000 && pid < 2000",
        "pid & 2",
        "prio >= 120 && prio <= 120",
        "comm == \"worker\"",
        "comm ~ \"work*\"",
        "comm ~ \"*ork*\"",
        "comm ~ \"w[no]r?er\"",
        "comm != 'other'",
        "comm ~ \"!other*\"",
        "COMM == \"caller\"",
        "CPU == 1",
        "pid == 1 || pid == 1234",
        "!(pid == 1) && !(comm == \"other\")",
        "(pid == 1 || prio == 120) && target_cpu == 3",
        "pid == 1234 || pid == 1 && prio == 1",
        "!(pid == 1234 && prio == 1)",
        "!!pid == 1234",
        "common_pid == 0",
        "pid > -1",
    ];
    let dropped = [
        "pid == 1",
        "pid == 1234 && prio == 1",
        "(pid == 1234 || pid == 1) && prio == 1",
        "!(pid == 1234 || prio == 1)",
        "comm == \"work\"",
        "comm ~ \"*xyz*\"",
        // The end of the field, which is behind the end of the name.
        "comm ~ \"*ker\"",
        "target_cpu & CPUS{0}",
        "CPU != 1",
    ];
    for filter in kept {
        if keeps(filter) != Ok(true) {
            return TestResult::Fail("a filter dropped a record that Linux keeps");
        }
    }
    for filter in dropped {
        if keeps(filter) != Ok(false) {
            return TestResult::Fail("a filter kept a record that Linux drops");
        }
    }
    // A list may name the CPUs that this machine can have.
    if crate::smp::cpu_id_bound() > 3
        && (keeps("target_cpu & CPUS{0-3}") != Ok(true)
            || keeps("target_cpu == CPUS{3}") != Ok(true)
            || keeps("target_cpu & CPUS{0-1}") != Ok(false)
            || keeps("target_cpu != CPUS{0-1}") != Ok(true))
    {
        return TestResult::Fail("a filter with a list of CPUs does not follow Linux");
    }
    let wrong = [
        ("", 22),
        ("()", 22),
        ("nothing == 1", 22),
        ("pid", 22),
        ("pid = 1", 22),
        ("pid == abc", 22),
        ("pid == 12abc", 22),
        ("pid == \"1\"", 22),
        ("comm == 1", 22),
        ("comm > \"a\"", 22),
        ("pid ~ 1", 22),
        ("target_cpu & CPUS{}", 22),
        ("target_cpu & CPUS{1", 22),
        ("pid == 1 pid == 2", 1),
        ("pid == 1 & pid == 2", 1),
        ("pid == 1)", 1),
        ("(pid == 1", 2),
        ("comm == \"abc", 3),
    ];
    for (filter, error) in wrong {
        if keeps(filter) != Err(FilterError(error)) {
            return TestResult::Fail("a wrong filter does not fail as in Linux");
        }
    }
    let Some(format) = format_of("syscalls", "sys_enter_openat") else {
        return TestResult::Fail("openat has no event");
    };
    let Ok(filter) = Filter::compile(&format, "filename.ustring ~ \"/etc/*\"", no_symbols) else {
        return TestResult::Fail("a filter on a user string is refused");
    };
    let mut record = Record::<64>::new();
    record.i32(0).u64(0).u64(0x1000);
    let context = Context {
        cpu: 0,
        comm: &TASK.comm,
        read_user,
    };
    if !filter.matches(record.finish(), &context) {
        return TestResult::Fail("a filter does not see the text in user memory");
    }
    TestResult::Pass
}
kernel_test_in!("lib/tracepoint", smoke_tracepoint_filters_follow_linux);
