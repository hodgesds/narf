// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! In-kernel tests for the record-based kernel log store.
//!
//! Most cases run on a PRIVATE heap-allocated [`Store`] so they can fill,
//! wrap and grow it without disturbing the live boot log.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn read_one(st: &Store, cursor: &mut u64) -> Result<Vec<u8>, KmsgRead> {
    let mut buf = [0u8; PRINTK_MESSAGE_MAX];
    match st.kmsg_read(cursor, &mut buf) {
        KmsgRead::Record(n) => Ok(buf[..n].to_vec()),
        other => Err(other),
    }
}

/// `write_str` fragments of one line become ONE record, invisible until the
/// newline arrives; `\n` splits records.
fn smoke_klog_fragments_form_one_record() -> TestResult {
    let mut st = Store::boxed();
    st.append(4, 7_000, 0, b"abc");
    st.append(4, 8_000, 0, b" def");
    if st.next_seq != 0 {
        return TestResult::Fail("unterminated fragment must not be a record yet");
    }
    st.append(4, 9_000, 0, b"!\nsecond line\nthird");
    if st.next_seq != 2 {
        return TestResult::Fail("two newlines must commit exactly two records");
    }
    let d = st.desc(0);
    if st.rec_text(&d) != b"abc def!" || d.ts_nsec != 7_000 || d.flags != LOG_NEWLINE {
        return TestResult::Fail("fragments did not merge into one record stamped at the first");
    }
    if st.rec_text(&st.desc(1)) != b"second line" {
        return TestResult::Fail("second line wrong");
    }
    // A fragment longer than a record splits; the tail is flagged LOG_CONT.
    let mut st = Store::boxed();
    let long = [b'x'; RECORD_TEXT_MAX + 10];
    st.append(4, 0, 0, &long);
    st.append(4, 0, 0, b"\n");
    if st.next_seq != 2
        || st.desc(0).len as usize != RECORD_TEXT_MAX
        || st.desc(1).len != 10
        || st.desc(1).flags & LOG_CONT == 0
    {
        return TestResult::Fail("over-long line must split with LOG_CONT on the tail");
    }
    // An injected record lands between a pending fragment and its rest:
    // the fragment is committed first, the rest flagged as continuation.
    let mut st = Store::boxed();
    st.append(4, 0, 0, b"head-");
    st.emit(LOG_USER, 6, 0, b"user\n");
    st.append(4, 0, 0, b"tail\n");
    if st.next_seq != 3
        || st.rec_text(&st.desc(0)) != b"head-"
        || st.rec_text(&st.desc(1)) != b"user"
        || st.rec_text(&st.desc(2)) != b"tail"
        || st.desc(2).flags & LOG_CONT == 0
    {
        return TestResult::Fail("interleaved injection must keep arrival order");
    }
    // Fragments from two CPUs never merge into one record (Linux's
    // caller_id check); the interrupted CPU's remainder is LOG_CONT.
    let mut st = Store::boxed();
    st.append(4, 0, 0, b"cpu0-a ");
    st.append(4, 0, 1, b"cpu1 line\n");
    st.append(4, 0, 0, b"cpu0-b\n");
    if st.next_seq != 3
        || st.rec_text(&st.desc(0)) != b"cpu0-a "
        || st.rec_text(&st.desc(1)) != b"cpu1 line"
        || st.desc(1).flags & LOG_CONT != 0
        || st.rec_text(&st.desc(2)) != b"cpu0-b"
        || st.desc(2).flags & LOG_CONT == 0
    {
        return TestResult::Fail("cross-CPU fragments must not merge");
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_fragments_form_one_record);

/// `/dev/kmsg` record format: `prio,seq,ts_usec,flags;text\n`, with
/// non-printables and '\' hex-escaped (`msg_add_ext_text`).
fn smoke_klog_kmsg_record_format() -> TestResult {
    let mut st = Store::boxed();
    st.emit(LOG_USER, 6, 1_234_567_890, b"hi\tx\\y\n");
    st.append(3, 2_000, 0, b"kern\n");
    let mut cur = 0;
    let a = read_one(&st, &mut cur);
    if a.as_deref() != Ok(&b"14,0,1234567,-;hi\\x09x\\x5cy\n"[..]) {
        return TestResult::Fail("user record not formatted as a Linux ext record");
    }
    let b = read_one(&st, &mut cur);
    if b.as_deref() != Ok(&b"3,1,2,-;kern\n"[..]) {
        return TestResult::Fail("kernel record not formatted as a Linux ext record");
    }
    if read_one(&st, &mut cur) != Err(KmsgRead::Empty) || cur != 2 {
        return TestResult::Fail("caught-up read must be Empty (EAGAIN)");
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_kmsg_record_format);

/// One record per read; a buffer too small for the record is EINVAL and the
/// record is skipped (Linux advances the cursor before the size check).
fn smoke_klog_kmsg_too_small_skips() -> TestResult {
    let mut st = Store::boxed();
    st.append(6, 0, 0, b"first record\nsecond\n");
    let mut cur = 0;
    let mut small = [0u8; 8];
    if st.kmsg_read(&mut cur, &mut small) != KmsgRead::TooSmall {
        return TestResult::Fail("record larger than the buffer must be TooSmall");
    }
    if cur != 1 {
        return TestResult::Fail("TooSmall must advance past the record");
    }
    // An exactly-sized buffer succeeds and receives exactly one record.
    let want = b"6,1,0,-;second\n";
    let mut exact = [0u8; 15];
    if st.kmsg_read(&mut cur, &mut exact) != KmsgRead::Record(want.len()) || &exact != want {
        return TestResult::Fail("exact-size buffer must receive exactly one record");
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_kmsg_too_small_skips);

/// Overrun: a reader whose record was overwritten gets Dropped (EPIPE) once,
/// its cursor moved to the oldest survivor; then reads resume. Covers both
/// descriptor-count and text-space eviction.
fn smoke_klog_overrun_epipe_resync() -> TestResult {
    let mut st = Store::boxed();
    for _ in 0..(DEFAULT_DESC_COUNT + 5) {
        st.append(6, 0, 0, b"x\n");
    }
    if st.first_seq != 5 {
        return TestResult::Fail("descriptor ring did not evict exactly the overflow");
    }
    let mut cur = 0;
    if read_one(&st, &mut cur) != Err(KmsgRead::Dropped) || cur != 5 {
        return TestResult::Fail("overwritten cursor must be Dropped and resync to the oldest");
    }
    match read_one(&st, &mut cur) {
        Ok(r) if r.starts_with(b"6,5,") => {}
        _ => return TestResult::Fail("read after EPIPE must return the oldest record"),
    }
    // Text pressure: 1000-byte records, each with a distinct fill byte.
    let mut st = Store::boxed();
    let n = 3 * DEFAULT_LOG_BUF_LEN / 1000;
    for i in 0..n {
        let mut rec = [b'a' + (i % 26) as u8; 1001];
        rec[1000] = b'\n';
        st.append(6, 0, 0, &rec);
    }
    if st.first_seq == 0 || st.next_seq != n as u64 {
        return TestResult::Fail("text ring did not evict old records");
    }
    for seq in st.first_seq..st.next_seq {
        let d = st.desc(seq);
        let want = b'a' + (seq % 26) as u8;
        if d.seq != seq || d.len != 1000 || st.rec_text(&d).iter().any(|&b| b != want) {
            return TestResult::Fail("surviving record text corrupted by wrap");
        }
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_overrun_epipe_resync);

/// syslog(2) text: `<prio>[%5lu.%06lu] line\n` per line of a record
/// (`record_print_text` with printk.time=1).
fn smoke_klog_syslog_format() -> TestResult {
    let mut st = Store::boxed();
    st.append(3, 5_000_123_456, 0, b"disk on fire\n");
    st.emit(LOG_USER, 4, 12_345_678_901_000, b"a\nb");
    let mut out = [0u8; 256];
    let n = st.syslog_read_all(&mut out, false);
    let want: &[u8] =
        b"<3>[    5.000123] disk on fire\n<12>[12345.678901] a\n<12>[12345.678901] b\n";
    if &out[..n] != want {
        return TestResult::Fail("READ_ALL text differs from Linux syslog_print_all");
    }
    if st.syslog_all_size() != want.len() || st.syslog_size_unread() != want.len() {
        return TestResult::Fail("size accounting disagrees with the rendered text");
    }
    // READ_ALL with a small buffer keeps the NEWEST records that fit.
    let mut small = [0u8; 45];
    let n = st.syslog_read_all(&mut small, false);
    if &small[..n] != b"<12>[12345.678901] a\n<12>[12345.678901] b\n" {
        return TestResult::Fail("small READ_ALL must drop the oldest records, not the newest");
    }
    // READ drains, continuing partially-read records across calls.
    let mut got = Vec::new();
    let mut chunk = [0u8; 7];
    for _ in 0..100 {
        let n = st.syslog_read(&mut chunk);
        if n == 0 {
            break;
        }
        got.extend_from_slice(&chunk[..n]);
    }
    if got != want {
        return TestResult::Fail("partial READs must reassemble the full text");
    }
    if st.syslog_size_unread() != 0 {
        return TestResult::Fail("SIZE_UNREAD must be 0 after READ drained");
    }
    // READ_CLEAR returns the text and moves clear_seq past it.
    if st.syslog_read_all(&mut out, true) != want.len() || st.syslog_read_all(&mut out, false) != 0
    {
        return TestResult::Fail("READ_CLEAR must return then clear");
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_syslog_format);

/// `log_buf_len=`: memparse suffixes, power-of-two rounding, only growth
/// accepted, 2 GiB clamp (`log_buf_len_update`).
fn smoke_klog_log_buf_len_rounding() -> TestResult {
    let d = DEFAULT_LOG_BUF_LEN;
    let cases: [(&str, Option<usize>); 9] = [
        ("1M", Some(1 << 20)),
        ("200000", Some(1 << 18)),
        ("0x30000", Some(1 << 18)),
        ("3m", Some(4 << 20)),
        ("64k", None),  // smaller than the default: ignored
        ("128K", None), // equal: ignored
        ("junk", None), // memparse → 0
        ("0", None),
        ("5G", Some(1 << 31)), // clamped to LOG_BUF_LEN_MAX
    ];
    for (arg, want) in cases {
        if log_buf_len_value(arg, d) != want {
            return TestResult::Fail("log_buf_len rounding differs from log_buf_len_update");
        }
    }
    if memparse("0x") != 0 || memparse("010") != 8 || memparse("2k") != 2048 {
        return TestResult::Fail("memparse radix/suffix handling differs from Linux");
    }
    if log_buf_len() < DEFAULT_LOG_BUF_LEN {
        return TestResult::Fail("live log_buf_len below the CONFIG_LOG_BUF_SHIFT floor");
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_log_buf_len_rounding);

/// `setup_log_buf` migration keeps every record and its sequence number.
fn smoke_klog_grow_preserves_records() -> TestResult {
    let mut st = Store::boxed();
    for _ in 0..(DEFAULT_DESC_COUNT + 3) {
        st.append(5, 42, 0, b"rec\n");
    }
    let (first, next) = (st.first_seq, st.next_seq);
    let size = 1 << 18;
    let (Some(t), Some(dd)) = (
        try_zeroed(size, 0u8),
        try_zeroed(size >> PRB_AVGBITS, EMPTY_DESC),
    ) else {
        return TestResult::Skip("no memory for the grown rings");
    };
    let _ = st.grow(t, dd);
    if st.text().len() != size || st.first_seq != first || st.next_seq != next {
        return TestResult::Fail("grow changed the sequence range or size");
    }
    for s in first..next {
        let d = st.desc(s);
        if d.seq != s || st.rec_text(&d) != b"rec" || d.ts_nsec != 42 {
            return TestResult::Fail("grow lost or corrupted a record");
        }
    }
    st.append(5, 0, 0, b"after\n");
    if st.rec_text(&st.desc(next)) != b"after" {
        return TestResult::Fail("store unusable after grow");
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_grow_preserves_records);

/// Console-only output (syscall-trace) must not enter the store; a normal
/// `write_str` must.
fn smoke_klog_console_only_not_recorded() -> TestResult {
    use core::fmt::Write as _;
    let seq = next_seq();
    crate::write_str_console_only("narf-console-only-probe-7f3a\n");
    let tag = 0x8e1c;
    let _ = writeln!(crate::ConsoleOnlyWriter, "narf-console-only-probe-{tag:x}");
    let has = |hay: &[u8], n: &[u8]| hay.windows(n.len()).any(|w| w == n);
    if has(&text_since(seq), b"narf-console-only-probe") {
        return TestResult::Fail("console-only text leaked into the kernel log store");
    }
    crate::write_str("narf-console-store-probe-5d2b\n");
    if !has(&text_since(seq), b"narf-console-store-probe-5d2b") {
        return TestResult::Fail("write_str text missing from the kernel log store");
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_console_only_not_recorded);

/// Native boot capture reads kmsg: trap diagnostics must survive without an
/// attached UART, including the fragments emitted by a formatted register dump.
fn smoke_klog_trap_text_reaches_readers() -> TestResult {
    let has = |hay: &[u8], n: &[u8]| hay.windows(n.len()).any(|w| w == n);
    let seq = next_seq();
    crate::trap_sink("narf-trap-store-probe-");
    crate::trap_sink("7c91\n");
    if !has(&text_since(seq), b"narf-trap-store-probe-7c91") {
        return TestResult::Fail("trap text missing from the kernel log store");
    }
    let Some(export) = export_since(seq, usize::MAX, false) else {
        return TestResult::Fail("trap text left the kernel log store locked");
    };
    if !has(&export.text, b"narf-trap-store-probe-7c91") {
        return TestResult::Fail("trap text missing from persistent-log export");
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_trap_text_reaches_readers);

/// A trap can interrupt the store lock itself, or find it held by a CPU that
/// will never release it. Recording must wait for that lock only a bounded
/// time, must not prevent a subsequent record, and must not lose the text
/// silently: the next stored record is preceded by Linux's
/// `** N printk messages dropped **` notice.
fn smoke_klog_trap_text_does_not_wait_for_store() -> TestResult {
    let has = |hay: &[u8], n: &[u8]| hay.windows(n.len()).any(|w| w == n);
    {
        let store = RING.lock();
        let seq = store.next_seq;
        crate::trap_sink("narf-trap-busy-probe-7c91\n");
        if store.next_seq != seq {
            return TestResult::Fail("trap wrote through an already-held store lock");
        }
    }
    let seq = next_seq();
    crate::trap_sink("narf-trap-after-busy-probe-7c91\n");
    let text = text_since(seq);
    if !has(&text, b"narf-trap-after-busy-probe-7c91") {
        return TestResult::Fail("trap recording did not recover after store contention");
    }
    let notice = text
        .windows(b"printk messages dropped **".len())
        .position(|w| w == b"printk messages dropped **");
    let probe = text
        .windows(b"narf-trap-after-busy-probe".len())
        .position(|w| w == b"narf-trap-after-busy-probe");
    match (notice, probe) {
        (Some(n), Some(p)) if n < p => TestResult::Pass,
        (None, _) => TestResult::Fail("refused trap text left no dropped-messages notice"),
        _ => TestResult::Fail("dropped-messages notice must precede the next record"),
    }
}
kernel_test_in!("console/klog", smoke_klog_trap_text_does_not_wait_for_store);

/// Native-boot regression: a `/dev/kmsg` reader on another CPU takes the store
/// lock once per record, so during a watchdog dump it held the lock while the
/// trap writer emitted some fragments of a `writeln!`. Each such fragment was
/// dropped, tearing the line (`sigwait=0xSTALL-WD task ...` when the lost
/// fragment held the newline). A formatted trap line must reach the store as
/// one whole record whatever happens to the store lock while it is formatted.
fn smoke_klog_trap_line_whole_under_store_contention() -> TestResult {
    use core::fmt::Write as _;
    /// Formats while the store lock is held, as a concurrent reader does.
    struct HeldStore(&'static str);
    impl core::fmt::Display for HeldStore {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            let _reader = RING.lock();
            f.write_str(self.0)
        }
    }
    let has = |hay: &[u8], n: &[u8]| hay.windows(n.len()).any(|w| w == n);
    let seq = next_seq();
    let _ = writeln!(
        crate::TrapWriter,
        "narf-trap-whole-probe sigwait={:#x} held={} end={}",
        0,
        HeldStore("x1"),
        42
    );
    if !has(
        &text_since(seq),
        b"narf-trap-whole-probe sigwait=0x0 held=x1 end=42\n",
    ) {
        return TestResult::Fail("trap line torn while the store lock was held");
    }
    TestResult::Pass
}
kernel_test_in!(
    "console/klog",
    smoke_klog_trap_line_whole_under_store_contention
);

/// A record landing while a `writeln!` is being formatted (another CPU's
/// line, a `/dev/kmsg` write) must not split it: Linux commits a printk as
/// one record, never as a prefix plus a `LOG_CONT` tail.
fn smoke_klog_writer_line_whole_across_injection() -> TestResult {
    use core::fmt::Write as _;
    /// Formats after another writer's record has landed.
    struct Injects;
    impl core::fmt::Display for Injects {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            emit(LOG_USER, 6, b"narf-inject-probe-41d2\n");
            f.write_str("mid")
        }
    }
    let has = |hay: &[u8], n: &[u8]| hay.windows(n.len()).any(|w| w == n);
    let seq = next_seq();
    let _ = writeln!(crate::Writer, "narf-writer-whole-probe [{}] tail", Injects);
    let text = text_since(seq);
    if !has(&text, b"narf-inject-probe-41d2\n") {
        return TestResult::Fail("injected record missing");
    }
    if !has(&text, b"narf-writer-whole-probe [mid] tail\n") {
        return TestResult::Fail("formatted line split around a concurrent record");
    }
    TestResult::Pass
}
kernel_test_in!(
    "console/klog",
    smoke_klog_writer_line_whole_across_injection
);

/// Trap-context text never extends the half-line of the task it interrupted
/// on the same CPU (Linux's per-context `caller_id`), and the task's line
/// resumes as a `LOG_CONT` record.
fn smoke_klog_trap_caller_does_not_extend_task_line() -> TestResult {
    let mut st = Store::boxed();
    st.append(4, 0, task_caller(0), b"task-half ");
    st.append(4, 0, trap_caller(0), b"trap line\n");
    st.append(4, 0, task_caller(0), b"rest\n");
    if st.next_seq != 3
        || st.rec_text(&st.desc(0)) != b"task-half "
        || st.rec_text(&st.desc(1)) != b"trap line"
        || st.desc(1).flags & LOG_CONT != 0
        || st.rec_text(&st.desc(2)) != b"rest"
        || st.desc(2).flags & LOG_CONT == 0
    {
        return TestResult::Fail("trap text merged into, or broke the flags of, a task line");
    }
    // Nor does any other caller take over the cut line's LOG_CONT.
    for other in (1..CALLER_IDS)
        .step_by(127)
        .chain([64, 128, 256, CALLER_IDS - 1])
    {
        let mut st = Store::boxed();
        st.append(4, 0, task_caller(0), b"half ");
        st.append(4, 0, other, b"other\n");
        st.append(4, 0, task_caller(0), b"rest\n");
        if st.next_seq != 3 || st.desc(1).flags & LOG_CONT != 0 || st.desc(2).flags & LOG_CONT == 0
        {
            return TestResult::Fail("two callers share one cut-short flag");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "console/klog",
    smoke_klog_trap_caller_does_not_extend_task_line
);

/// `export_since` renders dmesg-style lines, chunks by size without
/// duplicating or skipping a record, and reports records lost to the ring.
fn smoke_klog_export_since_chunks_without_gaps() -> TestResult {
    let seq = next_seq();
    for line in [
        "narf-export-probe-a\n",
        "narf-export-probe-b\n",
        "narf-export-probe-c\n",
    ] {
        crate::write_str(line);
    }
    let Some(all) = export_since(seq, usize::MAX, true) else {
        return TestResult::Fail("export_since refused an idle store");
    };
    let text = core::str::from_utf8(&all.text).unwrap_or("");
    let probes: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("narf-export-probe-"))
        .collect();
    if probes.len() != 3
        || !probes
            .iter()
            .all(|l| l.starts_with('[') && l.contains("] narf-export-probe-"))
        || all.next_seq < seq + 3
        || all.lost != 0
    {
        return TestResult::Fail("full export missing records or prefixes");
    }
    // One record per chunk with a tiny budget; the cursor walks every record.
    let mut cursor = seq;
    let mut joined = Vec::new();
    for _ in 0..64 {
        let Some(chunk) = export_since(cursor, 1, false) else {
            return TestResult::Fail("non-blocking export refused an idle store");
        };
        if chunk.next_seq == cursor {
            break;
        }
        if chunk.next_seq != cursor + 1 {
            return TestResult::Fail("a 1-byte budget must still export exactly one record");
        }
        joined.extend_from_slice(&chunk.text);
        cursor = chunk.next_seq;
        if cursor >= all.next_seq {
            break;
        }
    }
    if joined != all.text {
        return TestResult::Fail("chunked export differs from the single export");
    }
    // A cursor below the ring's oldest record reports the gap.
    if let Some(first) = export_since(0, 1, true) {
        if first.lost != first_seq() {
            return TestResult::Fail("lost count must equal records evicted before seq");
        }
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_export_since_chunks_without_gaps);

/// Undo [`enter_panic`]: the test did not panic.
fn leave_panic() {
    PANIC_CPU.store(usize::MAX, Ordering::Release);
    PANIC_ALONE.store(false, Ordering::Release);
}

/// The panic report reaches the store, and a dumper reads it back as the end
/// of the log, although the store lock is held by a CPU that will never
/// release it. While another CPU may still run, the lock is respected.
fn smoke_klog_panic_report_enters_store_under_held_lock() -> TestResult {
    let mut buf = [0u8; 256];
    let held = RING.lock();
    enter_panic(false);
    let through_lock = record_panic("narf-panic-not-alone-5e1d\n");
    enter_panic(true);
    let stored = record_panic("narf-panic-alone-5e1d\n");
    let mut iter = kmsg_dump_rewind();
    let n = kmsg_dump_get_buffer(&mut iter, &mut buf);
    leave_panic();
    drop(held);
    if through_lock {
        return TestResult::Fail("wrote through a lock whose holder may still run");
    }
    if !stored {
        return TestResult::Fail("the panic report did not enter the store");
    }
    let text = &buf[..n.unwrap_or(0)];
    if !text.starts_with(b"<") || !text.ends_with(b"] narf-panic-alone-5e1d\n") {
        return TestResult::Fail("the dumped log does not end with the panic report");
    }
    TestResult::Pass
}
kernel_test_in!(
    "console/klog",
    smoke_klog_panic_report_enters_store_under_held_lock
);

/// `kmsg_dump_get_buffer`: whole records, newest block first and in order
/// inside a block, back to the last `SYSLOG_ACTION_CLEAR`; the size limit
/// leaves room for Linux's NUL; a record that never fits is cut.
fn smoke_klog_dump_blocks_newest_first() -> TestResult {
    let mut st = Store::boxed();
    for line in [&b"zero\n"[..], b"one\n", b"two\n", b"three\n"] {
        st.append(6, 1_500_000_000, 0, line);
    }
    st.clear_seq = 1;
    let rewind = KmsgDumpIter {
        cur_seq: 0,
        next_seq: u64::MAX,
    };
    // "<6>[    1.500000] " is 18 bytes.
    let (two, three) = (18 + 4, 18 + 6);
    let mut buf = [0u8; 64];
    let mut iter = rewind;
    let n = st.dump_get_buffer(&mut iter, &mut buf[..two + three + 1]);
    if n != Some(two + three)
        || buf[..two + three] != b"<6>[    1.500000] two\n<6>[    1.500000] three\n"[..]
    {
        return TestResult::Fail("the newest block is not the two newest records in order");
    }
    let n = st.dump_get_buffer(&mut iter, &mut buf[..two + three + 1]);
    if n != Some(18 + 4) || buf[..18 + 4] != b"<6>[    1.500000] one\n"[..] {
        return TestResult::Fail("the older block is wrong, or crossed the cleared mark");
    }
    if st.dump_get_buffer(&mut iter, &mut buf).is_some() {
        return TestResult::Fail("records left after the oldest block");
    }
    // One byte short of both records: only the newest fits.
    let mut iter = rewind;
    if st.dump_get_buffer(&mut iter, &mut buf[..two + three]) != Some(three) {
        return TestResult::Fail("a block may use at most size - 1 bytes");
    }
    // Nothing fits: the record is cut and the iterator still moves on.
    let mut iter = rewind;
    if st.dump_get_buffer(&mut iter, &mut buf[..11]) != Some(10) || iter.next_seq != 3 {
        return TestResult::Fail("a record longer than the buffer stopped the dump");
    }
    if st.dump_get_buffer(&mut iter, &mut []).is_some() {
        return TestResult::Fail("an empty buffer took a record");
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_dump_blocks_newest_first);

/// A console replay goes through the log once from the oldest record, past the
/// cleared mark, with the time of each line and without its priority.
fn smoke_klog_replay_from_the_oldest() -> TestResult {
    let mut st = Store::boxed();
    st.append(6, 1_500_000_000, 0, b"one\n");
    st.emit(1, 4, 2_000_000_000, b"two\nlines\n");
    st.clear_seq = 1;
    let mut buf = [0u8; 64];
    let Some((next, len)) = st.replay_record(0, &mut buf) else {
        return TestResult::Fail("the oldest record was not replayed");
    };
    if next != 1 || buf[..len] != b"[    1.500000] one\n"[..] {
        return TestResult::Fail("the oldest record was replayed wrongly");
    }
    let Some((next, len)) = st.replay_record(next, &mut buf) else {
        return TestResult::Fail("the newest record was not replayed");
    };
    if next != 2 || buf[..len] != b"[    2.000000] two\n[    2.000000] lines\n"[..] {
        return TestResult::Fail("a record of two lines was replayed wrongly");
    }
    if st.replay_record(next, &mut buf).is_some() {
        return TestResult::Fail("the replay went past the newest record");
    }
    // Cut, but it still goes on.
    if st.replay_record(1, &mut buf[..5]) != Some((2, 5)) {
        return TestResult::Fail("a record longer than the buffer stopped the replay");
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_replay_from_the_oldest);

/// `console_verbose`: a dying kernel shows every level, unless the console is
/// off or `printk.console_no_auto_verbose` is set.
fn smoke_klog_console_verbose() -> TestResult {
    for (now, no_auto_verbose, expected) in
        [(4, false, 15), (7, false, 15), (0, false, 0), (4, true, 4)]
    {
        if verbose_loglevel(now, no_auto_verbose) != expected {
            return TestResult::Fail("console_verbose set a different loglevel from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_console_verbose);

/// A descriptor a stopped CPU was writing may name a block outside the ring;
/// reading it gives no text instead of a second panic.
fn smoke_klog_torn_descriptor_reads_empty() -> TestResult {
    let mut st = Store::boxed();
    st.append(4, 0, 0, b"line\n");
    let torn = Desc {
        begin: DEFAULT_LOG_BUF_LEN as u64 - 2,
        len: 100,
        ..st.desc(0)
    };
    if !st.rec_text(&torn).is_empty() {
        return TestResult::Fail("a torn descriptor returned text");
    }
    TestResult::Pass
}
kernel_test_in!("console/klog", smoke_klog_torn_descriptor_reads_empty);
