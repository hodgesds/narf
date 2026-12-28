// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel log store — the record-based printk buffer behind `/dev/kmsg`,
//! `syslog(2)` and `dmesg`.
//!
//! Model (`kernel/printk/printk.c` + `printk_ringbuffer.c`)
//! --------------------------------------------------------
//! The log is a sequence of RECORDS, not a byte stream. Each record carries
//! a 64-bit sequence number, a monotonic timestamp (ns), a syslog facility
//! and level, `LOG_*` flags and up to [`RECORD_TEXT_MAX`] bytes of text.
//! Readers address the log by sequence number; when the writer laps a slow
//! reader, the reader learns exactly how many records it lost (the gap in
//! sequence numbers) instead of silently reading torn bytes.
//!
//! Storage mirrors Linux's two rings:
//!
//! * a TEXT ring of `log_buf_len` bytes (`__LOG_BUF_LEN`,
//!   `1 << CONFIG_LOG_BUF_SHIFT`; the default here is shift 17 = 128 KiB,
//!   Linux's Kconfig default and Arch's distro setting), in which each
//!   record's text is stored contiguously at a logical position (`lpos`) —
//!   a record that would straddle the end of the buffer is moved to its
//!   start, exactly as `data_alloc` does;
//! * a DESCRIPTOR ring of `log_buf_len >> PRB_AVGBITS` slots (Linux sizes
//!   it for an average record of 32 bytes), indexed by `seq % count`.
//!
//! Writing a record evicts the oldest ones until both its text and its
//! descriptor fit. The default buffers are static (`.bss`), so the log works
//! from the first `write_str` of boot, before any allocator exists.
//! `log_buf_len=` on the kernel command line asks for a bigger buffer; it is
//! parsed by [`log_buf_len_setup`] and honoured by [`setup_log_buf`] once the
//! heap is live, which allocates the new rings and migrates every record
//! (sequence numbers preserved) — Linux's `setup_log_buf`.
//!
//! Lines and continuations
//! -----------------------
//! Kernel `write_str` calls arrive in fragments (`write!` splits a format
//! string into many `write_str`s). Fragments accumulate in a continuation
//! buffer and become ONE record when the `\n` arrives, the way `pr_cont`
//! extends the last record. A pending fragment is not visible to readers
//! until it is terminated (Linux readers likewise only see finalized
//! records). When the continuation buffer fills, or another writer (a
//! `/dev/kmsg` injection) lands a record in between, the fragment so far is
//! committed and the rest of the line becomes a new record flagged
//! `LOG_CONT` (`c` in `/dev/kmsg` output).
//!
//! Concurrency
//! -----------
//! One `IrqSafeSpinLock` guards the whole store. No allocation, formatting
//! that can allocate, or console output happens under it, so the allocator
//! or a console write can never recurse into it. A per-CPU re-entrancy
//! guard ([`IN_RECORD`]) still short-circuits a record attempted from an NMI
//! or fault on the CPU that already holds the lock. Trap output only tries
//! the lock; a contended store must never prevent its physical-console output.
//!
//! The panic path never waits for the lock: a CPU it stopped may hold it, and
//! so may the code that panicked. Linux's ringbuffer is lockless and has no
//! such holder. Once every other CPU has stopped, the panicking CPU therefore
//! uses the store without the lock ([`with_store_in_panic`]), so its report
//! ends the log and the dumpers ([`crate::kmsg_dump`]) read it from there.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

/// `CONFIG_LOG_BUF_SHIFT` — Linux's Kconfig default (`init/Kconfig`), which
/// is also what Arch Linux and most distribution kernels ship.
pub const LOG_BUF_SHIFT: u32 = 17;

/// `__LOG_BUF_LEN` — the static (boot) text buffer size, and the floor for
/// `log_buf_len=`.
pub const DEFAULT_LOG_BUF_LEN: usize = 1 << LOG_BUF_SHIFT;

/// `LOG_BUF_LEN_MAX` — `log_buf_len=` is clamped to 2 GiB.
pub const LOG_BUF_LEN_MAX: u64 = 1 << 31;

/// `PRB_AVGBITS` — the descriptor ring is sized for 32-byte records.
const PRB_AVGBITS: u32 = 5;

const DEFAULT_DESC_COUNT: usize = DEFAULT_LOG_BUF_LEN >> PRB_AVGBITS;

/// `PRINTKRB_RECORD_MAX` — the largest record `vprintk_store` reserves,
/// including the terminating NUL, so a record holds at most
/// `PRINTKRB_RECORD_MAX - 1` bytes of text. `/dev/kmsg` writes longer than
/// this are rejected with `EINVAL`.
pub const PRINTKRB_RECORD_MAX: usize = 1024;

/// Bytes of text a single record can hold.
pub const RECORD_TEXT_MAX: usize = PRINTKRB_RECORD_MAX - 1;

/// `PRINTK_MESSAGE_MAX` — the formatting buffer a record is rendered into
/// for `/dev/kmsg` and `syslog(2)`; output beyond it is truncated.
pub const PRINTK_MESSAGE_MAX: usize = 2048;

/// `enum printk_info_flags::LOG_NEWLINE`.
pub const LOG_NEWLINE: u8 = 2;
/// `enum printk_info_flags::LOG_CONT` — the record is a fragment of a line.
pub const LOG_CONT: u8 = 8;

/// Syslog facility of kernel-generated records (`LOG_KERN`).
pub const LOG_KERN: u8 = 0;
/// Syslog facility forced on `/dev/kmsg` injections without one (`LOG_USER`).
pub const LOG_USER: u8 = 1;

/// One record's metadata (`struct printk_info` + its text block position).
#[derive(Copy, Clone, Debug, Default)]
struct Desc {
    seq: u64,
    /// Logical position of the record's text in the text ring.
    begin: u64,
    ts_nsec: u64,
    len: u16,
    level: u8,
    facility: u8,
    flags: u8,
}

const EMPTY_DESC: Desc = Desc {
    seq: 0,
    begin: 0,
    ts_nsec: 0,
    len: 0,
    level: 0,
    facility: 0,
    flags: 0,
};

/// The pending, unterminated kernel line.
struct Cont {
    buf: [u8; RECORD_TEXT_MAX],
    len: usize,
    active: bool,
    level: u8,
    ts_nsec: u64,
    /// `LOG_CONT` when this line's beginning was already committed as an
    /// earlier record.
    flags: u8,
    /// Caller id whose line this is — Linux's `caller_id` check in
    /// `prb_reserve_in_last`: a fragment from another CPU, or from trap
    /// context on the same CPU, never extends it (see [`task_caller`] and
    /// [`trap_caller`]).
    owner: usize,
}

/// Outcome of a `/dev/kmsg` record read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KmsgRead {
    /// One record of this many bytes was copied out.
    Record(usize),
    /// No record at or after the cursor — `EAGAIN` / block.
    Empty,
    /// The cursor's record was overwritten; the cursor now names the oldest
    /// surviving record — `EPIPE`.
    Dropped,
    /// The record did not fit the caller's buffer; it is skipped — `EINVAL`.
    TooSmall,
}

/// The rings `Store::grow` replaced, handed back to be freed outside the
/// store lock.
type ReplacedRings = (Option<Box<[u8]>>, Option<Box<[Desc]>>);

struct Store {
    text_static: [u8; DEFAULT_LOG_BUF_LEN],
    descs_static: [Desc; DEFAULT_DESC_COUNT],
    /// Replacement rings installed by `setup_log_buf`.
    text_dyn: Option<Box<[u8]>>,
    descs_dyn: Option<Box<[Desc]>>,
    /// Logical position one past the newest record's text.
    head_lpos: u64,
    /// Oldest record still stored.
    first_seq: u64,
    /// Sequence number the next record gets (`prb_next_seq`).
    next_seq: u64,
    /// `clear_seq` — set by `SYSLOG_ACTION_CLEAR`.
    clear_seq: u64,
    /// `syslog_seq` / `syslog_partial` — `SYSLOG_ACTION_READ`'s cursor.
    syslog_seq: u64,
    syslog_partial: usize,
    cont: Cont,
    /// One bit per caller id ([`CALLER_IDS`]) whose last line was cut short;
    /// its next record is a `LOG_CONT` fragment.
    cont_broken: [u64; CALLER_IDS.div_ceil(64)],
}

impl Store {
    const fn new() -> Self {
        Self {
            text_static: [0; DEFAULT_LOG_BUF_LEN],
            descs_static: [EMPTY_DESC; DEFAULT_DESC_COUNT],
            text_dyn: None,
            descs_dyn: None,
            head_lpos: 0,
            first_seq: 0,
            next_seq: 0,
            clear_seq: 0,
            syslog_seq: 0,
            syslog_partial: 0,
            cont: Cont {
                buf: [0; RECORD_TEXT_MAX],
                len: 0,
                active: false,
                level: 0,
                ts_nsec: 0,
                flags: 0,
                owner: 0,
            },
            cont_broken: [0; CALLER_IDS.div_ceil(64)],
        }
    }

    /// Heap-allocate an empty store without building it on the stack (it is
    /// ~260 KiB). All-zero is a valid empty store: zero sequence numbers,
    /// `None` rings (null niche), inactive continuation.
    fn boxed() -> Box<Self> {
        let layout = core::alloc::Layout::new::<Self>();
        // SAFETY: `Store` is not zero-sized; an all-zero `Store` is a valid
        // value (integers, arrays of integers, `Option<Box<_>>` = None via
        // the null niche, `bool` false), and the pointer comes from the
        // global allocator with `Store`'s layout, as `Box::from_raw` needs.
        unsafe {
            let p = alloc::alloc::alloc_zeroed(layout) as *mut Self;
            if p.is_null() {
                alloc::alloc::handle_alloc_error(layout);
            }
            Box::from_raw(p)
        }
    }

    fn text(&self) -> &[u8] {
        match self.text_dyn.as_deref() {
            Some(t) => t,
            None => &self.text_static,
        }
    }

    fn descs(&self) -> &[Desc] {
        match self.descs_dyn.as_deref() {
            Some(d) => d,
            None => &self.descs_static,
        }
    }

    fn parts(&mut self) -> (&mut [u8], &mut [Desc]) {
        let text: &mut [u8] = match self.text_dyn.as_deref_mut() {
            Some(t) => t,
            None => &mut self.text_static,
        };
        let descs: &mut [Desc] = match self.descs_dyn.as_deref_mut() {
            Some(d) => d,
            None => &mut self.descs_static,
        };
        (text, descs)
    }

    fn desc(&self, seq: u64) -> Desc {
        let d = self.descs();
        d[(seq % d.len() as u64) as usize]
    }

    /// The record's text. Empty for a descriptor whose block does not lie in
    /// the ring: the panic path can meet one that a stopped CPU was writing.
    fn rec_text(&self, d: &Desc) -> &[u8] {
        let t = self.text();
        let p = (d.begin % t.len() as u64) as usize;
        t.get(p..p + d.len as usize).unwrap_or(&[])
    }

    /// Append a finished record, evicting the oldest ones to make room.
    fn commit(&mut self, facility: u8, level: u8, flags: u8, ts_nsec: u64, text: &[u8]) {
        let text = &text[..text.len().min(RECORD_TEXT_MAX)];
        let size = self.text().len() as u64;
        let ndesc = self.descs().len() as u64;
        let len = text.len() as u64;
        let mut begin = self.head_lpos;
        let off = begin % size;
        if off + len > size {
            // `data_alloc`: a block never wraps; skip to the buffer start.
            begin += size - off;
        }
        let end = begin + len;
        while self.next_seq - self.first_seq >= ndesc {
            self.first_seq += 1;
        }
        while self.first_seq < self.next_seq {
            // The oldest record survives only if no byte of it lies in the
            // physical range the new text is about to overwrite.
            if self.desc(self.first_seq).begin + size >= end {
                break;
            }
            self.first_seq += 1;
        }
        let seq = self.next_seq;
        let (tb, db) = self.parts();
        let p = (begin % size) as usize;
        tb[p..p + text.len()].copy_from_slice(text);
        db[(seq % ndesc) as usize] = Desc {
            seq,
            begin,
            ts_nsec,
            len: text.len() as u16,
            level: level & 7,
            facility,
            flags,
        };
        self.head_lpos = end;
        self.next_seq = seq + 1;
        // `vprintk_emit` → `wake_up_klogd()`: a record is now readable.
        // Defer the wake (see [`KMSG_WAKE_PENDING`]).
        KMSG_WAKE_PENDING.store(true, Ordering::Release);
    }

    /// Commit the pending line. `newline == false` means the line was cut
    /// short (record full, or another writer intervened): its owner's next
    /// fragment then starts a record flagged `LOG_CONT`.
    fn flush_cont(&mut self, newline: bool) {
        if !self.cont.active {
            return;
        }
        let (level, flags, ts, len) = (
            self.cont.level,
            self.cont.flags | if newline { LOG_NEWLINE } else { 0 },
            self.cont.ts_nsec,
            self.cont.len,
        );
        // Copy out first: `commit` borrows the store mutably.
        let mut tmp = [0u8; RECORD_TEXT_MAX];
        tmp[..len].copy_from_slice(&self.cont.buf[..len]);
        self.commit(LOG_KERN, level, flags, ts, &tmp[..len]);
        self.cont.active = false;
        self.cont.len = 0;
        if !newline {
            let (word, bit) = caller_bit(self.cont.owner);
            self.cont_broken[word] |= bit;
        }
    }

    /// Kernel `write_str` path: fragments accumulate until `\n`. `caller`
    /// is the writer's caller id ([`task_caller`] / [`trap_caller`]): a
    /// fragment never extends another caller's line.
    fn append(&mut self, level: u8, ts_nsec: u64, caller: usize, s: &[u8]) {
        if self.cont.active && self.cont.owner != caller {
            self.flush_cont(false);
        }
        let mut rest = s;
        while !rest.is_empty() {
            if !self.cont.active {
                let (word, bit) = caller_bit(caller);
                self.cont.active = true;
                self.cont.len = 0;
                self.cont.level = level & 7;
                self.cont.ts_nsec = ts_nsec;
                self.cont.owner = caller;
                self.cont.flags = if self.cont_broken[word] & bit != 0 {
                    LOG_CONT
                } else {
                    0
                };
                self.cont_broken[word] &= !bit;
            }
            let nl = rest.iter().position(|&b| b == b'\n');
            let seg_end = nl.unwrap_or(rest.len());
            let room = RECORD_TEXT_MAX - self.cont.len;
            let take = seg_end.min(room);
            let at = self.cont.len;
            self.cont.buf[at..at + take].copy_from_slice(&rest[..take]);
            self.cont.len += take;
            if take < seg_end {
                // Record full mid-line: commit, continue in a new record.
                self.flush_cont(false);
                rest = &rest[take..];
                continue;
            }
            match nl {
                Some(i) => {
                    self.flush_cont(true);
                    rest = &rest[i + 1..];
                }
                None => rest = &[],
            }
        }
    }

    /// A whole message from another source (`/dev/kmsg`). A pending kernel
    /// fragment is committed first so sequence order follows arrival order.
    fn emit(&mut self, facility: u8, level: u8, ts_nsec: u64, text: &[u8]) {
        self.flush_cont(false);
        let (text, flags) = match text.split_last() {
            // `printk_sprint`: mark and strip ONE trailing newline.
            Some((b'\n', head)) => (head, LOG_NEWLINE),
            _ => (text, 0),
        };
        self.commit(facility, level, flags, ts_nsec, text);
    }

    /// `prb_read_valid`: the first stored record at or after `seq`.
    fn read_valid(&self, seq: u64) -> Option<(u64, Desc)> {
        let s = seq.max(self.first_seq);
        if s >= self.next_seq {
            return None;
        }
        Some((s, self.desc(s)))
    }

    // ── /dev/kmsg ────────────────────────────────────────────────────

    fn kmsg_read(&self, cursor: &mut u64, out: &mut [u8]) -> KmsgRead {
        let Some((seq, d)) = self.read_valid(*cursor) else {
            return KmsgRead::Empty;
        };
        if seq != *cursor {
            // `pmsg.dropped`: report and resync to the oldest record.
            *cursor = seq;
            return KmsgRead::Dropped;
        }
        // Linux advances BEFORE the size check: a record that does not fit
        // is skipped, and the caller gets EINVAL.
        *cursor = seq + 1;
        let mut w = Bounded::new(PRINTK_MESSAGE_MAX);
        format_ext(&d, self.rec_text(&d), &mut w);
        if w.len > out.len() {
            return KmsgRead::TooSmall;
        }
        out[..w.len].copy_from_slice(&w.buf[..w.len]);
        KmsgRead::Record(w.len)
    }

    // ── syslog(2) ────────────────────────────────────────────────────

    /// `SYSLOG_ACTION_READ` — `syslog_print`.
    fn syslog_read(&mut self, out: &mut [u8]) -> usize {
        let mut len = 0usize;
        let mut size = out.len();
        while size > 0 {
            let Some((seq, d)) = self.read_valid(self.syslog_seq) else {
                break;
            };
            if seq != self.syslog_seq {
                // "message is gone, move to next valid one"
                self.syslog_seq = seq;
                self.syslog_partial = 0;
            }
            let mut w = Bounded::new(PRINTK_MESSAGE_MAX);
            record_print_text(&d, self.rec_text(&d), &mut w);
            let n_full = w.len;
            let skip = self.syslog_partial;
            let n = if n_full - skip <= size {
                self.syslog_seq = seq + 1;
                self.syslog_partial = 0;
                n_full - skip
            } else if len == 0 {
                self.syslog_partial += size;
                size
            } else {
                0
            };
            if n == 0 {
                break;
            }
            out[len..len + n].copy_from_slice(&w.buf[skip..skip + n]);
            len += n;
            size -= n;
        }
        len
    }

    /// `SYSLOG_ACTION_READ_ALL` / `READ_CLEAR` — `syslog_print_all`.
    fn syslog_read_all(&mut self, out: &mut [u8], clear: bool) -> usize {
        let size = out.len();
        // `find_first_fitting_seq(clear_seq, -1, size, true, time)`.
        let start = self.clear_seq.max(self.first_seq);
        let mut total: usize = (start..self.next_seq)
            .map(|s| text_size(&self.desc(s), self.rec_text(&self.desc(s))))
            .sum();
        let mut seq = start;
        while total > size && seq < self.next_seq {
            let d = self.desc(seq);
            total -= text_size(&d, self.rec_text(&d));
            seq += 1;
        }
        let mut len = 0usize;
        while let Some((s, d)) = self.read_valid(seq) {
            let mut w = Bounded::new(PRINTK_MESSAGE_MAX);
            record_print_text(&d, self.rec_text(&d), &mut w);
            if len + w.len > size {
                break;
            }
            out[len..len + w.len].copy_from_slice(&w.buf[..w.len]);
            len += w.len;
            seq = s + 1;
        }
        if clear {
            self.clear_seq = seq;
        }
        len
    }

    // ── kmsg_dump ────────────────────────────────────────────────────

    /// `kmsg_dump_get_buffer` with `syslog` set: fill `buf` with as many of
    /// the newest records before `iter.next_seq` as fit whole, oldest first,
    /// and move the iterator before them. `None` when no record is left. At
    /// most `buf.len() - 1` bytes are used, as Linux keeps one for the NUL. A
    /// record too long for `buf` is cut, where Linux would never get past it.
    fn dump_get_buffer(&self, iter: &mut KmsgDumpIter, buf: &mut [u8]) -> Option<usize> {
        let limit = buf.len().checked_sub(1)?;
        iter.cur_seq = iter.cur_seq.max(self.clear_seq).max(self.first_seq);
        iter.next_seq = iter.next_seq.min(self.next_seq);
        if iter.cur_seq >= iter.next_seq {
            return None;
        }
        // `find_first_fitting_seq`, counted from the newest record back.
        let mut seq = iter.next_seq;
        let mut total = 0usize;
        while seq > iter.cur_seq {
            let d = self.desc(seq - 1);
            total += text_size(&d, self.rec_text(&d));
            if total > limit {
                break;
            }
            seq -= 1;
        }
        let first = seq.min(iter.next_seq - 1);
        let mut len = 0;
        for q in first..iter.next_seq {
            let d = self.desc(q);
            len += print_text_into(&d, self.rec_text(&d), &mut buf[len..limit]);
        }
        iter.next_seq = first;
        Some(len)
    }

    /// The first record at or after `seq` as a console prints it, cut at the
    /// end of `buf`: the number of the record after it, and its length.
    fn replay_record(&self, seq: u64, buf: &mut [u8]) -> Option<(u64, usize)> {
        let (seq, d) = self.read_valid(seq)?;
        let mut pfx = [0u8; 48];
        let len = syslog_prefix(&d, &mut pfx);
        // The priority in front, `<6>`, is for syslog only.
        let from = pfx[..len].iter().position(|&b| b == b'[').unwrap_or(0);
        let len = print_lines_into(&pfx[from..len], self.rec_text(&d), buf);
        Some((seq + 1, len))
    }

    /// `SYSLOG_ACTION_SIZE_UNREAD` (from a reader, not `/proc/kmsg`).
    fn syslog_size_unread(&mut self) -> usize {
        let Some((seq, _)) = self.read_valid(self.syslog_seq) else {
            return 0;
        };
        if seq != self.syslog_seq {
            self.syslog_seq = seq;
            self.syslog_partial = 0;
        }
        let sum: usize = (seq..self.next_seq)
            .map(|s| text_size(&self.desc(s), self.rec_text(&self.desc(s))))
            .sum();
        sum - self.syslog_partial
    }

    /// Total `syslog(2)` text size from `clear_seq` on — sizes a buffer.
    fn syslog_all_size(&self) -> usize {
        let start = self.clear_seq.max(self.first_seq);
        (start..self.next_seq)
            .map(|s| text_size(&self.desc(s), self.rec_text(&self.desc(s))))
            .sum()
    }

    /// Install larger rings and move every record into them, keeping their
    /// sequence numbers. Returns the replaced rings for the caller to drop
    /// outside the lock.
    fn grow(&mut self, mut text: Box<[u8]>, mut descs: Box<[Desc]>) -> ReplacedRings {
        let size = text.len() as u64;
        let ndesc = descs.len() as u64;
        let mut lpos = 0u64;
        let mut first = self.first_seq;
        // Keep the newest records that fit (all of them when growing).
        while self.next_seq - first > ndesc {
            first += 1;
        }
        for seq in first..self.next_seq {
            let d = self.desc(seq);
            let t = self.rec_text(&d);
            let len = t.len() as u64;
            if lpos % size + len > size {
                lpos += size - lpos % size;
            }
            let p = (lpos % size) as usize;
            text[p..p + t.len()].copy_from_slice(t);
            descs[(seq % ndesc) as usize] = Desc { begin: lpos, ..d };
            lpos += len;
        }
        self.first_seq = first;
        self.head_lpos = lpos;
        (self.text_dyn.replace(text), self.descs_dyn.replace(descs))
    }

    fn reset(&mut self) {
        self.head_lpos = 0;
        self.first_seq = 0;
        self.next_seq = 0;
        self.clear_seq = 0;
        self.syslog_seq = 0;
        self.syslog_partial = 0;
        self.cont.active = false;
        self.cont.len = 0;
        self.cont.flags = 0;
        self.cont_broken = [0; CALLER_IDS.div_ceil(64)];
    }
}

/// Caller id of ordinary (task-context) kernel text on `cpu`.
///
/// Linux's `printk_caller_id` is the task pid in task context and
/// `0x80000000 + cpu` otherwise, so a line an interrupt prints never extends
/// the half-line of the task it interrupted. NARF's trap writers are the
/// interrupt-context printers; [`trap_caller`] is their id.
fn task_caller(cpu: usize) -> usize {
    cpu % narf_lib::percpu::MAX_CPUS
}

/// Caller id of trap-context text ([`try_record_trap`]) on `cpu`.
fn trap_caller(cpu: usize) -> usize {
    narf_lib::percpu::MAX_CPUS + task_caller(cpu)
}

/// How many caller ids there are: a task's and a trap's per CPU.
const CALLER_IDS: usize = 2 * narf_lib::percpu::MAX_CPUS;

/// Where `Store::cont_broken` keeps the bit of `caller`: (word, mask).
fn caller_bit(caller: usize) -> (usize, u64) {
    let caller = caller % CALLER_IDS;
    (caller / 64, 1 << (caller % 64))
}

/// Commit the "messages dropped" notice for every record attempt that could
/// not enter the store since the last notice ([`note_dropped`]).
///
/// Linux's ringbuffer never refuses a writer, so a reader only ever loses
/// whole records, and the console prints `** %lu printk messages dropped **`
/// in place of what it could not keep up with (`console_prepend_dropped`).
/// NARF's store is lock-based: trap text cannot wait indefinitely for a lock
/// a stopped or interrupted holder owns, so it can be refused. A refused
/// record leaves no sequence-number gap for a reader to notice; this record
/// makes the loss explicit at the point it happened instead.
fn report_dropped(st: &mut Store, ts_nsec: u64) {
    let n = DROPPED.swap(0, Ordering::Relaxed);
    if n == 0 {
        return;
    }
    let mut text = [0u8; 64];
    let mut len = 0;
    let mut num = [0u8; 24];
    let digits = fmt_u64(n, 0, b' ', &mut num);
    for part in [
        &b"** "[..],
        &num[..digits],
        &b" printk messages dropped **"[..],
    ] {
        text[len..len + part.len()].copy_from_slice(part);
        len += part.len();
    }
    st.commit(
        LOG_KERN,
        DEFAULT_MESSAGE_LOGLEVEL as u8,
        LOG_NEWLINE,
        ts_nsec,
        &text[..len],
    );
}

// ── formatting ──────────────────────────────────────────────────────

/// Fixed-size output buffer with Linux's truncation semantics.
struct Bounded {
    buf: [u8; PRINTK_MESSAGE_MAX],
    cap: usize,
    len: usize,
}

impl Bounded {
    fn new(cap: usize) -> Self {
        Self {
            buf: [0; PRINTK_MESSAGE_MAX],
            cap: cap.min(PRINTK_MESSAGE_MAX),
            len: 0,
        }
    }

    /// `append_char`: store if there is room.
    fn ch(&mut self, c: u8) {
        if self.len < self.cap {
            self.buf[self.len] = c;
            self.len += 1;
        }
    }

    /// `scnprintf(p, e - p, ...)`: at most `room - 1` bytes (one is kept for
    /// the NUL a C string needs).
    fn snp(&mut self, s: &[u8]) {
        let room = self.cap - self.len;
        let n = s.len().min(room.saturating_sub(1));
        self.buf[self.len..self.len + n].copy_from_slice(&s[..n]);
        self.len += n;
    }

    fn put(&mut self, s: &[u8]) {
        for &c in s {
            self.ch(c);
        }
    }
}

/// Decimal formatting into a small stack buffer, right-aligned to `width`
/// with `pad`.
fn fmt_u64(mut v: u64, width: usize, pad: u8, out: &mut [u8; 24]) -> usize {
    let mut tmp = [0u8; 20];
    let mut n = 0;
    loop {
        tmp[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let mut len = 0;
    while len + n < width {
        out[len] = pad;
        len += 1;
    }
    for i in (0..n).rev() {
        out[len] = tmp[i];
        len += 1;
    }
    len
}

/// `info_print_ext_header` + `msg_print_ext_body` — one `/dev/kmsg` record:
/// `"<prio>,<seq>,<ts_usec>,<flags>;<escaped text>\n"`.
fn format_ext(d: &Desc, text: &[u8], w: &mut Bounded) {
    let mut hdr = [0u8; 80];
    let mut h = 0;
    let mut num = [0u8; 24];
    let prio = ((d.facility as u64) << 3) | d.level as u64;
    for v in [prio, d.seq, d.ts_nsec / 1000] {
        let n = fmt_u64(v, 0, b' ', &mut num);
        hdr[h..h + n].copy_from_slice(&num[..n]);
        h += n;
        hdr[h] = b',';
        h += 1;
    }
    hdr[h] = if d.flags & LOG_CONT != 0 { b'c' } else { b'-' };
    h += 1;
    hdr[h] = b';';
    h += 1;
    w.snp(&hdr[..h]);
    // `msg_add_ext_text`: escape non-printables and '\'.
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &c in text {
        if !(b' '..127).contains(&c) || c == b'\\' {
            w.snp(&[b'\\', b'x', HEX[(c >> 4) as usize], HEX[(c & 15) as usize]]);
        } else {
            w.ch(c);
        }
    }
    w.ch(b'\n');
}

/// `info_print_prefix(info, syslog=true, time=true)`:
/// `"<prio>[%5lu.%06lu] "`.
fn syslog_prefix(d: &Desc, out: &mut [u8; 48]) -> usize {
    let mut num = [0u8; 24];
    let mut p = 0;
    let mut put = |s: &[u8], p: &mut usize| {
        out[*p..*p + s.len()].copy_from_slice(s);
        *p += s.len();
    };
    put(b"<", &mut p);
    let n = fmt_u64(
        ((d.facility as u64) << 3) | d.level as u64,
        0,
        b' ',
        &mut num,
    );
    put(&num[..n], &mut p);
    put(b">[", &mut p);
    let n = fmt_u64(d.ts_nsec / 1_000_000_000, 5, b' ', &mut num);
    put(&num[..n], &mut p);
    put(b".", &mut p);
    let n = fmt_u64((d.ts_nsec % 1_000_000_000) / 1000, 6, b'0', &mut num);
    put(&num[..n], &mut p);
    put(b"] ", &mut p);
    p
}

/// `get_record_print_text_size` — the size `record_print_text` would
/// produce, before buffer truncation.
fn text_size(d: &Desc, text: &[u8]) -> usize {
    let mut pfx = [0u8; 48];
    let prefix_len = syslog_prefix(d, &mut pfx);
    let lines = 1 + text.iter().filter(|&&b| b == b'\n').count();
    prefix_len * lines + text.len() + 1
}

/// `record_print_text(r, syslog=true, time=true)`: every line of the record
/// prefixed, a trailing newline added, lines that would not fit the
/// `PRINTK_MESSAGE_MAX` buffer (with its terminator) dropped.
fn record_print_text(d: &Desc, text: &[u8], w: &mut Bounded) {
    let mut pfx = [0u8; 48];
    let prefix_len = syslog_prefix(d, &mut pfx);
    for line in text.split(|&b| b == b'\n') {
        if w.len + prefix_len + line.len() + 1 + 1 > w.cap {
            break;
        }
        w.put(&pfx[..prefix_len]);
        w.put(line);
        w.put(b"\n");
    }
}

/// [`record_print_text`] straight into `out`, cut at its end. Returns the
/// bytes written. Needs no staging buffer: the panic path runs on whatever
/// stack is left.
fn print_text_into(d: &Desc, text: &[u8], out: &mut [u8]) -> usize {
    let mut pfx = [0u8; 48];
    let prefix_len = syslog_prefix(d, &mut pfx);
    print_lines_into(&pfx[..prefix_len], text, out)
}

/// Every line of `text` after `prefix`, into `out`, cut at its end.
fn print_lines_into(prefix: &[u8], text: &[u8], out: &mut [u8]) -> usize {
    let mut at = 0;
    for line in text.split(|&b| b == b'\n') {
        for part in [prefix, line, &b"\n"[..]] {
            let n = part.len().min(out.len() - at);
            out[at..at + n].copy_from_slice(&part[..n]);
            at += n;
        }
    }
    at
}

/// Which records a dumper still has to read (`struct kmsg_dump_iter`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct KmsgDumpIter {
    /// The oldest record to dump.
    pub cur_seq: u64,
    /// One past the newest record to dump.
    pub next_seq: u64,
}

// ── global store ────────────────────────────────────────────────────

static RING: IrqSafeSpinLock<Store> = IrqSafeSpinLock::new(Store::new());

/// `log_wait`: the wait queue `/dev/kmsg` and `syslog(2)` pollers sleep on.
pub static KMSG_WAIT: narf_lib::readiness::WaitQueue = narf_lib::readiness::WaitQueue::new();

/// `wake_up_klogd`'s pending bit. A record can be committed from any context
/// — an interrupt, a trap, a scheduler or wait-queue path holding its own lock
/// — so, as Linux does with `irq_work`, the commit only marks the wake
/// pending and [`flush_kmsg_wakeups`] performs it from task context.
static KMSG_WAKE_PENDING: AtomicBool = AtomicBool::new(false);

/// `wake_up_klogd_work_func`: wake the `/dev/kmsg` pollers if a record was
/// committed since the last call. Run from task context with no lock held
/// (NARF runs it from an executor pump; it costs one atomic load when idle).
pub fn flush_kmsg_wakeups() {
    if KMSG_WAKE_PENDING.load(Ordering::Acquire) && KMSG_WAKE_PENDING.swap(false, Ordering::AcqRel)
    {
        KMSG_WAIT.wake(KMSG_POLL_IN);
    }
}

/// `POLLIN` in the poll ABI every NARF readiness bit set uses.
const KMSG_POLL_IN: u32 = 0x0001;

/// Re-entrancy guard: the CPU currently inside the store's critical section
/// (`usize::MAX` when none). A `record` from an NMI or fault on THAT CPU
/// would spin forever on the lock it interrupted, so it is dropped instead.
/// Other CPUs simply wait for the lock — their messages are not lost.
static IN_RECORD: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Record attempts refused since the last "messages dropped" notice (see
/// [`report_dropped`]).
static DROPPED: AtomicU64 = AtomicU64::new(0);

fn note_dropped() {
    DROPPED.fetch_add(1, Ordering::Relaxed);
}

/// How long trap-context text waits for a store lock another CPU holds.
///
/// Every store critical section is short and bounded: one record's copy, or
/// one record's render for a reader. A `/dev/kmsg` reader (journald) takes
/// the lock once per record, so during a burst it holds it often. Trap
/// text that only TRIED the lock was refused whenever it collided with one
/// of those reads, which tore every line of a watchdog dump. Waiting a
/// bounded time for a holder on another CPU loses nothing to ordinary
/// contention, while a holder that never releases (a CPU stopped by the
/// panic NMI with the lock held) costs one wait, not one per line: see
/// [`TRAP_WAIT_EXPIRED`].
const TRAP_WAIT_NS: u64 = 2_000_000;

/// Bound for [`TRAP_WAIT_NS`] before the record clock is installed.
const TRAP_WAIT_SPINS: u32 = 1 << 20;

/// Set when a trap writer's bounded wait expired; later trap writers only
/// try the lock until any writer gets it again.
static TRAP_WAIT_EXPIRED: AtomicBool = AtomicBool::new(false);

/// The store was entered: trap text may wait for it again. Reads first so
/// the common case writes no shared cache line.
fn clear_trap_wait_expired() {
    if TRAP_WAIT_EXPIRED.load(Ordering::Relaxed) {
        TRAP_WAIT_EXPIRED.store(false, Ordering::Relaxed);
    }
}

/// Take the store for trap text: wait a bounded time for a holder on another
/// CPU (see [`TRAP_WAIT_NS`]), never for one on this CPU (the caller has
/// already checked [`IN_RECORD`]).
fn lock_for_trap() -> Option<IrqSafeSpinLockGuard<'static, Store>> {
    if let Some(g) = RING.try_lock() {
        clear_trap_wait_expired();
        return Some(g);
    }
    if TRAP_WAIT_EXPIRED.load(Ordering::Relaxed) {
        return None;
    }
    let start = now_ns();
    let mut spins: u32 = 0;
    loop {
        core::hint::spin_loop();
        if let Some(g) = RING.try_lock() {
            clear_trap_wait_expired();
            return Some(g);
        }
        spins = spins.wrapping_add(1);
        // Trap context runs with interrupts masked: answer TLB-shootdown and
        // membarrier requests while waiting, as `IrqSafeSpinLock::lock` does.
        if spins & 0xFF == 0 {
            narf_lib::sync::service_masked_work();
        }
        let expired = if start != 0 {
            now_ns().saturating_sub(start) >= TRAP_WAIT_NS
        } else {
            spins >= TRAP_WAIT_SPINS
        };
        if expired {
            TRAP_WAIT_EXPIRED.store(true, Ordering::Relaxed);
            return None;
        }
    }
}

/// The CPU the kernel is panicking on; `usize::MAX` while it is not.
static PANIC_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Every other CPU has stopped: nothing else can be using the store.
static PANIC_ALONE: AtomicBool = AtomicBool::new(false);

/// The panic path is inside the store. An NMI that lands there finds it set
/// and keeps out.
static PANIC_BUSY: AtomicBool = AtomicBool::new(false);

/// [`Store::grow`] is replacing the rings: the one change to the store that
/// is not safe to read half done.
static GROWING: AtomicBool = AtomicBool::new(false);

/// The kernel panics on the calling CPU, which never returns to the code it
/// interrupted. From here on this CPU does not wait for the store lock.
/// `alone` says that every other CPU has stopped, which lets it use the store
/// whoever holds the lock. Called again when the panic path itself faulted:
/// what was interrupted never leaves the store then.
pub(crate) fn enter_panic(alone: bool) {
    PANIC_BUSY.store(false, Ordering::Release);
    PANIC_ALONE.store(alone, Ordering::Release);
    PANIC_CPU.store(narf_lib::percpu::current_cpu(), Ordering::Release);
}

/// The panic path's [`with_store`]. Never blocks: alone, it needs no lock;
/// otherwise it waits a bounded time ([`lock_for_trap`]).
fn with_store_in_panic<R>(cpu: usize, f: impl FnOnce(&mut Store) -> R) -> Option<R> {
    if PANIC_BUSY.swap(true, Ordering::AcqRel) {
        return None;
    }
    let r = if !PANIC_ALONE.load(Ordering::Acquire) {
        if IN_RECORD.load(Ordering::Acquire) == cpu {
            None
        } else {
            lock_for_trap().map(|mut g| f(&mut g))
        }
    } else if let Some(mut g) = RING.try_lock() {
        Some(f(&mut g))
    } else if GROWING.load(Ordering::Acquire) {
        None
    } else {
        // SAFETY: the lock's holder is a stopped CPU, or the code on this CPU
        // that the panic interrupted and never returns to (`enter_panic`'s
        // contract), so nobody else reads or writes the store, now or later;
        // `PANIC_BUSY` keeps an NMI on this CPU out. The holder may have been
        // stopped inside an update. Its counters are single words, each old
        // or new, and `rec_text` checks a descriptor's block against the ring,
        // so every state one update leaves is usable; `GROWING` excludes the
        // replacement of the rings.
        Some(f(unsafe { &mut *RING.as_ptr() }))
    };
    PANIC_BUSY.store(false, Ordering::Release);
    r
}

fn with_store<R>(f: impl FnOnce(&mut Store) -> R) -> Option<R> {
    let cpu = narf_lib::percpu::current_cpu();
    if PANIC_CPU.load(Ordering::Acquire) == cpu {
        return with_store_in_panic(cpu, f);
    }
    if IN_RECORD.load(Ordering::Acquire) == cpu {
        return None;
    }
    let mut g = RING.lock();
    IN_RECORD.store(cpu, Ordering::Release);
    let r = f(&mut g);
    IN_RECORD.store(usize::MAX, Ordering::Release);
    drop(g);
    Some(r)
}

/// Monotonic clock for record timestamps (ns), installed once the kernel's
/// clocksource is calibrated. Until then records are stamped 0 — Linux's
/// early-boot `[    0.000000]` before `sched_clock` runs.
static CLOCK: AtomicUsize = AtomicUsize::new(0);

/// Install the timestamp source. It must be callable from any context
/// (IRQ, with locks held) and must not log.
pub fn set_clock(f: fn() -> u64) {
    CLOCK.store(f as usize, Ordering::Release);
}

pub(crate) fn now_ns() -> u64 {
    let f = CLOCK.load(Ordering::Acquire);
    if f == 0 {
        return 0;
    }
    // SAFETY: only `set_clock` stores here, from a `fn() -> u64`.
    let f: fn() -> u64 = unsafe { core::mem::transmute(f) };
    f()
}

/// Record kernel console text at `DEFAULT_MESSAGE_LOGLEVEL`.
pub fn record(s: &str) {
    record_level(DEFAULT_MESSAGE_LOGLEVEL, s);
}

/// Record kernel console text at `level`. Text is split into records at
/// `\n`; an unterminated fragment waits for the rest of its line.
pub fn record_level(level: u32, s: &str) {
    if s.is_empty() {
        return;
    }
    let ts = now_ns();
    let cpu = narf_lib::percpu::current_cpu();
    let stored = with_store(|st| {
        report_dropped(st, ts);
        st.append(level.min(7) as u8, ts, task_caller(cpu), s.as_bytes());
    });
    if stored.is_none() {
        // An NMI or fault on the CPU inside the store's critical section.
        note_dropped();
    } else {
        clear_trap_wait_expired();
    }
}

/// Non-blocking [`record_level`]: `false` when the store lock is
/// held (by any CPU, this one included) and nothing was recorded.
/// For callers that may hold arbitrary locks — the allocator's
/// failure report is the one that matters — where waiting for the
/// store could deadlock against a holder waiting on them. The
/// caller defers and retries; a refused record is not counted as
/// dropped, because the retry is expected to land it.
pub fn try_record_level(level: u32, s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let cpu = narf_lib::percpu::current_cpu();
    if IN_RECORD.load(Ordering::Acquire) == cpu {
        return false;
    }
    let Some(mut store) = RING.try_lock() else {
        return false;
    };
    IN_RECORD.store(cpu, Ordering::Release);
    let ts = now_ns();
    report_dropped(&mut store, ts);
    store.append(level.min(7) as u8, ts, task_caller(cpu), s.as_bytes());
    IN_RECORD.store(usize::MAX, Ordering::Release);
    drop(store);
    clear_trap_wait_expired();
    true
}

/// Trap text: never wait for a store lock the interrupted code on this CPU
/// holds, and wait only a bounded time for one held elsewhere (see
/// [`TRAP_WAIT_NS`]). Text that cannot be stored is counted and reported by
/// the next record that is ([`report_dropped`]), never silently lost. Keep the
/// ordinary continuation and timestamp format so kmsg readers and
/// persistent-log exports can capture diagnostics on hosts without an
/// attached serial console. No allocation or console I/O.
pub(crate) fn try_record_trap(s: &str) {
    if s.is_empty() {
        return;
    }
    if !record_trap_level(DEFAULT_MESSAGE_LOGLEVEL as u8, s) {
        note_dropped();
    }
}

/// The panic report, at `KERN_EMERG` as Linux prints it (`pr_emerg`). `false`
/// when it could not be stored.
pub(crate) fn record_panic(s: &str) -> bool {
    record_trap_level(0, s)
}

fn record_trap_level(level: u8, s: &str) -> bool {
    let cpu = narf_lib::percpu::current_cpu();
    let ts = now_ns();
    let append = |store: &mut Store| {
        report_dropped(store, ts);
        store.append(level, ts, trap_caller(cpu), s.as_bytes());
    };
    if PANIC_CPU.load(Ordering::Acquire) == cpu {
        return with_store_in_panic(cpu, append).is_some();
    }
    if IN_RECORD.load(Ordering::Acquire) == cpu {
        return false;
    }
    let Some(mut store) = lock_for_trap() else {
        return false;
    };
    IN_RECORD.store(cpu, Ordering::Release);
    append(&mut store);
    IN_RECORD.store(usize::MAX, Ordering::Release);
    true
}

/// `kmsg_dump_rewind`: an iterator over the records since the log was last
/// cleared.
pub fn kmsg_dump_rewind() -> KmsgDumpIter {
    with_store(|s| KmsgDumpIter {
        cur_seq: s.clear_seq,
        next_seq: s.next_seq,
    })
    .unwrap_or_default()
}

/// `kmsg_dump_get_buffer(iter, true, ..)`: the next block of the log for a
/// dumper, newest block first, each line as `<prio>[time] text`. Returns its
/// length, or `None` when no record is left. Does not allocate.
pub fn kmsg_dump_get_buffer(iter: &mut KmsgDumpIter, buf: &mut [u8]) -> Option<usize> {
    with_store(|s| s.dump_get_buffer(iter, buf)).flatten()
}

/// The first record at or after `seq` for a console replay, cut at the end of
/// `buf`: where to go on, and its length. `None` past the newest record.
pub(crate) fn replay_record(seq: u64, buf: &mut [u8]) -> Option<(u64, usize)> {
    with_store(|s| s.replay_record(seq, buf)).flatten()
}

/// Store one complete message from userspace (`/dev/kmsg` write) with an
/// explicit facility and level. One trailing newline is stripped; the text
/// is truncated to [`RECORD_TEXT_MAX`].
pub fn emit(facility: u8, level: u8, text: &[u8]) {
    let ts = now_ns();
    let stored = with_store(|st| {
        report_dropped(st, ts);
        st.emit(facility, level, ts, text);
    });
    if stored.is_none() {
        note_dropped();
    }
}

/// `prb_first_valid_seq` — the oldest stored record.
pub fn first_seq() -> u64 {
    with_store(|s| s.first_seq).unwrap_or(0)
}

/// `prb_next_seq` — one past the newest record.
pub fn next_seq() -> u64 {
    with_store(|s| s.next_seq).unwrap_or(0)
}

/// `clear_seq` — where the last `SYSLOG_ACTION_CLEAR` left `READ_ALL`.
pub fn clear_seq() -> u64 {
    with_store(|s| s.clear_seq).unwrap_or(0)
}

/// `log_buf_len` — the text buffer size (`SYSLOG_ACTION_SIZE_BUFFER`).
pub fn log_buf_len() -> usize {
    with_store(|s| s.text().len()).unwrap_or(DEFAULT_LOG_BUF_LEN)
}

/// `devkmsg_read`'s record step: render the record at `*cursor` into `out`.
pub fn kmsg_read(cursor: &mut u64, out: &mut [u8]) -> KmsgRead {
    with_store(|s| s.kmsg_read(cursor, out)).unwrap_or(KmsgRead::Empty)
}

/// `devkmsg_poll`: `None` when no record is at or after `cursor`;
/// `Some(vanished)` otherwise, `vanished` meaning the cursor's own record
/// was overwritten (Linux adds `EPOLLERR | EPOLLPRI`).
pub fn kmsg_poll(cursor: u64) -> Option<bool> {
    with_store(|s| s.read_valid(cursor).map(|(seq, _)| seq != cursor)).flatten()
}

/// `SYSLOG_ACTION_READ` into a kernel buffer; returns bytes produced.
pub fn syslog_read(out: &mut [u8]) -> usize {
    with_store(|s| s.syslog_read(out)).unwrap_or(0)
}

/// `SYSLOG_ACTION_READ_ALL` (`clear == false`) / `READ_CLEAR`.
pub fn syslog_read_all(out: &mut [u8], clear: bool) -> usize {
    with_store(|s| s.syslog_read_all(out, clear)).unwrap_or(0)
}

/// Bytes `syslog_read_all` would produce with an unlimited buffer — lets a
/// caller size its buffer before taking the store lock.
pub fn syslog_all_size() -> usize {
    with_store(|s| s.syslog_all_size()).unwrap_or(0)
}

/// `SYSLOG_ACTION_SIZE_UNREAD`.
pub fn syslog_size_unread() -> usize {
    with_store(|s| s.syslog_size_unread()).unwrap_or(0)
}

/// `syslog_clear()` — `clear_seq = prb_next_seq()`.
pub fn syslog_clear() {
    let _ = with_store(|s| s.clear_seq = s.next_seq);
}

/// Test/boot hook: reset the `SYSLOG_ACTION_READ` and `CLEAR` cursors.
#[doc(hidden)]
pub fn __reset_syslog_cursors() {
    let _ = with_store(|s| {
        s.syslog_seq = 0;
        s.syslog_partial = 0;
        s.clear_seq = 0;
    });
}

/// The text of every stored record from `seq` on, each followed by `\n`
/// (no prefixes). Diagnostic/test helper; allocates outside the lock.
pub fn text_since(seq: u64) -> Vec<u8> {
    for _ in 0..4 {
        let need = with_store(|s| {
            let start = seq.max(s.first_seq);
            (start..s.next_seq)
                .map(|q| s.desc(q).len as usize + 1)
                .sum::<usize>()
        })
        .unwrap_or(0);
        let mut out = alloc::vec![0u8; need];
        let got = with_store(|s| {
            let start = seq.max(s.first_seq);
            let mut n = 0;
            for q in start..s.next_seq {
                let d = s.desc(q);
                let t = s.rec_text(&d);
                if n + t.len() + 1 > out.len() {
                    return None;
                }
                out[n..n + t.len()].copy_from_slice(t);
                out[n + t.len()] = b'\n';
                n += t.len() + 1;
            }
            Some(n)
        })
        .flatten();
        if let Some(n) = got {
            out.truncate(n);
            return out;
        }
    }
    Vec::new()
}

/// All stored record text (see [`text_since`]).
pub fn snapshot() -> Vec<u8> {
    text_since(0)
}

/// One chunk of stored records rendered for an external log sink.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Export {
    /// `[sssss.uuuuuu] text\n` per record (the `dmesg` default format).
    pub text: Vec<u8>,
    /// First record NOT included: pass it back to continue without
    /// duplicating or skipping a stored record.
    pub next_seq: u64,
    /// Records from the requested `seq` already overwritten by the ring.
    pub lost: u64,
}

/// Upper bound of the `[sssss.uuuuuu] ` prefix [`export_since`] renders.
const EXPORT_PREFIX_MAX: usize = 32;

/// Render records from `seq` on, stopping before the text would exceed
/// `max_bytes` (a single record longer than that is still exported alone, so
/// progress is guaranteed). Allocates outside the store lock, like
/// [`text_since`]. With `wait == false` the store lock is only tried, never
/// spun on: the fatal path must not deadlock on a CPU that died holding it.
/// `None` means the store was busy (or re-entered from this CPU).
pub fn export_since(seq: u64, max_bytes: usize, wait: bool) -> Option<Export> {
    let with = |f: &mut dyn FnMut(&mut Store)| -> bool {
        let cpu = narf_lib::percpu::current_cpu();
        if PANIC_CPU.load(Ordering::Acquire) == cpu {
            return with_store_in_panic(cpu, |s| f(s)).is_some();
        }
        if IN_RECORD.load(Ordering::Acquire) == cpu {
            return false;
        }
        let g = if wait {
            Some(RING.lock())
        } else {
            RING.try_lock()
        };
        let Some(mut g) = g else {
            return false;
        };
        IN_RECORD.store(cpu, Ordering::Release);
        f(&mut g);
        IN_RECORD.store(usize::MAX, Ordering::Release);
        true
    };
    for _ in 0..4 {
        // Pass 1: size the chunk (an upper bound per prefix).
        let mut plan = (0u64, 0u64, 0usize);
        if !with(&mut |s| {
            let start = seq.max(s.first_seq);
            let mut end = start;
            let mut need = 0usize;
            while end < s.next_seq {
                let n = s.desc(end).len as usize + EXPORT_PREFIX_MAX + 1;
                if end > start && need + n > max_bytes {
                    break;
                }
                need += n;
                end += 1;
            }
            plan = (start, end, need);
        }) {
            return None;
        }
        let (start, end, need) = plan;
        let mut out = alloc::vec![0u8; need];
        let mut filled = None;
        if !with(&mut |s| {
            // The ring may have moved between passes; retry on eviction.
            if s.first_seq > start || s.next_seq < end {
                return;
            }
            let mut n = 0;
            for q in start..end {
                let d = s.desc(q);
                let mut w = SliceWriter {
                    buf: &mut out[n..],
                    len: 0,
                };
                let secs = d.ts_nsec / 1_000_000_000;
                let usecs = (d.ts_nsec % 1_000_000_000) / 1_000;
                let _ = core::fmt::Write::write_fmt(&mut w, format_args!("[{secs:5}.{usecs:06}] "));
                n += w.len;
                let t = s.rec_text(&d);
                if n + t.len() + 1 > out.len() {
                    return;
                }
                out[n..n + t.len()].copy_from_slice(t);
                out[n + t.len()] = b'\n';
                n += t.len() + 1;
            }
            filled = Some(n);
        }) {
            return None;
        }
        if let Some(n) = filled {
            out.truncate(n);
            return Some(Export {
                text: out,
                next_seq: end,
                lost: start.saturating_sub(seq),
            });
        }
    }
    None
}

/// Bounded `fmt::Write` into a byte slice (silently truncating).
struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl core::fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let room = self.buf.len().saturating_sub(self.len);
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Test-only: empty the store and every cursor.
#[doc(hidden)]
pub fn __reset_for_test() {
    let _ = with_store(|s| s.reset());
}

// ── log_buf_len= ────────────────────────────────────────────────────

/// `new_log_buf_len` — set by `log_buf_len=`, consumed by `setup_log_buf`.
static NEW_LOG_BUF_LEN: AtomicU64 = AtomicU64::new(0);

/// `memparse`: `simple_strtoull(s, &end, 0)` then an optional
/// K/M/G/T/P/E suffix (each a further `<< 10`). Returns 0 when no number
/// is present, like Linux.
pub fn memparse(s: &str) -> u64 {
    let b = s.as_bytes();
    // `_parse_integer_fixup_radix`: "0x" means hex only when a hex digit
    // follows; any other leading '0' means octal.
    let (radix, mut i) =
        if b.len() >= 3 && b[0] == b'0' && (b[1] | 0x20) == b'x' && b[2].is_ascii_hexdigit() {
            (16u64, 2)
        } else if b.first() == Some(&b'0') {
            (8, 1)
        } else {
            (10, 0)
        };
    let mut v: u64 = 0;
    let start = i;
    while i < b.len() {
        let d = match b[i] {
            c @ b'0'..=b'9' => (c - b'0') as u64,
            c @ b'a'..=b'f' => (c - b'a' + 10) as u64,
            c @ b'A'..=b'F' => (c - b'A' + 10) as u64,
            _ => break,
        };
        if d >= radix {
            break;
        }
        v = v.wrapping_mul(radix).wrapping_add(d);
        i += 1;
    }
    if i == start && radix != 8 {
        return 0;
    }
    let shift = match b.get(i).map(|c| c | 0x20) {
        Some(b'e') => 60,
        Some(b'p') => 50,
        Some(b't') => 40,
        Some(b'g') => 30,
        Some(b'm') => 20,
        Some(b'k') => 10,
        _ => 0,
    };
    v.wrapping_shl(shift)
}

/// `log_buf_len_update`: the text-buffer size `log_buf_len=<arg>` would
/// install, or `None` when it would not grow the buffer. Clamped to
/// [`LOG_BUF_LEN_MAX`], rounded up to a power of two, and only taken when
/// larger than the current `log_buf_len`.
pub fn log_buf_len_value(arg: &str, current: usize) -> Option<usize> {
    let mut size = memparse(arg);
    if size > LOG_BUF_LEN_MAX {
        size = LOG_BUF_LEN_MAX;
    }
    if size != 0 {
        size = size.next_power_of_two();
    }
    (size > current as u64).then_some(size as usize)
}

/// `log_buf_len_setup` — the `log_buf_len=` early parameter.
pub fn log_buf_len_setup(arg: &str) {
    if memparse(arg) > LOG_BUF_LEN_MAX {
        crate::write_str_level(3, "log_buf over 2G is not supported.\n");
    }
    if let Some(size) = log_buf_len_value(arg, log_buf_len()) {
        NEW_LOG_BUF_LEN.store(size as u64, Ordering::Release);
    }
}

fn try_zeroed<T: Copy>(n: usize, zero: T) -> Option<Box<[T]>> {
    let mut v: Vec<T> = Vec::new();
    v.try_reserve_exact(n).ok()?;
    v.resize(n, zero);
    Some(v.into_boxed_slice())
}

/// `setup_log_buf`: once the heap is live, install the buffer
/// `log_buf_len=` asked for and migrate the boot log into it. Allocation
/// happens before the store lock is taken and the replaced rings are freed
/// after it is dropped, so the allocator can never recurse into the store.
pub fn setup_log_buf() {
    use core::fmt::Write as _;
    let size = NEW_LOG_BUF_LEN.swap(0, Ordering::AcqRel) as usize;
    if size == 0 || size <= log_buf_len() {
        return;
    }
    let Some(text) = try_zeroed(size, 0u8) else {
        let _ = writeln!(
            crate::PriorityWriter::<3>,
            "log_buf_len: {size} text bytes not available"
        );
        return;
    };
    let ndesc = size >> PRB_AVGBITS;
    let Some(descs) = try_zeroed(ndesc, EMPTY_DESC) else {
        let _ = writeln!(
            crate::PriorityWriter::<3>,
            "log_buf_len: {} desc bytes not available",
            ndesc * core::mem::size_of::<Desc>()
        );
        return;
    };
    let old = with_store(|s| {
        GROWING.store(true, Ordering::Release);
        let old = s.grow(text, descs);
        GROWING.store(false, Ordering::Release);
        old
    });
    drop(old);
    let _ = writeln!(crate::Writer, "log_buf_len: {} bytes", log_buf_len());
}

// ── console loglevel ────────────────────────────────────────────────

/// `console_loglevel` — messages at a level NUMERICALLY LOWER than this go
/// to the console (`kernel/printk/printk.c`). `syslog(2)`'s
/// `SYSLOG_ACTION_CONSOLE_{OFF,ON,LEVEL}` read and write it, and
/// `/proc/sys/kernel/printk` reports it as its first field.
///
static CONSOLE_LOGLEVEL: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(7);

/// `minimum_console_loglevel` — `CONSOLE_LEVEL` is clamped up to this, so
/// console output can never be silenced below emergencies.
pub const MINIMUM_CONSOLE_LOGLEVEL: u32 = 1;
/// `default_message_loglevel`.
pub const DEFAULT_MESSAGE_LOGLEVEL: u32 = 4;
/// `default_console_loglevel` — also `CONSOLE_ON`'s restore target when no
/// level was saved.
pub const DEFAULT_CONSOLE_LOGLEVEL: u32 = 7;

pub fn console_loglevel() -> u32 {
    CONSOLE_LOGLEVEL.load(Ordering::Relaxed)
}

pub fn set_console_loglevel(level: u32) {
    CONSOLE_LOGLEVEL.store(level, Ordering::Relaxed);
}

/// `CONSOLE_LOGLEVEL_MOTORMOUTH`: every message reaches the console.
const CONSOLE_LOGLEVEL_MOTORMOUTH: u32 = 15;

/// `printk.console_no_auto_verbose`
static NO_AUTO_VERBOSE: AtomicBool = AtomicBool::new(false);

pub fn console_no_auto_verbose() -> bool {
    NO_AUTO_VERBOSE.load(Ordering::Relaxed)
}

pub fn set_console_no_auto_verbose(on: bool) {
    NO_AUTO_VERBOSE.store(on, Ordering::Relaxed);
}

/// `console_verbose`: the kernel is dying, so `quiet` and `loglevel=` no longer
/// hide anything from the console.
pub(crate) fn console_verbose() {
    set_console_loglevel(verbose_loglevel(
        console_loglevel(),
        console_no_auto_verbose(),
    ));
}

/// The loglevel [`console_verbose`] sets. 0 is a console switched off.
fn verbose_loglevel(now: u32, no_auto_verbose: bool) -> u32 {
    if now == 0 || no_auto_verbose {
        now
    } else {
        CONSOLE_LOGLEVEL_MOTORMOUTH
    }
}

/// Linux printk rule: a message reaches the physical console when its
/// numeric priority is lower than `console_loglevel`. The log store records
/// it regardless, so quiet boots retain complete diagnostics for dmesg.
pub fn console_allows(message_level: u32) -> bool {
    message_level < console_loglevel()
}

mod tests;
