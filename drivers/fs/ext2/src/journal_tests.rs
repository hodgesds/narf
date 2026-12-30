// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel tests for the JBD2 recovery in `journal.rs` and for the journal
//! load at mount (`Ext2Volume::load_journal_at_mount`), each against the
//! Linux behaviour it reproduces (`fs/jbd2/recovery.c`, `fs/jbd2/journal.c`,
//! `fs/ext4/super.c`).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::journal::{
    block_type, feature, tag_flag, IoFuture, Journal, JournalError, JournalIo, JBD2_MAGIC_NUMBER,
};
use crate::metadata_csum::crc32c;
use narf_lib::tcb_arena::TcbArc;

fn run<F: core::future::Future>(fut: F) -> F::Output {
    let mut fut = core::pin::pin!(fut);
    let waker = core::task::Waker::noop();
    let mut cx = core::task::Context::from_waker(waker);
    loop {
        if let core::task::Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}
fn get32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}

const UUID: [u8; 16] = [
    0x5a, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f,
];

/// A journal image built the way Linux's commit code lays one out
/// (`fs/jbd2/commit.c`).
struct Log {
    bs: usize,
    blocks: Vec<Vec<u8>>,
    compat: u32,
    incompat: u32,
}

impl Log {
    fn new(bs: usize, maxlen: u32, compat: u32, incompat: u32) -> Self {
        Self {
            bs,
            blocks: vec![vec![0u8; bs]; maxlen as usize],
            compat,
            incompat,
        }
    }
    fn csum3(&self) -> bool {
        self.incompat & feature::INCOMPAT_CSUM_V3 != 0
    }
    fn csum2(&self) -> bool {
        self.incompat & feature::INCOMPAT_CSUM_V2 != 0
    }
    fn csum(&self) -> bool {
        self.csum2() || self.csum3()
    }
    fn wide(&self) -> bool {
        self.incompat & feature::INCOMPAT_64BIT != 0
    }
    fn seed(&self) -> u32 {
        crc32c(!0, &UUID)
    }
    fn tag_bytes(&self) -> usize {
        if self.csum3() {
            16
        } else {
            let s = 12 + if self.csum2() { 2 } else { 0 };
            if self.wide() {
                s
            } else {
                s - 4
            }
        }
    }
    fn maxlen(&self) -> u32 {
        self.blocks.len() as u32
    }

    /// The journal superblock (`journal_superblock_t`), checksummed.
    fn superblock(&mut self, sequence: u32, start: u32, head: u32) {
        let (bs, maxlen, compat, incompat, csum) = (
            self.bs,
            self.maxlen(),
            self.compat,
            self.incompat,
            self.csum(),
        );
        let b = &mut self.blocks[0];
        b.fill(0);
        put32(b, 0, JBD2_MAGIC_NUMBER);
        put32(b, 4, block_type::SUPERBLOCK_V2);
        put32(b, 0x0C, bs as u32);
        put32(b, 0x10, maxlen);
        put32(b, 0x14, 1);
        put32(b, 0x18, sequence);
        put32(b, 0x1C, start);
        put32(b, 0x24, compat);
        put32(b, 0x28, incompat);
        b[0x30..0x40].copy_from_slice(&UUID);
        put32(b, 0x58, head);
        if csum {
            b[0x50] = 4;
        }
        Self::seal_superblock(b, csum);
    }

    fn seal_superblock(b: &mut [u8], csum: bool) {
        if csum {
            b[0xFC..0x100].fill(0);
            let c = crc32c(!0, &b[..1024]);
            put32(b, 0xFC, c);
        }
    }

    fn wrap(&self, block: u32) -> u32 {
        if block >= self.maxlen() {
            block - (self.maxlen() - 1)
        } else {
            block
        }
    }

    fn header(b: &mut [u8], kind: u32, sequence: u32) {
        b.fill(0);
        put32(b, 0, JBD2_MAGIC_NUMBER);
        put32(b, 4, kind);
        put32(b, 8, sequence);
    }

    fn seal_tail(&self, b: &mut [u8]) {
        if self.csum() {
            let tail = self.bs - 4;
            b[tail..].fill(0);
            let c = crc32c(self.seed(), b);
            put32(b, tail, c);
        }
    }

    /// A descriptor at `at` naming `entries`, the data blocks after it.
    /// Returns the block after the last data block.
    fn descriptor(&mut self, at: u32, sequence: u32, entries: &[(u64, Vec<u8>)]) -> u32 {
        let mut d = vec![0u8; self.bs];
        Self::header(&mut d, block_type::DESCRIPTOR, sequence);
        let mut off = 12;
        let mut next = self.wrap(at + 1);
        for (i, (target, data)) in entries.iter().enumerate() {
            let mut logged = data.clone();
            let mut flags = 0u16;
            if get32(&logged, 0) == JBD2_MAGIC_NUMBER {
                flags |= tag_flag::ESCAPE;
                logged[..4].fill(0);
            }
            if i > 0 {
                flags |= tag_flag::SAME_UUID;
            }
            if i + 1 == entries.len() {
                flags |= tag_flag::LAST_TAG;
            }
            put32(&mut d, off, *target as u32);
            d[off + 6..off + 8].copy_from_slice(&flags.to_be_bytes());
            if self.wide() {
                put32(&mut d, off + 8, (*target >> 32) as u32);
            }
            let c = crc32c(crc32c(self.seed(), &sequence.to_be_bytes()), &logged);
            if self.csum3() {
                put32(&mut d, off + 12, c);
            } else if self.csum2() {
                d[off + 4..off + 6].copy_from_slice(&(c as u16).to_be_bytes());
            }
            off += self.tag_bytes();
            if i == 0 {
                off += 16;
            }
            self.blocks[next as usize] = logged;
            next = self.wrap(next + 1);
        }
        self.seal_tail(&mut d);
        self.blocks[at as usize] = d;
        next
    }

    /// A commit block (`struct commit_header`) at `at`.
    fn commit(&mut self, at: u32, sequence: u32, sec: u64) {
        let mut c = vec![0u8; self.bs];
        Self::header(&mut c, block_type::COMMIT, sequence);
        c[48..56].copy_from_slice(&sec.to_be_bytes());
        if self.csum() {
            let sum = crc32c(self.seed(), &c);
            put32(&mut c, 16, sum);
        }
        self.blocks[at as usize] = c;
    }

    /// A revoke block at `at`.
    fn revoke(&mut self, at: u32, sequence: u32, targets: &[u64]) {
        let mut r = vec![0u8; self.bs];
        Self::header(&mut r, block_type::REVOKE, sequence);
        let mut off = 16;
        for t in targets {
            if self.wide() {
                r[off..off + 8].copy_from_slice(&t.to_be_bytes());
                off += 8;
            } else {
                put32(&mut r, off, *t as u32);
                off += 4;
            }
        }
        put32(&mut r, 12, off as u32);
        self.seal_tail(&mut r);
        self.blocks[at as usize] = r;
    }
}

/// [`JournalIo`] over a [`Log`] and an in-memory filesystem.
struct Mem {
    log: Vec<Vec<u8>>,
    home: BTreeMap<u64, Vec<u8>>,
    writes: Vec<u64>,
    flushes: u32,
    fail_read: Option<u32>,
}

impl Mem {
    fn new(log: Log) -> Self {
        Self {
            log: log.blocks,
            home: BTreeMap::new(),
            writes: Vec::new(),
            flushes: 0,
            fail_read: None,
        }
    }
}

impl JournalIo for Mem {
    fn read_log<'a>(&'a mut self, block: u32, buf: &'a mut [u8]) -> IoFuture<'a> {
        alloc::boxed::Box::pin(async move {
            if self.fail_read == Some(block) {
                return Err(JournalError::Io);
            }
            let b = self
                .log
                .get(block as usize)
                .ok_or(JournalError::Corrupted)?;
            buf.copy_from_slice(b);
            Ok(())
        })
    }
    fn write_home<'a>(&'a mut self, block: u64, data: &'a [u8]) -> IoFuture<'a> {
        alloc::boxed::Box::pin(async move {
            self.writes.push(block);
            self.home.insert(block, data.to_vec());
            Ok(())
        })
    }
    fn write_log_fua<'a>(&'a mut self, block: u32, data: &'a [u8]) -> IoFuture<'a> {
        alloc::boxed::Box::pin(async move {
            self.log[block as usize] = data.to_vec();
            Ok(())
        })
    }
    fn flush(&mut self) -> IoFuture<'_> {
        alloc::boxed::Box::pin(async move {
            self.flushes += 1;
            Ok(())
        })
    }
}

const BS: usize = 1024;
const MAXLEN: u32 = 1024;
const V3: u32 = feature::INCOMPAT_CSUM_V3 | feature::INCOMPAT_64BIT | feature::INCOMPAT_REVOKE;

fn block_of(byte: u8) -> Vec<u8> {
    vec![byte; BS]
}

fn load(mem: &mut Mem) -> Result<(Journal, crate::journal::RecoveryInfo), JournalError> {
    let first = mem.log[0].clone();
    let mut j = Journal::load_superblock(&first, BS, MAXLEN)?;
    let info = run(j.load(mem, true))?;
    Ok((j, info))
}

// ── journal_check_superblock ────────────────────────────────────────

fn smoke_jbd2_superblock_checks_in_linux_order() -> TestResult {
    let check = |edit: &dyn Fn(&mut Vec<u8>), total: u32| -> Result<(), JournalError> {
        let mut log = Log::new(BS, MAXLEN, 0, V3);
        log.superblock(1, 0, 0);
        let mut b = log.blocks[0].clone();
        edit(&mut b);
        Journal::load_superblock(&b, BS, total).map(|_| ())
    };
    let reseal = |b: &mut Vec<u8>| Log::seal_superblock(b, true);
    type Case = (
        &'static str,
        Result<(), JournalError>,
        Result<(), JournalError>,
    );
    let cases: [Case; 12] = [
        ("valid", check(&|_| {}, MAXLEN), Ok(())),
        (
            "bad magic",
            check(&|b| put32(b, 0, 0), MAXLEN),
            Err(JournalError::Invalid),
        ),
        (
            "blocksize differs from the filesystem's",
            check(
                &|b| {
                    put32(b, 0x0C, 2048);
                    reseal(b)
                },
                MAXLEN,
            ),
            Err(JournalError::Invalid),
        ),
        (
            "unknown superblock type",
            check(&|b| put32(b, 4, block_type::DESCRIPTOR), MAXLEN),
            Err(JournalError::Invalid),
        ),
        (
            "journal file too short",
            check(&|_| {}, MAXLEN - 1),
            Err(JournalError::Invalid),
        ),
        (
            "s_first 0",
            check(
                &|b| {
                    put32(b, 0x14, 0);
                    reseal(b)
                },
                MAXLEN,
            ),
            Err(JournalError::Invalid),
        ),
        (
            "unknown incompat feature",
            check(
                &|b| {
                    put32(b, 0x28, V3 | 0x8000);
                    reseal(b)
                },
                MAXLEN,
            ),
            Err(JournalError::Invalid),
        ),
        (
            "fewer than JBD2_MIN_JOURNAL_BLOCKS",
            check(
                &|b| {
                    put32(b, 0x10, 1023);
                    reseal(b)
                },
                MAXLEN,
            ),
            Err(JournalError::Invalid),
        ),
        (
            "csum v2 and v3",
            check(
                &|b| {
                    put32(b, 0x28, V3 | feature::INCOMPAT_CSUM_V2);
                    reseal(b)
                },
                MAXLEN,
            ),
            Err(JournalError::Invalid),
        ),
        (
            "csum v1 and v3",
            check(
                &|b| {
                    put32(b, 0x24, feature::COMPAT_CHECKSUM);
                    reseal(b)
                },
                MAXLEN,
            ),
            Err(JournalError::Invalid),
        ),
        (
            "checksum type not crc32c",
            check(
                &|b| {
                    b[0x50] = 1;
                    reseal(b)
                },
                MAXLEN,
            ),
            Err(JournalError::Invalid),
        ),
        (
            "superblock checksum",
            check(&|b| b[0x100] ^= 1, MAXLEN),
            Err(JournalError::BadChecksum),
        ),
    ];
    for (_, got, want) in cases {
        if got != want {
            return TestResult::Fail("journal_check_superblock outcome differs from Linux");
        }
    }
    // A v1 superblock carries no features: none of the v2 checks apply.
    let mut log = Log::new(BS, MAXLEN, 0, 0);
    log.superblock(1, 0, 0);
    let mut b = log.blocks[0].clone();
    put32(&mut b, 4, block_type::SUPERBLOCK_V1);
    put32(&mut b, 0x28, 0xffff_0000);
    if Journal::load_superblock(&b, BS, MAXLEN).is_err() {
        return TestResult::Fail("a v1 superblock's feature words must be ignored");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_superblock_checks_in_linux_order
);

/// A corrupt superblock with `s_first` at or past `s_maxlen` (but still
/// inside a longer journal inode, so Linux's `s_first < j_maxlen` check
/// passes it) is refused at load: the log range is empty or inverted,
/// and recovery's `wrap()` must never walk it. The checksum is resealed
/// so only the range bound can reject it.
fn smoke_jbd2_first_at_or_past_maxlen_rejected() -> TestResult {
    for first in [MAXLEN, MAXLEN + 1] {
        let mut log = Log::new(BS, MAXLEN, 0, V3);
        log.superblock(1, 1, 0);
        let mut b = log.blocks[0].clone();
        put32(&mut b, 0x14, first);
        Log::seal_superblock(&mut b, true);
        if Journal::load_superblock(&b, BS, MAXLEN + 2).map(|_| ()) != Err(JournalError::Invalid) {
            return TestResult::Fail("s_first at or past s_maxlen must be refused at load");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_first_at_or_past_maxlen_rejected
);

fn smoke_jbd2_tag_bytes_match_journal_tag_bytes() -> TestResult {
    let cases = [
        (0, 8),
        (feature::INCOMPAT_64BIT, 12),
        (feature::INCOMPAT_CSUM_V2, 10),
        (feature::INCOMPAT_CSUM_V2 | feature::INCOMPAT_64BIT, 14),
        (feature::INCOMPAT_CSUM_V3, 16),
        (feature::INCOMPAT_CSUM_V3 | feature::INCOMPAT_64BIT, 16),
    ];
    for (incompat, want) in cases {
        let mut log = Log::new(BS, MAXLEN, 0, incompat);
        log.superblock(1, 0, 0);
        let Ok(j) = Journal::load_superblock(&log.blocks[0], BS, MAXLEN) else {
            return TestResult::Fail("superblock rejected");
        };
        if j.superblock().tag_bytes() != want {
            return TestResult::Fail("tag size differs from journal_tag_bytes");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_tag_bytes_match_journal_tag_bytes
);

// ── Recovery ────────────────────────────────────────────────────────

/// An empty log (`s_start == 0`) replays nothing and resumes after
/// `s_sequence` at `s_head`.
fn smoke_jbd2_clean_log_replays_nothing() -> TestResult {
    let mut log = Log::new(BS, MAXLEN, 0, V3);
    log.superblock(41, 0, 17);
    let mut mem = Mem::new(log);
    let Ok((j, info)) = load(&mut mem) else {
        return TestResult::Fail("clean journal failed to load");
    };
    if info.nr_replays != 0 || !mem.writes.is_empty() {
        return TestResult::Fail("a clean journal replayed blocks");
    }
    if j.transaction_sequence != 42 || j.head != 17 || !j.flushed {
        return TestResult::Fail("clean journal must resume at s_sequence + 1, s_head");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_clean_log_replays_nothing
);

/// Two transactions, csum v3 and 64-bit: every block lands home (the last
/// copy wins), an escaped block gets its magic back, a 64-bit target keeps
/// its high word, and the log restarts two ids later.
fn smoke_jbd2_replays_committed_transactions() -> TestResult {
    let mut log = Log::new(BS, MAXLEN, 0, V3);
    let mut escaped = block_of(0x77);
    escaped[..4].copy_from_slice(&JBD2_MAGIC_NUMBER.to_be_bytes());
    let high = 0x1_0000_0005u64;
    let next = log.descriptor(1, 100, &[(9, block_of(0xa1)), (high, escaped.clone())]);
    log.commit(next, 100, 1000);
    let next = log.descriptor(next + 1, 101, &[(9, block_of(0xb2))]);
    log.commit(next, 101, 1001);
    log.superblock(100, 1, 0);
    let mut mem = Mem::new(log);
    let Ok((j, info)) = load(&mut mem) else {
        return TestResult::Fail("recovery failed");
    };
    if info.nr_replays != 3 || mem.home.get(&9) != Some(&block_of(0xb2)) {
        return TestResult::Fail("later transaction's copy of block 9 must win");
    }
    if mem.home.get(&high) != Some(&escaped) {
        return TestResult::Fail("64-bit target or unescape wrong");
    }
    if mem.flushes == 0 {
        return TestResult::Fail("recovery must flush the replayed blocks");
    }
    // end_transaction is 102; the log restarts at 103 (++end_transaction).
    if j.transaction_sequence != 103 {
        return TestResult::Fail("log must restart after end_transaction");
    }
    // journal_reset rewrote the tail: s_sequence 103, s_start = head.
    let sb = &mem.log[0];
    if get32(sb, 0x18) != 103 || get32(sb, 0x1C) != j.head || j.head != 8 {
        return TestResult::Fail("journal_reset's log tail update is wrong");
    }
    if Journal::load_superblock(sb, BS, MAXLEN).is_err() {
        return TestResult::Fail("rewritten journal superblock fails its checksum");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_replays_committed_transactions
);

/// A revoke in a later transaction suppresses the block in earlier ones, and
/// a copy logged after the revoke still replays (`jbd2_journal_test_revoke`).
fn smoke_jbd2_revoke_applies_to_its_transaction_and_earlier() -> TestResult {
    let mut log = Log::new(BS, MAXLEN, 0, V3);
    let next = log.descriptor(1, 7, &[(20, block_of(1)), (21, block_of(2))]);
    log.commit(next, 7, 10);
    log.revoke(next + 1, 8, &[20, 21]);
    let next = log.descriptor(next + 2, 8, &[(30, block_of(3))]);
    log.commit(next, 8, 11);
    let next = log.descriptor(next + 1, 9, &[(21, block_of(4))]);
    log.commit(next, 9, 12);
    log.superblock(7, 1, 0);
    let mut mem = Mem::new(log);
    let Ok((_, info)) = load(&mut mem) else {
        return TestResult::Fail("recovery failed");
    };
    if mem.home.contains_key(&20) {
        return TestResult::Fail("block revoked by a later transaction was replayed");
    }
    if mem.home.get(&21) != Some(&block_of(4)) || mem.home.get(&30) != Some(&block_of(3)) {
        return TestResult::Fail("blocks logged after the revoke must replay");
    }
    if info.nr_revoke_hits != 2 || info.nr_revokes != 2 {
        return TestResult::Fail("revoke accounting differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_revoke_applies_to_its_transaction_and_earlier
);

/// A data block whose tag checksum is wrong is skipped, the others replay,
/// and recovery reports EFSBADCRC.
fn smoke_jbd2_bad_tag_checksum_skips_block_and_fails() -> TestResult {
    let mut log = Log::new(BS, MAXLEN, 0, V3);
    let next = log.descriptor(1, 3, &[(40, block_of(5)), (41, block_of(6))]);
    log.commit(next, 3, 5);
    log.blocks[2][100] ^= 0xff;
    log.superblock(3, 1, 0);
    let mut mem = Mem::new(log);
    match load(&mut mem) {
        Err(JournalError::BadChecksum) => {}
        _ => return TestResult::Fail("bad tag checksum must fail recovery with EFSBADCRC"),
    }
    if mem.home.contains_key(&40) || mem.home.get(&41) != Some(&block_of(6)) {
        return TestResult::Fail("only the corrupt block may be skipped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_bad_tag_checksum_skips_block_and_fails
);

/// A commit block with a bad checksum, newer than the last good one, is a
/// corrupt transaction: the earlier transaction replays, the load fails
/// with EFSCORRUPTED. Under async_commit it is an interrupted commit and
/// ends the log cleanly.
fn smoke_jbd2_bad_commit_checksum() -> TestResult {
    for async_commit in [false, true] {
        let incompat = V3
            | if async_commit {
                feature::INCOMPAT_ASYNC_COMMIT
            } else {
                0
            };
        let mut log = Log::new(BS, MAXLEN, 0, incompat);
        let next = log.descriptor(1, 50, &[(60, block_of(1))]);
        log.commit(next, 50, 100);
        let next2 = log.descriptor(next + 1, 51, &[(61, block_of(2))]);
        log.commit(next2, 51, 101);
        log.blocks[next2 as usize][16] ^= 1;
        log.superblock(50, 1, 0);
        let mut mem = Mem::new(log);
        let result = load(&mut mem);
        if mem.home.get(&60) != Some(&block_of(1)) || mem.home.contains_key(&61) {
            return TestResult::Fail("only the transaction before the bad commit replays");
        }
        match (async_commit, result) {
            (false, Err(JournalError::Corrupted)) => {}
            (true, Ok(_)) => {}
            _ => return TestResult::Fail("bad commit checksum outcome differs from Linux"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2/journal", smoke_jbd2_bad_commit_checksum);

/// A commit whose header reached the disk and whose remainder did not
/// (`jbd2_commit_block_csum_verify_partial`) still commits.
fn smoke_jbd2_torn_commit_block_counts() -> TestResult {
    let mut log = Log::new(BS, MAXLEN, 0, V3);
    let next = log.descriptor(1, 9, &[(70, block_of(9))]);
    log.commit(next, 9, 77);
    // Only the header's sector reached the disk: a later sector of the block
    // still holds old bytes, so the full checksum fails.
    log.blocks[next as usize][600] = 0xee;
    log.superblock(9, 1, 0);
    let mut mem = Mem::new(log);
    if load(&mut mem).is_err() || mem.home.get(&70) != Some(&block_of(9)) {
        return TestResult::Fail("a torn commit block with an intact header must commit");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_torn_commit_block_counts
);

/// A descriptor that fails its checksum in SCAN is lazily-initialised stale
/// data when the commit after it is older than the last good commit (the
/// log just ends), and EFSBADCRC when it is not.
fn smoke_jbd2_stale_descriptor_uses_commit_time() -> TestResult {
    for (stale_time, want_ok) in [(50u64, true), (500u64, false)] {
        let mut log = Log::new(BS, MAXLEN, 0, V3);
        let next = log.descriptor(1, 20, &[(80, block_of(1))]);
        log.commit(next, 20, 100);
        let next2 = log.descriptor(next + 1, 21, &[(81, block_of(2))]);
        log.blocks[(next + 1) as usize][300] ^= 0xff;
        log.commit(next2, 21, stale_time);
        log.superblock(20, 1, 0);
        let mut mem = Mem::new(log);
        let result = load(&mut mem);
        match (want_ok, result) {
            (true, Ok(_)) => {
                if mem.home.get(&80) != Some(&block_of(1)) || mem.home.contains_key(&81) {
                    return TestResult::Fail("stale transaction must not replay");
                }
            }
            (false, Err(JournalError::BadChecksum)) => {}
            _ => return TestResult::Fail("stale-descriptor outcome differs from Linux"),
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_stale_descriptor_uses_commit_time
);

/// A transaction that runs past `s_maxlen` continues at `s_first`.
fn smoke_jbd2_log_wraps_at_maxlen() -> TestResult {
    let mut log = Log::new(BS, MAXLEN, 0, V3);
    let at = MAXLEN - 2;
    let next = log.descriptor(
        at,
        12,
        &[(90, block_of(1)), (91, block_of(2)), (92, block_of(3))],
    );
    if next != 3 {
        return TestResult::Fail("fixture: descriptor should wrap to block 3");
    }
    log.commit(next, 12, 9);
    log.superblock(12, at, 0);
    let mut mem = Mem::new(log);
    if load(&mut mem).is_err() || mem.home.len() != 3 || mem.home.get(&92) != Some(&block_of(3)) {
        return TestResult::Fail("wrapped transaction did not replay");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2/journal", smoke_jbd2_log_wraps_at_maxlen);

/// Tids wrap at 2^32 (`tid_gt`, `tid_geq`).
fn smoke_jbd2_transaction_ids_wrap() -> TestResult {
    let mut log = Log::new(BS, MAXLEN, 0, V3);
    let next = log.descriptor(1, u32::MAX, &[(100, block_of(1))]);
    log.commit(next, u32::MAX, 1);
    let next = log.descriptor(next + 1, 0, &[(101, block_of(2))]);
    log.commit(next, 0, 2);
    log.superblock(u32::MAX, 1, 0);
    let mut mem = Mem::new(log);
    let Ok((j, _)) = load(&mut mem) else {
        return TestResult::Fail("recovery across the tid wrap failed");
    };
    if mem.home.len() != 2 || j.transaction_sequence != 2 {
        return TestResult::Fail("transaction ids must wrap");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2/journal", smoke_jbd2_transaction_ids_wrap);

/// `jbd2_journal_wipe`: the log is scanned, nothing replays, and with
/// `write` the superblock says empty, keeping `s_sequence`.
fn smoke_jbd2_wipe_ignores_log() -> TestResult {
    let mut log = Log::new(BS, MAXLEN, 0, V3);
    let next = log.descriptor(1, 30, &[(110, block_of(1))]);
    log.commit(next, 30, 5);
    log.superblock(30, 1, 0);
    let mut mem = Mem::new(log);
    let first = mem.log[0].clone();
    let Ok(mut j) = Journal::load_superblock(&first, BS, MAXLEN) else {
        return TestResult::Fail("superblock rejected");
    };
    if run(j.wipe(&mut mem, true)).is_err() || run(j.load(&mut mem, true)).is_err() {
        return TestResult::Fail("wipe + load failed");
    }
    if !mem.home.is_empty() {
        return TestResult::Fail("a wiped journal must not replay");
    }
    let sb = &mem.log[0];
    if get32(sb, 0x1C) != 0 || get32(sb, 0x18) != 30 || get32(sb, 0x58) != 4 {
        return TestResult::Fail("wipe must mark the log empty at s_sequence, head after it");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ext2/journal", smoke_jbd2_wipe_ignores_log);

/// A log of one sequence's descriptors all the way round, with no commit,
/// ends the pass with EFSCORRUPTED instead of spinning.
fn smoke_jbd2_endless_log_is_bounded() -> TestResult {
    let mut log = Log::new(BS, MAXLEN, 0, 0);
    for at in 1..MAXLEN {
        let mut d = vec![0u8; BS];
        Log::header(&mut d, block_type::DESCRIPTOR, 5);
        // One tag, flags LAST_TAG|SAME_UUID: it describes no block here
        // because the next block is a descriptor too; count_tags still
        // skips one block, so make every block a descriptor.
        put32(&mut d, 12, 1);
        d[18..20].copy_from_slice(&(tag_flag::LAST_TAG | tag_flag::SAME_UUID).to_be_bytes());
        log.blocks[at as usize] = d;
    }
    log.superblock(5, 1, 0);
    let mut mem = Mem::new(log);
    match load(&mut mem) {
        Err(JournalError::Corrupted) => TestResult::Pass,
        _ => TestResult::Fail("an endless log must fail, not spin"),
    }
}
kernel_test_in!("drivers/fs/ext2/journal", smoke_jbd2_endless_log_is_bounded);

/// A revoke block whose `r_count` is larger than the block is EINVAL.
fn smoke_jbd2_oversized_revoke_is_einval() -> TestResult {
    let mut log = Log::new(BS, MAXLEN, 0, V3);
    log.revoke(1, 4, &[5]);
    put32(&mut log.blocks[1], 12, BS as u32);
    let mut b = log.blocks[1].clone();
    log.seal_tail(&mut b);
    log.blocks[1] = b;
    log.commit(2, 4, 1);
    log.superblock(4, 1, 0);
    let mut mem = Mem::new(log);
    match load(&mut mem) {
        Err(JournalError::Invalid) => TestResult::Pass,
        _ => TestResult::Fail("r_count past the block must be EINVAL"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_oversized_revoke_is_einval
);

/// COMPAT_CHECKSUM (v1): the commit carries crc32_be over the descriptor
/// and its data blocks; a wrong sum is a corrupt transaction.
fn smoke_jbd2_v1_transaction_checksum() -> TestResult {
    for corrupt in [false, true] {
        let mut log = Log::new(BS, MAXLEN, feature::COMPAT_CHECKSUM, 0);
        let next = log.descriptor(1, 60, &[(120, block_of(4))]);
        let mut sum = !0u32;
        for b in 1..next {
            sum = crate::journal::crc32_be(sum, &log.blocks[b as usize]);
        }
        log.commit(next, 60, 3);
        let c = &mut log.blocks[next as usize];
        c[12] = 1;
        c[13] = 4;
        put32(c, 16, if corrupt { sum ^ 1 } else { sum });
        log.superblock(60, 1, 0);
        let mut mem = Mem::new(log);
        let result = load(&mut mem);
        match (corrupt, result) {
            (false, Ok(_)) if mem.home.get(&120) == Some(&block_of(4)) => {}
            (true, Err(JournalError::Corrupted)) if mem.home.is_empty() => {}
            _ => return TestResult::Fail("v1 transaction checksum outcome differs from Linux"),
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_v1_transaction_checksum
);

/// A dirty journal with fast commits is refused before anything is written.
fn smoke_jbd2_fast_commit_replay_refused() -> TestResult {
    let mut log = Log::new(BS, 2048, 0, V3 | feature::INCOMPAT_FAST_COMMIT);
    let next = log.descriptor(1, 2, &[(130, block_of(1))]);
    log.commit(next, 2, 1);
    log.superblock(2, 1, 0);
    let mut mem = Mem::new(log);
    let first = mem.log[0].clone();
    let Ok(mut j) = Journal::load_superblock(&first, BS, 2048) else {
        return TestResult::Fail("superblock rejected");
    };
    match run(j.load(&mut mem, true)) {
        Err(JournalError::FastCommit) if mem.home.is_empty() => TestResult::Pass,
        _ => TestResult::Fail("fast-commit recovery must be refused, unwritten"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_fast_commit_replay_refused
);

/// A read error in the middle of SCAN fails recovery with EIO.
fn smoke_jbd2_read_error_fails_recovery() -> TestResult {
    let mut log = Log::new(BS, MAXLEN, 0, V3);
    let next = log.descriptor(1, 6, &[(140, block_of(1))]);
    log.commit(next, 6, 1);
    log.superblock(6, 1, 0);
    let mut mem = Mem::new(log);
    mem.fail_read = Some(next);
    match load(&mut mem) {
        Err(JournalError::Io) => TestResult::Pass,
        _ => TestResult::Fail("a log read error must fail recovery with EIO"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_read_error_fails_recovery
);

// ── The write side: transactions as NARF's commit encodes them ──────

/// Place `t`'s blocks into `log`.
fn place(log: &mut Log, t: &crate::journal::EncodedTransaction) {
    for w in t.body.iter().chain(core::iter::once(&t.commit)) {
        log.blocks[w.block as usize] = w.data.clone();
    }
}

/// Transactions encoded by `Journal::encode_transaction` recover through
/// the same passes as Linux-written ones, under every checksum and tag
/// format: 130 blocks (at 1 KiB, two descriptors with 8-byte tags, three
/// with csum v3's 16-byte ones) starting 30 blocks before `s_maxlen` so the
/// log wraps, an escaped block, and a later
/// transaction that revokes one of them.
fn smoke_jbd2_encoded_transactions_recover() -> TestResult {
    let formats = [
        (0, V3),
        (0, feature::INCOMPAT_CSUM_V2 | feature::INCOMPAT_64BIT),
        (feature::COMPAT_CHECKSUM, 0),
        (0, 0),
        (0, feature::INCOMPAT_64BIT | feature::INCOMPAT_REVOKE),
    ];
    for (compat, incompat) in formats {
        let head = MAXLEN - 30;
        let mut log = Log::new(BS, MAXLEN, compat, incompat);
        log.superblock(500, head, 0);
        let Ok(writer) = Journal::load_superblock(&log.blocks[0], BS, MAXLEN) else {
            return TestResult::Fail("superblock rejected");
        };
        let mut contents: Vec<(u64, Vec<u8>)> =
            (0..130u64).map(|i| (1000 + i, block_of(i as u8))).collect();
        contents[5].1[..4].copy_from_slice(&JBD2_MAGIC_NUMBER.to_be_bytes());
        let refs: Vec<(u64, &[u8])> = contents.iter().map(|(b, d)| (*b, &d[..])).collect();
        let t1 = writer.encode_transaction(500, head, &refs, &[], 100, 0);
        let second = block_of(0xee);
        let t2 = writer.encode_transaction(501, t1.next_head, &[(2000, &second)], &[1003], 101, 0);
        if t1.body.len() < 132 || t1.next_head >= head {
            return TestResult::Fail("fixture: T1 should need two descriptors and wrap");
        }
        place(&mut log, &t1);
        place(&mut log, &t2);
        let mut mem = Mem::new(log);
        let Ok((j, _)) = load(&mut mem) else {
            return TestResult::Fail("an encoded transaction failed to recover");
        };
        for (block, data) in &contents {
            let got = mem.home.get(block);
            if *block == 1003 {
                if got.is_some() {
                    return TestResult::Fail("block revoked by a later transaction replayed");
                }
            } else if got != Some(data) {
                return TestResult::Fail("encoded block did not round-trip");
            }
        }
        if mem.home.get(&2000) != Some(&second) || j.transaction_sequence != 503 {
            return TestResult::Fail("second transaction or restart id wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_encoded_transactions_recover
);

/// `set_write_features` turns a feature-less v2 superblock into ext4's
/// write format (csum v3 + 64-bit), and what is then encoded and written
/// recovers with the checksums verified; without `metadata_csum` it clears
/// every checksum feature. A v1 superblock cannot carry them (EINVAL).
fn smoke_jbd2_write_features_as_ext4_sets_them() -> TestResult {
    let mut log = Log::new(
        BS,
        MAXLEN,
        feature::COMPAT_CHECKSUM,
        feature::INCOMPAT_ASYNC_COMMIT,
    );
    log.superblock(9, 0, 0);
    let mut mem = Mem::new(log);
    let first = mem.log[0].clone();
    let Ok(mut j) = Journal::load_superblock(&first, BS, MAXLEN) else {
        return TestResult::Fail("superblock rejected");
    };
    if j.set_write_features(true, true).is_err() {
        return TestResult::Fail("v2 superblock refused the write features");
    }
    let sb = j.superblock();
    if !sb.has_csum3() || !sb.has_64bit() || sb.has_checksum_v1() || sb.has_async_commit() {
        return TestResult::Fail("features differ from ext4's");
    }
    let data = block_of(0x42);
    let t = j.encode_transaction(9, 1, &[(5_000_000_000, &data)], &[], 7, 0);
    for w in t.body.iter().chain(core::iter::once(&t.commit)) {
        mem.log[w.block as usize] = w.data.clone();
    }
    if run(j.update_sb_log_tail(&mut mem, 9, 1)).is_err() {
        return TestResult::Fail("superblock write failed");
    }
    match load(&mut mem) {
        Ok(_) if mem.home.get(&5_000_000_000) == Some(&data) => {}
        _ => {
            return TestResult::Fail(
                "csum-v3 transaction written after set_write_features did not recover",
            )
        }
    }
    let Ok(mut plain) = Journal::load_superblock(&first, BS, MAXLEN) else {
        return TestResult::Fail("superblock rejected");
    };
    if plain.set_write_features(false, false).is_err()
        || plain.superblock().has_checksum_v1()
        || plain.superblock().has_csum_v2or3()
    {
        return TestResult::Fail("without metadata_csum no checksum feature stays");
    }
    let mut v1 = first.clone();
    put32(&mut v1, 4, block_type::SUPERBLOCK_V1);
    let Ok(mut old) = Journal::load_superblock(&v1, BS, MAXLEN) else {
        return TestResult::Fail("v1 superblock rejected");
    };
    if old.set_write_features(true, true) != Err(JournalError::Invalid) {
        return TestResult::Fail("a v1 superblock must refuse features");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_jbd2_write_features_as_ext4_sets_them
);

// ── The journal at mount (ext4_load_journal) ────────────────────────

use narf_block::ram::RamBlockDevice;
use narf_block::{
    BlockCompletion, BlockDevice, BlockError, BlockFeature, BlockOp, BlockRequest, CancelResult,
    LbaRange,
};
use narf_filesystem::{FileOps, FsError, FsInstance};
use narf_lib::id::DomainId;

use crate::volume::Ext2Volume;

/// A RAM disk that refuses writes and says so (`bdev_read_only`).
struct ReadOnlyRam(Arc<RamBlockDevice>);

impl BlockDevice for ReadOnlyRam {
    fn logical_block_size(&self) -> u32 {
        self.0.logical_block_size()
    }
    fn physical_block_size(&self) -> u32 {
        self.0.physical_block_size()
    }
    fn capacity_blocks(&self) -> u64 {
        self.0.capacity_blocks()
    }
    fn supports(&self, f: BlockFeature) -> bool {
        self.0.supports(f)
    }
    fn is_read_only(&self) -> bool {
        true
    }
    async fn submit(&self, req: BlockRequest) -> BlockCompletion {
        if matches!(req.op, BlockOp::Read) {
            return self.0.submit(req).await;
        }
        BlockCompletion {
            tag: 0,
            user_tag: req.user_tag,
            result: Err(BlockError::PermissionDenied),
        }
    }
    async fn flush(&self) {}
    async fn discard(&self, _r: LbaRange) {}
    async fn cancel(&self, _tag: u64) -> CancelResult {
        CancelResult::NotFound
    }
}

fn put_le32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_le16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

const FS_BS: usize = 1024;
/// The journal inode's blocks on disk.
const JOURNAL_AT: usize = 16;
/// The root directory's block, which the journal rewrites.
const ROOT_DIR_BLOCK: usize = 9;
/// The block the allocator hands out first once a test marks block-bitmap
/// bits `0..28` used. `s_first_data_block` is 1 on these 1 KiB blocks, so
/// bit `n` is block `n + 1`: bits `0..28` are blocks 1..=28 (everything up
/// to the journal's first twelve blocks, 16..=27, and one spare), and the
/// first free bit, 28, is block 29.
const FIRST_FREE_BLOCK: usize = 29;

fn dir_block(name: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; FS_BS];
    put_le32(&mut b, 0, 12);
    put_le16(&mut b, 4, FS_BS as u16);
    b[6] = name.len() as u8;
    b[7] = 1; // EXT2_FT_REG_FILE
    b[8..8 + name.len()].copy_from_slice(name);
    b
}

/// An ext3 image (has_journal, no metadata_csum) whose 1024-block journal
/// (inode 8, every block mapped: the first 12 at [`JOURNAL_AT`], the rest
/// through indirect blocks at the far end of the volume) holds one
/// committed transaction that rewrites the root directory: on disk the
/// root lists "ondisk", the journal's copy lists "REPLAYED". `recover`
/// sets the superblock's RECOVER; `links` is the journal inode's link
/// count and `mode` its type.
///
/// The journal must be mapped end to end, as a real one is: `s_maxlen`
/// cannot go below `JBD2_MIN_JOURNAL_BLOCKS` (1024), and a commit whose
/// head walks past the last mapped log block is EFSCORRUPTED
/// (`ext4_journal_bmap`). Mapping only the 12 direct blocks left every
/// test that committed more than 11 log blocks in total aborting its
/// journal on a hole (#3985).
pub(crate) fn ext3_image(recover: bool, links: u16, mode: u16) -> Vec<u8> {
    const TOTAL_BLOCKS: u32 = 2048;
    /// The journal's indirect blocks (single, double, then its leaves),
    /// clear of the metadata and data blocks the tests use.
    const JOURNAL_INDIRECT_AT: u32 = 1000;
    /// Physical block of journal logical block 12; the rest follow it.
    const JOURNAL_REST_AT: u32 = 1024;
    const INODES_PER_GROUP: u32 = 32;
    const INODE_SIZE: usize = 128;
    let mut img = vec![0u8; FS_BS * TOTAL_BLOCKS as usize];
    let sb = &mut img[1024..2048];
    put_le32(sb, 0, INODES_PER_GROUP);
    put_le32(sb, 4, TOTAL_BLOCKS);
    put_le32(sb, 20, 1);
    put_le32(sb, 24, 0);
    put_le32(sb, 32, TOTAL_BLOCKS); // s_blocks_per_group: one group
    put_le32(sb, 40, INODES_PER_GROUP);
    put_le16(sb, 56, 0xEF53);
    put_le16(sb, 58, 1); // EXT2_VALID_FS: Linux journals keep it set
    put_le32(sb, 76, 1);
    put_le32(sb, 84, 11); // s_first_ino (rev-1 volumes must name it; Linux rejects < 11)
    put_le16(sb, 88, INODE_SIZE as u16);
    put_le32(sb, 92, 0x4); // has_journal
    put_le32(sb, 96, 0x2 | if recover { 0x4 } else { 0 }); // filetype, RECOVER
    put_le32(sb, 224, 8);
    // Group descriptor: bitmaps at 3 and 4, inode table at 5..=8.
    let gdt = 2 * FS_BS;
    put_le32(&mut img, gdt, 3);
    put_le32(&mut img, gdt + 4, 4);
    put_le32(&mut img, gdt + 8, 5);
    put_le16(&mut img, gdt + 16, 1);
    let itab = 5 * FS_BS;
    // Root directory, inode 2.
    let root = itab + INODE_SIZE;
    put_le16(&mut img, root, 0x4000 | 0o755);
    put_le32(&mut img, root + 4, FS_BS as u32);
    put_le16(&mut img, root + 26, 2);
    put_le32(&mut img, root + 28, (FS_BS / 512) as u32);
    put_le32(&mut img, root + 40, ROOT_DIR_BLOCK as u32);
    // Journal, inode 8: 1024 blocks, the first 12 mapped at JOURNAL_AT
    // and the rest through the indirect blocks, so a commit head can
    // walk the whole log. The block bitmap marks every journal block
    // (data and indirect) used, as mke2fs leaves it.
    let jino = itab + 7 * INODE_SIZE;
    put_le16(&mut img, jino, mode);
    put_le32(&mut img, jino + 4, (MAXLEN as usize * FS_BS) as u32);
    put_le16(&mut img, jino + 26, links);
    // i_blocks: the 1024 log blocks plus five indirect blocks, in
    // 512-byte sectors.
    put_le32(&mut img, jino + 28, (MAXLEN + 5) * (FS_BS as u32 / 512));
    for i in 0..12 {
        put_le32(&mut img, jino + 40 + i * 4, (JOURNAL_AT + i) as u32);
    }
    put_le32(&mut img, jino + 40 + 12 * 4, JOURNAL_INDIRECT_AT);
    put_le32(&mut img, jino + 40 + 13 * 4, JOURNAL_INDIRECT_AT + 1);
    let journal_phys = |logical: u32| JOURNAL_REST_AT + (logical - 12);
    let pointers = (FS_BS / 4) as u32;
    // Single indirect: logical 12..12 + pointers.
    for i in 0..pointers {
        put_le32(
            &mut img,
            JOURNAL_INDIRECT_AT as usize * FS_BS + i as usize * 4,
            journal_phys(12 + i),
        );
    }
    // Double indirect: leaves for the logical blocks past that, up to
    // the end of the log; entries past it stay zero.
    let double_first = 12 + pointers;
    for leaf in 0..3u32 {
        put_le32(
            &mut img,
            (JOURNAL_INDIRECT_AT + 1) as usize * FS_BS + leaf as usize * 4,
            JOURNAL_INDIRECT_AT + 2 + leaf,
        );
        for i in 0..pointers {
            let logical = double_first + leaf * pointers + i;
            if logical < MAXLEN {
                put_le32(
                    &mut img,
                    (JOURNAL_INDIRECT_AT + 2 + leaf) as usize * FS_BS + i as usize * 4,
                    journal_phys(logical),
                );
            }
        }
    }
    // Bitmap bit `block - s_first_data_block` (1) for each journal block.
    let bitmap = 3 * FS_BS;
    let mark_used = |img: &mut [u8], block: u32| {
        let bit = (block - 1) as usize;
        img[bitmap + bit / 8] |= 1 << (bit % 8);
    };
    for block in JOURNAL_AT as u32..JOURNAL_AT as u32 + 12 {
        mark_used(&mut img, block);
    }
    for block in JOURNAL_INDIRECT_AT..JOURNAL_INDIRECT_AT + 5 {
        mark_used(&mut img, block);
    }
    for logical in 12..MAXLEN {
        mark_used(&mut img, journal_phys(logical));
    }
    img[ROOT_DIR_BLOCK * FS_BS..(ROOT_DIR_BLOCK + 1) * FS_BS]
        .copy_from_slice(&dir_block(b"ondisk"));
    // The journal: no checksum features, one transaction (tid 5).
    let mut log = Log::new(FS_BS, 12, 0, feature::INCOMPAT_REVOKE);
    let next = log.descriptor(1, 5, &[(ROOT_DIR_BLOCK as u64, dir_block(b"REPLAYED"))]);
    log.commit(next, 5, 1);
    // `s_maxlen` is the whole 1024-block log the inode maps above.
    log.blocks.resize(MAXLEN as usize, vec![0u8; FS_BS]);
    log.superblock(5, 1, 0);
    log.blocks.truncate(12);
    for (i, b) in log.blocks.iter().enumerate() {
        img[(JOURNAL_AT + i) * FS_BS..(JOURNAL_AT + i + 1) * FS_BS].copy_from_slice(b);
    }
    img
}

/// Empty [`ext3_image`]'s log (`s_start = 0`), leaving the superblock as it
/// is.
pub(crate) fn empty_log(img: &mut [u8]) {
    put32(
        &mut img[JOURNAL_AT * FS_BS..(JOURNAL_AT + 1) * FS_BS],
        0x1C,
        0,
    );
}

fn names(
    volume: &TcbArc<Ext2Volume<impl BlockDevice + 'static>>,
) -> Option<Vec<alloc::string::String>> {
    let entries = run(volume.root().enumerate_async(0, 16)).ok()?;
    Some(entries.into_iter().map(|(n, _)| n).collect())
}

fn jsb(img: &[u8]) -> &[u8] {
    &img[JOURNAL_AT * FS_BS..JOURNAL_AT * FS_BS + 1024]
}

fn incompat(img: &[u8]) -> u32 {
    u32::from_le_bytes(img[1024 + 96..1024 + 100].try_into().unwrap())
}

/// RECOVER set, read-write mount: the transaction is written home, the log
/// marked empty (s_start 0, restarting two ids on), and the root lists the
/// journal's copy.
fn smoke_ext4_rw_mount_replays_journal_to_disk() -> TestResult {
    let device = RamBlockDevice::from_image(512, ext3_image(true, 1, 0x8000 | 0o600));
    let Ok(volume) = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("mount of a journal needing recovery failed");
    };
    if names(&volume).as_deref() != Some(&["REPLAYED".into()][..]) {
        return TestResult::Fail("root must list the replayed entry");
    }
    let img = device.snapshot();
    if img[ROOT_DIR_BLOCK * FS_BS..(ROOT_DIR_BLOCK + 1) * FS_BS] != dir_block(b"REPLAYED")[..] {
        return TestResult::Fail("the replay must reach the disk");
    }
    if get32(jsb(&img), 0x1C) != 0 || get32(jsb(&img), 0x18) != 7 {
        return TestResult::Fail("after recovery the log must be empty at tid 7");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_rw_mount_replays_journal_to_disk
);

/// RECOVER set, read-only mount of a writable device: Linux replays to disk
/// anyway ("write access will be enabled during recovery") and clears
/// RECOVER (`ext4_mark_recovery_complete`).
fn smoke_ext4_ro_mount_replays_and_clears_recover() -> TestResult {
    let device = RamBlockDevice::from_image(512, ext3_image(true, 1, 0x8000 | 0o600));
    let Ok(volume) = run(Ext2Volume::mount_read_only(
        device.clone(),
        DomainId::DRIVER_0,
    )) else {
        return TestResult::Fail("read-only mount needing recovery failed");
    };
    if !volume.is_read_only() || names(&volume).as_deref() != Some(&["REPLAYED".into()][..]) {
        return TestResult::Fail("read-only mount must show the replayed root");
    }
    let img = device.snapshot();
    if img[ROOT_DIR_BLOCK * FS_BS..(ROOT_DIR_BLOCK + 1) * FS_BS] != dir_block(b"REPLAYED")[..] {
        return TestResult::Fail("read-only mount must still replay to the device");
    }
    if incompat(&img) & 0x4 != 0 || get32(jsb(&img), 0x1C) != 0 {
        return TestResult::Fail("RECOVER must be cleared and the log empty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_ro_mount_replays_and_clears_recover
);

/// RECOVER set on a device that cannot be written: EROFS ("write access
/// unavailable, cannot proceed"), and not one byte written. `noload`
/// mounts it read-only as it is on disk.
fn smoke_ext4_recovery_on_read_only_device_is_erofs() -> TestResult {
    let image = ext3_image(true, 1, 0x8000 | 0o600);
    let ram = RamBlockDevice::from_image(512, image.clone());
    let device = Arc::new(ReadOnlyRam(ram.clone()));
    match run(Ext2Volume::mount_read_only(
        device.clone(),
        DomainId::DRIVER_0,
    )) {
        Err(FsError::ReadOnly) => {}
        _ => return TestResult::Fail("recovery on a read-only device must be EROFS"),
    }
    if ram.snapshot() != image {
        return TestResult::Fail("a refused mount must not write");
    }
    let Ok(volume) = run(Ext2Volume::mount_with_options(
        device,
        DomainId::DRIVER_0,
        true,
        true,
        Default::default(),
    )) else {
        return TestResult::Fail("noload read-only mount failed");
    };
    if names(&volume).as_deref() != Some(&["ondisk".into()][..]) || ram.snapshot() != image {
        return TestResult::Fail("noload must show the on-disk state and write nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_recovery_on_read_only_device_is_erofs
);

/// An error that stops writing (`narf.disks=root-rw`, like
/// `errors=remount-ro`) aborts the journal first (`ext4_handle_error` ->
/// `jbd2_journal_abort`): the running transaction, a failed operation's
/// partial changes included, is never committed, and `RECOVER` stays set
/// through the unmount.
fn smoke_ext4_error_that_stops_writes_aborts_the_journal() -> TestResult {
    use narf_block::disk_policy::{self, DiskPolicy};
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    disk_policy::__set_policy_for_test(Some(DiskPolicy::RootRw));
    let device = RamBlockDevice::from_image(512, image);
    let result = (|| {
        let volume = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)).ok()?;
        if volume.is_read_only() {
            return None;
        }
        let block = vec![0xA5u8; FS_BS];
        run(volume.write_block(120, &block)).ok()?;
        run(volume.fs_error(crate::volume::sb_state::ErrorSite {
            func: "smoke_test",
            ino: 0,
            block: 120,
            errno: narf_lib::errno::EIO,
        }));
        let committed = run(volume.journal_commit()).is_ok();
        let on_disk = device.snapshot()[120 * FS_BS..121 * FS_BS] == block[..];
        let ro = volume.is_read_only();
        drop(volume);
        Some((
            committed,
            on_disk,
            ro,
            incompat(&device.snapshot()) & 0x4 != 0,
        ))
    })();
    disk_policy::__set_policy_for_test(None);
    match result {
        Some((false, false, true, true)) => TestResult::Pass,
        Some((true, _, _, _)) | Some((_, true, _, _)) => {
            TestResult::Fail("after an error that stops writing nothing may commit")
        }
        Some(_) => TestResult::Fail("the volume must be read-only with RECOVER kept"),
        None => TestResult::Fail("mount or write failed"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_error_that_stops_writes_aborts_the_journal
);

/// `errors=remount-ro` named on a remount (the stock fstab line
/// `systemd-remount-fs` applies) is modelled, not just accepted: the
/// policy lands on the volume, `show_options` renders it (with
/// `data_err=abort`), and an injected `fs_error` then aborts the journal,
/// stops writes and keeps `RECOVER` — the same outcome as the
/// `narf.disks=root-rw` case above, on a filesystem whose `s_errors`
/// says continue.
fn smoke_ext4_errors_remount_ro_option_stops_writes() -> TestResult {
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    let device = RamBlockDevice::from_image(512, image);
    let result = (|| {
        let volume = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)).ok()?;
        if volume.is_read_only()
            || volume.errors_policy() != crate::mount_opts::ErrorsPolicy::Continue
            || volume.show_options() != ",errors=continue"
        {
            return None;
        }
        run(volume.reconfigure_sb_async(0, 0, "errors=remount-ro,data_err=abort")).ok()?;
        if volume.errors_policy() != crate::mount_opts::ErrorsPolicy::RemountRo
            || !volume.data_err_abort()
            || volume.show_options() != ",errors=remount-ro,data_err=abort"
        {
            return None;
        }
        let block = vec![0xA5u8; FS_BS];
        run(volume.write_block(120, &block)).ok()?;
        run(volume.fs_error(crate::volume::sb_state::ErrorSite {
            func: "smoke_test",
            ino: 0,
            block: 120,
            errno: narf_lib::errno::EIO,
        }));
        let committed = run(volume.journal_commit()).is_ok();
        let on_disk = device.snapshot()[120 * FS_BS..121 * FS_BS] == block[..];
        let ro = volume.is_read_only();
        drop(volume);
        Some((
            committed,
            on_disk,
            ro,
            incompat(&device.snapshot()) & 0x4 != 0,
        ))
    })();
    match result {
        Some((false, false, true, true)) => TestResult::Pass,
        Some((true, _, _, _)) | Some((_, true, _, _)) => {
            TestResult::Fail("errors=remount-ro must stop the commit after an error")
        }
        Some(_) => TestResult::Fail("the volume must be read-only with RECOVER kept"),
        None => TestResult::Fail("mount, remount or write failed"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_errors_remount_ro_option_stops_writes
);

/// Once an error has aborted the journal, what the lost transaction held is
/// not on disk and never will be: `fsync` and `syncfs` answer EIO, for a file
/// and for a directory, although the mount is read-only by then. A mount
/// that was read-only all along still syncs.
fn smoke_ext4_sync_after_journal_abort_is_eio() -> TestResult {
    let Some((device, volume)) = journaled_rw_volume() else {
        return TestResult::Fail("mount failed");
    };
    if run(volume.reconfigure_sb_async(0, 0, "errors=remount-ro")).is_err() {
        return TestResult::Fail("remount failed");
    }
    let root = volume.root();
    let Ok(file) = run(root.create("lost")) else {
        return TestResult::Fail("create failed");
    };
    if run(file.write(0, b"never committed")).is_err() {
        return TestResult::Fail("write failed");
    }
    run(volume.fs_error(crate::volume::sb_state::ErrorSite {
        func: "smoke_test",
        ino: 0,
        block: 0,
        errno: narf_lib::errno::EIO,
    }));
    if !volume.is_read_only() {
        return TestResult::Fail("errors=remount-ro must stop writes");
    }
    // An operation still under way when the journal aborted must not go on
    // in place, past the log.
    volume
        .read_only
        .store(false, core::sync::atomic::Ordering::Release);
    let in_place = run(volume.write_block(120, &[0xA5; FS_BS]));
    volume
        .read_only
        .store(true, core::sync::atomic::Ordering::Release);
    if in_place.is_ok() || device.snapshot()[120 * FS_BS] == 0xA5 {
        return TestResult::Fail("metadata was written in place after the abort");
    }
    let results = [
        run(file.fsync(false)),
        run(file.fsync(true)),
        run(file.syncfs()),
        run(root.fsync(false)),
        run(root.syncfs()),
    ];
    if results != [Err(FsError::Io(BlockError::IOError)); 5] {
        return TestResult::Fail("a sync after the journal aborted reported success");
    }
    if run(volume.reconfigure_sb_async(0, 1, "")) != Err(FsError::ReadOnly) {
        return TestResult::Fail("a mount that lost writes must not be writable again");
    }
    // Without a journal the lost writes are pages never written. An error
    // after `remount,ro`, or on a mount that was read-only from the start,
    // finds nothing unwritten.
    let error = crate::volume::sb_state::ErrorSite {
        func: "smoke_test",
        ino: 0,
        block: 0,
        errno: narf_lib::errno::EIO,
    };
    for (remounted_ro, want) in [
        (false, Err(FsError::Io(BlockError::IOError))),
        (true, Ok(())),
    ] {
        let mut image = ext3_image(false, 1, 0x8000 | 0o600);
        put_le32(&mut image, 1024 + 92, 0); // no HAS_JOURNAL
        let device = RamBlockDevice::from_image(512, image);
        let Ok(volume) = run(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
            return TestResult::Fail("mount without a journal failed");
        };
        if run(volume.reconfigure_sb_async(0, 0, "errors=remount-ro")).is_err()
            || (remounted_ro && run(volume.remount_read_only()).is_err())
        {
            return TestResult::Fail("remount failed");
        }
        run(volume.fs_error(error));
        if run(volume.root().syncfs()) != want {
            return TestResult::Fail("syncfs after an error got a journal-less mount wrong");
        }
        let writable = run(volume.reconfigure_sb_async(0, 1, ""));
        if writable.is_ok() != remounted_ro {
            return TestResult::Fail("remount,rw after an error got a journal-less mount wrong");
        }
    }
    let device = RamBlockDevice::from_image(512, ext3_image(false, 1, 0x8000 | 0o600));
    match run(Ext2Volume::mount_read_only(device, DomainId::DRIVER_0)) {
        Ok(volume) if run(volume.root().syncfs()) == Ok(()) => TestResult::Pass,
        _ => TestResult::Fail("syncfs on a healthy read-only mount must succeed"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_sync_after_journal_abort_is_eio
);

/// `narf.disks=root-rw` wants e2fsck after any error before it writes: also
/// one found while the mount was read-only, which is not on disk. A mount
/// that is still writable is not refused a remount for one.
fn smoke_ext4_root_rw_remount_after_an_error() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_block::disk_policy::{self, DiskPolicy};
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    disk_policy::__set_policy_for_test(Some(DiskPolicy::RootRw));
    let device = RamBlockDevice::from_image(512, image);
    let result = (|| {
        let volume = run(Ext2Volume::mount(device, DomainId::DRIVER_0)).ok()?;
        let read_only = |ro: u64| run(volume.reconfigure_sb_async(ro, 1, ""));
        let clean = read_only(1).and_then(|()| read_only(0));
        volume.errors_seen.store(true, Ordering::Release);
        let writable = read_only(0);
        volume.errors_seen.store(false, Ordering::Release);
        read_only(1).ok()?;
        volume.errors_seen.store(true, Ordering::Release);
        Some((clean, writable, read_only(0)))
    })();
    disk_policy::__set_policy_for_test(None);
    match result {
        Some((Ok(()), Ok(()), Err(FsError::ReadOnly))) => TestResult::Pass,
        Some(_) => TestResult::Fail("root-rw answered a remount after an error wrongly"),
        None => TestResult::Fail("mount or remount read-only failed"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_root_rw_remount_after_an_error
);

// ── The orphan list at mount (`ext4_orphan_cleanup`) ────────────────

/// [`ext3_image`] with its log empty plus inode 11: a regular file whose last
/// link went while it was open, on the orphan list (`s_last_orphan`), as a
/// crash with it open leaves it.
fn ext3_orphan_image(recover: bool) -> Vec<u8> {
    let mut img = ext3_image(recover, 1, 0x8000 | 0o600);
    empty_log(&mut img);
    put_le32(&mut img, 1024 + 84, 11); // s_first_ino
    put_le32(&mut img, 1024 + 0xE8, 11); // s_last_orphan
    img[4 * FS_BS + 1] |= 1 << 2; // inode 11 in use
    put_le16(&mut img, 5 * FS_BS + 10 * 128, 0x8000 | 0o644);
    img
}

/// `s_last_orphan`, and whether inode 11 is in use.
fn orphan_state(img: &[u8]) -> (u32, bool) {
    (
        u32::from_le_bytes(img[1024 + 0xE8..1024 + 0xEC].try_into().unwrap()),
        img[4 * FS_BS + 1] & (1 << 2) != 0,
    )
}

fn sb_state(img: &[u8]) -> u16 {
    u16::from_le_bytes([img[1024 + 58], img[1024 + 59]])
}

/// A read-write mount deletes the orphan (no links) and empties the list
/// before anything else can see the filesystem.
fn smoke_ext4_orphan_list_released_by_rw_mount() -> TestResult {
    let device = RamBlockDevice::from_image(512, ext3_orphan_image(true));
    let Ok(volume) = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("read-write mount with an orphan list failed");
    };
    if volume.is_read_only() || orphan_state(&device.snapshot()) != (0, false) {
        return TestResult::Fail("the mount must free the orphan and empty the list");
    }
    drop(volume);
    if incompat(&device.snapshot()) & 0x4 != 0 {
        return TestResult::Fail("the clean unmount must clear RECOVER");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_orphan_list_released_by_rw_mount
);

/// A read-only mount of a writable device does it too ("orphan cleanup on
/// readonly fs"), stays read-only, and completes the recovery: `RECOVER`
/// cleared, the log empty.
fn smoke_ext4_orphan_list_released_by_ro_mount() -> TestResult {
    let device = RamBlockDevice::from_image(512, ext3_orphan_image(true));
    let Ok(volume) = run(Ext2Volume::mount_read_only(
        device.clone(),
        DomainId::DRIVER_0,
    )) else {
        return TestResult::Fail("read-only mount with an orphan list failed");
    };
    let img = device.snapshot();
    if !volume.is_read_only() || orphan_state(&img) != (0, false) {
        return TestResult::Fail("a read-only mount must still release the orphan");
    }
    if incompat(&img) & 0x4 != 0 || get32(jsb(&img), 0x1C) != 0 {
        return TestResult::Fail("RECOVER must be cleared and the log empty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_orphan_list_released_by_ro_mount
);

/// A device that cannot be written: "write access unavailable, skipping
/// orphan cleanup", and not one byte written.
fn smoke_ext4_orphan_list_kept_on_read_only_device() -> TestResult {
    let image = ext3_orphan_image(false);
    let ram = RamBlockDevice::from_image(512, image.clone());
    let device = Arc::new(ReadOnlyRam(ram.clone()));
    let Ok(volume) = run(Ext2Volume::mount_read_only(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("read-only device mount with an orphan list failed");
    };
    drop(volume);
    if ram.snapshot() != image {
        return TestResult::Fail("the orphan cleanup must not write a read-only device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_orphan_list_kept_on_read_only_device
);

/// `ERROR_FS`: no cleanup. A read-write mount clears the list ("Errors on
/// filesystem, clearing orphan list.") and leaves the inode to e2fsck; a
/// read-only mount keeps the list.
fn smoke_ext4_orphan_list_with_errors() -> TestResult {
    let mut image = ext3_orphan_image(true);
    put_le16(&mut image, 1024 + 58, 3);
    let device = RamBlockDevice::from_image(512, image.clone());
    let Ok(volume) = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("read-write mount with errors failed");
    };
    if orphan_state(&device.snapshot()) != (0, true) {
        return TestResult::Fail("with errors a read-write mount clears the list only");
    }
    drop(volume);
    let device = RamBlockDevice::from_image(512, image);
    let Ok(volume) = run(Ext2Volume::mount_read_only(
        device.clone(),
        DomainId::DRIVER_0,
    )) else {
        return TestResult::Fail("read-only mount with errors failed");
    };
    drop(volume);
    if orphan_state(&device.snapshot()) != (11, true) {
        return TestResult::Fail("with errors a read-only mount keeps the list");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_orphan_list_with_errors
);

/// A list naming an inode that is not allocated (`ext4_orphan_get`: "bad
/// orphan inode"): a filesystem error, and the list ends there.
fn smoke_ext4_bad_orphan_inode_ends_the_list() -> TestResult {
    let mut image = ext3_orphan_image(true);
    put_le32(&mut image, 1024 + 0xE8, 20);
    let device = RamBlockDevice::from_image(512, image);
    let Ok(volume) = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("read-write mount with a bad orphan failed");
    };
    let img = device.snapshot();
    drop(volume);
    if orphan_state(&img) != (0, true) || sb_state(&img) & 2 == 0 {
        return TestResult::Fail("a bad orphan must end the list and record an error");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_bad_orphan_inode_ends_the_list
);

/// `noload` on a read-write mount of a filesystem that needs recovery:
/// "required journal recovery suppressed and not mounted read-only", EINVAL.
fn smoke_ext4_noload_rw_needing_recovery_is_einval() -> TestResult {
    let image = ext3_image(true, 1, 0x8000 | 0o600);
    let device = RamBlockDevice::from_image(512, image.clone());
    match run(Ext2Volume::mount_with_options(
        device.clone(),
        DomainId::DRIVER_0,
        false,
        true,
        Default::default(),
    )) {
        Err(FsError::InvalidData) if device.snapshot() == image => TestResult::Pass,
        _ => TestResult::Fail("noload read-write mount needing recovery must be EINVAL"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_noload_rw_needing_recovery_is_einval
);

/// RECOVER clear with a non-empty log: the log is wiped, not replayed
/// (`jbd2_journal_wipe`), and marked empty at its old sequence.
fn smoke_ext4_journal_without_recover_is_wiped() -> TestResult {
    let device = RamBlockDevice::from_image(512, ext3_image(false, 1, 0x8000 | 0o600));
    let Ok(volume) = run(Ext2Volume::mount_read_only(
        device.clone(),
        DomainId::DRIVER_0,
    )) else {
        return TestResult::Fail("mount failed");
    };
    if names(&volume).as_deref() != Some(&["ondisk".into()][..]) {
        return TestResult::Fail("a journal without RECOVER must not replay");
    }
    let img = device.snapshot();
    if get32(jsb(&img), 0x1C) != 0 || get32(jsb(&img), 0x18) != 5 {
        return TestResult::Fail("wipe must mark the log empty at its sequence");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_journal_without_recover_is_wiped
);

/// The journal inode must be live and a regular file
/// (`ext4_get_journal_inode`: EFSCORRUPTED).
fn smoke_ext4_bad_journal_inode_is_efscorrupted() -> TestResult {
    for (links, mode) in [(0u16, 0x8000 | 0o600), (1, 0x4000 | 0o700)] {
        let device = RamBlockDevice::from_image(512, ext3_image(true, links, mode));
        match run(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
            Err(FsError::Corrupted) => {}
            _ => return TestResult::Fail("a deleted or non-regular journal inode is EFSCORRUPTED"),
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_bad_journal_inode_is_efscorrupted
);

/// A clean journal mounted read-only, then remounted read-write (the
/// usual boot shape): the remount must start the journal. Without it
/// `setup_super` clears `EXT4_VALID_FS`, `RECOVER` stays clear, and
/// metadata writes go home in place, so a power cut tears metadata
/// instead of leaving a log to replay.
fn smoke_ext4_remount_read_write_starts_journal() -> TestResult {
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    let device = RamBlockDevice::from_image(512, image);
    let Ok(volume) = run(Ext2Volume::mount_read_only(
        device.clone(),
        DomainId::DRIVER_0,
    )) else {
        return TestResult::Fail("read-only mount of a clean journal failed");
    };
    if volume.journaling() || incompat(&device.snapshot()) & 0x4 != 0 {
        return TestResult::Fail("a clean read-only mount must not journal or set RECOVER");
    }
    if run(volume.remount_read_write()).is_err() {
        return TestResult::Fail("remount read-write failed");
    }
    let img = device.snapshot();
    if !volume.journaling() || incompat(&img) & 0x4 == 0 || sb_state(&img) & 1 == 0 {
        return TestResult::Fail(
            "remount read-write must journal, set RECOVER and keep EXT4_VALID_FS",
        );
    }
    // A metadata write stays in the running transaction, off the device,
    // until the commit checkpoints it.
    let block = vec![0x5Au8; FS_BS];
    if run(volume.write_block(120, &block)).is_err() {
        return TestResult::Fail("journaled write failed");
    }
    if device.snapshot()[120 * FS_BS..121 * FS_BS] == block[..] {
        return TestResult::Fail("a journaled write reached the device before its commit");
    }
    if run(volume.journal_commit()).is_err()
        || device.snapshot()[120 * FS_BS..121 * FS_BS] != block[..]
    {
        return TestResult::Fail("the commit must checkpoint the journaled write");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_remount_read_write_starts_journal
);

/// Blocks freed in the running transaction stay held until it
/// commits, however their ranges nest: a single-block free inside a
/// wider held range must not un-hold the wider range's tail, or the
/// allocator could reuse a block the committed state still names.
fn smoke_ext4_held_block_ranges_merge() -> TestResult {
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    let device = RamBlockDevice::from_image(512, image);
    let Ok(volume) = run(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("mount failed");
    };
    if !volume.journaling() {
        return TestResult::Fail("a read-write mount must journal");
    }
    volume.hold_blocks(100, 10);
    volume.hold_blocks(105, 1);
    volume.hold_blocks(110, 5);
    for block in [100, 104, 105, 109, 110, 114] {
        if !volume.block_held(block) {
            return TestResult::Fail("a freed-in-transaction block must stay held");
        }
    }
    if volume.block_held(99) || volume.block_held(115) {
        return TestResult::Fail("blocks outside the held ranges must not be held");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_held_block_ranges_merge
);

/// A device that holds writes at or past a byte offset until released,
/// so a data write can be kept in flight while a commit runs.
struct GatedDataRam {
    inner: Arc<RamBlockDevice>,
    hold_from: core::sync::atomic::AtomicU64,
    held: core::sync::atomic::AtomicBool,
}

impl BlockDevice for GatedDataRam {
    fn logical_block_size(&self) -> u32 {
        self.inner.logical_block_size()
    }
    fn physical_block_size(&self) -> u32 {
        self.inner.physical_block_size()
    }
    fn capacity_blocks(&self) -> u64 {
        self.inner.capacity_blocks()
    }
    fn supports(&self, f: BlockFeature) -> bool {
        self.inner.supports(f)
    }
    fn is_read_only(&self) -> bool {
        false
    }
    async fn submit(&self, req: BlockRequest) -> BlockCompletion {
        use core::sync::atomic::Ordering;
        let byte = req.lba * u64::from(self.inner.logical_block_size());
        if matches!(req.op, BlockOp::Write { .. }) && byte >= self.hold_from.load(Ordering::Acquire)
        {
            self.held.store(true, Ordering::Release);
            // Park until the test releases the gate: every poll looks at
            // `hold_from` again, so the write goes ahead once the test
            // clears it and polls on. (`pending()` never woke at all, and
            // the test's `run` of the held writeback spun forever.)
            core::future::poll_fn(|_| {
                if byte >= self.hold_from.load(Ordering::Acquire) {
                    core::task::Poll::Pending
                } else {
                    core::task::Poll::Ready(())
                }
            })
            .await;
        }
        self.inner.submit(req).await
    }
    async fn flush(&self) {}
    async fn discard(&self, _r: LbaRange) {}
    async fn cancel(&self, _tag: u64) -> CancelResult {
        CancelResult::NotFound
    }
}

/// Poll `fut` once; `Some(output)` when it completed.
fn poll_once<F: core::future::Future>(fut: &mut core::pin::Pin<Box<F>>) -> Option<F::Output> {
    let waker = core::task::Waker::noop();
    let mut cx = core::task::Context::from_waker(waker);
    match fut.as_mut().poll(&mut cx) {
        core::task::Poll::Ready(v) => Some(v),
        core::task::Poll::Pending => None,
    }
}

/// `data=ordered`: a commit must wait for an ordered inode's data
/// write that is already in flight (under writeback, no longer dirty),
/// not only write the pages still dirty. Without the wait the commit
/// checkpoints a block map whose data has not reached the device.
fn smoke_ext4_ordered_commit_waits_inflight_data() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    // Make allocation possible: blocks 1..=28 (superblock, descriptors,
    // bitmaps, inode table, root dir, journal; see `FIRST_FREE_BLOCK`)
    // and inodes 1..11 used, with free counts the allocator will trust.
    for bit in 0..28usize {
        image[3 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    for bit in 0..11usize {
        image[4 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    put_le32(&mut image, 1024 + 12, 100); // s_free_blocks_count
    put_le32(&mut image, 1024 + 16, 21); // s_free_inodes_count
    put_le16(&mut image, 2 * FS_BS + 12, 100); // bg_free_blocks_count
    put_le16(&mut image, 2 * FS_BS + 14, 21); // bg_free_inodes_count
    let ram = RamBlockDevice::from_image(512, image);
    let device = Arc::new(GatedDataRam {
        inner: ram.clone(),
        hold_from: AtomicU64::new(u64::MAX),
        held: AtomicBool::new(false),
    });
    let Ok(volume) = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Ok(file) = run(root.create("ordered")) else {
        return TestResult::Fail("create failed");
    };
    if run(file.write(0, b"ordered-data")).is_err() {
        return TestResult::Fail("allocating write failed");
    }
    // Hold the file's data block (the first free block) at the device,
    // then start writeback: the folio goes under writeback and its
    // write parks in flight, unlocked.
    device
        .hold_from
        .store((FIRST_FREE_BLOCK * FS_BS) as u64, Ordering::Release);
    let mut writeback = alloc::boxed::Box::pin(file.sync_file_range(0, u64::MAX, 2));
    if poll_once(&mut writeback).is_some() || !device.held.load(Ordering::Acquire) {
        return TestResult::Fail("the data write must be in flight at the gate");
    }
    // The commit must not complete while that write is in flight.
    let mut commit = alloc::boxed::Box::pin(async {
        let _update = volume.lock_inode_updates_writeback().await;
        volume.journal_commit().await
    });
    if poll_once(&mut commit).is_some() {
        return TestResult::Fail(
            "the commit checkpointed metadata before its ordered data reached the device",
        );
    }
    // Release the gate: writeback finishes, then the commit may. They are
    // two tasks: writeback retakes `inode_update_lock` for its next folio
    // while the commit holds it waiting for the data, so poll both in
    // turn, as an executor would, rather than one to completion first.
    device.hold_from.store(u64::MAX, Ordering::Release);
    let (mut written, mut committed) = (None, None);
    for _ in 0..1_000_000 {
        if written.is_none() {
            written = poll_once(&mut writeback);
        }
        if committed.is_none() {
            committed = poll_once(&mut commit);
        }
        if written.is_some() && committed.is_some() {
            break;
        }
    }
    match written {
        Some(Ok(())) => {}
        Some(Err(_)) => return TestResult::Fail("writeback failed after the gate opened"),
        None => return TestResult::Fail("writeback never finished after the gate opened"),
    }
    match committed {
        Some(Ok(())) => {}
        Some(Err(_)) => return TestResult::Fail("commit failed after the data landed"),
        None => return TestResult::Fail("commit never finished after the data landed"),
    }
    let data = FIRST_FREE_BLOCK * FS_BS;
    if &ram.snapshot()[data..data + 12] != b"ordered-data" {
        return TestResult::Fail("the ordered data must be on the device after the commit");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_ordered_commit_waits_inflight_data
);

/// `jbd2_journal_commit_transaction` beside new handles: a commit takes its
/// snapshot under `inode_update_lock`, then writes the log and checkpoint
/// with the lock let go. Operations meanwhile go into the next transaction,
/// and read the committing copies, which the device does not have yet.
fn smoke_ext4_commit_io_lets_operations_run() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    let ram = RamBlockDevice::from_image(512, image);
    let device = Arc::new(GatedDataRam {
        inner: ram.clone(),
        hold_from: AtomicU64::new(u64::MAX),
        held: AtomicBool::new(false),
    });
    let Ok(volume) = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("mount failed");
    };
    if !volume.journaling() {
        return TestResult::Fail("a read-write mount must journal");
    }
    let block = |byte: u8| vec![byte; FS_BS];
    let on_device = |n: usize| ram.snapshot()[n * FS_BS..(n + 1) * FS_BS].to_vec();
    if run(volume.write_block(60, &block(0x5A))).is_err()
        || run(volume.write_block(61, &block(0x5C))).is_err()
    {
        return TestResult::Fail("journaled write failed");
    }
    // Hold every write from the log on (the journal superblock, its first
    // block, comes first), then commit as an operation does before it
    // starts: the commit parks on its first log write.
    device
        .hold_from
        .store((JOURNAL_AT * FS_BS) as u64, Ordering::Release);
    let mut commit = alloc::boxed::Box::pin(async {
        let update = volume.lock_inode_updates_writeback().await;
        volume.journal_commit_released(update).await
    });
    if poll_once(&mut commit).is_some() || !device.held.load(Ordering::Acquire) {
        return TestResult::Fail("the commit must be held at its log write");
    }
    if !volume.journal_committing() || volume.has_running_blocks() {
        return TestResult::Fail("the snapshot must have made the transaction the committing one");
    }
    {
        let mut next = alloc::boxed::Box::pin(volume.lock_inode_updates_writeback());
        let Some(_update) = poll_once(&mut next) else {
            return TestResult::Fail("an operation waited for another commit's log write");
        };
        if run(volume.write_block(60, &block(0x6B))).is_err() {
            return TestResult::Fail("a write during the commit failed");
        }
        let mut read = vec![0u8; FS_BS];
        if run(volume.read_block(61, &mut read)).is_err() || read != block(0x5C) {
            return TestResult::Fail(
                "a block the commit has not checkpointed must read its committing copy",
            );
        }
        if run(volume.read_block(60, &mut read)).is_err() || read != block(0x6B) {
            return TestResult::Fail("a block written during the commit must read its new copy");
        }
        if on_device(60) != vec![0u8; FS_BS] || on_device(61) != vec![0u8; FS_BS] {
            return TestResult::Fail("nothing may reach home while the log write is held");
        }
    }
    device.hold_from.store(u64::MAX, Ordering::Release);
    let mut committed = None;
    for _ in 0..1_000_000 {
        committed = poll_once(&mut commit);
        if committed.is_some() {
            break;
        }
    }
    match committed {
        Some(Ok(())) => {}
        Some(Err(_)) => return TestResult::Fail("the commit failed after the gate opened"),
        None => return TestResult::Fail("the commit never finished after the gate opened"),
    }
    if volume.journal_committing() || on_device(61) != block(0x5C) || on_device(60) != block(0x5A) {
        return TestResult::Fail("the commit must checkpoint its own copies");
    }
    // The write made during the commit is the next transaction's.
    if !volume.has_running_blocks() {
        return TestResult::Fail(
            "the write made during the commit must stay in the running transaction",
        );
    }
    let mut read = vec![0u8; FS_BS];
    if run(volume.read_block(60, &mut read)).is_err() || read != block(0x6B) {
        return TestResult::Fail("the commit must not undo a write made during it");
    }
    {
        let _update = run(volume.lock_inode_updates_writeback());
        if run(volume.journal_commit()).is_err() {
            return TestResult::Fail("the next commit failed");
        }
    }
    if on_device(60) != block(0x6B) {
        return TestResult::Fail("the next commit must checkpoint the write made during the first");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_commit_io_lets_operations_run
);

/// A mass delete must not drain every queued orphan into one
/// transaction: a transaction already at its limit commits before
/// the drain, releases commit between themselves when they refill
/// it, and an aged transaction commits at the next operation even
/// if kjournald2's timer was starved by the deleter retaking the
/// lock. Without the commit-before-drain, the eviction below is
/// checkpointed by the same commit as the filler that filled the
/// transaction; with it, the eviction lands in the next transaction
/// and only the aged commit checkpoints it.
fn smoke_ext4_orphan_drain_commits_between_transactions() -> TestResult {
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    for bit in 0..28usize {
        image[3 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    for bit in 0..12usize {
        image[4 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    put_le32(&mut image, 1024 + 12, 100); // s_free_blocks_count
    put_le32(&mut image, 1024 + 16, 20); // s_free_inodes_count
    put_le16(&mut image, 2 * FS_BS + 12, 100); // bg_free_blocks_count
    put_le16(&mut image, 2 * FS_BS + 14, 20); // bg_free_inodes_count
    let device = RamBlockDevice::from_image(512, image);
    let Ok(volume) = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("mount failed");
    };
    if !volume.journaling() {
        return TestResult::Fail("a read-write mount must journal");
    }
    volume.__test_set_transaction_limit(8);
    let root = volume.root();
    let Ok(file) = run(root.create("victim")) else {
        return TestResult::Fail("create failed");
    };
    if run(file.write(0, b"victim-data")).is_err() || run(root.unlink("victim")).is_err() {
        return TestResult::Fail("write or unlink failed");
    }
    // Commit the create, write and unlink: they fill no transaction (and
    // nothing commits without a sync, as in Linux), and the eviction
    // below is judged by the inode's bit on the device going away.
    {
        let _update = run(volume.lock_inode_updates_writeback());
        if run(volume.journal_commit()).is_err() {
            return TestResult::Fail("commit of the create failed");
        }
    }
    // The last reference drops: the orphan queues for the next
    // inode update. Inode 13 is the first the allocator hands out
    // over the bitmap above (bit 12 of the inode bitmap).
    drop(file);
    let victim_bit = |img: &[u8]| img[4 * FS_BS + 1] & (1 << 4) != 0;
    if !victim_bit(&device.snapshot()) {
        return TestResult::Fail("the orphan inode must start allocated on the device");
    }
    // Fill the running transaction past its limit with distinct
    // metadata blocks.
    let filler = vec![0x5Au8; FS_BS];
    for block in 60..68u64 {
        if run(volume.write_block(block, &filler)).is_err() {
            return TestResult::Fail("filler journal write failed");
        }
    }
    if device.snapshot()[60 * FS_BS..61 * FS_BS] == filler[..] {
        return TestResult::Fail("filler reached the device before any commit");
    }
    // The next operation commits the full transaction first, then
    // drains the orphan into a fresh one.
    let guard = run(volume.lock_inode_updates_writeback());
    let img = device.snapshot();
    if img[60 * FS_BS..61 * FS_BS] != filler[..] {
        return TestResult::Fail("the full transaction must commit before the drain");
    }
    if !victim_bit(&img) || !volume.has_running_blocks() {
        return TestResult::Fail(
            "the orphan eviction must land in the next transaction, not the full one",
        );
    }
    drop(guard);
    // Aged past the commit interval with the timer starved: the
    // next operation commits it itself.
    volume.__test_age_journal();
    let guard = run(volume.lock_inode_updates_writeback());
    if victim_bit(&device.snapshot()) || volume.has_running_blocks() {
        return TestResult::Fail("an aged transaction must commit at the next operation");
    }
    drop(guard);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_orphan_drain_commits_between_transactions
);

/// A release that fails is its own inode's trouble (`ext4_evict_inode`
/// returns nothing): the sync that ran it still commits everything else, the
/// inode stays on the on-disk orphan record, and the unmount marks the
/// filesystem as having errors rather than leaving the log to replay. An
/// unlink that releases its file at once records the failure as well.
fn smoke_ext4_failed_release_does_not_stop_a_sync() -> TestResult {
    use crate::superblock::incompat;
    for open in [true, false] {
        let Some((device, volume)) = journaled_rw_volume() else {
            return TestResult::Fail("mount failed");
        };
        let root = volume.root();
        let Ok(victim) = run(root.create("victim")) else {
            return TestResult::Fail("create failed");
        };
        let ino = victim.ino() as u32;
        if run(victim.write(0, b"victim")).is_err() || run(victim.fsync(false)).is_err() {
            return TestResult::Fail("write failed");
        }
        // Its second block lies past the end of the filesystem.
        {
            let _guard = run(volume.lock_inode_updates_writeback());
            let Ok(mut inode) = run(volume.read_inode(ino)) else {
                return TestResult::Fail("inode read failed");
            };
            inode.block[1] = 0x00FF_0000;
            if run(volume.write_inode(ino, &inode)).is_err() {
                return TestResult::Fail("inode write failed");
            }
        }
        let victim = open.then_some(victim);
        if run(root.unlink("victim")) != Ok(()) {
            return TestResult::Fail("the unlink itself worked and must say so");
        }
        if run(root.create("other")).is_err() {
            return TestResult::Fail("create failed");
        }
        drop(victim);
        if run(root.syncfs()) != Ok(()) || volume.has_running_blocks() || volume.orphans_queued() {
            return TestResult::Fail("a failed release stopped a sync from committing");
        }
        if !matches!(run(volume.read_inode(ino)), Ok(inode) if inode.links_count == 0) {
            return TestResult::Fail("an inode without a name must be left with no links");
        }
        if open && run(volume.last_orphan()) != Ok(ino) {
            return TestResult::Fail("an inode not released must stay on the orphan record");
        }
        if run(volume.mark_clean()).is_err() || sb_feature(&device, 0x60) & incompat::RECOVER != 0 {
            return TestResult::Fail("the unmount must finish after a failed release");
        }
        if sb_state(&device.snapshot()) & 0x2 == 0 {
            return TestResult::Fail("a failed release must be recorded as an error");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_failed_release_does_not_stop_a_sync
);

/// #3587's named missing fixture: a linked truncate far past the
/// journal transaction limit. With the limit shrunk to 8 blocks
/// the planner frees one block per chunk and commits between
/// chunks; the truncate must succeed, the mount must stay
/// writable (no journal abort / read-only wedge), and a remount
/// must see the file at size 0 with its blocks back.
fn smoke_ext4_oversized_truncate_splits_transactions() -> TestResult {
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    for bit in 0..28usize {
        image[3 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    for bit in 0..12usize {
        image[4 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    put_le32(&mut image, 1024 + 12, 500); // s_free_blocks_count
    put_le32(&mut image, 1024 + 16, 20); // s_free_inodes_count
    put_le16(&mut image, 2 * FS_BS + 12, 500); // bg_free_blocks_count
    put_le16(&mut image, 2 * FS_BS + 14, 20); // bg_free_inodes_count
    let device = RamBlockDevice::from_image(512, image);
    let Ok(volume) = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("mount failed");
    };
    if !volume.journaling() {
        return TestResult::Fail("a read-write mount must journal");
    }
    let root = volume.root();
    let Ok(file) = run(root.create("huge")) else {
        return TestResult::Fail("create failed");
    };
    // 64 blocks through the single-indirect map.
    let data = vec![0xA5u8; 64 * FS_BS];
    if run(file.write(0, &data)).is_err() {
        return TestResult::Fail("write failed");
    }
    if run(volume.journal_commit()).is_err() {
        return TestResult::Fail("commit before truncate failed");
    }
    // One planner chunk per transaction from here: freeing 64
    // blocks is eight times the whole transaction limit.
    volume.__test_set_transaction_limit(8);
    if run(file.truncate(0)).is_err() {
        return TestResult::Fail("oversized truncate failed instead of splitting");
    }
    if file.stat().size != 0 {
        return TestResult::Fail("truncated file is not empty");
    }
    // The journal did not abort: the mount still writes.
    let Ok(after) = run(root.create("after")) else {
        return TestResult::Fail("mount wedged read-only after oversized truncate");
    };
    if run(after.write(0, b"alive")).is_err() || run(volume.journal_commit()).is_err() {
        return TestResult::Fail("write after oversized truncate failed");
    }
    drop(after);
    drop(file);
    drop(root);
    drop(volume);
    let Ok(volume) = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("remount after oversized truncate failed");
    };
    let Ok(file) = run(volume.root().lookup_async("huge")) else {
        return TestResult::Fail("truncated file missing after remount");
    };
    if file.stat().size != 0 {
        return TestResult::Fail("remounted truncated file is not empty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_oversized_truncate_splits_transactions
);

/// `data=ordered` for an inode whose last link is gone: the commit
/// must not write its dirty pages out under `inode_update_lock`
/// before checkpointing the transaction that deletes it. A commit
/// during `rm -rf` of a just-written tree otherwise writes the very
/// data being deleted while every other operation waits on the
/// lock. The data block is gated at the device: a commit that
/// tries to write it parks, one that skips it completes.
fn smoke_ext4_ordered_commit_skips_deleted_inode_data() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    for bit in 0..28usize {
        image[3 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    for bit in 0..12usize {
        image[4 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    put_le32(&mut image, 1024 + 12, 100);
    put_le32(&mut image, 1024 + 16, 20);
    put_le16(&mut image, 2 * FS_BS + 12, 100);
    put_le16(&mut image, 2 * FS_BS + 14, 20);
    let ram = RamBlockDevice::from_image(512, image);
    let device = Arc::new(GatedDataRam {
        inner: ram.clone(),
        hold_from: AtomicU64::new(u64::MAX),
        held: AtomicBool::new(false),
    });
    let Ok(volume) = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Ok(file) = run(root.create("deleted")) else {
        return TestResult::Fail("create failed");
    };
    // The allocating write puts the inode on the ordered list; its
    // data block is the first free block. Unlinking while the
    // handle is held records it as an orphan in the same
    // transaction.
    if run(file.write(0, b"deleted-data")).is_err() || run(root.unlink("deleted")).is_err() {
        return TestResult::Fail("write or unlink failed");
    }
    device
        .hold_from
        .store((FIRST_FREE_BLOCK * FS_BS) as u64, Ordering::Release);
    let mut commit = alloc::boxed::Box::pin(async {
        let _update = volume.lock_inode_updates_writeback().await;
        volume.journal_commit().await
    });
    let committed = poll_once(&mut commit);
    let data = FIRST_FREE_BLOCK * FS_BS;
    let data_on_device = &ram.snapshot()[data..data + 12] == b"deleted-data";
    device.hold_from.store(u64::MAX, Ordering::Release);
    match committed {
        Some(Ok(())) if !data_on_device => {}
        Some(_) => return TestResult::Fail("commit of a deleted inode must succeed"),
        None => {
            let _ = run(commit);
            return TestResult::Fail(
                "the commit wrote a deleted inode's dirty data before checkpointing",
            );
        }
    }
    // The orphan still releases normally once the handle drops.
    drop(file);
    {
        let _guard = run(volume.lock_inode_updates_writeback());
        if run(volume.journal_commit()).is_err() {
            return TestResult::Fail("commit after orphan release failed");
        }
    }
    if run(volume.last_orphan()) != Ok(0) {
        return TestResult::Fail("the orphan must release after its last reference");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_ordered_commit_skips_deleted_inode_data
);

/// `ext4_orphan_add` threads an unlinked-but-open inode onto the
/// orphan list unconditionally. Gating that on `i_dtime` not looking
/// like an in-range inode number left such an inode tracked in
/// memory only: a crash leaked it at links=0 with its blocks
/// allocated. The second unlink also exercises deleting the older
/// list entry first, which rewrites the newer orphan's `NEXT_ORPHAN`.
fn smoke_ext4_orphan_add_always_threads_the_list() -> TestResult {
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    for bit in 0..28usize {
        image[3 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    for bit in 0..12usize {
        image[4 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    put_le32(&mut image, 1024 + 12, 100);
    put_le32(&mut image, 1024 + 16, 20);
    put_le16(&mut image, 2 * FS_BS + 12, 100);
    put_le16(&mut image, 2 * FS_BS + 14, 20);
    let device = RamBlockDevice::from_image(512, image);
    let Ok(volume) = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let (Ok(file_a), Ok(file_b)) = (run(root.create("a")), run(root.create("b"))) else {
        return TestResult::Fail("create failed");
    };
    let Ok(root_inode) = run(volume.read_inode(2)) else {
        return TestResult::Fail("root inode read failed");
    };
    let (Ok((ino_a, _)), Ok((ino_b, _))) = (
        run(volume.dir_lookup(2, &root_inode, b"a")),
        run(volume.dir_lookup(2, &root_inode, b"b")),
    ) else {
        return TestResult::Fail("lookup of created files failed");
    };
    // An in-range i_dtime on the older orphan: the value the old
    // gate mistook for an existing NEXT_ORPHAN and skipped the
    // on-disk threading for.
    {
        let _guard = run(volume.lock_inode_updates_writeback());
        let Ok(mut inode_a) = run(volume.read_inode(ino_a)) else {
            return TestResult::Fail("inode read failed");
        };
        inode_a.dtime = 2;
        if run(volume.write_inode(ino_a, &inode_a)).is_err() {
            return TestResult::Fail("inode write failed");
        }
    }
    if run(root.unlink("a")).is_err() || run(root.unlink("b")).is_err() {
        return TestResult::Fail("unlink failed");
    }
    if run(volume.last_orphan()) != Ok(ino_b) {
        return TestResult::Fail("both orphans must be threaded on the on-disk list");
    }
    let (Ok(a), Ok(b)) = (run(volume.read_inode(ino_a)), run(volume.read_inode(ino_b))) else {
        return TestResult::Fail("orphan inode read failed");
    };
    if a.links_count != 0 || a.dtime != 0 || b.links_count != 0 || b.dtime != ino_a {
        return TestResult::Fail("orphan list links must name the next orphan");
    }
    // Release the older orphan first: the newer one's NEXT_ORPHAN
    // is rewritten to skip it, and the head does not move.
    drop(file_a);
    {
        let _guard = run(volume.lock_inode_updates_writeback());
    }
    let Ok(b) = run(volume.read_inode(ino_b)) else {
        return TestResult::Fail("newer orphan read failed");
    };
    if run(volume.last_orphan()) != Ok(ino_b) || b.dtime != 0 {
        return TestResult::Fail("deleting the older orphan must rethread the newer one");
    }
    drop(file_b);
    {
        let _guard = run(volume.lock_inode_updates_writeback());
    }
    if run(volume.last_orphan()) != Ok(0) {
        return TestResult::Fail("the orphan list must empty once both are released");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_orphan_add_always_threads_the_list
);

/// A journaled read-write mount of the ext3 fixture with room to
/// allocate (the bitmap/free-count setup the orphan tests use).
fn journaled_rw_volume() -> Option<(Arc<RamBlockDevice>, TcbArc<Ext2Volume<RamBlockDevice>>)> {
    journaled_volume(0)
}

/// A clean journaled volume with 100 free blocks, mounted read-write, with
/// `incompat` features on top of the fixture's.
fn journaled_volume(
    incompat: u32,
) -> Option<(Arc<RamBlockDevice>, TcbArc<Ext2Volume<RamBlockDevice>>)> {
    journaled_volume_with(incompat, 100)
}

/// [`journaled_volume`] with `free` free blocks, of which there can be 900.
fn journaled_volume_with(
    incompat: u32,
    free: u16,
) -> Option<(Arc<RamBlockDevice>, TcbArc<Ext2Volume<RamBlockDevice>>)> {
    let mut image = ext3_image(false, 1, 0x8000 | 0o600);
    empty_log(&mut image);
    for bit in (0..28).chain(28 + usize::from(free)..2048) {
        image[3 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    for bit in 0..12usize {
        image[4 * FS_BS + bit / 8] |= 1 << (bit % 8);
    }
    put_le32(&mut image, 1024 + 12, free.into());
    put_le32(&mut image, 1024 + 16, 20);
    put_le16(&mut image, 2 * FS_BS + 12, free);
    put_le16(&mut image, 2 * FS_BS + 14, 20);
    let features = le32_at(&image, 1024 + 96) | incompat;
    put_le32(&mut image, 1024 + 96, features);
    let device = RamBlockDevice::from_image(512, image);
    let volume = run(Ext2Volume::mount(device.clone(), DomainId::DRIVER_0)).ok()?;
    Some((device, volume))
}

fn le32_at(img: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(img[at..at + 4].try_into().unwrap())
}

/// Write one block at a time to a new file until the volume is full.
fn fill_volume(volume: &TcbArc<Ext2Volume<RamBlockDevice>>) -> Option<()> {
    let filler = run(volume.root().create("filler")).ok()?;
    let block = [0xEE; FS_BS];
    for i in 0..1000u64 {
        match run(filler.write(i * FS_BS as u64, &block)) {
            Ok(FS_BS) => {}
            Err(FsError::NoSpace) => return Some(()),
            _ => return None,
        }
    }
    None
}

fn sb_feature(device: &RamBlockDevice, at: usize) -> u32 {
    let img = device.snapshot();
    u32::from_le_bytes(img[1024 + at..1024 + at + 4].try_into().unwrap())
}

/// The freeze is distinct from read-only: while frozen, a new writer
/// is refused with EROFS, but sync/writeback of work already started
/// still completes (flipping `read_only` first would break the sync
/// itself). Thawing lets writers in again.
fn smoke_ext4_freeze_refuses_new_writers_but_sync_completes() -> TestResult {
    let Some((_device, volume)) = journaled_rw_volume() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Ok(file) = run(root.create("before")) else {
        return TestResult::Fail("create failed");
    };
    if run(file.write(0, b"frozen-data")).is_err() {
        return TestResult::Fail("write failed");
    }
    volume.__test_set_frozen(true);
    if !matches!(run(root.create("during")), Err(FsError::ReadOnly)) {
        return TestResult::Fail("a frozen volume must refuse a new writer with EROFS");
    }
    if !matches!(run(file.write(0, b"nope")), Err(FsError::ReadOnly)) {
        return TestResult::Fail("a frozen volume must refuse a new write with EROFS");
    }
    if run(volume.sync_filesystem()).is_err() {
        return TestResult::Fail("sync must still complete while frozen");
    }
    volume.__test_set_frozen(false);
    if run(root.create("after")).is_err() {
        return TestResult::Fail("a thawed volume must accept writers again");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_freeze_refuses_new_writers_but_sync_completes
);

/// Remount read-only freezes before it syncs and marks clean, so no
/// writer can strand a transaction behind the cleared `RECOVER`; the
/// commit path refuses behind it too. Remount read-write thaws.
fn smoke_ext4_remount_ro_freezes_writers_and_commit() -> TestResult {
    use crate::superblock::{incompat, ro_compat};
    use narf_filesystem::sb_flags::RDONLY;

    let Some((device, volume)) = journaled_rw_volume() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Ok(file) = run(root.create("before")) else {
        return TestResult::Fail("create failed");
    };
    if run(file.write(0, b"remount-data")).is_err() {
        return TestResult::Fail("write failed");
    }
    if sb_feature(&device, 0x60) & incompat::RECOVER == 0 {
        return TestResult::Fail("a journaled read-write mount must set RECOVER");
    }
    if run(volume.reconfigure_sb_async(RDONLY, RDONLY, "")).is_err() {
        return TestResult::Fail("remount read-only failed");
    }
    if !volume.is_read_only() || !volume.is_frozen() {
        return TestResult::Fail("remount read-only must land read-only and frozen");
    }
    if sb_feature(&device, 0x60) & incompat::RECOVER != 0
        || sb_feature(&device, 0x64) & ro_compat::ORPHAN_PRESENT != 0
    {
        return TestResult::Fail("remount read-only must clear RECOVER and ORPHAN_PRESENT");
    }
    if !matches!(run(root.create("after-ro")), Err(FsError::ReadOnly)) {
        return TestResult::Fail("a read-only remount must refuse creates with EROFS");
    }
    if !matches!(run(file.write(0, b"nope")), Err(FsError::ReadOnly)) {
        return TestResult::Fail("a read-only remount must refuse writes with EROFS");
    }
    if !matches!(run(volume.journal_commit()), Err(FsError::ReadOnly)) {
        return TestResult::Fail("nothing may commit behind the cleared RECOVER");
    }
    if run(volume.reconfigure_sb_async(0, RDONLY, "")).is_err() {
        return TestResult::Fail("remount read-write failed");
    }
    if volume.is_read_only() || volume.is_frozen() {
        return TestResult::Fail("remount read-write must thaw");
    }
    if run(root.create("after-rw")).is_err() {
        return TestResult::Fail("a read-write remount must accept writers again");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_remount_ro_freezes_writers_and_commit
);

/// An inode unlinked while open is EBUSY for remount read-only
/// (`sb_prepare_remount_readonly`), and the failed remount leaves the
/// mount read-write and writable.
fn smoke_ext4_remount_ro_open_unlinked_is_busy_and_thaws() -> TestResult {
    use narf_filesystem::sb_flags::RDONLY;

    let Some((_device, volume)) = journaled_rw_volume() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Ok(file) = run(root.create("held")) else {
        return TestResult::Fail("create failed");
    };
    if run(root.unlink("held")).is_err() {
        return TestResult::Fail("unlink failed");
    }
    if !matches!(
        run(volume.reconfigure_sb_async(RDONLY, RDONLY, "")),
        Err(FsError::Busy)
    ) {
        return TestResult::Fail("remount read-only with an open unlinked inode must be EBUSY");
    }
    if volume.is_read_only() || volume.is_frozen() {
        return TestResult::Fail("a failed remount read-only must thaw");
    }
    if run(root.create("still-rw")).is_err() {
        return TestResult::Fail("the mount must stay writable after a failed remount");
    }
    drop(file);
    if run(volume.reconfigure_sb_async(RDONLY, RDONLY, "")).is_err() {
        return TestResult::Fail("remount read-only after the release failed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_remount_ro_open_unlinked_is_busy_and_thaws
);

/// `mark_clean` drains the queued-orphan list itself: a volume dropped
/// without the VFS shutdown sync must not mark the filesystem clean
/// over a closed-but-not-released unlinked inode, abandoning the
/// recorded orphan with `RECOVER`/`ORPHAN_PRESENT` cleared.
fn smoke_ext4_mark_clean_drains_queued_orphans() -> TestResult {
    use crate::superblock::{incompat, ro_compat};

    let Some((device, volume)) = journaled_rw_volume() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Ok(file) = run(root.create("orphan")) else {
        return TestResult::Fail("create failed");
    };
    if run(file.write(0, b"orphan-data")).is_err() {
        return TestResult::Fail("write failed");
    }
    let Ok(root_inode) = run(volume.read_inode(2)) else {
        return TestResult::Fail("root inode read failed");
    };
    let Ok((ino, _)) = run(volume.dir_lookup(2, &root_inode, b"orphan")) else {
        return TestResult::Fail("lookup of created file failed");
    };
    if run(root.unlink("orphan")).is_err() {
        return TestResult::Fail("unlink failed");
    }
    if run(volume.last_orphan()) != Ok(ino) {
        return TestResult::Fail("the open unlinked inode must be recorded as an orphan");
    }
    // Last reference drops: the release is queued, not yet run. No
    // sync — `mark_clean` alone must finish it.
    drop(file);
    if !volume.orphans_queued() {
        return TestResult::Fail("the dropped orphan must be queued for release");
    }
    if run(volume.mark_clean()).is_err() {
        return TestResult::Fail("mark_clean failed");
    }
    if volume.orphans_queued() || run(volume.last_orphan()) != Ok(0) {
        return TestResult::Fail("mark_clean must drain the queued orphan");
    }
    if run(volume.orphans_recorded()) != Ok(false) {
        return TestResult::Fail("no orphan may stay recorded after mark_clean");
    }
    if sb_feature(&device, 0x60) & incompat::RECOVER != 0
        || sb_feature(&device, 0x64) & ro_compat::ORPHAN_PRESENT != 0
    {
        return TestResult::Fail("mark_clean must clear RECOVER and ORPHAN_PRESENT");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_mark_clean_drains_queued_orphans
);

/// Space freed a moment ago is there for the next operation: the blocks
/// wait for the transaction that freed them, so an operation that finds no
/// other space commits it and tries again (`ext4_should_retry_alloc`).
fn smoke_ext4_freed_space_is_usable_at_once() -> TestResult {
    use crate::superblock::incompat;
    use narf_filesystem::page_cache;
    const BIG: usize = 60 * FS_BS;
    // Each on a full volume from which "big" was just deleted.
    type Op = fn(&TcbArc<Ext2Volume<RamBlockDevice>>, &TcbArc<dyn FileOps>) -> bool;
    let cases: [(&str, Op); 6] = [
        ("one large write", |_, file| {
            run(file.write(0, &[7; BIG])) == Ok(BIG)
        }),
        ("fallocate", |_, file| {
            run(file.fallocate(0, 0, BIG as u64)) == Ok(())
        }),
        ("mkdir", |volume, _| run(volume.root().mkdir("dir")).is_ok()),
        ("a symlink with a block", |volume, _| {
            let target = core::str::from_utf8(&[b'x'; 100]).unwrap_or("");
            run(volume.root().symlink("link", target)).is_ok()
        }),
        ("setxattr", |_, file| {
            run(file.set_xattr("user.a", &[1; 200], 0)) == Ok(())
        }),
        ("a store to a mapped hole", |volume, file| {
            if run(file.truncate(4096)).is_err() {
                return false;
            }
            let Ok(phys) = run(file.mmap_fault_async(0)) else {
                return false;
            };
            let stored = page_cache::mapped_folio_write_fault(phys);
            page_cache::release_mapped_folio(phys);
            stored
                && run(file.fsync(false)) == Ok(())
                && matches!(
                    run(volume.read_inode(file.ino() as u32)),
                    Ok(inode) if inode.blocks == 4 * 2
                )
        }),
    ];
    for (what, op) in cases {
        let Some((_, volume)) = journaled_volume(incompat::EXTENTS) else {
            return TestResult::Fail("mount failed");
        };
        let root = volume.root();
        let (Ok(big), Ok(file)) = (run(root.create("big")), run(root.create("file"))) else {
            return TestResult::Fail("create failed");
        };
        if run(big.write(0, &[1; BIG])) != Ok(BIG)
            || fill_volume(&volume).is_none()
            || run(root.syncfs()).is_err()
        {
            return TestResult::Fail("filling the volume failed");
        }
        drop(big);
        if run(root.unlink("big")).is_err() {
            return TestResult::Fail("unlink failed");
        }
        if !op(&volume, &file) {
            return TestResult::Fail(what);
        }
        // A volume that is really full still says so.
        if volume.frees_held() && run(root.syncfs()).is_err() {
            return TestResult::Fail("sync failed");
        }
        if run(root.unlink("filler")).is_err()
            || fill_volume(&volume).is_none()
            || run(file.write(1 << 20, &[1])) != Err(FsError::NoSpace)
        {
            return TestResult::Fail("a full volume must answer ENOSPC");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_freed_space_is_usable_at_once
);

/// A commit that has to write ordered data of a file with a hole stored to
/// through a mapping, on a volume whose only space is what this commit
/// frees, writes the data that has blocks and keeps the rest for later.
fn smoke_ext4_commit_keeps_a_mapped_hole_it_has_no_room_for() -> TestResult {
    use crate::superblock::incompat;
    use narf_filesystem::page_cache;
    const PAGE: u64 = 4096;
    let Some((device, volume)) = journaled_volume(incompat::EXTENTS) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let (Ok(big), Ok(file)) = (run(root.create("big")), run(root.create("file"))) else {
        return TestResult::Fail("create failed");
    };
    // Blocks in the running transaction on both sides of the hole.
    if run(big.write(0, &[1; 8 * FS_BS])) != Ok(8 * FS_BS)
        || run(file.write(0, &[2; PAGE as usize])) != Ok(PAGE as usize)
        || run(file.write(2 * PAGE, &[3; PAGE as usize])) != Ok(PAGE as usize)
        || fill_volume(&volume).is_none()
    {
        return TestResult::Fail("filling the volume failed");
    }
    drop(big);
    if run(root.unlink("big")).is_err() {
        return TestResult::Fail("unlink failed");
    }
    let Ok(phys) = run(file.mmap_fault_async(PAGE)) else {
        return TestResult::Fail("mmap fault failed");
    };
    let stored = page_cache::mapped_folio_write_fault(phys);
    page_cache::release_mapped_folio(phys);
    let commits = volume.journal_committed_tid();
    let mut retry = volume.alloc_retry();
    run(volume.next_alloc_try(&mut retry));
    if !stored || volume.journal_committed_tid() == commits {
        return TestResult::Fail("nothing was committed");
    }
    if file.stat().blocks != 8 * 2 {
        return TestResult::Fail("the commit was to find no room for the hole");
    }
    let on_disk = |byte: u8| {
        let image = device.snapshot();
        image
            .chunks(FS_BS)
            .filter(|b| b.iter().all(|&x| x == byte))
            .count()
    };
    if on_disk(2) != 4 || on_disk(3) != 4 {
        return TestResult::Fail("the commit left out data that has blocks");
    }
    if run(file.fsync(false)) != Ok(()) || file.stat().blocks != 12 * 2 {
        return TestResult::Fail("the store to the hole was lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_commit_keeps_a_mapped_hole_it_has_no_room_for
);

/// A block-mapped file or directory whose next block needs an indirect
/// block, on a volume with one block left: the indirect block is in place
/// and counted when the operation fails, and the next one uses it.
fn smoke_ext3_indirect_block_before_enospc_is_counted() -> TestResult {
    for directory in [false, true] {
        let Some((_, volume)) = journaled_volume(0) else {
            return TestResult::Fail("mount failed");
        };
        let root = volume.root();
        let made = if directory {
            run(root.mkdir("grows")).map(|_| ())
        } else {
            run(root.create("grows")).map(|_| ())
        };
        let (Ok(()), Ok(target)) = (made, run(root.create("target"))) else {
            return TestResult::Fail("create failed");
        };
        // The new inode is the one before the target's.
        let ino = target.ino() as u32 - 1;
        let Ok(grows) = run(volume.iget(ino)) else {
            return TestResult::Fail("iget failed");
        };
        let names = core::cell::Cell::new(0);
        // Block `at` of the file, or names until the directory has it.
        let grow = |at: usize| -> Result<(), FsError> {
            if !directory {
                return run(grows.write((at * FS_BS) as u64, &[1; FS_BS])).map(|_| ());
            }
            while grows.stat().size <= (at * FS_BS) as u64 {
                let name = alloc::format!("{:0>250}", names.get());
                run(volume.dir_hardlink(ino, name.as_bytes(), target.ino() as u32))?;
                names.set(names.get() + 1);
            }
            Ok(())
        };
        if (0..12).any(|at| grow(at).is_err()) || fill_volume(&volume).is_none() {
            return TestResult::Fail("filling the volume failed");
        }
        let Ok(filler) = run(root.lookup_async("filler")) else {
            return TestResult::Fail("lookup failed");
        };
        let one_less = || {
            run(filler.truncate(filler.stat().size - FS_BS as u64))?;
            run(root.syncfs())
        };
        if one_less().is_err() || run(volume.statfs()).map_or(0, |fs| fs.blocks_free) != 1 {
            return TestResult::Fail("there was to be one free block");
        }
        let blocks = || {
            run(root.syncfs())?;
            run(volume.read_inode(ino)).map(|inode| (inode.blocks / 2, inode.block[12] != 0))
        };
        if grow(12) != Err(FsError::NoSpace) || blocks() != Ok((13, true)) {
            return TestResult::Fail("the indirect block is not in the inode");
        }
        if one_less().is_err() || grow(12) != Ok(()) || blocks() != Ok((14, true)) {
            return TestResult::Fail("the next try did not go on from the indirect block");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext3_indirect_block_before_enospc_is_counted
);

/// A block at each depth of the block map (`ext4_block_to_path`): each
/// indirect block is counted once, and the blocks are found again after a
/// remount.
fn smoke_ext3_block_map_reaches_every_depth() -> TestResult {
    let Some((device, volume)) = journaled_volume(0) else {
        return TestResult::Fail("mount failed");
    };
    let Ok(file) = run(volume.root().create("deep")) else {
        return TestResult::Fail("create failed");
    };
    // 256 pointers a block: direct to 12, single to 268, double to 65804.
    // Each depth, and the blocks it takes with the indirect ones.
    let writes: [(u64, u64); 5] = [
        (11, 1),
        (12 + 200, 2),
        (268 + 3 * 256 + 7, 3),
        (268 + 3 * 256 + 8, 1),
        (65804 + 65536 + 5 * 256 + 9, 4),
    ];
    let mut blocks = 0;
    for (n, (at, takes)) in writes.into_iter().enumerate() {
        blocks += takes;
        if run(file.write(at * FS_BS as u64, &[n as u8 + 1; FS_BS])) != Ok(FS_BS)
            || file.stat().blocks != blocks * 2
        {
            return TestResult::Fail("a write did not take the blocks it should");
        }
    }
    if run(volume.root().syncfs()).is_err() {
        return TestResult::Fail("sync failed");
    }
    drop((file, volume));
    let Ok(volume) = run(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("remount failed");
    };
    let Ok(file) = run(volume.root().lookup_async("deep")) else {
        return TestResult::Fail("lookup failed");
    };
    let mut got = [0u8; FS_BS];
    for (n, (at, _)) in writes.into_iter().enumerate() {
        if run(file.read(at * FS_BS as u64, &mut got)) != Ok(FS_BS) || got != [n as u8 + 1; FS_BS] {
            return TestResult::Fail("a block was not found again");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext3_block_map_reaches_every_depth
);

/// Two orphans dropped newest first and released oldest first: releasing the
/// older one takes it off the list, and the newer one must then not put it
/// back as the head from the `NEXT_ORPHAN` its dropped node still had.
fn smoke_ext4_orphan_del_uses_the_current_next_orphan() -> TestResult {
    let Some((device, volume)) = journaled_rw_volume() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let (Ok(older), Ok(newer)) = (run(root.create("older")), run(root.create("newer"))) else {
        return TestResult::Fail("create failed");
    };
    let (ino_older, ino_newer) = (older.ino() as u32, newer.ino() as u32);
    if run(root.unlink("older")).is_err() || run(root.unlink("newer")).is_err() {
        return TestResult::Fail("unlink failed");
    }
    match run(volume.read_inode(ino_newer)) {
        Ok(inode) if inode.dtime == ino_older && run(volume.last_orphan()) == Ok(ino_newer) => {}
        _ => return TestResult::Fail("the newer orphan must head the list and name the older"),
    }
    drop(newer);
    drop(older);
    if run(root.syncfs()).is_err() {
        return TestResult::Fail("syncfs failed");
    }
    if run(volume.last_orphan()) != Ok(0) || sb_feature(&device, 0xE8) != 0 {
        return TestResult::Fail("a released orphan was put back on the on-disk list");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_orphan_del_uses_the_current_next_orphan
);

/// A full volume with file "f" on it: its four extents fill the root, and
/// the last maps blocks 8..48. A transaction takes one chunk of a block.
#[allow(clippy::type_complexity)]
fn full_volume_with_full_root() -> Option<(TcbArc<Ext2Volume<RamBlockDevice>>, TcbArc<dyn FileOps>)>
{
    const BS: u64 = FS_BS as u64;
    let (_, volume) = journaled_volume(crate::superblock::incompat::EXTENTS)?;
    let file = run(volume.root().create("f")).ok()?;
    for at in [0, 2, 4] {
        run(file.write(at * BS, &[1; FS_BS])).ok()?;
    }
    if run(file.write(8 * BS, &[0x53; 40 * FS_BS])) != Ok(40 * FS_BS) {
        return None;
    }
    run(volume.root().syncfs()).ok()?;
    fill_volume(&volume)?;
    run(volume.root().syncfs()).ok()?;
    volume.__test_set_transaction_limit(4);
    Some((volume, file))
}

/// Freeing blocks needs none: on a full volume a file whose extent root is
/// full can be cut in the middle of its last extent, in as many journal
/// transactions as it takes (`ext4_ext_remove_space`, from the end
/// backwards), and a hole that starts or ends with its extent can be
/// punched. The bytes cut off do not come back. A truncate to the same size
/// gives back what is allocated past it.
fn smoke_ext4_shrink_on_a_full_volume() -> TestResult {
    const BS: u64 = FS_BS as u64;
    const KEEP_SIZE: u32 = 0x01;
    const PUNCH_HOLE: u32 = 0x02;
    for (what, from) in [
        ("punching out the end of an extent needs no block", 40),
        ("punching out the front of an extent needs no block", 8),
    ] {
        let Some((_, file)) = full_volume_with_full_root() else {
            return TestResult::Fail("filling the volume failed");
        };
        let blocks = file.stat().blocks;
        if run(file.fallocate(PUNCH_HOLE | KEEP_SIZE, from * BS, 8 * BS)) != Ok(())
            || file.stat().blocks != blocks - 8 * 2
        {
            return TestResult::Fail(what);
        }
    }
    let Some((volume, file)) = full_volume_with_full_root() else {
        return TestResult::Fail("filling the volume failed");
    };
    let blocks = file.stat().blocks;
    let tid = volume.journal_running_tid();
    if run(file.truncate(20 * BS + 100)) != Ok(()) {
        return TestResult::Fail("a shrink on a full volume must not need a block");
    }
    if volume.journal_running_tid() == tid {
        return TestResult::Fail("the shrink was to take several transactions");
    }
    if file.stat().size != 20 * BS + 100 || file.stat().blocks != blocks - 27 * 2 {
        return TestResult::Fail("the shrink did not free every block past the end");
    }
    if run(file.truncate(48 * BS)) != Ok(()) {
        return TestResult::Fail("growing the file failed");
    }
    let mut got = vec![0xFFu8; 28 * FS_BS - 100];
    if run(file.read(20 * BS + 100, &mut got)) != Ok(got.len()) || got.iter().any(|&b| b != 0) {
        return TestResult::Fail("the bytes cut off came back");
    }
    if run(volume.root().syncfs()).is_err()
        || run(file.fallocate(KEEP_SIZE, 48 * BS, 4 * BS)) != Ok(())
    {
        return TestResult::Fail("allocating past the end failed");
    }
    let blocks = file.stat().blocks;
    if run(file.truncate(48 * BS)) != Ok(()) || file.stat().blocks != blocks - 4 * 2 {
        return TestResult::Fail("a truncate to the same size kept the blocks past it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_shrink_on_a_full_volume
);

fn chattr(file: &dyn narf_filesystem::FileOps, flags: u32) -> Result<(), FsError> {
    run(file.fileattr_set(narf_filesystem::FileAttr {
        old_flags: file.inode_flags(),
        ..narf_filesystem::FileAttr::from_flags(flags)
    }))
}

/// A file with a block map, on a volume where files have extents, and a block
/// of data at every second place up to `blocks`.
fn block_mapped_file(
    volume: &TcbArc<Ext2Volume<RamBlockDevice>>,
    blocks: u64,
) -> Option<TcbArc<dyn narf_filesystem::FileOps>> {
    let file = run(volume.root().create("mapped")).ok()?;
    chattr(&*file, 0).ok()?;
    for at in (0..blocks).step_by(2) {
        let data = [at as u8 | 1; FS_BS];
        if run(file.write(at * FS_BS as u64, &data)) != Ok(FS_BS) {
            return None;
        }
    }
    (file.inode_flags() == 0).then_some(file)
}

/// Whether `file` still holds what [`block_mapped_file`] wrote.
fn holds_mapped(file: &dyn narf_filesystem::FileOps, blocks: u64) -> bool {
    (0..blocks).all(|at| {
        let mut got = [0xffu8; FS_BS];
        let want = if at % 2 == 0 { at as u8 | 1 } else { 0 };
        let len = if at + 1 == blocks && at % 2 == 1 {
            0
        } else {
            FS_BS
        };
        run(file.read(at * FS_BS as u64, &mut got)) == Ok(len)
            && got[..len].iter().all(|&byte| byte == want)
    })
}

/// `chattr +e` of a file whose extents do not fit in one transaction, nor in
/// one level below the root. A full disk leaves the file and the free blocks as they were.
fn smoke_ext4_chattr_moves_a_large_map() -> TestResult {
    use crate::inode::I_FLAGS_EXTENTS;
    use crate::superblock::incompat;

    // 344 extents: five leaves, and the root has room for four.
    const BLOCKS: u64 = 688;
    let Some((device, volume)) = journaled_volume_with(incompat::EXTENTS, 700) else {
        return TestResult::Fail("mount failed");
    };
    let Some(file) = block_mapped_file(&volume, BLOCKS) else {
        return TestResult::Fail("could not make the file");
    };
    let root = volume.root();
    let Ok(spare) = run(root.create("spare")) else {
        return TestResult::Fail("create failed");
    };
    if run(spare.write(0, &[1; 3 * FS_BS])) != Ok(3 * FS_BS) || fill_volume(&volume).is_none() {
        return TestResult::Fail("filling the volume failed");
    }
    drop(spare);
    if run(root.unlink("spare")).is_err() || run(volume.journal_commit()).is_err() {
        return TestResult::Fail("unlink failed");
    }
    let free = || run(volume.statfs()).map_or(0, |stat| stat.blocks_free);
    let (room, blocks) = (free(), file.stat().blocks);
    volume.__test_set_transaction_limit(2);
    if chattr(&*file, I_FLAGS_EXTENTS) != Err(FsError::NoSpace)
        || run(volume.journal_commit()).is_err()
        || file.inode_flags() != 0
        || free() != room
        || file.stat().blocks != blocks
        || !holds_mapped(&*file, BLOCKS)
    {
        return TestResult::Fail("chattr +e on a full disk changed something");
    }
    if run(root.unlink("filler")).is_err() || run(volume.journal_commit()).is_err() {
        return TestResult::Fail("unlink of the filler failed");
    }
    let room = free();
    // Four indirect blocks go. Five leaves and an index block come.
    if chattr(&*file, I_FLAGS_EXTENTS).is_err()
        || run(volume.journal_commit()).is_err()
        || file.inode_flags() != I_FLAGS_EXTENTS
        || free() + 2 != room
        || file.stat().blocks != blocks + 2 * 2
        || !holds_mapped(&*file, BLOCKS)
    {
        return TestResult::Fail("chattr +e did not move the map");
    }
    if run(root.create("after")).is_err() || run(volume.journal_commit()).is_err() {
        return TestResult::Fail("the volume stopped writing");
    }
    drop((file, root, volume));
    let Ok(volume) = run(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("remount failed");
    };
    match run(volume.root().lookup_async("mapped")) {
        Ok(file) if file.inode_flags() == I_FLAGS_EXTENTS && holds_mapped(&*file, BLOCKS) => {
            TestResult::Pass
        }
        _ => TestResult::Fail("the extents are not on the disk"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_chattr_moves_a_large_map
);

/// A commit in the middle of `chattr +e` gives a hole that was stored to
/// through a mapping its block. The extents have that one as well.
fn smoke_ext4_chattr_keeps_a_block_from_a_commit() -> TestResult {
    use crate::inode::I_FLAGS_EXTENTS;
    use crate::superblock::incompat;
    use narf_filesystem::page_cache;

    const BLOCKS: u64 = 24;
    let Some((device, volume)) = journaled_volume(incompat::EXTENTS) else {
        return TestResult::Fail("mount failed");
    };
    let Some(file) = block_mapped_file(&volume, BLOCKS) else {
        return TestResult::Fail("could not make the file");
    };
    let Ok(phys) = run(file.mmap_fault_async(8 * FS_BS as u64)) else {
        return TestResult::Fail("mmap fault failed");
    };
    let stored = page_cache::mapped_folio_write_fault(phys);
    page_cache::release_mapped_folio(phys);
    let blocks = file.stat().blocks;
    // The transaction with the file's data has room for one more block.
    let mut limit = 1;
    volume.__test_set_transaction_limit(limit);
    while volume.journal_due() {
        limit += 1;
        volume.__test_set_transaction_limit(limit);
    }
    if !stored || chattr(&*file, I_FLAGS_EXTENTS).is_err() {
        return TestResult::Fail("chattr +e failed");
    }
    // Two of the page's four blocks were holes. An indirect block went, and a
    // leaf came.
    if file.stat().blocks != blocks + 2 * 2 || !holds_mapped(&*file, BLOCKS) {
        return TestResult::Fail("chattr +e did not count the new blocks");
    }
    let ino = file.ino() as u32;
    let mapped = |volume: &TcbArc<Ext2Volume<RamBlockDevice>>| {
        run(volume.read_inode(ino)).is_ok_and(|inode| {
            inode.flags & I_FLAGS_EXTENTS != 0
                && (8..12).all(|at| run(volume.map_block(&inode, at)).is_ok_and(|to| to != 0))
        })
    };
    if !mapped(&volume) || run(volume.sync_filesystem()).is_err() {
        return TestResult::Fail("chattr +e lost a block that a commit allocated");
    }
    drop((file, volume));
    match run(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Ok(volume) if mapped(&volume) => TestResult::Pass,
        _ => TestResult::Fail("the extents are not on the disk"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_chattr_keeps_a_block_from_a_commit
);

/// `chattr` moves the map of a directory too. A lookup that has a copy of the
/// inode from before does not take what the old map led to for damage.
fn smoke_ext4_chattr_moves_the_map_of_a_directory() -> TestResult {
    use crate::inode::I_FLAGS_EXTENTS;
    use crate::superblock::incompat;
    use alloc::format;
    use narf_filesystem::FileAttr;

    // Three to a block, in twenty of them: past the twelve in the inode.
    const NAMES: usize = 60;
    let Some((device, volume)) = journaled_volume(incompat::EXTENTS) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Ok(dir) = run(root.mkdir("dir")) else {
        return TestResult::Fail("mkdir failed");
    };
    let set = |flags: u32| {
        run(dir.dir_fileattr_set(FileAttr {
            old_flags: dir.dir_inode_flags(),
            ..FileAttr::from_flags(flags)
        }))
    };
    if set(0).is_err() || run(dir.create("file")).is_err() {
        return TestResult::Fail("chattr -e of a directory failed");
    }
    let name = |at: usize| format!("{at:0>250}");
    let made = (0..NAMES).all(|at| run(dir.link("file", &name(at))).is_ok());
    let ino = dir.ino() as u32;
    let Ok(old) = run(volume.authoritative_inode(ino)) else {
        return TestResult::Fail("the directory has no inode");
    };
    if !made || old.flags & I_FLAGS_EXTENTS != 0 || old.block[12] == 0 {
        return TestResult::Fail("the directory got no indirect block");
    }
    if set(I_FLAGS_EXTENTS).is_err() || dir.dir_inode_flags() & I_FLAGS_EXTENTS == 0 {
        return TestResult::Fail("chattr +e of a directory failed");
    }
    // Something else is in what was the indirect block.
    if run(volume.write_block(old.block[12].into(), &[0xEE; FS_BS])).is_err()
        || run(volume.map_block(&old, 12)).is_ok()
    {
        return TestResult::Fail("the old map still leads somewhere");
    }
    if sb_state(&device.snapshot()) & 0x2 != 0 {
        return TestResult::Fail("a lookup with the old map recorded damage");
    }
    let found = |dir: &dyn narf_filesystem::DirOps| {
        (0..NAMES).all(|at| run(dir.lookup_async(&name(at))).is_ok())
    };
    if !found(&*dir) || run(volume.sync_filesystem()).is_err() {
        return TestResult::Fail("the directory lost its names");
    }
    drop((dir, root, volume));
    let Ok(volume) = run(Ext2Volume::mount(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("remount failed");
    };
    match run(volume.root().lookup_dir_async("dir")) {
        Ok(dir) if found(&*dir) => TestResult::Pass,
        _ => TestResult::Fail("the extents are not on the disk"),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_chattr_moves_the_map_of_a_directory
);

// ── `O_TMPFILE` (`ext4_tmpfile`) ────────────────────────────────────

/// The links `file` has.
fn links(file: &TcbArc<dyn FileOps>) -> u32 {
    file.inode_attrs().nlink
}

fn free_inodes<B: narf_block::BlockDevice + 'static>(
    volume: &TcbArc<Ext2Volume<B>>,
) -> Result<u64, &'static str> {
    run(volume.statfs())
        .map(|stat| stat.files_free)
        .map_err(|_| "statfs failed")
}

/// A file of `O_TMPFILE` in the root directory that holds `body`.
fn unnamed_file<B: narf_block::BlockDevice + 'static>(
    volume: &TcbArc<Ext2Volume<B>>,
    body: &[u8],
) -> Result<TcbArc<dyn FileOps>, &'static str> {
    let file = run(volume.root().tmpfile(0o640, 7, 8)).map_err(|_| "O_TMPFILE failed")?;
    if run(file.write(0, body)) != Ok(body.len()) {
        return Err("write failed");
    }
    Ok(file)
}

fn file_holds<B: narf_block::BlockDevice + 'static>(
    volume: &TcbArc<Ext2Volume<B>>,
    name: &str,
    body: &[u8],
) -> Result<(), &'static str> {
    let file = run(volume.root().lookup_async(name)).map_err(|_| "lookup failed")?;
    let mut read = vec![0u8; body.len() + 16];
    let count = run(file.read(0, &mut read)).map_err(|_| "read failed")?;
    if &read[..count] == body {
        Ok(())
    } else {
        Err("the named file does not read back")
    }
}

/// Without a name the file is on the orphan list, goes with its last close, and
/// is released by the mount after a crash; `linkat` takes it off the list and
/// makes it an ordinary file, over a crash too.
fn tmpfile_and_the_orphan_list() -> Result<(), &'static str> {
    let (device, volume) = journaled_rw_volume().ok_or("mount failed")?;
    let root = volume.root();
    if !root.supports_tmpfile() {
        return Err("no O_TMPFILE on ext4");
    }
    let free = free_inodes(&volume)?;
    let short = unnamed_file(&volume, b"short-lived")?;
    let ino = short.ino() as u32;
    if links(&short) != 0 || short.owners() != (7, 8) || short.stat().mode.perms != 0o640 {
        return Err("the file was not born with its mode, its owner and no link");
    }
    if run(volume.last_orphan()) != Ok(ino) {
        return Err("the unnamed file is not on the orphan list");
    }
    drop(short);
    run(root.syncfs()).map_err(|_| "sync failed")?;
    if run(volume.last_orphan()) != Ok(0) || free_inodes(&volume)? != free {
        return Err("the closed file was not released");
    }

    let lost = unnamed_file(&volume, b"lost in a crash")?;
    let kept = unnamed_file(&volume, b"kept over a crash")?;
    run(root.syncfs()).map_err(|_| "sync failed")?;
    run(root.link_node("kept", kept.clone())).map_err(|_| "linkat failed")?;
    if links(&kept) != 1 || run(volume.last_orphan()) != Ok(lost.ino() as u32) {
        return Err("the named file is still an orphan");
    }
    run(root.link_node("more", kept.clone())).map_err(|_| "a second linkat failed")?;
    if links(&kept) != 2 {
        return Err("the second name was not counted");
    }
    run(kept.fsync(false)).map_err(|_| "fsync failed")?;

    let crashed = RamBlockDevice::from_image(512, device.snapshot());
    let after = run(Ext2Volume::mount(crashed, DomainId::DRIVER_0)).map_err(|_| "remount")?;
    if run(after.last_orphan()) != Ok(0) || free_inodes(&after)? != free - 1 {
        return Err("the mount after a crash did not release the unnamed file");
    }
    file_holds(&after, "kept", b"kept over a crash")?;
    file_holds(&after, "more", b"kept over a crash")?;

    // Its handles gone, the named file stays.
    drop(kept);
    drop(lost);
    run(root.syncfs()).map_err(|_| "sync failed")?;
    file_holds(&volume, "kept", b"kept over a crash")
}

fn smoke_ext4_tmpfile_and_the_orphan_list() -> TestResult {
    match tmpfile_and_the_orphan_list() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/fs/ext2/journal",
    smoke_ext4_tmpfile_and_the_orphan_list
);

/// `vfs_link` of an open file: `O_EXCL` keeps an unnamed one without a name,
/// one whose names are gone gets no other, a taken name stays, and none
/// crosses to another filesystem. Without a journal it works alike.
fn tmpfile_names() -> Result<(), &'static str> {
    let ext2 = |content: &[u8]| {
        let image = crate::testing::hard_link_image(content);
        run(Ext2Volume::mount(
            RamBlockDevice::from_image(512, image),
            DomainId::DRIVER_0,
        ))
        .map_err(|_| "ext2 mount failed")
    };
    let volume = ext2(b"data")?;
    let other = ext2(b"other")?;
    let root = volume.root();
    let free = free_inodes(&volume)?;

    let exclusive = unnamed_file(&volume, b"exclusive")?;
    exclusive.forbid_first_link();
    if run(root.link_node("excl", exclusive.clone())) != Err(FsError::NotFound) {
        return Err("a file of O_EXCL got a name");
    }
    let file = unnamed_file(&volume, b"named")?;
    if run(root.link_node("data", file.clone())) != Err(FsError::Busy) || links(&file) != 0 {
        return Err("linkat replaced a name");
    }
    if run(other.root().link_node("far", file.clone())) != Err(FsError::CrossDevice) {
        return Err("a name was made on another filesystem");
    }
    run(root.link_node("named", file.clone())).map_err(|_| "linkat failed")?;
    file_holds(&volume, "named", b"named")?;
    run(root.unlink("named")).map_err(|_| "unlink failed")?;
    if run(root.link_node("late", file.clone())) != Err(FsError::NotFound) {
        return Err("an unlinked file got a new name");
    }
    drop((exclusive, file));
    run(root.syncfs()).map_err(|_| "sync failed")?;
    if free_inodes(&volume)? != free {
        return Err("the closed files were not released");
    }
    Ok(())
}

fn smoke_ext2_tmpfile_names() -> TestResult {
    match tmpfile_names() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/fs/ext2/journal", smoke_ext2_tmpfile_names);

type TestVolume = TcbArc<Ext2Volume<RamBlockDevice>>;

fn inode_in(volume: &TestVolume, dir: u32, name: &[u8]) -> Result<u32, &'static str> {
    let inode = run(volume.read_inode(dir)).map_err(|_| "a directory did not read")?;
    run(volume.dir_lookup(dir, &inode, name))
        .map(|(ino, _)| ino)
        .map_err(|_| "a name is missing")
}

/// Whether `a` has the directory `sub` and `b` the file `file`, or, with
/// `swapped`, each what the other had: with a `..` that names the parent, and
/// the link of the directory at the parent that has it.
fn exchange_tree_is(volume: &TestVolume, swapped: bool) -> Result<(), &'static str> {
    let a = inode_in(volume, crate::EXT2_ROOT_INO, b"a")?;
    let b = inode_in(volume, crate::EXT2_ROOT_INO, b"b")?;
    let (sub, file) = (inode_in(volume, a, b"sub")?, inode_in(volume, b, b"file")?);
    let (dir, home, other, file) = if swapped {
        (file, b, a, sub)
    } else {
        (sub, a, b, file)
    };
    let read = |ino| run(volume.read_inode(ino)).map_err(|_| "an inode did not read");
    if !read(dir)?.is_dir() || !read(file)?.is_regular() {
        return Err("the names lead to the wrong inodes");
    }
    if inode_in(volume, dir, b"..")? != home || inode_in(volume, dir, b"inner").is_err() {
        return Err("the directory has the wrong parent, or lost what is in it");
    }
    let links = |ino| read(ino).map(|inode| inode.links_count);
    if (links(home)?, links(other)?, links(dir)?, links(file)?) != (3, 2, 3, 1) {
        return Err("a link count is wrong");
    }
    Ok(())
}

/// `ext4_cross_rename`: a directory and a file of two directories change
/// places, all of it in one transaction, so that a crash leaves the names as
/// they were or as they are after the exchange.
fn rename_exchange() -> Result<(), &'static str> {
    const RENAME_EXCHANGE: u32 = 2;
    let (device, volume) = journaled_rw_volume().ok_or("mount failed")?;
    let root = volume.root();
    let a = run(root.mkdir("a")).map_err(|_| "mkdir failed")?;
    let b = run(root.mkdir("b")).map_err(|_| "mkdir failed")?;
    let sub = run(a.mkdir("sub")).map_err(|_| "mkdir failed")?;
    run(sub.mkdir("inner")).map_err(|_| "mkdir failed")?;
    let file = run(b.create("file")).map_err(|_| "create failed")?;
    if run(file.write(0, b"exchanged")) != Ok(9) {
        return Err("write failed");
    }
    run(root.syncfs()).map_err(|_| "sync failed")?;
    exchange_tree_is(&volume, false)?;

    if !a.supports_exchange() || run(a.rename_to("sub", &*b, "file", RENAME_EXCHANGE)) != Ok(()) {
        return Err("the exchange failed");
    }
    exchange_tree_is(&volume, true)?;
    let crash = || {
        let crashed = RamBlockDevice::from_image(512, device.snapshot());
        run(Ext2Volume::mount(crashed, DomainId::DRIVER_0)).map_err(|_| "remount failed")
    };
    exchange_tree_is(&crash()?, false)?;
    run(root.syncfs()).map_err(|_| "sync failed")?;
    exchange_tree_is(&crash()?, true)?;

    // Neither goes below itself, whichever name comes first.
    if run(root.rename_to("b", &*sub, "inner", RENAME_EXCHANGE)) != Err(FsError::InvalidPath)
        || run(sub.rename_to("inner", &*root, "b", RENAME_EXCHANGE)) != Err(FsError::InvalidPath)
        || run(a.rename_to("sub", &*b, "absent", RENAME_EXCHANGE)) != Err(FsError::NotFound)
        || run(a.rename_to("absent", &*b, "file", RENAME_EXCHANGE)) != Err(FsError::NotFound)
    {
        return Err("an exchange that cannot be was not refused");
    }
    exchange_tree_is(&volume, true)?;
    // Two names of one inode stay as they are.
    run(a.link("sub", "again")).map_err(|_| "link failed")?;
    if run(a.rename_to("sub", &*a, "again", RENAME_EXCHANGE)) != Ok(()) || links(&file) != 2 {
        return Err("an exchange of two names of a file changed it");
    }
    run(a.unlink("again")).map_err(|_| "unlink failed")?;
    // Back, with the names the other way round, and then in one directory.
    if run(b.rename_to("file", &*a, "sub", RENAME_EXCHANGE)) != Ok(()) {
        return Err("the exchange back failed");
    }
    exchange_tree_is(&volume, false)?;
    let ino = |name| inode_in(&volume, crate::EXT2_ROOT_INO, name);
    let before = (ino(b"a")?, ino(b"b")?);
    if run(root.rename_to("a", &*root, "b", RENAME_EXCHANGE)) != Ok(())
        || (ino(b"b")?, ino(b"a")?) != before
        || inode_in(&volume, before.0, b"..")? != crate::EXT2_ROOT_INO
    {
        return Err("an exchange within a directory failed");
    }
    Ok(())
}

fn smoke_ext4_rename_exchange() -> TestResult {
    match rename_exchange() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/fs/ext2/journal", smoke_ext4_rename_exchange);

/// `ext2_rename` takes `RENAME_NOREPLACE` alone, so a mount as `ext2` does.
fn ext2_rename_flags() -> Result<(), &'static str> {
    let policy = crate::mount_opts::PolicyOptions {
        ext2_type: true,
        ..Default::default()
    };
    let image = crate::testing::hard_link_image(b"data");
    let volume = run(Ext2Volume::mount_with_options(
        RamBlockDevice::from_image(512, image),
        DomainId::DRIVER_0,
        false,
        false,
        policy,
    ))
    .map_err(|_| "mount failed")?;
    let root = volume.root();
    run(root.create("other")).map_err(|_| "create failed")?;
    if root.supports_exchange()
        || run(root.rename_to("data", &*root, "other", 2)) != Err(FsError::Unsupported)
        || run(root.rename_whiteout("data", &*root, "new", true, (0, 0)))
            != Err(FsError::Unsupported)
    {
        return Err("a mount as ext2 took a flag of ext4");
    }
    if run(root.rename_to("data", &*root, "other", 1)) != Err(FsError::AlreadyExists)
        || run(root.rename_to("data", &*root, "new", 1)) != Ok(())
    {
        return Err("RENAME_NOREPLACE does not work on ext2");
    }
    file_holds(&volume, "new", b"data")
}

fn smoke_ext2_rename_flags() -> TestResult {
    match ext2_rename_flags() {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("drivers/fs/ext2/journal", smoke_ext2_rename_flags);
