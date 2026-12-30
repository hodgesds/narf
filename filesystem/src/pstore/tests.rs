// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! pstore suite. Every record goes to a store in memory, never to firmware.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use narf_lib::tcb_arena::TcbArc;

use narf_block::disk_policy::{self, DiskPolicy};
use narf_console::kmsg_dump::KmsgDumpReason;
use narf_efi::runtime::{
    EfiStatus, EfiVariableId, EFI_INVALID_PARAMETER, EFI_NOT_FOUND, EFI_NOT_READY,
    EFI_OUT_OF_RESOURCES, EFI_UNSUPPORTED,
};
use narf_efi::variable::{Guid, EFI_GLOBAL_VARIABLE};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::efi::{EfiVars, Name, MIN_RESERVE};
use super::fs::{kmsg_bytes_option, PstoreFs};
use super::{dump, may_write, Buffers, Compressor, Dump, Params, BUFFER, DUMP_COUNT, KMSG_BYTES};
use crate::efivarfs::LINUX_EFI_CRASH_GUID;
use crate::procfs::poll_once;
use crate::{DirOps, FileOps, FsError, FsInstance};

struct Store {
    /// In firmware order.
    vars: Vec<(Guid, String, Vec<u8>)>,
    free: Result<u64, EfiStatus>,
}

/// A variable store in memory. Its clones are the same store.
#[derive(Clone)]
struct Fake(Arc<IrqSafeSpinLock<Store>>);

impl Fake {
    fn new(free: Result<u64, EfiStatus>) -> Self {
        let vars = Vec::new();
        Self(Arc::new(IrqSafeSpinLock::new(Store { vars, free })))
    }

    fn add(&self, vendor: Guid, name: &str, data: &[u8]) {
        let variable = (vendor, String::from(name), data.to_vec());
        self.0.lock().vars.push(variable);
    }

    fn names(&self) -> Vec<String> {
        let store = self.0.lock();
        store.vars.iter().map(|(_, name, _)| name.clone()).collect()
    }

    fn mount(&self, read_only: bool) -> TcbArc<dyn DirOps> {
        PstoreFs::new(Some(Box::new(self.clone())), read_only).root()
    }
}

impl EfiVars for Fake {
    fn next(
        &mut self,
        current: Option<&EfiVariableId>,
    ) -> Result<Option<EfiVariableId>, EfiStatus> {
        let store = self.0.lock();
        let at = match current {
            None => 0,
            Some(id) => {
                let found = (store.vars.iter())
                    .position(|(vendor, name, _)| *vendor == id.vendor && *name == id.name);
                found.ok_or(EFI_INVALID_PARAMETER)? + 1
            }
        };
        Ok(store.vars.get(at).map(|(vendor, name, _)| EfiVariableId {
            name: name.clone(),
            vendor: *vendor,
        }))
    }

    fn get(&mut self, name: &str) -> Result<Vec<u8>, EfiStatus> {
        let store = self.0.lock();
        let found =
            (store.vars.iter()).find(|(vendor, n, _)| *vendor == LINUX_EFI_CRASH_GUID && n == name);
        found.map(|(_, _, data)| data.clone()).ok_or(EFI_NOT_FOUND)
    }

    fn erase(&mut self, name: &str) -> Result<(), EfiStatus> {
        let mut store = self.0.lock();
        (store.vars).retain(|(vendor, n, _)| *vendor != LINUX_EFI_CRASH_GUID || n != name);
        Ok(())
    }

    fn remaining(&mut self) -> Result<u64, EfiStatus> {
        self.0.lock().free
    }

    fn set(&mut self, name: &[u16], data: &[u8]) -> Result<(), EfiStatus> {
        let len = (name.iter().position(|unit| *unit == 0)).ok_or(EFI_INVALID_PARAMETER)?;
        let name = String::from_utf16_lossy(&name[..len]);
        let mut store = self.0.lock();
        let size = (data.len() + 2 * name.len()) as u64;
        store.free = store.free.map(|free| free.saturating_sub(size));
        let variable = (LINUX_EFI_CRASH_GUID, name, data.to_vec());
        store.vars.push(variable);
        Ok(())
    }
}

/// Save a log whose blocks from the newest to the oldest are filled with the
/// bytes of `log`, in plain records of 1024 bytes.
fn save(store: &Fake, kmsg_bytes: u32, log: &[u8]) -> Result<(), EfiStatus> {
    let mut log = log.iter();
    let mut buffers = Buffers {
        record: vec![0u8; 1024].into(),
        compressor: None,
    };
    let dump = Dump {
        reason: "Panic",
        count: 3,
        time: 1_700_000_000,
        kmsg_bytes,
    };
    dump.save(&mut store.clone(), &mut buffers, |block| {
        block.fill(*log.next()?);
        Some(block.len())
    })
}

const PART_1: &str = "dump-type0-1-3-1700000000-D";
const PART_2: &str = "dump-type0-2-3-1700000000-D";

/// The records of one dump: Linux's names and header lines, the newest text
/// in part 1, and an end at `kmsg_bytes` or at the start of the log.
fn smoke_pstore_dump_names_and_parts() -> TestResult {
    let store = Fake::new(Ok(1 << 20));
    if save(&store, 2048, b"cba").is_err() || store.names() != [PART_1, PART_2] {
        return TestResult::Fail("2048 bytes are two records with Linux's names");
    }
    for (part, fill) in [(1, b'c'), (2, b'b')] {
        let (vendor, _, data) = store.0.lock().vars[part - 1].clone();
        let header = format!("Panic#3 Part{part}\n");
        let text = data.strip_prefix(header.as_bytes());
        if vendor != LINUX_EFI_CRASH_GUID
            || data.len() != 1024
            || !text.is_some_and(|text| text.iter().all(|b| *b == fill))
        {
            return TestResult::Fail("a record is its header line and one block of the log");
        }
    }
    let short = Fake::new(Ok(1 << 20));
    if save(&short, 10240, b"a").is_err() || short.names() != [PART_1] {
        return TestResult::Fail("a short log ends the dump");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pstore", smoke_pstore_dump_names_and_parts);

/// A compressed record holds more text than its size, reads back whole, and is
/// marked `C`. A block that does not shrink is cut to the record and marked `D`,
/// and does not spoil the block after it.
fn smoke_pstore_dump_compresses() -> TestResult {
    let line = |n: usize| format!("<6>[{n:5}.{:06}] usb 1-{}: new device\n", n * 7919, n % 9);
    let log_text = |len: usize| -> Vec<u8> {
        let mut text: Vec<u8> = (0..len)
            .flat_map(|n| line(n).into_bytes())
            .take(len)
            .collect();
        text[len - 1] = b'\n';
        text
    };
    let noise = |len: usize| -> Vec<u8> {
        let mut x = 0x9e37_79b9u32;
        core::iter::repeat_with(|| {
            // xorshift32
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 24) as u8
        })
        .take(len)
        .collect()
    };
    let Some(compressor) = Compressor::new(1024) else {
        return TestResult::Fail("no memory for the test");
    };
    if compressor.text.len() != 1706 {
        return TestResult::Fail("a record's text may be 100/60 of its size, as in Linux");
    }
    let mut buffers = Buffers {
        record: vec![0u8; 1024].into(),
        compressor: Some(compressor),
    };
    let store = Fake::new(Ok(1 << 20));
    let dump = Dump {
        reason: "Panic",
        count: 3,
        time: 5,
        kmsg_bytes: 10240,
    };
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let saved = dump.save(&mut store.clone(), &mut buffers, |block| {
        let text = match blocks.len() {
            0 | 2 => log_text(block.len()),
            1 => noise(block.len()),
            _ => return None,
        };
        block.copy_from_slice(&text);
        blocks.push(text);
        Some(block.len())
    });
    if saved.is_err()
        || store.names()
            != [
                "dump-type0-1-3-5-C",
                "dump-type0-2-3-5-D",
                "dump-type0-3-3-5-C",
            ]
    {
        return TestResult::Fail("the records are not marked as compressed and plain");
    }
    if store
        .0
        .lock()
        .vars
        .iter()
        .any(|(_, _, data)| data.len() > 1024)
    {
        return TestResult::Fail("a record is larger than its buffer");
    }
    let root = store.mount(true);
    for (part, block) in blocks.iter().enumerate() {
        let part = part + 1;
        let mut text = format!("Panic#3 Part{part}\n").into_bytes();
        text.extend_from_slice(block);
        if part == 2 {
            text.truncate(1024);
        }
        let name = format!("dmesg-efi_pstore-{}003", 500 + part);
        if root.lookup(&name).is_none_or(|file| read(&file) != text) {
            return TestResult::Fail("a record does not read back as it was saved");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pstore", smoke_pstore_dump_compresses);

/// A record is written only while the reserve stays free, and never when the
/// firmware does not answer.
fn smoke_pstore_dump_keeps_reserve() -> TestResult {
    let record = 1024 + 2 * PART_1.len() as u64;
    for (free, result, saved) in [
        // Room for one record, for none, and a full store.
        (Ok(MIN_RESERVE + record), Err(EFI_OUT_OF_RESOURCES), 1),
        (Ok(MIN_RESERVE + record - 1), Err(EFI_OUT_OF_RESOURCES), 0),
        (Ok(0), Err(EFI_OUT_OF_RESOURCES), 0),
        // The firmware cannot tell.
        (Err(EFI_UNSUPPORTED), Ok(()), 2),
        // The runtime is absent or was turned off, or is in use.
        (Err(EFI_NOT_FOUND), Err(EFI_NOT_FOUND), 0),
        (Err(EFI_NOT_READY), Err(EFI_NOT_READY), 0),
    ] {
        let store = Fake::new(free);
        if save(&store, 2048, b"ba") != result || store.names().len() != saved {
            return TestResult::Fail("the free space was not respected");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pstore", smoke_pstore_dump_keeps_reserve);

/// Nothing is saved under `narf.disks=root-ro`, or while another dump has the
/// buffer. The second case returns instead of waiting.
fn smoke_pstore_dump_refused() -> TestResult {
    let policy = disk_policy::policy();
    let dumps = DUMP_COUNT.load(Ordering::Relaxed);
    disk_policy::__set_policy_for_test(Some(DiskPolicy::RootRo));
    let refused = !may_write();
    if refused {
        dump(KmsgDumpReason::Panic);
    }
    disk_policy::__set_policy_for_test(Some(DiskPolicy::All));
    let allowed = may_write();
    {
        let _other = BUFFER.lock();
        dump(KmsgDumpReason::Panic);
    }
    disk_policy::__set_policy_for_test(Some(policy));
    if !refused || !allowed {
        return TestResult::Fail("root-ro, and no other policy, keeps EFI variables as they are");
    }
    if DUMP_COUNT.load(Ordering::Relaxed) != dumps {
        return TestResult::Fail("a refused dump went on");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pstore", smoke_pstore_dump_refused);

/// The names of current and old kernels, and the ids they give.
fn smoke_pstore_variable_names() -> TestResult {
    let name = |kind, part, count, time, compressed| {
        Some(Name {
            kind,
            part,
            count,
            time,
            compressed,
        })
    };
    for (text, expected) in [
        (PART_2, name(0, 2, 3, 1_700_000_000, false)),
        ("dump-type0-10-1-5-C", name(0, 10, 1, 5, true)),
        ("dump-type2-1-4-5", name(2, 1, 4, 5, false)),
        (
            "dump-type0-1-1700000000",
            name(0, 1, 0, 1_700_000_000, false),
        ),
        ("dump-type0-1", None),
        ("dump-typex-1-1-1-D", None),
        ("BootOrder", None),
    ] {
        if Name::parse(text) != expected {
            return TestResult::Fail("a variable name was read differently from Linux");
        }
    }
    if Name::parse(PART_2).map(Name::id) != Some(170_000_000_002_003) {
        return TestResult::Fail("the id is ((time * 100) + part) * 1000 + count");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pstore", smoke_pstore_variable_names);

fn read(file: &TcbArc<dyn FileOps>) -> Vec<u8> {
    let mut data = vec![0u8; 8192];
    let len = match poll_once(file.read(0, &mut data)) {
        Some(Ok(len)) => len,
        _ => 0,
    };
    data.truncate(len);
    data
}

fn list(root: &TcbArc<dyn DirOps>, pos: u64, max: usize) -> Vec<(String, u64)> {
    match poll_once(root.readdir_async(pos, max)) {
        Some(Ok(entries)) => entries.into_iter().map(|e| (e.name, e.next)).collect(),
        _ => Vec::new(),
    }
}

/// What a dump saved comes back as files, and unlinking a file erases its
/// variable and nothing else.
fn smoke_pstore_round_trip() -> TestResult {
    let store = Fake::new(Ok(1 << 20));
    store.add(EFI_GLOBAL_VARIABLE, "BootOrder", &[1, 0]);
    // The right name under another vendor.
    store.add(EFI_GLOBAL_VARIABLE, "dump-type0-9-9-9-D", b"other");
    if save(&store, 2048, b"ba").is_err() {
        return TestResult::Fail("the dump failed");
    }
    let root = store.mount(false);
    const FILE_1: &str = "dmesg-efi_pstore-170000000001003";
    const FILE_2: &str = "dmesg-efi_pstore-170000000002003";
    let first = list(&root, 0, 1);
    let [(name, next)] = first.as_slice() else {
        return TestResult::Fail("no file for the first record");
    };
    let Some(file) = root.lookup(FILE_1) else {
        return TestResult::Fail("the first record has no file of Linux's name");
    };
    let (stat, attrs) = (file.stat(), file.inode_attrs());
    if name != FILE_1 || stat.size != 1024 || stat.mode.perms != 0o444 || root.dir_mode() != 0o750 {
        return TestResult::Fail("a file's name, size or mode differs from Linux");
    }
    if attrs.mtime_ns != 1_700_000_000_000_000_000 || attrs.ctime_ns != attrs.mtime_ns {
        return TestResult::Fail("a file is as old as its record");
    }
    let text = read(&file);
    if !text.starts_with(b"Panic#3 Part1\nb") || text.len() != 1024 {
        return TestResult::Fail("the file does not hold the record");
    }
    if poll_once(file.write(0, b"x")) != Some(Err(FsError::InvalidData))
        || !matches!(
            poll_once(root.create("new")),
            Some(Err(FsError::PermissionDenied))
        )
    {
        return TestResult::Fail("records cannot be written or created");
    }

    if poll_once(root.unlink(FILE_1)) != Some(Ok(())) {
        return TestResult::Fail("unlink failed");
    }
    if store.names() != ["BootOrder", "dump-type0-9-9-9-D", PART_2] {
        return TestResult::Fail("unlink erases exactly the record's variable");
    }
    if root.lookup(FILE_1).is_some()
        || poll_once(root.unlink(FILE_1)) != Some(Err(FsError::NotFound))
    {
        return TestResult::Fail("the file is still there");
    }
    if read(&file) != text || file.inode_attrs().nlink != 0 {
        return TestResult::Fail("an open file keeps its record");
    }
    let rest = list(&root, *next, 8);
    if rest.len() != 1 || rest[0].0 != FILE_2 {
        return TestResult::Fail("a listing lost its place when a file went");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pstore", smoke_pstore_round_trip);

/// `narf.disks=root-ro` shows the records and keeps them, and a mount without
/// a backend is empty.
fn smoke_pstore_read_only_and_empty() -> TestResult {
    let store = Fake::new(Ok(1 << 20));
    store.add(LINUX_EFI_CRASH_GUID, "dump-type0-1-1-5-D", b"text");
    let fs = PstoreFs::new(Some(Box::new(store.clone())), true);
    let root = fs.root();
    if !fs.always_read_only() || root.lookup("dmesg-efi_pstore-501001").is_none() {
        return TestResult::Fail("a read-only mount still shows the records");
    }
    if poll_once(root.unlink("dmesg-efi_pstore-501001")) != Some(Err(FsError::ReadOnly))
        || store.names().len() != 1
    {
        return TestResult::Fail("a read-only mount erased a record");
    }
    if !PstoreFs::new(None, false).root().enumerate(0, 8).is_empty() {
        return TestResult::Fail("a mount without a backend is empty");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pstore", smoke_pstore_read_only_and_empty);

/// Compressed records, as a Linux kernel leaves them: the text when it
/// inflates, else the bytes under `.enc.z`.
fn smoke_pstore_compressed_records() -> TestResult {
    // A raw deflate stream of one stored block.
    const HELLO: &[u8] = &[1, 5, 0, 0xfa, 0xff, b'h', b'e', b'l', b'l', b'o'];
    let store = Fake::new(Ok(1 << 20));
    for (name, data) in [
        ("dump-type0-1-1-5-C", HELLO),
        ("dump-type0-2-1-5-C", b"\xffbad"),
        // Only log records are compressed.
        ("dump-type2-3-1-5-C", HELLO),
        // The same type and id as the first.
        ("dump-type0-1-1-5-D", b"again"),
    ] {
        store.add(LINUX_EFI_CRASH_GUID, name, data);
    }
    let root = store.mount(false);
    if root.enumerate(0, 8).len() != 3 {
        return TestResult::Fail("two records with one type and id are one file");
    }
    for (name, data) in [
        ("dmesg-efi_pstore-501001", &b"hello"[..]),
        ("dmesg-efi_pstore-502001.enc.z", b"\xffbad"),
        ("console-efi_pstore-503001.enc.z", HELLO),
    ] {
        if root.lookup(name).is_none_or(|file| read(&file) != data) {
            return TestResult::Fail("a compressed record has the wrong name or contents");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pstore", smoke_pstore_compressed_records);

/// The boot parameters: the last good value counts, `-` is `_`, and a record
/// is never smaller than 1024 bytes.
fn smoke_pstore_parameters() -> TestResult {
    let params = |backend: Option<&str>, kmsg_bytes, record_size, disabled| Params {
        backend: backend.map(String::from),
        compress: None,
        kmsg_bytes,
        record_size,
        disabled,
    };
    for (cmdline, expected) in [
        ("quiet", params(None, 10240, 1024, false)),
        (
            "pstore.backend=erst pstore.kmsg_bytes=0x1000 efi_pstore.record_size=2048",
            params(Some("erst"), 4096, 2048, false),
        ),
        (
            "pstore.kmsg_bytes=5000 pstore.kmsg_bytes=x efi_pstore.record_size=16",
            params(None, 5000, 1024, false),
        ),
        ("efi-pstore.pstore-disable", params(None, 10240, 1024, true)),
        (
            "efi_pstore.pstore_disable=1 efi_pstore.pstore_disable=0",
            params(None, 10240, 1024, false),
        ),
    ] {
        if Params::parse(cmdline) != expected {
            return TestResult::Fail("a boot parameter was read wrongly");
        }
    }
    for (cmdline, compresses) in [
        ("", true),
        ("pstore.compress=deflate", true),
        ("pstore.compress=lz4", true),
        ("pstore.compress=none", false),
    ] {
        if Params::parse(cmdline).compresses() != compresses {
            return TestResult::Fail("only pstore.compress=none turns compression off");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pstore", smoke_pstore_parameters);

/// `kmsg_bytes=` at a mount or a remount. A bad value and unknown options are
/// passed over.
fn smoke_pstore_mount_options() -> TestResult {
    for (options, expected) in [
        ("", None),
        ("kmsg_bytes=4096", Some(4096)),
        ("mode=700,kmsg_bytes=1,kmsg_bytes=x", Some(1)),
        ("kmsg_bytes=-1", None),
    ] {
        if kmsg_bytes_option(options) != expected {
            return TestResult::Fail("a mount option was read wrongly");
        }
    }
    let before = KMSG_BYTES.load(Ordering::Relaxed);
    let fs = PstoreFs::new(None, false);
    let set = fs.reconfigure("kmsg_bytes=4096").is_ok() && fs.show_options() == ",kmsg_bytes=4096";
    let default = fs.reconfigure("kmsg_bytes=10240").is_ok() && fs.show_options().is_empty();
    KMSG_BYTES.store(before, Ordering::Relaxed);
    if !set || !default {
        return TestResult::Fail("a remount sets kmsg_bytes, shown when not the default");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pstore", smoke_pstore_mount_options);
