// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! JFFS2 tests: an image built by `testdata/gen_fixture.py` (written from
//! the on-flash format, independently of this crate), write and remount
//! round trips, garbage collection past the device's size, and power cuts
//! in the middle of a node.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_drivers_storage_mtd::{EccReport, MtdError, MtdGeometry, MtdInfo, MtdOps, MtdType};
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::compr::{self, ComprMode};
use crate::format::*;
use crate::fs::{Jffs2, Options};
use crate::write::{NewKind, SetAttr};

const FIXTURE: &[u8] = include_bytes!("../testdata/fixture.jffs2");
const SECTOR: u32 = 4096;

/// NOR flash in memory: programming only clears bits, erase sets a block
/// to 0xff. `budget` cuts the power after that many more bytes are
/// programmed: the write in flight stops part way and fails, as does
/// everything after it.
#[derive(Debug)]
struct Nor {
    mem: IrqSafeSpinLock<Vec<u8>>,
    budget: IrqSafeSpinLock<Option<usize>>,
}

impl Nor {
    fn new(image: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            mem: IrqSafeSpinLock::new(image),
            budget: IrqSafeSpinLock::new(None),
        })
    }

    fn cut_after(&self, bytes: Option<usize>) {
        *self.budget.lock() = bytes;
    }

    fn image(&self) -> Vec<u8> {
        self.mem.lock().clone()
    }
}

impl MtdOps for Nor {
    fn read(&self, from: u64, buf: &mut [u8]) -> Result<EccReport, MtdError> {
        let mem = self.mem.lock();
        let at = from as usize;
        buf.copy_from_slice(&mem[at..at + buf.len()]);
        Ok(EccReport::default())
    }

    fn write(&self, to: u64, buf: &[u8]) -> Result<(), MtdError> {
        let n = {
            let mut budget = self.budget.lock();
            match *budget {
                None => buf.len(),
                Some(left) => {
                    let n = left.min(buf.len());
                    *budget = Some(left - n);
                    n
                }
            }
        };
        let mut mem = self.mem.lock();
        let at = to as usize;
        for (dst, src) in mem[at..at + n].iter_mut().zip(buf) {
            *dst &= *src;
        }
        if n < buf.len() {
            Err(MtdError::Io)
        } else {
            Ok(())
        }
    }

    fn erase(&self, addr: u64, len: u64) -> Result<(), MtdError> {
        if *self.budget.lock() == Some(0) {
            return Err(MtdError::Io);
        }
        let mut mem = self.mem.lock();
        mem[addr as usize..(addr + len) as usize].fill(0xff);
        Ok(())
    }
}

fn nor_device(nor: &Arc<Nor>) -> Arc<MtdInfo> {
    let size = nor.mem.lock().len() as u64;
    MtdInfo::new_master("jffs2-test", MtdGeometry::nor(size, SECTOR), nor.clone())
        .expect("NOR test device")
}

fn mount_with(nor: &Arc<Nor>, read_only: bool, compr: ComprMode) -> Result<Jffs2, FsError> {
    crate::scan::mount(nor_device(nor), Options { read_only, compr })
}

fn mount(nor: &Arc<Nor>, read_only: bool) -> Result<Jffs2, FsError> {
    mount_with(nor, read_only, ComprMode::Priority)
}

fn blank(blocks: usize) -> Arc<Nor> {
    Nor::new(vec![0xff; blocks * SECTOR as usize])
}

fn walk(fs: &Jffs2, path: &str) -> Option<u32> {
    let mut ino = 1;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        ino = fs.lookup(ino, part.as_bytes())?.0;
    }
    Some(ino)
}

fn read_all(fs: &mut Jffs2, ino: u32) -> Option<Vec<u8>> {
    let size = fs.stat(ino)?.size as usize;
    let mut buf = vec![0u8; size + 16];
    let n = fs.read(ino, 0, &mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

fn read_path(fs: &mut Jffs2, path: &str) -> Option<Vec<u8>> {
    let ino = walk(fs, path)?;
    read_all(fs, ino)
}

/// The bytes `gen_fixture.py` stores in `big.bin`.
fn big_bin() -> Vec<u8> {
    (0..10000usize)
        .map(|i| ((i * 7 + i / 97) & 0xff) as u8)
        .collect()
}

/// Incompressible bytes, so a write is one uncompressed node.
fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

macro_rules! check {
    ($cond:expr, $msg:expr) => {
        if !$cond {
            return TestResult::Fail($msg);
        }
    };
}

macro_rules! ok {
    ($e:expr, $msg:expr) => {
        match $e {
            Ok(v) => v,
            Err(_) => return TestResult::Fail($msg),
        }
    };
}

fn poll_once<F: core::future::Future>(mut future: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn raw_waker() -> RawWaker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTABLE: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTABLE)
    }

    // SAFETY: the no-op vtable never dereferences the null data pointer.
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut context = Context::from_waker(&waker);
    // SAFETY: `future` remains at this stack location until it is dropped.
    let pinned = unsafe { Pin::new_unchecked(&mut future) };
    match pinned.poll(&mut context) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

// ── Format ─────────────────────────────────────────────────────────────

fn format_crc_and_nodes() -> TestResult {
    check!(
        crc32(0, b"123456789") == 0x2dfd_2d88,
        "crc32 is not Linux's unreflected-seed CRC-32"
    );
    let cm = cleanmarker();
    check!(
        cm[..8] == [0x85, 0x19, 0x03, 0x20, 0x0c, 0, 0, 0],
        "cleanmarker header bytes"
    );
    check!(NodeHeader::crc_ok(&cm), "cleanmarker header CRC");
    // An obsoleted node keeps a valid header (the CRC covers ACCURATE set).
    let mut obsolete = cm;
    obsolete[3] &= !0x20;
    check!(NodeHeader::crc_ok(&obsolete), "obsolete node header CRC");
    check!(
        decode_dev(&new_encode_dev(1, 3).to_le_bytes()) == (1, 3),
        "dev_t round trip"
    );
    check!(
        decode_dev(&new_encode_dev(259, 70000).to_le_bytes()) == (259, 70000),
        "large dev_t round trip"
    );
    check!(decode_dev(&[64, 4]) == (4, 64), "old 16-bit dev_t");
    TestResult::Pass
}

fn format_compressors_round_trip() -> TestResult {
    let text: Vec<u8> = b"jffs2 jffs2 jffs2 compressed node payload ".repeat(60);
    let (c, payload, used) = compr::compress(ComprMode::Priority, &text);
    check!(
        c == JFFS2_COMPR_ZLIB && used == text.len(),
        "zlib not chosen for text"
    );
    check!(payload.len() < text.len(), "zlib did not shrink");
    let mut out = vec![0u8; text.len()];
    ok!(
        compr::decompress(c, &payload, &mut out),
        "zlib decompress failed"
    );
    check!(out == text, "zlib round trip");

    let (c, payload, used) = compr::compress(ComprMode::None, &text);
    check!(
        c == JFFS2_COMPR_NONE && payload == text && used == text.len(),
        "compr=none"
    );

    let rand = noise(7, 3000);
    let (c, payload, _) = compr::compress(ComprMode::Priority, &rand);
    check!(
        c == JFFS2_COMPR_NONE && payload == rand,
        "noise stored uncompressed"
    );

    // rtime as `jffs2_rtime_compress` writes it: value then repeat count.
    let mut out = [0u8; 8];
    ok!(
        compr::decompress(JFFS2_COMPR_RTIME, &[b'a', 3, b'b', 0, b'a', 2], &mut out),
        "rtime decompress"
    );
    check!(&out == b"aaaabaaa", "rtime back-reference");
    let mut z = [1u8; 16];
    ok!(
        compr::decompress(JFFS2_COMPR_ZERO, &[], &mut z),
        "zero node"
    );
    check!(z == [0u8; 16], "zero node fills zeros");
    check!(
        compr::decompress(JFFS2_COMPR_LZO, &[0], &mut z).is_err(),
        "LZO is not supported"
    );
    TestResult::Pass
}

// ── The generated fixture ──────────────────────────────────────────────

fn fixture_read_only_contents() -> TestResult {
    let nor = Nor::new(FIXTURE.to_vec());
    let mut fs = ok!(mount(&nor, true), "fixture did not mount read-only");

    let hello = walk(&fs, "hello.txt");
    check!(
        hello == Some(2) && walk(&fs, "hardlink") == Some(2),
        "hard link ino"
    );
    check!(
        read_path(&mut fs, "hello.txt").as_deref() == Some(&b"Hello, JFFS2!\n"[..]),
        "hello.txt (obsolete node ignored)"
    );
    let st = fs.stat(2).unwrap_or_default();
    check!(
        st.nlink == 2 && st.uid == 1000 && st.gid == 1000,
        "hello.txt nlink/owner"
    );
    check!(
        st.mode == S_IFREG | 0o644 && st.mtime == 1_700_000_000,
        "hello.txt mode/mtime"
    );

    check!(
        read_path(&mut fs, "big.bin") == Some(big_bin()),
        "big.bin zlib pages"
    );
    check!(
        read_path(&mut fs, "dir/sub/file").as_deref() == Some(&b"nested\n"[..]),
        "nested file"
    );
    let sub = walk(&fs, "dir/sub").unwrap_or(0);
    check!(
        fs.stat(sub).map(|s| s.mode) == Some(S_IFDIR | 0o750),
        "dir mode"
    );
    check!(
        fs.parent(sub) == walk(&fs, "dir").unwrap_or(0),
        "parent of dir/sub"
    );
    check!(
        fs.stat(1).map(|s| s.nlink) == Some(4),
        "root nlink: 2 + one subdir + root extra"
    );

    let link = walk(&fs, "link").unwrap_or(0);
    check!(
        fs.stat(link).map(|s| s.mode & S_IFMT) == Some(S_IFLNK),
        "symlink mode"
    );
    check!(
        fs.inline_data(link).ok().as_deref() == Some(&b"hello.txt"[..]),
        "symlink target"
    );
    check!(
        fs.stat(walk(&fs, "null").unwrap_or(0)).map(|s| s.rdev) == Some((1, 3)),
        "new dev_t"
    );
    check!(
        fs.stat(walk(&fs, "oldchr").unwrap_or(0)).map(|s| s.rdev) == Some((4, 64)),
        "old dev_t"
    );

    let rtime = b"aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbabababababababab".repeat(8);
    check!(read_path(&mut fs, "rtime.txt") == Some(rtime), "rtime node");

    check!(
        walk(&fs, "deleted").is_none() && fs.stat(11).is_none(),
        "deletion dirent"
    );
    check!(
        read_path(&mut fs, "ver").as_deref() == Some(&b"new\n"[..]),
        "newest dirent wins"
    );
    check!(fs.stat(13).is_none(), "orphaned inode removed");

    let names: Vec<String> = fs
        .readdir(1)
        .unwrap_or_default()
        .into_iter()
        .map(|e| String::from_utf8_lossy(&e.0).into_owned())
        .collect();
    let want = [
        "hello.txt",
        "hardlink",
        "big.bin",
        "dir",
        "link",
        "null",
        "oldchr",
        "rtime.txt",
        "ver",
    ];
    check!(names == want, "root listing in dirent order");

    check!(
        fs.write(2, 0, b"x") == Err(FsError::ReadOnly),
        "read-only mount wrote"
    );
    check!(nor.image() == FIXTURE, "read-only mount changed flash");
    TestResult::Pass
}

fn fixture_read_write_round_trip() -> TestResult {
    let nor = Nor::new(FIXTURE.to_vec());
    {
        let mut fs = ok!(mount(&nor, false), "fixture did not mount read-write");
        check!(fs.write(2, 14, b"more\n") == Ok(5), "append to hello.txt");
        let n = ok!(fs.create(1, b"made", NewKind::File, 0o600, 5, 6), "create");
        check!(
            fs.write(n, 0, &noise(1, 9000)) == Ok(9000),
            "write 9000 bytes"
        );
        let d = ok!(fs.create(1, b"newdir", NewKind::Dir, 0o700, 0, 0), "mkdir");
        ok!(
            fs.rename(1, b"made", d, b"moved", false),
            "rename into newdir"
        );
        ok!(fs.unlink(1, b"hardlink", false), "unlink hardlink");
        ok!(
            fs.create(d, b"sl", NewKind::Symlink(b"../hello.txt"), 0o777, 0, 0),
            "symlink"
        );
        ok!(
            fs.create(d, b"blk", NewKind::Special(S_IFBLK, (8, 1)), 0o600, 0, 0),
            "mknod"
        );
    }
    let mut fs = ok!(mount(&nor, true), "remount");
    check!(
        read_path(&mut fs, "hello.txt").as_deref() == Some(&b"Hello, JFFS2!\nmore\n"[..]),
        "append survived"
    );
    check!(fs.stat(2).map(|s| s.nlink) == Some(1), "nlink after unlink");
    check!(
        walk(&fs, "hardlink").is_none() && walk(&fs, "made").is_none(),
        "old names gone"
    );
    check!(
        read_path(&mut fs, "newdir/moved") == Some(noise(1, 9000)),
        "moved file data"
    );
    let moved = walk(&fs, "newdir/moved").unwrap_or(0);
    let st = fs.stat(moved).unwrap_or_default();
    check!(
        st.mode == S_IFREG | 0o600 && st.uid == 5 && st.gid == 6 && st.nlink == 1,
        "moved file attrs"
    );
    let sl = walk(&fs, "newdir/sl").unwrap_or(0);
    check!(
        fs.inline_data(sl).ok().as_deref() == Some(&b"../hello.txt"[..]),
        "symlink survived"
    );
    check!(
        fs.stat(walk(&fs, "newdir/blk").unwrap_or(0))
            .map(|s| (s.mode & S_IFMT, s.rdev))
            == Some((S_IFBLK, (8, 1))),
        "block device survived"
    );
    check!(
        read_path(&mut fs, "big.bin") == Some(big_bin()),
        "untouched file intact"
    );
    TestResult::Pass
}

// ── Writes ─────────────────────────────────────────────────────────────

fn write_truncate_never_resurrects() -> TestResult {
    let nor = blank(16);
    let ino;
    {
        let mut fs = ok!(mount(&nor, false), "blank device did not mount");
        ino = ok!(fs.create(1, b"f", NewKind::File, 0o644, 0, 0), "create");
        check!(fs.write(ino, 0, &[b'A'; 3000]) == Ok(3000), "write");
        ok!(fs.truncate(ino, 10), "truncate");
        // Writing past EOF leaves a hole that must read as zeros, not as
        // the bytes the truncate cut.
        check!(fs.write(ino, 2000, b"BBBB") == Ok(4), "write past EOF");
        // Extending with setattr must read zeros too.
        ok!(fs.truncate(ino, 2500), "extend");
        let got = read_all(&mut fs, ino).unwrap_or_default();
        check!(got.len() == 2500, "size after extend");
        check!(
            got[..10] == [b'A'; 10] && got[10..2000].iter().all(|&b| b == 0),
            "hole before write"
        );
        check!(
            &got[2000..2004] == b"BBBB" && got[2004..].iter().all(|&b| b == 0),
            "hole after write"
        );
    }
    let mut fs = ok!(mount(&nor, false), "remount");
    let got = read_all(&mut fs, ino).unwrap_or_default();
    check!(got.len() == 2500, "size after remount");
    check!(
        got[..10] == [b'A'; 10] && got[10..2000].iter().all(|&b| b == 0),
        "truncated data came back"
    );
    check!(
        &got[2000..2004] == b"BBBB" && got[2004..].iter().all(|&b| b == 0),
        "tail after remount"
    );
    // Shrinking a file that spans pages and reading past the new end.
    check!(fs.write(ino, 0, &noise(3, 9000)) == Ok(9000), "rewrite");
    ok!(fs.truncate(ino, 4097), "shrink across a page");
    let got = read_all(&mut fs, ino).unwrap_or_default();
    check!(got == noise(3, 9000)[..4097], "shrunk contents");
    let mut tail = [0u8; 8];
    check!(fs.read(ino, 4097, &mut tail) == Ok(0), "read at EOF");
    TestResult::Pass
}

fn read_large_hole_and_oversized_node() -> TestResult {
    const HUGE: u32 = 1 << 30;
    let nor = blank(16);
    let ino;
    {
        let mut fs = ok!(mount(&nor, false), "blank device did not mount");
        ino = ok!(fs.create(1, b"f", NewKind::File, 0o644, 0, 0), "create");
        check!(fs.write(ino, 0, b"narf-hole") == Ok(9), "write");
    }
    let image = nor.image();

    // One hole node covers the rest of the file, however long that is.
    {
        let mut fs = ok!(mount(&nor, false), "remount");
        ok!(fs.truncate(ino, u64::from(HUGE)), "extend");
        let mut buf = [0xffu8; 32];
        check!(
            fs.read(ino, 0, &mut buf) == Ok(32),
            "read across the hole's start"
        );
        check!(
            buf[..9] == *b"narf-hole" && buf[9..] == [0u8; 23],
            "contents across the hole's start"
        );
        buf.fill(0xff);
        check!(
            fs.read(ino, u64::from(HUGE) - 16, &mut buf) == Ok(16),
            "read at the hole's end"
        );
        check!(buf[..16] == [0u8; 16], "contents at the hole's end");
    }

    // A data node that says it expands to more than Linux can read at once
    // is ENOMEM; a few bytes on flash never size an allocation like that.
    let data = image
        .windows(9)
        .position(|w| w == b"narf-hole")
        .unwrap_or(0);
    let at = (data + 9).next_multiple_of(4);
    let node = RawInode {
        ino,
        version: 100,
        mode: S_IFREG | 0o644,
        isize: HUGE,
        dsize: HUGE,
        compr: JFFS2_COMPR_ZLIB,
        ..RawInode::default()
    }
    .encode(b"not zlib");
    let mut damaged = image;
    damaged[at..at + node.len()].copy_from_slice(&node);
    let mut fs = ok!(
        mount(&Nor::new(damaged), true),
        "mount of the damaged image"
    );
    let mut buf = [0u8; 16];
    check!(
        fs.read(ino, 0, &mut buf) == Err(FsError::OutOfMemory),
        "a node of 1 GiB was expanded"
    );
    TestResult::Pass
}

fn write_setattr_and_namespace_rules() -> TestResult {
    let nor = blank(16);
    {
        let mut fs = ok!(mount(&nor, false), "blank mount");
        let d = ok!(fs.create(1, b"d", NewKind::Dir, 0o755, 0, 0), "mkdir");
        let f = ok!(fs.create(d, b"f", NewKind::File, 0o644, 0, 0), "create");
        let g = ok!(fs.create(1, b"g", NewKind::File, 0o644, 0, 0), "create g");
        check!(
            fs.create(1, b"g", NewKind::File, 0o644, 0, 0) == Err(FsError::AlreadyExists),
            "duplicate create"
        );
        check!(
            fs.create(1, b"a/b", NewKind::File, 0o644, 0, 0) == Err(FsError::InvalidPath),
            "slash in name"
        );
        check!(
            fs.unlink(1, b"d", true) == Err(FsError::Busy),
            "rmdir of a non-empty dir"
        );
        check!(
            fs.unlink(1, b"d", false) == Err(FsError::IsADirectory),
            "unlink of a dir"
        );
        check!(
            fs.link(1, b"d2", d) == Err(FsError::OperationNotPermitted),
            "hard link to a dir"
        );
        check!(
            fs.rename(1, b"d", d, b"inner", false) == Err(FsError::InvalidPath),
            "dir moved under itself"
        );
        check!(
            fs.rename(1, b"g", d, b"f", true) == Err(FsError::AlreadyExists),
            "RENAME_NOREPLACE"
        );
        ok!(fs.link(1, b"g2", g), "link");
        check!(fs.stat(g).map(|s| s.nlink) == Some(2), "nlink after link");
        // Renaming one link of a file onto another is a no-op.
        ok!(fs.rename(1, b"g", 1, b"g2", false), "rename onto own link");
        check!(walk(&fs, "g").is_some(), "no-op rename removed a name");
        // Replacing rename drops the victim.
        check!(fs.write(f, 0, b"victim") == Ok(6), "write victim");
        ok!(fs.rename(1, b"g2", d, b"f", false), "replacing rename");
        check!(fs.stat(f).is_none(), "replaced inode survived");
        ok!(
            fs.setattr(
                g,
                SetAttr {
                    perms: Some(0o4711),
                    uid: Some(42),
                    gid: Some(43),
                    mtime: Some(1234),
                    atime: Some(5678),
                    ..SetAttr::default()
                },
            ),
            "setattr"
        );
        let e = ok!(fs.create(1, b"e", NewKind::Dir, 0o755, 0, 0), "mkdir e");
        ok!(fs.unlink(1, b"e", true), "rmdir");
        check!(fs.stat(e).is_none(), "removed dir survived");
    }
    let mut fs = ok!(mount(&nor, true), "remount");
    let g = walk(&fs, "g").unwrap_or(0);
    check!(
        walk(&fs, "d/f") == Some(g) && walk(&fs, "g2").is_none(),
        "names after rename"
    );
    let st = fs.stat(g).unwrap_or_default();
    check!(
        st.nlink == 2 && st.uid == 42 && st.gid == 43,
        "links and owner after remount"
    );
    check!(
        st.mode == S_IFREG | 0o4711 && st.mtime == 1234 && st.atime == 5678,
        "mode and times after remount"
    );
    check!(walk(&fs, "e").is_none(), "rmdir after remount");
    check!(fs.stat(1).map(|s| s.nlink) == Some(4), "root nlink");
    TestResult::Pass
}

/// An owner is the one asked for or refused, before anything is written: the
/// nodes hold 16 bits of an id.
fn write_owner_ids_are_exact() -> TestResult {
    let nor = blank(16);
    {
        let mut fs = ok!(mount(&nor, false), "blank mount");
        for (uid, gid) in [(65536, 0), (0, 65536), (65536 + 42, 65536 + 43)] {
            for kind in [
                NewKind::File,
                NewKind::Dir,
                NewKind::Symlink(b"target"),
                NewKind::Special(S_IFIFO, (0, 0)),
            ] {
                check!(
                    fs.create(1, b"n", kind, 0o755, uid, gid) == Err(FsError::Overflow),
                    "an id of more than 16 bits was taken at creation"
                );
                check!(walk(&fs, "n").is_none(), "a refused inode has a name");
            }
        }
        let f = ok!(
            fs.create(1, b"f", NewKind::File, 0o644, 65535, 65534),
            "create with the highest ids"
        );
        for attr in [
            SetAttr {
                uid: Some(65536),
                ..SetAttr::default()
            },
            SetAttr {
                gid: Some(65536 + 7),
                perms: Some(0o600),
                ..SetAttr::default()
            },
        ] {
            check!(
                fs.setattr(f, attr) == Err(FsError::Overflow),
                "an id of more than 16 bits was taken by chown"
            );
        }
        check!(fs.write(f, 0, b"data") == Ok(4), "write");
        check!(fs.read(f, 1, &mut []) == Ok(0), "read of no bytes");
    }
    let mut fs = ok!(mount(&nor, true), "remount");
    let st = walk(&fs, "f").and_then(|f| fs.stat(f)).unwrap_or_default();
    check!(
        st.uid == 65535 && st.gid == 65534 && st.mode == S_IFREG | 0o644,
        "owner after remount"
    );
    TestResult::Pass
}

fn gc_churn_beyond_device_size() -> TestResult {
    let nor = blank(16);
    let mut fs = ok!(mount(&nor, false), "blank mount");
    let keep = ok!(
        fs.create(1, b"keep", NewKind::File, 0o644, 0, 0),
        "create keep"
    );
    check!(
        fs.write(keep, 0, &noise(99, 6000)) == Ok(6000),
        "write keep"
    );
    let hot = ok!(
        fs.create(1, b"hot", NewKind::File, 0o644, 0, 0),
        "create hot"
    );
    // Roughly ten times the device's size, so every block is collected
    // and erased several times.
    for round in 0..200u32 {
        let data = noise(round + 1, 3000);
        check!(fs.write(hot, 0, &data) == Ok(3000), "overwrite under GC");
        let name = alloc::format!("t{}", round % 7);
        if fs.lookup(1, name.as_bytes()).is_some() {
            ok!(fs.unlink(1, name.as_bytes(), false), "unlink temp");
        } else {
            let t = ok!(
                fs.create(1, name.as_bytes(), NewKind::File, 0o644, 0, 0),
                "create temp"
            );
            check!(fs.write(t, 0, &noise(round, 500)) == Ok(500), "write temp");
        }
    }
    check!(fs.gc_passes > 0, "garbage collection never ran");
    check!(
        read_all(&mut fs, hot) == Some(noise(200, 3000)),
        "hot file after churn"
    );
    check!(
        read_all(&mut fs, keep) == Some(noise(99, 6000)),
        "cold file moved by GC"
    );
    let live: Vec<_> = fs.readdir(1).unwrap_or_default();
    drop(fs);
    let mut fs = ok!(mount(&nor, false), "remount after churn");
    check!(
        fs.readdir(1).map(|l| l.len()) == Some(live.len()),
        "entries after remount"
    );
    check!(
        read_path(&mut fs, "hot") == Some(noise(200, 3000)),
        "hot file after remount"
    );
    check!(
        read_path(&mut fs, "keep") == Some(noise(99, 6000)),
        "cold file after remount"
    );
    // Filling the device ends in a short write or NoSpace, never in loss.
    let big = ok!(
        fs.create(1, b"fill", NewKind::File, 0o644, 0, 0),
        "create fill"
    );
    let mut at = 0u64;
    loop {
        match fs.write(big, at, &noise(at as u32 + 5, 4096)) {
            Ok(0) | Err(FsError::NoSpace) => break,
            Ok(n) => at += n as u64,
            Err(_) => return TestResult::Fail("fill failed with an error other than NoSpace"),
        }
        check!(at < 1 << 20, "device never filled");
    }
    check!(at > 16 * 1024, "device filled too early");
    check!(
        read_path(&mut fs, "keep") == Some(noise(99, 6000)),
        "cold file after filling"
    );
    ok!(
        fs.unlink(1, b"fill", false),
        "deletion uses the deletion reserve"
    );
    drop(fs);
    let mut fs = ok!(mount(&nor, false), "remount after fill");
    check!(walk(&fs, "fill").is_none(), "deleted fill file came back");
    check!(
        read_path(&mut fs, "hot") == Some(noise(200, 3000)),
        "hot file after fill"
    );
    TestResult::Pass
}

fn power_cut_leaves_old_or_new() -> TestResult {
    let nor = blank(16);
    let ino;
    {
        let mut fs = ok!(mount(&nor, false), "blank mount");
        ino = ok!(fs.create(1, b"f", NewKind::File, 0o644, 0, 0), "create");
        check!(
            fs.write(ino, 0, &noise(1000, 2000)) == Ok(2000),
            "first write"
        );
    }
    let mut current = noise(1000, 2000);
    let cuts = [
        0usize, 1, 4, 11, 12, 40, 60, 64, 67, 68, 69, 1000, 2067, 2068, 2069, 2070, 4200,
    ];
    for (i, &cut) in cuts.iter().enumerate() {
        let next = noise(2000 + i as u32, 2000);
        {
            let mut fs = ok!(mount(&nor, false), "mount before cut");
            nor.cut_after(Some(cut));
            let _ = fs.write(ino, 0, &next);
            nor.cut_after(None);
        }
        let mut fs = ok!(mount(&nor, false), "mount after power cut");
        let got = read_all(&mut fs, ino);
        check!(
            got.as_ref() == Some(&current) || got.as_ref() == Some(&next),
            "torn write visible after power cut"
        );
        current = got.unwrap_or_default();
        check!(
            read_path(&mut fs, "f") == Some(current.clone()),
            "name lost after power cut"
        );
    }
    // A cut inside a create leaves no half-made entry.
    for cut in [10usize, 70, 80, 100, 130] {
        {
            let mut fs = ok!(mount(&nor, false), "mount before create cut");
            nor.cut_after(Some(cut));
            let _ = fs.create(1, b"half", NewKind::File, 0o644, 0, 0);
            nor.cut_after(None);
        }
        let mut fs = ok!(mount(&nor, false), "mount after create cut");
        if let Some(h) = walk(&fs, "half") {
            check!(
                fs.stat(h).map(|s| s.mode) == Some(S_IFREG | 0o644),
                "half-made inode"
            );
            ok!(fs.unlink(1, b"half", false), "unlink half");
        }
        check!(
            read_all(&mut fs, ino) == Some(current.clone()),
            "other file changed by create cut"
        );
    }
    TestResult::Pass
}

// ── Mount rules ────────────────────────────────────────────────────────

fn with_node_at(image: &[u8], at: usize, nodetype: u16) -> Vec<u8> {
    let mut img = image.to_vec();
    let mut node = [0u8; 16];
    NodeHeader::encode(nodetype, 16, &mut node);
    img[at..at + 16].copy_from_slice(&node);
    img
}

fn mount_compat_feature_rules() -> TestResult {
    let at = SECTOR as usize + UNKNOWN_NODE_SIZE;
    // An unknown ROCOMPAT node: read-only only.
    let ro = Nor::new(with_node_at(
        FIXTURE,
        at,
        JFFS2_FEATURE_ROCOMPAT | JFFS2_NODE_ACCURATE | 0x55,
    ));
    check!(
        mount(&ro, false).err() == Some(FsError::ReadOnly),
        "ROCOMPAT node mounted read-write"
    );
    let mut fs = ok!(mount(&ro, true), "ROCOMPAT node refused read-only");
    check!(read_path(&mut fs, "hello.txt").is_some(), "ROCOMPAT read");
    // An unknown INCOMPAT node refuses the mount.
    let bad = Nor::new(with_node_at(
        FIXTURE,
        at,
        JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | 0x55,
    ));
    check!(
        mount(&bad, true).err() == Some(FsError::InvalidData),
        "INCOMPAT node mounted"
    );
    // RWCOMPAT_DELETE is dirt; RWCOMPAT_COPY is kept and moved by GC.
    let del = Nor::new(with_node_at(
        FIXTURE,
        at,
        JFFS2_FEATURE_RWCOMPAT_DELETE | JFFS2_NODE_ACCURATE | 0x55,
    ));
    check!(mount(&del, false).is_ok(), "RWCOMPAT_DELETE refused");
    let copy = Nor::new(with_node_at(
        FIXTURE,
        at,
        JFFS2_FEATURE_RWCOMPAT_COPY | JFFS2_NODE_ACCURATE | 0x55,
    ));
    check!(mount(&copy, false).is_ok(), "RWCOMPAT_COPY refused");
    // An unknown INCOMPAT node marked obsolete in place is skipped.
    let mut img = with_node_at(
        FIXTURE,
        at,
        JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | 0x55,
    );
    img[at + 3] &= !0x20;
    let gone = Nor::new(img);
    check!(
        mount(&gone, false).is_ok(),
        "obsolete INCOMPAT node refused"
    );
    // A corrupt header CRC is skipped word by word.
    let mut img = with_node_at(
        FIXTURE,
        at,
        JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | 0x55,
    );
    img[at + 8] ^= 1;
    check!(
        mount(&Nor::new(img), false).is_ok(),
        "bad header CRC refused"
    );
    // A corrupt data CRC drops that node only.
    let mut img = FIXTURE.to_vec();
    let hello = img
        .windows(14)
        .position(|w| w == b"Hello, JFFS2!\n")
        .unwrap_or(0);
    img[hello] ^= 0x20;
    let mut fs = ok!(
        mount(&Nor::new(img), true),
        "bad data CRC refused the mount"
    );
    check!(
        read_path(&mut fs, "big.bin") == Some(big_bin()),
        "other files after bad data CRC"
    );
    TestResult::Pass
}

fn mount_geometry_rules() -> TestResult {
    // Too few erase blocks.
    check!(
        mount(&blank(4), false).err() == Some(FsError::InvalidData),
        "4 blocks mounted"
    );
    // A device that is all data and no free space or cleanmarkers is not
    // JFFS2 ("Cowardly refusing to erase blocks on filesystem with no
    // valid JFFS2 nodes").
    let junk = Nor::new(vec![0x5a; 16 * SECTOR as usize]);
    check!(
        mount(&junk, false).err() == Some(FsError::InvalidData),
        "junk mounted"
    );
    check!(junk.image().iter().all(|&b| b == 0x5a), "junk erased");
    // NAND is read-only in this port.
    let mut geo = MtdGeometry::nor(FIXTURE.len() as u64, SECTOR);
    geo.mtd_type = MtdType::NandFlash;
    geo.writesize = 512;
    geo.oobsize = 16;
    let nand = Nor::new(FIXTURE.to_vec());
    let mtd = ok!(
        MtdInfo::new_master("jffs2-nand", geo, nand),
        "NAND test device"
    );
    check!(
        crate::scan::mount(
            mtd.clone(),
            Options {
                read_only: false,
                compr: ComprMode::Priority
            }
        )
        .err()
            == Some(FsError::ReadOnly),
        "NAND mounted read-write"
    );
    let mut fs = ok!(
        crate::scan::mount(
            mtd,
            Options {
                read_only: true,
                compr: ComprMode::Priority
            }
        ),
        "NAND read-only"
    );
    check!(read_path(&mut fs, "hello.txt").is_some(), "NAND read");
    TestResult::Pass
}

fn mount_compr_none_writes_raw() -> TestResult {
    let nor = blank(16);
    let mut fs = ok!(mount_with(&nor, false, ComprMode::None), "compr=none mount");
    let f = ok!(fs.create(1, b"z", NewKind::File, 0o644, 0, 0), "create");
    let text = b"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".repeat(64);
    check!(fs.write(f, 0, &text) == Ok(text.len()), "write");
    let img = nor.image();
    check!(
        img.windows(64).any(|w| w == &text[..64]),
        "compr=none compressed the data"
    );
    drop(fs);
    let nor2 = blank(16);
    let mut fs = ok!(mount(&nor2, false), "default mount");
    let f = ok!(fs.create(1, b"z", NewKind::File, 0o644, 0, 0), "create");
    check!(fs.write(f, 0, &text) == Ok(text.len()), "write");
    check!(
        !nor2.image().windows(64).any(|w| w == &text[..64]),
        "default mode stored text uncompressed"
    );
    check!(read_all(&mut fs, f) == Some(text), "compressed read back");
    TestResult::Pass
}

// ── Options, sources and the VFS layer ─────────────────────────────────

fn options_and_sources() -> TestResult {
    use crate::{parse_options, resolve_source, MountOpts};
    let size = 64 * 1024;
    check!(
        parse_options("", size) == Ok(MountOpts::default()),
        "empty options"
    );
    check!(
        parse_options("compr=none", size).map(|o| o.compr) == Ok(Some(ComprMode::None)),
        "compr=none"
    );
    check!(
        parse_options("ro,compr=zlib", size).map(|o| o.compr) == Ok(Some(ComprMode::ForceZlib)),
        "compr=zlib with a VFS option"
    );
    check!(
        parse_options("compr=lzo", size).is_err(),
        "compr=lzo accepted"
    );
    check!(
        parse_options("rp_size=8", size).map(|o| o.rp_size) == Ok(Some(8)),
        "rp_size"
    );
    check!(
        parse_options("rp_size=65", size).is_err(),
        "rp_size above the device size"
    );
    check!(parse_options("nonsense", size).is_err(), "unknown option");

    check!(
        resolve_source("sda1").err() == Some(FsError::InvalidData),
        "block device name"
    );
    check!(
        resolve_source("mtdx").err() == Some(FsError::InvalidData),
        "bad mtd index"
    );
    check!(
        resolve_source("mtd:jffs2-kt-none").err() == Some(FsError::NoDevice),
        "missing named device"
    );
    let nor = Nor::new(FIXTURE.to_vec());
    let mtd = ok!(
        MtdInfo::new_master(
            "jffs2-kt-src",
            MtdGeometry::nor(FIXTURE.len() as u64, SECTOR),
            nor
        ),
        "device"
    );
    let index = ok!(
        narf_drivers_storage_mtd::registry::add_device(&mtd),
        "register"
    );
    let by_name = resolve_source("mtd:jffs2-kt-src").map(|m| m.index());
    let by_num = resolve_source(&alloc::format!("/dev/mtdblock{index}")).map(|m| m.index());
    let by_mtd = resolve_source(&alloc::format!("mtd{index}")).map(|m| m.index());
    let _ = narf_drivers_storage_mtd::registry::del_device(&mtd);
    check!(
        by_name == Ok(index) && by_num == Ok(index) && by_mtd == Ok(index),
        "source names"
    );
    TestResult::Pass
}

fn vfs_layer() -> TestResult {
    use narf_filesystem::sb_flags::RDONLY;
    use narf_filesystem::{FileType, FsInstance, DIR_POS_FIRST};

    let nor = Nor::new(FIXTURE.to_vec());
    let vol = ok!(
        crate::Jffs2Volume::mount(nor_device(&nor), false, "compr=zlib"),
        "volume mount"
    );
    check!(
        vol.name() == "jffs2" && vol.magic() == 0x72b6,
        "name and magic"
    );
    check!(vol.show_options() == ",compr=zlib", "show_options");
    let st = ok!(
        poll_once(vol.statfs()).unwrap_or(Err(FsError::WouldBlock)),
        "statfs"
    );
    check!(
        st.blocks == 16 && st.block_size == 4096 && st.name_len == 254,
        "statfs geometry"
    );
    check!(
        st.blocks_available > 0 && st.blocks_available < 16,
        "statfs free space"
    );

    let root = vol.root();
    check!(root.dir_mode() == 0o755, "root mode");
    let hello = ok!(root.try_lookup("hello.txt"), "lookup");
    let mut buf = [0u8; 64];
    let n = ok!(
        poll_once(hello.read(0, &mut buf)).unwrap_or(Err(FsError::WouldBlock)),
        "read"
    );
    check!(&buf[..n] == b"Hello, JFFS2!\n", "read through the VFS");
    check!(
        hello.stat().size == 14 && hello.stat().mode.file_type == FileType::File,
        "file stat"
    );
    check!(
        root.try_lookup("missing").err() == Some(FsError::NotFound),
        "missing lookup"
    );
    let dev = ok!(root.try_lookup("null"), "device lookup");
    check!(dev.rdev() == (1 << 8 | 3), "device rdev");

    let entries = ok!(
        poll_once(root.readdir_async(DIR_POS_FIRST, 4)).unwrap_or(Err(FsError::WouldBlock)),
        "readdir"
    );
    check!(
        entries.len() == 4 && entries[0].name == "hello.txt" && entries[3].name == "dir",
        "first readdir page"
    );
    check!(entries[3].file_type == FileType::Dir, "dir entry type");
    let rest = ok!(
        poll_once(root.readdir_async(entries[3].next, 64)).unwrap_or(Err(FsError::WouldBlock)),
        "readdir continues"
    );
    check!(
        rest.len() == 5 && rest[0].name == "link",
        "second readdir page"
    );

    let f = ok!(
        poll_once(root.create("vfs.txt")).unwrap_or(Err(FsError::WouldBlock)),
        "create"
    );
    check!(poll_once(f.write(0, b"via vfs")) == Some(Ok(7)), "write");
    check!(f.stat().size == 7, "size after write");
    let d = ok!(
        poll_once(root.mkdir("vdir")).unwrap_or(Err(FsError::WouldBlock)),
        "mkdir"
    );
    let day = 86_400 * 1_000_000_000;
    check!(
        poll_once(d.set_dir_times_async(Some(-day), Some(day))) == Some(Ok(()))
            && (d.inode_attrs().atime_ns, d.dir_mtime_ns()) == (0, day),
        "directory times"
    );
    check!(
        poll_once(root.rename_to("vfs.txt", &*d, "moved", 0)) == Some(Ok(())),
        "rename_to"
    );
    check!(
        d.try_lookup("moved").is_ok() && root.try_lookup("vfs.txt").is_err(),
        "rename_to result"
    );
    check!(
        poll_once(root.rmdir("vdir")).map(|r| r.err()) == Some(Some(FsError::Busy)),
        "rmdir non-empty"
    );

    let other = ok!(
        crate::Jffs2Volume::mount(nor_device(&Nor::new(FIXTURE.to_vec())), true, ""),
        "second volume"
    );
    let other_root = other.root();
    check!(
        poll_once(root.rename_to("big.bin", &*other_root, "x", 0)).map(|r| r.err())
            == Some(Some(FsError::CrossDevice)),
        "rename across mounts"
    );

    check!(
        poll_once(vol.reconfigure_sb_async(RDONLY, RDONLY, "")) == Some(Ok(())),
        "remount read-only"
    );
    check!(
        poll_once(root.create("late")).map(|r| r.err()) == Some(Some(FsError::ReadOnly)),
        "create on a read-only remount"
    );
    check!(
        poll_once(vol.reconfigure_sb_async(0, RDONLY, "")) == Some(Ok(())),
        "remount read-write"
    );
    check!(
        poll_once(root.create("late")).map(|r| r.is_ok()) == Some(true),
        "create after read-write remount"
    );
    TestResult::Pass
}

/// An inode that lost its last link stays whole for those who have it open
/// (`jffs2_evict_inode`), garbage collection included. The last close deletes
/// it, and so does a mount after a power cut.
fn removed_open_inode_goes_at_the_last_close() -> TestResult {
    use narf_filesystem::sb_flags::RDONLY;
    use narf_filesystem::FsInstance;

    fn done<T>(result: Option<Result<T, FsError>>, want: Result<(), FsError>) -> bool {
        result.map(|result| result.map(drop)) == Some(want)
    }
    let gone = Err(FsError::NotFound);

    for replaced in [false, true] {
        let nor = blank(16);
        let vol = ok!(
            crate::Jffs2Volume::mount(nor_device(&nor), false, ""),
            "volume mount"
        );
        let root = vol.root();
        let inodes = || vol.fs.try_lock().map(|fs| fs.inodes.len());
        let used = || vol.fs.try_lock().map(|fs| fs.usage().used);
        if replaced {
            check!(done(poll_once(root.create("new")), Ok(())), "create new");
            check!(done(poll_once(root.mkdir("newdir")), Ok(())), "mkdir new");
        }
        let left = inodes();
        let Some(Ok(file)) = poll_once(root.create("file")) else {
            return TestResult::Fail("create");
        };
        let Some(Ok(dir)) = poll_once(root.mkdir("dir")) else {
            return TestResult::Fail("mkdir");
        };
        let data = noise(7, 6000);
        check!(poll_once(file.write(0, &data)) == Some(Ok(6000)), "write");
        let second = ok!(root.try_lookup("file"), "second open");
        if replaced {
            check!(
                done(poll_once(root.rename("new", "file")), Ok(()))
                    && done(poll_once(root.rename("newdir", "dir")), Ok(())),
                "rename over open ones"
            );
        } else {
            check!(
                done(poll_once(root.unlink("file")), Ok(()))
                    && done(poll_once(root.rmdir("dir")), Ok(())),
                "remove open ones"
            );
        }
        check!(
            file.inode_attrs().nlink == 0 && dir.inode_attrs().nlink == 0,
            "a removed inode has links"
        );
        let holds = |data: &[u8]| {
            let mut buf = vec![0u8; data.len() + 1];
            poll_once(second.read(0, &mut buf)) == Some(Ok(data.len()))
                && &buf[..data.len()] == data
        };
        check!(holds(&data), "a removed file lost its data");
        check!(
            done(poll_once(dir.create("x")), gone)
                && done(poll_once(dir.mkdir("x")), gone)
                && done(poll_once(dir.lookup_async("x")), gone)
                && done(poll_once(dir.readdir_async(0, 8)), gone)
                && done(poll_once(root.rename_to("file", &*dir, "x", 0)), gone),
            "a removed directory still has names"
        );
        // Every block is collected several times meanwhile.
        let Some(Ok(hot)) = poll_once(root.create("hot")) else {
            return TestResult::Fail("create hot");
        };
        for round in 0..100 {
            check!(
                poll_once(hot.write(0, &noise(round + 1, 3000))) == Some(Ok(3000)),
                "overwrite under GC"
            );
        }
        check!(
            vol.fs.try_lock().is_some_and(|fs| fs.gc_passes > 16),
            "garbage collection never ran"
        );
        check!(holds(&data), "garbage collection lost a removed file");
        let more = noise(8, 6000);
        check!(
            poll_once(file.write(0, &more)) == Some(Ok(6000)) && holds(&more),
            "write to a removed file"
        );
        check!(
            done(poll_once(file.truncate(100)), Ok(())) && holds(&more[..100]),
            "truncate of a removed file"
        );
        check!(
            done(
                poll_once(vol.reconfigure_sb_async(RDONLY, RDONLY, "")),
                Err(FsError::Busy)
            ),
            "remount read-only with a removed file open"
        );

        // The power goes now.
        let after = Nor::new(nor.image());
        let fs = ok!(mount(&after, false), "mount after a power cut");
        check!(
            Some(fs.inodes.len() - 1) == left,
            "a mount kept a removed inode"
        );
        check!(
            walk(&fs, "file").is_some() == replaced && walk(&fs, "dir").is_some() == replaced,
            "names after a power cut"
        );

        drop((file, dir));
        let with_file = used();
        check!(
            done(poll_once(vol.statfs()), Ok(())) && holds(&more[..100]),
            "a removed file went before its last close"
        );
        drop(second);
        check!(
            done(poll_once(vol.statfs()), Ok(())) && used() < with_file,
            "a removed file kept its nodes after the last close"
        );
        check!(
            inodes().map(|n| n - 1) == left,
            "a removed inode is still there after the last close"
        );
        check!(
            done(
                poll_once(vol.reconfigure_sb_async(RDONLY, RDONLY, "")),
                Ok(())
            ),
            "remount read-only after the last close"
        );
    }
    TestResult::Pass
}

/// A removed inode that is closed is deleted by the unmount if nothing else came
/// before it.
fn unmount_deletes_a_closed_inode() -> TestResult {
    use narf_filesystem::FsInstance;

    let nor = blank(16);
    let vol = ok!(
        crate::Jffs2Volume::mount(nor_device(&nor), false, ""),
        "volume mount"
    );
    let root = vol.root();
    let Some(Ok(file)) = poll_once(root.create("file")) else {
        return TestResult::Fail("create");
    };
    check!(poll_once(root.unlink("file")) == Some(Ok(())), "unlink");
    drop(file);
    let inodes = || vol.fs.try_lock().map(|fs| fs.inodes.len());
    check!(inodes() == Some(2), "the inode went with its last close");
    vol.kill_sb();
    check!(inodes() == Some(1), "the unmount left it");
    TestResult::Pass
}

kernel_test_in!("drivers/fs/jffs2", format_crc_and_nodes);
kernel_test_in!("drivers/fs/jffs2", format_compressors_round_trip);
kernel_test_in!("drivers/fs/jffs2", fixture_read_only_contents);
kernel_test_in!("drivers/fs/jffs2", fixture_read_write_round_trip);
kernel_test_in!("drivers/fs/jffs2", write_truncate_never_resurrects);
kernel_test_in!("drivers/fs/jffs2", read_large_hole_and_oversized_node);
kernel_test_in!("drivers/fs/jffs2", write_setattr_and_namespace_rules);
kernel_test_in!("drivers/fs/jffs2", write_owner_ids_are_exact);
kernel_test_in!("drivers/fs/jffs2", gc_churn_beyond_device_size);
kernel_test_in!("drivers/fs/jffs2", power_cut_leaves_old_or_new);
kernel_test_in!("drivers/fs/jffs2", mount_compat_feature_rules);
kernel_test_in!("drivers/fs/jffs2", mount_geometry_rules);
kernel_test_in!("drivers/fs/jffs2", mount_compr_none_writes_raw);
kernel_test_in!("drivers/fs/jffs2", options_and_sources);
kernel_test_in!("drivers/fs/jffs2", vfs_layer);
kernel_test_in!(
    "drivers/fs/jffs2",
    removed_open_inode_goes_at_the_last_close
);
kernel_test_in!("drivers/fs/jffs2", unmount_deletes_a_closed_inode);
