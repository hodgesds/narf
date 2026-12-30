// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UBIFS tests: an image built by `testdata/gen_fixture.py` (written from
//! the on-flash format, independently of this crate) on a UBI volume over
//! mtdram, its journal replayed at mount, and the recovery Linux does after
//! a power cut: torn journal and master writes, orphans and file sizes.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use narf_drivers_storage_mtd::ubi::{
    self, UbiDevice, UbiMkvolReq, VolumeMode, UBI_DEV_NUM_AUTO, UBI_DYNAMIC_VOLUME,
    UBI_VOL_NUM_AUTO,
};
use narf_filesystem::{FileType, FsError, FsInstance};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use crate::format::*;
use crate::fs::{Inode, S_IFCHR, S_IFIFO, S_IFLNK, S_IFMT};
use crate::{open_ubi, parse_options, AssertAction, MountOpts, UbifsVolume};
use narf_lib::tcb_arena::TcbArc;

mod crypt;

const FIXTURE: &[u8] = include_bytes!("../testdata/fixture.lebs");
const ERASE: u32 = 16 * 1024;
const LEB: usize = 16256;
const LEB_CNT: u32 = 24;
const BASE_BUD: u32 = 11;

type Lebs = BTreeMap<u32, Vec<u8>>;

/// The fixture's LEBs: number, length, bytes.
fn fixture() -> Lebs {
    let mut out = Lebs::new();
    let mut at = 0;
    while at < FIXTURE.len() {
        let lnum = le32(FIXTURE, at);
        let len = le32(FIXTURE, at + 4) as usize;
        out.insert(lnum, FIXTURE[at + 8..at + 8 + len].to_vec());
        at += 8 + len;
    }
    out
}

/// A UBI device on mtdram holding one dynamic volume, detached when
/// dropped.
struct Ubi {
    dev: Arc<UbiDevice>,
    vol: u32,
}

impl Drop for Ubi {
    fn drop(&mut self) {
        let _ = ubi::detach_mtd_dev(self.dev.num(), true);
    }
}

fn volume(lebs: &Lebs, vol_lebs: u32) -> Result<Ubi, &'static str> {
    aligned_volume(lebs, vol_lebs, 1, LEB)
}

/// [`volume`] with a LEB alignment, which leaves `leb` bytes of each LEB.
fn aligned_volume(
    lebs: &Lebs,
    vol_lebs: u32,
    alignment: i32,
    leb: usize,
) -> Result<Ubi, &'static str> {
    let ram =
        narf_drivers_storage_mtd::mtdram::new_device("ubifs-test", 40 * u64::from(ERASE), ERASE)
            .map_err(|_| "mtdram failed")?;
    let num = ubi::attach_mtd_dev(&ram, UBI_DEV_NUM_AUTO, 0, 0, 0).map_err(|_| "attach failed")?;
    let dev = ubi::get_device(num).ok_or("no UBI device")?;
    let mut u = Ubi { dev, vol: 0 };
    let bytes = i64::from(vol_lebs) * leb as i64;
    let mut req = UbiMkvolReq::new(UBI_VOL_NUM_AUTO, "rootfs", bytes, UBI_DYNAMIC_VOLUME);
    req.alignment = alignment;
    u.vol = u.dev.create_volume(&req).map_err(|_| "mkvol failed")?;
    let d = u
        .dev
        .open_volume(u.vol, VolumeMode::ReadWrite)
        .map_err(|_| "open failed")?;
    for (&lnum, data) in lebs {
        if !data.is_empty() {
            d.write(lnum as i32, 0, data)
                .map_err(|_| "LEB write failed")?;
        }
    }
    Ok(u)
}

fn mount_opts(u: &Ubi, opts: &str) -> Result<TcbArc<UbifsVolume>, FsError> {
    let d = u
        .dev
        .open_volume(u.vol, VolumeMode::ReadOnly)
        .map_err(|_| FsError::NoDevice)?;
    UbifsVolume::mount(d, opts)
}

fn mount(u: &Ubi) -> Result<TcbArc<UbifsVolume>, FsError> {
    mount_opts(u, "")
}

/// Mount `lebs` on a volume of `LEB_CNT` LEBs.
fn mount_lebs(lebs: &Lebs) -> Result<(Ubi, Result<TcbArc<UbifsVolume>, FsError>), &'static str> {
    let u = volume(lebs, LEB_CNT)?;
    let m = mount(&u);
    Ok((u, m))
}

/// Run a future that never waits.
fn now<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("UBIFS future waited"),
    }
}

/// Every node in a LEB: offset, length and type.
fn nodes(leb: &[u8]) -> Vec<(usize, usize, u8)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + UBIFS_CH_SZ <= leb.len() && le32(leb, at) == UBIFS_NODE_MAGIC {
        let len = le32(leb, at + 16) as usize;
        out.push((at, len, leb[at + 20]));
        at += (len + 7) & !7;
    }
    out
}

/// Recompute the CRC of the node at `at`.
fn recrc(leb: &mut [u8], at: usize) {
    let len = le32(leb, at + 16) as usize;
    let crc = node_crc(&leb[at..at + len]);
    leb[at + 4..at + 8].copy_from_slice(&crc.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Change a field of both master nodes.
fn patch_masters(lebs: &mut Lebs, at: usize, v: u32) {
    for lnum in [UBIFS_MST_LNUM, UBIFS_MST_LNUM + 1] {
        let m = lebs.get_mut(&lnum).expect("master LEB");
        put32(m, at, v);
        recrc(m, 0);
    }
}

/// Change a field of the superblock.
fn patch_sb(lebs: &mut Lebs, at: usize, v: u32) {
    let sb = lebs.get_mut(&UBIFS_SB_LNUM).expect("superblock");
    put32(sb, at, v);
    recrc(sb, 0);
}

fn dirty(lebs: &mut Lebs) {
    patch_masters(lebs, mst::FLAGS, UBIFS_MST_DIRTY);
}

fn file(v: &UbifsVolume, path: &[&str]) -> Result<Inode, FsError> {
    let fs = v.ubifs();
    let mut inum = UBIFS_ROOT_INO;
    for name in path {
        inum = fs.lookup(inum, name.as_bytes())?.0;
    }
    fs.iget(inum)
}

fn contents(v: &UbifsVolume, path: &[&str]) -> Result<Vec<u8>, FsError> {
    let i = file(v, path)?;
    let mut buf = vec![0u8; i.size as usize + 10];
    let n = v.ubifs().read(&i, 0, &mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

fn lzo_text() -> Vec<u8> {
    let line = b"UBIFS stores this file as LZO-compressed 4 KiB blocks.\n";
    let mut v: Vec<u8> = line.iter().copied().cycle().take(line.len() * 90).collect();
    v.truncate(4596);
    v
}

fn zlib_text() -> Vec<u8> {
    let mut v = Vec::new();
    for i in 0..250 {
        v.extend_from_slice(
            alloc::format!("zlib line {i:05} of the deflate test file\n").as_bytes(),
        );
    }
    v.truncate(10000);
    v
}

fn zstd_text() -> Vec<u8> {
    let mut v: Vec<u8> = b"zstd raw block. "
        .iter()
        .copied()
        .cycle()
        .take(1000)
        .collect();
    v.resize(4096, b'Z');
    v
}

fn names(v: &UbifsVolume, dir: u32) -> Result<Vec<String>, FsError> {
    Ok(v.ubifs()
        .entries(dir, false)?
        .into_iter()
        .map(|e| String::from_utf8_lossy(&e.name).into_owned())
        .collect())
}

fn smoke_ubifs_fixture_files() -> TestResult {
    let lebs = fixture();
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = m else {
        return TestResult::Fail("mount failed");
    };
    let hello = file(&v, &["hello.txt"]);
    kt_assert!(hello.is_ok());
    let hello = hello.unwrap_or_default();
    kt_assert_eq!(
        (hello.uid, hello.gid, hello.mode & 0o777),
        (1000, 100, 0o644)
    );
    kt_assert_eq!(hello.mtime, (1_700_000_000, 123_456_789));
    kt_assert_eq!(
        contents(&v, &["hello.txt"]),
        Ok(b"Hello, UBIFS!\n".to_vec())
    );
    kt_assert_eq!(contents(&v, &["lzo.txt"]), Ok(lzo_text()));
    kt_assert_eq!(contents(&v, &["zlib.bin"]), Ok(zlib_text()));
    kt_assert_eq!(contents(&v, &["zstd.bin"]), Ok(zstd_text()));
    let mut sparse = vec![0u8; 8192];
    sparse.extend_from_slice(b"tail!");
    kt_assert_eq!(contents(&v, &["sparse.bin"]), Ok(sparse));
    kt_assert_eq!(contents(&v, &["sub", "inner.txt"]), Ok(b"inner\n".to_vec()));
    kt_assert_eq!(contents(&v, &["cal"]), Ok(b"A\n".to_vec()));
    kt_assert_eq!(contents(&v, &["cba"]), Ok(b"B\n".to_vec()));
    // A read in the middle, across a block boundary.
    let lzo = file(&v, &["lzo.txt"]).unwrap_or_default();
    let mut mid = [0u8; 100];
    kt_assert_eq!(v.ubifs().read(&lzo, 4050, &mut mid), Ok(100));
    kt_assert_eq!(&mid[..], &lzo_text()[4050..4150]);
    kt_assert_eq!(v.ubifs().read(&lzo, 4596, &mut mid), Ok(0));
    // A name that is not there, and one too long to be.
    kt_assert_eq!(file(&v, &["nope"]).err(), Some(FsError::NotFound));
    let long = "x".repeat(300);
    kt_assert_eq!(file(&v, &[long.as_str()]).err(), Some(FsError::NameTooLong));
    // Read-only throughout.
    kt_assert!(v.always_read_only());
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_fixture_files);

/// A zstd block decodes to no more than its frame's window (RFC 8878
/// `Block_Maximum_Size`); a frame with a larger one is refused.
fn smoke_ubifs_zstd_block_is_limited() -> TestResult {
    // One last RLE block of 2000 bytes.
    let decode = |window: u8| {
        let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0, window];
        frame.extend_from_slice(&((2000u32 << 3) | 3).to_le_bytes()[..3]);
        frame.push(b'n');
        crate::compr::decompress(UBIFS_COMPR_ZSTD, &frame, 4096)
    };
    // In a window of 2 KiB, and in one of 1 KiB.
    kt_assert_eq!(decode(1 << 3), Ok(vec![b'n'; 2000]));
    kt_assert_eq!(decode(0), Err(FsError::InvalidData));
    // One last compressed block in a window of 1 KiB: literals that are one
    // byte repeated, and no sequences.
    let literals = |size: u32| {
        let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0, 0];
        frame.extend_from_slice(&[(5 << 3) | 5, 0, 0]);
        frame.extend_from_slice(&((size << 4) | 0b1101).to_le_bytes()[..3]);
        frame.extend_from_slice(b"n\0");
        crate::compr::decompress(UBIFS_COMPR_ZSTD, &frame, 4096)
    };
    kt_assert_eq!(literals(1000), Ok(vec![b'n'; 1000]));
    kt_assert_eq!(literals(2000), Err(FsError::InvalidData));
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_zstd_block_is_limited);

fn smoke_ubifs_journal_replay() -> TestResult {
    let lebs = fixture();
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = m else {
        return TestResult::Fail("mount failed");
    };
    // Created in the journal, its data in the other head's bud.
    kt_assert_eq!(contents(&v, &["new.txt"]), Ok(b"fresh\n".to_vec()));
    kt_assert_eq!(file(&v, &["late.txt"]).map(|i| i.size), Ok(0));
    // Unlinked: the entry and the inode are both gone.
    kt_assert_eq!(file(&v, &["old.txt"]).err(), Some(FsError::NotFound));
    kt_assert_eq!(v.ubifs().iget(82).err(), Some(FsError::NotFound));
    // Truncated from 10000 to 5000 bytes: block 2 is gone, block 1
    // rewritten.
    kt_assert_eq!(contents(&v, &["trunc.bin"]), Ok(vec![b't'; 5000]));
    kt_assert!(v.ubifs().tnc.lookup(&Key::data(83, 2)).is_none());
    // A data node past the inode's size, with no inode written after it:
    // a clean mount keeps the size the inode has.
    kt_assert_eq!(contents(&v, &["grow.bin"]), Ok(b"0123456789".to_vec()));
    // The orphan is only removed after an unclean unmount.
    kt_assert_eq!(v.ubifs().iget(80).map(|i| i.nlink), Ok(0));
    kt_assert_eq!(v.ubifs().highest_inum, 85);
    kt_assert!(!v.ubifs().need_recovery);
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_journal_replay);

fn smoke_ubifs_readdir_and_collisions() -> TestResult {
    let lebs = fixture();
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = m else {
        return TestResult::Fail("mount failed");
    };
    let Ok(mut got) = names(&v, UBIFS_ROOT_INO) else {
        return TestResult::Fail("readdir failed");
    };
    got.sort();
    let mut want: Vec<String> = [
        "cal",
        "cba",
        "fifo",
        "grow.bin",
        "hello.txt",
        "late.txt",
        "link",
        "lzo.txt",
        "new.txt",
        "null",
        "sda1",
        "sparse.bin",
        "sub",
        "trunc.bin",
        "zlib.bin",
        "zstd.bin",
    ]
    .iter()
    .map(|s| String::from(*s))
    .collect();
    want.sort();
    kt_assert_eq!(got, want);
    let Ok(ents) = v.ubifs().entries(UBIFS_ROOT_INO, false) else {
        return TestResult::Fail("readdir failed");
    };
    // In hash order, each position past the one before.
    kt_assert!(ents.windows(2).all(|w| w[0].pos < w[1].pos));
    // "cal" and "cba" share a hash and get two positions.
    let hash = |n: &[u8]| ents.iter().find(|e| e.name == n).map(|e| e.pos >> 8);
    kt_assert!(hash(b"cal").is_some());
    kt_assert_eq!(hash(b"cal"), hash(b"cba"));
    let sub = ents.iter().find(|e| e.name == b"sub");
    kt_assert_eq!(sub.map(|e| (e.inum, e.itype)), Some((73, UBIFS_ITYPE_DIR)));
    kt_assert_eq!(names(&v, 73), Ok(vec![String::from("inner.txt")]));
    // Through the VFS: a lookup and a read of the root's child.
    let root = v.root();
    let Ok(f) = root.try_lookup("hello.txt") else {
        return TestResult::Fail("VFS lookup failed");
    };
    let mut buf = [0u8; 64];
    kt_assert_eq!(now(f.read(7, &mut buf)), Ok(7));
    kt_assert_eq!(&buf[..7], b"UBIFS!\n");
    kt_assert_eq!(now(f.write(0, b"x")), Err(FsError::ReadOnly));
    kt_assert_eq!(f.stat().size, 14);
    kt_assert!(root.try_lookup("old.txt").is_err());
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_readdir_and_collisions);

fn smoke_ubifs_special_files_and_xattrs() -> TestResult {
    let lebs = fixture();
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = m else {
        return TestResult::Fail("mount failed");
    };
    let link = file(&v, &["link"]).unwrap_or_default();
    kt_assert_eq!(link.mode & S_IFMT, S_IFLNK);
    kt_assert_eq!(contents(&v, &["link"]), Ok(b"hello.txt".to_vec()));
    let null = file(&v, &["null"]).unwrap_or_default();
    kt_assert_eq!(null.mode & S_IFMT, S_IFCHR);
    kt_assert_eq!(null.rdev(), (1, 3));
    kt_assert_eq!(file(&v, &["sda1"]).map(|i| i.rdev()), Ok((8, 1)));
    kt_assert_eq!(file(&v, &["fifo"]).map(|i| i.mode & S_IFMT), Ok(S_IFIFO));
    let root = v.root();
    let Ok(n) = root.try_lookup("null") else {
        return TestResult::Fail("VFS lookup failed");
    };
    kt_assert_eq!(n.stat().mode.file_type, FileType::Special);
    // Extended attributes.
    let fs = v.ubifs();
    kt_assert_eq!(fs.xattr_get(64, b"user.color"), Ok(b"blue".to_vec()));
    kt_assert_eq!(fs.xattr_get(64, b"user.empty"), Ok(Vec::new()));
    kt_assert_eq!(fs.xattr_get(64, b"user.none"), Err(FsError::NoData));
    kt_assert_eq!(fs.xattr_get(65, b"user.color"), Err(FsError::NoData));
    let Ok(mut list) = fs.xattr_list(64) else {
        return TestResult::Fail("listxattr failed");
    };
    let mut parts: Vec<&[u8]> = list.split(|&b| b == 0).filter(|p| !p.is_empty()).collect();
    parts.sort();
    kt_assert_eq!(parts, vec![&b"user.color"[..], &b"user.empty"[..]]);
    list.clear();
    kt_assert_eq!(fs.xattr_list(65), Ok(list));
    let Ok(h) = root.try_lookup("hello.txt") else {
        return TestResult::Fail("VFS lookup failed");
    };
    kt_assert_eq!(now(h.get_xattr("user.color")), Ok(b"blue".to_vec()));
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_special_files_and_xattrs);

fn smoke_ubifs_statfs_and_options() -> TestResult {
    let lebs = fixture();
    let Ok(u) = volume(&lebs, LEB_CNT) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = mount(&u) else {
        return TestResult::Fail("mount failed");
    };
    let Ok(st) = now(v.statfs()) else {
        return TestResult::Fail("statfs failed");
    };
    // `gen_fixture.py` prints these from the master node's totals.
    kt_assert_eq!(
        (st.blocks, st.blocks_free, st.blocks_available),
        (25, 17, 17)
    );
    kt_assert_eq!((st.block_size, st.name_len), (4096, 255));
    kt_assert_eq!(v.magic(), 0x2405_1905);
    // The UUID 10 11 .. 1f, folded as `ubifs_statfs` does.
    let w = |i: u32| {
        u32::from_le_bytes([
            0x10 + 4 * i as u8,
            0x11 + 4 * i as u8,
            0x12 + 4 * i as u8,
            0x13 + 4 * i as u8,
        ])
    };
    let fsid = u64::from(w(0) ^ w(2)) | (u64::from(w(1) ^ w(3)) << 32);
    kt_assert_eq!(v.statfs_fsid(), Some(fsid));
    let tail = alloc::format!(",ubi={},vol={}", u.dev.num(), u.vol);
    kt_assert_eq!(v.show_options(), alloc::format!(",assert=read-only{tail}"));
    kt_assert_eq!(
        now(v.reconfigure_sb_async(0, narf_filesystem::sb_flags::RDONLY, "")),
        Err(FsError::ReadOnly)
    );
    drop(v);
    let Ok(v) = mount_opts(&u, "no_bulk_read,chk_data_crc,compr=zstd,assert=report") else {
        return TestResult::Fail("mount with options failed");
    };
    kt_assert_eq!(
        v.show_options(),
        alloc::format!(",no_bulk_read,chk_data_crc,compr=zstd,assert=report{tail}")
    );
    drop(v);
    // Option parsing on its own.
    let p = parse_options("fast_unmount,ro,compr=lzo", MountOpts::default());
    kt_assert_eq!(
        p,
        Ok(MountOpts {
            unmount_mode: 2,
            compr: Some(UBIFS_COMPR_LZO),
            ..MountOpts::default()
        })
    );
    kt_assert_eq!(
        parse_options("assert=panic", MountOpts::default()).map(|o| o.assert),
        Ok(AssertAction::Panic)
    );
    for bad in [
        "compr=lz4",
        "assert=no",
        "auth_key=k",
        "bogus",
        "bulk_read=1",
    ] {
        kt_assert_eq!(
            parse_options(bad, MountOpts::default()),
            Err(FsError::InvalidData)
        );
        kt_assert!(mount_opts(&u, bad).is_err());
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_statfs_and_options);

fn smoke_ubifs_unclean_mount_recovery() -> TestResult {
    let mut lebs = fixture();
    dirty(&mut lebs);
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = m else {
        return TestResult::Fail("unclean mount failed");
    };
    kt_assert!(v.ubifs().need_recovery);
    // The size covers the data written past it before the power cut.
    let mut want = b"0123456789".to_vec();
    want.resize(4096, 0);
    want.extend_from_slice(&[b'g'; 100]);
    kt_assert_eq!(contents(&v, &["grow.bin"]), Ok(want));
    // The orphan with no links left is deleted.
    kt_assert_eq!(v.ubifs().iget(80).err(), Some(FsError::NotFound));
    // Everything else replays as on a clean mount.
    kt_assert_eq!(contents(&v, &["new.txt"]), Ok(b"fresh\n".to_vec()));
    kt_assert!(file(&v, &["late.txt"]).is_ok());
    kt_assert_eq!(contents(&v, &["trunc.bin"]), Ok(vec![b't'; 5000]));
    // `ubifs_statfs` counts the GC LEB as free when recovery is pending.
    let Ok(st) = now(v.statfs()) else {
        return TestResult::Fail("statfs failed");
    };
    kt_assert!(st.blocks_free >= 17);
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_unclean_mount_recovery);

fn smoke_ubifs_torn_journal() -> TestResult {
    let base = fixture();
    let bud = base.get(&BASE_BUD).cloned().unwrap_or_default();
    let ns = nodes(&bud);
    // The last group creates late.txt: its entry, its inode, then the
    // root inode that ends the group.
    kt_assert!(ns.len() >= 3);
    let (last, last_len, last_type) = ns[ns.len() - 1];
    kt_assert_eq!(last_type, UBIFS_INO_NODE);
    kt_assert_eq!(bud[last + 21], UBIFS_LAST_OF_NODE_GROUP);
    kt_assert_eq!(bud[ns[ns.len() - 3].0 + 21], UBIFS_IN_NODE_GROUP);

    // The power went before the group's last node: recovery drops the
    // whole group.
    let mut lebs = base.clone();
    lebs.insert(BASE_BUD, bud[..last].to_vec());
    dirty(&mut lebs);
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = m else {
        return TestResult::Fail("mount with an incomplete group failed");
    };
    kt_assert_eq!(file(&v, &["late.txt"]).err(), Some(FsError::NotFound));
    kt_assert_eq!(v.ubifs().iget(85).err(), Some(FsError::NotFound));
    kt_assert_eq!(contents(&v, &["new.txt"]), Ok(b"fresh\n".to_vec()));
    drop(v);
    drop(_u);

    // The last node itself is torn: the bytes after it are empty, so it
    // was the last write, and recovery drops it and its group.
    let mut lebs = base.clone();
    let mut torn = bud[..last + last_len / 2].to_vec();
    torn[last + 30] ^= 0xFF;
    lebs.insert(BASE_BUD, torn.clone());
    dirty(&mut lebs);
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = m else {
        return TestResult::Fail("mount with a torn node failed");
    };
    kt_assert_eq!(file(&v, &["late.txt"]).err(), Some(FsError::NotFound));
    kt_assert!(file(&v, &["new.txt"]).is_ok());
    drop(v);
    drop(_u);

    // Without the master's dirty flag nothing is recovered, and the
    // corrupt journal fails the mount.
    let mut lebs = base.clone();
    lebs.insert(BASE_BUD, torn.clone());
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    kt_assert!(m.is_err());
    drop(_u);

    // Garbage after the torn node is corruption, not a torn write.
    let mut lebs = base;
    let mut bad = torn;
    bad.resize(last + 2048, 0xFF);
    bad[last + 1024] = 0;
    lebs.insert(BASE_BUD, bad);
    dirty(&mut lebs);
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    kt_assert!(m.is_err());
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_torn_journal);

fn smoke_ubifs_master_recovery() -> TestResult {
    let base = fixture();
    let master = base.get(&UBIFS_MST_LNUM).cloned().unwrap_or_default();

    // The second copy is corrupt: the first one is used, and the
    // filesystem is treated as needing recovery.
    let mut lebs = base.clone();
    if let Some(m) = lebs.get_mut(&(UBIFS_MST_LNUM + 1)) {
        m[100] ^= 0x01;
    }
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = m else {
        return TestResult::Fail("mount with a bad second master failed");
    };
    kt_assert!(v.ubifs().need_recovery);
    kt_assert!(file(&v, &["new.txt"]).is_ok());
    drop(v);
    drop(_u);

    // The first LEB got a newer master, the second did not: the newer one
    // wins.
    let mut newer = master[..UBIFS_MST_NODE_SZ].to_vec();
    newer[8..16].copy_from_slice(&1101u64.to_le_bytes());
    put32(&mut newer, mst::HIGHEST_INUM, 200);
    recrc(&mut newer, 0);
    let mut lebs = base.clone();
    let mut l1 = master.clone();
    l1.extend_from_slice(&newer);
    lebs.insert(UBIFS_MST_LNUM, l1);
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = m else {
        return TestResult::Fail("mount with a newer first master failed");
    };
    kt_assert_eq!(v.ubifs().highest_inum, 200);
    kt_assert!(v.ubifs().need_recovery);
    drop(v);
    drop(_u);

    // The newer master in the first LEB is torn: the older pair is used.
    let mut lebs = base.clone();
    let mut l1 = master.clone();
    l1.extend_from_slice(&newer[..300]);
    l1[UBIFS_MST_NODE_SZ + 200] ^= 0xFF;
    lebs.insert(UBIFS_MST_LNUM, l1);
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = m else {
        return TestResult::Fail("mount with a torn first master failed");
    };
    kt_assert_eq!(v.ubifs().highest_inum, 85);
    drop(v);
    drop(_u);

    // Both copies corrupt: no mount.
    let mut lebs = base;
    for l in [UBIFS_MST_LNUM, UBIFS_MST_LNUM + 1] {
        if let Some(m) = lebs.get_mut(&l) {
            m[100] ^= 0x01;
        }
    }
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    kt_assert!(m.is_err());
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_master_recovery);

fn smoke_ubifs_bad_images() -> TestResult {
    let base = fixture();
    let fails = |lebs: &Lebs| -> Option<FsError> {
        let (_u, m) = mount_lebs(lebs).ok()?;
        m.err()
    };
    // A superblock with a bad CRC.
    let mut lebs = base.clone();
    if let Some(sb) = lebs.get_mut(&UBIFS_SB_LNUM) {
        sb[200] ^= 1;
    }
    kt_assert!(fails(&lebs).is_some());
    // A minimal I/O unit UBI does not have.
    let mut lebs = base.clone();
    patch_sb(&mut lebs, sb::MIN_IO_SIZE, 16);
    kt_assert!(fails(&lebs).is_some());
    // A newer format that is compatible for reading mounts; one that is
    // not does not.
    let mut lebs = base.clone();
    patch_sb(&mut lebs, sb::FMT_VERSION, 6);
    kt_assert_eq!(fails(&lebs), None);
    patch_sb(&mut lebs, sb::RO_COMPAT_VERSION, 1);
    kt_assert!(fails(&lebs).is_some());
    // Authentication is not supported, nor flags that are not known.
    for flag in [UBIFS_FLG_AUTHENTICATION, 0x100] {
        let mut lebs = base.clone();
        patch_sb(&mut lebs, sb::FLAGS, UBIFS_FLG_DOUBLE_HASH | flag);
        kt_assert_eq!(fails(&lebs), Some(FsError::InvalidData));
    }
    // Encryption is (read-only), from format 5 on.
    let mut lebs = base.clone();
    patch_sb(
        &mut lebs,
        sb::FLAGS,
        UBIFS_FLG_DOUBLE_HASH | UBIFS_FLG_ENCRYPTION,
    );
    kt_assert_eq!(fails(&lebs), None);
    patch_sb(&mut lebs, sb::FMT_VERSION, 4);
    kt_assert_eq!(fails(&lebs), Some(FsError::InvalidData));
    // Format 5 needs the double hash.
    let mut lebs = base.clone();
    patch_sb(&mut lebs, sb::FLAGS, 0);
    kt_assert!(fails(&lebs).is_some());
    // An index root outside the main area.
    let mut lebs = base.clone();
    patch_masters(&mut lebs, mst::ROOT_LNUM, 2);
    kt_assert_eq!(fails(&lebs), Some(FsError::InvalidData));
    // A bad data node fails the read, not the mount.
    let mut lebs = base.clone();
    let leaves = lebs.get_mut(&8).expect("leaf LEB");
    let hello = nodes(leaves)
        .into_iter()
        .find(|&(at, _, t)| t == UBIFS_DATA_NODE && le32(leaves, at + 24) == 64);
    kt_assert!(hello.is_some());
    if let Some((at, _, _)) = hello {
        leaves[at + 50] ^= 1;
    }
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = m else {
        return TestResult::Fail("mount failed");
    };
    kt_assert!(contents(&v, &["hello.txt"]).is_err());
    kt_assert!(contents(&v, &["new.txt"]).is_ok());
    drop(v);
    drop(_u);
    // An empty volume holds no filesystem to mount read-only.
    let Ok(u) = volume(&Lebs::new(), LEB_CNT) else {
        return TestResult::Fail("UBI setup failed");
    };
    kt_assert_eq!(mount(&u).err(), Some(FsError::ReadOnly));
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_bad_images);

/// The size of a LEB and the fan-out: an index node must leave some of the LEB,
/// and the LEB must be a multiple of 8 bytes.
fn smoke_ubifs_geometry_limits() -> TestResult {
    // The fixture on LEBs of `leb` bytes, with index nodes of `fanout`
    // branches; whether it mounts, and that its `statfs` numbers are there.
    let try_mount = |leb: usize, fanout: u32| -> Result<Option<FsError>, &'static str> {
        let mut lebs = fixture();
        patch_sb(&mut lebs, sb::LEB_SIZE, leb as u32);
        patch_sb(&mut lebs, sb::FANOUT, fanout);
        // The free space of the main area's 16 LEBs, which are smaller now.
        let free = le32(&lebs[&UBIFS_MST_LNUM], mst::TOTAL_FREE);
        patch_masters(
            &mut lebs,
            mst::TOTAL_FREE,
            free - 16 * (LEB - leb).next_multiple_of(8) as u32,
        );
        let alignment = if leb == LEB { 1 } else { leb as i32 };
        let u = aligned_volume(&lebs, LEB_CNT, alignment, leb)?;
        let m = mount(&u);
        Ok(match m {
            Ok(v) => {
                let _ = v.ubifs().usage();
                None
            }
            Err(e) => Some(e),
        })
    };
    // 811 branches are 16248 bytes: 8 less than the fixture's LEB, and all of
    // the next smaller one.
    kt_assert_eq!(try_mount(LEB, 811), Ok(None));
    kt_assert_eq!(try_mount(LEB - 8, 810), Ok(None));
    kt_assert_eq!(try_mount(LEB - 8, 811), Ok(Some(FsError::InvalidData)));
    kt_assert_eq!(try_mount(LEB - 6, 8), Ok(Some(FsError::InvalidData)));
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_geometry_limits);

/// An index names no more than the main area holds: one whose branches lead to
/// the same node again and again fails the mount instead of growing the map.
fn smoke_ubifs_index_is_bounded() -> TestResult {
    const INDEX_LNUM: u32 = 9;
    const BRANCH: usize = UBIFS_BRANCH_SZ + UBIFS_SK_LEN;
    let mut lebs = fixture();
    let index = lebs.get_mut(&INDEX_LNUM).expect("index LEB");
    let found = nodes(index)
        .into_iter()
        .find(|&(at, _, t)| t == UBIFS_IDX_NODE && le16(index, at + idx::CHILD_CNT) == 8);
    let Some((at, len, _)) = found else {
        return TestResult::Fail("no full index node");
    };
    // Two copies of a full node: one of 8 data nodes of the largest size, and
    // one whose 8 branches all lead to the first.
    let full = index[at..at + len].to_vec();
    let mut added = |level: u16, lnum: u32, offs: u32, child_len: u32| -> u32 {
        let start = index.len().next_multiple_of(8);
        index.resize(start, 0xFF);
        index.extend_from_slice(&full);
        let node = &mut index[start..];
        node[idx::LEVEL..idx::LEVEL + 2].copy_from_slice(&level.to_le_bytes());
        for slot in 0..8 {
            let b = &mut node[UBIFS_IDX_NODE_SZ + slot * BRANCH..];
            put32(b, 0, lnum);
            put32(b, 4, offs);
            put32(b, 8, child_len);
            put32(b, 12, 100);
            put32(
                b,
                16,
                (UBIFS_DATA_KEY << UBIFS_S_KEY_BLOCK_BITS) | slot as u32,
            );
        }
        recrc(index, start);
        start as u32
    };
    let leaf = added(0, 8, 0, UBIFS_MAX_DATA_NODE_SZ as u32);
    let root = added(1, INDEX_LNUM, leaf, len as u32);
    patch_masters(&mut lebs, mst::ROOT_OFFS, root);
    patch_masters(&mut lebs, mst::ROOT_LEN, len as u32);
    let Ok((_u, m)) = mount_lebs(&lebs) else {
        return TestResult::Fail("UBI setup failed");
    };
    kt_assert_eq!(m.err(), Some(FsError::InvalidData));
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_index_is_bounded);

fn smoke_ubifs_auto_resize_and_sources() -> TestResult {
    let lebs = fixture();
    // A volume bigger than the filesystem: it grows to the volume, up to
    // the superblock's maximum, in memory only.
    let Ok(u) = volume(&lebs, 28) else {
        return TestResult::Fail("UBI setup failed");
    };
    let Ok(v) = mount(&u) else {
        return TestResult::Fail("mount of a resized volume failed");
    };
    kt_assert_eq!(v.ubifs().media.leb_cnt, 28);
    kt_assert_eq!(v.ubifs().main_lebs, 20);
    let Ok(st) = now(v.statfs()) else {
        return TestResult::Fail("statfs failed");
    };
    kt_assert!(st.blocks > 25 && st.blocks_free > 17);
    kt_assert_eq!(
        contents(&v, &["hello.txt"]),
        Ok(b"Hello, UBIFS!\n".to_vec())
    );
    drop(v);
    // Mount sources.
    let n = u.dev.num();
    for src in [
        alloc::format!("ubi{n}_{}", u.vol),
        alloc::format!("/dev/ubi{n}_{}", u.vol),
        alloc::format!("ubi{n}:rootfs"),
        alloc::format!("ubi{n}!rootfs"),
        alloc::format!("ubi0x{n:x}_0"),
    ] {
        let d = open_ubi(&src);
        kt_assert!(d.is_ok());
        if let Ok(d) = d {
            kt_assert_eq!((d.device().num(), d.vol_id()), (n, u.vol));
        }
    }
    if n == 0 {
        kt_assert!(open_ubi("ubi:rootfs").is_ok());
        kt_assert!(open_ubi("ubi0").is_ok());
    }
    for bad in [
        "", "ubi", "ubi_0", "ubix", "ubi0_", "ubi0_0x", "mtd0", "ubi0:",
    ] {
        kt_assert_eq!(open_ubi(bad).err(), Some(FsError::InvalidData));
    }
    kt_assert!(open_ubi(&alloc::format!("ubi{n}:nosuch")).is_err());
    kt_assert!(open_ubi(&alloc::format!("ubi{n}_9")).is_err());
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_auto_resize_and_sources);

/// A zstd frame says how much history its decoder must keep. A node's data is
/// 4 KiB at most, so a frame with any window is decoded, as on Linux, and one
/// with more content than that is not.
fn smoke_ubifs_zstd_takes_any_window() -> TestResult {
    let decode = |frame: &[u8]| crate::compr::decompress(UBIFS_COMPR_ZSTD, frame, 4096);
    // Magic, a frame descriptor without content size, the window descriptor
    // (exponent - 10, then 3 bits of mantissa), and one last RLE block of
    // eight bytes.
    let windowed = |window: u8| [0x28, 0xB5, 0x2F, 0xFD, 0, window, 0x43, 0, 0, b'n'];
    for window in [2 << 3, 7 << 3, 13 << 3, (13 << 3) | 1, 16 << 3, 0xFF] {
        kt_assert_eq!(decode(&windowed(window)), Ok(b"nnnnnnnn".to_vec()));
    }
    // An RLE block of 4097 bytes, in a window that has room for it.
    let mut long = windowed(0xFF);
    long[6..9].copy_from_slice(&((4097u32 << 3) | 3).to_le_bytes()[..3]);
    kt_assert_eq!(decode(&long), Err(FsError::InvalidData));

    // Single segment: the window is the content size.
    let single = [0x28, 0xB5, 0x2F, 0xFD, 0x20, 8, 0x43, 0, 0, b'n'];
    kt_assert_eq!(decode(&single), Ok(b"nnnnnnnn".to_vec()));
    // A window and a content size: the content has that size.
    let sized = |size: u8| {
        [
            0x28, 0xB5, 0x2F, 0xFD, 0x80, 0xFF, size, 0, 0, 0, 0x43, 0, 0, b'n',
        ]
    };
    kt_assert_eq!(decode(&sized(8)), Ok(b"nnnnnnnn".to_vec()));
    kt_assert_eq!(decode(&sized(9)), Err(FsError::InvalidData));
    let mut large = vec![0x28, 0xB5, 0x2F, 0xFD, 0xE0];
    large.extend_from_slice(&(1u64 << 40).to_le_bytes());
    large.extend_from_slice(&[0x43, 0, 0, b'n']);
    kt_assert_eq!(decode(&large), Err(FsError::InvalidData));
    // Frames cut in the header.
    kt_assert_eq!(decode(&windowed(0)[..4]), Err(FsError::InvalidData));
    kt_assert_eq!(decode(&windowed(0)[..5]), Err(FsError::InvalidData));
    kt_assert_eq!(decode(&large[..12]), Err(FsError::InvalidData));
    TestResult::Pass
}
kernel_test_in!("drivers/fs/ubifs", smoke_ubifs_zstd_takes_any_window);
