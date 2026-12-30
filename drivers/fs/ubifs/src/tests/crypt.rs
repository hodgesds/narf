// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): fs/ubifs/crypto.c, fs/ubifs/dir.c,
// fs/ubifs/ioctl.c, fs/crypto/hooks.c, fs/crypto/policy.c,
// include/uapi/linux/fscrypt.h, Documentation/filesystems/fscrypt.rst.
// Linux kernel credits: see LICENSES.md.

//! fscrypt on UBIFS (subsystem `filesystem/fscrypt`).
//!
//! `testdata/crypt.lebs` comes from `testdata/gen_crypt_fixture.py`, which
//! writes the on-flash format directly and encrypts with the independent
//! reference model in `filesystem/testdata/fscrypt/fsref.py`: a v2 policy
//! (AES-256-XTS contents, AES-256-CTS names, `PAD_16`) under the master
//! key `00 01 .. 3f`, directory nonce `b0 .. bf`, fixed dentry cookies.
//! The expected no-key names below are what that generator prints. No
//! Linux-made image is used: mkfs.ubifs and fscryptctl are not available
//! to the build.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use narf_filesystem::fscrypt::fname;
use narf_filesystem::{DirOps, FileOps, FsError, FsInstance, IoctlContext};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{fixture, mount_lebs, nodes, patch_sb, recrc, zlib_text, Lebs, Ubi};
use crate::format::*;
use crate::UbifsVolume;
use narf_lib::tcb_arena::TcbArc;

const CRYPT: &[u8] = include_bytes!("../../testdata/crypt.lebs");
/// The LEB the generator puts every leaf node in.
const LEAF_LNUM: u32 = 8;

const ADD_KEY: u32 = 0xc050_6617;
const REMOVE_KEY: u32 = 0xc040_6618;
const KEY_STATUS: u32 = 0xc080_661a;
const SET_POLICY: u32 = 0x800c_6613;
const GET_POLICY_EX: u32 = 0xc009_6616;
const GET_NONCE: u32 = 0x8010_661b;
const GET_PWSALT: u32 = 0x4010_6614;
const FILES_BUSY: u32 = 1;

const KEY_IDENTIFIER: [u8; 16] = [
    0x86, 0x99, 0xc2, 0xc5, 0x37, 0x07, 0x40, 0x5d, 0xa5, 0xab, 0xa5, 0xae, 0x4d, 0x85, 0x83, 0xc0,
];
const HELLO: &[u8] = b"Hello, encrypted UBIFS!\n";
const NOKEY_HELLO: &str = "rdVlHhERERF-80Wj7Octiv6OkcpgC-r-";
const NOKEY_ZLIB: &str = "NEWtACIiIiJpWvnPgM4U0YUMSAd72ifP";
const NOKEY_LINK: &str = "kPObCDMzMzMQ12q8KYLN3yGUI5nQRh8D";
const NOKEY_LONG: &str = "dwqsHkRERERpD9cSqYupHp3M8lSoeg5SdI4Px5-0gXxbha3cwVc4HQ82LrwBG8b3\
VyFdu9jPfj7f3iymt6gTNJwdhpI2UmKHcdn5y2fjbTBgITjMz8KkonIYRZbqkoGgSxzgZrCb7DDGOVtabGFYp59NoEnoJl8z\
IPdRc4grNKFIhqQ1aE3lhQ2Bud3f90pkT-hu5hyW48hbDmMAgxubD2fvJqkn5es4imghL2sUtCiEzQfac2rL2kYjWauf";
const NOKEY_SUB: &str = "T5VKDFVVVVWdSEPfYAzuFfhQbzzDLPbj";
const NOKEY_BAD: &str = "sQXrFmZmZmaPB6zFotUx7OhsgMKcsd_t";
const NOKEY_UNENC: &str = "NKh5Bnd3d3dwmQahHdlYP5YRrJag75IJ";
const NOKEY_OTHER: &str = "nCf-FIiIiIh7FU-ZiUm6ZjqOlNG5wBrb";
/// The symlink's target as a no-key name (no hash, no cookie).
const NOKEY_TARGET: &str = "AAAAAAAAAAB3Vk7ouWYu_1wX8OoEd57k";

fn long_name() -> String {
    alloc::format!("long-{}", "n".repeat(195))
}

fn crypt_lebs() -> Lebs {
    let mut out = Lebs::new();
    let mut at = 0;
    while at + 8 <= CRYPT.len() {
        let lnum = le32(CRYPT, at);
        let len = le32(CRYPT, at + 4) as usize;
        out.insert(lnum, CRYPT[at + 8..at + 8 + len].to_vec());
        at += 8 + len;
    }
    out
}

fn mounted(lebs: &Lebs) -> Result<(Ubi, TcbArc<UbifsVolume>), &'static str> {
    let (u, m) = mount_lebs(lebs)?;
    let v = m.map_err(|_| "the image did not mount")?;
    Ok((u, v))
}

/// Poll a future once; `None` if it waited.
fn ready<F: Future>(f: F) -> Option<F::Output> {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn waited() -> FsError {
    FsError::Io(narf_block::BlockError::IOError)
}

fn listing(d: &dyn DirOps) -> Result<Vec<String>, FsError> {
    let mut names: Vec<String> = ready(d.enumerate_async(0, 64))
        .unwrap_or_else(|| Err(waited()))?
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    names.sort();
    Ok(names)
}

fn sorted(names: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = names.iter().map(|n| String::from(*n)).collect();
    v.sort();
    v
}

fn read_all(f: &dyn FileOps) -> Result<Vec<u8>, FsError> {
    let mut buf = vec![0u8; f.stat().size as usize + 16];
    let n = ready(f.read(0, &mut buf)).unwrap_or_else(|| Err(waited()))?;
    buf.truncate(n);
    Ok(buf)
}

const BASE: u64 = 0x1_0000;

/// A caller's user memory and fsuid 0 without capabilities.
struct Cx(IrqSafeSpinLock<Vec<u8>>);

impl core::fmt::Debug for Cx {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Cx")
    }
}

impl Cx {
    fn new() -> Self {
        Self(IrqSafeSpinLock::new(vec![0; 256]))
    }
    fn set(&self, bytes: &[u8]) {
        let mut m = self.0.lock();
        m.fill(0);
        m[..bytes.len()].copy_from_slice(bytes);
    }
    fn get(&self, off: usize, len: usize) -> Vec<u8> {
        self.0.lock()[off..off + len].to_vec()
    }
}

impl IoctlContext for Cx {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let off = address.checked_sub(BASE).ok_or(FsError::BadAddress)? as usize;
        let m = self.0.lock();
        let src = m
            .get(off..off + destination.len())
            .ok_or(FsError::BadAddress)?;
        destination.copy_from_slice(src);
        Ok(())
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let off = address.checked_sub(BASE).ok_or(FsError::BadAddress)? as usize;
        let mut m = self.0.lock();
        let dst = m
            .get_mut(off..off + source.len())
            .ok_or(FsError::BadAddress)?;
        dst.copy_from_slice(source);
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        false
    }
    fn capable(&self, _cap: u32) -> bool {
        false
    }
    fn fsuid(&self) -> Option<u32> {
        Some(0)
    }
    fn inode_owner_or_capable(&self, uid: u32, _gid: u32) -> bool {
        uid == 0
    }
}

fn ioctl(d: &dyn DirOps, cx: &Cx, cmd: u32, arg: &[u8]) -> Result<u64, FsError> {
    cx.set(arg);
    ready(d.ioctl_user(cmd, BASE, cx)).unwrap_or_else(|| Err(waited()))
}

fn file_ioctl(f: &dyn FileOps, cx: &Cx, cmd: u32, arg: &[u8]) -> Result<u64, FsError> {
    cx.set(arg);
    ready(f.ioctl_user(cmd, BASE, cx)).unwrap_or_else(|| Err(waited()))
}

/// `struct fscrypt_key_specifier` naming the test key by identifier.
fn key_spec() -> Vec<u8> {
    let mut spec = vec![0u8; 40];
    spec[0] = 2; // FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER
    spec[8..24].copy_from_slice(&KEY_IDENTIFIER);
    spec
}

/// `FS_IOC_ADD_ENCRYPTION_KEY` with the raw test key; the identifier.
fn add_key(d: &dyn DirOps, cx: &Cx) -> Result<Vec<u8>, FsError> {
    let mut arg = key_spec();
    arg[8..24].fill(0);
    arg.resize(80, 0);
    arg[40..44].copy_from_slice(&64u32.to_le_bytes());
    arg.extend(0u8..64);
    ioctl(d, cx, ADD_KEY, &arg)?;
    Ok(cx.get(8, 16))
}

fn key_status(d: &dyn DirOps, cx: &Cx) -> Option<u32> {
    let mut arg = key_spec();
    arg.resize(128, 0);
    ioctl(d, cx, KEY_STATUS, &arg).ok()?;
    Some(u32::from_le_bytes(cx.get(64, 4).try_into().ok()?))
}

/// `FS_IOC_REMOVE_ENCRYPTION_KEY`; the removal status flags.
fn remove_key(d: &dyn DirOps, cx: &Cx) -> Result<u32, FsError> {
    let mut arg = key_spec();
    arg.resize(64, 0);
    ioctl(d, cx, REMOVE_KEY, &arg)?;
    Ok(u32::from_le_bytes(
        cx.get(40, 4).try_into().unwrap_or([0xff; 4]),
    ))
}

/// Without the key: the encrypted directory lists no-key names, short
/// ones resolve by their ciphertext and the long one by its hash and
/// cookie (`ubifs_tnc_lookup_dh`), a regular file cannot be opened or
/// read (`ENOKEY`), the symlink reads as its no-key target, the context
/// attribute is hidden, and a directory under another policy is `EPERM`.
fn smoke_ubifs_fscrypt_locked_names() -> TestResult {
    let (_u, v) = match mounted(&crypt_lebs()) {
        Ok(m) => m,
        Err(e) => return TestResult::Fail(e),
    };
    let root = v.root();
    kt_assert_eq!(listing(&*root), Ok(sorted(&["enc", "plain.txt"])));
    let Ok(enc) = root.try_lookup_dir("enc") else {
        return TestResult::Fail("lookup of /enc failed");
    };
    let all = [
        NOKEY_HELLO,
        NOKEY_ZLIB,
        NOKEY_LINK,
        NOKEY_LONG,
        NOKEY_SUB,
        NOKEY_BAD,
        NOKEY_UNENC,
        NOKEY_OTHER,
    ];
    kt_assert_eq!(listing(&*enc), Ok(sorted(&all)));
    let mut by_pos: Vec<String> = match ready(enc.readdir_async(0, 64)) {
        Some(Ok(list)) => list.into_iter().map(|e| e.name).collect(),
        _ => return TestResult::Fail("readdir of the locked directory failed"),
    };
    by_pos.sort();
    kt_assert_eq!(by_pos, sorted(&all));
    // The context is neither listed nor readable through the VFS.
    kt_assert_eq!(ready(enc.list_xattr()), Some(Ok(Vec::new())));
    kt_assert_eq!(
        ready(enc.get_xattr("c")),
        Some(Err(FsError::OperationNotSupported))
    );

    let Ok(hello) = enc.try_lookup(NOKEY_HELLO) else {
        return TestResult::Fail("lookup by a short no-key name failed");
    };
    kt_assert_eq!(hello.ino(), 65);
    kt_assert_eq!(
        hello.open_instance_checked(false).err(),
        Some(FsError::NoKey)
    );
    kt_assert_eq!(read_all(&*hello), Err(FsError::NoKey));
    kt_assert_eq!(
        ready(hello.list_xattr()),
        Some(Ok(b"user.color\0".to_vec()))
    );
    kt_assert_eq!(
        ready(hello.get_xattr("user.color")),
        Some(Ok(b"blue".to_vec()))
    );

    let Ok(long) = enc.try_lookup(NOKEY_LONG) else {
        return TestResult::Fail("lookup by a long no-key name failed");
    };
    kt_assert_eq!(long.ino(), 68);
    // The long form carries the hash and cookie only: another cookie, or
    // a hash wider than the key's 29 bits, finds nothing.
    let raw = match v.ubifs().entries(64, false) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("raw listing failed"),
    };
    let Some(e) = raw.iter().find(|e| e.inum == 68) else {
        return TestResult::Fail("the long entry is missing");
    };
    kt_assert_eq!(e.cookie, 0x4444_4444);
    kt_assert_eq!(fname::nokey_name(e.hash, e.cookie, &e.name), NOKEY_LONG);
    let other_cookie = fname::nokey_name(e.hash, e.cookie ^ 1, &e.name);
    kt_assert_eq!(enc.try_lookup(&other_cookie).err(), Some(FsError::NotFound));
    let wide_hash = fname::nokey_name(e.hash | 1 << 29, e.cookie, &e.name);
    kt_assert_eq!(enc.try_lookup(&wide_hash).err(), Some(FsError::NotFound));
    // A plaintext name is not a valid no-key name.
    kt_assert_eq!(enc.try_lookup("hello.txt").err(), Some(FsError::NotFound));

    let Ok(link) = enc.try_lookup(NOKEY_LINK) else {
        return TestResult::Fail("lookup of the symlink failed");
    };
    kt_assert_eq!(read_all(&*link), Ok(NOKEY_TARGET.as_bytes().to_vec()));
    kt_assert_eq!(link.stat().size, NOKEY_TARGET.len() as u64);

    kt_assert!(enc.try_lookup_dir(NOKEY_SUB).is_ok());
    kt_assert_eq!(
        enc.try_lookup_dir(NOKEY_BAD).err(),
        Some(FsError::OperationNotPermitted)
    );
    let Ok(plain) = root.try_lookup("plain.txt") else {
        return TestResult::Fail("lookup of /plain.txt failed");
    };
    kt_assert_eq!(read_all(&*plain), Ok(b"plain\n".to_vec()));
    TestResult::Pass
}
kernel_test_in!("filesystem/fscrypt", smoke_ubifs_fscrypt_locked_names);

/// With the key added: plaintext names, decrypted (and decompressed)
/// data across blocks, the symlink target, and the policy ioctls as a
/// read-only Linux mount answers them.
fn smoke_ubifs_fscrypt_unlocked_reads() -> TestResult {
    let (_u, v) = match mounted(&crypt_lebs()) {
        Ok(m) => m,
        Err(e) => return TestResult::Fail(e),
    };
    let cx = Cx::new();
    let root = v.root();
    kt_assert_eq!(add_key(&*root, &cx), Ok(KEY_IDENTIFIER.to_vec()));
    kt_assert_eq!(key_status(&*root, &cx), Some(2));
    let Ok(enc) = root.try_lookup_dir("enc") else {
        return TestResult::Fail("lookup of /enc failed");
    };
    let long = long_name();
    kt_assert_eq!(
        listing(&*enc),
        Ok(sorted(&[
            "hello.txt",
            "zlib.bin",
            "link",
            &long,
            "sub",
            "bad",
            "unencrypted.txt",
            "other.txt",
        ]))
    );

    let Ok(hello) = enc.try_lookup("hello.txt") else {
        return TestResult::Fail("lookup of hello.txt failed");
    };
    kt_assert_eq!(hello.open_instance_checked(false).err(), None);
    kt_assert_eq!(read_all(&*hello), Ok(HELLO.to_vec()));
    let Ok(zlib) = enc.try_lookup("zlib.bin") else {
        return TestResult::Fail("lookup of zlib.bin failed");
    };
    let text = zlib_text();
    kt_assert_eq!(read_all(&*zlib), Ok(text.clone()));
    // Across the first block boundary.
    let mut mid = [0u8; 20];
    kt_assert_eq!(ready(zlib.read(4090, &mut mid)), Some(Ok(20)));
    kt_assert_eq!(&mid[..], &text[4090..4110]);
    let Ok(f) = enc.try_lookup(&long) else {
        return TestResult::Fail("lookup of the long name failed");
    };
    kt_assert_eq!(read_all(&*f), Ok(b"long\n".to_vec()));
    let Ok(link) = enc.try_lookup("link") else {
        return TestResult::Fail("lookup of the symlink failed");
    };
    kt_assert_eq!(read_all(&*link), Ok(b"hello.txt".to_vec()));
    kt_assert_eq!(link.stat().size, 9);
    kt_assert!(enc.try_lookup_dir("sub").is_ok());
    kt_assert_eq!(
        enc.try_lookup_dir("bad").err(),
        Some(FsError::OperationNotPermitted)
    );
    // No-key names do not resolve once the key is there.
    kt_assert_eq!(enc.try_lookup(NOKEY_HELLO).err(), Some(FsError::NotFound));

    // The policy ioctls.
    let mut policy = vec![2u8, 1, 4, 0x02, 0, 0, 0, 0];
    policy.extend_from_slice(&KEY_IDENTIFIER);
    let mut ex = 24u64.to_le_bytes().to_vec();
    ex.resize(8 + 24, 0);
    kt_assert_eq!(ioctl(&*enc, &cx, GET_POLICY_EX, &ex), Ok(0));
    kt_assert_eq!(cx.get(8, 24), policy);
    kt_assert_eq!(ioctl(&*enc, &cx, GET_NONCE, &[]), Ok(0));
    kt_assert_eq!(cx.get(0, 16), (0xb0u8..0xc0).collect::<Vec<u8>>());
    kt_assert_eq!(file_ioctl(&*hello, &cx, GET_NONCE, &[]), Ok(0));
    kt_assert_eq!(cx.get(0, 16), (0xa0u8..0xb0).collect::<Vec<u8>>());
    let Ok(plain) = root.try_lookup("plain.txt") else {
        return TestResult::Fail("lookup of /plain.txt failed");
    };
    kt_assert_eq!(
        file_ioctl(&*plain, &cx, GET_POLICY_EX, &ex),
        Err(FsError::NoData)
    );
    // Read-only: no policy is set, and UBIFS keeps no password salt.
    kt_assert_eq!(
        ioctl(&*enc, &cx, SET_POLICY, &policy),
        Err(FsError::ReadOnly)
    );
    kt_assert_eq!(ioctl(&*root, &cx, GET_PWSALT, &[]), Err(FsError::NotATty));
    kt_assert_eq!(ioctl(&*root, &cx, 0x1234, &[]), Err(FsError::Unsupported));
    TestResult::Pass
}
kernel_test_in!("filesystem/fscrypt", smoke_ubifs_fscrypt_unlocked_reads);

/// `FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY`: inodes still held keep
/// their key and keep reading; the removal finishes when they go, and a
/// fresh lookup finds the directory locked.
fn smoke_ubifs_fscrypt_remove_key_files_busy() -> TestResult {
    let (_u, v) = match mounted(&crypt_lebs()) {
        Ok(m) => m,
        Err(e) => return TestResult::Fail(e),
    };
    let cx = Cx::new();
    let root = v.root();
    if add_key(&*root, &cx).is_err() {
        return TestResult::Fail("ADD_ENCRYPTION_KEY failed");
    }
    let Ok(enc) = root.try_lookup_dir("enc") else {
        return TestResult::Fail("lookup of /enc failed");
    };
    let Ok(hello) = enc.try_lookup("hello.txt") else {
        return TestResult::Fail("lookup of hello.txt failed");
    };
    kt_assert_eq!(read_all(&*hello), Ok(HELLO.to_vec()));
    kt_assert_eq!(remove_key(&*root, &cx), Ok(FILES_BUSY));
    kt_assert_eq!(key_status(&*root, &cx), Some(3));
    kt_assert_eq!(read_all(&*hello), Ok(HELLO.to_vec()));
    kt_assert_eq!(remove_key(&*root, &cx), Ok(FILES_BUSY));
    drop(hello);
    drop(enc);
    kt_assert_eq!(key_status(&*root, &cx), Some(1));
    kt_assert_eq!(remove_key(&*root, &cx), Err(FsError::NoKey));
    let Ok(enc) = root.try_lookup_dir("enc") else {
        return TestResult::Fail("lookup of /enc after the removal failed");
    };
    kt_assert!(listing(&*enc).is_ok_and(|n| n.iter().any(|n| n == NOKEY_HELLO)));
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/fscrypt",
    smoke_ubifs_fscrypt_remove_key_files_busy
);

/// Images and nodes fscrypt refuses: encryption on a format older than 5
/// (`EINVAL` at mount), an encrypted data node whose `compr_size` is zero
/// or larger than its data (`EINVAL` on read); and a filesystem without
/// the encryption flag cannot gain it read-only (`EROFS`).
fn smoke_ubifs_fscrypt_bad_images() -> TestResult {
    let base = crypt_lebs();
    let mut lebs = base.clone();
    patch_sb(&mut lebs, sb::FMT_VERSION, 4);
    match mount_lebs(&lebs) {
        Ok((_u, m)) => {
            kt_assert_eq!(m.err(), Some(FsError::InvalidData));
        }
        Err(e) => return TestResult::Fail(e),
    }

    let cx = Cx::new();
    for (clen, what) in [
        (0u16, "a zero compr_size"),
        (33, "a compr_size past the data"),
    ] {
        let mut lebs = base.clone();
        let Some(leaves) = lebs.get_mut(&LEAF_LNUM) else {
            return TestResult::Fail("no leaf LEB");
        };
        let Some((at, _, _)) = nodes(leaves)
            .into_iter()
            .find(|&(at, _, t)| t == UBIFS_DATA_NODE && le32(leaves, at + data::KEY) == 65)
        else {
            return TestResult::Fail("hello.txt's data node is missing");
        };
        leaves[at + data::COMPR_SIZE..at + data::COMPR_SIZE + 2]
            .copy_from_slice(&clen.to_le_bytes());
        recrc(leaves, at);
        let (_u, v) = match mounted(&lebs) {
            Ok(m) => m,
            Err(e) => return TestResult::Fail(e),
        };
        let root = v.root();
        if add_key(&*root, &cx).is_err() {
            return TestResult::Fail("ADD_ENCRYPTION_KEY failed");
        }
        let hello = root
            .try_lookup_dir("enc")
            .and_then(|enc| enc.try_lookup("hello.txt"));
        let Ok(hello) = hello else {
            return TestResult::Fail("lookup of hello.txt failed");
        };
        if read_all(&*hello) != Err(FsError::InvalidData) {
            return TestResult::Fail(what);
        }
    }

    let (_u, v) = match mounted(&fixture()) {
        Ok(m) => m,
        Err(e) => return TestResult::Fail(e),
    };
    let root = v.root();
    let mut policy = vec![2u8, 1, 4, 0x02, 0, 0, 0, 0];
    policy.extend_from_slice(&KEY_IDENTIFIER);
    kt_assert_eq!(
        ioctl(&*root, &cx, SET_POLICY, &policy),
        Err(FsError::ReadOnly)
    );
    let mut ex = 24u64.to_le_bytes().to_vec();
    ex.resize(8 + 24, 0);
    kt_assert_eq!(ioctl(&*root, &cx, GET_POLICY_EX, &ex), Err(FsError::NoData));
    TestResult::Pass
}
kernel_test_in!("filesystem/fscrypt", smoke_ubifs_fscrypt_bad_images);

/// Run `dir`'s open-time check of `file` as the VFS open does: `None` when
/// the directory has none.
fn open_check(dir: &dyn DirOps, file: &dyn FileOps) -> Option<Result<(), FsError>> {
    let check = dir.check_open_child(file)?;
    Some(ready(check).unwrap_or_else(|| Err(waited())))
}

/// `fscrypt_file_open`: a regular file opened through an encrypted
/// directory must carry its policy. `/enc` holds two that do not, as an
/// offline edit could leave them: `unencrypted.txt` and `other.txt` (another
/// policy). Both look up (Linux checks regular files at open, not lookup),
/// but opening either through `/enc` is EPERM. Without the key the
/// policies are still compared, from the contexts: the unencrypted file is
/// EPERM, while an encrypted file is ENOKEY first, its own key being
/// checked before the policy. The open walk hands the check the directory
/// it found the file in, for a file reached through a symlink the one its
/// target names.
fn smoke_ubifs_fscrypt_open_checks_parent_policy() -> TestResult {
    let (_u, v) = match mounted(&crypt_lebs()) {
        Ok(m) => m,
        Err(e) => return TestResult::Fail(e),
    };
    let cx = Cx::new();
    let root = v.root();
    let Ok(enc) = root.try_lookup_dir("enc") else {
        return TestResult::Fail("lookup of /enc failed");
    };
    for (name, want) in [
        (NOKEY_UNENC, Err(FsError::OperationNotPermitted)),
        (NOKEY_OTHER, Err(FsError::NoKey)),
        (NOKEY_HELLO, Err(FsError::NoKey)),
    ] {
        let Ok(file) = enc.try_lookup(name) else {
            return TestResult::Fail("a locked lookup under /enc failed");
        };
        kt_assert_eq!(open_check(&*enc, &*file), Some(want));
    }
    // An unencrypted directory asks nothing.
    let Ok(plain) = root.try_lookup("plain.txt") else {
        return TestResult::Fail("lookup of /plain.txt failed");
    };
    kt_assert!(open_check(&*root, &*plain).is_none());

    kt_assert_eq!(add_key(&*root, &cx), Ok(KEY_IDENTIFIER.to_vec()));
    for (path, want) in [
        ("enc/hello.txt", Ok(())),
        ("enc/link", Ok(())),
        ("enc/unencrypted.txt", Err(FsError::OperationNotPermitted)),
        ("enc/other.txt", Err(FsError::OperationNotPermitted)),
    ] {
        let Some(Ok((file, Some(parent)))) =
            ready(narf_filesystem::resolve_async_parent(root.clone(), path))
        else {
            return TestResult::Fail("the open walk gave no parent directory");
        };
        kt_assert_eq!(parent.ino(), 64);
        kt_assert_eq!(open_check(&*parent, &*file), Some(want));
    }
    // The files themselves are intact: only the open through /enc is
    // refused.
    let Ok(other) = enc.try_lookup("other.txt") else {
        return TestResult::Fail("lookup of other.txt failed");
    };
    kt_assert_eq!(other.open_instance_checked(false).err(), None);
    kt_assert_eq!(read_all(&*other), Ok(b"other policy\n".to_vec()));
    let Ok(unenc) = enc.try_lookup("unencrypted.txt") else {
        return TestResult::Fail("lookup of unencrypted.txt failed");
    };
    kt_assert_eq!(read_all(&*unenc), Ok(b"not encrypted\n".to_vec()));
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/fscrypt",
    smoke_ubifs_fscrypt_open_checks_parent_policy
);
