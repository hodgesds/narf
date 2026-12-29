// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): include/uapi/linux/fscrypt.h,
// fs/ext4/crypto.c, fs/ext4/namei.c, fs/crypto/hooks.c, fs/crypto/policy.c,
// Documentation/filesystems/fscrypt.rst.
// Linux kernel credits: see LICENSES.md.

//! fscrypt on an ext4 volume (subsystem `filesystem/fscrypt`).
//!
//! The on-disk bytes are checked against the independent reference model in
//! `filesystem/testdata/fscrypt/` (`gen_vectors.py`, "ext4 volume test"):
//! a v2 policy (AES-256-XTS contents, AES-256-CTS names, `PAD_16`) under
//! the master key `00 01 .. 3f`, with directory nonce `b0 .. bf` and file
//! nonce `a0 .. af`, the nonces fixed by writing the contexts directly. The
//! vectors are NARF's own. What the volume writes is the layout Linux
//! writes (fscrypt.rst, ext4 `encryption` docs): an `EXT4_ENCRYPT_FL`
//! inode, its context in xattr index 9 name `c`, ciphertext names in the
//! directory and ciphertext blocks; a fresh mount then reads it back, with
//! and without the key.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_block::blk_crypto::model::{ModelCaps, ModelInlineDevice};
use narf_block::ram::RamBlockDevice;
use narf_block::BlockDevice;
use narf_filesystem::fscrypt::fname::sha256;
use narf_filesystem::{DirOps, FileOps, FsError, FsInstance, IoctlContext};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use super::{build_ext4_extent_image_sized, poll_once, put_u32};
use crate::volume::Ext2Volume;
use narf_lib::tcb_arena::TcbArc;

type Volume = TcbArc<Ext2Volume<RamBlockDevice>>;

const ADD_KEY: u32 = 0xc050_6617;
const REMOVE_KEY: u32 = 0xc040_6618;
const KEY_STATUS: u32 = 0xc080_661a;
const SET_POLICY: u32 = 0x800c_6613;
const GET_POLICY_EX: u32 = 0xc009_6616;
const GET_NONCE: u32 = 0x8010_661b;
const GET_PWSALT: u32 = 0x4010_6614;
const ENOTEMPTY: i64 = 39;

const KEY_IDENTIFIER: [u8; 16] = hex16("8699c2c53707405da5aba5ae4d8583c0");
const NAME_CT: [u8; 16] = hex16("7ef345a3ece72d8afe8e91ca600beafe");
const NOKEY_NAME: &str = "AAAAAAAAAAB-80Wj7Octiv6OkcpgC-r-";
const DATA_CT_HEAD: [u8; 16] = hex16("1831017e98b6398a9d49d573b3b42a59");
const DATA_CT_SHA256: [u8; 32] = {
    let a = hex16("0bc9157531f2b1dbee574ee5a6ddb8d4");
    let b = hex16("f270b2f61a3d0d25f44de628a3d1d67b");
    let mut out = [0; 32];
    let mut i = 0;
    while i < 16 {
        out[i] = a[i];
        out[16 + i] = b[i];
        i += 1;
    }
    out
};

const fn hex16(s: &str) -> [u8; 16] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            _ => c - b'a' + 10,
        }
    }
    let b = s.as_bytes();
    let mut out = [0; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = nib(b[2 * i]) << 4 | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

fn master_key() -> Vec<u8> {
    (0u8..64).collect()
}

fn plaintext() -> Vec<u8> {
    (0..1024u32).map(|i| ((7 * i + 3) & 0xff) as u8).collect()
}

/// A v2 context: AES-256-XTS / AES-256-CTS, `PAD_16`, the test key.
fn context(nonce_base: u8) -> Vec<u8> {
    let mut ctx = vec![2, 1, 4, 0x02, 0, 0, 0, 0];
    ctx.extend_from_slice(&KEY_IDENTIFIER);
    ctx.extend((0..16).map(|i| nonce_base + i));
    ctx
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

fn ioctl(dir: &dyn DirOps, cx: &Cx, cmd: u32, arg: &[u8]) -> Result<u64, FsError> {
    cx.set(arg);
    poll_once(dir.ioctl_user(cmd, BASE, cx))
        .unwrap_or(Err(FsError::Io(narf_block::BlockError::IOError)))
}

/// `struct fscrypt_key_specifier` naming the test key by identifier.
fn key_spec() -> Vec<u8> {
    let mut spec = vec![0u8; 40];
    spec[0] = 2; // FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER
    spec[8..24].copy_from_slice(&KEY_IDENTIFIER);
    spec
}

fn add_key(dir: &dyn DirOps, cx: &Cx) -> Result<Vec<u8>, FsError> {
    let mut arg = key_spec();
    arg[8..24].fill(0);
    arg.resize(80, 0);
    arg[40..44].copy_from_slice(&64u32.to_le_bytes());
    arg.extend_from_slice(&master_key());
    ioctl(dir, cx, ADD_KEY, &arg)?;
    Ok(cx.get(8, 16))
}

fn key_status(dir: &dyn DirOps, cx: &Cx) -> Option<u32> {
    let mut arg = key_spec();
    arg.resize(128, 0);
    ioctl(dir, cx, KEY_STATUS, &arg).ok()?;
    Some(u32::from_le_bytes(cx.get(64, 4).try_into().ok()?))
}

/// The test image: ext4 extents, 256-byte inodes, `INCOMPAT_ENCRYPT`.
fn image() -> Vec<u8> {
    let mut img = build_ext4_extent_image_sized(b"j", 256);
    let incompat = u32::from_le_bytes(img[1024 + 96..1024 + 100].try_into().unwrap_or([0; 4]));
    put_u32(&mut img, 1024 + 96, incompat | 0x1_0000);
    img
}

fn mount(device: Arc<RamBlockDevice>) -> Result<Volume, &'static str> {
    match poll_once(Ext2Volume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => Ok(v),
        _ => Err("the encrypt-feature image did not mount"),
    }
}

fn dir<B: BlockDevice + 'static>(
    volume: &TcbArc<Ext2Volume<B>>,
    parent: &TcbArc<dyn DirOps>,
    name: &str,
) -> Option<TcbArc<dyn DirOps>> {
    let _ = volume;
    poll_once(parent.lookup_dir_async(name))?.ok()
}

fn ino_of<B: BlockDevice + 'static>(
    volume: &TcbArc<Ext2Volume<B>>,
    dir_ino: u32,
    disk_name: &[u8],
) -> Option<u32> {
    let inode = poll_once(volume.read_inode(dir_ino))?.ok()?;
    let (ino, _) = poll_once(volume.dir_lookup(dir_ino, &inode, disk_name))?.ok()?;
    (ino != 0).then_some(ino)
}

fn set_context<B: BlockDevice + 'static>(
    volume: &TcbArc<Ext2Volume<B>>,
    ino: u32,
    ctx: &[u8],
) -> bool {
    matches!(
        poll_once(async {
            let _update = volume.lock_inode_updates().await?;
            volume.set_crypt_context_locked(ino, ctx).await
        }),
        Some(Ok(()))
    )
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn names(dir: &TcbArc<dyn DirOps>) -> Vec<alloc::string::String> {
    poll_once(dir.readdir_async(0, 64))
        .and_then(Result::ok)
        .map(|v| v.into_iter().map(|e| e.name).collect())
        .unwrap_or_default()
}

/// Write the encrypted tree: `/enc` (directory nonce fixed) holding
/// `hello.txt` (file nonce fixed, one block of the plaintext), and
/// `/plain/p` unencrypted. Returns `/enc`'s inode number.
fn populate<B: BlockDevice + 'static>(
    volume: &TcbArc<Ext2Volume<B>>,
    cx: &Cx,
) -> Result<u32, &'static str> {
    let root = volume.root();
    match add_key(&*root, cx) {
        Ok(id) if id == KEY_IDENTIFIER => {}
        Ok(_) => return Err("ADD_ENCRYPTION_KEY returned the wrong identifier"),
        Err(_) => return Err("ADD_ENCRYPTION_KEY failed"),
    }
    if poll_once(root.mkdir("enc")).and_then(Result::ok).is_none() {
        return Err("mkdir /enc failed");
    }
    let enc_ino = ino_of(volume, crate::EXT2_ROOT_INO, b"enc").ok_or("no /enc")?;
    if !set_context(volume, enc_ino, &context(0xb0)) {
        return Err("storing /enc's context failed");
    }
    let enc = dir(volume, &root, "enc").ok_or("lookup /enc failed")?;
    if poll_once(enc.create("hello.txt"))
        .and_then(Result::ok)
        .is_none()
    {
        return Err("create /enc/hello.txt failed");
    }
    // The name on disk is the reference model's ciphertext.
    let file_ino = ino_of(volume, enc_ino, &NAME_CT)
        .ok_or("hello.txt's encrypted name is not the reference ciphertext")?;
    if !set_context(volume, file_ino, &context(0xa0)) {
        return Err("storing hello.txt's context failed");
    }
    let file = poll_once(enc.lookup_async("hello.txt"))
        .and_then(Result::ok)
        .ok_or("lookup of hello.txt by its plaintext name failed")?;
    let pt = plaintext();
    if poll_once(file.write(0, &pt)).and_then(Result::ok) != Some(pt.len()) {
        return Err("writing hello.txt failed");
    }
    if poll_once(file.fsync(false)).and_then(Result::ok).is_none() {
        return Err("fsync of hello.txt failed");
    }
    let plain = poll_once(root.mkdir("plain"))
        .and_then(Result::ok)
        .ok_or("mkdir /plain failed")?;
    if poll_once(plain.create("p")).and_then(Result::ok).is_none() {
        return Err("create /plain/p failed");
    }
    // `fscrypt_prepare_link` / `_rename`: an unencrypted inode cannot
    // enter an encrypted directory.
    if !matches!(
        poll_once(plain.link_to("p", &*enc, "q")),
        Some(Err(FsError::CrossDevice))
    ) {
        return Err("linking an unencrypted file into /enc was not EXDEV");
    }
    if !matches!(
        poll_once(plain.rename_to("p", &*enc, "q", 0)),
        Some(Err(FsError::CrossDevice))
    ) {
        return Err("renaming an unencrypted file into /enc was not EXDEV");
    }
    let listed = names(&enc);
    if !listed.iter().any(|n| n == "hello.txt") {
        return Err("an unlocked listing of /enc does not show hello.txt");
    }
    Ok(enc_ino)
}

/// The volume writes Linux's on-disk format (checked byte for byte against
/// the reference model) and a fresh mount reads it back: locked, it shows
/// and resolves no-key names and refuses to open or create; unlocked, the
/// plaintext.
fn smoke_ext4_fscrypt_disk_format_and_remount() -> TestResult {
    let device = RamBlockDevice::from_image(512, image());
    let volume = match mount(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let cx = Cx::new();
    if let Err(e) = populate(&volume, &cx) {
        return TestResult::Fail(e);
    }
    drop(volume);
    let disk = device.snapshot();
    let Some(at) = find(&disk, &DATA_CT_HEAD) else {
        return TestResult::Fail("hello.txt's block is not the reference ciphertext");
    };
    if disk.len() < at + 1024 || sha256(&disk[at..at + 1024]) != DATA_CT_SHA256 {
        return TestResult::Fail("hello.txt's block differs from the reference ciphertext");
    }
    if find(&disk, b"hello.txt").is_some() || find(&disk, &plaintext()[..64]).is_some() {
        return TestResult::Fail("plaintext reached the disk");
    }

    // Locked: a fresh mount has no keys.
    let volume = match mount(device.clone()) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let root = volume.root();
    let Some(enc) = dir(&volume, &root, "enc") else {
        return TestResult::Fail("lookup /enc after remount failed");
    };
    if key_status(&*root, &cx) != Some(1) {
        return TestResult::Fail("a fresh mount's key status is not ABSENT");
    }
    if !names(&enc).iter().any(|n| n == NOKEY_NAME) {
        return TestResult::Fail("a locked listing does not show the reference no-key name");
    }
    let Some(Ok(locked)) = poll_once(enc.lookup_async(NOKEY_NAME)) else {
        return TestResult::Fail("lookup by the no-key name failed");
    };
    if !matches!(locked.open_instance_checked(false), Err(FsError::NoKey)) {
        return TestResult::Fail("opening a locked file was not ENOKEY");
    }
    if !matches!(poll_once(enc.create("new")), Some(Err(FsError::NoKey))) {
        return TestResult::Fail("creating in a locked directory was not ENOKEY");
    }
    if !matches!(
        poll_once(enc.lookup_async("hello.txt")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("a plaintext name resolved without the key");
    }
    drop(locked);

    // Unlocked.
    if add_key(&*root, &cx).ok().as_deref() != Some(&KEY_IDENTIFIER[..]) {
        return TestResult::Fail("re-adding the key failed");
    }
    if key_status(&*root, &cx) != Some(2) {
        return TestResult::Fail("the key status after adding is not PRESENT");
    }
    let Some(Ok(file)) = poll_once(enc.lookup_async("hello.txt")) else {
        return TestResult::Fail("lookup of hello.txt with the key failed");
    };
    let mut buf = vec![0u8; 1024];
    if poll_once(file.read(0, &mut buf)).and_then(Result::ok) != Some(1024) || buf != plaintext() {
        return TestResult::Fail("hello.txt did not decrypt to the plaintext");
    }
    drop(file);
    drop(enc);

    // Removing the key locks the files it unlocked: none is in use.
    if remove_key(&*root, &cx) != Ok(0) || key_status(&*root, &cx) != Some(1) {
        return TestResult::Fail("REMOVE_ENCRYPTION_KEY did not make the key ABSENT");
    }
    let Some(enc) = dir(&volume, &root, "enc") else {
        return TestResult::Fail("lookup /enc after the removal failed");
    };
    if !matches!(
        poll_once(enc.lookup_async("hello.txt")),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("a plaintext name still resolved after the key was removed");
    }
    TestResult::Pass
}

/// `FS_IOC_REMOVE_ENCRYPTION_KEY`; the removal status flags.
fn remove_key(dir: &dyn DirOps, cx: &Cx) -> Result<u32, FsError> {
    let mut arg = key_spec();
    arg.resize(64, 0);
    ioctl(dir, cx, REMOVE_KEY, &arg)?;
    Ok(u32::from_le_bytes(
        cx.get(40, 4).try_into().unwrap_or([0xff; 4]),
    ))
}

/// `FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY` on ext4 (fscrypt.rst
/// "Removing keys"): an open file and a held directory keep the key
/// "incompletely removed" and keep working, a new file cannot be created,
/// and the removal finishes by itself when the last of them is dropped;
/// a fresh lookup then finds the tree locked.
fn smoke_ext4_fscrypt_remove_key_files_busy() -> TestResult {
    const FILES_BUSY: u32 = 1;
    let device = RamBlockDevice::from_image(512, image());
    let volume = match mount(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let cx = Cx::new();
    if let Err(e) = populate(&volume, &cx) {
        return TestResult::Fail(e);
    }
    let root = volume.root();
    let Some(enc) = dir(&volume, &root, "enc") else {
        return TestResult::Fail("lookup /enc failed");
    };
    let Some(Ok(file)) = poll_once(enc.lookup_async("hello.txt")) else {
        return TestResult::Fail("lookup of hello.txt failed");
    };
    // Dirty it, so locking has writeback to do first.
    if poll_once(file.write(0, b"busy")).and_then(Result::ok) != Some(4) {
        return TestResult::Fail("writing hello.txt failed");
    }
    if remove_key(&*root, &cx) != Ok(FILES_BUSY) {
        return TestResult::Fail("removing a key in use did not report FILES_BUSY");
    }
    if key_status(&*root, &cx) != Some(3) {
        return TestResult::Fail("a busy key's status is not INCOMPLETELY_REMOVED");
    }
    let mut buf = vec![0u8; 1024];
    let mut expect = plaintext();
    expect[..4].copy_from_slice(b"busy");
    if poll_once(file.read(0, &mut buf)).and_then(Result::ok) != Some(1024) || buf != expect {
        return TestResult::Fail("the open file lost its key");
    }
    if !matches!(poll_once(enc.create("new")), Some(Err(FsError::NoKey))) {
        return TestResult::Fail("creating under an incompletely removed key was not ENOKEY");
    }
    // A retry is still busy.
    if remove_key(&*root, &cx) != Ok(FILES_BUSY) {
        return TestResult::Fail("a retry with the files open was not FILES_BUSY");
    }
    // The last user going finishes the removal.
    drop(file);
    drop(enc);
    if key_status(&*root, &cx) != Some(1) {
        return TestResult::Fail("the key was not removed when its last file went");
    }
    if remove_key(&*root, &cx) != Err(FsError::NoKey) {
        return TestResult::Fail("removing the removed key was not ENOKEY");
    }
    let Some(enc) = dir(&volume, &root, "enc") else {
        return TestResult::Fail("lookup /enc after the removal failed");
    };
    if !names(&enc).iter().any(|n| n == NOKEY_NAME) {
        return TestResult::Fail("the directory is not locked after the removal");
    }
    // The written data reached the disk under the key: unlocked again it
    // reads back.
    if add_key(&*root, &cx).is_err() {
        return TestResult::Fail("re-adding the key failed");
    }
    let Some(Ok(file)) = poll_once(enc.lookup_async("hello.txt")) else {
        return TestResult::Fail("lookup of hello.txt with the key failed");
    };
    if poll_once(file.read(0, &mut buf)).and_then(Result::ok) != Some(1024) || buf != expect {
        return TestResult::Fail("the busy file's write was lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/fscrypt",
    smoke_ext4_fscrypt_remove_key_files_busy
);
kernel_test_in!(
    "filesystem/fscrypt",
    smoke_ext4_fscrypt_disk_format_and_remount
);

/// The policy ioctls on a real volume: SET on an empty directory, GET_EX
/// returns it, GET_NONCE a nonce, a second SET with another policy is
/// EEXIST, and the password salt is generated once and then stable. SET on
/// the root follows `fscrypt_ioctl_set_policy`: a non-empty root is
/// ENOTEMPTY before `ext4_set_context` is reached, an empty one is EPERM
/// there.
fn smoke_ext4_fscrypt_policy_ioctls() -> TestResult {
    let device = RamBlockDevice::from_image(512, image());
    let volume = match mount(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let cx = Cx::new();
    let root = volume.root();
    if add_key(&*root, &cx).is_err() {
        return TestResult::Fail("ADD_ENCRYPTION_KEY failed");
    }
    let mut policy = vec![2u8, 1, 4, 0x02, 0, 0, 0, 0];
    policy.extend_from_slice(&KEY_IDENTIFIER);
    // The image's root holds only `data` (no lost+found): with it gone the
    // root is empty, and ext4 itself refuses to encrypt it.
    if !matches!(poll_once(root.unlink("data")), Some(Ok(()))) {
        return TestResult::Fail("unlink /data failed");
    }
    if !matches!(
        ioctl(&*root, &cx, SET_POLICY, &policy),
        Err(FsError::OperationNotPermitted)
    ) {
        return TestResult::Fail("setting a policy on the empty root was not EPERM");
    }
    let Some(Ok(d)) = poll_once(root.mkdir("d")) else {
        return TestResult::Fail("mkdir /d failed");
    };
    if ioctl(&*d, &cx, SET_POLICY, &policy) != Ok(0) {
        return TestResult::Fail("SET_ENCRYPTION_POLICY on an empty directory failed");
    }
    let mut ex = 24u64.to_le_bytes().to_vec();
    ex.resize(8 + 24, 0);
    if ioctl(&*d, &cx, GET_POLICY_EX, &ex) != Ok(0) || cx.get(8, 24) != policy {
        return TestResult::Fail("GET_ENCRYPTION_POLICY_EX did not return the policy");
    }
    if ioctl(&*d, &cx, GET_NONCE, &[]) != Ok(0) || cx.get(0, 16) == [0; 16] {
        return TestResult::Fail("GET_ENCRYPTION_NONCE failed");
    }
    let mut other = policy.clone();
    other[3] = 0x03;
    if !matches!(
        ioctl(&*d, &cx, SET_POLICY, &other),
        Err(FsError::AlreadyExists)
    ) {
        return TestResult::Fail("changing a directory's policy was not EEXIST");
    }
    // The root now holds /d: the empty-directory check comes first.
    if ioctl(&*root, &cx, SET_POLICY, &policy) != Ok(ENOTEMPTY.wrapping_neg() as u64) {
        return TestResult::Fail("setting a policy on a non-empty root was not ENOTEMPTY");
    }
    if ioctl(&*root, &cx, GET_PWSALT, &[]) != Ok(0) {
        return TestResult::Fail("GET_ENCRYPTION_PWSALT failed");
    }
    let salt = cx.get(0, 16);
    if salt == [0; 16] || ioctl(&*root, &cx, GET_PWSALT, &[]) != Ok(0) || cx.get(0, 16) != salt {
        return TestResult::Fail("the password salt is not generated once");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/fscrypt", smoke_ext4_fscrypt_policy_ioctls);

/// `test_dummy_encryption` needs the feature, and new inodes under it are
/// encrypted (and readable) without any key being added.
fn smoke_ext4_fscrypt_test_dummy_encryption() -> TestResult {
    use narf_filesystem::fscrypt::DummyPolicy;
    let policy = crate::mount_opts::PolicyOptions {
        dummy_encryption: Some(Some(DummyPolicy::V2)),
        ..Default::default()
    };
    let mount = |img: Vec<u8>| {
        let device = RamBlockDevice::from_image(512, img);
        poll_once(Ext2Volume::mount_with_options(
            device,
            DomainId::DRIVER_0,
            false,
            false,
            policy,
        ))
    };
    if mount(build_ext4_extent_image_sized(b"j", 256)).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("test_dummy_encryption mounted without the encrypt feature");
    }
    let volume = match mount(image()) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("test_dummy_encryption mount failed"),
    };
    let root = volume.root();
    let Some(Ok(file)) = poll_once(root.create("x")) else {
        return TestResult::Fail("create under test_dummy_encryption failed");
    };
    let Some(ino) = ino_of(&volume, crate::EXT2_ROOT_INO, b"x") else {
        return TestResult::Fail("the root's names must stay plain");
    };
    let encrypted = poll_once(volume.read_inode(ino))
        .and_then(Result::ok)
        .is_some_and(|i| i.flags & 0x800 != 0);
    if !encrypted {
        return TestResult::Fail("a new file under test_dummy_encryption is not encrypted");
    }
    let data = b"dummy";
    let mut back = [0u8; 5];
    if poll_once(file.write(0, data)).and_then(Result::ok) != Some(5)
        || poll_once(file.read(0, &mut back)).and_then(Result::ok) != Some(5)
        || &back != data
    {
        return TestResult::Fail("a dummy-encrypted file did not round-trip");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/fscrypt",
    smoke_ext4_fscrypt_test_dummy_encryption
);

// ── inline encryption ──────────────────────────────────────────────────

/// Mount read-write, with `-o inlinecrypt` when asked.
fn mount_inline<B: BlockDevice + 'static>(
    device: Arc<B>,
    inlinecrypt: bool,
) -> Result<TcbArc<Ext2Volume<B>>, &'static str> {
    let policy = crate::mount_opts::PolicyOptions {
        inlinecrypt,
        ..Default::default()
    };
    match poll_once(Ext2Volume::mount_with_options(
        device,
        DomainId::DRIVER_0,
        false,
        false,
        policy,
    )) {
        Some(Ok(v)) => Ok(v),
        _ => Err("the encrypt-feature image did not mount"),
    }
}

/// `hello.txt`'s block on `disk` is the reference model's ciphertext, and
/// no plaintext reached the disk.
fn reference_block(disk: &[u8]) -> Result<(), &'static str> {
    let at =
        find(disk, &DATA_CT_HEAD).ok_or("hello.txt's block is not the reference ciphertext")?;
    if disk.len() < at + 1024 || sha256(&disk[at..at + 1024]) != DATA_CT_SHA256 {
        return Err("hello.txt's block differs from the reference ciphertext");
    }
    if find(disk, &plaintext()[..64]).is_some() {
        return Err("plaintext reached the disk");
    }
    Ok(())
}

/// Unlock a fresh mount and read `hello.txt` back.
fn read_back<B: BlockDevice + 'static>(
    volume: &TcbArc<Ext2Volume<B>>,
    cx: &Cx,
) -> Result<(), &'static str> {
    let root = volume.root();
    if add_key(&*root, cx).ok().as_deref() != Some(&KEY_IDENTIFIER[..]) {
        return Err("adding the key on a fresh mount failed");
    }
    let enc = dir(volume, &root, "enc").ok_or("lookup /enc failed")?;
    let file = poll_once(enc.lookup_async("hello.txt"))
        .and_then(Result::ok)
        .ok_or("lookup of hello.txt failed")?;
    let mut buf = vec![0u8; 1024];
    if poll_once(file.read(0, &mut buf)).and_then(Result::ok) != Some(1024) || buf != plaintext() {
        return Err("hello.txt did not decrypt to the plaintext");
    }
    Ok(())
}

/// `-o inlinecrypt` (fscrypt.rst "Inline encryption support"): the block
/// layer encrypts file contents, natively on a device whose inline
/// encryption profile supports the configuration (here the blk-crypto
/// model engine) and through the blk-crypto fallback otherwise, and either
/// way the disk holds exactly the ciphertext the software path writes: the
/// reference model's block, readable by a mount without the option.
fn smoke_ext4_fscrypt_inlinecrypt_matches_software() -> TestResult {
    let cx = Cx::new();
    let result = (|| -> Result<(), &'static str> {
        let model = ModelInlineDevice::new(512, image(), ModelCaps::default())
            .map_err(|_| "model inline device")?;
        let volume = mount_inline(model.clone(), true)?;
        if !volume.show_options().contains(",inlinecrypt") {
            return Err("the mount options do not show inlinecrypt");
        }
        populate(&volume, &cx)?;
        drop(volume);
        if model.inline_requests() == 0 {
            return Err("no request went to the inline engine");
        }
        reference_block(&model.snapshot())?;
        read_back(&mount_inline(model.clone(), true)?, &cx)?;
        read_back(
            &mount_inline(RamBlockDevice::from_image(512, model.snapshot()), false)?,
            &cx,
        )?;

        // No inline encryption on the device: the fallback.
        let ram = RamBlockDevice::from_image(512, image());
        let volume = mount_inline(ram.clone(), true)?;
        populate(&volume, &cx)?;
        drop(volume);
        reference_block(&ram.snapshot())?;

        // An engine without the mode: the fallback too.
        let mut caps = ModelCaps::default();
        caps.caps.modes_supported = [0; narf_block::blk_crypto::ENCRYPTION_MODE_MAX];
        let limited =
            ModelInlineDevice::new(512, image(), caps).map_err(|_| "model inline device")?;
        let volume = mount_inline(limited.clone(), true)?;
        populate(&volume, &cx)?;
        drop(volume);
        if limited.inline_requests() != 0 {
            return Err("an unsupported configuration reached the inline engine");
        }
        reference_block(&limited.snapshot())
    })();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/fscrypt",
    smoke_ext4_fscrypt_inlinecrypt_matches_software
);

/// `FS_IOC_ADD_ENCRYPTION_KEY` of a hardware-wrapped key.
fn add_wrapped_key(dir: &dyn DirOps, cx: &Cx, wrapped: &[u8]) -> Result<Vec<u8>, FsError> {
    let mut arg = vec![0u8; 80];
    arg[0] = 2; // FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER
    arg[40..44].copy_from_slice(&(wrapped.len() as u32).to_le_bytes());
    arg[48..52].copy_from_slice(&1u32.to_le_bytes()); // FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED
    arg.extend_from_slice(wrapped);
    ioctl(dir, cx, ADD_KEY, &arg)?;
    Ok(cx.get(8, 16))
}

/// A v2 context under key `id`: AES-256-XTS / AES-256-CTS, `PAD_16`
/// plus `flags`.
fn context_with(id: &[u8], flags: u8, nonce_base: u8) -> Vec<u8> {
    let mut ctx = vec![2, 1, 4, 0x02 | flags, 0, 0, 0, 0];
    ctx.extend_from_slice(id);
    ctx.extend((0..16).map(|i| nonce_base + i));
    ctx
}

/// A hardware-wrapped key on ext4 (fscrypt.rst "Hardware-wrapped keys"):
/// imported and prepared with `BLKCRYPTOIMPORTKEY` / `PREPAREKEY` on the
/// model engine, it can be added only on an `-o inlinecrypt` mount, unlocks
/// an IV_INO_LBLK_64 directory whose files the engine en/decrypts with the
/// wrapped key, survives a remount, and refuses a per-file-key policy
/// (`EINVAL`).
fn smoke_ext4_fscrypt_hw_wrapped_key() -> TestResult {
    const IV_INO_LBLK_64: u8 = 0x08;
    let cx = Cx::new();
    let result = (|| -> Result<(), &'static str> {
        // IV_INO_LBLK policies need stable inode numbers.
        let mut img = image();
        let compat = u32::from_le_bytes(img[1024 + 92..1024 + 96].try_into().unwrap_or([0; 4]));
        put_u32(&mut img, 1024 + 92, compat | 0x800);
        let model = ModelInlineDevice::new(512, img, ModelCaps::default())
            .map_err(|_| "model inline device")?;
        let profile = model.profile().clone();
        let mut lt = [0u8; narf_block::blk_crypto::MAX_HW_WRAPPED_KEY_SIZE];
        let lt_len = profile
            .import_key(&master_key()[..32], &mut lt)
            .map_err(|_| "BLKCRYPTOIMPORTKEY on the model")?;
        let mut eph = [0u8; narf_block::blk_crypto::MAX_HW_WRAPPED_KEY_SIZE];
        let eph_len = profile
            .prepare_key(&lt[..lt_len], &mut eph)
            .map_err(|_| "BLKCRYPTOPREPAREKEY on the model")?;
        let eph = &eph[..eph_len];

        let volume = mount_inline(model.clone(), false)?;
        if add_wrapped_key(&*volume.root(), &cx, eph) != Err(FsError::OperationNotSupported) {
            return Err("a wrapped key was accepted without -o inlinecrypt");
        }
        drop(volume);

        let volume = mount_inline(model.clone(), true)?;
        let root = volume.root();
        let id = add_wrapped_key(&*root, &cx, eph).map_err(|_| "adding the wrapped key failed")?;
        if id == KEY_IDENTIFIER {
            return Err("the wrapped key's identifier is the raw key's");
        }
        let mkdir = |name: &str, ctx: &[u8]| -> Result<TcbArc<dyn DirOps>, &'static str> {
            poll_once(root.mkdir(name))
                .and_then(Result::ok)
                .ok_or("mkdir failed")?;
            let ino = ino_of(&volume, crate::EXT2_ROOT_INO, name.as_bytes()).ok_or("no inode")?;
            if !set_context(&volume, ino, ctx) {
                return Err("storing a context failed");
            }
            dir(&volume, &root, name).ok_or("lookup failed")
        };
        let w = mkdir("w", &context_with(&id, IV_INO_LBLK_64, 0xc0))?;
        let file = poll_once(w.create("secret"))
            .and_then(Result::ok)
            .ok_or("create under the wrapped-key directory failed")?;
        let pt = plaintext();
        let before = model.inline_requests();
        if poll_once(file.write(0, &pt)).and_then(Result::ok) != Some(pt.len())
            || poll_once(file.fsync(false)).and_then(Result::ok).is_none()
        {
            return Err("writing under the wrapped key failed");
        }
        if model.inline_requests() == before {
            return Err("the wrapped-key file was not written by the inline engine");
        }
        let per_file = mkdir("p", &context_with(&id, 0, 0xd0))?;
        if !matches!(
            poll_once(per_file.create("x")),
            Some(Err(FsError::InvalidData))
        ) {
            return Err("a per-file-key policy under a wrapped key was not EINVAL");
        }
        drop((file, w, per_file, root));
        drop(volume);
        if find(&model.snapshot(), &pt[..64]).is_some() {
            return Err("plaintext reached the disk");
        }

        // A fresh mount: the same ephemerally-wrapped key unlocks it.
        let volume = mount_inline(model.clone(), true)?;
        let root = volume.root();
        if add_wrapped_key(&*root, &cx, eph).ok() != Some(id) {
            return Err("re-adding the wrapped key failed");
        }
        let w = dir(&volume, &root, "w").ok_or("lookup /w failed")?;
        let file = poll_once(w.lookup_async("secret"))
            .and_then(Result::ok)
            .ok_or("lookup of the wrapped-key file failed")?;
        let mut buf = vec![0u8; pt.len()];
        if poll_once(file.read(0, &mut buf)).and_then(Result::ok) != Some(pt.len()) || buf != pt {
            return Err("the wrapped-key file did not decrypt");
        }
        Ok(())
    })();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("filesystem/fscrypt", smoke_ext4_fscrypt_hw_wrapped_key);

/// Run `dir`'s open-time check of `file` as the VFS open does: `None` when
/// the directory has none.
fn open_check(dir: &dyn DirOps, file: &dyn FileOps) -> Option<Result<(), FsError>> {
    let check = dir.check_open_child(file)?;
    Some(poll_once(check).unwrap_or(Err(FsError::Io(narf_block::BlockError::IOError))))
}

/// `fscrypt_file_open` and `ext4_lookup`'s context check (fscrypt.rst
/// "Access semantics"): an encrypted directory may hold only files of its
/// own policy. Two regular files are made not to (one given another
/// policy, one made unencrypted) and a subdirectory given another policy,
/// as an offline edit could. Looking the subdirectory up is EPERM. The
/// files look up, but opening them through the directory is EPERM; the
/// open walk hands the check the directory it found the file in. Without
/// the key the parent's policy is still compared (from the contexts), so
/// the unencrypted file is EPERM, while an encrypted file is ENOKEY first,
/// its own key being checked before the policy.
fn smoke_ext4_fscrypt_open_checks_parent_policy() -> TestResult {
    let device = RamBlockDevice::from_image(512, image());
    let cx = Cx::new();
    let (enc_ino, hello_ino, other_ino, unenc_ino) = {
        let volume = match mount(device.clone()) {
            Ok(v) => v,
            Err(e) => return TestResult::Fail(e),
        };
        let enc_ino = match populate(&volume, &cx) {
            Ok(ino) => ino,
            Err(e) => return TestResult::Fail(e),
        };
        let root = volume.root();
        let Some(enc) = dir(&volume, &root, "enc") else {
            return TestResult::Fail("lookup /enc failed");
        };
        let ino = |name: &str| -> Option<u32> {
            let f = poll_once(enc.lookup_async(name))?.ok()?;
            u32::try_from(f.ino()).ok()
        };
        let made = poll_once(enc.create("other.txt"))
            .and_then(Result::ok)
            .is_some()
            && poll_once(enc.create("unenc.txt"))
                .and_then(Result::ok)
                .is_some()
            && poll_once(enc.mkdir("d")).and_then(Result::ok).is_some();
        if !made {
            return TestResult::Fail("creating the files under /enc failed");
        }
        let (Some(hello), Some(other), Some(unenc)) =
            (ino("hello.txt"), ino("other.txt"), ino("unenc.txt"))
        else {
            return TestResult::Fail("lookup of a new file failed");
        };
        let Some(d) = dir(&volume, &enc, "d").and_then(|d| u32::try_from(d.ino()).ok()) else {
            return TestResult::Fail("lookup of /enc/d failed");
        };
        // Another policy (PAD_32) for other.txt and d.
        if !set_context(&volume, other, &context_with(&KEY_IDENTIFIER, 0x01, 0x90))
            || !set_context(&volume, d, &context_with(&KEY_IDENTIFIER, 0x01, 0xc0))
        {
            return TestResult::Fail("storing another policy failed");
        }
        // No policy at all for unenc.txt.
        let cleared = poll_once(async {
            let _update = volume.lock_inode_updates().await?;
            let mut inode = volume.authoritative_inode(unenc).await?;
            inode.flags &= !crate::volume::fscrypt::EXT4_ENCRYPT_FL;
            volume.write_inode(unenc, &inode).await
        });
        if !matches!(cleared, Some(Ok(()))) {
            return TestResult::Fail("clearing unenc.txt's encryption flag failed");
        }
        (enc_ino, hello, other, unenc)
    };

    // A fresh mount, without the key.
    let volume = match mount(device) {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    let root = volume.root();
    let Some(enc) = dir(&volume, &root, "enc") else {
        return TestResult::Fail("lookup /enc after the remount failed");
    };
    let mut files = Vec::new();
    let mut refused = 0;
    for name in names(&enc) {
        if name == "." || name == ".." {
            continue;
        }
        match poll_once(enc.lookup_async(&name)) {
            Some(Ok(f)) => files.push(f),
            Some(Err(FsError::OperationNotPermitted)) => refused += 1,
            _ => return TestResult::Fail("a locked lookup failed"),
        }
    }
    if refused != 1 || files.len() != 3 {
        return TestResult::Fail("the locked lookup of the other-policy directory was not EPERM");
    }
    for f in &files {
        let ino = u32::try_from(f.ino()).unwrap_or(0);
        let want = if ino == unenc_ino {
            Err(FsError::OperationNotPermitted)
        } else if ino == other_ino || ino == hello_ino {
            Err(FsError::NoKey)
        } else {
            return TestResult::Fail("an unexpected file under /enc");
        };
        if open_check(&*enc, &**f) != Some(want) {
            return TestResult::Fail("a locked open through /enc was not checked as Linux does");
        }
    }
    // An unencrypted directory asks nothing.
    let Some(Ok(p)) = dir(&volume, &root, "plain").and_then(|d| poll_once(d.lookup_async("p")))
    else {
        return TestResult::Fail("lookup of /plain/p failed");
    };
    if !matches!(open_check(&*root, &*p), None | Some(Ok(()))) {
        return TestResult::Fail("an unencrypted directory refused an open");
    }

    if add_key(&*root, &cx).is_err() {
        return TestResult::Fail("ADD_ENCRYPTION_KEY failed");
    }
    if !matches!(
        poll_once(enc.lookup_dir_async("d")),
        Some(Err(FsError::OperationNotPermitted))
    ) {
        return TestResult::Fail("looking up the other-policy directory was not EPERM");
    }
    for (path, want) in [
        ("enc/hello.txt", Ok(())),
        ("enc/other.txt", Err(FsError::OperationNotPermitted)),
        ("enc/unenc.txt", Err(FsError::OperationNotPermitted)),
    ] {
        let Some(Ok((file, Some(parent)))) =
            poll_once(narf_filesystem::resolve_async_parent(root.clone(), path))
        else {
            return TestResult::Fail("the open walk gave no parent directory");
        };
        if parent.ino() != u64::from(enc_ino) {
            return TestResult::Fail("the open walk gave the wrong parent directory");
        }
        if open_check(&*parent, &*file) != Some(want) {
            return TestResult::Fail("an open through /enc was not checked as Linux does");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/fscrypt",
    smoke_ext4_fscrypt_open_checks_parent_policy
);
