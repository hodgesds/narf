//! Fixture builders for kernel tests: this crate's, and those of drivers
//! that request firmware (`narf-drivers-gpu`). The loader never calls them.
//!
//! Everything built here is synthetic. No vendor firmware is involved.

use narf_lib::tcb_arena::TcbArc;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::{DirOps, FsError, FsInstance, MemFs};

pub use narf_firmware_lookup::fixture::{rle_frame, skippable_frame, stored_frame, synthetic};

use crate::signature;

/// RFC 8032 §7.1 TEST 1 secret key. Public on purpose: blobs it signs are
/// trusted only while a [`TestSigner`] is alive.
const TEST_SECRET: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

fn test_public_key() -> [u8; 32] {
    narf_crypto::ed25519::ed25519_public_key(&TEST_SECRET)
}

/// SHA-256 of the test public key: the signer fingerprint in its blobs.
pub fn test_fingerprint() -> [u8; 32] {
    let mut hash = narf_crypto::sha256::Sha256::new();
    hash.update(&test_public_key());
    hash.finalize()
}

fn with_trailer(payload: &[u8], signature: &[u8; 64], signer: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 104);
    out.extend_from_slice(payload);
    out.extend_from_slice(signature);
    out.extend_from_slice(signer);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&crate::BLOB_TRAILER_MAGIC);
    out
}

/// `payload` packed as an NRFW blob signed by the test key.
pub fn signed_blob(payload: &[u8]) -> Vec<u8> {
    let digest = signature::digest_of(payload);
    let sig = narf_crypto::ed25519::ed25519_sign(&TEST_SECRET, &digest);
    with_trailer(payload, &sig, &test_fingerprint())
}

/// `payload` packed with the all-zero unsigned sentinel, exactly as
/// `cargo narf firmware import-firmware` wraps a distro file.
pub fn unsigned_blob(payload: &[u8]) -> Vec<u8> {
    with_trailer(payload, &[0; 64], &[0; 32])
}

/// Trusts the test key until dropped.
#[derive(Debug)]
#[must_use = "the key is trusted only while the guard lives"]
pub struct TestSigner(());

impl TestSigner {
    /// Add the test key to the trusted-signers list.
    pub fn trust() -> Self {
        signature::register_trusted_signer(test_fingerprint(), test_public_key());
        TestSigner(())
    }
}

impl Drop for TestSigner {
    fn drop(&mut self) {
        signature::unregister_trusted_signer(&test_fingerprint());
    }
}

/// A CPIO newc archive of `(path, data)` regular files, as the initramfs
/// builder writes it.
pub fn cpio_newc(files: &[(&str, &[u8])]) -> Vec<u8> {
    fn hex(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(alloc::format!("{value:08x}").as_bytes());
    }
    fn pad4(out: &mut Vec<u8>) {
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    fn entry(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) {
        out.extend_from_slice(b"070701");
        // ino, mode, uid, gid, nlink, mtime, filesize, devmajor, devminor,
        // rdevmajor, rdevminor, namesize (with NUL), check.
        for field in [
            0,
            mode,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            0,
        ] {
            hex(out, field);
        }
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        pad4(out);
        out.extend_from_slice(data);
        pad4(out);
    }
    let mut out = Vec::new();
    for (name, data) in files {
        entry(&mut out, name, 0o100_644, data);
    }
    entry(&mut out, "TRAILER!!!", 0, &[]);
    out
}

fn wait<T>(future: narf_filesystem::FsFuture<'_, T>) -> Result<T, FsError> {
    // MemFs operations complete on their first poll.
    narf_scheduler::block_on_spin(future)
}

fn directory(root: &TcbArc<dyn DirOps>, path: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
    let mut dir = root.clone();
    for part in path.split('/').filter(|part| !part.is_empty()) {
        dir = match wait(dir.lookup_dir_async(part)) {
            Ok(next) => next,
            Err(FsError::NotFound) => wait(dir.mkdir(part))?,
            Err(error) => return Err(error),
        };
    }
    Ok(dir)
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// A root filesystem laid out like a usr-merged distro (CachyOS, Arch,
/// Fedora): `lib` is the relative symlink `lib -> usr/lib`, so firmware
/// lives under `usr/lib/firmware`. `files` are `(path, bytes)` relative to
/// the root, parents created as needed; `links` are extra
/// `(path, target)` symlinks, such as linux-firmware's per-file aliases.
/// Paths go through `usr/lib`, never through the `lib` link.
pub fn usr_merged_root(files: &[(&str, &[u8])], links: &[(&str, &str)]) -> Result<MemFs, FsError> {
    let fs = MemFs::new("fw-usr-merged");
    let root = fs.root();
    directory(&root, "usr/lib/firmware")?;
    wait(root.symlink("lib", "usr/lib"))?;
    for (path, bytes) in files {
        let (parent, name) = split(path);
        let file = wait(directory(&root, parent)?.create(name))?;
        if wait(file.write(0, bytes))? != bytes.len() {
            return Err(FsError::NoSpace);
        }
    }
    for (path, target) in links {
        let (parent, name) = split(path);
        wait(directory(&root, parent)?.symlink(name, target))?;
    }
    Ok(fs)
}
