// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015, Google, Inc.
// Copyright (C) 2015, Motorola Mobility
// Copyright 2019 Google LLC
// Linux sources for portions of this file:
// - include/uapi/linux/fscrypt.h (GPL-2.0 WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/fscrypt.h
//   Original authors: the Linux fscrypt developers (the header names none)
// - fs/crypto/policy.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/policy.c
//   Original authors: Michael Halcrow, Jaegeuk Kim, Eric Biggers; Google, Inc.; Motorola Mobility
// - fs/crypto/keyring.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/keyring.c
//   Original authors: Google LLC
// Related Linux source (v7.3-rc4): fs/ext4/ioctl.c, fs/ext4/crypto.c,
// Documentation/filesystems/fscrypt.rst.
// Modified for NARF, 2026-12-15. The ioctl numbers and argument structs and each ioctl's
// checks and errnos (`fscrypt_ioctl_set_policy`, `_get_policy(_ex)`,
// `_get_nonce`, `fscrypt_ioctl_add_key`, `_remove_key(_all_users)`,
// `_get_key_status`) follow those files.
// Linux kernel credits: see LICENSES.md.

//! The fscrypt ioctls (fscrypt.rst "User API"), for any filesystem that
//! implements [`FscryptInode`].
//!
//! Errors follow fscrypt.rst per ioctl. The ones `FsError` has no variant
//! for (`ENOTDIR`, `ENOTEMPTY`) are returned as a negative errno in the
//! ioctl's result, which the syscall layer hands back unchanged — the raw
//! `-errno` convention of the syscall return register.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::keyring::{self, KeySpec, Keyring, MasterKey, RemoveStep};
use super::policy::{Context, FsParams, Policy, NONCE_SIZE, POLICY_V1};
use crate::{FsError, FsFuture, IoctlContext};

/// `FS_IOC_SET_ENCRYPTION_POLICY`: `_IOR('f', 19, struct fscrypt_policy_v1)`.
pub const FS_IOC_SET_ENCRYPTION_POLICY: u32 = 0x800c_6613;
/// `FS_IOC_GET_ENCRYPTION_PWSALT`: `_IOW('f', 20, __u8[16])`.
pub const FS_IOC_GET_ENCRYPTION_PWSALT: u32 = 0x4010_6614;
/// `FS_IOC_GET_ENCRYPTION_POLICY`: `_IOW('f', 21, struct fscrypt_policy_v1)`.
pub const FS_IOC_GET_ENCRYPTION_POLICY: u32 = 0x400c_6615;
/// `FS_IOC_GET_ENCRYPTION_POLICY_EX`: `_IOWR('f', 22, __u8[9])`.
pub const FS_IOC_GET_ENCRYPTION_POLICY_EX: u32 = 0xc009_6616;
/// `FS_IOC_ADD_ENCRYPTION_KEY`: `_IOWR('f', 23, struct fscrypt_add_key_arg)`.
pub const FS_IOC_ADD_ENCRYPTION_KEY: u32 = 0xc050_6617;
/// `FS_IOC_REMOVE_ENCRYPTION_KEY`: `_IOWR('f', 24, struct fscrypt_remove_key_arg)`.
pub const FS_IOC_REMOVE_ENCRYPTION_KEY: u32 = 0xc040_6618;
/// `FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS`: `_IOWR('f', 25, ...)`.
pub const FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS: u32 = 0xc040_6619;
/// `FS_IOC_GET_ENCRYPTION_KEY_STATUS`: `_IOWR('f', 26, struct fscrypt_get_key_status_arg)`.
pub const FS_IOC_GET_ENCRYPTION_KEY_STATUS: u32 = 0xc080_661a;
/// `FS_IOC_GET_ENCRYPTION_NONCE`: `_IOR('f', 27, __u8[16])`.
pub const FS_IOC_GET_ENCRYPTION_NONCE: u32 = 0x8010_661b;

/// `sizeof(struct fscrypt_add_key_arg)` (the `raw` bytes follow).
pub const ADD_KEY_ARG_SIZE: usize = 80;
/// `sizeof(struct fscrypt_remove_key_arg)`.
pub const REMOVE_KEY_ARG_SIZE: usize = 64;
/// `sizeof(struct fscrypt_get_key_status_arg)`.
pub const KEY_STATUS_ARG_SIZE: usize = 128;
/// `FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED`.
pub const ADD_KEY_FLAG_HW_WRAPPED: u32 = 1;

const CAP_FOWNER: u32 = 3;
const CAP_SYS_ADMIN: u32 = 21;
const ENOTDIR: i64 = 20;
const ENOTEMPTY: i64 = 39;

/// A negative errno as the ioctl's raw result.
fn errno(e: i64) -> Result<u64, FsError> {
    Ok(e.wrapping_neg() as u64)
}

/// Whether `cmd` is one of the fscrypt ioctls.
pub fn is_fscrypt_ioctl(cmd: u32) -> bool {
    matches!(
        cmd,
        FS_IOC_SET_ENCRYPTION_POLICY
            | FS_IOC_GET_ENCRYPTION_PWSALT
            | FS_IOC_GET_ENCRYPTION_POLICY
            | FS_IOC_GET_ENCRYPTION_POLICY_EX
            | FS_IOC_ADD_ENCRYPTION_KEY
            | FS_IOC_REMOVE_ENCRYPTION_KEY
            | FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS
            | FS_IOC_GET_ENCRYPTION_KEY_STATUS
            | FS_IOC_GET_ENCRYPTION_NONCE
    )
}

/// What the ioctls need from the filesystem, for the inode the ioctl was
/// issued on (`struct fscrypt_operations` plus the inode).
pub trait FscryptInode: Sync {
    /// The superblock's keyring.
    fn keyring(&self) -> &Keyring;
    /// The superblock has encryption enabled (ext4: the `encrypt` feature).
    fn encryption_enabled(&self) -> bool;
    /// The filesystem is mounted read-only (`mnt_want_write` fails).
    fn read_only(&self) -> bool;
    fn is_dir(&self) -> bool;
    /// `(uid, gid)` of the inode.
    fn owner(&self) -> (u32, u32);
    fn fs_params(&self) -> FsParams;
    /// `IS_ENCRYPTED(inode)`.
    fn is_encrypted(&self) -> bool;
    /// `->get_context`: the stored context bytes, `NoData` when there is
    /// none.
    fn get_context(&self) -> FsFuture<'_, Vec<u8>>;
    /// `->empty_dir`.
    fn empty_dir(&self) -> FsFuture<'_, bool>;
    /// The directory was removed (`IS_DEADDIR`).
    fn dead_dir(&self) -> bool {
        false
    }
    /// `->set_context` on an unencrypted empty directory: store `ctx` and
    /// mark the inode encrypted. A filesystem refuses directories it never
    /// encrypts (ext4: the root, `EPERM`).
    fn set_context(&self, ctx: Vec<u8>) -> FsFuture<'_, ()>;
    /// The per-filesystem password salt, generated and persisted on first
    /// use (`FS_IOC_GET_ENCRYPTION_PWSALT`); `Unsupported` where the
    /// filesystem has none (the ioctl is then `ENOTTY`).
    fn pwsalt(&self) -> FsFuture<'_, [u8; 16]> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
    /// `try_to_lock_encrypted_files`: lock what can be locked of the inodes
    /// unlocked with `mk` — write the filesystem back, drop the cached
    /// dentries pinning those inodes ([`crate::evict_inode_dentries`]) and
    /// evict every one nothing else holds, which drops its key (and its
    /// [`super::InodeKey`]'s active reference on `mk`) with the plaintext
    /// it cached. An inode still in use (open, a working directory,
    /// mapped) keeps its key and works on; the caller counts those through
    /// `mk`'s active references (`FILES_BUSY`). An error is a writeback
    /// failure, reported after evicting what could be.
    fn lock_files<'a>(&'a self, mk: &'a Arc<MasterKey>) -> FsFuture<'a, ()>;
}

/// `fscrypt_get_policy`: the policy of an encrypted inode.
async fn get_policy(inode: &dyn FscryptInode) -> Result<Policy, FsError> {
    if !inode.is_encrypted() {
        return Err(FsError::NoData);
    }
    let raw = match inode.get_context().await {
        Ok(raw) => raw,
        // `-ERANGE` from a context too large for the union is EINVAL.
        Err(FsError::OutOfRange) => return Err(FsError::InvalidData),
        Err(e) => return Err(e),
    };
    Context::parse(&raw).map(|c| c.policy)
}

/// Fresh random nonce.
pub fn new_nonce() -> Result<[u8; NONCE_SIZE], FsError> {
    let mut nonce = [0u8; NONCE_SIZE];
    narf_crypto::try_fill_random_bytes(&mut nonce)
        .map_err(|_| FsError::Io(narf_block::BlockError::IOError))?;
    Ok(nonce)
}

/// Dispatch fscrypt ioctl `cmd` on `inode`; `None` when `cmd` is not one.
pub async fn ioctl(
    inode: &dyn FscryptInode,
    cmd: u32,
    arg: u64,
    cx: &dyn IoctlContext,
) -> Option<Result<u64, FsError>> {
    if !is_fscrypt_ioctl(cmd) {
        return None;
    }
    if !inode.encryption_enabled() {
        return Some(Err(FsError::OperationNotSupported));
    }
    Some(match cmd {
        FS_IOC_SET_ENCRYPTION_POLICY => set_policy(inode, arg, cx).await,
        FS_IOC_GET_ENCRYPTION_PWSALT => match inode.pwsalt().await {
            Ok(salt) => cx.write(arg, &salt).map(|()| 0),
            Err(FsError::Unsupported) => Err(FsError::NotATty),
            Err(e) => Err(e),
        },
        FS_IOC_GET_ENCRYPTION_POLICY => match get_policy(inode).await {
            Ok(p) if p.version() == POLICY_V1 => cx.write(arg, &p.to_uapi()).map(|()| 0),
            Ok(_) => Err(FsError::InvalidData),
            Err(e) => Err(e),
        },
        FS_IOC_GET_ENCRYPTION_POLICY_EX => get_policy_ex(inode, arg, cx).await,
        FS_IOC_ADD_ENCRYPTION_KEY => add_key(inode, arg, cx),
        FS_IOC_REMOVE_ENCRYPTION_KEY => remove_key(inode, arg, cx, false).await,
        FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS => {
            if !cx.capable(CAP_SYS_ADMIN) {
                Err(FsError::PermissionDenied)
            } else {
                remove_key(inode, arg, cx, true).await
            }
        }
        FS_IOC_GET_ENCRYPTION_KEY_STATUS => key_status(inode, arg, cx),
        _ => get_nonce(inode, arg, cx).await,
    })
}

async fn set_policy(
    inode: &dyn FscryptInode,
    arg: u64,
    cx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    let mut version = [0u8; 1];
    cx.read(arg, &mut version)?;
    let size = Policy::uapi_size(version[0]).ok_or(FsError::InvalidData)?;
    let mut raw = alloc::vec![0u8; size];
    cx.read(arg, &mut raw)?;
    let policy = Policy::from_uapi(&raw)?;
    let (uid, gid) = inode.owner();
    if !cx.inode_owner_or_capable(uid, gid) {
        return Err(FsError::PermissionDenied);
    }
    // `mnt_want_write_file`: the mount, then the filesystem.
    cx.want_write()?;
    if inode.read_only() {
        return Err(FsError::ReadOnly);
    }
    match get_policy(inode).await {
        Err(FsError::NoData) => {
            if !inode.is_dir() {
                return errno(ENOTDIR);
            }
            if inode.dead_dir() {
                return Err(FsError::NotFound);
            }
            if !inode.empty_dir().await? {
                return errno(ENOTEMPTY);
            }
            // `set_encryption_policy`.
            if !policy.supported(&inode.fs_params()) {
                return Err(FsError::InvalidData);
            }
            if let Policy::V2 { identifier, .. } = policy {
                if !inode.keyring().verify_added(&identifier, cx.fsuid()) && !cx.capable(CAP_FOWNER)
                {
                    return Err(FsError::NoKey);
                }
            }
            let ctx = policy.context(new_nonce()?);
            inode.set_context(ctx.to_bytes()).await?;
            Ok(0)
        }
        Err(FsError::InvalidData) => Err(FsError::AlreadyExists),
        Err(e) => Err(e),
        Ok(existing) if existing == policy => Ok(0),
        Ok(_) => Err(FsError::AlreadyExists),
    }
}

async fn get_policy_ex(
    inode: &dyn FscryptInode,
    arg: u64,
    cx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    let policy = get_policy(inode).await?;
    let bytes = policy.to_uapi();
    let mut size = [0u8; 8];
    cx.read(arg, &mut size)?;
    if bytes.len() as u64 > u64::from_ne_bytes(size) {
        return Err(FsError::Overflow);
    }
    let mut out = Vec::with_capacity(8 + bytes.len());
    out.extend_from_slice(&(bytes.len() as u64).to_ne_bytes());
    out.extend_from_slice(&bytes);
    cx.write(arg, &out).map(|()| 0)
}

fn add_key(inode: &dyn FscryptInode, arg: u64, cx: &dyn IoctlContext) -> Result<u64, FsError> {
    let mut a = [0u8; ADD_KEY_ARG_SIZE];
    cx.read(arg, &mut a)?;
    let spec = KeySpec::from_uapi(&a[..keyring::KEY_SPEC_SIZE])?;
    let word = |o: usize| u32::from_ne_bytes(a[o..o + 4].try_into().unwrap());
    let (raw_size, key_id, flags) = (word(40) as usize, word(44), word(48));
    if a[52..80].iter().any(|&b| b != 0) {
        return Err(FsError::InvalidData);
    }
    if matches!(spec, KeySpec::Descriptor(_)) && !cx.capable(CAP_SYS_ADMIN) {
        return Err(FsError::PermissionDenied);
    }
    let hw_wrapped = flags != 0;
    if hw_wrapped
        && (flags & !ADD_KEY_FLAG_HW_WRAPPED != 0 || matches!(spec, KeySpec::Descriptor(_)))
    {
        return Err(FsError::InvalidData);
    }
    if key_id != 0 {
        if raw_size != 0 {
            return Err(FsError::InvalidData);
        }
        // LINUX-GAP: no "fscrypt-provisioning" keys in the process
        // keyrings; a key named by ID is never found.
        return Err(FsError::NoKey);
    }
    // `fscrypt_valid_key_size`.
    let max = if hw_wrapped {
        keyring::MAX_HW_WRAPPED_KEY_SIZE
    } else {
        keyring::MAX_KEY_SIZE
    };
    if !(keyring::MIN_KEY_SIZE..=max).contains(&raw_size) {
        return Err(FsError::InvalidData);
    }
    let mut raw = zeroize::Zeroizing::new(alloc::vec![0u8; raw_size]);
    cx.read(arg + ADD_KEY_ARG_SIZE as u64, &mut raw)?;
    let uid = cx.fsuid().unwrap_or(u32::MAX);
    let spec = if hw_wrapped {
        // The inline encryption hardware derives the KDF key
        // (`EOPNOTSUPP` unless mounted `-o inlinecrypt` on a device that
        // takes wrapped keys).
        inode.keyring().add_hw_wrapped(&raw, uid)?
    } else {
        inode.keyring().add(spec, &raw, uid)?
    };
    if let KeySpec::Identifier(id) = spec {
        cx.write(arg + 8, &id)?;
    }
    Ok(0)
}

async fn remove_key(
    inode: &dyn FscryptInode,
    arg: u64,
    cx: &dyn IoctlContext,
    all_users: bool,
) -> Result<u64, FsError> {
    let mut a = [0u8; REMOVE_KEY_ARG_SIZE];
    cx.read(arg, &mut a)?;
    let spec = KeySpec::from_uapi(&a[..keyring::KEY_SPEC_SIZE])?;
    if a[44..64].iter().any(|&b| b != 0) {
        return Err(FsError::InvalidData);
    }
    if matches!(spec, KeySpec::Descriptor(_)) && !cx.capable(CAP_SYS_ADMIN) {
        return Err(FsError::PermissionDenied);
    }
    let flags = match inode.keyring().begin_remove(&spec, cx.fsuid(), all_users)? {
        RemoveStep::OtherUsers => keyring::removal::OTHER_USERS,
        RemoveStep::Lock(mk) => {
            // `inodes_remain`: try to lock them; a writeback error is
            // returned after the key's state is settled, the key staying
            // incompletely removed while some inode still uses it.
            let locked = if mk.active_inodes() > 0 {
                inode.lock_files(&mk).await
            } else {
                Ok(())
            };
            let flags = inode.keyring().finish_remove(&mk);
            locked?;
            flags
        }
    };
    cx.write(arg + 40, &flags.to_ne_bytes())?;
    Ok(0)
}

fn key_status(inode: &dyn FscryptInode, arg: u64, cx: &dyn IoctlContext) -> Result<u64, FsError> {
    let mut a = [0u8; KEY_STATUS_ARG_SIZE];
    cx.read(arg, &mut a)?;
    let spec = KeySpec::from_uapi(&a[..keyring::KEY_SPEC_SIZE])?;
    if a[40..64].iter().any(|&b| b != 0) {
        return Err(FsError::InvalidData);
    }
    let st = inode.keyring().status(&spec, cx.fsuid());
    let mut out = [0u8; KEY_STATUS_ARG_SIZE - 64];
    out[0..4].copy_from_slice(&st.status.to_ne_bytes());
    out[4..8].copy_from_slice(&st.status_flags.to_ne_bytes());
    out[8..12].copy_from_slice(&st.user_count.to_ne_bytes());
    cx.write(arg + 64, &out).map(|()| 0)
}

async fn get_nonce(
    inode: &dyn FscryptInode,
    arg: u64,
    cx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    let raw = inode.get_context().await?;
    let ctx = Context::parse(&raw)?;
    cx.write(arg, &ctx.nonce).map(|()| 0)
}
