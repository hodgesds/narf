// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 1992, 1993, 1994, 1995 Remy Card (card@masi.ibp.fr), Laboratoire MASI - Institut Blaise Pascal, Universite Pierre et Marie Curie (Paris VI)
// Copyright (C) 1991, 1992 Linus Torvalds
// Linux sources for portions of this file:
// - fs/ext4/crypto.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/ext4/crypto.c
//   Original authors: the Linux ext4 developers (the file names none)
// - fs/ext4/ioctl.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/ext4/ioctl.c
//   Original authors: Remy Card
// - fs/ext4/super.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/ext4/super.c
//   Original authors: Remy Card, Linus Torvalds, David S. Miller
// Related Linux source (v7.3-rc4): fs/ext4/ext4.h, Documentation/filesystems/fscrypt.rst,
// Documentation/filesystems/ext4/.
// Modified for NARF, 2026-12-15. The context xattr handling (`ext4_get_context`,
// `ext4_set_context`), the password salt ioctl
// (`ext4_ioctl_get_encryption_pwsalt`) and the `test_dummy_encryption`
// mount option checks follow those files.
// Linux kernel credits: see LICENSES.md.

//! ext4 encryption (`INCOMPAT_ENCRYPT`) on the volume: the superblock's
//! keyring, where an inode's encryption context lives (the xattr
//! `index 9, "c"`, which `listxattr` never shows), `EXT4_ENCRYPT_FL`, the
//! password salt, and locking the inodes of a removed key.
//!
//! The policy, key and crypto logic is `narf_filesystem::fscrypt`; this
//! is ext4's `struct fscrypt_operations`.

use narf_lib::tcb_arena::TcbArc;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::fscrypt::{fname, Context, FsParams, InodeKey, InodeKind, MasterKey, Setup};
use narf_filesystem::{FsError, PAGE_SIZE};

use super::super::superblock::{compat, incompat};
use super::xattr;
use super::Ext2Volume;

/// `EXT4_ENCRYPT_FL`: the inode is encrypted (also `FS_ENCRYPT_FL`).
pub const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;
/// `EXT4_XATTR_INDEX_ENCRYPTION`.
pub(crate) const XATTR_INDEX_ENCRYPTION: u8 = 9;
/// `EXT4_XATTR_NAME_ENCRYPTION_CONTEXT`.
pub(crate) const XATTR_NAME_CONTEXT: &[u8] = b"c";
/// `s_encrypt_pw_salt` in the superblock.
pub(crate) const SB_ENCRYPT_PW_SALT: usize = 0x258;
/// `EXT4_NAME_LEN`.
pub(crate) const NAME_MAX: usize = 255;

impl<B: BlockDevice + 'static> Ext2Volume<B> {
    /// `ext4_has_feature_encrypt`.
    pub(crate) fn encrypt_enabled(&self) -> bool {
        self.superblock.feature_incompat & incompat::ENCRYPT != 0
    }

    /// The filesystem properties fscrypt checks policies against
    /// (`ext4_cryptops`: 32-bit inode numbers, sub-block data units,
    /// stable inode numbers with the `stable_inodes` feature).
    pub(crate) fn fscrypt_params(&self) -> FsParams {
        FsParams {
            block_bits: self.block_size().trailing_zeros() as u8,
            max_file_bytes: self.max_file_size(),
            stable_inodes: self.superblock.feature_compat & compat::STABLE_INODES != 0,
            inodes_32bit: true,
            subblock_data_units: true,
            page_bits: PAGE_SIZE.trailing_zeros() as u8,
            casefolded: false,
        }
    }

    /// `SB_INLINECRYPT`: encrypted files' contents go through blk-crypto on
    /// the volume's device from now on, natively where its inline
    /// encryption profile supports the file's configuration, else through
    /// the blk-crypto fallback. Inodes already unlocked keep their keys.
    pub(crate) fn enable_inlinecrypt(&self) {
        if self.fscrypt.inline_crypt().is_none() {
            self.fscrypt
                .set_inline_crypt(Some(narf_filesystem::fscrypt::InlineCryptDev {
                    profile: self.device.crypto_profile(),
                }));
        }
    }

    /// Whether the volume can run fscrypt at all: blocks no larger than a
    /// page (a data unit is never split across folios here).
    pub(crate) fn fscrypt_usable(&self) -> bool {
        self.block_size() <= PAGE_SIZE
    }

    /// `ext4_get_context`: inode `ino`'s stored context, `NoData` when it
    /// has none.
    pub(crate) async fn crypt_context(&self, ino: u32) -> Result<Vec<u8>, FsError> {
        let st = self.xattr_load(ino).await?;
        xattr::find(&st, XATTR_INDEX_ENCRYPTION, XATTR_NAME_CONTEXT)
            .map(|e| e.value.clone())
            .ok_or(FsError::NoData)
    }

    /// `ext4_set_context`: store `ctx` for inode `ino` and set
    /// `EXT4_ENCRYPT_FL`. The caller holds `inode_update_lock`. The root
    /// directory is never encrypted (`EPERM`).
    pub(crate) async fn set_crypt_context_locked(
        &self,
        ino: u32,
        ctx: &[u8],
    ) -> Result<(), FsError> {
        if ino == super::super::EXT2_ROOT_INO {
            return Err(FsError::OperationNotPermitted);
        }
        // `ext4_set_context`: no DAX on an encrypted file.
        if self.authoritative_inode(ino).await?.flags & narf_filesystem::FS_DAX_FL != 0 {
            return Err(FsError::OperationNotSupported);
        }
        let st = self.xattr_load(ino).await?;
        let entries = xattr::with_value(
            &st,
            XATTR_INDEX_ENCRYPTION,
            XATTR_NAME_CONTEXT,
            Some(ctx.to_vec()),
        );
        self.xattr_store(ino, st, entries, None).await?;
        let mut inode = self.authoritative_inode(ino).await?;
        if inode.flags & EXT4_ENCRYPT_FL == 0 {
            inode.flags |= EXT4_ENCRYPT_FL;
            self.write_inode(ino, &inode).await?;
        }
        if let Some(node) = self.icache_get(ino) {
            node.set_cached_inode(inode);
        }
        Ok(())
    }

    /// `fscrypt_set_context` for a new inode (`ext4_set_context` with a
    /// journal handle): store `ctx` for `ino`, whose inode the caller
    /// wrote with `EXT4_ENCRYPT_FL`. `None` does nothing. The caller holds
    /// `inode_update_lock`.
    pub(crate) async fn store_new_crypt_context(
        &self,
        ino: u32,
        ctx: Option<&[u8]>,
    ) -> Result<(), FsError> {
        let Some(ctx) = ctx else {
            return Ok(());
        };
        let st = self.xattr_load(ino).await?;
        let entries = xattr::with_value(
            &st,
            XATTR_INDEX_ENCRYPTION,
            XATTR_NAME_CONTEXT,
            Some(ctx.to_vec()),
        );
        self.xattr_store(ino, st, entries, None).await
    }

    /// Undo [`Self::store_new_crypt_context`] for a create that failed
    /// after it: release an external xattr block the context may hold.
    pub(crate) async fn drop_new_crypt_context(&self, ino: u32, ctx: Option<&[u8]>) {
        if ctx.is_some() {
            let _ = self.xattr_release_on_free(ino).await;
        }
    }

    /// The unlocked key a new inode `ino` with context `ctx` gets
    /// (`fscrypt_setup_encryption_info` from `fscrypt_prepare_new_inode`).
    fn new_inode_key(
        &self,
        ino: u32,
        ctx: &[u8],
        kind: InodeKind,
    ) -> Result<Arc<InodeKey>, FsError> {
        let ctx = Context::parse(ctx)?;
        match InodeKey::setup(
            &self.fscrypt,
            &ctx,
            u64::from(ino),
            kind,
            &self.fscrypt_params(),
            &self.superblock.uuid,
            false,
        )? {
            Setup::Unlocked(key) => Ok(key),
            Setup::Locked => Err(FsError::NoKey),
        }
    }

    /// `fscrypt_prepare_symlink`: whether a `len`-byte target encrypted
    /// under `ctx` fits in one block with its length prefix and NUL.
    pub(crate) fn encrypted_symlink_fits(&self, ctx: &[u8], len: usize) -> Result<bool, FsError> {
        let policy = Context::parse(ctx)?.policy;
        Ok(fname::encrypted_len(&policy, len, self.block_size() - 3).is_some())
    }

    /// `fscrypt_encrypt_symlink`: the stored body (`le16 len ‖
    /// ciphertext`) of new symlink `ino`'s `target`; the NUL after it is
    /// the symlink writer's, as for any target.
    pub(crate) fn encrypt_symlink_target(
        &self,
        ino: u32,
        ctx: &[u8],
        target: &[u8],
    ) -> Result<Vec<u8>, FsError> {
        let key = self.new_inode_key(ino, ctx, InodeKind::Symlink)?;
        let len = key
            .encrypted_name_len(target.len(), self.block_size() - 3)
            .ok_or(FsError::NameTooLong)?;
        Ok(fname::symlink_disk(&key.encrypt_name(target, len)?))
    }

    /// `ext4_ioctl_get_encryption_pwsalt`: `s_encrypt_pw_salt`, generated
    /// and written to the superblock the first time it is asked for.
    pub(crate) async fn encrypt_pw_salt(&self) -> Result<[u8; 16], FsError> {
        let mut sb = [0u8; 1024];
        self.read_device(1024, &mut sb).await?;
        let mut salt: [u8; 16] = sb[SB_ENCRYPT_PW_SALT..SB_ENCRYPT_PW_SALT + 16]
            .try_into()
            .map_err(|_| FsError::Corrupted)?;
        if salt != [0; 16] {
            return Ok(salt);
        }
        if self.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        // `generate_random_uuid`: a version-4 UUID.
        salt = narf_filesystem::fscrypt::ioctl::new_nonce()?;
        salt[6] = (salt[6] & 0x0f) | 0x40;
        salt[8] = (salt[8] & 0x3f) | 0x80;
        let _update = self.lock_inode_updates().await?;
        self.sb_update(|b| b[SB_ENCRYPT_PW_SALT..SB_ENCRYPT_PW_SALT + 16].copy_from_slice(&salt))
            .await?;
        Ok(salt)
    }

    /// `ext4_check_test_dummy_encryption` on remount: the option may be
    /// repeated with its mount-time value, never set or changed (`EINVAL`).
    pub(crate) fn check_dummy_remount(&self, options: &str) -> Result<(), FsError> {
        match super::super::mount_opts::parse_policy(options).dummy_encryption {
            None => Ok(()),
            Some(Some(dummy)) if Some(dummy) == self.dummy_encryption => Ok(()),
            Some(_) => Err(FsError::InvalidData),
        }
    }

    /// `try_to_lock_encrypted_files`: write the filesystem back
    /// (`sync_filesystem`: a dirty inode is pinned by writeback), drop the
    /// cached dentries that pin the inodes unlocked with `mk`
    /// (`evict_dentries_for_decrypted_inodes`), then lock every one of them
    /// nothing else holds: its page cache and key go, and so does the node
    /// once this walk lets go of it. An inode still in use keeps its key;
    /// the master key's active references count it (`FILES_BUSY`), and it
    /// locks when its last holder drops it. A writeback error is returned
    /// after locking what could be locked.
    pub(crate) async fn fscrypt_lock_files(&self, mk: &Arc<MasterKey>) -> Result<(), FsError> {
        let synced = self.sync_filesystem().await;
        let nodes: Vec<_> = self
            .icache
            .lock()
            .values()
            .filter_map(|weak| weak.upgrade())
            .filter(|node| node.fscrypt_uses(mk))
            .collect();
        let targets: Vec<usize> = nodes
            .iter()
            .map(|node| TcbArc::as_ptr(node) as *const () as usize)
            .collect();
        narf_filesystem::evict_inode_dentries(&targets).await;
        let mut result = synced;
        for node in nodes {
            // The icache holds nodes weakly: this walk's reference is the
            // only one left on an inode nothing uses (Linux: `i_count`
            // dropped to zero, `fscrypt_drop_inode` evicts it).
            if TcbArc::strong_count(&node) > 1 {
                continue;
            }
            if let Err(error) = node.fscrypt_lock(mk).await {
                result = Err(error);
            }
        }
        result
    }
}
