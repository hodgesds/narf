// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2015, Google, Inc.
// Copyright (C) 2015, Motorola Mobility
// Linux sources for portions of this file:
// - fs/crypto/hooks.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/hooks.c
//   Original authors: the Linux fscrypt developers (the file names none)
// - fs/crypto/policy.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/policy.c
//   Original authors: Michael Halcrow, Jaegeuk Kim, Eric Biggers; Google, Inc.; Motorola Mobility
// - fs/crypto/fname.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/fname.c
//   Original authors: Uday Savagaonkar, Jaegeuk Kim; Google, Inc.; Motorola Mobility
// - fs/crypto/keysetup.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/crypto/keysetup.c
//   Original authors: Michael Halcrow, Ildar Muslukhov, Uday Savagaonkar; Google, Inc.
// Related Linux source (v7.3-rc4): fs/ext4/namei.c, fs/ext4/dir.c,
// Documentation/filesystems/fscrypt.rst.
// Modified for NARF, 2026-12-15. The link, rename, symlink and open rules
// (`fscrypt_prepare_link`, `__fscrypt_prepare_rename`,
// `fscrypt_get_symlink`, `fscrypt_file_open`), the permitted-context check
// (`fscrypt_has_permitted_context`), the policy a new inode inherits
// (`fscrypt_prepare_new_inode`) and the lookup / listing name translation
// (`fscrypt_setup_filename`, `fscrypt_fname_disk_to_usr`) follow those
// files. The open-time parent check and `ext4_lookup`'s context check
// added 2026-12-17.
// Linux kernel credits: see LICENSES.md.

//! fscrypt on an ext4 inode: unlocking it, the names of an encrypted
//! directory, the policy a new inode inherits, the link / rename rules,
//! and the ioctls.
//!
//! An encrypted directory's entries hold the encrypted names, padded per
//! policy; `.` and `..` stay plain. With the key a name is encrypted for a
//! lookup and decrypted for a listing. Without it a listing shows each
//! entry's no-key name and a lookup decodes one back (fscrypt.rst
//! "Access semantics"); creating, linking or renaming there is `ENOKEY`,
//! removing an entry by its no-key name is allowed. Names are the VFS's
//! `&str`: LINUX-GAP, a decrypted name that is not UTF-8 is left out of a
//! listing, as the unencrypted listing leaves such names out.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_block::BlockDevice;
use narf_filesystem::fscrypt::ioctl::{self as fsioctl, FscryptInode};
use narf_filesystem::fscrypt::{
    fname, Context, FsParams, InodeKey, InodeKind, Keyring, MasterKey, Policy, Setup,
};
use narf_filesystem::{FsError, FsFuture, IoctlContext, PAGE_SIZE};

use super::Ext2Node;
use crate::inode::Inode;
use crate::volume::fscrypt::{EXT4_ENCRYPT_FL, NAME_MAX};

/// Where an inode stands with fscrypt.
pub(crate) enum Crypt {
    /// Not encrypted.
    Plain,
    /// Encrypted, key absent.
    Locked,
    /// Encrypted and unlocked.
    Unlocked(Arc<InodeKey>),
}

/// The entry a user-supplied name designates in a directory.
enum DiskName {
    /// Exactly these on-disk bytes.
    Exact(Vec<u8>),
    /// A no-key name that hashes its ciphertext's tail.
    NoKey(fname::NokeyName),
}

fn kind_of(inode: &Inode) -> InodeKind {
    if inode.is_dir() {
        InodeKind::Directory
    } else if inode.is_symlink() {
        InodeKind::Symlink
    } else {
        InodeKind::Regular
    }
}

/// fscrypt encrypts regular files, directories and symlinks only.
fn encryptable(inode: &Inode) -> bool {
    inode.is_regular() || inode.is_dir() || inode.is_symlink()
}

impl<B: BlockDevice + 'static> Ext2Node<B> {
    /// `IS_ENCRYPTED` from the cached inode.
    pub(crate) fn is_encrypted(&self) -> bool {
        self.state
            .lock()
            .inode
            .is_some_and(|i| i.flags & EXT4_ENCRYPT_FL != 0)
    }

    /// `fscrypt_get_encryption_info`: unlock the inode if its key is
    /// present. An unsupported or corrupt context is `InvalidData`
    /// (`EINVAL`), a mode whose cipher is not registered
    /// `OperationNotSupported`.
    pub(crate) async fn crypt_state_for(&self, inode: &Inode) -> Result<Crypt, FsError> {
        if inode.flags & EXT4_ENCRYPT_FL == 0 {
            return Ok(Crypt::Plain);
        }
        if let Some(key) = self.crypt.lock().clone() {
            return Ok(Crypt::Unlocked(key));
        }
        if !self.volume.fscrypt_usable() {
            return Err(FsError::OperationNotSupported);
        }
        let raw = match self.volume.crypt_context(self.inode_no).await {
            Err(FsError::NoData) => return Err(FsError::InvalidData),
            other => other?,
        };
        let ctx = Context::parse(&raw)?;
        let setup = InodeKey::setup(
            &self.volume.fscrypt,
            &ctx,
            u64::from(self.inode_no),
            kind_of(inode),
            &self.volume.fscrypt_params(),
            &self.volume.superblock.uuid,
            false,
        )?;
        Ok(match setup {
            Setup::Unlocked(key) => Crypt::Unlocked(self.crypt.lock().get_or_insert(key).clone()),
            Setup::Locked => Crypt::Locked,
        })
    }

    pub(crate) async fn crypt_state(&self) -> Result<Crypt, FsError> {
        let inode = self.load_inode().await?;
        self.crypt_state_for(&inode).await
    }

    /// The key file contents are encrypted with: `None` for an
    /// unencrypted inode, `NoKey` (`ENOKEY`) for a locked one.
    pub(crate) async fn contents_key(&self) -> Result<Option<Arc<InodeKey>>, FsError> {
        if !self.is_encrypted() && self.crypt.lock().is_none() {
            // The cached inode decides; a node whose inode is not cached
            // yet loads it below.
            if self.state.lock().inode.is_some() {
                return Ok(None);
            }
        }
        match self.crypt_state().await? {
            Crypt::Plain => Ok(None),
            Crypt::Unlocked(key) => Ok(Some(key)),
            Crypt::Locked => Err(FsError::NoKey),
        }
    }

    /// `fscrypt_require_key` for a directory about to gain an entry.
    async fn require_key(&self) -> Result<Option<Arc<InodeKey>>, FsError> {
        self.contents_key().await
    }

    /// Whether `mk` unlocked this inode.
    pub(crate) fn fscrypt_uses(&self, mk: &Arc<MasterKey>) -> bool {
        self.crypt
            .lock()
            .as_ref()
            .is_some_and(|key| Arc::ptr_eq(&key.master, mk))
    }

    /// Lock this inode if `mk` unlocked it (`evict` of a decrypted inode
    /// after `FS_IOC_REMOVE_ENCRYPTION_KEY`, called only for an inode
    /// nothing uses): its dirty pages are written with the key still
    /// held, then every cached plaintext page and the key itself go.
    pub(crate) async fn fscrypt_lock(&self, mk: &Arc<MasterKey>) -> Result<(), FsError> {
        let held = self
            .crypt
            .lock()
            .as_ref()
            .is_some_and(|key| Arc::ptr_eq(&key.master, mk));
        if !held {
            return Ok(());
        }
        let end_page = u64::MAX / PAGE_SIZE as u64;
        let written = self.write_back_dirty(0, end_page).await;
        let unmapped = narf_filesystem::unmap_mapping_range(self, 0);
        self.mapping.remove_range(0, end_page);
        *self.crypt.lock() = None;
        written.and(unmapped)
    }

    // ── names ───────────────────────────────────────────────────────

    /// `fscrypt_setup_filename(lookup = true)` for `name` in this
    /// directory.
    fn disk_name(name: &str, crypt: &Crypt) -> Result<DiskName, FsError> {
        if matches!(name, "." | "..") {
            return Ok(DiskName::Exact(name.as_bytes().to_vec()));
        }
        match crypt {
            Crypt::Plain => Ok(DiskName::Exact(name.as_bytes().to_vec())),
            Crypt::Unlocked(key) => {
                let len = key
                    .encrypted_name_len(name.len(), NAME_MAX)
                    .ok_or(FsError::NameTooLong)?;
                Ok(DiskName::Exact(key.encrypt_name(name.as_bytes(), len)?))
            }
            Crypt::Locked => {
                let nokey = fname::decode_nokey_name(name.as_bytes()).ok_or(FsError::NotFound)?;
                Ok(match nokey.disk_name.clone() {
                    Some(exact) => DiskName::Exact(exact),
                    None => DiskName::NoKey(nokey),
                })
            }
        }
    }

    /// The entry `name` names in this directory: its on-disk name, inode
    /// number and file type. With the key or without, as fscrypt allows
    /// lookups both ways.
    ///
    /// No lock is held (Linux holds the directory's `i_rwsem` shared): a
    /// lookup a change to this directory overlapped is made again
    /// (`Ext2Volume::dir_read`). Not to be called with `inode_update_lock`
    /// held: the changes under it look names up with `dir_lookup`.
    pub(crate) async fn find_entry(&self, name: &str) -> Result<(Vec<u8>, u32, u8), FsError> {
        self.volume
            .dir_read(self.inode_no, || self.find_entry_once(name))
            .await
    }

    /// The entry for `name` and its inode, both read with no change to this
    /// directory in between. Linux's `ext4_lookup` holds the directory's
    /// `i_rwsem` from finding the name to `iget`; without that, an unlink
    /// in between leaves the number free, or naming another file.
    pub(crate) async fn find_child(
        &self,
        name: &str,
    ) -> Result<(TcbArc<Ext2Node<B>>, u8), FsError> {
        let (ino, ftype, child) = self
            .volume
            .dir_read(self.inode_no, || async {
                let (_, ino, ftype) = self.find_entry_once(name).await?;
                Ok((ino, ftype, self.volume.iget_unrecorded(ino).await))
            })
            .await?;
        Ok((self.volume.record_bad_inode(ino, child).await?, ftype))
    }

    /// [`Self::find_entry`], once, whatever changes meanwhile.
    async fn find_entry_once(&self, name: &str) -> Result<(Vec<u8>, u32, u8), FsError> {
        let inode = self.load_inode().await?;
        #[cfg(feature = "test-hooks")]
        crate::volume::dir_seq::test_hooks::dir_read_pause_point(self.inode_no).await;
        let crypt = self.crypt_state_for(&inode).await?;
        match Self::disk_name(name, &crypt)? {
            DiskName::Exact(bytes) => {
                let (ino, ft) = self
                    .volume
                    .dir_lookup(self.inode_no, &inode, &bytes)
                    .await?;
                Ok((bytes, ino, ft))
            }
            DiskName::NoKey(nokey) => {
                let mut found = None;
                self.walk_dir_raw_from(&inode, 0, |raw, ino, ft, _| {
                    if ino != 0 && nokey.matches(raw) {
                        found = Some((raw.to_vec(), ino, ft));
                        return false;
                    }
                    true
                })
                .await?;
                found.ok_or(FsError::NotFound)
            }
        }
    }

    /// `fscrypt_fname_disk_to_usr`: what a listing of this directory shows
    /// for on-disk name `raw` with dirhash `hash`. `None` leaves the entry
    /// out (a name that is not UTF-8).
    pub(crate) fn user_name(
        crypt: &Crypt,
        raw: &[u8],
        hash: (u32, u32),
    ) -> Result<Option<String>, FsError> {
        if raw == b"." || raw == b".." {
            return Ok(Some(String::from(if raw.len() == 1 { "." } else { ".." })));
        }
        match crypt {
            Crypt::Plain => Ok(core::str::from_utf8(raw).ok().map(String::from)),
            Crypt::Unlocked(key) => {
                let plain = key.decrypt_name(raw)?;
                if plain.is_empty() {
                    return Err(FsError::Corrupted);
                }
                Ok(String::from_utf8(plain).ok())
            }
            Crypt::Locked => Ok(Some(fname::nokey_name(hash.0, hash.1, raw))),
        }
    }

    /// The on-disk name and fscrypt context for a new inode named `name`
    /// in this directory (`fscrypt_prepare_new_inode` +
    /// `fscrypt_setup_filename(lookup = false)`): an encrypted directory
    /// needs its key and passes its policy on, with a fresh nonce, to a new
    /// regular file, directory or symlink; an unencrypted one passes the
    /// `test_dummy_encryption` policy on when the mount has it.
    pub(crate) async fn new_entry(
        &self,
        name: &str,
        new_inode_encryptable: bool,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), FsError> {
        match self.require_key().await? {
            Some(key) => {
                // `fscrypt_prepare_new_inode`: the new inode's key comes
                // from the master key, gone from a busy directory whose key
                // is incompletely removed (`-ENOKEY`).
                if new_inode_encryptable && !key.master.present() {
                    return Err(FsError::NoKey);
                }
                let len = key
                    .encrypted_name_len(name.len(), NAME_MAX)
                    .ok_or(FsError::NameTooLong)?;
                let disk = key.encrypt_name(name.as_bytes(), len)?;
                let ctx = new_inode_encryptable
                    .then(|| fsioctl::new_nonce().map(|n| key.policy.context(n).to_bytes()))
                    .transpose()?;
                Ok((disk, ctx))
            }
            None => {
                let ctx = match self.volume.dummy_encryption {
                    Some(dummy) if new_inode_encryptable => {
                        let policy = dummy.policy(&self.volume.fscrypt)?;
                        Some(policy.context(fsioctl::new_nonce()?).to_bytes())
                    }
                    _ => None,
                };
                Ok((name.as_bytes().to_vec(), ctx))
            }
        }
    }

    /// The fscrypt context of a new regular file of this directory that has
    /// no name (`fscrypt_prepare_new_inode`), as [`Self::new_entry`] makes one
    /// for a file with a name.
    pub(crate) async fn unnamed_context(&self) -> Result<Option<Vec<u8>>, FsError> {
        self.new_entry("t", true).await.map(|(_, ctx)| ctx)
    }

    /// [`Self::has_permitted_context`] for inode `child_ino` as it is on
    /// disk (link and rename targets).
    async fn permits_child(&self, child_ino: u32) -> Result<bool, FsError> {
        let child = self.volume.authoritative_inode(child_ino).await?;
        self.has_permitted_context(child_ino, &child).await
    }

    /// The policy in inode `ino`'s context (`fscrypt_get_policy`): `NoData`
    /// without one, `InvalidData` for one fscrypt does not recognize.
    async fn policy_of(&self, ino: u32) -> Result<Policy, FsError> {
        let raw = self.volume.crypt_context(ino).await?;
        Ok(Context::parse(&raw)?.policy)
    }

    /// `fscrypt_has_permitted_context(self, child)` for inode `child_ino`
    /// (`child`): under an encrypted directory, a regular file, directory
    /// or symlink must be encrypted with the directory's policy. The
    /// policies are compared from the two contexts, so neither key is
    /// needed (the policy a key was set up with is its context's); two
    /// contexts fscrypt does not recognize are allowed, any other failure
    /// to read one is not.
    pub(crate) async fn has_permitted_context(
        &self,
        child_ino: u32,
        child: &Inode,
    ) -> Result<bool, FsError> {
        if !encryptable(child) {
            return Ok(true);
        }
        if self.load_inode().await?.flags & EXT4_ENCRYPT_FL == 0 {
            return Ok(true);
        }
        if child.flags & EXT4_ENCRYPT_FL == 0 {
            return Ok(false);
        }
        let parent = self.policy_of(self.inode_no).await;
        let child = self.policy_of(child_ino).await;
        Ok(match (parent, child) {
            (Err(FsError::InvalidData), Err(FsError::InvalidData)) => true,
            (Ok(parent), Ok(child)) => parent == child,
            _ => false,
        })
    }

    /// `ext4_lookup`'s "Inconsistent encryption contexts" refusal: a
    /// directory or symlink found in an encrypted directory must carry its
    /// policy (`EPERM`). A regular file is checked when it is opened
    /// ([`Self::file_open_check`]).
    pub(crate) async fn check_lookup_child(&self, child: &Ext2Node<B>) -> Result<(), FsError> {
        let inode = child.load_inode().await?;
        if !(inode.is_dir() || inode.is_symlink()) {
            return Ok(());
        }
        if self.has_permitted_context(child.inode_no, &inode).await? {
            Ok(())
        } else {
            Err(FsError::OperationNotPermitted)
        }
    }

    /// `fscrypt_file_open` for `child` opened through this directory:
    /// a regular file's own key first (`fscrypt_require_key`, `ENOKEY`),
    /// then the permitted-context check (`EPERM`).
    pub(crate) async fn file_open_check(&self, child: &Ext2Node<B>) -> Result<(), FsError> {
        let inode = child.load_inode().await?;
        if !inode.is_regular() {
            return Ok(());
        }
        child.contents_key().await?;
        if self.has_permitted_context(child.inode_no, &inode).await? {
            Ok(())
        } else {
            Err(FsError::OperationNotPermitted)
        }
    }

    /// Whether this directory's cached inode shows it unencrypted, the
    /// cheap test that lets an open skip [`Self::file_open_check`] (Linux
    /// tests the parent's `IS_ENCRYPTED` under RCU first).
    pub(crate) fn known_unencrypted(&self) -> bool {
        self.state
            .lock()
            .inode
            .is_some_and(|i| i.flags & EXT4_ENCRYPT_FL == 0)
    }

    /// `fscrypt_prepare_link`: the on-disk name for linking inode `target`
    /// here as `name`. `NoKey` without this directory's key, `CrossDevice`
    /// (`EXDEV`) when `target` does not carry its policy.
    pub(crate) async fn prepare_link(&self, target: u32, name: &str) -> Result<Vec<u8>, FsError> {
        let (disk, _) = self.new_entry(name, false).await?;
        if !self.permits_child(target).await? {
            return Err(FsError::CrossDevice);
        }
        Ok(disk)
    }

    /// `fscrypt_prepare_rename` with this directory the source: the
    /// on-disk old name, and the new name in `new_dir`. Both directories
    /// need their keys; a move into another encrypted directory needs the
    /// moved inode to carry its policy (`EXDEV`).
    pub(crate) async fn prepare_rename(
        &self,
        old_name: &str,
        new_dir: &Ext2Node<B>,
        new_name: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), FsError> {
        self.require_key().await?;
        let (old_disk, ino, _) = self.find_entry(old_name).await?;
        let (new_disk, _) = new_dir.new_entry(new_name, false).await?;
        if new_dir.inode_no != self.inode_no && !new_dir.permits_child(ino).await? {
            return Err(FsError::CrossDevice);
        }
        Ok((old_disk, new_disk))
    }

    /// [`Self::prepare_rename`] for `RENAME_EXCHANGE`: the on-disk names of two
    /// entries that are there. Each inode goes to the other directory, so each
    /// must carry the policy of the one it goes to.
    pub(crate) async fn prepare_exchange(
        &self,
        old_name: &str,
        new_dir: &Ext2Node<B>,
        new_name: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), FsError> {
        self.require_key().await?;
        new_dir.require_key().await?;
        let (old_disk, old_ino, _) = self.find_entry(old_name).await?;
        let (new_disk, new_ino, _) = new_dir.find_entry(new_name).await?;
        if new_dir.inode_no != self.inode_no
            && !(new_dir.permits_child(old_ino).await? && self.permits_child(new_ino).await?)
        {
            return Err(FsError::CrossDevice);
        }
        Ok((old_disk, new_disk))
    }

    /// The target of an encrypted symlink (`fscrypt_get_symlink`): the
    /// plaintext with the key, its no-key name without.
    pub(crate) async fn symlink_target(&self, inode: &Inode) -> Result<Vec<u8>, FsError> {
        let crypt = self.crypt_state_for(inode).await?;
        if matches!(crypt, Crypt::Plain) {
            return self.volume.read_symlink_target(inode).await;
        }
        let body = self.volume.read_symlink_body(inode, false).await?;
        let ct =
            fname::symlink_ciphertext(&body, self.volume.block_size()).ok_or(FsError::Corrupted)?;
        match crypt {
            Crypt::Unlocked(key) => {
                let plain = key.decrypt_name(ct)?;
                if plain.is_empty() {
                    return Err(FsError::Corrupted);
                }
                Ok(plain)
            }
            _ => Ok(fname::nokey_name(0, 0, ct).into_bytes()),
        }
    }

    /// The fscrypt ioctls on this inode, `None` for any other command.
    pub(crate) async fn fscrypt_ioctl(
        &self,
        cmd: u32,
        arg: u64,
        context: &dyn IoctlContext,
    ) -> Option<Result<u64, FsError>> {
        if !fsioctl::is_fscrypt_ioctl(cmd) {
            return None;
        }
        // Load the inode first: the trait's accessors read the cache.
        if let Err(error) = self.load_inode().await {
            return Some(Err(error));
        }
        fsioctl::ioctl(self, cmd, arg, context).await
    }
}

impl<B: BlockDevice + 'static> FscryptInode for Ext2Node<B> {
    fn keyring(&self) -> &Keyring {
        &self.volume.fscrypt
    }

    fn encryption_enabled(&self) -> bool {
        self.volume.encrypt_enabled()
    }

    fn read_only(&self) -> bool {
        self.volume.is_read_only()
    }

    fn is_dir(&self) -> bool {
        self.state.lock().inode.is_some_and(|i| i.is_dir())
    }

    fn owner(&self) -> (u32, u32) {
        self.state
            .lock()
            .inode
            .map_or((u32::MAX, u32::MAX), |i| (i.uid, i.gid))
    }

    fn fs_params(&self) -> FsParams {
        self.volume.fscrypt_params()
    }

    fn is_encrypted(&self) -> bool {
        Ext2Node::is_encrypted(self)
    }

    fn get_context(&self) -> FsFuture<'_, Vec<u8>> {
        Box::pin(self.volume.crypt_context(self.inode_no))
    }

    fn empty_dir(&self) -> FsFuture<'_, bool> {
        Box::pin(async move {
            let inode = self.load_inode().await?;
            self.volume.dir_is_empty(self.inode_no, &inode).await
        })
    }

    fn set_context(&self, ctx: Vec<u8>) -> FsFuture<'_, ()> {
        Box::pin(async move {
            let ctx = &ctx;
            self.volume
                .retry_alloc(|| async move {
                    let _update = self.volume.lock_inode_updates().await?;
                    self.volume
                        .set_crypt_context_locked(self.inode_no, ctx)
                        .await
                })
                .await
        })
    }

    fn pwsalt(&self) -> FsFuture<'_, [u8; 16]> {
        Box::pin(self.volume.encrypt_pw_salt())
    }

    fn lock_files<'a>(&'a self, mk: &'a Arc<MasterKey>) -> FsFuture<'a, ()> {
        Box::pin(self.volume.fscrypt_lock_files(mk))
    }
}
