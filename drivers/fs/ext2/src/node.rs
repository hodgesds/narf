// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ext2 node — `FileOps` + `DirOps` implementation.
//!
//! Clean-room implementation. Directory walking, inode-to-stat
//! translation, and the read-side block-pointer walk all derived
//! strictly from the public references below — no GPL Linux
//! `fs/ext2/*`, GRUB, e2fsprogs, or BSD ext2 sources were consulted
//! while writing this file.
//!
//! References:
//! - Card, Ts'o, Tweedie. _Design and Implementation of the Second
//!   Extended Filesystem_, §"Inodes", §"Directories".
//!   <https://web.mit.edu/tytso/www/linux/ext2intro.html>
//! - Rusling, _The Second Extended File System: Internal Layout_.
//! - OSDev Wiki, "Ext2 — Inode Data Structure", "Ext2 — Directory
//!   Entry": <https://wiki.osdev.org/Ext2>
//!
//! Write support: `write` + `truncate` are landed on the FileOps
//! side, backed by `volume::write_inode_data` /
//! `volume::truncate_inode` (which sit on the §"Block Allocation"
//! bitmap allocator — see `volume.rs::alloc_block` /
//! `alloc_inode`). The legacy 12-direct + indirect block pointer
//! path is implemented, and ext4 extent trees grow, convert unwritten
//! extents and free through `volume::extent_write`.
//!
//! Directory-mutation surface (create / mkdir / unlink / rmdir /
//! rename / symlink) is implemented in `dir_mut.rs` and dispatched
//! through here. HTREE read decoding lives in `htree.rs`; HTREE
//! write (leaf split + rebalance on insert) is deferred — new
//! dirents land at the tail via the linear walker.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbWeak;

use narf_block::BlockDevice;
use narf_filesystem::page_cache::wait_for_folio;
use narf_filesystem::writeback::dirty_throttle::balance_dirty_pages_ratelimited;
use narf_filesystem::writeback::{
    self, InodeWritebackOps, WbInode, WritebackControl, I_DIRTY_DATASYNC, I_DIRTY_SYNC,
};
use narf_filesystem::{
    DirEntry as VfsDirEntry, DirOps, FileFolio, FileMapping, FileOps, FileType, FsError, FsFuture,
    FsIoctlReply, Mode, NewDirAttrs, ReaddirEntry, Stat, WritebackFolio, DIR_POS_FIRST, PAGE_SIZE,
};
use narf_lib::sync::IrqSafeSpinLock;

use super::dir::{check_dir_entry, for_each_entry_checked, ftype};
use super::dir_mut::RenameOpts;
use super::inode::{Inode, S_IFMT};
use super::superblock::compat;
use super::volume::Ext2Volume;

mod fscrypt;
use fscrypt::Crypt;

/// The most one hold of the volume's update lock copies into the page cache
/// in `write(2)`, after which the writer is throttled against the dirty
/// limits before it goes on: 256 pages.
const WRITE_RUN: usize = 256 * PAGE_SIZE;

#[derive(Debug, Copy, Clone)]
pub struct Ext2NodeState {
    pub inode_no: u32,
    pub stat: Stat,
    /// Cached inode bytes, populated by lookup or lazily on first I/O and
    /// refreshed after every data or metadata mutation.
    pub inode: Option<Inode>,
}

/// The in-memory inode of one ext2 inode. Only ever constructed by the
/// volume's inode cache (`Ext2Volume::iget`), so there is at most one live
/// node per on-disk inode and every path to the file shares it.
#[derive(Debug)]
pub struct Ext2Node<B: BlockDevice + 'static> {
    pub volume: TcbArc<Ext2Volume<B>>,
    pub(crate) inode_no: u32,
    /// This node's own `TcbArc`, for handing out `TcbArc<dyn …>` views of it
    /// (`as_dir`) without minting a second node.
    self_weak: TcbWeak<Ext2Node<B>>,
    pub state: IrqSafeSpinLock<Ext2NodeState>,
    /// This inode's page cache (Linux `inode->i_mapping`). Regular-file
    /// `read`, `write` and `truncate` all go through it, so every holder of
    /// the inode sees one copy of each file page. Keyed by this node's
    /// incarnation as well as the inode number, so a freed-and-reused inode
    /// number can never alias a still-live node's pages.
    mapping: FileMapping,
    /// The inode's writeback state (Linux `i_state`, `dirtied_when` and its
    /// place on the superblock's dirty-inode lists). `mapping` is built over
    /// it, so dirtying a page dirties the inode.
    wb: TcbArc<WbInode>,
    /// The bytes of this inode the running transaction's ordered-data list
    /// holds (`jbd2_inode`'s `i_dirty_start..=i_dirty_end`), or `None`
    /// while it is not on the list (`Ext2Volume::ordered_add`).
    ordered: IrqSafeSpinLock<Option<(u64, u64)>>,
    /// The last journal transaction that changed this inode (`i_sync_tid`),
    /// and the last that changed what its data reads back as: size, block
    /// map, an extent's written state (`i_datasync_tid`). `fsync` and
    /// `fdatasync` wait for that one transaction only.
    sync_tid: core::sync::atomic::AtomicU32,
    datasync_tid: core::sync::atomic::AtomicU32,
    /// Block-map changes recorded against this inode
    /// ([`Self::note_transaction`] with `datasync`).
    remaps: core::sync::atomic::AtomicU64,
    /// Its last link went while this node was live (Linux: `i_nlink == 0`
    /// with references outstanding). The inode and its blocks are released
    /// when the node drops, not at unlink.
    orphaned: core::sync::atomic::AtomicBool,
    /// It never had a link and may get one (Linux `I_LINKABLE`): made by
    /// `O_TMPFILE` without `O_EXCL`.
    pub(crate) linkable: core::sync::atomic::AtomicBool,
    /// An active swap area (Linux `S_SWAPFILE`): its data must not change and
    /// its blocks must stay. Set under the volume's inode-update lock, which
    /// every such change holds, but for a store through a mapping, which
    /// tests this at the fault that makes the page writable.
    swapfile: core::sync::atomic::AtomicBool,
    /// An encrypted inode's key once unlocked (`i_crypt_info`); `None`
    /// while locked or for an unencrypted inode. See [`fscrypt`].
    crypt: IrqSafeSpinLock<Option<Arc<narf_filesystem::fscrypt::InodeKey>>>,
    /// A FIFO's buffer (`i_pipe`), made at the first open. One node per
    /// inode, so every opener meets on it.
    fifo: IrqSafeSpinLock<Option<Arc<narf_filesystem::fifo::FifoShared>>>,
}

impl<B: BlockDevice + 'static> Drop for Ext2Node<B> {
    fn drop(&mut self) {
        self.volume.icache_evict(self.inode_no, self as *const Self);
        // `iput_final` -> `ext2_evict_inode`: an unlinked inode is released
        // with its last reference. Dropping cannot do I/O, so hand it to the
        // volume, which releases it under the next inode update.
        if self.orphaned.load(core::sync::atomic::Ordering::Acquire) {
            // The cached inode goes with it: a write after unlink defers
            // its inode to writeback, so the release must free this block
            // map, not the stale disk copy.
            self.volume
                .queue_orphan(self.inode_no, self.state.lock().inode);
        }
        // `evict` -> `inode_io_list_del` + `truncate_inode_pages_final`: the
        // in-memory inode leaves the writeback lists and its pages go with
        // it. A linked inode with dirty pages never gets here: writeback
        // holds its node until they are written.
        self.wb.evict();
    }
}

impl<B: BlockDevice + 'static> Ext2Node<B> {
    /// Build the cache's node for `inode_no`. Called by `Ext2Volume` under
    /// its icache lock; nothing else may construct a node.
    pub(crate) fn new_cached(
        volume: TcbArc<Ext2Volume<B>>,
        inode_no: u32,
        inode: Inode,
    ) -> TcbArc<Self> {
        TcbArc::new_cyclic(|self_weak: &TcbWeak<Self>| {
            let ops: TcbWeak<dyn InodeWritebackOps> = self_weak.clone();
            let wb = volume.new_wb_inode(inode_no, ops);
            // `ext4_iget`: an inode read in may have changed in the running
            // transaction under a node since dropped, so it starts out
            // waiting for that one.
            let tid = volume.journal_running_tid();
            Self {
                inode_no,
                self_weak: self_weak.clone(),
                mapping: FileMapping::with_host(wb.clone()),
                wb,
                ordered: IrqSafeSpinLock::new(None),
                sync_tid: core::sync::atomic::AtomicU32::new(tid),
                datasync_tid: core::sync::atomic::AtomicU32::new(tid),
                remaps: core::sync::atomic::AtomicU64::new(0),
                orphaned: core::sync::atomic::AtomicBool::new(false),
                linkable: core::sync::atomic::AtomicBool::new(false),
                swapfile: core::sync::atomic::AtomicBool::new(false),
                crypt: IrqSafeSpinLock::new(None),
                fifo: IrqSafeSpinLock::new(None),
                state: IrqSafeSpinLock::new(Ext2NodeState {
                    inode_no,
                    stat: Self::stat_from_inode(&volume, &inode),
                    inode: Some(inode),
                }),
                volume,
            }
        })
    }

    /// `ext4_update_inode_fsync_trans`: this inode changed in transaction
    /// `tid`, after the change landed in it; `datasync` when the change is
    /// one `fdatasync` must make durable.
    pub(crate) fn note_transaction(&self, tid: u32, datasync: bool) {
        use core::sync::atomic::Ordering;
        // Only forward: tids wrap, so compare as jbd2's `tid_gt` does.
        let raise = |slot: &core::sync::atomic::AtomicU32| {
            let _ = slot.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |held| {
                ((tid.wrapping_sub(held) as i32) > 0).then_some(tid)
            });
        };
        raise(&self.sync_tid);
        if datasync {
            raise(&self.datasync_tid);
            self.remaps.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// How many block-map changes have been recorded against this inode.
    pub(crate) fn remaps(&self) -> u64 {
        self.remaps.load(core::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the inode's release waits for this node's drop.
    pub(crate) fn is_orphaned(&self) -> bool {
        self.orphaned.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Defer this inode's release to the drop of the node (see `orphaned`).
    pub(crate) fn mark_orphaned(&self) {
        self.orphaned
            .store(true, core::sync::atomic::Ordering::Release);
        // `generic_drop_inode`: with no link left the inode is evicted at
        // its last reference, dirty pages and all, so writeback stops
        // keeping the node.
        self.wb.clear_nlink();
    }

    /// The inode has its first link: it stays when the node drops.
    pub(crate) fn mark_linked(&self) {
        use core::sync::atomic::Ordering;
        self.orphaned.store(false, Ordering::Release);
        self.linkable.store(false, Ordering::Release);
        self.wb.restore_nlink();
    }

    /// The cached inode, if loaded. It is authoritative over the disk
    /// copy, which a deferred (writeback) inode is legitimately ahead of.
    pub(crate) fn cached_inode(&self) -> Option<Inode> {
        self.state.lock().inode
    }

    /// Take over the block map of `inode`, ahead of the inode's own write.
    pub(crate) fn set_cached_map(&self, inode: &Inode) {
        if let Some(cached) = self.state.lock().inode.as_mut() {
            cached.block = inode.block;
        }
    }

    /// Replace the cached inode with what was just written to disk. Called
    /// by the volume's inode write funnel for every inode write.
    pub(crate) fn set_cached_inode(&self, inode: Inode) {
        let stat = Self::stat_from_inode(&self.volume, &inode);
        let mut state = self.state.lock();
        state.inode = Some(inode);
        state.stat = stat;
    }

    /// The inode number of `new_dir`, which must be a directory of this volume.
    fn rename_target(&self, new_dir: &dyn DirOps) -> Result<u32, FsError> {
        let (volume_id, _, new_parent) = new_dir.dcache_identity();
        if volume_id != TcbArc::as_ptr(&self.volume) as *const () as usize {
            return Err(FsError::Unsupported);
        }
        u32::try_from(new_parent).map_err(|_| FsError::InvalidData)
    }

    /// Move `old_name` to `new_name` in `new_dir`, a directory of this volume.
    async fn rename_into(
        &self,
        old_name: &str,
        new_dir: &dyn DirOps,
        new_name: &str,
        opts: RenameOpts,
    ) -> Result<(), FsError> {
        let new_parent = self.rename_target(new_dir)?;
        let _old_mutation = narf_filesystem::begin_path_mutation(self, &[old_name]);
        let _new_mutation = narf_filesystem::begin_path_mutation(new_dir, &[new_name]);
        let old_parent = self.state.lock().inode_no;
        let new_node = self.volume.iget(new_parent).await?;
        let (old_disk, new_disk) = self.prepare_rename(old_name, &new_node, new_name).await?;
        // RENAME_NOREPLACE is decided under the update lock: a look here,
        // before it, missed a name created in between and the rename
        // replaced it.
        self.volume
            .dir_rename_with((old_parent, &old_disk), (new_parent, &new_disk), opts)
            .await
    }

    /// Exchange `old_name` with `new_name` in `new_dir`, a directory of this
    /// volume.
    async fn exchange_with(
        &self,
        old_name: &str,
        new_dir: &dyn DirOps,
        new_name: &str,
    ) -> Result<(), FsError> {
        let new_parent = self.rename_target(new_dir)?;
        let _old_mutation = narf_filesystem::begin_path_mutation(self, &[old_name]);
        let _new_mutation = narf_filesystem::begin_path_mutation(new_dir, &[new_name]);
        let old_parent = self.state.lock().inode_no;
        let new_node = self.volume.iget(new_parent).await?;
        let (old_disk, new_disk) = self.prepare_exchange(old_name, &new_node, new_name).await?;
        self.volume
            .dir_exchange((old_parent, &old_disk), (new_parent, &new_disk))
            .await
    }

    fn create_leaf<'a>(
        &'a self,
        name: &'a str,
        inode: Inode,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let parent = self.state.lock().inode_no;
            let (disk, ctx) = self.new_entry(name, inode.is_regular()).await?;
            let node = self
                .volume
                .dir_create_leaf(parent, &disk, inode, uid, gid, ctx.as_deref())
                .await?;
            Ok(node as TcbArc<dyn FileOps>)
        })
    }

    fn inode_file_type(inode: &Inode) -> FileType {
        if inode.is_dir() {
            FileType::Dir
        } else if inode.is_socket() {
            FileType::Socket
        } else if inode.is_symlink() {
            FileType::Symlink
        } else if inode.is_char_device() {
            FileType::Special
        } else if inode.is_block_device() {
            FileType::Block
        } else if inode.is_fifo() {
            FileType::Fifo
        } else {
            FileType::File
        }
    }

    /// Translate an on-disk inode into a VFS `Stat`. Block count is
    /// reported in 512-byte sectors (matching `i_blocks`).
    fn stat_from_inode(volume: &Ext2Volume<B>, inode: &Inode) -> Stat {
        let _ = volume;
        Stat {
            size: inode.size,
            blocks: inode.blocks,
            mode: Mode {
                file_type: Self::inode_file_type(inode),
                perms: inode.mode & 0o7777,
            },
            // Report the on-disk `i_mtime` (wall-clock seconds since the epoch),
            // not a hardcoded 0 (which made every ext2 file claim mtime 1970 and
            // broke `ls -l`, `make`, `git`, `tar`, and any autoload/cache that
            // keys on mtime). The ns→cycles→ns round trip is NOT exact, so the
            // precise value (with ext4's nanoseconds) travels in
            // `InodeAttrs::mtime_ns`, which `stat`/`statx` prefer.
            mtime_cycles: narf_filesystem::wall_ns_to_cycles(inode.mtime_ns()),
        }
    }

    /// Give the inode named `old_name` in directory `old_parent` a second
    /// name `new_name` in directory `new_parent` (same volume).
    async fn hardlink_into(
        &self,
        old_parent: u32,
        old_name: &str,
        new_parent: u32,
        new_name: &str,
    ) -> Result<(), FsError> {
        debug_assert_eq!(old_parent, self.inode_no);
        // Held until the link is made: an unlink meanwhile leaves the inode
        // with no links, never freed or another file's.
        let (node, _) = self.find_child(old_name).await?;
        let target = node.inode_no;
        let new_dir = if new_parent == self.inode_no {
            None
        } else {
            Some(self.volume.iget(new_parent).await?)
        };
        let new_disk = new_dir
            .as_deref()
            .unwrap_or(self)
            .prepare_link(target, new_name)
            .await?;
        self.volume
            .dir_hardlink(new_parent, &new_disk, target)
            .await
    }

    /// `InodeAttrs` for this node from the cached on-disk inode: device plus
    /// exact atime/ctime/mtime, nanoseconds included. Nodes come out of
    /// `iget` with their inode cached; an uncached one reports device only
    /// and the stat path falls back to `Stat`.
    fn attrs_from_cache(&self) -> narf_filesystem::InodeAttrs {
        let inode = self.state.lock().inode;
        narf_filesystem::InodeAttrs {
            dev: self.volume.dev,
            atime_ns: inode.map_or(0, |i| i.atime_ns()),
            ctime_ns: inode.map_or(0, |i| i.ctime_ns()),
            mtime_ns: inode.map_or(0, |i| i.mtime_ns()),
            has_times: inode.is_some(),
            // `ext4_iget` → `set_nlink(i_links_count)`: 0 for an unlinked
            // file still open, 1 for a directory past `dir_nlink`'s limit.
            nlink: inode.map_or(0, |i| u32::from(i.links_count)),
            tracked: inode.is_some(),
            flags: inode.map(|i| i.user_flags()),
            statx_flags: super::fileattr::STATX,
        }
    }

    /// Lazily fetch + cache the inode from disk.
    pub(crate) async fn load_inode(&self) -> Result<Inode, FsError> {
        let cached = self.state.lock().inode;
        if let Some(i) = cached {
            return Ok(i);
        }
        let ino_no = self.state.lock().inode_no;
        let inode = self.volume.read_inode(ino_no).await?;
        {
            let mut g = self.state.lock();
            g.inode = Some(inode);
            g.stat = Self::stat_from_inode(&self.volume, &inode);
        }
        Ok(inode)
    }

    /// Read `dst.len()` bytes of a DIRECTORY's blocks starting at `offset`,
    /// through the block-device mapping where directory blocks live (they
    /// are rewritten by `dir_mut` with block writes, which invalidate
    /// exactly that mapping). Regular-file data goes through the inode's
    /// page cache instead (`read_file`). Stops short of `dst.len()` only at
    /// EOF; holes read as zero.
    async fn read_inode_at(
        &self,
        inode: &Inode,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, FsError> {
        let size = inode.size;
        if offset >= size {
            return Ok(0);
        }
        let bs = self.volume.block_size() as u64;
        let mut to_read = core::cmp::min(dst.len() as u64, size - offset);
        let mut total: usize = 0;
        let mut cursor = offset;

        while to_read > 0 {
            let logical = cursor / bs;
            let in_block = (cursor % bs) as usize;
            let chunk = core::cmp::min(to_read as usize, bs as usize - in_block);

            let physical = self.volume.map_block(inode, logical).await?;
            if physical == 0 {
                // Hole — zero-fill the destination range.
                for b in dst[total..total + chunk].iter_mut() {
                    *b = 0;
                }
            } else if in_block == 0 && chunk == bs as usize {
                // mmap materialization normally asks for one aligned 4 KiB
                // filesystem block. Fill the caller's page directly instead
                // of allocating and copying a same-sized temporary buffer.
                self.volume
                    .read_block(physical, &mut dst[total..total + chunk])
                    .await?;
            } else {
                let mut blockbuf = vec![0u8; bs as usize];
                self.volume.read_block(physical, &mut blockbuf).await?;
                dst[total..total + chunk].copy_from_slice(&blockbuf[in_block..in_block + chunk]);
            }
            total += chunk;
            cursor += chunk as u64;
            to_read -= chunk as u64;
        }
        Ok(total)
    }

    /// File page `page`, from the inode's page cache or read in by
    /// `->read_folio` (`Ext2Volume::read_file_page`). The fill reads the
    /// cached inode only after it owns the page's fill ticket, so it sees
    /// every block a completed write allocated.
    async fn file_page(&self, page: u64) -> Result<FileFolio, FsError> {
        self.mapping
            .get_or_fill(page, |mut folio| async move {
                self.fill_page(page, &mut folio[..PAGE_SIZE]).await?;
                Ok(folio)
            })
            .await
    }

    /// Read file page `page` from the disk, again if a change to the block
    /// map got in the way ([`Ext2Volume::map_read_done`]).
    async fn fill_page(&self, page: u64, bytes: &mut [u8]) -> Result<(), FsError> {
        let key = self.contents_key().await?;
        let mut look = self.volume.map_read(self.inode_no);
        loop {
            look.begin();
            let inode = self.load_inode().await?;
            let read = self
                .volume
                .read_file_page(&inode, page, bytes, key.as_deref())
                .await;
            let done = self.volume.map_read_done(&mut look, read).await?;
            if done.is_some() {
                return Ok(());
            }
        }
    }

    /// Where file block `logical` is on the disk, written or not; 0 for a
    /// hole. Goes again as [`Self::fill_page`] does.
    async fn locate_block(&self, logical: u64) -> Result<u64, FsError> {
        let mut look = self.volume.map_read(self.inode_no);
        loop {
            look.begin();
            let inode = self.load_inode().await?;
            let read = self.volume.map_block_unlocked(&inode, logical, true).await;
            let done = self.volume.map_read_done(&mut look, read).await?;
            if let Some(at) = done {
                return Ok(at);
            }
        }
    }

    /// `filemap_read`: copy `[offset, offset + dst.len())` out of the page
    /// cache, clamped at EOF. Under memory pressure (no folio frame) a page
    /// is read uncached instead — it cannot be resident, so it holds no
    /// newer bytes than the disk.
    async fn read_file(&self, offset: u64, dst: &mut [u8]) -> Result<usize, FsError> {
        let size = self.load_inode().await?.size;
        if offset >= size {
            return Ok(0);
        }
        let len = (dst.len() as u64).min(size - offset) as usize;
        let mut done = 0usize;
        while done < len {
            let pos = offset + done as u64;
            let page = pos / PAGE_SIZE as u64;
            let in_page = (pos % PAGE_SIZE as u64) as usize;
            let n = (PAGE_SIZE - in_page).min(len - done);
            match self.file_page(page).await {
                Ok(folio) => folio.read(in_page, &mut dst[done..done + n]),
                Err(FsError::OutOfMemory) => {
                    let mut bytes = Vec::new();
                    bytes
                        .try_reserve_exact(PAGE_SIZE)
                        .map_err(|_| FsError::OutOfMemory)?;
                    bytes.resize(PAGE_SIZE, 0);
                    self.fill_page(page, &mut bytes).await?;
                    dst[done..done + n].copy_from_slice(&bytes[in_page..in_page + n]);
                }
                Err(error) => return Err(error),
            }
            done += n;
        }
        Ok(len)
    }

    /// `generic_perform_write`: for each chunk, `write_begin` brings the
    /// page into the cache (reading it first when it is not resident) and
    /// allocates the blocks under the bytes to be written
    /// (`block_write_begin` with `ext2_get_block`), the chunk is copied into
    /// the page, and `write_end` marks the page dirty. No file data reaches
    /// the device here: readers and mappings see the new bytes in the page,
    /// and writeback ([`InodeWritebackOps::writepages`]) writes them later —
    /// the flusher, `fsync`, `sync`. Allocating in `write` means a full
    /// filesystem fails the write (ENOSPC) rather than its writeback. The
    /// caller holds `inode_update_lock` and persists `inode`.
    ///
    /// Returns the bytes written; a failure after some progress reports the
    /// progress (Linux returns a short write).
    async fn write_file(
        &self,
        inode: &mut Inode,
        offset: u64,
        src: &[u8],
    ) -> Result<usize, FsError> {
        let inode_no = self.inode_no;
        // `generic_write_checks_count`: at or past `s_maxbytes` is EFBIG, and
        // a write crossing it is cut short there.
        let max = self.volume.max_file_size();
        if offset >= max {
            return Err(FsError::FileTooLarge);
        }
        let src = &src[..src
            .len()
            .min((max - offset).min(usize::MAX as u64) as usize)];
        let mut done = 0usize;
        while done < src.len() {
            let pos = offset + done as u64;
            let page = pos / PAGE_SIZE as u64;
            let in_page = (pos % PAGE_SIZE as u64) as usize;
            let n = (PAGE_SIZE - in_page).min(src.len() - done);
            // Only a fill that raced a removal of this very page can come
            // back unpublished; truncation and eviction are excluded by the
            // caller's lock and our own reference, so retrying converges.
            let folio = loop {
                match self.file_page(page).await {
                    Ok(folio) if folio.published() => break folio,
                    Ok(_) => continue,
                    Err(error) if done == 0 => return Err(error),
                    Err(_) => return Ok(done),
                }
            };
            // Before the copy: a chunk whose blocks cannot be allocated
            // leaves the page as it was.
            let allocated = self
                .volume
                .alloc_file_page_blocks(inode_no, inode, page, in_page, in_page + n)
                .await;
            if let Err(error) = allocated {
                if done == 0 {
                    return Err(error);
                }
                return Ok(done);
            }
            folio.write(in_page, &src[done..done + n]);
            self.mapping.mark_dirty(page);
            done += n;
            let end = pos + n as u64;
            if end > inode.size {
                inode.size = end;
            }
            // Publish the new block map and size to concurrent page fills
            // before this page's reference is dropped (after which reclaim
            // could evict it and a fill would reread the blocks).
            self.set_cached_inode(*inode);
        }
        Ok(done)
    }

    /// `block_truncate_page` + `truncate_inode_partial_folio`: zero the
    /// bytes from `new_size` to the end of its page in the cache, and on
    /// the device the rest of the block holding `new_size`, so a later
    /// extension reads zeros there rather than the old bytes.
    ///
    /// With a journal that block, when mapped, becomes dirty in the cache
    /// and ordered data of the running transaction
    /// (`__ext4_block_zero_page_range`: `mark_buffer_dirty` +
    /// `ext4_jbd2_inode_add_write`), so it is on the device before the new
    /// size commits. Written in place instead, it needed that size
    /// committed first, a forced commit per truncate, or a crash could
    /// leave the old size over zeroed bytes; Linux leaves that window open
    /// only to writeback racing the commit, as for any overwrite. The pages
    /// after it in a block larger than a page are dropped from the cache, so
    /// what the device has of them is zeroed in place. A size
    /// on a block boundary, or a hole under it, leaves nothing to zero on
    /// the device. Without a journal there is no commit to order it by:
    /// the page is written from `new_size` on at once.
    async fn zero_tail_after(&self, inode: &mut Inode, new_size: u64) -> Result<(), FsError> {
        let next_page = new_size.next_multiple_of(PAGE_SIZE as u64);
        let block_end = new_size.next_multiple_of(self.volume.block_size() as u64);
        if next_page < block_end {
            self.zero_mapped(inode, next_page, block_end).await?;
        }
        let in_page = (new_size % PAGE_SIZE as u64) as usize;
        if in_page == 0 {
            return Ok(());
        }
        let page = new_size / PAGE_SIZE as u64;
        let folio = loop {
            let folio = self.file_page(page).await?;
            if folio.published() {
                break folio;
            }
        };
        folio.zero(in_page, PAGE_SIZE - in_page);
        if self.volume.journaling() {
            let bs = self.volume.block_size() as u64;
            if new_size % bs != 0 && self.volume.map_block(inode, new_size / bs).await? != 0 {
                self.mapping.mark_dirty(page);
                let start = page * PAGE_SIZE as u64;
                self.queue_ordered_range(start, start + PAGE_SIZE as u64 - 1);
            }
            return Ok(());
        }
        let inode_no = self.inode_no;
        let key = self.contents_key().await?;
        self.volume
            .write_file_page(
                inode_no,
                inode,
                page,
                &folio,
                in_page,
                PAGE_SIZE,
                false,
                key.as_deref(),
            )
            .await
    }

    /// Whether [`Self::zero_tail_after`] has bytes to zero in a truncate to `len`.
    async fn truncate_zeroes_tail(&self, len: u64) -> Result<bool, FsError> {
        let inode = self.load_inode().await?;
        Ok(len <= inode.size
            && len % PAGE_SIZE as u64 != 0
            && !inode.is_dir()
            && !inode.is_special())
    }

    /// `ext4_punch_hole`: deallocate `offset..offset + len`, which then reads
    /// as zeros; `i_size` never changes. Block-mapped and extent-mapped
    /// inodes both punch. A hole at or past EOF is a no-op, and one running
    /// past EOF stops at the end of the block holding it. The partial blocks
    /// at either edge are zeroed in place (only where mapped: zeroing must
    /// not allocate) and every whole block inside is released.
    async fn punch_hole(&self, offset: u64, len: u64) -> Result<(), FsError> {
        let bs = self.volume.block_size() as u64;
        let page = PAGE_SIZE as u64;
        let clip = |size: u64| -> Option<u64> {
            if offset >= size {
                return None;
            }
            let end = offset.saturating_add(len);
            Some(if end >= size {
                size.div_ceil(bs) * bs
            } else {
                end
            })
        };
        let Some(end) = clip(self.stat().size) else {
            return Ok(());
        };
        let (first_page, end_page) = (offset / page, end.div_ceil(page));
        // `ext4_truncate_page_cache_block_range`: dirty data in the range
        // reaches disk first, and no mapping may keep a page of it — the
        // blocks underneath are about to change.
        self.write_back_dirty(first_page, end_page).await?;
        narf_filesystem::unmap_mapping_range(self, first_page * page)?;
        let _update = self.volume.lock_inode_updates().await?;
        self.check_not_swapfile()?;
        let inode_no = self.state.lock().inode_no;
        // The cached inode is authoritative: an allocating write on a
        // non-journaled volume leaves it ahead of disk until writeback,
        // so starting from the disk copy would punch the old tree and
        // then persist that stale inode over the new one.
        let mut inode = self.load_inode().await?;
        inode.check_not_immutable()?;
        let Some(end) = clip(inode.size) else {
            return Ok(());
        };
        self.write_back_dirty_locked(first_page, end_page).await?;
        self.mapping.remove_range(first_page, end_page);
        let result = self.punch_blocks(inode_no, &mut inode, offset, end).await;
        // `file_modified`, whether or not the punch got all the way.
        inode.touch_ctime_mtime(self.volume.current_time());
        let persisted = self.volume.write_inode(inode_no, &inode).await;
        // A fault between the removal above and the block changes may have
        // cached the old contents again.
        self.mapping.remove_range(first_page, end_page);
        result.and(persisted)
    }

    /// `ext4_zero_range` (`FALLOC_FL_ZERO_RANGE`): `offset..offset + len`
    /// reads back as zeros afterwards but stays ALLOCATED — holes become
    /// unwritten extents, written whole blocks are converted to unwritten,
    /// and the partial blocks at the edges are zeroed in place. Without
    /// KEEP_SIZE, `i_size` grows to cover the range. Extent-mapped inodes
    /// only: "Indirect files do not support unwritten extents".
    async fn zero_range(&self, keep_size: bool, offset: u64, len: u64) -> Result<(), FsError> {
        self.volume
            .retry_alloc(|| async {
                match self.try_zero_range(keep_size, offset, len).await {
                    // Data that was lost for want of space: the next try
                    // would find nothing dirty, and report nothing.
                    Err(lost) => Ok(Err(lost)),
                    Ok(zeroed) => zeroed.map(Ok),
                }
            })
            .await?
    }

    /// One try of [`Self::zero_range`]. The outer error comes before the
    /// range is touched.
    async fn try_zero_range(
        &self,
        keep_size: bool,
        offset: u64,
        len: u64,
    ) -> Result<Result<(), FsError>, FsError> {
        let end = offset.checked_add(len).ok_or(FsError::InvalidData)?;
        let bs = self.volume.block_size() as u64;
        let page = PAGE_SIZE as u64;
        let (first_page, end_page) = (offset / page, end.div_ceil(page));
        // As for a punched hole, cached and mapped pages of the range must
        // not outlive the change to the blocks under them.
        self.write_back_dirty(first_page, end_page).await?;
        narf_filesystem::unmap_mapping_range(self, first_page * page)?;
        let _update = self.volume.lock_inode_updates().await?;
        self.check_not_swapfile()?;
        let inode_no = self.state.lock().inode_no;
        let mut inode = self.load_inode().await?;
        inode.check_not_immutable()?;
        if !self.volume.extent_mapped(&inode) {
            return Err(FsError::Unsupported);
        }
        self.check_allocation_end(&inode, end)?;
        let new_size = (!keep_size && end > inode.size).then_some(end);
        self.write_back_dirty_locked(first_page, end_page).await?;
        self.mapping.remove_range(first_page, end_page);
        let result = self
            .zero_range_blocks(inode_no, &mut inode, offset, end, bs)
            .await;
        if result.is_ok() {
            if let Some(size) = new_size {
                inode.size = size;
            }
        }
        inode.touch_ctime_mtime(self.volume.current_time());
        let persisted = self.volume.write_inode(inode_no, &inode).await;
        self.mapping.remove_range(first_page, end_page);
        Ok(result.and(persisted))
    }

    /// `vfs_fallocate`: past `s_maxbytes` is EFBIG, also for blocks that
    /// `FALLOC_FL_KEEP_SIZE` leaves past EOF. A file that is larger already
    /// (made by Linux) can still have its holes filled.
    fn check_allocation_end(&self, inode: &Inode, end: u64) -> Result<(), FsError> {
        if end > self.volume.max_file_size().max(inode.size) {
            return Err(FsError::FileTooLarge);
        }
        Ok(())
    }

    /// `ext4_do_fallocate`: allocate `offset..offset + len`, and without
    /// `keep_size` grow the file over it.
    async fn try_preallocate(&self, keep_size: bool, offset: u64, len: u64) -> Result<(), FsError> {
        let end = offset.checked_add(len).ok_or(FsError::InvalidData)?;
        let _update = self.volume.lock_inode_updates().await?;
        self.check_not_swapfile()?;
        let inode_no = self.state.lock().inode_no;
        let mut inode = self.load_inode().await?;
        inode.check_not_immutable()?;
        if inode.is_dir() || inode.is_special() {
            return Err(FsError::InvalidPath);
        }
        self.check_allocation_end(&inode, end)?;
        let new_size = (!keep_size && end > inode.size).then_some(end);
        let bs = self.volume.block_size() as u64;
        let allocated = self
            .volume
            .preallocate(inode_no, &mut inode, offset / bs, end.div_ceil(bs))
            .await;
        if let Err(FsError::Unsupported) = allocated {
            // Block-mapped: nothing was touched.
            return Err(FsError::Unsupported);
        }
        // `ext4_do_fallocate` -> `ext4_alloc_file_blocks`: the size moves
        // only once the whole range is allocated; a partial allocation
        // (ENOSPC) keeps its blocks but not a size covering them.
        if allocated.is_ok() {
            if let Some(size) = new_size {
                inode.size = size;
            }
        }
        // `file_modified`.
        inode.touch_ctime_mtime(self.volume.current_time());
        self.volume.write_inode(inode_no, &inode).await?;
        allocated
    }

    async fn zero_range_blocks(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        offset: u64,
        end: u64,
        bs: u64,
    ) -> Result<(), FsError> {
        // Every hole in the range, edges included, becomes unwritten.
        self.volume
            .preallocate(inode_no, inode, offset / bs, end.div_ceil(bs))
            .await?;
        // The whole blocks read as zeros by going unwritten...
        let (first_whole, end_whole) = (offset.div_ceil(bs), end / bs);
        if end_whole > first_whole {
            self.volume
                .convert_to_unwritten(inode_no, inode, first_whole, end_whole)
                .await?;
        }
        // ...and the partial edges by being zeroed (`ext4_zero_partial_blocks`).
        if offset % bs != 0 {
            let to = end.min((offset / bs + 1) * bs);
            self.zero_mapped(inode, offset, to).await?;
        }
        if end % bs != 0 && end_whole >= first_whole {
            self.zero_mapped(inode, end_whole * bs, end).await?;
        }
        Ok(())
    }

    /// `ext4_collapse_range` (`insert == false`) and `ext4_insert_range`:
    /// remove `offset..offset + len` and pull everything after it down, or
    /// open a hole of `len` there and push everything from `offset` up.
    /// `i_size` shrinks or grows by `len`. Both work on whole blocks of
    /// extent-mapped inodes only, and checks run in Linux's order:
    /// EOPNOTSUPP (block-mapped), EINVAL (unaligned), EINVAL (collapse
    /// reaching EOF, insert at or past it).
    async fn shift_range(&self, insert: bool, offset: u64, len: u64) -> Result<(), FsError> {
        let bs = self.volume.block_size() as u64;
        let page = PAGE_SIZE as u64;
        let end = offset.checked_add(len).ok_or(FsError::InvalidData)?;
        let validate = |volume: &Ext2Volume<B>, inode: &Inode| -> Result<u64, FsError> {
            if !volume.extent_mapped(inode) {
                return Err(FsError::Unsupported);
            }
            if (offset | len) % bs != 0 {
                return Err(FsError::InvalidData);
            }
            let size = inode.size;
            if insert {
                if offset >= size {
                    return Err(FsError::InvalidData);
                }
                // "Check whether the maximum file size would be exceeded".
                if len > volume.max_file_size().saturating_sub(size) {
                    return Err(FsError::FileTooLarge);
                }
                Ok(size + len)
            } else {
                // "There is no need to overlap collapse range with EOF, in
                // which case it is effectively a truncate operation".
                if end >= size {
                    return Err(FsError::InvalidData);
                }
                Ok(size - len)
            }
        };
        let inode_no = self.state.lock().inode_no;
        {
            let _update = self.volume.lock_inode_updates().await?;
            let inode = self.load_inode().await?;
            validate(&self.volume, &inode)?;
        }
        // Everything from the page holding `offset` on moves: write it out,
        // unmap it and drop it from the cache (`truncate_pagecache(inode,
        // round_down(offset, PAGE_SIZE))`).
        let start_page = offset / page;
        self.write_back_dirty(start_page, u64::MAX).await?;
        narf_filesystem::unmap_mapping_range(self, start_page * page)?;
        let _update = self.volume.lock_inode_updates().await?;
        self.check_not_swapfile()?;
        let mut inode = self.load_inode().await?;
        inode.check_not_immutable()?;
        let new_size = validate(&self.volume, &inode)?;
        self.write_back_dirty_locked(start_page, u64::MAX).await?;
        self.mapping.remove_from(start_page);
        let (first, blocks) = (offset / bs, len / bs);
        let result = if insert {
            // `ext4_insert_range`: "Expand file to avoid data loss if there
            // is error while shifting" — the size grows first, so extents
            // pushed past the old EOF stay inside the file whatever happens.
            inode.size = new_size;
            // Split at the insertion point, push everything from it up.
            match self
                .volume
                .split_extent_at(inode_no, &mut inode, first)
                .await
            {
                Ok(()) => {
                    self.volume
                        .shift_extents(inode_no, &mut inode, first, blocks as i64)
                        .await
                }
                Err(error) => Err(error),
            }
        } else {
            // Release the collapsed blocks, pull everything after them down.
            match self
                .volume
                .free_block_range(inode_no, &mut inode, first, first + blocks)
                .await
            {
                Ok(()) => {
                    self.volume
                        .shift_extents(inode_no, &mut inode, first + blocks, -(blocks as i64))
                        .await
                }
                Err(error) => Err(error),
            }
        };
        // A collapse shrinks only once the extents have moved down.
        if result.is_ok() && !insert {
            inode.size = new_size;
        }
        inode.touch_ctime_mtime(self.volume.current_time());
        let persisted = self.volume.write_inode(inode_no, &inode).await;
        self.mapping.remove_from(start_page);
        result.and(persisted)
    }

    /// The on-disk half of [`Self::punch_hole`] over `offset..end`
    /// (`ext4_zero_partial_blocks` + `ext4_ext_remove_space` /
    /// `ext4_ind_remove_space`).
    async fn punch_blocks(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        offset: u64,
        end: u64,
    ) -> Result<(), FsError> {
        let bs = self.volume.block_size() as u64;
        let first_whole = offset.div_ceil(bs);
        let end_whole = end / bs;
        // The partial head, which also covers a hole inside one block.
        if offset % bs != 0 {
            let to = end.min((offset / bs + 1) * bs);
            self.zero_mapped(inode, offset, to).await?;
        }
        // The partial tail, unless the head already covered its block.
        if end % bs != 0 && end_whole >= first_whole {
            self.zero_mapped(inode, end_whole * bs, end).await?;
        }
        self.volume
            .free_block_range(inode_no, inode, first_whole, end_whole)
            .await
    }

    /// Zero `from..to` (inside one block) on disk if that block is mapped; a
    /// hole already reads as zeros, and zeroing must not allocate one.
    async fn zero_mapped(&self, inode: &Inode, from: u64, to: u64) -> Result<(), FsError> {
        let bs = self.volume.block_size() as u64;
        let phys = self.volume.map_block(inode, from / bs).await?;
        if phys == 0 {
            return Ok(());
        }
        // An encrypted block is zeroed in plaintext and re-encrypted
        // (`__ext4_block_zero_page_range` decrypts the folio first).
        if let Some(key) = self.contents_key().await? {
            let logical = from / bs;
            let mut pt = self.volume.read_crypt_block(&key, logical, phys).await?;
            pt[(from % bs) as usize..(from % bs + (to - from)) as usize].fill(0);
            return self.volume.write_crypt_block(&key, logical, phys, pt).await;
        }
        let zeros = alloc::vec![0u8; (to - from) as usize];
        self.volume
            .write_data_range(phys * bs + from % bs, &zeros)
            .await
    }

    /// Write the dirty pages in `[first_page, end_page)` to disk and wait for
    /// them (Linux `filemap_write_and_wait_range`). A page whose write fails
    /// is left clean with the error recorded on the mapping, and the error
    /// is returned.
    pub(crate) async fn write_back_dirty(
        &self,
        first_page: u64,
        end_page: u64,
    ) -> Result<(), FsError> {
        let Some((start, end)) = Self::page_range_bytes(first_page, end_page) else {
            return Ok(());
        };
        writeback::filemap_write_and_wait_range(&self.wb, start, end).await
    }

    /// [`Self::write_back_dirty`] for a caller that holds
    /// `inode_update_lock`: what was dirtied between an unlocked writeback
    /// and taking the lock is written before the pages under it are dropped
    /// (Linux holds `i_rwsem` across both). Nothing is under writeback while
    /// the lock is held, so there is nothing to wait for.
    pub(crate) async fn write_back_dirty_locked(
        &self,
        first_page: u64,
        end_page: u64,
    ) -> Result<(), FsError> {
        let Some((start, end)) = Self::page_range_bytes(first_page, end_page) else {
            return Ok(());
        };
        let mut wbc = WritebackControl::sync_range(start, end);
        let written = self.writepages_locked(&mut wbc, false).await;
        written.and(self.wb.check_errors())
    }

    /// Pages `[first_page, end_page)` as an inclusive byte range.
    fn page_range_bytes(first_page: u64, end_page: u64) -> Option<(u64, u64)> {
        if end_page <= first_page {
            return None;
        }
        let page = PAGE_SIZE as u64;
        let start = first_page.checked_mul(page)?;
        let end = end_page
            .checked_mul(page)
            .map_or(u64::MAX, |bytes| bytes - 1);
        Some((start, end))
    }

    /// `ext4_jbd2_inode_add_write` over the whole file.
    pub(crate) fn queue_ordered(&self) {
        self.queue_ordered_range(0, u64::MAX);
    }

    /// `ext4_jbd2_inode_add_write(handle, inode, start, len)`: blocks were
    /// allocated, or an unwritten extent converted, under bytes
    /// `start..=end` that this inode only has in its page cache. On a
    /// journaled volume the running transaction now references them, so
    /// that data must reach the device before it commits. The inode's
    /// range grows to cover every such write of the transaction.
    pub(crate) fn queue_ordered_range(&self, start: u64, end: u64) {
        if !self.volume.journaling() {
            return;
        }
        let first = {
            let mut range = self.ordered.lock();
            let first = range.is_none();
            *range = Some(range.map_or((start, end), |(lo, hi)| (lo.min(start), hi.max(end))));
            first
        };
        if first {
            self.volume.ordered_add(self.self_weak.clone());
        }
    }

    /// The ordered-data range, for writing it ahead of the commit.
    fn ordered_range(&self) -> Option<(u64, u64)> {
        *self.ordered.lock()
    }

    /// `journal_submit_data_buffers` started early, without
    /// `inode_update_lock`: write this inode's ordered range through
    /// ordinary writeback and wait for it, so the commit's own pass under
    /// the lock finds it clean. A failed page stays recorded on the
    /// mapping, for that pass and for `fsync`.
    pub(crate) async fn prewrite_ordered(&self) {
        let Some((start, end)) = self.ordered_range() else {
            return;
        };
        if self
            .cached_inode()
            .is_some_and(|inode| inode.links_count == 0)
        {
            return;
        }
        let page = PAGE_SIZE as u64;
        let result = writeback::filemap_fdatawrite_range(&self.wb, start, end).await;
        if !matches!(result, Err(FsError::Io(_))) {
            self.mapping
                .wait_writeback_range(start / page, (end / page).saturating_add(1))
                .await;
        }
    }

    /// The commit's half of `data=ordered`: write every dirty page of this
    /// inode. The caller (the commit) holds `inode_update_lock`. A failed
    /// write is recorded on the mapping for `fsync` and also returned, so
    /// the commit can honour `data_err=abort`.
    pub(crate) async fn write_ordered_data(&self) -> Result<(), FsError> {
        let Some((start, end)) = self.ordered.lock().take() else {
            return Ok(());
        };
        let page = PAGE_SIZE as u64;
        let (first_page, end_page) = (start / page, (end / page).saturating_add(1));
        // An inode whose last link is gone needs no ordered data:
        // the transaction being committed either deletes it or
        // records it as an orphan, and a crash leaves orphan
        // cleanup to truncate it, never a live file pointing at
        // unwritten blocks. Writing its dirty pages anyway made a
        // commit during `rm -rf` of a just-written tree write out
        // the very data being deleted, under `inode_update_lock`,
        // stalling every other operation behind it. A folio
        // already in flight is still waited for below: its blocks
        // may be freed by this commit and reused once it lands, so
        // the write must finish first. No new folio can start
        // meanwhile — writeback takes `inode_update_lock` to start
        // one, and the commit holds it. If the inode is linked
        // again, `dir_hardlink` queues it afresh, so the link's
        // transaction orders the data before it can commit.
        if self
            .cached_inode()
            .is_some_and(|inode| inode.links_count == 0)
        {
            self.mapping
                .wait_writeback_range(first_page, end_page)
                .await;
            return Ok(());
        }
        let mut wbc = WritebackControl::sync_range(start, end);
        // A failed page is recorded on the mapping for `fsync` to report.
        let written = self.writepages_locked(&mut wbc, true).await;
        // `journal_finish_inode_data_buffers` (`filemap_fdatawait`): a
        // folio already under writeback when the commit started is not
        // dirty, so the walk above neither writes nor waits for it --
        // its data write is in flight on another task, unlocked
        // (`write_planned`). Committing without waiting would let the
        // checkpoint publish a block map whose data has not reached
        // the device (the log flush cannot cover a write that has not
        // completed, or not even been submitted yet), and a power cut
        // would leave the committed file pointing at stale bytes.
        // The in-flight writer needs no volume lock to finish, so
        // waiting here under `inode_update_lock` cannot deadlock it.
        self.mapping
            .wait_writeback_range(first_page, end_page)
            .await;
        // A folio that was already in flight when the commit started
        // reports only through the mapping; surface that too, then put
        // it back so the next `fsync` still reports it once.
        match self.wb.check_errors() {
            Ok(()) => written,
            Err(error) => {
                self.wb.set_error(error);
                Err(error)
            }
        }
    }

    /// `->writepages` with `inode_update_lock` held by the caller, which with
    /// `commit` is about to commit the running transaction.
    async fn writepages_locked(
        &self,
        wbc: &mut WritebackControl,
        commit: bool,
    ) -> Result<(), FsError> {
        let mut iter = self.mapping.writeback_iter();
        let mut error = Ok(());
        let retry = self.volume.alloc_retry();
        let mut full = false;
        while let Some(folio) = iter.next(wbc, &mut error).await {
            if folio.mapped() && !full {
                error = self.write_folio(&folio, true).await;
                full = commit
                    && error.is_err_and(|error| self.volume.should_retry_alloc(error, &retry));
                if !full {
                    folio.end(error);
                    continue;
                }
            }
            // A hole stored to through a mapping has no room until this very
            // commit frees some, and nothing on disk refers to it. Write the
            // blocks that exist, which is all that ordered data asks for, and
            // leave the folio dirty for the hole.
            error = self.write_folio(&folio, false).await;
            if error.is_ok() && folio.mapped() {
                folio.redirty(wbc);
            } else {
                folio.end(error);
            }
        }
        error
    }

    /// `->writepage` for one folio under writeback (`ext2_writepages` →
    /// `mpage_writepages` → `ext2_get_block`): every block of each page
    /// inside EOF goes to the device from the folio, then the inode is
    /// persisted if that allocated anything. Blocks under bytes `write(2)`
    /// put there were allocated by the write; a hole is allocated here only
    /// under a folio a user mapping may have stored into, whose write fault
    /// cannot allocate (Linux `block_page_mkwrite`): the caller passes that
    /// as `allocate`, or a hole is skipped. The caller holds
    /// `inode_update_lock`.
    async fn write_folio(&self, folio: &WritebackFolio, allocate: bool) -> Result<(), FsError> {
        let inode_no = self.inode_no;
        // From the cached inode, not the disk: a store through a mapping
        // moves the times in the cache (fault context cannot persist them),
        // and persisting a disk-read copy here would drop them when this
        // folio allocates blocks; on a non-journaled volume an allocating
        // write leaves the cache ahead of disk until writeback, so the
        // cache, not the disk, is the freshest known state.
        let mut inode = self.load_inode().await?;
        let key = self.contents_key().await?;
        let before = (inode.blocks, inode.block);
        let size = inode.size;
        let mut result = Ok(());
        for index in 0..folio.pages() {
            let page = folio.page() + index as u64;
            let page_start = page * PAGE_SIZE as u64;
            if page_start >= size {
                break; // wholly past EOF: nothing of it is file data
            }
            let hi = (size - page_start).min(PAGE_SIZE as u64) as usize;
            result = self
                .volume
                .write_file_page(
                    inode_no,
                    &mut inode,
                    page,
                    &folio.folio(index),
                    0,
                    hi,
                    allocate,
                    key.as_deref(),
                )
                .await;
            if result.is_err() {
                break;
            }
        }
        if (inode.blocks, inode.block) != before {
            result = result.and(self.volume.write_inode(inode_no, &inode).await);
        }
        result
    }

    /// Resolve one folio's device segments under `inode_update_lock`
    /// (Linux `mpage_writepages`' `get_block` walk, minus allocation):
    /// the size snapshot and every physical block the folio's bytes
    /// inside EOF land on. `None` means a mapped folio covers a hole,
    /// so writing it allocates — metadata, which stays under the lock
    /// in [`Self::write_folio`]. `Some` segments are pure data: the
    /// blocks are already owned by this inode, nothing is persisted,
    /// and [`Self::write_planned`] may run with no volume lock held.
    async fn plan_folio(
        &self,
        folio: &WritebackFolio,
    ) -> Result<Option<Vec<(u64, usize, usize, usize)>>, FsError> {
        let inode = self.load_inode().await?;
        let size = inode.size;
        let bs = self.volume.block_size() as u64;
        let mut segments = Vec::new();
        for index in 0..folio.pages() {
            let page = folio.page() + index as u64;
            let page_start = page * PAGE_SIZE as u64;
            if page_start >= size {
                break; // wholly past EOF: nothing of it is file data
            }
            let hi = (size - page_start).min(PAGE_SIZE as u64);
            let mut pos = page_start;
            let end = page_start + hi;
            while pos < end {
                let logical = pos / bs;
                let block_start = logical * bs;
                let seg_lo = block_start.max(page_start);
                let seg_hi = (block_start + bs).min(page_start + PAGE_SIZE as u64);
                let phys = self.volume.map_block(&inode, logical).await?;
                if phys == 0 {
                    if folio.mapped() {
                        return Ok(None);
                    }
                    // An unmapped hole under bytes `write(2)` dirtied
                    // cannot happen (the write allocated); a hole here
                    // is skipped, as `write_file_page` skips it.
                } else {
                    segments.push((
                        phys * bs + (seg_lo - block_start),
                        index,
                        (seg_lo - page_start) as usize,
                        (seg_hi - seg_lo) as usize,
                    ));
                }
                pos = seg_hi;
            }
        }
        Ok(Some(segments))
    }

    /// Write a planned folio's segments to the device with no volume
    /// lock held. The folio is under writeback throughout, which is
    /// what keeps its blocks owned: every path that frees blocks
    /// (truncate, punch, zero, shift) writes-and-waits the range
    /// first — the locked pass waits on this folio — and orphan
    /// eviction cannot free under a live node, which writeback holds
    /// through its ops `Arc`. A journal commit that references these
    /// blocks finds the inode on its ordered list and waits the same
    /// way. Bytes may change under us (`write(2)` re-dirties the
    /// folio; Linux has no stable pages either).
    async fn write_planned(
        &self,
        folio: &WritebackFolio,
        segments: &[(u64, usize, usize, usize)],
    ) -> Result<(), FsError> {
        let key = self.contents_key().await?;
        let bs = self.volume.block_size() as u64;
        for &(byte_off, index, in_page, len) in segments {
            let mut bytes = vec![0u8; len];
            folio.folio(index).read(in_page, &mut bytes);
            if let Some(key) = &key {
                // A whole block (fscrypt volumes have blocks no larger than
                // a page), encrypted under its logical number.
                let logical =
                    ((folio.page() + index as u64) * PAGE_SIZE as u64 + in_page as u64) / bs;
                self.volume
                    .write_crypt_block(key, logical, byte_off / bs, bytes)
                    .await?;
                continue;
            }
            self.volume.write_data_range(byte_off, &bytes).await?;
        }
        Ok(())
    }

    /// `ext4_setattr` for `utimensat`, on an inode of any type: `None` leaves
    /// a time alone, and ctime moves to now.
    async fn apply_times(
        &self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> Result<(), FsError> {
        let _update = self.volume.lock_inode_updates().await?;
        let mut inode = self.load_inode().await?;
        inode.check_not_immutable()?;
        if let Some(ns) = atime_ns {
            inode.set_atime(self.volume.inode_time(ns));
        }
        if let Some(ns) = mtime_ns {
            inode.set_mtime(self.volume.inode_time(ns));
        }
        inode.touch_ctime(self.volume.current_time());
        self.volume.write_inode(self.inode_no, &inode).await
    }

    /// Refuse to change the data or the block map of an active swap area. The
    /// caller holds the inode-update lock.
    fn check_not_swapfile(&self) -> Result<(), FsError> {
        if self.swapfile.load(core::sync::atomic::Ordering::Acquire) {
            return Err(FsError::Busy);
        }
        Ok(())
    }

    /// One run of `write(2)`: see [`FileOps::write`].
    async fn write_run(&self, offset: u64, buf: &[u8]) -> Result<usize, FsError> {
        let _update = self.volume.lock_inode_updates().await?;
        self.check_not_swapfile()?;
        // The data is only cached here; a volume that writes nothing must
        // refuse it now, not when writeback finds it cannot write.
        if self.volume.is_read_only() {
            return Err(FsError::ReadOnly);
        }
        // Mutations start from the cached inode, never the disk copy:
        // on a non-journaled volume an allocating write defers its
        // inode to writeback (below), so the disk copy can be a whole
        // extent tree behind. Starting there made every allocating
        // write rebuild from the stale root, losing the extents the
        // previous writes allocated.
        let inode_no = self.state.lock().inode_no;
        let mut inode = self.load_inode().await?;
        if inode.is_dir() || inode.is_special() {
            return Err(FsError::InvalidPath);
        }
        inode.check_not_immutable()?;
        let before = inode;
        let remaps = self.remaps();
        let result = self.write_file(&mut inode, offset, buf).await;
        // A modifying write updates mtime and ctime (Linux `file_modified`
        // -> `file_update_time`): even an in-place overwrite over blocks
        // the file already has, which changes neither size nor block map
        // and so used to leave the on-disk times stale.
        let wrote = result.as_ref().map_or(0, |n| *n);
        if wrote > 0 {
            inode.update_times_for_write(self.volume.current_time());
        }
        // The inode is written when the write changed it: a larger size, or
        // blocks allocated — also by a chunk that then failed, whose block
        // the inode must count, or e2fsck finds a block nothing owns or an
        // `i_blocks` that is short. A write inside the file over blocks it
        // already has changes nothing on disk until writeback but its times.
        let allocated = inode.blocks != before.blocks || inode.block != before.block;
        let resized = inode.size != before.size;
        let times_moved =
            inode.ctime_ns() != before.ctime_ns() || inode.mtime_ns() != before.mtime_ns();
        // `data=ordered` for what this write allocated or converted
        // (`ext4_map_blocks` adds a new mapping's range to the
        // transaction): the running transaction now makes those blocks
        // file data, so committing it before the dirty pages are written
        // would expose the zero-fill (or stale bytes) after a crash. An
        // unwritten extent converted in an external leaf changes neither
        // `i_blocks` nor the inode's root; the leaf write records it in
        // `remaps`. A plain overwrite of written blocks orders nothing:
        // the committed block map already names them, so a commit — say,
        // another file's `fsync` — has no reason to write those pages.
        if wrote > 0 && (allocated || self.remaps() != remaps) {
            self.queue_ordered_range(offset, offset + wrote as u64 - 1);
        }
        // On a journaled volume the inode goes to the journal with the
        // write, so the metadata is ordered against the data. On a
        // non-journaled volume there is no ordering to keep: a write must
        // not force synchronous metadata I/O, least of all for the times,
        // which move once a tick (`generic_update_time`). The inode is marked
        // dirty and `->write_inode` persists it through writeback, like the
        // data. A failed write still persists synchronously: its partial
        // allocation must be owned on disk, not left to a cached inode the
        // restore below would roll back.
        let deferred = result.is_ok() && !self.volume.journaling();
        let persisted = if !(allocated || resized || times_moved) {
            Ok(())
        } else if deferred {
            self.set_cached_inode(inode);
            self.wb.mark_dirty(if allocated || resized {
                I_DIRTY_DATASYNC
            } else {
                I_DIRTY_SYNC
            });
            Ok(())
        } else {
            self.volume.write_inode(inode_no, &inode).await
        };
        if persisted.is_err() {
            // The cached inode ran ahead while the write was in
            // progress; put it back to what it held before this run —
            // not the disk copy, which a deferred allocating write may
            // legitimately be ahead of — keeping times a mapping store
            // already moved, which this write did not itself persist.
            let mut restored = before;
            if let Some(cached) = self.state.lock().inode {
                if cached.ctime_ns() > restored.ctime_ns() {
                    (restored.ctime, restored.ctime_extra) = (cached.ctime, cached.ctime_extra);
                }
                if cached.mtime_ns() > restored.mtime_ns() {
                    (restored.mtime, restored.mtime_extra) = (cached.mtime, cached.mtime_extra);
                }
            }
            self.set_cached_inode(restored);
        }
        persisted?;
        result
    }

    /// Walk `inode`'s directory records from byte offset `from`, calling
    /// `f(name, ino, file_type, next)` for each live entry, `next` being the
    /// byte offset of the record after it. Stops when `f` returns `false`.
    ///
    /// A `from` that is no longer a record boundary — the record that started
    /// there was unlinked and merged into its predecessor — resumes at the
    /// first boundary after it: the block is walked from its start, as Linux
    /// `ext2_readdir` revalidates a stale offset (`ext2_validate_entry`) and
    /// `ext4_readdir` does after an `i_version` change.
    async fn walk_dir_from<F: FnMut(&str, u32, u8, u64) -> bool>(
        &self,
        inode: &Inode,
        from: u64,
        mut f: F,
    ) -> Result<(), FsError> {
        self.walk_dir_raw_from(
            inode,
            from,
            |raw, ino, ft, next| match core::str::from_utf8(raw) {
                Ok(name) => f(name, ino, ft, next),
                Err(_) => true,
            },
        )
        .await
    }

    /// [`Self::walk_dir_from`] with the on-disk name bytes, UTF-8 or not
    /// (an encrypted directory's names are ciphertext).
    pub(crate) async fn walk_dir_raw_from<F: FnMut(&[u8], u32, u8, u64) -> bool>(
        &self,
        inode: &Inode,
        from: u64,
        mut f: F,
    ) -> Result<(), FsError> {
        let size = inode.size;
        let block_size = self.volume.block_size() as u64;
        let mut block_start = from - from % block_size;
        while block_start < size {
            let logical = block_start / block_size;
            let valid = core::cmp::min(block_size, size - block_start) as usize;
            let physical = self.volume.map_block(inode, logical).await?;
            if physical != 0 {
                let block = self.volume.read_block_view(physical).await?;
                // Read-side validation before any name is reported:
                // the block checksum (Linux `ext4_readdir` verifies
                // it per block) and the shared per-record checks.
                // A corrupt block is an error, not a listing that
                // silently stops or lands mid-record.
                self.volume
                    .verify_dir_block_for_read(self.inode_no, inode, logical, &block)?;
                let buf = &block[..valid];
                let mut off = 0usize;
                while off < valid {
                    let entry = check_dir_entry(buf, off, self.volume.superblock.inodes_count)
                        .ok_or(FsError::Corrupted)?;
                    let here = block_start + off as u64;
                    let next = here + entry.rec_len as u64;
                    if here >= from
                        && entry.inode != 0
                        && !f(entry.name, entry.inode, entry.file_type, next)
                    {
                        return Ok(());
                    }
                    off += entry.rec_len as usize;
                }
            }
            block_start += block_size;
        }
        Ok(())
    }

    /// Walk `inode`'s directory bytes calling `f` for each entry.
    /// Stops when `f` returns `false`.
    async fn walk_dir<F: FnMut(&str, u32, u8) -> bool>(
        &self,
        inode: &Inode,
        mut f: F,
    ) -> Result<(), FsError> {
        let size = inode.size as usize;
        if size == 0 {
            return Ok(());
        }
        let block_size = self.volume.block_size();
        let mut continue_walk = true;
        let mut offset = 0usize;
        while offset < size && continue_walk {
            let logical = (offset / block_size) as u64;
            let valid = core::cmp::min(block_size, size - offset);
            let physical = self.volume.map_block(inode, logical).await?;
            if physical != 0 {
                let block = self.volume.read_block_view(physical).await?;
                self.volume
                    .verify_dir_block_for_read(self.inode_no, inode, logical, &block)?;
                for_each_entry_checked(
                    &block[..valid],
                    self.volume.superblock.inodes_count,
                    |entry| {
                        if !continue_walk {
                            return false;
                        }
                        let name = match core::str::from_utf8(entry.name) {
                            Ok(s) => s,
                            Err(_) => return true, // skip non-UTF8 entries
                        };
                        let keep = f(name, entry.inode, entry.file_type);
                        continue_walk = keep;
                        keep
                    },
                )
                .map_err(|()| FsError::Corrupted)?;
            }
            offset += valid;
        }
        Ok(())
    }
}

impl<B: BlockDevice + 'static> InodeWritebackOps for Ext2Node<B> {
    /// `ext2_writepages` / `ext4_writepages`: write the dirty folios `wbc`
    /// asks for. Linux holds neither `i_rwsem` nor a filesystem lock
    /// across writeback data I/O (`Documentation/filesystems/locking.rst`:
    /// `->writepages` takes neither), and neither does this: the volume
    /// update lock — also the jbd2 handle — is held only to take the
    /// folio out of the dirty state and resolve its blocks
    /// ([`Ext2Node::plan_folio`]), then released for the device writes
    /// ([`Ext2Node::write_planned`]). A mapped folio over a hole still
    /// allocates, which is metadata: that folio alone is written whole
    /// under the lock ([`Ext2Node::write_folio`]).
    fn writepages<'a>(&'a self, wbc: &'a mut WritebackControl) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let mut iter = self.mapping.writeback_iter();
            let mut error = Ok(());
            // The first error, and the commits made for want of space: `iter`
            // keeps the error itself, but is replaced after such a commit.
            let mut failed_before = None;
            let mut retry = self.volume.alloc_retry();
            loop {
                let planned = {
                    let _update = self.volume.lock_inode_updates_writeback().await;
                    if let Err(failed) = error {
                        failed_before.get_or_insert(failed);
                    }
                    let Some(folio) = iter.next(wbc, &mut error).await else {
                        return match failed_before {
                            Some(failed) => Err(failed),
                            None => error,
                        };
                    };
                    match self.plan_folio(&folio).await {
                        Ok(Some(segments)) => Some((folio, segments)),
                        Ok(None) => {
                            error = self.write_folio(&folio, true).await;
                            if error
                                .is_err_and(|error| self.volume.should_retry_alloc(error, &retry))
                            {
                                // `ext4_writepages`: dirty again, and back
                                // from the start of the range once a commit
                                // has given back what was freed.
                                folio.redirty(wbc);
                                error = Ok(());
                                None
                            } else {
                                folio.end(error);
                                continue;
                            }
                        }
                        Err(failed) => {
                            error = Err(failed);
                            folio.end(error);
                            continue;
                        }
                    }
                };
                let Some((folio, segments)) = planned else {
                    self.volume.next_alloc_try(&mut retry).await;
                    iter = self.mapping.writeback_iter();
                    continue;
                };
                error = self.write_planned(&folio, &segments).await;
                folio.end(error);
            }
        })
    }

    /// `->write_inode`: persist the cached inode. The cached inode is the
    /// freshest known state — `write(2)` publishes size and block map to
    /// it per chunk, and on a non-journaled volume a write
    /// leaves it ahead of disk until this runs — so writing it back cannot
    /// regress any field, including times a mapping store updated, which
    /// fault context cannot persist itself (see `note_mapped_store`).
    fn write_inode<'a>(&'a self, _wbc: &'a WritebackControl) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // Metadata only, so the jbd2 handle applies: without it this
            // whole-inode write races the running transaction's
            // read-modify-write of the inode-table block against a
            // concurrent metadata operation.
            let _update = self.volume.lock_inode_updates_writeback().await;
            let inode = self.load_inode().await?;
            self.volume.write_inode(self.inode_no, &inode).await?;
            if !self.volume.journaling() {
                // `mark_buffer_dirty` for the page of the inode table.
                narf_block::stats::account_write(PAGE_SIZE as u64);
            }
            Ok(())
        })
    }

    /// `page_mkwrite` (Linux `file_update_time`): a store through a
    /// mapping changed the data. Fault context cannot do I/O, so the times
    /// move in the cached inode only, and the inode is marked
    /// `I_DIRTY_SYNC` for `->write_inode` to persist. Later inode writes
    /// start from the cached inode (`load_inode`), so the times survive
    /// them. The fault holds no inode lock, so the times change in place:
    /// putting a copy back would undo an inode write in between, its size,
    /// block map or orphan link.
    fn note_mapped_store(&self) {
        let now = self.volume.current_time();
        {
            let mut state = self.state.lock();
            let Some(inode) = state.inode.as_mut() else {
                return;
            };
            inode.update_times_for_write(now);
            let inode = *inode;
            state.stat = Self::stat_from_inode(&self.volume, &inode);
        }
        self.wb.mark_dirty(I_DIRTY_SYNC);
    }

    /// `ext4_page_mkwrite`: a store into an immutable file is SIGBUS, however
    /// old the mapping is.
    fn refuses_mapped_stores(&self) -> bool {
        self.swapfile.load(core::sync::atomic::Ordering::Acquire)
            || FileOps::inode_flags(self) & narf_filesystem::FS_IMMUTABLE_FL != 0
    }
}

impl<B: BlockDevice + 'static> FileOps for Ext2Node<B> {
    /// Stored file data: no `.poll`, so `epoll_ctl` refuses it. Decided per
    /// inode — a FIFO or device node living in this filesystem dispatches
    /// elsewhere on open and stays pollable. See `fs_inode_can_poll`.
    fn can_poll(&self) -> bool {
        narf_filesystem::fs_inode_can_poll(self.stat().mode.file_type)
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let inode = self.load_inode().await?;
            // The VFS path walker (`resolve_async`) reads a symlink's target
            // via `FileOps::read`. A *fast* symlink (target ≤ 60 bytes, e.g.
            // Alpine's `/bin/cat` → `/bin/busybox`) stores the target inline in
            // the inode's `i_block[]` with no data blocks, so the generic
            // block-pointer walk below returns nothing — making every symlink
            // unresolvable (and every busybox applet "not found" in a mounted
            // distro rootfs). Serve the link target from the symlink-aware path.
            if inode.is_symlink() {
                let target = self.symlink_target(&inode).await?;
                let start = offset as usize;
                if start >= target.len() {
                    return Ok(0);
                }
                let n = (target.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&target[start..start + n]);
                return Ok(n);
            }
            if inode.is_dir() {
                return self.read_inode_at(&inode, offset, buf).await;
            }
            if inode.is_special() {
                return Err(FsError::NoDeviceAddress);
            }
            self.read_file(offset, buf).await
        })
    }

    /// `ext4_buffered_write_iter` → `generic_perform_write`: the bytes go
    /// into the page cache and the pages are marked dirty; writeback puts
    /// them on the device. Linux throttles the writer once per folio
    /// (`balance_dirty_pages_ratelimited`) with the inode locked; the lock
    /// here is the volume's, which a sleeping writer must not hold, so a
    /// long write is done in runs of [`WRITE_RUN`] bytes and throttled
    /// between them.
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let mut done = 0usize;
            let mut waits = narf_memory::reclaim::PageWaits::default();
            loop {
                let run = &buf[done..buf.len().min(done.saturating_add(WRITE_RUN))];
                let written = self
                    .volume
                    .retry_alloc(|| self.write_run(offset + done as u64, run))
                    .await;
                match written {
                    Ok(n) => {
                        done += n;
                        if n != 0 {
                            waits = narf_memory::reclaim::PageWaits::default();
                            balance_dirty_pages_ratelimited(&self.wb).await;
                        }
                        // After a short run the next one finds out why: for
                        // want of space it can be tried again.
                        if n == 0 || done == buf.len() {
                            return Ok(done);
                        }
                    }
                    // Every node the task may use, or its memory cgroup, is
                    // full. Wait here, with the volume's locks let go.
                    Err(FsError::OutOfMemory) if wait_for_folio(&mut waits) => {}
                    Err(error) if done == 0 => return Err(error),
                    Err(_) => return Ok(done),
                }
            }
        })
    }

    fn fsync<'a>(&'a self, data_only: bool) -> FsFuture<'a, ()> {
        self.fsync_range(0, u64::MAX, data_only)
    }

    /// `ext4_sync_file`: write this inode's dirty pages in the range and
    /// wait for them (`file_write_and_wait_range`), then make the inode
    /// durable and flush the device's volatile cache.
    ///
    /// Without a journal the inode step is `sync_inode_metadata`: a
    /// write defers size and block map to writeback, and writing
    /// the pages alone leaves the on-disk inode pointing at the old tree.
    /// Then everything commits, as for a directory or other non-regular
    /// file (`ext4_force_commit`).
    ///
    /// A journaled regular file's inode changes are in the journal already
    /// (`ext4_fsync_journal`): only the transaction that last changed it —
    /// for `fdatasync`, the last that changed its size or block map — has
    /// to commit, and none does when it has. The exception is an mmap
    /// store's times, which fault context leaves `I_DIRTY_SYNC` for
    /// `->write_inode`; that is written first, and only when dirty, so the
    /// flusher's pass over this inode is not waited out for nothing.
    fn fsync_range<'a>(&'a self, start: u64, end: u64, data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(async move {
            use core::sync::atomic::Ordering;
            self.volume.check_not_aborted()?;
            writeback::filemap_write_and_wait_range(&self.wb, start, end).await?;
            let regular = self.cached_inode().is_some_and(|inode| inode.is_regular());
            if !self.volume.journaling() || !regular {
                writeback::sync_inode_metadata(&self.wb, true).await?;
                return self.volume.sync_metadata().await;
            }
            let pending = if data_only {
                I_DIRTY_DATASYNC
            } else {
                I_DIRTY_SYNC | I_DIRTY_DATASYNC
            };
            if self.wb.state() & pending != 0 {
                writeback::sync_inode_metadata(&self.wb, true).await?;
            }
            let tid = if data_only {
                self.datasync_tid.load(Ordering::SeqCst)
            } else {
                self.sync_tid.load(Ordering::SeqCst)
            };
            self.volume.journal_complete(tid).await
        })
    }

    /// `sync_file_range(2)`: start and/or wait for writeback of the range's
    /// pages. No metadata, no device flush.
    fn sync_file_range<'a>(&'a self, start: u64, end: u64, flags: u32) -> FsFuture<'a, ()> {
        Box::pin(writeback::sync_file_range(&self.wb, start, end, flags))
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(self.volume.sync_filesystem())
    }

    /// FITRIM (`fstrim`) on this file — the first discard caller
    /// (#1166). Reads the `struct fstrim_range` through the
    /// fault-contained [`narf_filesystem::IoctlContext`], runs
    /// [`Ext2Volume::fitrim`](super::volume::Ext2Volume::fitrim),
    /// and writes the range back with `len` holding the bytes
    /// actually trimmed. Any other command keeps the default
    /// `ENOTTY` behaviour.
    /// Explicit FRAME declaration: filesystem metadata/page cache are shared FRAME state; fscrypt nests KEYS itself. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            if let Some(result) = self.fscrypt_ioctl(cmd, arg, context).await {
                return result;
            }
            if cmd != super::fitrim::FITRIM {
                return self.ioctl(cmd, arg as usize);
            }
            super::fitrim::check_permitted()?;
            let mut image = [0u8; super::fitrim::FSTRIM_RANGE_LEN];
            context.read(arg, &mut image)?;
            let range = super::fitrim::FstrimRange::decode(&image)?;
            let trimmed = self
                .volume
                .fitrim(range.start, range.len, range.minlen)
                .await?;
            let out = super::fitrim::FstrimRange {
                start: range.start,
                len: trimmed,
                minlen: range.minlen,
            };
            context.write(arg, &out.encode())?;
            Ok(0)
        })
    }

    fn stat(&self) -> Stat {
        self.state.lock().stat
    }

    fn mmap_is_ram(&self) -> bool {
        true
    }

    fn supports_mmap_fault(&self) -> bool {
        true
    }

    /// `filemap_fault`: expose the same canonical folio used by read/write.
    /// The page is not dirtied here: its PTE is writable only while the
    /// folio is dirty, and the first store through the mapping faults into
    /// `page_cache::mapped_folio_write_fault`, which dirties folio and inode
    /// (Linux `page_mkwrite`). Writeback write-protects the page again.
    fn mmap_fault_async<'a>(&'a self, offset: u64) -> FsFuture<'a, u64> {
        Box::pin(async move {
            if offset % PAGE_SIZE as u64 != 0 || offset >= self.stat().size {
                return Err(FsError::InvalidData);
            }
            let page = offset / PAGE_SIZE as u64;
            loop {
                let folio = self.file_page(page).await?;
                // A concurrent shrink publishes its new i_size before removing
                // folios. Never install a newly-obsolete page after that point.
                if offset >= self.stat().size {
                    return Err(FsError::InvalidData);
                }
                if !folio.published() {
                    continue;
                }
                return Ok(self
                    .mapping
                    .mmap_frame(&folio, self.mmap_backing_identity()));
            }
        })
    }

    fn fifo_shared(&self) -> Option<Arc<narf_filesystem::fifo::FifoShared>> {
        use narf_filesystem::fifo::FifoShared;
        self.state.lock().inode.filter(Inode::is_fifo)?;
        let mut fifo = self.fifo.lock();
        Some(Arc::clone(fifo.get_or_insert_with(FifoShared::for_inode)))
    }

    /// `st_rdev`: the device a device node names.
    fn rdev(&self) -> u64 {
        self.state
            .lock()
            .inode
            .map_or(0, |inode| u64::from(inode.rdev()))
    }

    fn ino(&self) -> u64 {
        // Real on-disk inode number — distinct per file, so musl's
        // DSO dedup by (st_dev, st_ino) never collapses two libraries.
        self.state.lock().inode_no as u64
    }

    fn atime_needs_update(&self, relatime: bool) -> bool {
        self.access_time_is_due(relatime)
    }

    fn update_atime(&self) {
        self.note_access()
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs_from_cache()
    }

    fn stat_async<'a>(&'a self) -> FsFuture<'a, Stat> {
        Box::pin(async move {
            let _ = self.load_inode().await?;
            Ok(self.state.lock().stat)
        })
    }

    /// ext4 sets `FOP_DONTCACHE`.
    fn supports_dontcache(&self) -> bool {
        true
    }

    /// `RWF_DONTCACHE` dropbehind: the range goes to disk, then its clean
    /// pages leave the cache — except any still mapped or otherwise held,
    /// which `folio_end_dropbehind` leaves alone too.
    fn drop_behind<'a>(&'a self, offset: u64, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let page = PAGE_SIZE as u64;
            let (first, end) = (offset / page, offset.saturating_add(len).div_ceil(page));
            self.write_back_dirty(first, end).await?;
            self.mapping.drop_clean_range(first, end);
            Ok(())
        })
    }

    /// `ext4_bmap` / `generic_block_bmap` (FIBMAP): the device block that
    /// holds the file's `block`, both counted in `block_size` units. A hole
    /// is 0, as Linux answers. A `block_size` larger than the filesystem's
    /// maps only when its filesystem blocks are contiguous and aligned (else
    /// 0); one that neither divides nor is a multiple of it is refused.
    /// Preallocated (unwritten) extents map to their blocks. Hibernation
    /// maps its image file through this, as Linux's swap-file setup does.
    fn bmap<'a>(&'a self, block: u64, block_size: u32) -> FsFuture<'a, u64> {
        Box::pin(async move {
            let fs_bs = self.volume.block_size() as u64;
            let bs = u64::from(block_size);
            if bs == 0 || (fs_bs % bs != 0 && bs % fs_bs != 0) {
                return Err(FsError::InvalidData);
            }
            let byte = block.checked_mul(bs).ok_or(FsError::InvalidData)?;
            let first = self.locate_block(byte / fs_bs).await?;
            if first == 0 {
                return Ok(0);
            }
            if bs <= fs_bs {
                return Ok((first * fs_bs + byte % fs_bs) / bs);
            }
            if (first * fs_bs) % bs != 0 {
                return Ok(0);
            }
            for k in 1..bs / fs_bs {
                if self.locate_block(byte / fs_bs + k).await? != first + k {
                    return Ok(0);
                }
            }
            Ok(first * fs_bs / bs)
        })
    }

    /// `ext4_iomap_swap_activate`: a regular file's blocks stay where they are
    /// until it is written, resized or removed. An encrypted file cannot be
    /// swapped to, since swap I/O bypasses the filesystem (`swapon`).
    fn swap_device(&self) -> Option<TcbArc<dyn narf_block::BlockDeviceSync>> {
        // A device node is not storage of this filesystem: the volume's own
        // device must not answer for the one it names.
        let refused = self.state.lock().inode.is_none_or(|inode| {
            inode.is_special() || inode.flags & crate::volume::fscrypt::EXT4_ENCRYPT_FL != 0
        });
        if refused {
            return None;
        }
        self.volume.device.sync_device()
    }

    fn pin_blocks<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _update = self.volume.lock_inode_updates().await?;
            self.swapfile
                .store(true, core::sync::atomic::Ordering::Release);
            Ok(())
        })
    }

    fn unpin_blocks(&self) {
        self.swapfile
            .store(false, core::sync::atomic::Ordering::Release);
    }

    fn fallocate_modes(&self) -> u32 {
        // KEEP_SIZE | PUNCH_HOLE | ZERO_RANGE, and COLLAPSE_RANGE | INSERT_RANGE:
        // `ext4_fallocate` does not shift ciphertext.
        if self.is_encrypted() {
            0x13
        } else {
            0x3b
        }
    }

    /// `ext4_fallocate`. The VFS checks (`vfs_fallocate`: argument ranges,
    /// mode combinations, fd mode, file type, immutable/append-only) are the
    /// syscall layer's; what reaches here is a valid request.
    fn fallocate<'a>(&'a self, mode: u32, offset: u64, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            const KEEP_SIZE: u32 = 0x01;
            const PUNCH_HOLE: u32 = 0x02;
            const ZERO_RANGE: u32 = 0x10;
            if mode == PUNCH_HOLE | KEEP_SIZE {
                return self.punch_hole(offset, len).await;
            }
            const COLLAPSE_RANGE: u32 = 0x08;
            const INSERT_RANGE: u32 = 0x20;
            if mode & !KEEP_SIZE == ZERO_RANGE {
                return self.zero_range(mode & KEEP_SIZE != 0, offset, len).await;
            }
            if mode == COLLAPSE_RANGE || mode == INSERT_RANGE {
                // `ext4_fallocate`: shifting would move ciphertext to block
                // numbers its IVs do not belong to.
                if self.is_encrypted() {
                    return Err(FsError::Unsupported);
                }
                return self.shift_range(mode == INSERT_RANGE, offset, len).await;
            }
            // Modes this filesystem implements; anything else is
            // `ext4_fallocate`'s -EOPNOTSUPP.
            if mode & !KEEP_SIZE != 0 {
                return Err(FsError::Unsupported);
            }
            self.volume
                .retry_alloc(|| self.try_preallocate(mode & KEEP_SIZE != 0, offset, len))
                .await
        })
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // `inode_newsize_ok`: past `s_maxbytes` is EFBIG.
            if len > self.volume.max_file_size() {
                return Err(FsError::FileTooLarge);
            }
            let new_size = len;
            // A folio under writeback past the new EOF (or holding it)
            // is writing to blocks this truncate is about to free or
            // zero: wait for it outside the lock, then re-check under
            // the lock — writeback takes the lock to start a folio, so
            // none can start once the check passes. Linux waits on the
            // folio lock in `truncate_pagecache` the same way.
            //
            // The rest of the page that holds the new end is zeroed below, under
            // the lock. That page is read here, before anything is changed, and
            // held until the end: without it the file would end up shorter with
            // its old bytes behind the new end. While memory is short this waits;
            // if it gives up, the file stays as it was (`ext2_setsize` calls
            // `block_truncate_page` first).
            let first_wait_page = len / PAGE_SIZE as u64;
            let mut waits = narf_memory::reclaim::PageWaits::default();
            let (_update, _tail) = loop {
                let _read = if self.truncate_zeroes_tail(len).await? {
                    match self.file_page(first_wait_page).await {
                        Ok(page) => Some(page),
                        Err(FsError::OutOfMemory) if wait_for_folio(&mut waits) => continue,
                        Err(error) => return Err(error),
                    }
                } else {
                    None
                };
                self.mapping
                    .wait_writeback_range(first_wait_page, u64::MAX)
                    .await;
                let guard = self.volume.lock_inode_updates().await?;
                // Another change to the file may have dropped the page meanwhile,
                // or have moved the end of the file past `len`.
                let zeroes_tail = self.truncate_zeroes_tail(len).await?;
                let tail = if zeroes_tail {
                    self.mapping.lookup(first_wait_page)
                } else {
                    None
                };
                if tail.is_some() == zeroes_tail
                    && !self.mapping.writeback_in_range(first_wait_page, u64::MAX)
                {
                    break (guard, tail);
                }
                drop(guard);
            };
            let inode_no = self.state.lock().inode_no;
            let mut inode = self.load_inode().await?;
            if inode.is_dir() || inode.is_special() {
                return Err(FsError::InvalidPath);
            }
            inode.check_removable()?;
            // `inode_newsize_ok`: a swap file may grow, which moves no block.
            if len <= inode.size {
                self.check_not_swapfile()?;
            }
            let old_size = inode.size;
            if len < old_size {
                // Publish i_size first so a racing fault at/after the new EOF
                // fails. Then revoke every existing borrowed PTE before cache
                // folios are removed or block ownership changes.
                let mut visible = inode;
                visible.size = new_size;
                self.set_cached_inode(visible);
                if let Err(error) = narf_filesystem::unmap_mapping_range(self, len) {
                    self.set_cached_inode(inode);
                    return Err(error);
                }
            }
            // A linked shrink is recorded on the orphan list, with the new
            // i_size, before any block is freed (#3587, Linux
            // `ext4_setattr` -> `ext4_orphan_add`): in the transaction of
            // the first frees, or an earlier one when a large truncate
            // commits between chunks, so a crash mid-free is finished to
            // i_size by orphan_cleanup at the next mount instead of leaving
            // freed blocks still mapped. Nothing has to commit first: the
            // tail zeroing below is ordered data of the same transaction.
            // Growing needs no record.
            let orphaned = len < old_size && inode.links_count != 0;
            if orphaned {
                inode.size = new_size;
                if let Err(error) = self.volume.orphan_add(inode_no, &mut inode).await {
                    self.set_cached_inode(inode);
                    return Err(error);
                }
                if let Err(error) = self.volume.write_inode(inode_no, &inode).await {
                    self.set_cached_inode(inode);
                    return Err(error);
                }
            }
            if len == 0 {
                if let Err(error) = self.volume.truncate_inode(inode_no, &mut inode).await {
                    self.set_cached_inode(inode);
                    return Err(error);
                }
            } else {
                // Growing is size only: the new range reads as a hole.
                inode.size = new_size;
            }
            if len <= old_size {
                // `ext2_setsize` / `ext4_truncate` -> `block_truncate_page`:
                // zero the rest of the block holding the new EOF. Done
                // before the size shrinks in the cached inode so the page
                // still fills with the pre-truncate contents. Also when
                // the size stays the same: a shrink that failed here
                // published its size.
                if let Err(error) = self.zero_tail_after(&mut inode, len).await {
                    self.set_cached_inode(inode);
                    return Err(error);
                }
                // `truncate_pagecache`: drop every page wholly past the new
                // EOF — BEFORE its blocks are freed, so no cached page can
                // be written back into a block another file now owns.
                self.mapping.remove_from(len.div_ceil(PAGE_SIZE as u64));
            }
            // `ext4_truncate`: release every block wholly past the new
            // EOF. Keeping them mapped let the next extension read the
            // pre-truncate bytes back (fsx: truncate down, then write
            // past a hole or fallocate, then read). Also when the size
            // stays the same (`ext4_setattr`): blocks allocated past EOF,
            // or left there by a shrink that failed.
            if len != 0 && len <= old_size {
                let first = len.div_ceil(self.volume.block_size() as u64);
                if let Err(error) = self
                    .volume
                    .truncate_inode_from(inode_no, &mut inode, first)
                    .await
                {
                    self.set_cached_inode(inode);
                    return Err(error);
                }
            }
            // `do_truncate` sets ATTR_MTIME | ATTR_CTIME: a truncate
            // moves both times, even to the size the file already has.
            inode.touch_ctime_mtime(self.volume.current_time());
            // Also the record of an earlier shrink that failed.
            if len <= old_size && inode.links_count != 0 {
                if let Err(error) = self.volume.orphan_del(inode_no, &mut inode).await {
                    self.set_cached_inode(inode);
                    return Err(error);
                }
            }
            if let Err(error) = self.volume.write_inode(inode_no, &inode).await {
                self.set_cached_inode(inode);
                return Err(error);
            }
            Ok(())
        })
    }

    fn inode_flags(&self) -> u32 {
        self.cached_inode().map_or(0, |inode| inode.user_flags())
    }

    fn fileattr_get<'a>(&'a self, _fsx: bool) -> FsFuture<'a, narf_filesystem::FileAttr> {
        Box::pin(self.read_fileattr())
    }

    fn fileattr_set<'a>(&'a self, attr: narf_filesystem::FileAttr) -> FsFuture<'a, ()> {
        Box::pin(self.apply_fileattr(attr))
    }

    fn owners(&self) -> (u32, u32) {
        self.state
            .lock()
            .inode
            .map_or((0, 0), |inode| (inode.uid, inode.gid))
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _update = self.volume.lock_inode_updates().await?;
            let inode_no = self.state.lock().inode_no;
            let mut inode = self.load_inode().await?;
            inode.check_not_immutable()?;
            inode.uid = uid;
            inode.gid = gid;
            if !inode.is_dir() {
                // Linux chown kills privilege-bearing mode bits on
                // non-directories (ATTR_KILL_SUID/ATTR_KILL_SGID).
                inode.mode &= !0o6000;
            }
            inode.touch_ctime(self.volume.current_time());
            self.volume.write_inode(inode_no, &inode).await?;
            let stat = Self::stat_from_inode(&self.volume, &inode);
            let mut state = self.state.lock();
            state.inode = Some(inode);
            state.stat = stat;
            Ok(())
        })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _update = self.volume.lock_inode_updates().await?;
            let inode_no = self.state.lock().inode_no;
            let mut inode = self.load_inode().await?;
            inode.check_not_immutable()?;
            inode.mode = (inode.mode & S_IFMT) | (perms & 0o7777);
            inode.touch_ctime(self.volume.current_time());
            self.volume.write_inode(inode_no, &inode).await?;
            self.acl_chmod_locked(inode_no, perms).await?;
            self.refresh_cached_inode(inode_no).await
        })
    }

    fn set_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(self.apply_times(atime_ns, mtime_ns))
    }

    /// For a caller that cannot await, as `lookup` below.
    fn set_times(
        &self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> Result<(), FsError> {
        // On the heap: what it does can be deep in the stack already.
        narf_filesystem::wait_sync(self.set_times_async(atime_ns, mtime_ns))
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(self.xattr_set(name, Some(value), flags))
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(self.xattr_get(name))
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(self.xattr_list())
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(self.xattr_set(name, None, 0))
    }

    /// Bridge an opened-directory fd to its `DirOps`. `resolve_async`
    /// returns a directory as an `Ext2Node` *FileOps* (see
    /// `lookup_async`), so `open(dir, O_DIRECTORY)` installs that
    /// FileOps in the fd table; `sys_getdents64` then needs `as_dir()`
    /// to recover the `DirOps` view. Returns `None` for non-directories
    /// so `getdents64` on a regular-file fd is ENOTDIR. The view is this
    /// same node: one in-memory inode per on-disk inode.
    /// `fscrypt_file_open`: an encrypted regular file opens only with its
    /// key (`ENOKEY`); a directory or symlink opens either way.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        let inode = self.state.lock().inode;
        // `init_special_inode` hands these to their driver. None is bound
        // through a node on disk here, so the open is ENXIO, as Linux has
        // it for a number no driver claims and for a socket. A FIFO opens
        // through [`FileOps::fifo_shared`].
        if inode.is_some_and(|i| i.is_special() && !i.is_fifo()) {
            return Err(FsError::NoDeviceAddress);
        }
        if inode.is_some_and(|i| i.is_regular()) && self.is_encrypted() {
            narf_filesystem::wait_sync_boxed(|| self.contents_key())?;
        }
        Ok(None)
    }

    fn forbid_first_link(&self) {
        self.linkable
            .store(false, core::sync::atomic::Ordering::Release);
    }

    /// For a directory's [`DirOps::check_open_child`] and
    /// [`DirOps::link_node`] to find its own node.
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn as_dir(&self) -> Option<TcbArc<dyn DirOps>> {
        if self.state.lock().stat.mode.file_type != FileType::Dir {
            return None;
        }
        self.self_weak
            .upgrade()
            .map(|node| node as TcbArc<dyn DirOps>)
    }
}

impl<B: BlockDevice + 'static> DirOps for Ext2Node<B> {
    fn ino(&self) -> u64 {
        self.state.lock().inode_no as u64
    }

    /// `fscrypt_file_open` against this directory (`ext4_file_open`): only
    /// an encrypted directory checks, and only a file of this volume.
    fn check_open_child<'a>(&'a self, child: &'a dyn FileOps) -> Option<FsFuture<'a, ()>> {
        if self.known_unencrypted() {
            return None;
        }
        let child = child.as_any()?.downcast_ref::<Ext2Node<B>>()?;
        if !TcbArc::ptr_eq(&child.volume, &self.volume) {
            return None;
        }
        Some(Box::pin(self.file_open_check(child)))
    }

    fn dir_atime_needs_update(&self, relatime: bool) -> bool {
        self.access_time_is_due(relatime)
    }

    fn update_dir_atime(&self) {
        self.note_access()
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs_from_cache()
    }

    /// The directory's on-disk `i_mtime` with ext4 nanoseconds. Without it
    /// every ext2/ext4 directory stat'd as the epoch, so fontconfig judged
    /// every system font cache stale (it compares the font directory's exact
    /// `st_mtim`) and rescanned all fonts on each application start.
    fn dir_mtime_ns(&self) -> narf_filesystem::WallNs {
        self.state.lock().inode.map_or(0, |i| i.mtime_ns())
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            TcbArc::as_ptr(&self.volume) as *const () as usize,
            0,
            u64::from(self.inode_no),
        )
    }

    /// Not for an encrypted directory: its names change meaning when the
    /// key is added or removed, so they are never served from the dentry
    /// cache (fscrypt's `d_revalidate` drops them).
    fn rcu_walkable(&self) -> bool {
        !self.is_encrypted()
    }

    /// FITRIM on this directory fd — the path `fstrim(8)` uses (it
    /// opens the mount point and issues FITRIM on the directory
    /// fd). `input` is the already-copied `struct fstrim_range`
    /// image; the reply carries it back with `len` holding the
    /// bytes actually trimmed.
    /// Explicit FRAME declaration: filesystem metadata/page cache are shared FRAME state; fscrypt nests KEYS itself. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_async<'a>(
        &'a self,
        cmd: u32,
        _arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> FsFuture<'a, FsIoctlReply> {
        Box::pin(async move {
            if cmd != super::fitrim::FITRIM {
                return Err(FsError::Unsupported);
            }
            super::fitrim::check_permitted()?;
            if out_size < super::fitrim::FSTRIM_RANGE_LEN {
                return Err(FsError::InvalidData);
            }
            let range = super::fitrim::FstrimRange::decode(input)?;
            let trimmed = self
                .volume
                .fitrim(range.start, range.len, range.minlen)
                .await?;
            Ok(FsIoctlReply {
                result: 0,
                output: super::fitrim::FstrimRange {
                    start: range.start,
                    len: trimmed,
                    minlen: range.minlen,
                }
                .encode()
                .to_vec(),
            })
        })
    }

    /// The fscrypt ioctls on a directory descriptor, where
    /// `FS_IOC_SET_ENCRYPTION_POLICY` and `FS_IOC_ADD_ENCRYPTION_KEY` are
    /// usually issued.
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            self.fscrypt_ioctl(cmd, arg, context)
                .await
                .unwrap_or(Err(FsError::Unsupported))
        })
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        // Ext2 lookups are fundamentally async (inode + directory-block reads),
        // but the sync VFS API must still work for callers that can't await —
        // notably bind-mount source resolution (`build_bind_fs` walking a DEEP
        // StateDirectory= path such as /var/lib/systemd/linger) and mount-subtree
        // cloning. Drive the async lookup to completion via the SPIN bridge: it
        // is re-entrancy-safe inside a syscall's executor poll and never halts,
        // so the block-device IRQ (IRQs are enabled on this path, and no mount
        // lock is held) completes the reads. Returning None made every deep bind
        // fail NotFound → ENOENT → 226/EXIT_NAMESPACE (logind et al.).
        self.try_lookup(name).ok()
    }

    /// `ext2_lookup`: the node, `NotFound` for an absent name, or the error
    /// that stopped the lookup (a failed directory-block read is `Io`, never
    /// a miss the VFS could cache).
    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        narf_filesystem::wait_sync(self.lookup_async(name))
    }

    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        narf_filesystem::wait_sync(self.lookup_dir_async(name))
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let (node, _) = self.find_child(name).await?;
            self.check_lookup_child(&node).await?;
            Ok(node as TcbArc<dyn FileOps>)
        })
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        // See `lookup`: drive the async directory lookup to completion so the
        // synchronous VFS API resolves real entries on this block-backed FS.
        self.try_lookup_dir(name).ok()
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let (node, found_type) = self.find_child(name).await?;
            // Honour the on-disk inode mode rather than the rev-0
            // dirent type byte, which is unreliable on rev-0 volumes
            // (overlap with the high byte of `name_len`).
            if !node.load_inode().await?.is_dir() && found_type != ftype::DIR {
                return Err(FsError::NotFound);
            }
            self.check_lookup_child(&node).await?;
            Ok(node as TcbArc<dyn DirOps>)
        })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = VfsDirEntry> + 'a> {
        // Disk-backed FS — sync iteration is unsupported.
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, _cursor: usize, _max: usize) -> Vec<(String, FileType)> {
        Vec::new()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move {
            let inode = self.load_inode().await?;
            let crypt = self.crypt_state_for(&inode).await?;
            if !matches!(crypt, Crypt::Plain) {
                // The listing an encrypted directory shows, through the
                // same name translation as `readdir`.
                let mut out = Vec::new();
                let mut pos = DIR_POS_FIRST;
                while out.len() < cursor.saturating_add(max) {
                    let batch = self.readdir_async(pos, 64).await?;
                    let Some(last) = batch.last() else {
                        break;
                    };
                    pos = last.next;
                    out.extend(batch.into_iter().map(|e| (e.name, e.file_type)));
                }
                return Ok(out.into_iter().skip(cursor).take(max).collect());
            }
            self.volume
                .dir_read(self.inode_no, move || self.enumerate_once(cursor, max))
                .await
        })
    }

    /// `ext2_readdir` (and `ext4_readdir` for a directory read linearly): an
    /// entry's position is the byte offset of its record and its `next` the
    /// offset of the record after it (`ctx->pos += rec_len`). An unlink folds
    /// the record into the one before it and a create fills free space in
    /// place, so the records not touched keep their offsets across both.
    /// `DIR_POS_FIRST` reads from byte 0, where the on-disk `.` and `..`
    /// (which the VFS passes over) lead the listing.
    ///
    /// An indexed directory (`EXT4_INDEX_FL` on a `dir_index` filesystem)
    /// is read in hash order from hash positions instead, as
    /// `ext4_dx_readdir` reads it: a leaf split moves records, so their
    /// offsets do not last (`Ext2Volume::dx_readdir`).
    ///
    /// No lock is held (Linux holds the directory's `i_rwsem` shared): a
    /// read a change to this directory overlapped is made again
    /// (`Ext2Volume::dir_read`).
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<ReaddirEntry>> {
        Box::pin(
            self.volume
                .dir_read(self.inode_no, move || self.readdir_once(pos, max)),
        )
    }

    fn dir_mode(&self) -> u16 {
        self.state.lock().stat.mode.perms
    }

    fn set_dir_mode_async<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _update = self.volume.lock_inode_updates().await?;
            let inode_no = self.state.lock().inode_no;
            let mut inode = self.load_inode().await?;
            inode.check_not_immutable()?;
            inode.mode = (inode.mode & S_IFMT) | (perms & 0o7777);
            inode.touch_ctime(self.volume.current_time());
            self.volume.write_inode(inode_no, &inode).await?;
            self.acl_chmod_locked(inode_no, perms).await?;
            self.refresh_cached_inode(inode_no).await
        })
    }

    fn set_dir_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(self.apply_times(atime_ns, mtime_ns))
    }

    fn dir_inode_flags(&self) -> u32 {
        FileOps::inode_flags(self)
    }

    fn dir_fileattr_get<'a>(&'a self, _fsx: bool) -> FsFuture<'a, narf_filesystem::FileAttr> {
        Box::pin(self.read_fileattr())
    }

    fn dir_fileattr_set<'a>(&'a self, attr: narf_filesystem::FileAttr) -> FsFuture<'a, ()> {
        Box::pin(self.apply_fileattr(attr))
    }

    fn dir_owners(&self) -> (u32, u32) {
        self.state
            .lock()
            .inode
            .map_or((0, 0), |inode| (inode.uid, inode.gid))
    }

    fn set_dir_owners_async<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _update = self.volume.lock_inode_updates().await?;
            let inode_no = self.state.lock().inode_no;
            let mut inode = self.load_inode().await?;
            inode.check_not_immutable()?;
            inode.uid = uid;
            inode.gid = gid;
            inode.touch_ctime(self.volume.current_time());
            self.volume.write_inode(inode_no, &inode).await?;
            let stat = Self::stat_from_inode(&self.volume, &inode);
            let mut state = self.state.lock();
            state.inode = Some(inode);
            state.stat = stat;
            Ok(())
        })
    }

    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(self.volume.sync_metadata())
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(self.volume.sync_filesystem())
    }

    // Directory-mutation surface — wired through to the
    // `dir_mut::dir_*` helpers on `Ext2Volume`. Each method:
    //   * resolves this node's parent-inode number,
    //   * dispatches to the volume operation,
    //   * returns a fresh handle for create/mkdir/symlink.
    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_with_attrs(name, 0o644, 0, 0)
    }

    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_leaf(name, Inode::new_regular(perms), uid, gid)
    }

    fn create_socket<'a>(&'a self, name: &'a str, perms: u16) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_socket_with_attrs(name, perms, 0, 0)
    }

    fn create_socket_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_leaf(name, Inode::new_socket(perms), uid, gid)
    }

    fn mknod<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.mknod_with_attrs(name, file_type, rdev, 0o600, 0, 0)
    }

    /// `ext4_mknod`. LINUX-GAP: FIFOs, sockets and whiteouts, no other device
    /// nodes: opening one here would lead to no device.
    fn mknod_with_attrs<'a>(
        &'a self,
        name: &'a str,
        file_type: FileType,
        rdev: u64,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        let inode = match file_type {
            FileType::Fifo => Inode::new_fifo(perms),
            FileType::Socket => Inode::new_socket(perms),
            FileType::Special if rdev == 0 => {
                let mut whiteout = Inode::new_whiteout();
                whiteout.mode |= perms & 0o7777;
                whiteout
            }
            _ => return Box::pin(async { Err(FsError::Unsupported) }),
        };
        self.create_leaf(name, inode, uid, gid)
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        let attrs = NewDirAttrs {
            perms: 0o755,
            uid: 0,
            gid: 0,
        };
        self.mkdir_with_attrs(name, attrs)
    }

    fn mkdir_with_attrs<'a>(
        &'a self,
        name: &'a str,
        attrs: NewDirAttrs,
    ) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let parent_ino = self.state.lock().inode_no;
            let (disk, ctx) = self.new_entry(name, true).await?;
            let node = self
                .volume
                .dir_create_directory_crypt(parent_ino, &disk, attrs, ctx.as_deref())
                .await?;
            Ok(node as TcbArc<dyn DirOps>)
        })
    }
    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let parent_ino = self.state.lock().inode_no;
            let (disk, _, _) = self.find_entry(name).await?;
            self.volume.dir_unlink(parent_ino, &disk).await
        })
    }
    /// `link(2)` within this directory: ext2/ext4 `ext4_link` adds a dirent
    /// for the existing inode and bumps `i_links_count`.
    fn link<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[new_name]);
            let parent_ino = self.state.lock().inode_no;
            self.hardlink_into(parent_ino, old_name, parent_ino, new_name)
                .await
        })
    }

    /// `link(2)` into another directory of the SAME volume. A directory of a
    /// different filesystem is EXDEV territory, which the syscall resolves
    /// before it gets here; refuse it rather than write a foreign inode
    /// number into this volume.
    fn link_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
    ) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let (volume_id, _, new_parent) = new_dir.dcache_identity();
            if volume_id != TcbArc::as_ptr(&self.volume) as *const () as usize {
                return Err(FsError::Unsupported);
            }
            let new_parent = u32::try_from(new_parent).map_err(|_| FsError::InvalidData)?;
            let _path_mutation = narf_filesystem::begin_path_mutation(new_dir, &[new_name]);
            let old_parent = self.state.lock().inode_no;
            self.hardlink_into(old_parent, old_name, new_parent, new_name)
                .await
        })
    }

    /// `linkat(2)` of an open file: `vfs_link`, then `ext4_link`.
    fn link_node<'a>(&'a self, name: &'a str, node: TcbArc<dyn FileOps>) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let source = node
                .as_any()
                .and_then(|any| any.downcast_ref::<Ext2Node<B>>())
                .filter(|source| TcbArc::ptr_eq(&source.volume, &self.volume))
                .ok_or(FsError::CrossDevice)?;
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let disk = self.prepare_link(source.inode_no, name).await?;
            self.volume
                .dir_hardlink(self.inode_no, &disk, source.inode_no)
                .await
        })
    }

    fn supports_tmpfile(&self) -> bool {
        true
    }

    /// `ext4_tmpfile`: a file without a link on the orphan record, which the
    /// last close releases unless [`Self::link_node`] gave it a name.
    fn tmpfile<'a>(&'a self, mode: u32, uid: u32, gid: u32) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let ctx = self.unnamed_context().await?;
            let inode = Inode::new_regular((mode & 0o7777) as u16);
            let node = self
                .volume
                .create_tmpfile(self.inode_no, inode, (uid, gid), ctx.as_deref())
                .await?;
            Ok(node as TcbArc<dyn FileOps>)
        })
    }

    /// `ext4_rename` across directories of this volume. The VFS has already
    /// done `do_renameat2`'s checks (same mount, types, permissions);
    /// `dir_rename` decides whether a directory would go below itself, moves
    /// the dirent, replaces a victim (an empty directory only), and rebalances
    /// link counts and a moved directory's `..`. Without this every cross-directory move on ext2/ext4 fell back to
    /// EXDEV (directories) or a link+unlink emulation (files). A
    /// `RENAME_NOREPLACE` rename comes here within one directory too, so the
    /// flag reaches `dir_rename`. `RENAME_EXCHANGE` is `ext4_cross_rename`.
    fn rename_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        flags: u32,
    ) -> FsFuture<'a, ()> {
        const RENAME_NOREPLACE: u32 = 1;
        const RENAME_EXCHANGE: u32 = 2;
        if flags == RENAME_EXCHANGE && self.supports_exchange() {
            return Box::pin(self.exchange_with(old_name, new_dir, new_name));
        }
        // The VFS answers EINVAL, as `ext4_rename2` and `ext2_rename` do for a
        // flag that they do not take.
        if flags & !RENAME_NOREPLACE != 0 {
            return Box::pin(async { Err(FsError::Unsupported) });
        }
        let opts = RenameOpts {
            noreplace: flags & RENAME_NOREPLACE != 0,
            whiteout: None,
        };
        Box::pin(self.rename_into(old_name, new_dir, new_name, opts))
    }

    /// A mount as `ext2` has the flags of `ext2_rename`, which are
    /// `RENAME_NOREPLACE` alone.
    fn supports_exchange(&self) -> bool {
        !self.volume.is_ext2_type()
    }

    /// `ext4_rename` with `RENAME_WHITEOUT`.
    fn rename_whiteout<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        noreplace: bool,
        owner: (u32, u32),
    ) -> FsFuture<'a, ()> {
        if self.volume.is_ext2_type() {
            return Box::pin(async { Err(FsError::Unsupported) });
        }
        let opts = RenameOpts {
            noreplace,
            whiteout: Some(owner),
        };
        Box::pin(self.rename_into(old_name, new_dir, new_name, opts))
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let parent_ino = self.state.lock().inode_no;
            let (disk, _, _) = self.find_entry(name).await?;
            self.volume.dir_rmdir(parent_ino, &disk).await
        })
    }
    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[old_name, new_name]);
            let parent_ino = self.state.lock().inode_no;
            let (old_disk, new_disk) = self.prepare_rename(old_name, self, new_name).await?;
            self.volume
                .dir_rename(parent_ino, &old_disk, parent_ino, &new_disk, false)
                .await
        })
    }
    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.symlink_with_owner(name, target, 0, 0)
    }

    fn symlink_with_owner<'a>(
        &'a self,
        name: &'a str,
        target: &'a str,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            let _path_mutation = narf_filesystem::begin_path_mutation(self, &[name]);
            let parent_ino = self.state.lock().inode_no;
            let (disk, ctx) = self.new_entry(name, true).await?;
            let target = target.as_bytes();
            let node = self
                .volume
                .dir_create_symlink_crypt(parent_ino, &disk, target, (uid, gid), ctx.as_deref())
                .await?;
            Ok(node as TcbArc<dyn FileOps>)
        })
    }

    /// `Some(false)` for a directory whose inode carries no xattr at all —
    /// the path-walk permission check then skips the ACL read — else "ask
    /// properly".
    fn access_acl_present(&self) -> Option<bool> {
        match self.state.lock().inode {
            Some(inode) if !inode.has_xattrs => Some(false),
            _ => None,
        }
    }

    /// The directory's `system.posix_acl_default` in uapi form, for the
    /// VFS's `posix_acl_create` at create time.
    fn default_acl(&self) -> Option<Vec<u8>> {
        narf_filesystem::wait_sync_boxed(|| {
            self.xattr_get(narf_filesystem::XATTR_NAME_POSIX_ACL_DEFAULT)
        })
        .ok()
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        Box::pin(self.xattr_set(name, Some(value), flags))
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(self.xattr_get(name))
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(self.xattr_list())
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(self.xattr_set(name, None, 0))
    }
}

// ── extended attributes and POSIX ACLs ──────────────────────────────
//
// Storage is `volume::xattr`. The ACL rules are `fs/ext4/acl.c`:
// `ext4_set_acl` runs `posix_acl_update_mode` for an ACCESS ACL (the mode's
// permission bits become the ACL's, and an ACL that is exactly the mode is
// not stored), `__ext4_set_acl` refuses a DEFAULT ACL on a non-directory
// (`acl ? -EACCES : 0`), and `ext4_setattr` -> `posix_acl_chmod` keeps the
// stored ACL's mask/group entry in step with a chmod. `inode_owner_or_capable`
// is the syscall layer's (see `xattr_permission_check`).

/// `setxattr(2)` flags.
const XATTR_CREATE: u32 = 1;
const XATTR_REPLACE: u32 = 2;

impl<B: BlockDevice + 'static> Ext2Node<B> {
    /// `atime_needs_update`. A read has loaded the inode; one that is not loaded
    /// was not read.
    fn access_time_is_due(&self, relatime: bool) -> bool {
        if self.volume.is_read_only() || self.volume.is_frozen() {
            return false;
        }
        let Some(inode) = self.cached_inode() else {
            return false;
        };
        let now = self.volume.current_time();
        inode.flags & narf_filesystem::FS_NOATIME_FL == 0
            && narf_filesystem::atime::needs_update(
                relatime,
                inode.atime_ns(),
                inode.mtime_ns(),
                inode.ctime_ns(),
                now.wall_ns(),
            )
    }

    /// `generic_update_time` for `S_ATIME`. The time changes in the cached inode
    /// alone, without a lock that a reader would wait for, and goes to the disk
    /// with the next write of the inode, or by writeback
    /// ([`Self::note_mapped_store`]).
    ///
    /// A change of the inode that is under way can put the time back. With
    /// `relatime` the next read sets it again, as the change moves ctime.
    fn note_access(&self) {
        let now = self.volume.current_time();
        self.volume.with_access_time_write(|| {
            {
                let mut state = self.state.lock();
                let Some(inode) = state.inode.as_mut() else {
                    return;
                };
                inode.set_atime(now);
            }
            self.wb.mark_dirty(I_DIRTY_SYNC);
        });
    }

    /// [`DirOps::enumerate_async`] of a directory that is not encrypted, once,
    /// whatever changes meanwhile.
    async fn enumerate_once(
        &self,
        cursor: usize,
        max: usize,
    ) -> Result<Vec<(String, FileType)>, FsError> {
        let inode = self.load_inode().await?;
        let mut out: Vec<(String, FileType)> = Vec::new();
        let mut unknown_types = Vec::new();
        let mut idx = 0usize;
        self.walk_dir(&inode, |name, ino, ft| {
            if ino == 0 {
                return true;
            }
            if idx >= cursor {
                let typ = match ft {
                    ftype::DIR => FileType::Dir,
                    ftype::SYMLINK => FileType::Symlink,
                    ftype::SOCK => FileType::Socket,
                    ftype::CHRDEV => FileType::Special,
                    ftype::BLKDEV => FileType::Block,
                    ftype::FIFO => FileType::Fifo,
                    ftype::REGULAR => FileType::File,
                    // Without the filetype feature, the on-disk dirent
                    // carries only the inode number and name length.
                    ftype::UNKNOWN => {
                        unknown_types.push((out.len(), ino));
                        FileType::File
                    }
                    _ => FileType::File,
                };
                out.push((String::from(name), typ));
                if out.len() >= max {
                    return false;
                }
            }
            idx += 1;
            true
        })
        .await?;
        for (index, ino) in unknown_types {
            out[index].1 = Self::inode_file_type(&self.volume.read_inode(ino).await?);
        }
        Ok(out)
    }

    /// [`DirOps::readdir_async`], once, whatever changes meanwhile.
    async fn readdir_once(&self, pos: u64, max: usize) -> Result<Vec<ReaddirEntry>, FsError> {
        let inode = self.load_inode().await?;
        #[cfg(feature = "test-hooks")]
        crate::volume::dir_seq::test_hooks::dir_read_pause_point(self.inode_no).await;
        let from = if pos <= DIR_POS_FIRST { 0 } else { pos };
        let mut out: Vec<ReaddirEntry> = Vec::new();
        if max == 0 {
            return Ok(out);
        }
        let crypt = self.crypt_state_for(&inode).await?;
        let encrypted = !matches!(crypt, Crypt::Plain);
        let mut crypt_error = None;
        let mut unknown_types = Vec::new();
        let mut push = |name: &str, ino: u32, ft: u8, next: u64| {
            let file_type = match ft {
                ftype::DIR => FileType::Dir,
                ftype::SYMLINK => FileType::Symlink,
                ftype::SOCK => FileType::Socket,
                ftype::CHRDEV => FileType::Special,
                ftype::BLKDEV => FileType::Block,
                ftype::FIFO => FileType::Fifo,
                ftype::REGULAR => FileType::File,
                // Without the filetype feature the record carries only
                // the inode number and name length.
                ftype::UNKNOWN => {
                    unknown_types.push((out.len(), ino));
                    FileType::File
                }
                _ => FileType::File,
            };
            out.push(ReaddirEntry {
                name: String::from(name),
                file_type,
                next,
            });
            out.len() < max
        };
        let indexed =
            self.volume.superblock.feature_compat & compat::DIR_INDEX != 0 && inode.is_htree();
        let hashed = if indexed {
            self.volume
                .dx_readdir(self.inode_no, &inode, pos, max, encrypted)
                .await?
        } else {
            None
        };
        match hashed {
            Some(names) => {
                for (name, next) in names {
                    let shown = match Self::user_name(
                        &crypt,
                        &name.name,
                        (name.hash.hash, name.hash.minor),
                    ) {
                        Ok(shown) => shown,
                        Err(error) => return Err(error),
                    };
                    if let Some(shown) = shown {
                        if !push(&shown, name.inode, name.file_type, next) {
                            break;
                        }
                    }
                }
            }
            // `ext4_readdir` of an encrypted directory read linearly:
            // no-key names carry a zero dirhash.
            None if encrypted => {
                self.walk_dir_raw_from(&inode, from, |raw, ino, ft, next| {
                    match Self::user_name(&crypt, raw, (0, 0)) {
                        Ok(Some(shown)) => push(&shown, ino, ft, next),
                        Ok(None) => true,
                        Err(error) => {
                            crypt_error = Some(error);
                            false
                        }
                    }
                })
                .await?
            }
            None => self.walk_dir_from(&inode, from, push).await?,
        }
        if let Some(error) = crypt_error {
            return Err(error);
        }
        for (index, ino) in unknown_types {
            out[index].file_type = Self::inode_file_type(&self.volume.read_inode(ino).await?);
        }
        Ok(out)
    }

    async fn xattr_get(&self, name: &str) -> Result<Vec<u8>, FsError> {
        use super::volume::xattr;
        let (index, suffix) = xattr::split_name(name).ok_or(FsError::Unsupported)?;
        let inode_no = self.state.lock().inode_no;
        let st = self.volume.xattr_load(inode_no).await?;
        let entry = xattr::find(&st, index, suffix).ok_or(FsError::NotFound)?;
        if index == xattr::INDEX_ACL_ACCESS || index == xattr::INDEX_ACL_DEFAULT {
            // `ext4_get_acl` -> `ext4_acl_from_disk`, then the VFS's
            // `posix_acl_to_xattr`.
            return Ok(xattr::acl_from_disk(&entry.value)?.to_xattr());
        }
        Ok(entry.value.clone())
    }

    async fn xattr_list(&self) -> Result<Vec<u8>, FsError> {
        let inode_no = self.state.lock().inode_no;
        let st = self.volume.xattr_load(inode_no).await?;
        Ok(Ext2Volume::<B>::xattr_list_names(&st))
    }

    /// Set (`Some`) or remove (`None`) one attribute.
    async fn xattr_set(&self, name: &str, value: Option<&[u8]>, flags: u32) -> Result<(), FsError> {
        self.volume
            .retry_alloc(|| self.try_xattr_set(name, value, flags))
            .await
    }

    async fn try_xattr_set(
        &self,
        name: &str,
        value: Option<&[u8]>,
        flags: u32,
    ) -> Result<(), FsError> {
        use super::volume::xattr;
        use narf_filesystem::PosixAcl;
        let (index, suffix) = xattr::split_name(name).ok_or(FsError::Unsupported)?;
        let _update = self.volume.lock_inode_updates().await?;
        let inode_no = self.state.lock().inode_no;
        // The cached inode, not the disk copy a deferred write is ahead
        // of: the ACL mode calculation must see the live mode/owner.
        let inode = self.load_inode().await?;
        inode.check_not_immutable()?;
        let st = self.volume.xattr_load(inode_no).await?;
        let is_acl = index == xattr::INDEX_ACL_ACCESS || index == xattr::INDEX_ACL_DEFAULT;
        let (entries, mode) = if is_acl {
            // `do_set_acl` decodes only a non-empty value; a zero-entry
            // header also decodes to "no ACL". `setxattr`'s CREATE/REPLACE
            // flags do not apply on this path.
            let acl = match value {
                Some(v) if !v.is_empty() => PosixAcl::from_xattr(v)?,
                _ => None,
            };
            if index == xattr::INDEX_ACL_DEFAULT {
                if !inode.is_dir() {
                    return match acl {
                        Some(_) => Err(FsError::PermissionDenied),
                        None => Ok(()),
                    };
                }
                let disk = match acl {
                    Some(acl) => {
                        acl.valid()?;
                        Some(xattr::acl_to_disk(&acl)?)
                    }
                    None => None,
                };
                (xattr::with_value(&st, index, suffix, disk), None)
            } else {
                match acl {
                    Some(acl) => {
                        acl.valid()?;
                        let (mode, stored) = narf_filesystem::posix_acl_update_mode(
                            inode.mode & 0o7777,
                            acl,
                            narf_filesystem::caller_in_group_or_capable(inode.uid, inode.gid),
                        )?;
                        let disk = match stored {
                            Some(acl) => Some(xattr::acl_to_disk(&acl)?),
                            None => None,
                        };
                        (xattr::with_value(&st, index, suffix, disk), Some(mode))
                    }
                    None => (xattr::with_value(&st, index, suffix, None), None),
                }
            }
        } else {
            let exists = xattr::find(&st, index, suffix).is_some();
            match value {
                Some(v) => {
                    // `ext4_xattr_set_handle`: XATTR_CREATE on an existing
                    // name is -EEXIST, XATTR_REPLACE on a missing one
                    // -ENODATA.
                    if flags & XATTR_CREATE != 0 && exists {
                        return Err(FsError::Busy);
                    }
                    if flags & XATTR_REPLACE != 0 && !exists {
                        return Err(FsError::NotFound);
                    }
                    (
                        xattr::with_value(&st, index, suffix, Some(v.to_vec())),
                        None,
                    )
                }
                None => {
                    if !exists {
                        return Err(FsError::NotFound);
                    }
                    (xattr::with_value(&st, index, suffix, None), None)
                }
            }
        };
        // `xattr_store` overlays the authoritative inode on the raw slot
        // and installs the merged result as the cached inode. Refreshing
        // from disk here would re-read the copy a deferred write is ahead
        // of and roll the cache back to it.
        self.volume.xattr_store(inode_no, st, entries, mode).await
    }

    async fn refresh_cached_inode(&self, inode_no: u32) -> Result<(), FsError> {
        let inode = self.volume.read_inode(inode_no).await?;
        let stat = Self::stat_from_inode(&self.volume, &inode);
        let mut state = self.state.lock();
        state.inode = Some(inode);
        state.stat = stat;
        Ok(())
    }

    /// `posix_acl_chmod`: after a chmod, re-mask the stored access ACL so
    /// its mask (or group) entry matches the new group bits. Called with
    /// `inode_update_lock` held.
    async fn acl_chmod_locked(&self, inode_no: u32, perms: u16) -> Result<(), FsError> {
        use super::volume::xattr;
        let st = self.volume.xattr_load(inode_no).await?;
        let Some(entry) = xattr::find(&st, xattr::INDEX_ACL_ACCESS, b"") else {
            return Ok(());
        };
        let mut acl = xattr::acl_from_disk(&entry.value)?;
        acl.chmod_masq(perms)?;
        let disk = xattr::acl_to_disk(&acl)?;
        let entries = xattr::with_value(&st, xattr::INDEX_ACL_ACCESS, b"", Some(disk));
        self.volume.xattr_store(inode_no, st, entries, None).await
    }
}
