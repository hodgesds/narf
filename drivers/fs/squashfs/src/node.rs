// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VFS node surface for immutable SquashFS inodes.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::{
    DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, FsStat, FsStatx,
    FsStatxTimestamp, Mode, Stat,
};

use narf_lib::tcb_arena::TcbArc;

use crate::volume::{DiskInode, DiskKind, SquashfsVolume};

const STATX_BASIC_STATS: u32 = 0x07ff;

#[derive(Debug)]
pub struct SquashfsNode<B: BlockDevice> {
    volume: TcbArc<SquashfsVolume<B>>,
    inode: DiskInode,
    /// The volume's shared `MAP_SHARED` identity anchor for this
    /// inode's on-disk reference, minted on first use (see
    /// `SquashfsVolume::mmap_anchor`). Every node of the same file
    /// holds the same anchor, so `mmap_backing_identity` is stable
    /// across opens.
    mmap_anchor: narf_lib::sync::OnceLock<Arc<super::volume::MmapAnchor>>,
}

impl<B: BlockDevice + 'static> SquashfsNode<B> {
    pub fn new(volume: TcbArc<SquashfsVolume<B>>, inode: DiskInode) -> Self {
        Self {
            volume,
            inode,
            mmap_anchor: narf_lib::sync::OnceLock::new(),
        }
    }

    fn stat_value(&self) -> Stat {
        Stat {
            size: self.inode.size(),
            blocks: self.inode.blocks_512(),
            mode: Mode {
                file_type: self.inode.file_type(),
                perms: self.inode.mode & 0o7777,
            },
            // The on-disk mtime, not 0 (every SquashFS file claimed 1970).
            // The exact value travels in `InodeAttrs::mtime_ns`.
            mtime_cycles: narf_time::ns_to_cycles(self.inode.mtime_ns()),
        }
    }

    /// Exact timestamps for the stat path, which prefers `mtime_ns` over the
    /// lossy `Stat::mtime_cycles`. Linux's `squashfs_new_inode` sets atime
    /// and ctime to the inode's mtime (SquashFS stores no other time).
    fn attrs(&self) -> narf_filesystem::InodeAttrs {
        let ns = self.inode.mtime_ns().into();
        narf_filesystem::InodeAttrs {
            atime_ns: ns,
            ctime_ns: ns,
            mtime_ns: ns,
            has_times: true,
            nlink: self.inode.nlink,
            ..Default::default()
        }
    }

    async fn find_child(&self, name: &str) -> Result<DiskInode, FsError> {
        let mut found = None;
        let scanned = self
            .volume
            .scan_directory(&self.inode, &mut |record| {
                // `squashfs_lookup`: a directory is sorted, so a name whose
                // place is past is not in it.
                if record.name.as_bytes().first() > name.as_bytes().first() {
                    return false;
                }
                if record.name == name {
                    found = Some(record);
                }
                found.is_none()
            })
            .await;
        // `squashfs_lookup`: a name that comes before the damage is found, or
        // not there; for any other the damage is `-EIO`.
        let record = match (found, scanned) {
            (Some(record), _) => record,
            (None, Ok(())) => return Err(FsError::NotFound),
            (None, Err(FsError::InvalidData)) => {
                return Err(FsError::Io(narf_block::BlockError::IOError))
            }
            (None, Err(error)) => return Err(error),
        };
        let inode = self.volume.read_inode(record.inode_ref).await?;
        if inode.inode_number != record.inode_number || inode.file_type() != record.file_type {
            return Err(FsError::InvalidData);
        }
        Ok(inode)
    }

    fn mode_word(&self) -> u16 {
        let type_bits = match self.inode.file_type() {
            FileType::File => 0o100000,
            FileType::Dir => 0o040000,
            FileType::Symlink => 0o120000,
            FileType::Special => 0o020000,
            FileType::Block => 0o060000,
            FileType::Socket => 0o140000,
            FileType::Fifo => 0o010000,
        };
        type_bits | (self.inode.mode & 0o7777)
    }
}

impl<B: BlockDevice + 'static> FileOps for SquashfsNode<B> {
    /// Stored file data: no `.poll`, so `epoll_ctl` refuses it. Decided per
    /// inode — a FIFO or device node living in this filesystem dispatches
    /// elsewhere on open and stays pollable. See `fs_inode_can_poll`.
    fn can_poll(&self) -> bool {
        narf_filesystem::fs_inode_can_poll(self.stat().mode.file_type)
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.volume.read_inode_data(&self.inode, offset, buf).await })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn stat(&self) -> Stat {
        self.stat_value()
    }

    fn ino(&self) -> u64 {
        u64::from(self.inode.inode_number)
    }

    fn owners(&self) -> (u32, u32) {
        (self.inode.uid, self.inode.gid)
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    fn statx_async<'a>(&'a self, _flags: u32, _mask: u32) -> FsFuture<'a, FsStatx> {
        Box::pin(async move {
            let (rdev_major, rdev_minor) = match self.inode.kind {
                DiskKind::Special { rdev, .. } => decode_device(rdev),
                _ => (0, 0),
            };
            Ok(FsStatx {
                mask: STATX_BASIC_STATS,
                block_size: self.volume.superblock.block_size,
                nlink: self.inode.nlink,
                uid: self.inode.uid,
                gid: self.inode.gid,
                mode: self.mode_word(),
                ino: u64::from(self.inode.inode_number),
                size: self.inode.size(),
                blocks: self.inode.blocks_512(),
                atime: FsStatxTimestamp {
                    seconds: i64::from(self.inode.mtime),
                    nanoseconds: 0,
                },
                ctime: FsStatxTimestamp {
                    seconds: i64::from(self.inode.mtime),
                    nanoseconds: 0,
                },
                mtime: FsStatxTimestamp {
                    seconds: i64::from(self.inode.mtime),
                    nanoseconds: 0,
                },
                rdev_major,
                rdev_minor,
                ..FsStatx::default()
            })
        })
    }

    fn truncate<'a>(&'a self, _len: u64) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn set_times(
        &self,
        _atime_ns: Option<narf_filesystem::WallNs>,
        _mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> Result<(), FsError> {
        Err(FsError::ReadOnly)
    }

    fn set_owners<'a>(&'a self, _uid: u32, _gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn set_perms<'a>(&'a self, _perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            self.volume
                .read_xattrs(&self.inode)
                .await?
                .into_iter()
                .find_map(|(candidate, value)| (candidate == name).then_some(value))
                .ok_or(FsError::NotFound)
        })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let attrs = self.volume.read_xattrs(&self.inode).await?;
            let mut out = Vec::new();
            for (name, _) in attrs {
                out.extend_from_slice(name.as_bytes());
                out.push(0);
            }
            Ok(out)
        })
    }

    fn set_xattr<'a>(&'a self, _name: &'a str, _value: &'a [u8], _flags: u32) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn remove_xattr<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    /// Generic-fallback mmap opt-in (#681): this file's bytes cannot
    /// change within the mount — every mutating op in this impl
    /// returns `ReadOnly`, the driver has no create/unlink/rename,
    /// and the image is authored offline — so the volume assigns
    /// this inode's generation once and it never moves. A node for
    /// the same file minted by a later lookup therefore reports the
    /// same generation, and pages retained through one open are
    /// reusable through any other.
    fn mmap_cache_generation(&self) -> Option<u64> {
        Some(self.volume.cache_generation(self.inode.inode_ref.encode()))
    }

    /// The shared-page cache key for this file: the volume anchor
    /// for its on-disk inode reference, stable across opens, so
    /// retained pages are keyed by the file and not by whichever
    /// node object an open happened to mint.
    fn mmap_backing_identity(&self) -> usize {
        let anchor = self
            .mmap_anchor
            .get_or_init(|| self.volume.mmap_anchor(self.inode.inode_ref.encode()));
        Arc::as_ptr(anchor) as usize
    }
}

impl<B: BlockDevice + 'static> DirOps for SquashfsNode<B> {
    fn ino(&self) -> u64 {
        u64::from(self.inode.inode_number)
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            TcbArc::as_ptr(&self.volume) as *const () as usize,
            0,
            self.inode.inode_ref.encode(),
        )
    }

    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        None
    }

    fn lookup_dir(&self, _name: &str) -> Option<TcbArc<dyn DirOps>> {
        None
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, _cursor: usize, _max: usize) -> Vec<(String, FileType)> {
        Vec::new()
    }

    // No synchronous answer: `lookup`'s `None` is not proof of absence, so
    // the fallible forms say so and the VFS caches nothing from them.
    fn try_lookup(&self, _name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn try_lookup_dir(&self, _name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            Ok(
                TcbArc::new(Self::new(self.volume.clone(), self.find_child(name).await?))
                    as TcbArc<dyn FileOps>,
            )
        })
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let inode = self.find_child(name).await?;
            if !matches!(inode.kind, DiskKind::Directory { .. }) {
                return Err(FsError::NotFound);
            }
            Ok(TcbArc::new(Self::new(self.volume.clone(), inode)) as TcbArc<dyn DirOps>)
        })
    }

    /// `squashfs_readdir`: damage ends the listing after the entries before
    /// it, without an error.
    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(async move {
            let mut entries = Vec::new();
            let mut skip = cursor;
            let mut out_of_memory = false;
            let _ = self
                .volume
                .scan_directory(&self.inode, &mut |record| {
                    if skip != 0 {
                        skip -= 1;
                        return true;
                    }
                    if entries.len() >= max {
                        return false;
                    }
                    out_of_memory = entries.try_reserve(1).is_err();
                    if out_of_memory {
                        return false;
                    }
                    entries.push((record.name, record.file_type));
                    entries.len() < max
                })
                .await;
            if out_of_memory {
                return Err(FsError::OutOfMemory);
            }
            Ok(entries)
        })
    }

    fn dir_mode(&self) -> u16 {
        self.inode.mode & 0o7777
    }

    fn dir_owners(&self) -> (u32, u32) {
        (self.inode.uid, self.inode.gid)
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    /// The directory inode's on-disk mtime. Without it every SquashFS
    /// directory stat'd as the epoch, so fontconfig judged every font cache
    /// stale and rescanned all fonts on application start.
    fn dir_mtime_ns(&self) -> narf_filesystem::WallNs {
        self.inode.mtime_ns().into()
    }

    fn unlink<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        readonly()
    }
    fn create<'a>(&'a self, _name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        readonly()
    }
    fn create_socket<'a>(
        &'a self,
        _name: &'a str,
        _perms: u16,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        readonly()
    }
    fn mknod<'a>(
        &'a self,
        _name: &'a str,
        _file_type: FileType,
        _rdev: u64,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        readonly()
    }
    fn mkdir<'a>(&'a self, _name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        readonly()
    }
    fn rmdir<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        readonly()
    }
    fn symlink<'a>(
        &'a self,
        _name: &'a str,
        _target: &'a str,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        readonly()
    }
    fn rename<'a>(&'a self, _old_name: &'a str, _new_name: &'a str) -> FsFuture<'a, ()> {
        readonly()
    }
    fn rename_to<'a>(
        &'a self,
        _old_name: &'a str,
        _new_dir: &'a dyn DirOps,
        _new_name: &'a str,
        _flags: u32,
    ) -> FsFuture<'a, ()> {
        readonly()
    }
    fn link<'a>(&'a self, _old_name: &'a str, _new_name: &'a str) -> FsFuture<'a, ()> {
        readonly()
    }
    fn link_to<'a>(
        &'a self,
        _old_name: &'a str,
        _new_dir: &'a dyn DirOps,
        _new_name: &'a str,
    ) -> FsFuture<'a, ()> {
        readonly()
    }
    fn link_node<'a>(&'a self, _name: &'a str, _node: TcbArc<dyn FileOps>) -> FsFuture<'a, ()> {
        readonly()
    }
    fn tmpfile<'a>(
        &'a self,
        _mode: u32,
        _uid: u32,
        _gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        readonly()
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

impl<B: BlockDevice + 'static> FsInstance for SquashfsVolume<B> {
    /// Linux `squashfs_fill_super` sets `SB_RDONLY` unconditionally: every mount is
    /// read-only, so writes are EROFS at the mount, before the filesystem.
    fn always_read_only(&self) -> bool {
        true
    }

    fn root(&self) -> TcbArc<dyn DirOps> {
        let volume = self
            .self_weak
            .upgrade()
            .expect("SquashfsVolume::root called after drop");
        let inode = self
            .cached_root_inode()
            .expect("SquashfsVolume root inode was not validated");
        TcbArc::new(SquashfsNode::new(volume, inode))
    }

    fn name(&self) -> &str {
        "squashfs"
    }

    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        Box::pin(async move {
            Ok(FsStat {
                blocks: self
                    .superblock
                    .bytes_used
                    .div_ceil(u64::from(self.superblock.block_size)),
                blocks_free: 0,
                blocks_available: 0,
                files: u64::from(self.superblock.inodes),
                files_free: 0,
                block_size: self.superblock.block_size,
                name_len: crate::format::NAME_LEN as u32,
                fragment_size: self.superblock.block_size,
            })
        })
    }

    fn reconfigure(&self, options: &str) -> Result<(), FsError> {
        for option in options.split(',').filter(|s| !s.is_empty()) {
            if option != "ro" && option != "errors=continue" && option != "threads=single" {
                return Err(FsError::Unsupported);
            }
        }
        Ok(())
    }
}

fn readonly<'a, T>() -> FsFuture<'a, T> {
    Box::pin(async { Err(FsError::ReadOnly) })
}

fn decode_device(encoded: u32) -> (u32, u32) {
    let major = (encoded & 0x000f_ff00) >> 8;
    let minor = (encoded & 0x0000_00ff) | ((encoded >> 12) & 0x000f_ff00);
    (major, minor)
}
