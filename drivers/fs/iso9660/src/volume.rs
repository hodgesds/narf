// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ISO 9660 Volume management — descriptor walk, mount, sector I/O.
//!
//! Clean-room implementation. Volume layout, descriptor walk, and
//! cap-bound DMA wiring are derived strictly from the public
//! references below — no GPL/LGPL ISO 9660 source consulted.
//!
//! References:
//! - ECMA-119 §6.2.1 (System Area = first 16 sectors, ignored by
//!   the FS but reserved for boot loaders).
//! - ECMA-119 §6.2.2 (Data Area starts at logical sector 16, where
//!   the Volume Descriptor sequence begins).
//! - ECMA-119 §8 (Volume Descriptor sequence — walk forward from
//!   sector 16 until a Set Terminator is reached).
//! - ECMA-119 §9.1 (Directory Record layout — used here only to
//!   surface the root record from the PVD's embedded copy).
//! - OSDev Wiki, "ISO 9660".
//!   <https://wiki.osdev.org/ISO_9660>

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;

use narf_block::{BlockDevice, BlockError, BlockOp, BlockRequest, QosHint};
use narf_capabilities::{Cap, Read, Write};
use narf_filesystem::{DirOps, FsError, FsInstance};
use narf_io::{alloc_coherent, register_with_cap, resolve_cap, unregister, DmaBuffer};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use super::descriptor::{
    vd_type, PrimaryVolumeDescriptor, VolumeDescriptorHeader, STANDARD_IDENTIFIER,
};
use super::dir::{read_directory_record, DirectoryRecord};
use super::SECTOR_SIZE;

/// Cap → DmaBuffer pair owned by an `Iso9660Volume`. Minted once at
/// `mount()` via `narf_io::register_with_cap`; every sector read
/// derives a `Read` cap from this `Write` cap (per memory:
/// `Cap::bootstrap()` is forbidden in hot paths). Drop calls
/// `unregister`, releasing the registry slot and the underlying
/// frame.
#[derive(Debug)]
struct VolumeIo {
    cap: Cap<DmaBuffer, Write>,
}

impl VolumeIo {
    fn buffer(&self) -> Option<Arc<DmaBuffer>> {
        resolve_cap(&self.cap)
    }
}

impl Drop for VolumeIo {
    fn drop(&mut self) {
        unregister(self.cap);
    }
}

/// A mounted ISO 9660 volume.
#[derive(Debug)]
pub struct Iso9660Volume<B: BlockDevice> {
    pub device: Arc<B>,
    pub pvd: PrimaryVolumeDescriptor,
    pub domain: DomainId,
    pub self_weak: Weak<Iso9660Volume<B>>,
    /// Per-volume registered DMA scratch buffer + cap. See
    /// `VolumeIo` doc for why this is minted once at mount time.
    /// Held inside an `IrqSafeSpinLock` because every sector op
    /// holds it for a synchronous-copy span only and never across
    /// an `await` (the lock would otherwise deadlock under
    /// cooperative async).
    io: IrqSafeSpinLock<VolumeIo>,
    /// The superblock's `st_dev`, allocated at mount.
    pub dev: u64,
    /// `isofs_sb_info`'s ownership and permission state: ISO 9660 records
    /// carry none, so this is `uid=`/`gid=`/`mode=`/`dmode=`.
    pub opts: crate::mount_opts::IsoOpts,
    /// Recording date of the root directory's own "." record, read at mount.
    /// Linux reads every directory inode from its "." record
    /// (`isofs_normalize_block_and_offset`), the root included
    /// (`isofs_iget(s, sbi->s_firstdatazone, 0)`), not from the PVD copy.
    pub root_date: [u8; 7],
    /// Content-generation counters for the generic page cache (the
    /// FAT construction, #668/#681). ISO 9660 has no mutation path —
    /// `write`/`truncate` return `ReadOnly` (node.rs) and the medium
    /// is authored offline — so a key's value is assigned once and
    /// never bumped: the generation is constant per file instance.
    /// Volume scope keyed by the node's `st_ino` (its directory
    /// record's position) is the one place all opens of a file share.
    cache_generations: IrqSafeSpinLock<CacheGenerations>,
    /// Live `MAP_SHARED` identity anchors by inode number, the other
    /// half of `FileOps::mmap_backing_identity`: the generic page
    /// cache keys retained pages by the anchor's address, so every
    /// open of one file must report the one live anchor for its inode
    /// while any node of the file exists. Weak so a file no open
    /// references gives its anchor up; a later open mints a fresh one
    /// (safe: generations distinguish file instances even if an
    /// anchor address is recycled).
    mmap_anchors: IrqSafeSpinLock<BTreeMap<u64, Weak<MmapAnchor>>>,
}

/// One ISO 9660 file's `MAP_SHARED` identity. Every lookup mints a
/// fresh [`crate::node::Iso9660Node`], but `MAP_SHARED` mappings of
/// the same file must share pages across those opens. The address of
/// the single live anchor per inode number is what
/// `FileOps::mmap_backing_identity` reports; every node of the file
/// holds it, so it cannot be reused while any mapping exists.
#[derive(Debug)]
pub struct MmapAnchor {
    _key: u64,
}

/// Content-generation counters for one volume (the FAT construction).
/// A key's first read draws a fresh volume-wide tick; the value is
/// then fixed for the key. A generation therefore names one file
/// *instance*: two different files can never hold the same value, so
/// a retained page's recorded generation can only ever match the
/// file instance that published it. ISO 9660 never bumps — there is
/// no mutation to bump for — so unlike FAT this map has no writer
/// other than first assignment.
#[derive(Debug)]
struct CacheGenerations {
    values: BTreeMap<u64, u64>,
    /// Next tick to issue. Starts at 1: 0 is never a real generation,
    /// so a key with no entry yet cannot alias an issued one.
    next_tick: u64,
}

impl CacheGenerations {
    fn new() -> Self {
        Self {
            values: BTreeMap::new(),
            next_tick: 1,
        }
    }

    /// The generation for `key`, assigned on first read.
    fn value(&mut self, key: u64) -> u64 {
        match self.values.get(&key) {
            Some(&generation) => generation,
            None => {
                let generation = self.next_tick;
                self.next_tick = self.next_tick.wrapping_add(1);
                if self.next_tick == 0 {
                    self.next_tick = 1;
                }
                self.values.insert(key, generation);
                generation
            }
        }
    }
}

impl<B: BlockDevice + 'static> Iso9660Volume<B> {
    /// Mount an ISO 9660 volume.
    ///
    /// Procedure (ECMA-119 §6.2.2 + §8):
    ///   1. The first 16 logical sectors (the "System Area") are
    ///      reserved for boot loaders and ignored by the FS.
    ///   2. Volume descriptors begin at sector 16. Walk forward
    ///      reading one sector at a time, stopping at the Set
    ///      Terminator (type 255). Capture the PVD (type 1).
    ///   3. The PVD embeds the root directory record at byte
    ///      offset 156 (a 34-byte field whose first byte is the
    ///      record's `length`).
    ///
    /// Requires `device.logical_block_size() == 2048` (the standard
    /// LBS, see `lib.rs` doc).
    pub async fn mount(device: Arc<B>, domain: DomainId) -> Result<Arc<Self>, FsError> {
        Self::mount_with_opts(device, domain, crate::mount_opts::IsoOpts::default()).await
    }

    /// `isofs_fill_super` with the options the mount was given.
    pub async fn mount_with_opts(
        device: Arc<B>,
        domain: DomainId,
        opts: crate::mount_opts::IsoOpts,
    ) -> Result<Arc<Self>, FsError> {
        if device.logical_block_size() as usize != SECTOR_SIZE {
            return Err(FsError::Unsupported);
        }

        // Allocate + register the volume's per-mount scratch
        // buffer. Capacity: one logical sector. Mints exactly one
        // object-table slot for the lifetime of the volume.
        let buffer =
            alloc_coherent(SECTOR_SIZE, domain).map_err(|_| FsError::Io(BlockError::IOError))?;
        let cap = register_with_cap(buffer);
        let io = VolumeIo { cap };

        let mut sector_buf = vec![0u8; SECTOR_SIZE];
        let mut pvd: Option<PrimaryVolumeDescriptor> = None;

        // §8 — walk forward from sector 16 until Set Terminator.
        // Cap the walk at a safety bound; a malformed image without
        // a terminator must not loop forever.
        const MAX_VD_WALK: u64 = 1024;
        let mut sector: u64 = 16;
        loop {
            if sector >= 16 + MAX_VD_WALK {
                break;
            }
            Self::read_sector_into(&*device, &io, sector, &mut sector_buf).await?;

            // SAFETY: VolumeDescriptorHeader is 7 bytes,
            // `#[repr(C, packed)]`, and the layout matches §8.1.
            // We just read a full 2048-byte sector into `sector_buf`.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            let header: VolumeDescriptorHeader = unsafe {
                core::ptr::read_unaligned(sector_buf.as_ptr() as *const VolumeDescriptorHeader)
            };

            if header.standard_identifier != STANDARD_IDENTIFIER {
                // Not a valid VD — unmountable.
                drop(io); // explicit drop runs `unregister`.
                return Err(FsError::Unsupported);
            }

            match header.vd_type {
                vd_type::PRIMARY => {
                    // SAFETY: PVD is `#[repr(C, packed)]`, exactly
                    // 2048 bytes (compile-time asserted in
                    // `descriptor.rs`), and the layout matches §8.4.
                    // SAFETY: Valid MMIO bounds or trusted driver environment
                    let p: PrimaryVolumeDescriptor = unsafe {
                        core::ptr::read_unaligned(
                            sector_buf.as_ptr() as *const PrimaryVolumeDescriptor
                        )
                    };
                    pvd = Some(p);
                }
                vd_type::TERMINATOR => break,
                _ => {} // Boot Record / SVD / Partition — skipped.
            }

            sector += 1;
        }

        let pvd = pvd.ok_or(FsError::Unsupported)?;

        // Sanity-check the PVD's logical block size matches the
        // device. Real-world discs always report 2048 here; if
        // someone hands us a 512/1024-LBS PVD, we cannot serve it
        // through a 2048-LBS pipeline.
        if pvd.logical_block_size_le() as usize != SECTOR_SIZE {
            drop(io);
            return Err(FsError::Unsupported);
        }

        let root = read_directory_record(&pvd.root_directory_record, 0);
        let root_dot =
            u64::from(root.extent_lba_le()) + u64::from(root.extended_attribute_record_length);
        Self::read_sector_into(&*device, &io, root_dot, &mut sector_buf).await?;
        let root_date = crate::node::dot_record_date(&sector_buf)?;

        Ok(Arc::new_cyclic(|self_weak| Iso9660Volume {
            device,
            pvd,
            domain,
            self_weak: self_weak.clone(),
            io: IrqSafeSpinLock::new(io),
            dev: narf_filesystem::inode_id::alloc_anon_dev(),
            root_date,
            opts,
            cache_generations: IrqSafeSpinLock::new(CacheGenerations::new()),
            mmap_anchors: IrqSafeSpinLock::new(BTreeMap::new()),
        }))
    }

    /// The page-cache generation for the file with inode number
    /// `key`: assigned once from the volume tick map and constant
    /// thereafter — ISO 9660 content cannot change within a mount.
    pub fn cache_generation(&self, key: u64) -> u64 {
        self.cache_generations.lock().value(key)
    }

    /// The live [`MmapAnchor`] for the file with inode number `key`,
    /// created on first use. Dead entries are pruned as the table
    /// grows.
    pub fn mmap_anchor(&self, key: u64) -> Arc<MmapAnchor> {
        let mut anchors = self.mmap_anchors.lock();
        if let Some(anchor) = anchors.get(&key).and_then(Weak::upgrade) {
            return anchor;
        }
        if anchors.len() >= 256 && anchors.len().is_power_of_two() {
            anchors.retain(|_, anchor| anchor.strong_count() != 0);
        }
        let anchor = Arc::new(MmapAnchor { _key: key });
        anchors.insert(key, Arc::downgrade(&anchor));
        anchor
    }

    /// Issue a one-sector read into `dst`. `dst` must be exactly
    /// [`SECTOR_SIZE`] bytes. Internally serialises on the volume's
    /// scratch buffer + cap; the cap is derived to `Read` for the
    /// submission and the source bytes are copied out under the
    /// spinlock.
    pub async fn read_sector(&self, lba: u64, dst: &mut [u8]) -> Result<(), FsError> {
        if dst.len() != SECTOR_SIZE {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        // Snapshot the cap (it's `Copy`); we cannot hold the
        // spinlock across the I/O await.
        let cap = { self.io.lock().cap };
        let req = BlockRequest {
            op: BlockOp::Read,
            lba,
            blocks: 1,
            buffer: cap
                .derive::<Read>()
                .map_err(|_| FsError::Io(BlockError::PermissionDenied))?,
            qos: QosHint::Latency,
            user_tag: 0,
        };
        let completion = self.device.submit(req).await;
        completion.result.map_err(FsError::Io)?;

        let buf = self
            .io
            .lock()
            .buffer()
            .ok_or(FsError::Io(BlockError::PermissionDenied))?;
        // SAFETY: the registry holds the only `Arc<DmaBuffer>`
        // outside this clone; the volume serialises sector ops via
        // the outer spinlock so no other CPU/task is racing the
        // buffer bytes during this copy. Identity-mapped phys backs
        // the read.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let src = unsafe { core::slice::from_raw_parts(buf.as_ptr(), SECTOR_SIZE) };
        dst.copy_from_slice(src);
        Ok(())
    }

    /// `read_sector` variant usable before the `Arc<Iso9660Volume>`
    /// exists — `mount()` calls this through a `&VolumeIo` directly.
    async fn read_sector_into(
        device: &B,
        io: &VolumeIo,
        lba: u64,
        dst: &mut [u8],
    ) -> Result<(), FsError> {
        if dst.len() != SECTOR_SIZE {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        let req = BlockRequest {
            op: BlockOp::Read,
            lba,
            blocks: 1,
            buffer: io
                .cap
                .derive::<Read>()
                .map_err(|_| FsError::Io(BlockError::PermissionDenied))?,
            qos: QosHint::Latency,
            user_tag: 0,
        };
        let completion = device.submit(req).await;
        completion.result.map_err(FsError::Io)?;
        let buf = io
            .buffer()
            .ok_or(FsError::Io(BlockError::PermissionDenied))?;
        // SAFETY: see `read_sector`.
        let src = unsafe { core::slice::from_raw_parts(buf.as_ptr(), SECTOR_SIZE) };
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Decode the root directory record from the PVD's embedded
    /// 34-byte field (ECMA-119 §8.4.18).
    pub fn root_record(&self) -> DirectoryRecord {
        let bytes: &[u8; 34] = &self.pvd.root_directory_record;
        // Re-use the sector-buffer helper — the embedded record is
        // guaranteed to be a well-formed 33-byte header (§9.1) +
        // single-byte file identifier (§9.1.11.1, value 0x00).
        read_directory_record(bytes, 0)
    }
}

impl<B: BlockDevice + 'static> FsInstance for Iso9660Volume<B> {
    /// Every isofs mount that Linux accepts is read-only: `isofs_fill_super`
    /// ("We don't support read-write mounts") refuses anything else. Writes
    /// are therefore EROFS at the mount, before the filesystem.
    ///
    /// LINUX-GAP: Linux rejects a read-WRITE isofs `mount(2)` with EACCES
    /// (`isofs_fill_super`'s `if (!sb_rdonly(s)) return -EACCES`, after which
    /// util-linux retries read-only). NARF's constructor cannot see the
    /// mount flags — `MountRequest` carries the data string and the mounting
    /// task's ids, not `MS_RDONLY` — so an `mount -t iso9660` without `ro`
    /// silently becomes a read-only mount here instead of being refused.
    fn always_read_only(&self) -> bool {
        true
    }

    fn root(&self) -> Arc<dyn DirOps> {
        let record = self.root_record();
        let volume = self
            .self_weak
            .upgrade()
            .expect("Iso9660Volume::root called after drop");
        // The root is a directory, whose inode number comes from its own
        // extent, so it needs no record position.
        Arc::new(
            super::node::Iso9660Node::from_record(volume, &record, (0, 0))
                .with_date(&self.root_date),
        )
    }

    fn name(&self) -> &str {
        "iso9660"
    }

    /// `isofs_statfs`: `f_bsize` is the logical block (the zone size the
    /// superblock is set to), `f_blocks` the volume space size in those
    /// blocks, no free space or inode count, `f_namelen = NAME_MAX`.
    fn statfs<'a>(&'a self) -> narf_filesystem::FsFuture<'a, narf_filesystem::FsStat> {
        alloc::boxed::Box::pin(async move {
            let block_size = u32::from(self.pvd.logical_block_size_le());
            Ok(narf_filesystem::FsStat {
                blocks: u64::from(self.pvd.volume_space_size_le()),
                blocks_free: 0,
                blocks_available: 0,
                files: 0,
                files_free: 0,
                block_size,
                name_len: 255,
                fragment_size: block_size,
            })
        })
    }
}

// ── Helpers reachable to siblings (`node.rs`, tests) ───────────────

/// Read a contiguous run of `n_sectors` starting at `lba` into a
/// freshly-allocated `Vec<u8>` of exactly `n_sectors * SECTOR_SIZE`
/// bytes. Used by directory enumeration to pull a whole extent into
/// RAM at once. The size comes from the disk: the buffer grows with
/// the sectors that are there, and an extent that runs past the end
/// of the device is `EIO`.
pub(crate) async fn read_extent<B: BlockDevice + 'static>(
    volume: &Iso9660Volume<B>,
    lba: u64,
    n_sectors: u32,
) -> Result<Vec<u8>, FsError> {
    if lba + u64::from(n_sectors) > volume.device.capacity_blocks() {
        return Err(FsError::Io(BlockError::IOError));
    }
    let mut out = Vec::new();
    for i in 0..n_sectors {
        let off = i as usize * SECTOR_SIZE;
        out.try_reserve(SECTOR_SIZE)
            .map_err(|_| FsError::OutOfMemory)?;
        out.resize(off + SECTOR_SIZE, 0u8);
        volume
            .read_sector(lba + i as u64, &mut out[off..off + SECTOR_SIZE])
            .await?;
    }
    Ok(out)
}

/// ISO9660 module-mount admission: a primary volume descriptor must be
/// present, the logical block size is 2048, an empty volume is refused, and
/// Rock Ridge wins over Joliet for name publication when both are present,
/// matching Linux mount precedence.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Iso9660ModuleMountInput {
    /// primary descriptor.
    pub primary_descriptor: bool,
    /// block size.
    pub block_size: u32,
    /// volume blocks.
    pub volume_blocks: u32,
    /// joliet.
    pub joliet: bool,
    /// rock ridge.
    pub rock_ridge: bool,
}

/// Outcome of the module mount admission decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Iso9660ModuleMountDecision {
    /// MountPlain.
    MountPlain,
    /// MountJoliet.
    MountJoliet,
    /// MountRockRidge.
    MountRockRidge,
    /// RefuseDescriptor.
    RefuseDescriptor,
    /// RefuseBlockSize.
    RefuseBlockSize,
    /// RefuseEmpty.
    RefuseEmpty,
}

/// Decide the iso9660 module mount outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_iso9660_module_mount(input: Iso9660ModuleMountInput) -> Iso9660ModuleMountDecision {
    if !input.primary_descriptor {
        return Iso9660ModuleMountDecision::RefuseDescriptor;
    }
    if input.block_size != 2048 {
        return Iso9660ModuleMountDecision::RefuseBlockSize;
    }
    if input.volume_blocks == 0 {
        return Iso9660ModuleMountDecision::RefuseEmpty;
    }
    if input.rock_ridge {
        return Iso9660ModuleMountDecision::MountRockRidge;
    }
    if input.joliet {
        return Iso9660ModuleMountDecision::MountJoliet;
    }
    Iso9660ModuleMountDecision::MountPlain
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn iso9660_module_mount_decision_code(decision: Iso9660ModuleMountDecision) -> u32 {
    match decision {
        Iso9660ModuleMountDecision::MountPlain => 0,
        Iso9660ModuleMountDecision::MountJoliet => 1,
        Iso9660ModuleMountDecision::MountRockRidge => 2,
        Iso9660ModuleMountDecision::RefuseDescriptor => 3,
        Iso9660ModuleMountDecision::RefuseBlockSize => 4,
        Iso9660ModuleMountDecision::RefuseEmpty => 5,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn iso9660_module_mount_is_refusal(decision: Iso9660ModuleMountDecision) -> bool {
    matches!(
        decision,
        Iso9660ModuleMountDecision::RefuseDescriptor
            | Iso9660ModuleMountDecision::RefuseBlockSize
            | Iso9660ModuleMountDecision::RefuseEmpty
    )
}

#[cfg(test)]
mod iso9660_module_mount_wave3700_tests {
    use super::*;

    #[test]
    fn iso9660_module_mount_decision_table() {
        assert_eq!(
            decide_iso9660_module_mount(Iso9660ModuleMountInput {
                primary_descriptor: false,
                block_size: 2048,
                volume_blocks: 100,
                joliet: true,
                rock_ridge: true
            }),
            Iso9660ModuleMountDecision::RefuseDescriptor
        );
        assert_eq!(
            decide_iso9660_module_mount(Iso9660ModuleMountInput {
                primary_descriptor: true,
                block_size: 512,
                volume_blocks: 100,
                joliet: false,
                rock_ridge: false
            }),
            Iso9660ModuleMountDecision::RefuseBlockSize
        );
        assert_eq!(
            decide_iso9660_module_mount(Iso9660ModuleMountInput {
                primary_descriptor: true,
                block_size: 2048,
                volume_blocks: 0,
                joliet: false,
                rock_ridge: false
            }),
            Iso9660ModuleMountDecision::RefuseEmpty
        );
        assert_eq!(
            decide_iso9660_module_mount(Iso9660ModuleMountInput {
                primary_descriptor: true,
                block_size: 2048,
                volume_blocks: 100,
                joliet: true,
                rock_ridge: true
            }),
            Iso9660ModuleMountDecision::MountRockRidge
        );
        assert_eq!(
            decide_iso9660_module_mount(Iso9660ModuleMountInput {
                primary_descriptor: true,
                block_size: 2048,
                volume_blocks: 100,
                joliet: true,
                rock_ridge: false
            }),
            Iso9660ModuleMountDecision::MountJoliet
        );
        assert_eq!(
            decide_iso9660_module_mount(Iso9660ModuleMountInput {
                primary_descriptor: true,
                block_size: 2048,
                volume_blocks: 100,
                joliet: false,
                rock_ridge: false
            }),
            Iso9660ModuleMountDecision::MountPlain
        );
        assert_eq!(
            iso9660_module_mount_decision_code(Iso9660ModuleMountDecision::MountPlain),
            0
        );
        assert!(iso9660_module_mount_is_refusal(
            Iso9660ModuleMountDecision::RefuseDescriptor
        ));
    }
}
