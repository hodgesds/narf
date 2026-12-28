// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux sources (v7.1-rc5):
// - fs/fat/fatent.c (fat_ent_read, fat_ent_write, fat_alloc_clusters,
//   fat_free_clusters, fat_mirror_bhs, fat_count_free_clusters, fat_ent_reada)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/fs/fat/fatent.c
// - fs/fat/misc.c (fat_clusters_flush)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/fs/fat/misc.c
// - fs/fat/inode.c (fat_fill_super's prev_free / free_clusters checks)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/fs/fat/inode.c

//! FAT entry access through a sector cache.
//!
//! Linux reads FAT blocks through the block device's buffer cache: a chain
//! walk or an allocation scan reads each FAT block from the device once,
//! entries change in memory (`ops->ent_put` + `mark_buffer_dirty`), the
//! changed blocks are copied to every backup FAT (`fat_mirror_bhs`) and
//! written back later, and FSInfo is written at sync time
//! (`fat_clusters_flush`). This module is that structure for NARF:
//!
//! - [`FatCache`] holds sectors of the primary FAT, clean or dirty,
//!   bounded by [`FAT_CACHE_BYTES`] with least-recently-used eviction of
//!   clean sectors. A miss reads a run of sectors in one request.
//! - [`FatState`] is `msdos_sb_info`'s allocator half: `prev_free`,
//!   `free_clusters` / `free_clus_valid`, and whether FSInfo is dirty. It
//!   sits behind the volume's `fat` mutex, Linux's `lock_fat`.
//! - Dirty sectors are written to every FAT copy, consecutive sectors in
//!   one request per copy, by [`FatVolume::writeback_fat`].
//!
//! LINUX-GAP: NARF has no flusher thread to age dirty buffers out, so the
//! FAT is written back when the operation that dirtied it finishes (the
//! callers in `node.rs`), or as soon as more than [`dirty_limit`] sectors
//! are dirty, instead of within `dirty_expire_centisecs`. Those writes are
//! ordinary, cached writes; as on Linux, only fsync / syncfs / sync make
//! them durable, by ending in a device cache flush.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use super::fat::{parse_entry, write_entry, FatEntry, VolumeState};
use super::volume::FatVolume;
use super::FatVersion;

/// `FAT_START_ENT`: the first data cluster number.
pub(crate) const FAT_START_ENT: u32 = 2;

/// Upper bound on cached FAT bytes per volume. A 512 MiB ESP with 4 KiB
/// clusters has a 511 KiB FAT, so it is cached whole; a larger FAT keeps
/// its most recently used sectors.
pub(crate) const FAT_CACHE_BYTES: usize = 1 << 20;

/// A miss during a chain walk reads this much FAT ahead: the rest of a
/// page, as the buffer cache's page granularity would.
pub(crate) const WALK_READAHEAD_BYTES: usize = 4096;

/// A miss during a scan (allocation, free count) reads this much ahead:
/// `fat_ent_reada`'s readahead window (`ra_pages * 2` of the default
/// 128 KiB), bounded by the volume's I/O buffer.
pub(crate) const SCAN_READAHEAD_BYTES: usize = 256 * 1024;

/// Dirty sectors that force a write-back in the middle of an operation:
/// one sixteenth of the cache, so the dirty set never crowds out clean
/// sectors and a long operation writes back in bounded batches.
pub(crate) fn dirty_limit(capacity: usize) -> usize {
    (capacity / 16).max(1)
}

#[derive(Debug)]
struct CachedSector {
    data: Vec<u8>,
    dirty: bool,
    /// Last-use stamp, the key of this sector in [`FatCache::lru`].
    tick: u64,
}

/// Sectors of the primary FAT, keyed by LBA.
#[derive(Debug)]
pub(crate) struct FatCache {
    sectors: BTreeMap<u64, CachedSector>,
    /// Use order: stamp -> LBA, oldest first.
    lru: BTreeMap<u64, u64>,
    tick: u64,
    dirty: usize,
    /// Most sectors kept resident.
    capacity: usize,
}

impl FatCache {
    pub(crate) fn new(lbs: usize) -> Self {
        Self {
            sectors: BTreeMap::new(),
            lru: BTreeMap::new(),
            tick: 0,
            dirty: 0,
            capacity: (FAT_CACHE_BYTES / lbs).max(2),
        }
    }

    fn contains(&self, lba: u64) -> bool {
        self.sectors.contains_key(&lba)
    }

    fn touch(&mut self, lba: u64) {
        self.tick += 1;
        let tick = self.tick;
        if let Some(sector) = self.sectors.get_mut(&lba) {
            self.lru.remove(&sector.tick);
            sector.tick = tick;
            self.lru.insert(tick, lba);
        }
    }

    fn get(&mut self, lba: u64) -> Option<&[u8]> {
        self.touch(lba);
        self.sectors.get(&lba).map(|s| s.data.as_slice())
    }

    /// The sector's bytes for modification; marks it dirty.
    fn get_mut(&mut self, lba: u64) -> Option<&mut [u8]> {
        self.touch(lba);
        let sector = self.sectors.get_mut(&lba)?;
        if !sector.dirty {
            sector.dirty = true;
            self.dirty += 1;
        }
        Some(sector.data.as_mut_slice())
    }

    /// Insert a sector just read from the device. Never replaces a cached
    /// copy: that one may hold changes the device does not have yet.
    fn insert_clean(&mut self, lba: u64, data: &[u8]) {
        if self.contains(lba) {
            return;
        }
        self.tick += 1;
        self.lru.insert(self.tick, lba);
        self.sectors.insert(
            lba,
            CachedSector {
                data: data.to_vec(),
                dirty: false,
                tick: self.tick,
            },
        );
    }

    /// Drop least recently used clean sectors until at most `capacity`
    /// remain. Returns false when only dirty sectors are left to drop.
    fn evict(&mut self) -> bool {
        while self.sectors.len() > self.capacity {
            let victim = self
                .lru
                .iter()
                .map(|(&tick, &lba)| (tick, lba))
                .find(|(_, lba)| self.sectors.get(lba).is_some_and(|s| !s.dirty));
            let Some((tick, lba)) = victim else {
                return false;
            };
            self.lru.remove(&tick);
            self.sectors.remove(&lba);
        }
        true
    }

    /// Runs of consecutive dirty sectors, oldest LBA first, each at most
    /// `max_sectors` long, with a snapshot of their bytes.
    fn dirty_runs(&self, max_sectors: usize) -> Vec<(u64, Vec<u8>, usize)> {
        let mut runs: Vec<(u64, Vec<u8>, usize)> = Vec::new();
        for (&lba, sector) in self.sectors.iter().filter(|(_, s)| s.dirty) {
            match runs.last_mut() {
                Some((start, bytes, n)) if *start + *n as u64 == lba && *n < max_sectors => {
                    bytes.extend_from_slice(&sector.data);
                    *n += 1;
                }
                _ => runs.push((lba, sector.data.clone(), 1)),
            }
        }
        runs
    }

    /// Mark the sector clean if it still holds `bytes`: a sector changed
    /// again while its write-back was in flight stays dirty.
    fn mark_clean_if(&mut self, lba: u64, bytes: &[u8]) {
        if let Some(sector) = self.sectors.get_mut(&lba) {
            if sector.dirty && sector.data == bytes {
                sector.dirty = false;
                self.dirty -= 1;
            }
        }
    }
}

/// The allocator half of `msdos_sb_info`, guarded by the volume's `fat`
/// mutex (`lock_fat`).
#[derive(Debug)]
pub(crate) struct FatState {
    pub(crate) cache: FatCache,
    /// `sbi->prev_free`: the cluster handed out last. A scan for a free
    /// cluster starts after it, and FSInfo's next-free field stores it.
    pub(crate) prev_free: u32,
    /// `sbi->free_clusters` (`None` is -1, unknown).
    pub(crate) free_clusters: Option<u32>,
    /// `sbi->free_clus_valid`: `free_clusters` was counted on this mount
    /// and has been kept exact since.
    pub(crate) free_valid: bool,
    /// FAT32 with a valid FSInfo sector, which sync then keeps current.
    pub(crate) fsinfo_valid: bool,
    /// `mark_fsinfo_dirty`: FSInfo's fields changed since the last flush.
    pub(crate) fsinfo_dirty: bool,
}

impl FatState {
    /// `fat_fill_super`: FSInfo's fields are hints and are checked before
    /// use. A free count above the cluster count is unknown; the next-free
    /// hint is reduced modulo `max_cluster` and restarts at
    /// `FAT_START_ENT` when below it — so FATGEN's 0xFFFFFFFF "unknown"
    /// can never address an entry past the FAT.
    pub(crate) fn new(lbs: usize, max_cluster: u32, fsinfo: Option<(u32, u32)>) -> Self {
        let total_clusters = max_cluster - FAT_START_ENT;
        let (free_clusters, prev_free) = match fsinfo {
            Some((free, next)) => ((free <= total_clusters).then_some(free), next % max_cluster),
            None => (None, FAT_START_ENT),
        };
        Self {
            cache: FatCache::new(lbs),
            prev_free: prev_free.max(FAT_START_ENT),
            free_clusters,
            free_valid: false,
            fsinfo_valid: fsinfo.is_some(),
            fsinfo_dirty: false,
        }
    }
}

fn io_error() -> FsError {
    FsError::Io(narf_block::BlockError::IOError)
}

impl<B: BlockDevice + 'static> FatVolume<B> {
    /// `max_cluster`: one past the last data cluster's number.
    pub(crate) fn max_cluster(&self) -> u32 {
        self.total_data_clusters() + FAT_START_ENT
    }

    /// `fat_valid_entry`: a cluster number with a FAT entry of its own.
    pub(crate) fn valid_entry(&self, cluster: u32) -> bool {
        (FAT_START_ENT..self.max_cluster()).contains(&cluster)
    }

    /// LBA one past the FAT copy in use (the active copy when
    /// mirroring is disabled, else the primary).
    fn fat_end(&self) -> u64 {
        u64::from(self.fat_start_sector()) + u64::from(self.bpb.fat_size(self.fat32_ext.as_ref()))
    }

    fn eoc(&self) -> u32 {
        match self.version {
            FatVersion::Fat12 => 0x0FFF,
            FatVersion::Fat16 => 0xFFFF,
            FatVersion::Fat32 => 0x0FFF_FFFF,
        }
    }

    /// Make the primary-FAT sector at `lba` resident and most recently
    /// used, reading up to `readahead` bytes of the FAT from it in one
    /// request (stopping short of any sector already cached, whose copy may
    /// be newer). Readahead is far below the cache capacity, so loading the
    /// second sector of a split FAT12 entry cannot evict the first.
    async fn fat_load(&self, st: &mut FatState, lba: u64, readahead: usize) -> Result<(), FsError> {
        if st.cache.contains(lba) {
            st.cache.touch(lba);
            return Ok(());
        }
        let lbs = self.bpb.bytes_per_sec as usize;
        let mut sectors = (readahead / lbs).max(1) as u64;
        sectors = sectors.min(self.fat_end().saturating_sub(lba)).max(1);
        for ahead in 1..sectors {
            if st.cache.contains(lba + ahead) {
                sectors = ahead;
                break;
            }
        }
        let mut buf = vec![0u8; sectors as usize * lbs];
        let read = self.read_run(lba, &mut buf).await?;
        for (i, sector) in buf[..read].chunks_exact(lbs).enumerate() {
            st.cache.insert_clean(lba + i as u64, sector);
        }
        if !st.cache.evict() {
            // Only dirty sectors left to drop: write them back first.
            self.writeback_locked(st).await?;
            st.cache.evict();
        }
        Ok(())
    }

    /// `fat_ent_read`: the entry for `cluster`, through the cache. An entry
    /// a FAT12 sector boundary splits is read across both sectors
    /// (`fat12_ent_bread`'s `bhs[1]`).
    pub(crate) async fn ent_get(
        &self,
        st: &mut FatState,
        cluster: u32,
        readahead: usize,
    ) -> Result<FatEntry, FsError> {
        if !self.valid_entry(cluster) {
            return Err(io_error());
        }
        let lbs = self.bpb.bytes_per_sec as usize;
        let (sec, off) = self.sector_of_fat_entry(cluster);
        let sec = u64::from(sec);
        self.fat_load(st, sec, readahead).await?;
        if self.fat_entry_straddles(off, lbs) {
            self.fat_load(st, sec + 1, readahead).await?;
            let first = st.cache.get(sec).ok_or_else(io_error)?[off];
            let second = st.cache.get(sec + 1).ok_or_else(io_error)?[0];
            return Ok(parse_entry(self.version, cluster, 0, &[first, second]));
        }
        let bytes = st.cache.get(sec).ok_or_else(io_error)?;
        Ok(parse_entry(self.version, cluster, off, bytes))
    }

    /// `fat_ent_write`: set the entry for `cluster` to `value` in the
    /// cached FAT and mark its sector(s) dirty. The free-cluster count
    /// follows a change in the entry's freeness (`fat_alloc_clusters` /
    /// `fat_free_clusters` keep `sbi->free_clusters`).
    ///
    /// Chain positions (`chain_generation`): allocating a free cluster and
    /// extending a tail keep every existing logical-to-physical mapping;
    /// any other change may not, so it invalidates saved positions. The
    /// change and the invalidation happen under the `fat` mutex with no
    /// await between them, and every chain walk reads entries under the
    /// same mutex after sampling the generation, so a walk that saw the
    /// old link always samples a generation older than the change.
    pub(crate) async fn ent_put(
        &self,
        st: &mut FatState,
        cluster: u32,
        value: u32,
    ) -> Result<(), FsError> {
        let old = self.ent_get(st, cluster, WALK_READAHEAD_BYTES).await?;
        let lbs = self.bpb.bytes_per_sec as usize;
        let (sec, off) = self.sector_of_fat_entry(cluster);
        let sec = u64::from(sec);
        // Both sectors of a split FAT12 entry are resident (`ent_get`), and
        // the `fat` mutex is held from here to the end, so the two halves
        // change together as far as any reader can tell.
        let new = if self.fat_entry_straddles(off, lbs) {
            let mut pair = [
                st.cache.get(sec).ok_or_else(io_error)?[off],
                st.cache.get(sec + 1).ok_or_else(io_error)?[0],
            ];
            write_entry(self.version, cluster, 0, &mut pair, value);
            st.cache.get_mut(sec).ok_or_else(io_error)?[off] = pair[0];
            st.cache.get_mut(sec + 1).ok_or_else(io_error)?[0] = pair[1];
            parse_entry(self.version, cluster, 0, &pair)
        } else {
            let bytes = st.cache.get_mut(sec).ok_or_else(io_error)?;
            write_entry(self.version, cluster, off, bytes, value);
            parse_entry(self.version, cluster, off, bytes)
        };
        if !matches!(
            (old, new),
            (FatEntry::Free, FatEntry::EndOfChain) | (FatEntry::EndOfChain, FatEntry::Next(_))
        ) {
            self.invalidate_chain_positions();
        }
        let was_free = old == FatEntry::Free;
        let is_free = new == FatEntry::Free;
        if was_free != is_free {
            if let Some(free) = st.free_clusters.as_mut() {
                *free = if is_free {
                    free.saturating_add(1)
                } else {
                    free.saturating_sub(1)
                };
            }
            st.fsinfo_dirty = true;
        }
        if st.cache.dirty > dirty_limit(st.cache.capacity) {
            self.writeback_locked(st).await?;
        }
        Ok(())
    }

    /// The FAT entry for `cluster`.
    pub async fn next_cluster(&self, cluster: u32) -> Result<FatEntry, FsError> {
        let mut st = self.fat.lock().await;
        self.ent_get(&mut st, cluster, WALK_READAHEAD_BYTES).await
    }

    /// Set the FAT entry for `cluster` to `value` (in the cache; see
    /// [`Self::writeback_fat`]).
    pub async fn update_fat_entry(&self, cluster: u32, value: u32) -> Result<(), FsError> {
        let mut st = self.fat.lock().await;
        self.ent_put(&mut st, cluster, value).await
    }

    /// `fat_alloc_clusters` for one cluster: scan from `prev_free + 1`,
    /// wrapping at `max_cluster`, for a free entry; mark it end-of-chain
    /// and make it `prev_free`. A known zero free count, or a full scan
    /// that finds nothing, is `NoSpace` (ENOSPC), unless a file that was
    /// removed gives some back.
    pub async fn allocate_cluster(&self) -> Result<u32, FsError> {
        self.free_removed().await;
        match self.allocate_free_cluster().await {
            Err(FsError::NoSpace) if self.free_all_removed().await => {
                self.allocate_free_cluster().await
            }
            result => result,
        }
    }

    async fn allocate_free_cluster(&self) -> Result<u32, FsError> {
        let mut st = self.fat.lock().await;
        if st.free_valid && st.free_clusters == Some(0) {
            return Err(FsError::NoSpace);
        }
        let max = self.max_cluster();
        let mut entry = st.prev_free.saturating_add(1);
        for _ in FAT_START_ENT..max {
            if entry >= max {
                entry = FAT_START_ENT;
            }
            if self.ent_get(&mut st, entry, SCAN_READAHEAD_BYTES).await? == FatEntry::Free {
                let eoc = self.eoc();
                self.ent_put(&mut st, entry, eoc).await?;
                st.prev_free = entry;
                st.fsinfo_dirty = true;
                return Ok(entry);
            }
            entry += 1;
        }
        st.free_clusters = Some(0);
        st.free_valid = true;
        Err(FsError::NoSpace)
    }

    /// `fat_free_clusters`: free the chain starting at `start`, up to and
    /// including its end-of-chain entry. A free, bad or reserved entry ends
    /// the walk where it is (left as it was).
    pub async fn free_chain(&self, start: u32) -> Result<(), FsError> {
        let mut st = self.fat.lock().await;
        let mut cluster = start;
        let mut freed: Vec<u32> = Vec::new();
        while self.valid_entry(cluster) {
            match self.ent_get(&mut st, cluster, WALK_READAHEAD_BYTES).await? {
                FatEntry::Next(next) => {
                    self.ent_put(&mut st, cluster, 0).await?;
                    freed.push(cluster);
                    cluster = next;
                }
                FatEntry::EndOfChain => {
                    self.ent_put(&mut st, cluster, 0).await?;
                    freed.push(cluster);
                    break;
                }
                _ => break,
            }
        }
        // `discard` mount option: hand the freed clusters back to
        // the device (Linux `fat_free_clusters` -> discard of the
        // freed run). Write the FAT back first, so a power cut
        // cannot leave the on-disk FAT still linking clusters
        // whose contents were already discarded; then coalesce
        // consecutive clusters into single discard ranges. The
        // fat mutex is dropped before the device requests.
        if self.opts.discard && !freed.is_empty() {
            self.writeback_locked(&mut st).await?;
            drop(st);
            freed.sort_unstable();
            // The device's range of a run of clusters.
            let blocks_per_sector = u64::from(self.bpb.bytes_per_sec)
                / u64::from(self.device.logical_block_size()).max(1);
            let blocks_per_cluster = u64::from(self.bpb.sec_per_clus) * blocks_per_sector;
            let range = |first: u32, last: u32| narf_block::LbaRange {
                start: u64::from(self.first_sector_of_cluster(first)) * blocks_per_sector,
                blocks: u64::from(last - first + 1) * blocks_per_cluster,
            };
            let mut run_start = freed[0];
            let mut prev = freed[0];
            for &cluster in &freed[1..] {
                if cluster == prev + 1 {
                    prev = cluster;
                    continue;
                }
                self.device.discard(range(run_start, prev)).await;
                run_start = cluster;
                prev = cluster;
            }
            self.device.discard(range(run_start, prev)).await;
        }
        Ok(())
    }

    /// `fat_count_free_clusters`: the free entries from cluster 2 up to
    /// the last data cluster, read with scan readahead. A count already
    /// kept exact on this mount is returned as is; a new count becomes the
    /// FSInfo free count at the next sync.
    pub async fn count_free_clusters(&self) -> Result<u32, FsError> {
        let mut st = self.fat.lock().await;
        if st.free_valid {
            if let Some(free) = st.free_clusters {
                return Ok(free);
            }
        }
        let mut free = 0u32;
        for cluster in FAT_START_ENT..self.max_cluster() {
            if self.ent_get(&mut st, cluster, SCAN_READAHEAD_BYTES).await? == FatEntry::Free {
                free += 1;
            }
        }
        if st.free_clusters != Some(free) {
            st.fsinfo_dirty = true;
        }
        st.free_clusters = Some(free);
        st.free_valid = true;
        Ok(free)
    }

    /// Write every dirty FAT sector to every FAT copy (`fat_mirror_bhs`
    /// plus the buffer write-back), consecutive sectors as one request per
    /// copy. The primary copy is written before the backups. With
    /// `BPB_ExtFlags` mirroring disabled, only the active copy is
    /// written.
    pub async fn writeback_fat(&self) -> Result<(), FsError> {
        let mut st = self.fat.lock().await;
        self.writeback_locked(&mut st).await
    }

    async fn writeback_locked(&self, st: &mut FatState) -> Result<(), FsError> {
        if st.cache.dirty == 0 {
            return Ok(());
        }
        let lbs = self.bpb.bytes_per_sec as usize;
        let max_sectors = (self.max_io_bytes().await / lbs).max(1);
        let fat_sz = u64::from(self.bpb.fat_size(self.fat32_ext.as_ref()));
        // With mirroring disabled the cached sectors already
        // name the active copy: write them there only and leave
        // the stale mirrors untouched, as Linux does. Otherwise
        // mirror to every copy, primary first.
        let copies = if self.fat_mirroring_disabled() {
            1
        } else {
            u64::from(self.bpb.num_fats)
        };
        for (lba, bytes, _) in st.cache.dirty_runs(max_sectors) {
            for copy in 0..copies {
                self.write_run(lba + copy * fat_sz, &bytes).await?;
            }
            for (i, sector) in bytes.chunks_exact(lbs).enumerate() {
                st.cache.mark_clean_if(lba + i as u64, sector);
            }
        }
        Ok(())
    }

    /// `fat_clusters_flush`: write the free count and `prev_free` into the
    /// FSInfo sector when they changed. Read-modify-write, as Linux does,
    /// so the rest of the sector is kept; a sector whose signatures no
    /// longer match is left alone. A read-only device is not written.
    pub async fn flush_fsinfo(&self) -> Result<(), FsError> {
        let Some(ext) = self.fat32_ext.as_ref() else {
            return Ok(());
        };
        let lba = u64::from(ext.fs_info);
        let (free, next) = {
            let mut st = self.fat.lock().await;
            if !st.fsinfo_valid || !st.fsinfo_dirty || self.device.is_read_only() {
                return Ok(());
            }
            st.fsinfo_dirty = false;
            // Linux `fat_clusters_flush` writes `sbi->free_clusters`
            // as kept: seeded from FSInfo's hint at mount (when it
            // passed `fat_fill_super`'s range check) and adjusted by
            // every allocation and free since, or -1 when the hint
            // was unusable, which lands on disk as FATGEN's
            // 0xFFFFFFFF "unknown". Writing "unknown" for a merely
            // unrecounted hint threw away a count the allocator had
            // kept exact relative to the hint, and every sync then
            // reported the volume's free space as unknown.
            (Some(st.free_clusters.unwrap_or(u32::MAX)), st.prev_free)
        };
        let result = self.patch_fsinfo(lba, free, next).await;
        if result.is_err() {
            self.fat.lock().await.fsinfo_dirty = true;
        }
        result
    }

    /// Write FAT[1]'s volume-state bits (#3687, Linux
    /// `fat_set_state`): `clean` is the clean-shutdown bit, the
    /// hard-error bit follows the volume's recorded error state.
    /// The cached first FAT sector is patched in place when
    /// resident — otherwise a later write-back of that sector
    /// would resurrect the stale bits — and the sector is written
    /// to every FAT copy the volume maintains (the active copy
    /// only when mirroring is disabled).
    pub(crate) async fn write_volume_state(&self, clean: bool) -> Result<(), FsError> {
        let lbs = self.bpb.bytes_per_sec as usize;
        let lba = u64::from(self.fat_start_sector());
        let state = VolumeState {
            clean_shutdown: clean,
            hard_error: self.hard_error.load(core::sync::atomic::Ordering::Acquire),
        };
        let patch = |sector: &mut [u8]| {
            let raw = match self.version {
                FatVersion::Fat12 => return,
                FatVersion::Fat16 => u32::from(u16::from_le_bytes([sector[2], sector[3]])),
                FatVersion::Fat32 => {
                    u32::from_le_bytes([sector[4], sector[5], sector[6], sector[7]])
                }
            };
            let Some(applied) = state.apply_to_entry1(self.version, raw) else {
                return;
            };
            match self.version {
                FatVersion::Fat12 => {}
                FatVersion::Fat16 => sector[2..4].copy_from_slice(&(applied as u16).to_le_bytes()),
                FatVersion::Fat32 => sector[4..8].copy_from_slice(&applied.to_le_bytes()),
            }
        };
        let bytes = {
            let mut st = self.fat.lock().await;
            match st.cache.get_mut(lba) {
                Some(sector) => {
                    patch(sector);
                    sector.to_vec()
                }
                None => {
                    drop(st);
                    let mut sector = vec![0u8; lbs];
                    self.read_sector(lba, &mut sector).await?;
                    patch(&mut sector);
                    sector
                }
            }
        };
        let fat_sz = u64::from(self.bpb.fat_size(self.fat32_ext.as_ref()));
        let copies = if self.fat_mirroring_disabled() {
            1
        } else {
            u64::from(self.bpb.num_fats)
        };
        for copy in 0..copies {
            self.write_sector_raw(lba + copy * fat_sz, &bytes).await?;
        }
        // The patched cached sector is now on every copy, so it is
        // clean: leaving it dirty made the next FAT write-back
        // rewrite the same sector to every copy again (an overwrite
        // with no allocation issued four FAT writes). A sector
        // changed again in the meantime stays dirty.
        self.fat.lock().await.cache.mark_clean_if(lba, &bytes);
        Ok(())
    }

    async fn patch_fsinfo(&self, lba: u64, free: Option<u32>, next: u32) -> Result<(), FsError> {
        use super::fsinfo::FsInfo;
        let lbs = self.bpb.bytes_per_sec as usize;
        let _rmw = self.rmw.lock().await;
        let mut sector = vec![0u8; lbs];
        self.read_sector(lba, &mut sector).await?;
        let word = |at: usize| {
            u32::from_le_bytes([sector[at], sector[at + 1], sector[at + 2], sector[at + 3]])
        };
        if word(0) != FsInfo::LEAD_SIG
            || word(484) != FsInfo::STRUC_SIG
            || word(508) != FsInfo::TRAIL_SIG
        {
            return Ok(());
        }
        if let Some(free) = free {
            sector[488..492].copy_from_slice(&free.to_le_bytes());
        }
        sector[492..496].copy_from_slice(&next.to_le_bytes());
        self.write_sector(lba, &sector).await
    }
}

/// FAT cluster-chain classification (FATGEN103 §4, Linux `fat_ent_read` /
/// `fat_get_cluster`): the value stored in a FAT entry for the current
/// cluster decides whether the chain continues, ends, or is corrupt.
/// Power-off safety (#3687) depends on never following a torn chain
/// forever: a cycle or an out-of-range link must stop the walk with a
/// named error instead of looping or reading outside the volume.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatChainStep {
    /// Link to the next cluster (2..=max_cluster).
    Next(u32),
    /// End-of-chain marker (>= EOC threshold for the FAT width).
    End,
    /// Bad-cluster marker (0xFFF7 / 0x0FFFFFF7): chain is damaged.
    Bad,
    /// Free entry (0) inside a live chain: torn allocation.
    FreeInChain,
    /// Reserved / out-of-range link (1, or beyond the volume).
    Corrupt(u32),
}

/// EOC threshold and bad-cluster value per FAT width (12/16/32).
#[cfg(test)]
pub const fn fat_chain_thresholds(fat_bits: u32) -> Option<(u32, u32)> {
    match fat_bits {
        12 => Some((0x0FF8, 0x0FF7)),
        16 => Some((0xFFF8, 0xFFF7)),
        32 => Some((0x0FFF_FFF8, 0x0FFF_FFF7)),
        _ => None,
    }
}

/// Classify one FAT entry value. `max_cluster` is the highest valid data
/// cluster number on the volume (`count_of_clusters + 1`); links above it
/// that are not EOC/bad markers are corruption, as Linux treats them in
/// `fat_chain_add`/`fat_ent_read` bounds checks.
#[cfg(test)]
pub fn fat_chain_step(fat_bits: u32, entry: u32, max_cluster: u32) -> FatChainStep {
    let Some((eoc, bad)) = fat_chain_thresholds(fat_bits) else {
        return FatChainStep::Corrupt(entry);
    };
    let mask = if fat_bits == 32 {
        0x0FFF_FFFF
    } else {
        (1u32 << fat_bits) - 1
    };
    let entry = entry & mask;
    if entry >= eoc {
        FatChainStep::End
    } else if entry == bad {
        FatChainStep::Bad
    } else if entry == 0 {
        FatChainStep::FreeInChain
    } else if entry == 1 || entry > max_cluster {
        FatChainStep::Corrupt(entry)
    } else {
        FatChainStep::Next(entry)
    }
}

/// Whole-chain walk budget: a valid chain can visit each data cluster at
/// most once, so `count_of_clusters` steps is the hard bound. Exceeding
/// it proves a cycle (the classic torn-FAT power-off artefact) without
/// needing a visited set.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FatChainWalk {
    pub budget: u32,
    pub visited: u32,
    pub last: u32,
}

#[cfg(test)]
impl FatChainWalk {
    pub const fn new(start_cluster: u32, count_of_clusters: u32) -> Self {
        Self {
            budget: count_of_clusters,
            visited: 0,
            last: start_cluster,
        }
    }

    /// Record arriving at `cluster`; `Err(())` when the budget is spent,
    /// which the caller reports as a cyclic chain rather than looping.
    pub fn arrive(&mut self, cluster: u32) -> Result<(), ()> {
        if self.visited >= self.budget {
            return Err(());
        }
        self.visited += 1;
        self.last = cluster;
        Ok(())
    }

    pub const fn remaining(&self) -> u32 {
        self.budget - self.visited
    }
}

/// Byte length a chain of `clusters` clusters covers, capped at the file
/// size Linux reports: a chain longer than the directory entry claims is
/// truncated to `file_size`, a shorter one is a short read (torn write).
#[cfg(test)]
pub fn fat_chain_bytes(clusters: u32, cluster_bytes: u32, file_size: u64) -> u64 {
    let covered = u64::from(clusters) * u64::from(cluster_bytes);
    covered.min(file_size)
}

/// Whether a chain length is consistent with `file_size`: Linux
/// `fat_calc_dir_size`/truncate paths expect
/// `ceil(file_size / cluster_bytes)` clusters (0 for an empty file,
/// whose start cluster must also be 0).
#[cfg(test)]
pub fn fat_chain_len_consistent(clusters: u32, cluster_bytes: u32, file_size: u64) -> bool {
    if cluster_bytes == 0 {
        return false;
    }
    if file_size == 0 {
        return clusters == 0;
    }
    let want = file_size.div_ceil(u64::from(cluster_bytes));
    u64::from(clusters) == want
}

#[cfg(test)]
mod wave3_fat_chain_tests {
    use super::*;

    #[test]
    fn thresholds_per_width() {
        assert_eq!(fat_chain_thresholds(12), Some((0x0FF8, 0x0FF7)));
        assert_eq!(fat_chain_thresholds(16), Some((0xFFF8, 0xFFF7)));
        assert_eq!(fat_chain_thresholds(32), Some((0x0FFF_FFF8, 0x0FFF_FFF7)));
        assert_eq!(fat_chain_thresholds(24), None);
    }

    #[test]
    fn step_classification_fat32() {
        let max = 100_000;
        assert_eq!(fat_chain_step(32, 2, max), FatChainStep::Next(2));
        assert_eq!(fat_chain_step(32, max, max), FatChainStep::Next(max));
        assert_eq!(fat_chain_step(32, 0x0FFF_FFFF, max), FatChainStep::End);
        assert_eq!(fat_chain_step(32, 0x0FFF_FFF8, max), FatChainStep::End);
        assert_eq!(fat_chain_step(32, 0x0FFF_FFF7, max), FatChainStep::Bad);
        assert_eq!(fat_chain_step(32, 0, max), FatChainStep::FreeInChain);
        assert_eq!(fat_chain_step(32, 1, max), FatChainStep::Corrupt(1));
        assert_eq!(
            fat_chain_step(32, max + 1, max),
            FatChainStep::Corrupt(max + 1)
        );
        // Reserved high nibble is masked, as Linux masks FAT32 entries.
        assert_eq!(fat_chain_step(32, 0xF000_0005, max), FatChainStep::Next(5));
    }

    #[test]
    fn step_classification_fat16_and_12() {
        assert_eq!(fat_chain_step(16, 0xFFFF, 40_000), FatChainStep::End);
        assert_eq!(fat_chain_step(16, 0xFFF7, 40_000), FatChainStep::Bad);
        assert_eq!(fat_chain_step(12, 0x0FF8, 4_000), FatChainStep::End);
        assert_eq!(fat_chain_step(12, 0x0FF7, 4_000), FatChainStep::Bad);
        assert_eq!(
            fat_chain_step(12, 4_001, 4_000),
            FatChainStep::Corrupt(4_001)
        );
    }

    #[test]
    fn walk_budget_proves_cycle() {
        let mut walk = FatChainWalk::new(2, 3);
        assert!(walk.arrive(2).is_ok());
        assert!(walk.arrive(3).is_ok());
        assert!(walk.arrive(2).is_ok());
        assert_eq!(walk.remaining(), 0);
        assert!(walk.arrive(3).is_err());
    }

    #[test]
    fn chain_bytes_and_consistency() {
        assert_eq!(fat_chain_bytes(4, 4096, 10_000), 10_000);
        assert_eq!(fat_chain_bytes(1, 4096, 10_000), 4096);
        assert!(fat_chain_len_consistent(3, 4096, 10_000));
        assert!(!fat_chain_len_consistent(2, 4096, 10_000));
        assert!(fat_chain_len_consistent(0, 4096, 0));
        assert!(!fat_chain_len_consistent(1, 4096, 0));
        assert!(!fat_chain_len_consistent(1, 0, 10));
    }
}
