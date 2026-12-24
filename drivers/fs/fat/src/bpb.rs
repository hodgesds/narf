// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BIOS Parameter Block (BPB) structures.
//!
//! Based on Microsoft FAT Gen1 Specification (v1.03), pages 7-13.
//! URL: https://download.microsoft.com/download/7/0/3/70320475-7281-420b-8594-531a7bc86e42/fatgen103.pdf

use super::FatVersion;

/// Most data clusters each FAT width can number (`MAX_FAT12`, `MAX_FAT16`,
/// `MAX_FAT32` in Linux `include/uapi/linux/msdos_fs.h`).
const MAX_FAT12: u32 = 0xFF4;
const MAX_FAT16: u32 = 0xFFF4;
const MAX_FAT32: u32 = 0x0FFF_FFF6;

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct Bpb {
    pub jmp_boot: [u8; 3],
    pub oem_name: [u8; 8],
    pub bytes_per_sec: u16,
    pub sec_per_clus: u8,
    pub rsvd_sec_cnt: u16,
    pub num_fats: u8,
    pub root_ent_cnt: u16,
    pub tot_sec_16: u16,
    pub media: u8,
    pub fat_sz_16: u16,
    pub sec_per_trk: u16,
    pub num_heads: u16,
    pub hidd_sec: u32,
    pub tot_sec_32: u32,
}

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct Fat16ExtBpb {
    pub drv_num: u8,
    pub reserved1: u8,
    pub boot_sig: u8,
    pub vol_id: u32,
    pub vol_lab: [u8; 11],
    pub fil_sys_type: [u8; 8],
}

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct Fat32ExtBpb {
    pub fat_sz_32: u32,
    pub ext_flags: u16,
    pub fs_ver: u16,
    pub root_clus: u32,
    pub fs_info: u16,
    pub bk_boot_sec: u16,
    pub reserved: [u8; 12],
    pub drv_num: u8,
    pub reserved1: u8,
    pub boot_sig: u8,
    pub vol_id: u32,
    pub vol_lab: [u8; 11],
    pub fil_sys_type: [u8; 8],
}

impl Fat32ExtBpb {
    /// FATGEN `BPB_ExtFlags` bit 7: FAT mirroring is disabled and
    /// only the active FAT (bits 0..3) is updated. Linux
    /// `fat_fill_super` reads the same bits into
    /// `sbi->options.fat` / `FAT_MIRRORING_DISABLED` handling:
    /// with mirroring on, the active-FAT field is ignored and
    /// every copy is kept identical.
    pub fn mirroring_disabled(&self) -> bool {
        let flags = self.ext_flags;
        flags & 0x0080 != 0
    }

    /// The active FAT index (bits 0..3) when mirroring is
    /// disabled, validated against `num_fats`: an index naming a
    /// copy the volume does not have is corrupt geometry, not a
    /// reason to fall back to the primary and read a stale FAT.
    /// `None` when mirroring is enabled (primary + mirror all)
    /// or when the index is out of range; callers distinguish
    /// via [`Self::mirroring_disabled`].
    pub fn active_fat(&self, num_fats: u8) -> Option<u32> {
        if !self.mirroring_disabled() {
            return None;
        }
        let flags = self.ext_flags;
        let active = u32::from(flags & 0x000f);
        (active < u32::from(num_fats)).then_some(active)
    }
}

impl Bpb {
    pub fn total_sectors(&self) -> u32 {
        if self.tot_sec_16 != 0 {
            self.tot_sec_16 as u32
        } else {
            self.tot_sec_32
        }
    }

    pub fn fat_size(&self, fat32_ext: Option<&Fat32ExtBpb>) -> u32 {
        if self.fat_sz_16 != 0 {
            self.fat_sz_16 as u32
        } else if let Some(ext) = fat32_ext {
            ext.fat_sz_32
        } else {
            0
        }
    }

    /// First sector of the data area (`sbi->data_start`), or `None` when the
    /// reserved sectors, the FATs and the root directory do not fit in the
    /// volume.
    fn data_start(&self, fat32_ext: Option<&Fat32ExtBpb>) -> Option<u32> {
        let sector = u64::from(self.bytes_per_sec).max(1);
        let root_dir_sectors = u64::from(self.root_ent_cnt) * 32 / sector;
        let start = u64::from(self.rsvd_sec_cnt)
            + u64::from(self.num_fats) * u64::from(self.fat_size(fat32_ext))
            + root_dir_sectors;
        u32::try_from(start)
            .ok()
            .filter(|&start| start <= self.total_sectors())
    }

    /// Whole clusters in the data area; 0 when there is none.
    fn data_area_clusters(&self, fat32_ext: Option<&Fat32ExtBpb>) -> u32 {
        self.data_start(fat32_ext).map_or(0, |start| {
            (self.total_sectors() - start) / u32::from(self.sec_per_clus).max(1)
        })
    }

    /// The volume's data clusters (`sbi->max_cluster - FAT_START_ENT`): what
    /// the data area holds, but never more than one FAT has entries for
    /// (`calc_fat_clusters`), so a valid cluster number always has an entry
    /// of its own.
    pub fn data_clusters(&self, fat32_ext: Option<&Fat32ExtBpb>, version: FatVersion) -> u32 {
        let entry_bits: u64 = match version {
            FatVersion::Fat12 => 12,
            FatVersion::Fat16 => 16,
            FatVersion::Fat32 => 32,
        };
        let fat_bits = u64::from(self.fat_size(fat32_ext)) * u64::from(self.bytes_per_sec) * 8;
        // Entries 0 and 1 number no cluster.
        let in_fat = (fat_bits / entry_bits).saturating_sub(2);
        self.data_area_clusters(fat32_ext)
            .min(u32::try_from(in_fat).unwrap_or(u32::MAX))
    }

    /// Whether the geometry describes a FAT volume: the checks of Linux
    /// `fat_read_bpb` and `fat_fill_super` (`fs/fat/inode.c`), which refuse
    /// anything else with `-EINVAL`. All later sector and cluster arithmetic
    /// relies on them: no divisor is 0, and every sector number the BPB
    /// implies fits in 32 bits, and the root directory fills whole sectors.
    /// One differs: metadata longer than the volume is refused here, where
    /// Linux's cluster count wraps around.
    pub fn is_valid(&self, fat32_ext: Option<&Fat32ExtBpb>) -> bool {
        let bytes_per_sec = self.bytes_per_sec;
        if self.rsvd_sec_cnt == 0
            || self.num_fats == 0
            // `fat_valid_media`
            || !matches!(self.media, 0xF0 | 0xF8..=0xFF)
            || !matches!(bytes_per_sec, 512 | 1024 | 2048 | 4096)
            || !self.sec_per_clus.is_power_of_two()
            || self.fat_size(fat32_ext) == 0
            || u32::from(self.root_ent_cnt) * 32 % u32::from(bytes_per_sec) != 0
            || self.data_start(fat32_ext).is_none()
        {
            return false;
        }
        let version = self.detect_version(fat32_ext);
        let max = match version {
            FatVersion::Fat12 => MAX_FAT12,
            FatVersion::Fat16 => MAX_FAT16,
            FatVersion::Fat32 => MAX_FAT32,
        };
        self.data_clusters(fat32_ext, version) <= max
    }

    /// Determine the FAT version as Linux `fat_fill_super` does: a volume
    /// whose only FAT size is the 32-bit field is FAT32; the cluster count
    /// tells FAT12 from FAT16 (MS spec p. 14).
    pub fn detect_version(&self, fat32_ext: Option<&Fat32ExtBpb>) -> FatVersion {
        if self.fat_sz_16 == 0 && fat32_ext.is_some_and(|ext| ext.fat_sz_32 != 0) {
            FatVersion::Fat32
        } else if self.data_area_clusters(fat32_ext) > MAX_FAT12 {
            FatVersion::Fat16
        } else {
            FatVersion::Fat12
        }
    }
}
