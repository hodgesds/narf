// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Host tests for the shared virtio-blk codec.

use crate::codec::{
    self, avail_ring_off, desc_off, desc_words, disk_name, find_caps, header_words, negotiate,
    notify_offset, plan, queue_size, region_len, region_ok, stable_config, status_errno,
    used_elem_off, BlkConfig, CapError, ConfigSample, Geometry, Plan, VirtioCap,
    BLK_FLAG_READ_ONLY, BLK_FLAG_VOLATILE_CACHE, BLK_OP_FLUSH, BLK_OP_READ, BLK_OP_WRITE,
    CONFIG_READ_TRIES, DESC_FLUSH_HEADER, DESC_HEADER, DRIVER_FEATURES,
};
use crate::defs::{
    CC_LEN, VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_RO, VIRTIO_BLK_F_SEG_MAX,
    VIRTIO_BLK_F_SIZE_MAX, VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK, VIRTIO_BLK_S_UNSUPP,
    VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT, VIRTIO_F_ACCESS_PLATFORM,
    VIRTIO_F_VERSION_1, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
};

// ── A fake configuration space ──────────────────────────────────────

/// Conventional configuration space as dwords.
pub(crate) struct Cfg([u32; 64]);

impl Cfg {
    fn put(&mut self, off: u16, bytes: &[u8]) {
        for (i, byte) in bytes.iter().enumerate() {
            let at = usize::from(off) + i;
            let shift = (at % 4) * 8;
            let word = &mut self.0[at / 4];
            *word = (*word & !(0xFF << shift)) | u32::from(*byte) << shift;
        }
    }

    /// A `struct virtio_pci_cap`.
    fn virtio_cap(&mut self, pos: u16, next: u8, cfg_type: u8, bar: u8, offset: u32, length: u32) {
        self.put(pos, &[0x09, next, 16, cfg_type, bar, 0, 0, 0]);
        self.put(pos + 8, &offset.to_le_bytes());
        self.put(pos + 12, &length.to_le_bytes());
    }

    /// Make the capability at `pos` a 20-byte notify-shaped one with
    /// `notify_off_multiplier` = `mult`.
    fn with_mult(&mut self, pos: u16, mult: u32) {
        self.put(pos + 2, &[20]);
        self.put(pos + 16, &mult.to_le_bytes());
    }

    /// What the module's `narf_pci_config_read32` sees: nothing below the
    /// standard header's end.
    pub(crate) fn read(&self, off: u16) -> Option<u32> {
        if !(0x40..=0xFC).contains(&off) || off % 4 != 0 {
            return None;
        }
        self.0.get(usize::from(off / 4)).copied()
    }
}

/// QEMU's modern virtio-blk-pci layout (capabilities are prepended, so the
/// list runs MSI-X 0x98 → pci-cfg 0x84 → notify 0x70 → device 0x60 → ISR
/// 0x50 → common 0x40), all structures in BAR 4.
pub(crate) fn qemu() -> Cfg {
    let mut cfg = Cfg([0; 64]);
    cfg.virtio_cap(0x40, 0x00, 1, 4, 0x0000, 0x1000);
    cfg.virtio_cap(0x50, 0x40, 3, 4, 0x1000, 0x1000);
    cfg.virtio_cap(0x60, 0x50, 4, 4, 0x2000, 0x1000);
    cfg.virtio_cap(0x70, 0x60, 2, 4, 0x3000, 0x1000);
    cfg.with_mult(0x70, 4);
    cfg.virtio_cap(0x84, 0x70, 5, 0, 0, 0);
    cfg.with_mult(0x84, 0);
    // MSI-X: id 0x11, next 0x84.
    cfg.put(0x98, &[0x11, 0x84, 0x01, 0x00]);
    cfg
}

#[test]
fn finds_qemu_structures() {
    let cfg = qemu();
    let caps = find_caps(|off| cfg.read(off)).unwrap();
    assert_eq!(
        caps.common,
        VirtioCap {
            pos: 0x40,
            bar: 4,
            offset: 0,
            length: 0x1000,
            notify_off_multiplier: 0,
        }
    );
    assert_eq!(caps.device.pos, 0x60);
    assert_eq!(caps.device.offset, 0x2000);
    assert_eq!(caps.notify.pos, 0x70);
    assert_eq!(caps.notify.offset, 0x3000);
    assert_eq!(caps.notify.notify_off_multiplier, 4);
}

#[test]
fn missing_structure_is_reported() {
    let mut cfg = qemu();
    // Turn the device-configuration capability into an ISR one.
    cfg.put(0x63, &[3]);
    assert_eq!(find_caps(|off| cfg.read(off)), Err(CapError::Missing(4)));
}

#[test]
fn read_failure_is_reported() {
    assert_eq!(find_caps(|_| None), Err(CapError::Read));
}

#[test]
fn earlier_capability_in_list_order_wins() {
    let mut cfg = qemu();
    // A second common structure ahead of the whole list: 0xC0 → 0x98 → …
    cfg.virtio_cap(0xC0, 0x98, 1, 2, 0x8000, 0x100);
    let caps = find_caps(|off| cfg.read(off)).unwrap();
    assert_eq!(caps.common.pos, 0xC0);
    assert_eq!(caps.common.bar, 2);
}

#[test]
fn unrelated_lookalike_is_ambiguous() {
    let mut cfg = qemu();
    // A header-shaped dword that no chain links to and the real one does
    // not reach either: "first" cannot be decided.
    cfg.virtio_cap(0xC0, 0x00, 1, 0, 0, 0x100);
    assert_eq!(find_caps(|off| cfg.read(off)), Err(CapError::Ambiguous(1)));
}

#[test]
fn malformed_lookalikes_are_ignored() {
    let mut cfg = qemu();
    // Bad link (not dword aligned).
    cfg.virtio_cap(0xC0, 0x41, 1, 0, 0, 0x100);
    // Reserved BAR.
    cfg.virtio_cap(0xD0, 0x00, 1, 7, 0, 0x100);
    // Runs past the end of configuration space.
    cfg.put(0xF8, &[0x09, 0x00, 16, 1]);
    // A chain that loops forever.
    cfg.virtio_cap(0xE0, 0xE0, 4, 0, 0, 0x100);
    let caps = find_caps(|off| cfg.read(off)).unwrap();
    assert_eq!(caps.common.pos, 0x40);
    assert_eq!(caps.device.pos, 0x60);
}

#[test]
fn short_notify_capability_is_ignored() {
    let mut cfg = qemu();
    // Notify capability with the 16-byte length of a plain one.
    cfg.put(0x72, &[16]);
    assert_eq!(find_caps(|off| cfg.read(off)), Err(CapError::Missing(2)));
}

// ── Mapping checks ──────────────────────────────────────────────────

fn cap(offset: u32, length: u32, mult: u32) -> VirtioCap {
    VirtioCap {
        pos: 0x40,
        bar: 4,
        offset,
        length,
        notify_off_multiplier: mult,
    }
}

#[test]
fn region_checks_follow_linux() {
    let bar_len = 0x4000;
    assert!(region_ok(&cap(0, 0x1000, 0), CC_LEN, 4, bar_len));
    // Too short for the structure.
    assert!(!region_ok(&cap(0, 0x30, 0), CC_LEN, 4, bar_len));
    // Zero length.
    assert!(!region_ok(&cap(0, 0, 0), 0, 4, bar_len));
    // Misaligned.
    assert!(!region_ok(&cap(2, 0x1000, 0), CC_LEN, 4, bar_len));
    // Past the BAR.
    assert!(!region_ok(&cap(0x3FF0, 0x1000, 0), CC_LEN, 4, bar_len));
    // The usable part ends at the BAR's end.
    assert_eq!(region_len(&cap(0x3F00, 0x1000, 0), bar_len), 0x100);
    assert_eq!(region_len(&cap(0x2000, 0x1000, 0), bar_len), 0x1000);
    assert_eq!(region_len(&cap(0x5000, 0x1000, 0), bar_len), 0);
}

#[test]
fn notify_register_offset() {
    let bar_len = 0x4000;
    let notify = cap(0x3000, 0x1000, 4);
    assert_eq!(notify_offset(&notify, 0, bar_len), Some(0x3000));
    assert_eq!(notify_offset(&notify, 3, bar_len), Some(0x300C));
    // Outside the structure.
    assert_eq!(notify_offset(&cap(0x3000, 4, 4), 1, bar_len), None);
    // Outside the BAR.
    assert_eq!(notify_offset(&notify, 0, 0x3000), None);
    assert_eq!(notify_offset(&notify, 0x100, 0x3800), Some(0x3400));
    // Odd offset.
    assert_eq!(notify_offset(&cap(0x3000, 0x1000, 3), 1, bar_len), None);
    // Multiplier 0: every queue shares one register.
    assert_eq!(notify_offset(&cap(0x3000, 2, 0), 7, bar_len), Some(0x3000));
}

// ── Features and configuration ──────────────────────────────────────

const fn bit(n: u64) -> u64 {
    1 << n
}

#[test]
fn negotiation_needs_version_1() {
    assert_eq!(negotiate(bit(VIRTIO_BLK_F_FLUSH), 0x40), None);
}

#[test]
fn negotiation_keeps_only_driver_features() {
    let offered = bit(VIRTIO_F_VERSION_1)
        | bit(VIRTIO_F_ACCESS_PLATFORM)
        | bit(VIRTIO_BLK_F_SEG_MAX)
        | bit(VIRTIO_BLK_F_BLK_SIZE)
        | bit(VIRTIO_BLK_F_FLUSH)
        | bit(40);
    let got = negotiate(offered, 0x40).unwrap();
    assert_eq!(got, offered & DRIVER_FEATURES);
    assert!(codec::has(got, VIRTIO_F_ACCESS_PLATFORM));
    assert!(!codec::has(got, VIRTIO_BLK_F_SEG_MAX));
    assert!(!codec::has(got, 40));
}

#[test]
fn negotiation_drops_fields_outside_the_window() {
    let offered = DRIVER_FEATURES;
    let got = negotiate(offered, 8).unwrap();
    assert!(!codec::has(got, VIRTIO_BLK_F_SIZE_MAX));
    assert!(!codec::has(got, VIRTIO_BLK_F_BLK_SIZE));
    let got = negotiate(offered, 12).unwrap();
    assert!(codec::has(got, VIRTIO_BLK_F_SIZE_MAX));
    assert!(!codec::has(got, VIRTIO_BLK_F_BLK_SIZE));
    assert_eq!(negotiate(offered, 24), Some(DRIVER_FEATURES));
}

fn sample(before: u8, after: u8, capacity: u64) -> ConfigSample {
    ConfigSample {
        generation_before: before,
        config: BlkConfig {
            capacity,
            size_max: 0,
            blk_size: 0,
        },
        generation_after: after,
    }
}

#[test]
fn config_is_reread_while_the_generation_moves() {
    let mut calls = 0;
    let got = stable_config(|| -> Result<ConfigSample, i32> {
        calls += 1;
        Ok(if calls < 3 {
            sample(calls, calls + 1, 1)
        } else {
            sample(5, 5, 2048)
        })
    });
    assert_eq!(got.unwrap().unwrap().capacity, 2048);
    assert_eq!(calls, 3);
}

#[test]
fn config_gives_up_when_always_torn() {
    let mut calls = 0;
    let got = stable_config(|| -> Result<ConfigSample, i32> {
        calls += 1;
        Ok(sample(0, 1, 2048))
    });
    assert_eq!(got, Ok(None));
    assert_eq!(calls, CONFIG_READ_TRIES);
}

#[test]
fn config_read_errors_propagate() {
    let got = stable_config(|| -> Result<ConfigSample, i32> { Err(-5) });
    assert_eq!(got, Err(-5));
}

fn config(capacity: u64, size_max: u32, blk_size: u32) -> BlkConfig {
    BlkConfig {
        capacity,
        size_max,
        blk_size,
    }
}

const DATA: u64 = 64 * 1024;

#[test]
fn geometry_defaults_to_512_byte_blocks() {
    let features = bit(VIRTIO_F_VERSION_1);
    let g = codec::geometry(features, &config(2048, 0, 4096), DATA).unwrap();
    assert_eq!(
        g,
        Geometry {
            lba_shift: 9,
            capacity: 2048,
            max_blocks: 128,
            flags: 0,
        }
    );
}

#[test]
fn geometry_uses_blk_size() {
    let features = bit(VIRTIO_F_VERSION_1) | bit(VIRTIO_BLK_F_BLK_SIZE);
    let g = codec::geometry(features, &config(2048 + 7, 0, 4096), DATA).unwrap();
    assert_eq!(g.lba_shift, 12);
    // Whole 4 KiB blocks of the 512-byte capacity.
    assert_eq!(g.capacity, 256);
    assert_eq!(g.max_blocks, 16);
    // The largest block a disk may have; a request then carries one.
    let g = codec::geometry(features, &config(2048, 0, 65536), DATA).unwrap();
    assert_eq!((g.lba_shift, g.capacity, g.max_blocks), (16, 16, 1));
    for bad in [0, 256, 1000, 1 << 17, 1 << 20] {
        assert_eq!(codec::geometry(features, &config(2048, 0, bad), DATA), None);
    }
}

#[test]
fn geometry_honours_size_max_and_buffer() {
    let features = bit(VIRTIO_F_VERSION_1) | bit(VIRTIO_BLK_F_SIZE_MAX);
    let g = codec::geometry(features, &config(2048, 4096, 0), DATA).unwrap();
    assert_eq!(g.max_blocks, 8);
    // A smaller contiguous buffer bounds requests too.
    let g = codec::geometry(features, &config(2048, 1 << 20, 0), 8192).unwrap();
    assert_eq!(g.max_blocks, 16);
    // A size_max below one block leaves nothing to send.
    assert_eq!(codec::geometry(features, &config(2048, 256, 0), DATA), None);
}

#[test]
fn geometry_flags_and_empty_disks() {
    let features = bit(VIRTIO_F_VERSION_1) | bit(VIRTIO_BLK_F_FLUSH) | bit(VIRTIO_BLK_F_RO);
    let g = codec::geometry(features, &config(8, 0, 0), DATA).unwrap();
    assert_eq!(g.flags, BLK_FLAG_VOLATILE_CACHE | BLK_FLAG_READ_ONLY);
    assert_eq!(codec::geometry(features, &config(0, 0, 0), DATA), None);
    // Under one 4 KiB block.
    let features = bit(VIRTIO_F_VERSION_1) | bit(VIRTIO_BLK_F_BLK_SIZE);
    assert_eq!(codec::geometry(features, &config(7, 0, 4096), DATA), None);
}

#[test]
fn contiguous_buffer_length() {
    let flat = codec::contiguous_len(16, 4096, |page| -> Result<u64, i32> {
        Ok(0x10_0000 + page * 4096)
    });
    assert_eq!(flat, Ok(16 * 4096));
    let split = codec::contiguous_len(16, 4096, |page| -> Result<u64, i32> {
        Ok(if page < 3 {
            0x10_0000 + page * 4096
        } else {
            0x80_0000
        })
    });
    assert_eq!(split, Ok(3 * 4096));
    let failed = codec::contiguous_len(16, 4096, |_| -> Result<u64, i32> { Err(-22) });
    assert_eq!(failed, Err(-22));
}

// ── The virtqueue and requests ──────────────────────────────────────

#[test]
fn queue_size_is_a_small_power_of_two() {
    assert_eq!(queue_size(256), Some(8));
    assert_eq!(queue_size(8), Some(8));
    assert_eq!(queue_size(6), Some(4));
    assert_eq!(queue_size(4), Some(4));
    assert_eq!(queue_size(3), None);
    assert_eq!(queue_size(0), None);
}

#[test]
fn ring_offsets() {
    assert_eq!(desc_off(3), 0x30);
    assert_eq!(avail_ring_off(0), 0x104);
    assert_eq!(avail_ring_off(7), 0x112);
    assert_eq!(used_elem_off(0), 0x204);
    assert_eq!(used_elem_off(1), 0x20C);
}

#[test]
fn descriptor_and_header_encoding() {
    assert_eq!(
        desc_words(0x1234_5000, 16, VIRTQ_DESC_F_NEXT, 1),
        (0x1234_5000, 16 | 1 << 32 | 1 << 48)
    );
    assert_eq!(
        desc_words(0x9000, 1, VIRTQ_DESC_F_WRITE, 0),
        (0x9000, 1 | 2 << 32)
    );
    assert_eq!(header_words(VIRTIO_BLK_T_OUT, 77), (1, 77));
}

fn disk(lba_shift: u32, flags: u64) -> Geometry {
    Geometry {
        lba_shift,
        capacity: 100,
        max_blocks: 16,
        flags,
    }
}

#[test]
fn read_and_write_plans() {
    assert_eq!(
        plan(BLK_OP_READ, 10, 2, &disk(9, 0)),
        Ok(Some(Plan {
            request_type: VIRTIO_BLK_T_IN,
            sector: 10,
            data_len: 1024,
            data_flags: VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE,
            head: DESC_HEADER,
        }))
    );
    assert_eq!(
        plan(BLK_OP_WRITE, 3, 1, &disk(12, 0)),
        Ok(Some(Plan {
            request_type: VIRTIO_BLK_T_OUT,
            sector: 24,
            data_len: 4096,
            data_flags: VIRTQ_DESC_F_NEXT,
            head: DESC_HEADER,
        }))
    );
}

#[test]
fn flush_plans() {
    let flush = plan(BLK_OP_FLUSH, 0, 0, &disk(9, BLK_FLAG_VOLATILE_CACHE))
        .unwrap()
        .unwrap();
    assert_eq!(flush.request_type, VIRTIO_BLK_T_FLUSH);
    assert_eq!(flush.head, DESC_FLUSH_HEADER);
    assert_eq!(flush.data_len, 0);
    // Nothing to drain without a volatile cache.
    assert_eq!(plan(BLK_OP_FLUSH, 0, 0, &disk(9, 0)), Ok(None));
}

#[test]
fn refused_plans() {
    let d = disk(9, 0);
    assert_eq!(plan(BLK_OP_READ, 0, 0, &d), Err(-22));
    assert_eq!(plan(BLK_OP_READ, 0, 17, &d), Err(-22));
    assert_eq!(plan(BLK_OP_READ, 99, 2, &d), Err(-22));
    assert_eq!(plan(BLK_OP_READ, u64::MAX, 1, &d), Err(-22));
    assert_eq!(plan(7, 0, 1, &d), Err(-22));
    assert_eq!(
        plan(BLK_OP_WRITE, 0, 1, &disk(9, BLK_FLAG_READ_ONLY)),
        Err(-30)
    );
    // Reads of a read-only disk still work.
    assert!(plan(BLK_OP_READ, 0, 1, &disk(9, BLK_FLAG_READ_ONLY)).is_ok());
}

#[test]
fn status_bytes() {
    assert_eq!(status_errno(VIRTIO_BLK_S_OK), 0);
    assert_eq!(status_errno(VIRTIO_BLK_S_IOERR), -5);
    assert_eq!(status_errno(VIRTIO_BLK_S_UNSUPP), -95);
    assert_eq!(status_errno(codec::STATUS_PENDING), -5);
}

#[test]
fn disk_names() {
    assert_eq!(disk_name(0), Some(*b"vda"));
    assert_eq!(disk_name(25), Some(*b"vdz"));
    assert_eq!(disk_name(26), None);
    assert_eq!(disk_name(u8::MAX), None);
}
