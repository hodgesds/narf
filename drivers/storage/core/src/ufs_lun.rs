// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UFS LUN enumeration (issue #938).
//!
//! After link startup the host enumerates LUNs from the
//! device descriptor. Not every LUN is a block device: RPMB
//! and boot LUNs are well-known and must not be published for
//! partition scan. This is that publication decision.

/// Well-known LUNs (UFS spec): not general block devices.
pub const LUN_BOOT_A: u8 = 0xB0;
pub const LUN_BOOT_B: u8 = 0xB1;
pub const LUN_RPMB: u8 = 0xC4;
pub const LUN_UFS_DEVICE: u8 = 0xD2;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LunClass {
    /// Ordinary storage LUN: publish as a block device.
    Storage,
    Boot,
    Rpmb,
    Device,
}

pub fn classify_lun(lun: u8) -> LunClass {
    match lun {
        LUN_BOOT_A | LUN_BOOT_B => LunClass::Boot,
        LUN_RPMB => LunClass::Rpmb,
        LUN_UFS_DEVICE => LunClass::Device,
        _ => LunClass::Storage,
    }
}

/// One enumerated LUN as the descriptor reports it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LunInfo {
    pub lun: u8,
    /// Capacity in logical blocks.
    pub blocks: u64,
    /// Logical block size in bytes.
    pub block_size: u32,
    /// Write-protect state from the descriptor.
    pub write_protected: bool,
}

/// Publication decision for one LUN.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PublishDecision {
    Publish {
        read_only: bool,
    },
    /// Well-known LUN: handled by its own path, never scanned.
    WellKnown(LunClass),
    /// Descriptor values are not sane; do not publish.
    InsaneDescriptor,
}

pub fn publish_decision(info: LunInfo) -> PublishDecision {
    let class = classify_lun(info.lun);
    if class != LunClass::Storage {
        return PublishDecision::WellKnown(class);
    }
    // Block size must be a power of two in the UFS range and
    // capacity non-zero; anything else is a descriptor we do
    // not trust with a partition scan.
    if info.blocks == 0
        || !info.block_size.is_power_of_two()
        || !(512..=65536).contains(&info.block_size)
    {
        return PublishDecision::InsaneDescriptor;
    }
    PublishDecision::Publish {
        read_only: info.write_protected,
    }
}

/// Count publishable LUNs in an enumeration.
pub fn publishable_count(luns: &[LunInfo]) -> usize {
    luns.iter()
        .filter(|l| matches!(publish_decision(**l), PublishDecision::Publish { .. }))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lun(id: u8) -> LunInfo {
        LunInfo {
            lun: id,
            blocks: 1_000_000,
            block_size: 4096,
            write_protected: false,
        }
    }

    #[test]
    fn well_known_luns_never_publish() {
        assert_eq!(
            publish_decision(lun(LUN_RPMB)),
            PublishDecision::WellKnown(LunClass::Rpmb)
        );
        assert_eq!(
            publish_decision(lun(LUN_BOOT_A)),
            PublishDecision::WellKnown(LunClass::Boot)
        );
        assert_eq!(
            publish_decision(lun(0)),
            PublishDecision::Publish { read_only: false }
        );
    }

    #[test]
    fn insane_descriptors_refused() {
        let mut bad = lun(1);
        bad.blocks = 0;
        assert_eq!(publish_decision(bad), PublishDecision::InsaneDescriptor);
        bad = lun(1);
        bad.block_size = 1000;
        assert_eq!(publish_decision(bad), PublishDecision::InsaneDescriptor);
        let mut ro = lun(2);
        ro.write_protected = true;
        assert_eq!(
            publish_decision(ro),
            PublishDecision::Publish { read_only: true }
        );
        assert_eq!(publishable_count(&[lun(0), lun(LUN_RPMB), lun(1)]), 2);
    }
}
