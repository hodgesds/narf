// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! vhost host-backend ABI model (#4107 remainder).
//!
//! Only `virtio_blk.ko` exists on the module side and there is no
//! vhost backend at all (`/dev/vhost-net` and friends). Whether
//! vhost rides the KVM programme is Daniel's call; either way the
//! userspace ABI is fixed by Linux `drivers/vhost/vhost.c` and
//! `include/uapi/linux/vhost.h`. This module is that ABI's
//! validation core: ioctl numbers, the memory-table region rules
//! (alignment, overlap, wrapping), vring sizing, and the feature
//! acknowledgement subset rule. The chardev, the KVM wiring, and
//! the transport KABI conversion remain the #4107 remainder.

/// `VHOST_GET_FEATURES` (`_IOR(VHOST_VIRTIO, 0x00, __u64)`).
pub const VHOST_GET_FEATURES: u32 = 0x8008_af00;
/// `VHOST_SET_FEATURES` (`_IOW(VHOST_VIRTIO, 0x02, __u64)`).
pub const VHOST_SET_FEATURES: u32 = 0x4008_af02;
/// `VHOST_SET_OWNER` (`_IO(VHOST_VIRTIO, 0x01)`).
pub const VHOST_SET_OWNER: u32 = 0x0000_af01;
/// `VHOST_RESET_OWNER` (`_IO(VHOST_VIRTIO, 0x03)`).
pub const VHOST_RESET_OWNER: u32 = 0x0000_af03;
/// `VHOST_SET_MEM_TABLE` (`_IOW(VHOST_VIRTIO, 0x05, struct vhost_memory)`).
pub const VHOST_SET_MEM_TABLE: u32 = 0x4008_af05;
/// `VHOST_SET_VRING_NUM` (`_IOW(VHOST_VIRTIO, 0x10, struct vhost_vring_state)`).
pub const VHOST_SET_VRING_NUM: u32 = 0x4008_af10;
/// `VHOST_SET_VRING_ADDR` (`_IOW(VHOST_VIRTIO, 0x11, struct vhost_vring_addr)`).
pub const VHOST_SET_VRING_ADDR: u32 = 0x4028_af11;
/// `VHOST_SET_VRING_BASE` (`_IOW(VHOST_VIRTIO, 0x12, struct vhost_vring_state)`).
pub const VHOST_SET_VRING_BASE: u32 = 0x4008_af12;
/// `VHOST_GET_VRING_BASE` (`_IOR(VHOST_VIRTIO, 0x13, struct vhost_vring_state)`).
pub const VHOST_GET_VRING_BASE: u32 = 0x8008_af13;
/// `VHOST_SET_VRING_KICK` (`_IOW(VHOST_VIRTIO, 0x20, struct vhost_vring_file)`).
pub const VHOST_SET_VRING_KICK: u32 = 0x4008_af20;
/// `VHOST_SET_VRING_CALL` (`_IOW(VHOST_VIRTIO, 0x21, struct vhost_vring_file)`).
pub const VHOST_SET_VRING_CALL: u32 = 0x4008_af21;
/// `VHOST_SET_VRING_ERR` (`_IOW(VHOST_VIRTIO, 0x22, struct vhost_vring_file)`).
pub const VHOST_SET_VRING_ERR: u32 = 0x4008_af22;

/// Largest vring size Linux accepts (`VHOST_VRING_MAX` is the
/// virtqueue limit, 32768 entries).
pub const VRING_MAX_NUM: u32 = 32_768;
/// Most memory regions in one table (`VHOST_MEMORY_MAX_NREGIONS`).
pub const MEM_MAX_REGIONS: usize = 509;

/// One `struct vhost_memory_region`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemRegion {
    /// Guest physical address of the region.
    pub guest_phys_addr: u64,
    /// Region size in bytes.
    pub memory_size: u64,
    /// Host userspace address backing it.
    pub userspace_addr: u64,
}

/// Why a memory table was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemError {
    /// No regions, or more than [`MEM_MAX_REGIONS`].
    BadCount,
    /// A region has size 0.
    EmptyRegion,
    /// Guest or userspace range wraps the address space.
    Wraps,
    /// Guest ranges overlap each other.
    Overlap,
    /// Regions are not sorted by guest address (Linux requires
    /// the table sorted for its binary search).
    Unsorted,
}

/// Validate a `VHOST_SET_MEM_TABLE` region list the way
/// `vhost_set_memory` does before pinning anything.
pub fn validate_mem_table(regions: &[MemRegion]) -> Result<(), MemError> {
    if regions.is_empty() || regions.len() > MEM_MAX_REGIONS {
        return Err(MemError::BadCount);
    }
    let mut prev_end: Option<u64> = None;
    for r in regions {
        if r.memory_size == 0 {
            return Err(MemError::EmptyRegion);
        }
        let guest_end = r
            .guest_phys_addr
            .checked_add(r.memory_size)
            .ok_or(MemError::Wraps)?;
        r.userspace_addr
            .checked_add(r.memory_size)
            .ok_or(MemError::Wraps)?;
        if let Some(end) = prev_end {
            if r.guest_phys_addr < end {
                // Distinguish overlap from merely unsorted for the
                // caller's diagnostics; both refuse.
                return Err(if r.guest_phys_addr + r.memory_size <= end {
                    MemError::Unsorted
                } else {
                    MemError::Overlap
                });
            }
        }
        prev_end = Some(guest_end);
    }
    Ok(())
}

/// Translate a guest physical address through the table to the
/// host userspace address, or `None` if unmapped.
pub fn translate(regions: &[MemRegion], guest_phys: u64) -> Option<u64> {
    regions.iter().find_map(|r| {
        let offset = guest_phys.checked_sub(r.guest_phys_addr)?;
        if offset < r.memory_size {
            Some(r.userspace_addr + offset)
        } else {
            None
        }
    })
}

/// `VHOST_SET_VRING_NUM` validation: power of two, 1..=32768.
pub fn valid_vring_num(num: u32) -> bool {
    num > 0 && num <= VRING_MAX_NUM && num.is_power_of_two()
}

/// `VHOST_SET_FEATURES` may only acknowledge features the device
/// offered in `VHOST_GET_FEATURES`.
pub fn features_ack_ok(offered: u64, acked: u64) -> bool {
    acked & !offered == 0
}

/// Owner state machine: most ioctls refuse before `SET_OWNER`
/// and after `RESET_OWNER` (Linux `-EINVAL` / `-EBUSY` shape).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OwnerState {
    /// No owner yet.
    #[default]
    Unowned,
    /// `VHOST_SET_OWNER` done; device configurable.
    Owned,
}

impl OwnerState {
    /// Apply an ioctl to the owner state. Returns the new state,
    /// or `None` when the ioctl is refused in this state.
    pub fn apply(self, ioctl: u32) -> Option<OwnerState> {
        match (self, ioctl) {
            (OwnerState::Unowned, VHOST_SET_OWNER) => Some(OwnerState::Owned),
            (OwnerState::Unowned, VHOST_GET_FEATURES) => Some(OwnerState::Unowned),
            (OwnerState::Owned, VHOST_RESET_OWNER) => Some(OwnerState::Unowned),
            (OwnerState::Owned, VHOST_SET_OWNER) => None,
            (OwnerState::Owned, _) => Some(OwnerState::Owned),
            (OwnerState::Unowned, _) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(guest: u64, size: u64, user: u64) -> MemRegion {
        MemRegion {
            guest_phys_addr: guest,
            memory_size: size,
            userspace_addr: user,
        }
    }

    #[test]
    fn mem_table_rules() {
        let ok = [
            region(0, 0x10_0000, 0x7f00_0000),
            region(0x10_0000, 0x1000, 0x7f10_0000),
        ];
        assert_eq!(validate_mem_table(&ok), Ok(()));
        assert_eq!(validate_mem_table(&[]), Err(MemError::BadCount));
        assert_eq!(
            validate_mem_table(&[region(0, 0, 0x1000)]),
            Err(MemError::EmptyRegion)
        );
        assert_eq!(
            validate_mem_table(&[region(u64::MAX - 0xfff, 0x2000, 0x1000)]),
            Err(MemError::Wraps)
        );
        let overlap = [region(0, 0x2000, 0x1000), region(0x1000, 0x2000, 0x3000)];
        assert_eq!(validate_mem_table(&overlap), Err(MemError::Overlap));
    }

    #[test]
    fn translate_and_vring_and_features() {
        let table = [region(0x10_0000, 0x1_0000, 0x7f00_0000)];
        assert_eq!(translate(&table, 0x10_1234), Some(0x7f00_1234));
        assert_eq!(translate(&table, 0x20_0000), None);
        assert!(valid_vring_num(256));
        assert!(!valid_vring_num(100));
        assert!(!valid_vring_num(65_536));
        assert!(features_ack_ok(0b1011, 0b0011));
        assert!(!features_ack_ok(0b1011, 0b0100));
    }

    #[test]
    fn owner_state_machine() {
        let s = OwnerState::Unowned;
        assert_eq!(s.apply(VHOST_SET_MEM_TABLE), None);
        assert_eq!(s.apply(VHOST_GET_FEATURES), Some(OwnerState::Unowned));
        let s = s.apply(VHOST_SET_OWNER).expect("own");
        assert_eq!(s.apply(VHOST_SET_OWNER), None);
        assert_eq!(s.apply(VHOST_SET_MEM_TABLE), Some(OwnerState::Owned));
        assert_eq!(s.apply(VHOST_RESET_OWNER), Some(OwnerState::Unowned));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
pub mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_vhost_model() -> TestResult {
        let table = [MemRegion {
            guest_phys_addr: 0,
            memory_size: 0x10_0000,
            userspace_addr: 0x7f00_0000,
        }];
        if validate_mem_table(&table).is_err() || !valid_vring_num(128) {
            return TestResult::Fail("vhost model validation wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio", smoke_vhost_model);
}
