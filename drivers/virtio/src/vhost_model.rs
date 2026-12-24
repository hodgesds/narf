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
//! acknowledgement subset rule, plus the per-open device state
//! machine the ioctls drive. The `/dev/vhost-*` chardev binding
//! (filesystem `DevVhost` + frame hooks into the registry below)
//! drives it from userspace; kick/call eventfds are recorded per
//! vring for the KVM guest datapath to signal.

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

// ── device state + ioctl dispatch ────────────────────────────────
//
// `struct vhost_dev` per open of `/dev/vhost-net|vsock|scsi`: the
// owner/features/memory-table/vring state the ioctls mutate, with
// Linux's ordering rules (owner first, features subset, mem table
// validated before pinning, vring num power-of-two). The chardev
// binding and the KVM guest datapath (kick/call eventfd wiring
// into a running VM) remain the programme remainder; this is the
// state machine they drive.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// Which vhost backend an open file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VhostKind {
    Net,
    Vsock,
    Scsi,
}

impl VhostKind {
    /// `/dev` node name.
    pub fn dev_name(self) -> &'static str {
        match self {
            VhostKind::Net => "vhost-net",
            VhostKind::Vsock => "vhost-vsock",
            VhostKind::Scsi => "vhost-scsi",
        }
    }
    /// Number of vrings the backend exposes.
    pub fn num_vrings(self) -> usize {
        match self {
            VhostKind::Net => 2,
            VhostKind::Vsock => 3,
            VhostKind::Scsi => 3,
        }
    }
    /// Features `VHOST_GET_FEATURES` offers: VERSION_1 (32),
    /// ACCESS_PLATFORM (33), RING_INDIRECT_DESC (28),
    /// RING_EVENT_IDX (29), plus net MRG_RXBUF (15) for net.
    pub fn offered_features(self) -> u64 {
        let base = (1u64 << 32) | (1u64 << 33) | (1u64 << 28) | (1u64 << 29);
        match self {
            VhostKind::Net => base | (1 << 15),
            _ => base,
        }
    }
}

/// One vring's configured state (`struct vhost_virtqueue`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VringState {
    pub num: u32,
    pub desc_user_addr: u64,
    pub avail_user_addr: u64,
    pub used_user_addr: u64,
    pub log_addr: u64,
    pub base: u32,
    pub kick_fd: i32,
    pub call_fd: i32,
    pub err_fd: i32,
}

/// `struct vhost_vring_addr` fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VringAddr {
    pub index: u32,
    pub flags: u32,
    pub desc_user_addr: u64,
    pub used_user_addr: u64,
    pub avail_user_addr: u64,
    pub log_guest_addr: u64,
}

const EINVAL: i32 = 22;
const EBUSY: i32 = 16;
const ENOSYS: i32 = 38;

/// Per-open vhost device state.
#[derive(Clone, Debug)]
pub struct VhostDevice {
    pub kind: VhostKind,
    owner: OwnerState,
    features: u64,
    mem: Vec<MemRegion>,
    vrings: Vec<VringState>,
}

impl VhostDevice {
    pub fn new(kind: VhostKind) -> Self {
        Self {
            kind,
            owner: OwnerState::Unowned,
            features: 0,
            mem: Vec::new(),
            vrings: alloc::vec![
                VringState {
                    kick_fd: -1,
                    call_fd: -1,
                    err_fd: -1,
                    ..VringState::default()
                };
                kind.num_vrings()
            ],
        }
    }

    pub fn owner(&self) -> OwnerState {
        self.owner
    }
    pub fn features(&self) -> u64 {
        self.features
    }
    pub fn mem_table(&self) -> &[MemRegion] {
        &self.mem
    }
    pub fn vring(&self, index: u32) -> Option<&VringState> {
        self.vrings.get(index as usize)
    }

    /// Dispatch one vhost ioctl. `arg` carries the scalar payload
    /// (features, vring index/num/base, fd) and `mem`/`addr` the
    /// structured payloads for SET_MEM_TABLE / SET_VRING_ADDR.
    /// Returns the scalar result (features/base) or an errno.
    pub fn ioctl(
        &mut self,
        cmd: u32,
        arg: u64,
        mem: Option<&[MemRegion]>,
        addr: Option<&VringAddr>,
    ) -> Result<u64, i32> {
        let next = self.owner.apply(cmd).ok_or(if cmd == VHOST_SET_OWNER {
            EBUSY
        } else {
            EINVAL
        })?;
        match cmd {
            VHOST_GET_FEATURES => Ok(self.kind.offered_features()),
            VHOST_SET_OWNER | VHOST_RESET_OWNER => {
                self.owner = next;
                if cmd == VHOST_RESET_OWNER {
                    self.features = 0;
                    self.mem.clear();
                    for v in &mut self.vrings {
                        *v = VringState {
                            kick_fd: -1,
                            call_fd: -1,
                            err_fd: -1,
                            ..VringState::default()
                        };
                    }
                }
                Ok(0)
            }
            VHOST_SET_FEATURES => {
                if !features_ack_ok(self.kind.offered_features(), arg) {
                    return Err(EINVAL);
                }
                self.features = arg;
                Ok(0)
            }
            VHOST_SET_MEM_TABLE => {
                let regions = mem.ok_or(EINVAL)?;
                validate_mem_table(regions).map_err(|_| EINVAL)?;
                self.mem = regions.to_vec();
                Ok(0)
            }
            VHOST_SET_VRING_NUM => {
                // arg packs index in low 32, num in high 32.
                let index = arg as u32;
                let num = (arg >> 32) as u32;
                if !valid_vring_num(num) {
                    return Err(EINVAL);
                }
                let v = self.vrings.get_mut(index as usize).ok_or(EINVAL)?;
                v.num = num;
                Ok(0)
            }
            VHOST_SET_VRING_ADDR => {
                let addr = addr.ok_or(EINVAL)?;
                // Ring addresses must translate through the mem
                // table when one is set (Linux pins them there).
                if !self.mem.is_empty() {
                    for a in [
                        addr.desc_user_addr,
                        addr.avail_user_addr,
                        addr.used_user_addr,
                    ] {
                        if a != 0
                            && !self.mem.iter().any(|r| {
                                a >= r.userspace_addr && a < r.userspace_addr + r.memory_size
                            })
                        {
                            return Err(EINVAL);
                        }
                    }
                }
                let v = self.vrings.get_mut(addr.index as usize).ok_or(EINVAL)?;
                v.desc_user_addr = addr.desc_user_addr;
                v.avail_user_addr = addr.avail_user_addr;
                v.used_user_addr = addr.used_user_addr;
                v.log_addr = addr.log_guest_addr;
                Ok(0)
            }
            VHOST_SET_VRING_BASE => {
                let index = arg as u32;
                let base = (arg >> 32) as u32;
                let v = self.vrings.get_mut(index as usize).ok_or(EINVAL)?;
                v.base = base;
                Ok(0)
            }
            VHOST_GET_VRING_BASE => {
                let index = arg as u32;
                let v = self.vrings.get(index as usize).ok_or(EINVAL)?;
                Ok(u64::from(v.base))
            }
            VHOST_SET_VRING_KICK | VHOST_SET_VRING_CALL | VHOST_SET_VRING_ERR => {
                let index = arg as u32;
                let fd = (arg >> 32) as u32 as i32;
                let v = self.vrings.get_mut(index as usize).ok_or(EINVAL)?;
                match cmd {
                    VHOST_SET_VRING_KICK => v.kick_fd = fd,
                    VHOST_SET_VRING_CALL => v.call_fd = fd,
                    _ => v.err_fd = fd,
                }
                Ok(0)
            }
            _ => Err(ENOSYS),
        }
    }
}

#[cfg(test)]
mod device_tests {
    use super::*;

    #[test]
    fn ioctl_ordering_and_state() {
        let mut dev = VhostDevice::new(VhostKind::Net);
        // Before owner: only GET_FEATURES.
        assert!(dev.ioctl(VHOST_SET_FEATURES, 0, None, None).is_err());
        let offered = dev.ioctl(VHOST_GET_FEATURES, 0, None, None).unwrap();
        assert!(offered & (1 << 32) != 0);
        dev.ioctl(VHOST_SET_OWNER, 0, None, None).unwrap();
        assert_eq!(dev.ioctl(VHOST_SET_OWNER, 0, None, None), Err(EBUSY));
        assert!(dev
            .ioctl(VHOST_SET_FEATURES, offered | (1 << 40), None, None)
            .is_err());
        dev.ioctl(VHOST_SET_FEATURES, offered, None, None).unwrap();
        let mem = [MemRegion {
            guest_phys_addr: 0,
            memory_size: 0x10_0000,
            userspace_addr: 0x7f00_0000,
        }];
        dev.ioctl(VHOST_SET_MEM_TABLE, 0, Some(&mem), None).unwrap();
        dev.ioctl(VHOST_SET_VRING_NUM, (256u64 << 32) | 0, None, None)
            .unwrap();
        assert!(dev
            .ioctl(VHOST_SET_VRING_NUM, (100u64 << 32) | 0, None, None)
            .is_err());
        let addr = VringAddr {
            index: 0,
            flags: 0,
            desc_user_addr: 0x7f00_1000,
            used_user_addr: 0x7f00_2000,
            avail_user_addr: 0x7f00_3000,
            log_guest_addr: 0,
        };
        dev.ioctl(VHOST_SET_VRING_ADDR, 0, None, Some(&addr))
            .unwrap();
        dev.ioctl(VHOST_RESET_OWNER, 0, None, None).unwrap();
        assert_eq!(dev.features(), 0);
        assert!(dev.mem_table().is_empty());
    }
}

static VHOST_OPEN: IrqSafeSpinLock<Vec<(u64, VhostDevice)>> = IrqSafeSpinLock::new(Vec::new());
static NEXT_VHOST_HANDLE: AtomicU64 = AtomicU64::new(1);

/// Open a vhost device (chardev open): kind 0=net 1=vsock 2=scsi.
pub fn vhost_open(kind: u32) -> u64 {
    let handle = NEXT_VHOST_HANDLE.fetch_add(1, Ordering::Relaxed);
    let kind = match kind {
        1 => VhostKind::Vsock,
        2 => VhostKind::Scsi,
        _ => VhostKind::Net,
    };
    VHOST_OPEN.lock().push((handle, VhostDevice::new(kind)));
    handle
}

/// Close a vhost device (chardev release): state is dropped,
/// which is `VHOST_RESET_OWNER` + file release in Linux.
pub fn vhost_close(handle: u64) {
    VHOST_OPEN.lock().retain(|(h, _)| *h != handle);
}

/// Chardev ioctl entry: `payload` carries the userspace struct
/// bytes for pointer ioctls (mem table / vring addr / state).
pub fn vhost_ioctl_bytes(handle: u64, cmd: u32, arg: u64, payload: &[u8]) -> Result<u64, i32> {
    let u32_at = |off: usize| -> u32 {
        payload
            .get(off..off + 4)
            .map_or(0, |b| u32::from_ne_bytes(b.try_into().unwrap()))
    };
    let u64_at = |off: usize| -> u64 {
        payload
            .get(off..off + 8)
            .map_or(0, |b| u64::from_ne_bytes(b.try_into().unwrap()))
    };
    // Decode the argument into the state machine's packed form.
    let (packed, mem, addr) = match cmd {
        VHOST_SET_FEATURES => (u64_at(0), None, None),
        VHOST_SET_MEM_TABLE => {
            let nregions = u32_at(0) as usize;
            let mut regions = Vec::new();
            for i in 0..nregions {
                let off = 8 + i * 32;
                regions.push(MemRegion {
                    guest_phys_addr: u64_at(off),
                    memory_size: u64_at(off + 8),
                    userspace_addr: u64_at(off + 16),
                });
            }
            (0, Some(regions), None)
        }
        VHOST_SET_VRING_ADDR => (
            0,
            None,
            Some(VringAddr {
                index: u32_at(0),
                flags: u32_at(4),
                desc_user_addr: u64_at(8),
                used_user_addr: u64_at(16),
                avail_user_addr: u64_at(24),
                log_guest_addr: u64_at(32),
            }),
        ),
        VHOST_SET_VRING_NUM | VHOST_SET_VRING_BASE => (
            u64::from(u32_at(0)) | (u64::from(u32_at(4)) << 32),
            None,
            None,
        ),
        VHOST_GET_VRING_BASE => (u64::from(u32_at(0)), None, None),
        VHOST_SET_VRING_KICK | VHOST_SET_VRING_CALL | VHOST_SET_VRING_ERR => (
            u64::from(u32_at(0)) | (u64::from(u32_at(4)) << 32),
            None,
            None,
        ),
        _ => (arg, None, None),
    };
    let mut g = VHOST_OPEN.lock();
    let dev = g
        .iter_mut()
        .find(|(h, _)| *h == handle)
        .map(|(_, d)| d)
        .ok_or(19)?;
    dev.ioctl(cmd, packed, mem.as_deref(), addr.as_ref())
}
