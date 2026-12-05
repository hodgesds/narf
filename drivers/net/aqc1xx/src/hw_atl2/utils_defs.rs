// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2020 Marvell International Ltd.
// Linux sources for portions of this file:
// - drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_utils.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_utils.h
//   Original authors: Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_utils.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_utils.c
//   Original authors: Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_utils_fw.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_utils_fw.c
//   Original authors: Marvell International Ltd
// Modified for NARF. Attribution updated 2026-12-04.

//! Atlantic 2 (`hw_atl2`) firmware shared-buffer interface: a complete,
//! mechanical port of Linux 7.4-rc5 `atlantic/hw_atl2/hw_atl2_utils.h`
//! (`fw_interface_in` / `fw_interface_out` and every sub-structure, the
//! `AQ_A2_FW_*` / `AQ_HOST_MODE_*` / `HW_ATL2_*` constants), plus the
//! file-scope constants and register table of `hw_atl2_utils.c` and
//! `hw_atl2_utils_fw.c`.
//!
//! Linux never instantiates `fw_interface_in` / `fw_interface_out`: it
//! moves members through `hw_atl2_shared_buffer_{get,write,read}` by
//! `offsetof(struct fw_interface_*, member) / sizeof(u32)`. Those two are
//! therefore unit structs whose consts are each member's dword offset.
//! The member structures with bitfields or unions are kept as their
//! dwords with one [`Field`] (dword, shift, width) per member; the rest
//! are `#[repr(C)]` with typed fields. Every layout was generated from,
//! and is checked against, the gcc layout of the Linux definition, and
//! every size is asserted at compile time.

// Intentionally complete table (every Linux definition is kept); most
// entries have no caller yet and must not be trimmed.
#![allow(
    dead_code,
    non_snake_case,
    non_upper_case_globals,
    non_camel_case_types
)]

use crate::defs::{le_get, le_put, Field};

// ---- atlantic/hw_atl2/hw_atl2_utils.h: constants ---------------------------

pub(crate) const HW_ATL2_TXTS_DD: u32 = 1 << 3;
pub(crate) const HW_ATL2_TXTS_TS_VALID: u32 = 1 << 20;

// F W    A P I

pub(crate) const AQ_A2_FW_LINK_RATE_INVALID: u32 = 0;
pub(crate) const AQ_A2_FW_LINK_RATE_10M: u32 = 1;
pub(crate) const AQ_A2_FW_LINK_RATE_100M: u32 = 2;
pub(crate) const AQ_A2_FW_LINK_RATE_1G: u32 = 3;
pub(crate) const AQ_A2_FW_LINK_RATE_2G5: u32 = 4;
pub(crate) const AQ_A2_FW_LINK_RATE_5G: u32 = 5;
pub(crate) const AQ_A2_FW_LINK_RATE_10G: u32 = 6;

pub(crate) const AQ_HOST_MODE_INVALID: u32 = 0;
pub(crate) const AQ_HOST_MODE_ACTIVE: u32 = 1;
pub(crate) const AQ_HOST_MODE_SLEEP_PROXY: u32 = 2;
pub(crate) const AQ_HOST_MODE_LOW_POWER: u32 = 3;
pub(crate) const AQ_HOST_MODE_SHUTDOWN: u32 = 4;

pub(crate) const AQ_A2_FW_INTERFACE_A0: u32 = 0;
pub(crate) const AQ_A2_FW_INTERFACE_B0: u32 = 1;

// ---- atlantic/hw_atl2/hw_atl2_utils.c: file-scope definitions --------------

pub(crate) const HW_ATL2_FW_VER_1X: u32 = 0x01000000;
pub(crate) const AQ_A2_BOOT_STARTED: u32 = 1 << 0x18;
pub(crate) const AQ_A2_CRASH_INIT: u32 = 1 << 0x1B;
pub(crate) const AQ_A2_BOOT_CODE_FAILED: u32 = 1 << 0x1C;
pub(crate) const AQ_A2_FW_INIT_FAILED: u32 = 1 << 0x1D;
pub(crate) const AQ_A2_FW_INIT_COMP_SUCCESS: u32 = 1 << 0x1F;
pub(crate) const AQ_A2_FW_BOOT_FAILED_MASK: u32 =
    AQ_A2_CRASH_INIT | AQ_A2_BOOT_CODE_FAILED | AQ_A2_FW_INIT_FAILED;
pub(crate) const AQ_A2_FW_BOOT_COMPLETE_MASK: u32 =
    AQ_A2_FW_BOOT_FAILED_MASK | AQ_A2_FW_INIT_COMP_SUCCESS;
pub(crate) const AQ_A2_FW_BOOT_REQ_REBOOT: u32 = 1;
pub(crate) const AQ_A2_FW_BOOT_REQ_HOST_BOOT: u32 = 1 << 0x8;
pub(crate) const AQ_A2_FW_BOOT_REQ_MAC_FAST_BOOT: u32 = 1 << 0xA;
pub(crate) const AQ_A2_FW_BOOT_REQ_PHY_FAST_BOOT: u32 = 1 << 0xB;

// `hw_atl2_utils.c` `static const u32 hw_atl2_utils_hw_mac_regs[]`.
pub(crate) const hw_atl2_utils_hw_mac_regs: [u32; 72] = [
    0x00005580, 0x00005590, 0x000055B0, 0x000055B4, 0x000055C0, 0x00005B00, 0x00005B04, 0x00005B08,
    0x00005B0C, 0x00005B10, 0x00005B14, 0x00005B18, 0x00005B1C, 0x00005B20, 0x00005B24, 0x00005B28,
    0x00005B2C, 0x00005B30, 0x00005B34, 0x00005B38, 0x00005B3C, 0x00005B40, 0x00005B44, 0x00005B48,
    0x00005B4C, 0x00005B50, 0x00005B54, 0x00005B58, 0x00005B5C, 0x00005B60, 0x00005B64, 0x00005B68,
    0x00005B6C, 0x00005B70, 0x00005B74, 0x00005B78, 0x00005B7C, 0x00007C00, 0x00007C04, 0x00007C08,
    0x00007C0C, 0x00007C10, 0x00007C14, 0x00007C18, 0x00007C1C, 0x00007C20, 0x00007C40, 0x00007C44,
    0x00007C48, 0x00007C4C, 0x00007C50, 0x00007C54, 0x00007C58, 0x00007C5C, 0x00007C60, 0x00007C80,
    0x00007C84, 0x00007C88, 0x00007C8C, 0x00007C90, 0x00007C94, 0x00007C98, 0x00007C9C, 0x00007CA0,
    0x00007CC0, 0x00007CC4, 0x00007CC8, 0x00007CCC, 0x00007CD0, 0x00007CD4, 0x00007CD8, 0x00007CDC,
];

// ---- atlantic/hw_atl2/hw_atl2_utils_fw.c: file-scope definitions -----------

// The `hw_atl2_shared_buffer_{write,get,read,read_safe}` macros there are
// code (they expand to `hw_atl2_mif_shared_buf_*` calls at
// `offsetof(fw_interface_*, ITEM) / 4`); their offsets are the
// `fw_interface_in` / `fw_interface_out` consts below.
pub(crate) const AQ_A2_FW_READ_TRY_MAX: u32 = 1000;

// ---- structures ------------------------------------------------------------

/// `struct hw_atl2_txts_s` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct hw_atl2_txts_s {
    /// `__le64 ts`
    pub(crate) ts: u64,
    /// `__le32 ctrl`
    pub(crate) ctrl: u32,
    /// `u32 reserved`
    pub(crate) reserved: u32,
}

const _: () = assert!(core::mem::size_of::<hw_atl2_txts_s>() == 16);

impl Default for hw_atl2_txts_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl hw_atl2_txts_s {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self {
        ts: 0,
        ctrl: 0,
        reserved: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            ts: le_get(w, at, 8),
            ctrl: le_get(w, at + 8, 4) as u32,
            reserved: le_get(w, at + 12, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 8, self.ts);
        le_put(w, at + 8, 4, u64::from(self.ctrl));
        le_put(w, at + 12, 4, u64::from(self.reserved));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 4] {
        let mut w = [0u32; 4];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct link_options_s` (4 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct link_options_s(pub(crate) [u32; 1]);

const _: () = assert!(core::mem::size_of::<link_options_s>() == 4);

impl Default for link_options_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl link_options_s {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self([0; 1]);
    /// `link_up:1` (`u8`)
    pub(crate) const LINK_UP: Field = Field::new(0, 0, 1);
    /// `link_renegotiate:1` (`u8`)
    pub(crate) const LINK_RENEGOTIATE: Field = Field::new(0, 1, 1);
    /// `minimal_link_speed:1` (`u8`)
    pub(crate) const MINIMAL_LINK_SPEED: Field = Field::new(0, 2, 1);
    /// `internal_loopback:1` (`u8`)
    pub(crate) const INTERNAL_LOOPBACK: Field = Field::new(0, 3, 1);
    /// `external_loopback:1` (`u8`)
    pub(crate) const EXTERNAL_LOOPBACK: Field = Field::new(0, 4, 1);
    /// `rate_10M_hd:1` (`u8`)
    pub(crate) const RATE_10M_HD: Field = Field::new(0, 5, 1);
    /// `rate_100M_hd:1` (`u8`)
    pub(crate) const RATE_100M_HD: Field = Field::new(0, 6, 1);
    /// `rate_1G_hd:1` (`u8`)
    pub(crate) const RATE_1G_HD: Field = Field::new(0, 7, 1);
    /// `rate_10M:1` (`u8`)
    pub(crate) const RATE_10M: Field = Field::new(0, 8, 1);
    /// `rate_100M:1` (`u8`)
    pub(crate) const RATE_100M: Field = Field::new(0, 9, 1);
    /// `rate_1G:1` (`u8`)
    pub(crate) const RATE_1G: Field = Field::new(0, 10, 1);
    /// `rate_2P5G:1` (`u8`)
    pub(crate) const RATE_2P5G: Field = Field::new(0, 11, 1);
    /// `rate_N2P5G:1` (`u8`)
    pub(crate) const RATE_N2P5G: Field = Field::new(0, 12, 1);
    /// `rate_5G:1` (`u8`)
    pub(crate) const RATE_5G: Field = Field::new(0, 13, 1);
    /// `rate_N5G:1` (`u8`)
    pub(crate) const RATE_N5G: Field = Field::new(0, 14, 1);
    /// `rate_10G:1` (`u8`)
    pub(crate) const RATE_10G: Field = Field::new(0, 15, 1);
    /// `eee_100M:1` (`u8`)
    pub(crate) const EEE_100M: Field = Field::new(0, 16, 1);
    /// `eee_1G:1` (`u8`)
    pub(crate) const EEE_1G: Field = Field::new(0, 17, 1);
    /// `eee_2P5G:1` (`u8`)
    pub(crate) const EEE_2P5G: Field = Field::new(0, 18, 1);
    /// `eee_5G:1` (`u8`)
    pub(crate) const EEE_5G: Field = Field::new(0, 19, 1);
    /// `eee_10G:1` (`u8`)
    pub(crate) const EEE_10G: Field = Field::new(0, 20, 1);
    /// `rsvd3:3` (`u8`)
    pub(crate) const RSVD3: Field = Field::new(0, 21, 3);
    /// `pause_rx:1` (`u8`)
    pub(crate) const PAUSE_RX: Field = Field::new(0, 24, 1);
    /// `pause_tx:1` (`u8`)
    pub(crate) const PAUSE_TX: Field = Field::new(0, 25, 1);
    /// `rsvd4:1` (`u8`)
    pub(crate) const RSVD4: Field = Field::new(0, 26, 1);
    /// `downshift:1` (`u8`)
    pub(crate) const DOWNSHIFT: Field = Field::new(0, 27, 1);
    /// `downshift_retry:4` (`u8`)
    pub(crate) const DOWNSHIFT_RETRY: Field = Field::new(0, 28, 4);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct link_control_s` (4 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct link_control_s(pub(crate) [u32; 1]);

const _: () = assert!(core::mem::size_of::<link_control_s>() == 4);

impl Default for link_control_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl link_control_s {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self([0; 1]);
    /// `mode:4` (`u8`)
    pub(crate) const MODE: Field = Field::new(0, 0, 4);
    /// `disable_crc_corruption:1` (`u8`)
    pub(crate) const DISABLE_CRC_CORRUPTION: Field = Field::new(0, 4, 1);
    /// `discard_short_frames:1` (`u8`)
    pub(crate) const DISCARD_SHORT_FRAMES: Field = Field::new(0, 5, 1);
    /// `flow_control_mode:1` (`u8`)
    pub(crate) const FLOW_CONTROL_MODE: Field = Field::new(0, 6, 1);
    /// `disable_length_check:1` (`u8`)
    pub(crate) const DISABLE_LENGTH_CHECK: Field = Field::new(0, 7, 1);
    /// `discard_errored_frames:1` (`u8`)
    pub(crate) const DISCARD_ERRORED_FRAMES: Field = Field::new(0, 8, 1);
    /// `control_frame_enable:1` (`u8`)
    pub(crate) const CONTROL_FRAME_ENABLE: Field = Field::new(0, 9, 1);
    /// `enable_tx_padding:1` (`u8`)
    pub(crate) const ENABLE_TX_PADDING: Field = Field::new(0, 10, 1);
    /// `enable_crc_forwarding:1` (`u8`)
    pub(crate) const ENABLE_CRC_FORWARDING: Field = Field::new(0, 11, 1);
    /// `enable_frame_padding_removal_rx:1` (`u8`)
    pub(crate) const ENABLE_FRAME_PADDING_REMOVAL_RX: Field = Field::new(0, 12, 1);
    /// `promiscuous_mode:1` (`u8`)
    pub(crate) const PROMISCUOUS_MODE: Field = Field::new(0, 13, 1);
    /// `rsvd:2` (`u8`)
    pub(crate) const RSVD: Field = Field::new(0, 14, 2);
    /// `rsvd2` (`u16`)
    pub(crate) const RSVD2: Field = Field::new(0, 16, 16);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct thermal_shutdown_s` (4 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct thermal_shutdown_s(pub(crate) [u32; 1]);

const _: () = assert!(core::mem::size_of::<thermal_shutdown_s>() == 4);

impl Default for thermal_shutdown_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl thermal_shutdown_s {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self([0; 1]);
    /// `enable:1` (`u8`)
    pub(crate) const ENABLE: Field = Field::new(0, 0, 1);
    /// `warning_enable:1` (`u8`)
    pub(crate) const WARNING_ENABLE: Field = Field::new(0, 1, 1);
    /// `rsvd:6` (`u8`)
    pub(crate) const RSVD: Field = Field::new(0, 2, 6);
    /// `shutdown_temperature` (`u8`)
    pub(crate) const SHUTDOWN_TEMPERATURE: Field = Field::new(0, 8, 8);
    /// `cold_temperature` (`u8`)
    pub(crate) const COLD_TEMPERATURE: Field = Field::new(0, 16, 8);
    /// `warning_temperature` (`u8`)
    pub(crate) const WARNING_TEMPERATURE: Field = Field::new(0, 24, 8);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct mac_address_s` (6 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct mac_address_s {
    /// `u8 mac_address[6]`
    pub(crate) mac_address: [u8; 6],
}

const _: () = assert!(core::mem::size_of::<mac_address_s>() == 6);

impl Default for mac_address_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl mac_address_s {
    pub(crate) const SIZE: usize = 6;
    pub(crate) const ZERO: Self = Self {
        mac_address: [0; 6],
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            mac_address: core::array::from_fn(|i0| le_get(w, at + i0, 1) as u8),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        {
            let a = self.mac_address;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + i0, 1, u64::from(*v0));
            }
        }
    }
}

/// `struct mac_address_aligned_s` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct mac_address_aligned_s {
    /// `struct mac_address_s aligned`
    pub(crate) aligned: mac_address_s,
    /// `u16 rsvd`
    pub(crate) rsvd: u16,
}

const _: () = assert!(core::mem::size_of::<mac_address_aligned_s>() == 8);

impl Default for mac_address_aligned_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl mac_address_aligned_s {
    pub(crate) const SIZE: usize = 8;
    pub(crate) const DWORDS: usize = 2;
    pub(crate) const ZERO: Self = Self {
        aligned: mac_address_s::ZERO,
        rsvd: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            aligned: mac_address_s::from_le(w, at),
            rsvd: le_get(w, at + 6, 2) as u16,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        {
            let v = self.aligned;
            v.put_le(w, at);
        }
        le_put(w, at + 6, 2, u64::from(self.rsvd));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 2] {
        let mut w = [0u32; 2];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct wake_on_lan_s` (16 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct wake_on_lan_s(pub(crate) [u32; 4]);

const _: () = assert!(core::mem::size_of::<wake_on_lan_s>() == 16);

impl Default for wake_on_lan_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl wake_on_lan_s {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self([0; 4]);
    /// `wake_on_magic_packet:1` (`u8`)
    pub(crate) const WAKE_ON_MAGIC_PACKET: Field = Field::new(0, 0, 1);
    /// `wake_on_pattern:1` (`u8`)
    pub(crate) const WAKE_ON_PATTERN: Field = Field::new(0, 1, 1);
    /// `wake_on_link_up:1` (`u8`)
    pub(crate) const WAKE_ON_LINK_UP: Field = Field::new(0, 2, 1);
    /// `wake_on_link_down:1` (`u8`)
    pub(crate) const WAKE_ON_LINK_DOWN: Field = Field::new(0, 3, 1);
    /// `wake_on_ping:1` (`u8`)
    pub(crate) const WAKE_ON_PING: Field = Field::new(0, 4, 1);
    /// `wake_on_timer:1` (`u8`)
    pub(crate) const WAKE_ON_TIMER: Field = Field::new(0, 5, 1);
    /// `rsvd:2` (`u8`)
    pub(crate) const RSVD: Field = Field::new(0, 6, 2);
    /// `rsvd2` (`u8`)
    pub(crate) const RSVD2: Field = Field::new(0, 8, 8);
    /// `rsvd3` (`u16`)
    pub(crate) const RSVD3: Field = Field::new(0, 16, 16);
    /// `link_up_timeout` (`u32`)
    pub(crate) const LINK_UP_TIMEOUT: Field = Field::new(1, 0, 32);
    /// `link_down_timeout` (`u32`)
    pub(crate) const LINK_DOWN_TIMEOUT: Field = Field::new(2, 0, 32);
    /// `timer` (`u32`)
    pub(crate) const TIMER: Field = Field::new(3, 0, 32);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct sleep_proxy_s` (2392 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct sleep_proxy_s(pub(crate) [u32; 598]);

const _: () = assert!(core::mem::size_of::<sleep_proxy_s>() == 2392);

impl Default for sleep_proxy_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl sleep_proxy_s {
    pub(crate) const SIZE: usize = 2392;
    pub(crate) const DWORDS: usize = 598;
    pub(crate) const ZERO: Self = Self([0; 598]);
    /// `wake_on_lan.wake_on_magic_packet:1` (`u8`)
    pub(crate) const WAKE_ON_LAN_WAKE_ON_MAGIC_PACKET: Field = Field::new(0, 0, 1);
    /// `wake_on_lan.wake_on_pattern:1` (`u8`)
    pub(crate) const WAKE_ON_LAN_WAKE_ON_PATTERN: Field = Field::new(0, 1, 1);
    /// `wake_on_lan.wake_on_link_up:1` (`u8`)
    pub(crate) const WAKE_ON_LAN_WAKE_ON_LINK_UP: Field = Field::new(0, 2, 1);
    /// `wake_on_lan.wake_on_link_down:1` (`u8`)
    pub(crate) const WAKE_ON_LAN_WAKE_ON_LINK_DOWN: Field = Field::new(0, 3, 1);
    /// `wake_on_lan.wake_on_ping:1` (`u8`)
    pub(crate) const WAKE_ON_LAN_WAKE_ON_PING: Field = Field::new(0, 4, 1);
    /// `wake_on_lan.wake_on_timer:1` (`u8`)
    pub(crate) const WAKE_ON_LAN_WAKE_ON_TIMER: Field = Field::new(0, 5, 1);
    /// `wake_on_lan.rsvd:2` (`u8`)
    pub(crate) const WAKE_ON_LAN_RSVD: Field = Field::new(0, 6, 2);
    /// `wake_on_lan.rsvd2` (`u8`)
    pub(crate) const WAKE_ON_LAN_RSVD2: Field = Field::new(0, 8, 8);
    /// `wake_on_lan.rsvd3` (`u16`)
    pub(crate) const WAKE_ON_LAN_RSVD3: Field = Field::new(0, 16, 16);
    /// `wake_on_lan.link_up_timeout` (`u32`)
    pub(crate) const WAKE_ON_LAN_LINK_UP_TIMEOUT: Field = Field::new(1, 0, 32);
    /// `wake_on_lan.link_down_timeout` (`u32`)
    pub(crate) const WAKE_ON_LAN_LINK_DOWN_TIMEOUT: Field = Field::new(2, 0, 32);
    /// `wake_on_lan.timer` (`u32`)
    pub(crate) const WAKE_ON_LAN_TIMER: Field = Field::new(3, 0, 32);
    pub(crate) const WAKE_UP_PATTERN_LEN: u32 = 8;
    pub(crate) const WAKE_UP_PATTERN_STRIDE: u32 = 160; // bits
    pub(crate) const WAKE_UP_PATTERN_MASK_LEN: u32 = 4;
    pub(crate) const WAKE_UP_PATTERN_MASK_STRIDE: u32 = 32; // bits
    /// `wake_up_pattern[i].mask[i]` (`u32`)
    pub(crate) const WAKE_UP_PATTERN_MASK: Field = Field::new(4, 0, 32);
    /// `wake_up_pattern[i].crc32` (`u32`)
    pub(crate) const WAKE_UP_PATTERN_CRC32: Field = Field::new(8, 0, 32);
    /// `ipv4_offload.arp_responder:1` (`u8`)
    pub(crate) const IPV4_OFFLOAD_ARP_RESPONDER: Field = Field::new(44, 0, 1);
    /// `ipv4_offload.echo_responder:1` (`u8`)
    pub(crate) const IPV4_OFFLOAD_ECHO_RESPONDER: Field = Field::new(44, 1, 1);
    /// `ipv4_offload.igmp_client:1` (`u8`)
    pub(crate) const IPV4_OFFLOAD_IGMP_CLIENT: Field = Field::new(44, 2, 1);
    /// `ipv4_offload.echo_truncate:1` (`u8`)
    pub(crate) const IPV4_OFFLOAD_ECHO_TRUNCATE: Field = Field::new(44, 3, 1);
    /// `ipv4_offload.address_guard:1` (`u8`)
    pub(crate) const IPV4_OFFLOAD_ADDRESS_GUARD: Field = Field::new(44, 4, 1);
    /// `ipv4_offload.ignore_fragmented:1` (`u8`)
    pub(crate) const IPV4_OFFLOAD_IGNORE_FRAGMENTED: Field = Field::new(44, 5, 1);
    /// `ipv4_offload.rsvd:2` (`u8`)
    pub(crate) const IPV4_OFFLOAD_RSVD: Field = Field::new(44, 6, 2);
    /// `ipv4_offload.echo_max_len` (`u16`)
    pub(crate) const IPV4_OFFLOAD_ECHO_MAX_LEN: Field = Field::new(44, 8, 16);
    /// `ipv4_offload.rsvd2` (`u8`)
    pub(crate) const IPV4_OFFLOAD_RSVD2: Field = Field::new(44, 24, 8);
    pub(crate) const IPV4_OFFLOAD_ADDR_LEN: u32 = 8;
    pub(crate) const IPV4_OFFLOAD_ADDR_STRIDE: u32 = 32; // bits
    /// `ipv4_offload_addr[i]` (`u32`)
    pub(crate) const IPV4_OFFLOAD_ADDR: Field = Field::new(45, 0, 32);
    pub(crate) const RESERVED_LEN: u32 = 8;
    pub(crate) const RESERVED_STRIDE: u32 = 32; // bits
    /// `reserved[i]` (`u32`)
    pub(crate) const RESERVED: Field = Field::new(53, 0, 32);
    /// `ipv6_offload.ns_responder:1` (`u8`)
    pub(crate) const IPV6_OFFLOAD_NS_RESPONDER: Field = Field::new(61, 0, 1);
    /// `ipv6_offload.echo_responder:1` (`u8`)
    pub(crate) const IPV6_OFFLOAD_ECHO_RESPONDER: Field = Field::new(61, 1, 1);
    /// `ipv6_offload.mld_client:1` (`u8`)
    pub(crate) const IPV6_OFFLOAD_MLD_CLIENT: Field = Field::new(61, 2, 1);
    /// `ipv6_offload.echo_truncate:1` (`u8`)
    pub(crate) const IPV6_OFFLOAD_ECHO_TRUNCATE: Field = Field::new(61, 3, 1);
    /// `ipv6_offload.address_guard:1` (`u8`)
    pub(crate) const IPV6_OFFLOAD_ADDRESS_GUARD: Field = Field::new(61, 4, 1);
    /// `ipv6_offload.rsvd:3` (`u8`)
    pub(crate) const IPV6_OFFLOAD_RSVD: Field = Field::new(61, 5, 3);
    /// `ipv6_offload.echo_max_len` (`u16`)
    pub(crate) const IPV6_OFFLOAD_ECHO_MAX_LEN: Field = Field::new(61, 8, 16);
    /// `ipv6_offload.rsvd2` (`u8`)
    pub(crate) const IPV6_OFFLOAD_RSVD2: Field = Field::new(61, 24, 8);
    pub(crate) const IPV6_OFFLOAD_ADDR_LEN: u32 = 16;
    pub(crate) const IPV6_OFFLOAD_ADDR_STRIDE: u32 = 128; // bits
    pub(crate) const IPV6_OFFLOAD_ADDR_LEN_1: u32 = 4;
    pub(crate) const IPV6_OFFLOAD_ADDR_STRIDE_1: u32 = 32; // bits
    /// `ipv6_offload_addr[i][i]` (`u32`)
    pub(crate) const IPV6_OFFLOAD_ADDR: Field = Field::new(62, 0, 32);
    pub(crate) const TCP_PORT_OFFLOAD_PORT_LEN: u32 = 16;
    pub(crate) const TCP_PORT_OFFLOAD_PORT_STRIDE: u32 = 16; // bits
    /// `tcp_port_offload.port[i]` (`u16`)
    pub(crate) const TCP_PORT_OFFLOAD_PORT: Field = Field::new(126, 0, 16);
    pub(crate) const UDP_PORT_OFFLOAD_PORT_LEN: u32 = 16;
    pub(crate) const UDP_PORT_OFFLOAD_PORT_STRIDE: u32 = 16; // bits
    /// `udp_port_offload.port[i]` (`u16`)
    pub(crate) const UDP_PORT_OFFLOAD_PORT: Field = Field::new(134, 0, 16);
    /// `ka4_offload.retry_count` (`u32`)
    pub(crate) const KA4_OFFLOAD_RETRY_COUNT: Field = Field::new(142, 0, 32);
    /// `ka4_offload.retry_interval` (`u32`)
    pub(crate) const KA4_OFFLOAD_RETRY_INTERVAL: Field = Field::new(143, 0, 32);
    pub(crate) const KA4_CONNECTION_LEN: u32 = 16;
    pub(crate) const KA4_CONNECTION_STRIDE: u32 = 352; // bits
    /// `ka4_connection[i].timeout` (`u32`)
    pub(crate) const KA4_CONNECTION_TIMEOUT: Field = Field::new(144, 0, 32);
    /// `ka4_connection[i].local_port` (`u16`)
    pub(crate) const KA4_CONNECTION_LOCAL_PORT: Field = Field::new(145, 0, 16);
    /// `ka4_connection[i].remote_port` (`u16`)
    pub(crate) const KA4_CONNECTION_REMOTE_PORT: Field = Field::new(145, 16, 16);
    pub(crate) const KA4_CONNECTION_REMOTE_MAC_ADDR_LEN: u32 = 6;
    pub(crate) const KA4_CONNECTION_REMOTE_MAC_ADDR_STRIDE: u32 = 8; // bits
    /// `ka4_connection[i].remote_mac_addr[i]` (`u8`)
    pub(crate) const KA4_CONNECTION_REMOTE_MAC_ADDR: Field = Field::new(146, 0, 8);
    /// `ka4_connection[i].rsvd` (`u16`)
    pub(crate) const KA4_CONNECTION_RSVD: Field = Field::new(147, 16, 16);
    /// `ka4_connection[i].rsvd2` (`u32`)
    pub(crate) const KA4_CONNECTION_RSVD2: Field = Field::new(148, 0, 32);
    /// `ka4_connection[i].rsvd3` (`u32`)
    pub(crate) const KA4_CONNECTION_RSVD3: Field = Field::new(149, 0, 32);
    /// `ka4_connection[i].rsvd4` (`u16`)
    pub(crate) const KA4_CONNECTION_RSVD4: Field = Field::new(150, 0, 16);
    /// `ka4_connection[i].win_size` (`u16`)
    pub(crate) const KA4_CONNECTION_WIN_SIZE: Field = Field::new(150, 16, 16);
    /// `ka4_connection[i].seq_num` (`u32`)
    pub(crate) const KA4_CONNECTION_SEQ_NUM: Field = Field::new(151, 0, 32);
    /// `ka4_connection[i].ack_num` (`u32`)
    pub(crate) const KA4_CONNECTION_ACK_NUM: Field = Field::new(152, 0, 32);
    /// `ka4_connection[i].local_ip` (`u32`)
    pub(crate) const KA4_CONNECTION_LOCAL_IP: Field = Field::new(153, 0, 32);
    /// `ka4_connection[i].remote_ip` (`u32`)
    pub(crate) const KA4_CONNECTION_REMOTE_IP: Field = Field::new(154, 0, 32);
    /// `ka6_offload.retry_count` (`u32`)
    pub(crate) const KA6_OFFLOAD_RETRY_COUNT: Field = Field::new(320, 0, 32);
    /// `ka6_offload.retry_interval` (`u32`)
    pub(crate) const KA6_OFFLOAD_RETRY_INTERVAL: Field = Field::new(321, 0, 32);
    pub(crate) const KA6_CONNECTION_LEN: u32 = 16;
    pub(crate) const KA6_CONNECTION_STRIDE: u32 = 544; // bits
    /// `ka6_connection[i].timeout` (`u32`)
    pub(crate) const KA6_CONNECTION_TIMEOUT: Field = Field::new(322, 0, 32);
    /// `ka6_connection[i].local_port` (`u16`)
    pub(crate) const KA6_CONNECTION_LOCAL_PORT: Field = Field::new(323, 0, 16);
    /// `ka6_connection[i].remote_port` (`u16`)
    pub(crate) const KA6_CONNECTION_REMOTE_PORT: Field = Field::new(323, 16, 16);
    pub(crate) const KA6_CONNECTION_REMOTE_MAC_ADDR_LEN: u32 = 6;
    pub(crate) const KA6_CONNECTION_REMOTE_MAC_ADDR_STRIDE: u32 = 8; // bits
    /// `ka6_connection[i].remote_mac_addr[i]` (`u8`)
    pub(crate) const KA6_CONNECTION_REMOTE_MAC_ADDR: Field = Field::new(324, 0, 8);
    /// `ka6_connection[i].rsvd` (`u16`)
    pub(crate) const KA6_CONNECTION_RSVD: Field = Field::new(325, 16, 16);
    /// `ka6_connection[i].rsvd2` (`u32`)
    pub(crate) const KA6_CONNECTION_RSVD2: Field = Field::new(326, 0, 32);
    /// `ka6_connection[i].rsvd3` (`u32`)
    pub(crate) const KA6_CONNECTION_RSVD3: Field = Field::new(327, 0, 32);
    /// `ka6_connection[i].rsvd4` (`u16`)
    pub(crate) const KA6_CONNECTION_RSVD4: Field = Field::new(328, 0, 16);
    /// `ka6_connection[i].win_size` (`u16`)
    pub(crate) const KA6_CONNECTION_WIN_SIZE: Field = Field::new(328, 16, 16);
    /// `ka6_connection[i].seq_num` (`u32`)
    pub(crate) const KA6_CONNECTION_SEQ_NUM: Field = Field::new(329, 0, 32);
    /// `ka6_connection[i].ack_num` (`u32`)
    pub(crate) const KA6_CONNECTION_ACK_NUM: Field = Field::new(330, 0, 32);
    pub(crate) const KA6_CONNECTION_LOCAL_IP_LEN: u32 = 4;
    pub(crate) const KA6_CONNECTION_LOCAL_IP_STRIDE: u32 = 32; // bits
    /// `ka6_connection[i].local_ip[i]` (`u32`)
    pub(crate) const KA6_CONNECTION_LOCAL_IP: Field = Field::new(331, 0, 32);
    pub(crate) const KA6_CONNECTION_REMOTE_IP_LEN: u32 = 4;
    pub(crate) const KA6_CONNECTION_REMOTE_IP_STRIDE: u32 = 32; // bits
    /// `ka6_connection[i].remote_ip[i]` (`u32`)
    pub(crate) const KA6_CONNECTION_REMOTE_IP: Field = Field::new(335, 0, 32);
    /// `mdns_offload.rr_count` (`u32`)
    pub(crate) const MDNS_OFFLOAD_RR_COUNT: Field = Field::new(594, 0, 32);
    /// `mdns_offload.rr_buf_len` (`u32`)
    pub(crate) const MDNS_OFFLOAD_RR_BUF_LEN: Field = Field::new(595, 0, 32);
    /// `mdns_offload.idx_offset` (`u32`)
    pub(crate) const MDNS_OFFLOAD_IDX_OFFSET: Field = Field::new(596, 0, 32);
    /// `mdns_offload.rr__offset` (`u32`)
    pub(crate) const MDNS_OFFLOAD_RR__OFFSET: Field = Field::new(597, 0, 32);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Member `wake_on_lan` (byte 0).
    pub(crate) fn wake_on_lan(&self) -> wake_on_lan_s {
        wake_on_lan_s::from_le(&self.0, 0)
    }

    pub(crate) fn set_wake_on_lan(&mut self, v: &wake_on_lan_s) {
        v.put_le(&mut self.0, 0)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct pause_quanta_s` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct pause_quanta_s {
    /// `u16 quanta_10M`
    pub(crate) quanta_10M: u16,
    /// `u16 threshold_10M`
    pub(crate) threshold_10M: u16,
    /// `u16 quanta_100M`
    pub(crate) quanta_100M: u16,
    /// `u16 threshold_100M`
    pub(crate) threshold_100M: u16,
    /// `u16 quanta_1G`
    pub(crate) quanta_1G: u16,
    /// `u16 threshold_1G`
    pub(crate) threshold_1G: u16,
    /// `u16 quanta_2P5G`
    pub(crate) quanta_2P5G: u16,
    /// `u16 threshold_2P5G`
    pub(crate) threshold_2P5G: u16,
    /// `u16 quanta_5G`
    pub(crate) quanta_5G: u16,
    /// `u16 threshold_5G`
    pub(crate) threshold_5G: u16,
    /// `u16 quanta_10G`
    pub(crate) quanta_10G: u16,
    /// `u16 threshold_10G`
    pub(crate) threshold_10G: u16,
}

const _: () = assert!(core::mem::size_of::<pause_quanta_s>() == 24);

impl Default for pause_quanta_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl pause_quanta_s {
    pub(crate) const SIZE: usize = 24;
    pub(crate) const DWORDS: usize = 6;
    pub(crate) const ZERO: Self = Self {
        quanta_10M: 0,
        threshold_10M: 0,
        quanta_100M: 0,
        threshold_100M: 0,
        quanta_1G: 0,
        threshold_1G: 0,
        quanta_2P5G: 0,
        threshold_2P5G: 0,
        quanta_5G: 0,
        threshold_5G: 0,
        quanta_10G: 0,
        threshold_10G: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            quanta_10M: le_get(w, at, 2) as u16,
            threshold_10M: le_get(w, at + 2, 2) as u16,
            quanta_100M: le_get(w, at + 4, 2) as u16,
            threshold_100M: le_get(w, at + 6, 2) as u16,
            quanta_1G: le_get(w, at + 8, 2) as u16,
            threshold_1G: le_get(w, at + 10, 2) as u16,
            quanta_2P5G: le_get(w, at + 12, 2) as u16,
            threshold_2P5G: le_get(w, at + 14, 2) as u16,
            quanta_5G: le_get(w, at + 16, 2) as u16,
            threshold_5G: le_get(w, at + 18, 2) as u16,
            quanta_10G: le_get(w, at + 20, 2) as u16,
            threshold_10G: le_get(w, at + 22, 2) as u16,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 2, u64::from(self.quanta_10M));
        le_put(w, at + 2, 2, u64::from(self.threshold_10M));
        le_put(w, at + 4, 2, u64::from(self.quanta_100M));
        le_put(w, at + 6, 2, u64::from(self.threshold_100M));
        le_put(w, at + 8, 2, u64::from(self.quanta_1G));
        le_put(w, at + 10, 2, u64::from(self.threshold_1G));
        le_put(w, at + 12, 2, u64::from(self.quanta_2P5G));
        le_put(w, at + 14, 2, u64::from(self.threshold_2P5G));
        le_put(w, at + 16, 2, u64::from(self.quanta_5G));
        le_put(w, at + 18, 2, u64::from(self.threshold_5G));
        le_put(w, at + 20, 2, u64::from(self.quanta_10G));
        le_put(w, at + 22, 2, u64::from(self.threshold_10G));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 6] {
        let mut w = [0u32; 6];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct data_buffer_status_s` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct data_buffer_status_s {
    /// `u32 data_offset`
    pub(crate) data_offset: u32,
    /// `u32 data_length`
    pub(crate) data_length: u32,
}

const _: () = assert!(core::mem::size_of::<data_buffer_status_s>() == 8);

impl Default for data_buffer_status_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl data_buffer_status_s {
    pub(crate) const SIZE: usize = 8;
    pub(crate) const DWORDS: usize = 2;
    pub(crate) const ZERO: Self = Self {
        data_offset: 0,
        data_length: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            data_offset: le_get(w, at, 4) as u32,
            data_length: le_get(w, at + 4, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.data_offset));
        le_put(w, at + 4, 4, u64::from(self.data_length));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 2] {
        let mut w = [0u32; 2];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct device_caps_s` (8 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct device_caps_s(pub(crate) [u32; 2]);

const _: () = assert!(core::mem::size_of::<device_caps_s>() == 8);

impl Default for device_caps_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl device_caps_s {
    pub(crate) const SIZE: usize = 8;
    pub(crate) const DWORDS: usize = 2;
    pub(crate) const ZERO: Self = Self([0; 2]);
    /// `finite_flashless:1` (`u8`)
    pub(crate) const FINITE_FLASHLESS: Field = Field::new(0, 0, 1);
    /// `cable_diag:1` (`u8`)
    pub(crate) const CABLE_DIAG: Field = Field::new(0, 1, 1);
    /// `ncsi:1` (`u8`)
    pub(crate) const NCSI: Field = Field::new(0, 2, 1);
    /// `avb:1` (`u8`)
    pub(crate) const AVB: Field = Field::new(0, 3, 1);
    /// `rsvd:4` (`u8`)
    pub(crate) const RSVD: Field = Field::new(0, 4, 4);
    /// `rsvd2` (`u8`)
    pub(crate) const RSVD2: Field = Field::new(0, 8, 8);
    /// `rsvd3` (`u16`)
    pub(crate) const RSVD3: Field = Field::new(0, 16, 16);
    /// `rsvd4` (`u32`)
    pub(crate) const RSVD4: Field = Field::new(1, 0, 32);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct bundle_version_t` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct bundle_version_t {
    /// `u8 major`
    pub(crate) major: u8,
    /// `u8 minor`
    pub(crate) minor: u8,
    /// `u16 build`
    pub(crate) build: u16,
}

const _: () = assert!(core::mem::size_of::<bundle_version_t>() == 4);

impl Default for bundle_version_t {
    fn default() -> Self {
        Self::ZERO
    }
}

impl bundle_version_t {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self {
        major: 0,
        minor: 0,
        build: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            major: le_get(w, at, 1) as u8,
            minor: le_get(w, at + 1, 1) as u8,
            build: le_get(w, at + 2, 2) as u16,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 1, u64::from(self.major));
        le_put(w, at + 1, 1, u64::from(self.minor));
        le_put(w, at + 2, 2, u64::from(self.build));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 1] {
        let mut w = [0u32; 1];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct mac_version_t` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct mac_version_t {
    /// `u8 major`
    pub(crate) major: u8,
    /// `u8 minor`
    pub(crate) minor: u8,
    /// `u16 build`
    pub(crate) build: u16,
}

const _: () = assert!(core::mem::size_of::<mac_version_t>() == 4);

impl Default for mac_version_t {
    fn default() -> Self {
        Self::ZERO
    }
}

impl mac_version_t {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self {
        major: 0,
        minor: 0,
        build: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            major: le_get(w, at, 1) as u8,
            minor: le_get(w, at + 1, 1) as u8,
            build: le_get(w, at + 2, 2) as u16,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 1, u64::from(self.major));
        le_put(w, at + 1, 1, u64::from(self.minor));
        le_put(w, at + 2, 2, u64::from(self.build));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 1] {
        let mut w = [0u32; 1];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct phy_version_t` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct phy_version_t {
    /// `u8 major`
    pub(crate) major: u8,
    /// `u8 minor`
    pub(crate) minor: u8,
    /// `u16 build`
    pub(crate) build: u16,
}

const _: () = assert!(core::mem::size_of::<phy_version_t>() == 4);

impl Default for phy_version_t {
    fn default() -> Self {
        Self::ZERO
    }
}

impl phy_version_t {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self {
        major: 0,
        minor: 0,
        build: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            major: le_get(w, at, 1) as u8,
            minor: le_get(w, at + 1, 1) as u8,
            build: le_get(w, at + 2, 2) as u16,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 1, u64::from(self.major));
        le_put(w, at + 1, 1, u64::from(self.minor));
        le_put(w, at + 2, 2, u64::from(self.build));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 1] {
        let mut w = [0u32; 1];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct version_s` (16 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct version_s(pub(crate) [u32; 4]);

const _: () = assert!(core::mem::size_of::<version_s>() == 16);

impl Default for version_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl version_s {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const DWORDS: usize = 4;
    pub(crate) const ZERO: Self = Self([0; 4]);
    /// `bundle.major` (`u8`)
    pub(crate) const BUNDLE_MAJOR: Field = Field::new(0, 0, 8);
    /// `bundle.minor` (`u8`)
    pub(crate) const BUNDLE_MINOR: Field = Field::new(0, 8, 8);
    /// `bundle.build` (`u16`)
    pub(crate) const BUNDLE_BUILD: Field = Field::new(0, 16, 16);
    /// `mac.major` (`u8`)
    pub(crate) const MAC_MAJOR: Field = Field::new(1, 0, 8);
    /// `mac.minor` (`u8`)
    pub(crate) const MAC_MINOR: Field = Field::new(1, 8, 8);
    /// `mac.build` (`u16`)
    pub(crate) const MAC_BUILD: Field = Field::new(1, 16, 16);
    /// `phy.major` (`u8`)
    pub(crate) const PHY_MAJOR: Field = Field::new(2, 0, 8);
    /// `phy.minor` (`u8`)
    pub(crate) const PHY_MINOR: Field = Field::new(2, 8, 8);
    /// `phy.build` (`u16`)
    pub(crate) const PHY_BUILD: Field = Field::new(2, 16, 16);
    /// `drv_iface_ver:4` (`u32`)
    pub(crate) const DRV_IFACE_VER: Field = Field::new(3, 0, 4);
    /// `rsvd:28` (`u32`)
    pub(crate) const RSVD: Field = Field::new(3, 4, 28);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Member `bundle` (byte 0).
    pub(crate) fn bundle(&self) -> bundle_version_t {
        bundle_version_t::from_le(&self.0, 0)
    }

    pub(crate) fn set_bundle(&mut self, v: &bundle_version_t) {
        v.put_le(&mut self.0, 0)
    }

    /// Member `mac` (byte 4).
    pub(crate) fn mac(&self) -> mac_version_t {
        mac_version_t::from_le(&self.0, 4)
    }

    pub(crate) fn set_mac(&mut self, v: &mac_version_t) {
        v.put_le(&mut self.0, 4)
    }

    /// Member `phy` (byte 8).
    pub(crate) fn phy(&self) -> phy_version_t {
        phy_version_t::from_le(&self.0, 8)
    }

    pub(crate) fn set_phy(&mut self, v: &phy_version_t) {
        v.put_le(&mut self.0, 8)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct link_status_s` (4 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct link_status_s(pub(crate) [u32; 1]);

const _: () = assert!(core::mem::size_of::<link_status_s>() == 4);

impl Default for link_status_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl link_status_s {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self([0; 1]);
    /// `link_state:4` (`u8`)
    pub(crate) const LINK_STATE: Field = Field::new(0, 0, 4);
    /// `link_rate:4` (`u8`)
    pub(crate) const LINK_RATE: Field = Field::new(0, 4, 4);
    /// `pause_tx:1` (`u8`)
    pub(crate) const PAUSE_TX: Field = Field::new(0, 8, 1);
    /// `pause_rx:1` (`u8`)
    pub(crate) const PAUSE_RX: Field = Field::new(0, 9, 1);
    /// `eee:1` (`u8`)
    pub(crate) const EEE: Field = Field::new(0, 10, 1);
    /// `duplex:1` (`u8`)
    pub(crate) const DUPLEX: Field = Field::new(0, 11, 1);
    /// `rsvd:4` (`u8`)
    pub(crate) const RSVD: Field = Field::new(0, 12, 4);
    /// `rsvd2` (`u16`)
    pub(crate) const RSVD2: Field = Field::new(0, 16, 16);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct wol_status_s` (1520 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct wol_status_s(pub(crate) [u32; 380]);

const _: () = assert!(core::mem::size_of::<wol_status_s>() == 1520);

impl Default for wol_status_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl wol_status_s {
    pub(crate) const SIZE: usize = 1520;
    pub(crate) const DWORDS: usize = 380;
    pub(crate) const ZERO: Self = Self([0; 380]);
    /// `wake_count` (`u8`)
    pub(crate) const WAKE_COUNT: Field = Field::new(0, 0, 8);
    /// `wake_reason` (`u8`)
    pub(crate) const WAKE_REASON: Field = Field::new(0, 8, 8);
    /// `wake_up_packet_length:12` (`u16`)
    pub(crate) const WAKE_UP_PACKET_LENGTH: Field = Field::new(0, 16, 12);
    /// `wake_up_pattern_number:3` (`u16`)
    pub(crate) const WAKE_UP_PATTERN_NUMBER: Field = Field::new(0, 28, 3);
    /// `rsvd:1` (`u16`)
    pub(crate) const RSVD: Field = Field::new(0, 31, 1);
    pub(crate) const WAKE_UP_PACKET_LEN: u32 = 379;
    pub(crate) const WAKE_UP_PACKET_STRIDE: u32 = 32; // bits
    /// `wake_up_packet[i]` (`u32`)
    pub(crate) const WAKE_UP_PACKET: Field = Field::new(1, 0, 32);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct mac_health_monitor_s` (8 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct mac_health_monitor_s(pub(crate) [u32; 2]);

const _: () = assert!(core::mem::size_of::<mac_health_monitor_s>() == 8);

impl Default for mac_health_monitor_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl mac_health_monitor_s {
    pub(crate) const SIZE: usize = 8;
    pub(crate) const DWORDS: usize = 2;
    pub(crate) const ZERO: Self = Self([0; 2]);
    /// `mac_ready:1` (`u8`)
    pub(crate) const MAC_READY: Field = Field::new(0, 0, 1);
    /// `mac_fault:1` (`u8`)
    pub(crate) const MAC_FAULT: Field = Field::new(0, 1, 1);
    /// `mac_flashless_finished:1` (`u8`)
    pub(crate) const MAC_FLASHLESS_FINISHED: Field = Field::new(0, 2, 1);
    /// `rsvd:5` (`u8`)
    pub(crate) const RSVD: Field = Field::new(0, 3, 5);
    /// `mac_temperature` (`u8`)
    pub(crate) const MAC_TEMPERATURE: Field = Field::new(0, 8, 8);
    /// `mac_heart_beat` (`u16`)
    pub(crate) const MAC_HEART_BEAT: Field = Field::new(0, 16, 16);
    /// `mac_fault_code` (`u16`)
    pub(crate) const MAC_FAULT_CODE: Field = Field::new(1, 0, 16);
    /// `rsvd2` (`u16`)
    pub(crate) const RSVD2: Field = Field::new(1, 16, 16);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct phy_health_monitor_s` (8 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct phy_health_monitor_s(pub(crate) [u32; 2]);

const _: () = assert!(core::mem::size_of::<phy_health_monitor_s>() == 8);

impl Default for phy_health_monitor_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl phy_health_monitor_s {
    pub(crate) const SIZE: usize = 8;
    pub(crate) const DWORDS: usize = 2;
    pub(crate) const ZERO: Self = Self([0; 2]);
    /// `phy_ready:1` (`u8`)
    pub(crate) const PHY_READY: Field = Field::new(0, 0, 1);
    /// `phy_fault:1` (`u8`)
    pub(crate) const PHY_FAULT: Field = Field::new(0, 1, 1);
    /// `phy_hot_warning:1` (`u8`)
    pub(crate) const PHY_HOT_WARNING: Field = Field::new(0, 2, 1);
    /// `rsvd:5` (`u8`)
    pub(crate) const RSVD: Field = Field::new(0, 3, 5);
    /// `phy_temperature` (`u8`)
    pub(crate) const PHY_TEMPERATURE: Field = Field::new(0, 8, 8);
    /// `phy_heart_beat` (`u16`)
    pub(crate) const PHY_HEART_BEAT: Field = Field::new(0, 16, 16);
    /// `phy_fault_code` (`u16`)
    pub(crate) const PHY_FAULT_CODE: Field = Field::new(1, 0, 16);
    /// `rsvd2` (`u16`)
    pub(crate) const RSVD2: Field = Field::new(1, 16, 16);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct device_link_caps_s` (4 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct device_link_caps_s(pub(crate) [u32; 1]);

const _: () = assert!(core::mem::size_of::<device_link_caps_s>() == 4);

impl Default for device_link_caps_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl device_link_caps_s {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self([0; 1]);
    /// `rsvd:3` (`u8`)
    pub(crate) const RSVD: Field = Field::new(0, 0, 3);
    /// `internal_loopback:1` (`u8`)
    pub(crate) const INTERNAL_LOOPBACK: Field = Field::new(0, 3, 1);
    /// `external_loopback:1` (`u8`)
    pub(crate) const EXTERNAL_LOOPBACK: Field = Field::new(0, 4, 1);
    /// `rate_10M_hd:1` (`u8`)
    pub(crate) const RATE_10M_HD: Field = Field::new(0, 5, 1);
    /// `rate_100M_hd:1` (`u8`)
    pub(crate) const RATE_100M_HD: Field = Field::new(0, 6, 1);
    /// `rate_1G_hd:1` (`u8`)
    pub(crate) const RATE_1G_HD: Field = Field::new(0, 7, 1);
    /// `rate_10M:1` (`u8`)
    pub(crate) const RATE_10M: Field = Field::new(0, 8, 1);
    /// `rate_100M:1` (`u8`)
    pub(crate) const RATE_100M: Field = Field::new(0, 9, 1);
    /// `rate_1G:1` (`u8`)
    pub(crate) const RATE_1G: Field = Field::new(0, 10, 1);
    /// `rate_2P5G:1` (`u8`)
    pub(crate) const RATE_2P5G: Field = Field::new(0, 11, 1);
    /// `rate_N2P5G:1` (`u8`)
    pub(crate) const RATE_N2P5G: Field = Field::new(0, 12, 1);
    /// `rate_5G:1` (`u8`)
    pub(crate) const RATE_5G: Field = Field::new(0, 13, 1);
    /// `rate_N5G:1` (`u8`)
    pub(crate) const RATE_N5G: Field = Field::new(0, 14, 1);
    /// `rate_10G:1` (`u8`)
    pub(crate) const RATE_10G: Field = Field::new(0, 15, 1);
    /// `rsvd3:1` (`u8`)
    pub(crate) const RSVD3: Field = Field::new(0, 16, 1);
    /// `eee_100M:1` (`u8`)
    pub(crate) const EEE_100M: Field = Field::new(0, 17, 1);
    /// `eee_1G:1` (`u8`)
    pub(crate) const EEE_1G: Field = Field::new(0, 18, 1);
    /// `eee_2P5G:1` (`u8`)
    pub(crate) const EEE_2P5G: Field = Field::new(0, 19, 1);
    /// `rsvd4:1` (`u8`)
    pub(crate) const RSVD4: Field = Field::new(0, 20, 1);
    /// `eee_5G:1` (`u8`)
    pub(crate) const EEE_5G: Field = Field::new(0, 21, 1);
    /// `rsvd5:1` (`u8`)
    pub(crate) const RSVD5: Field = Field::new(0, 22, 1);
    /// `eee_10G:1` (`u8`)
    pub(crate) const EEE_10G: Field = Field::new(0, 23, 1);
    /// `pause_rx:1` (`u8`)
    pub(crate) const PAUSE_RX: Field = Field::new(0, 24, 1);
    /// `pause_tx:1` (`u8`)
    pub(crate) const PAUSE_TX: Field = Field::new(0, 25, 1);
    /// `pfc:1` (`u8`)
    pub(crate) const PFC: Field = Field::new(0, 26, 1);
    /// `downshift:1` (`u8`)
    pub(crate) const DOWNSHIFT: Field = Field::new(0, 27, 1);
    /// `downshift_retry:4` (`u8`)
    pub(crate) const DOWNSHIFT_RETRY: Field = Field::new(0, 28, 4);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct sleep_proxy_caps_s` (12 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct sleep_proxy_caps_s(pub(crate) [u32; 3]);

const _: () = assert!(core::mem::size_of::<sleep_proxy_caps_s>() == 12);

impl Default for sleep_proxy_caps_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl sleep_proxy_caps_s {
    pub(crate) const SIZE: usize = 12;
    pub(crate) const DWORDS: usize = 3;
    pub(crate) const ZERO: Self = Self([0; 3]);
    /// `ipv4_offload:1` (`u8`)
    pub(crate) const IPV4_OFFLOAD: Field = Field::new(0, 0, 1);
    /// `ipv6_offload:1` (`u8`)
    pub(crate) const IPV6_OFFLOAD: Field = Field::new(0, 1, 1);
    /// `tcp_port_offload:1` (`u8`)
    pub(crate) const TCP_PORT_OFFLOAD: Field = Field::new(0, 2, 1);
    /// `udp_port_offload:1` (`u8`)
    pub(crate) const UDP_PORT_OFFLOAD: Field = Field::new(0, 3, 1);
    /// `ka4_offload:1` (`u8`)
    pub(crate) const KA4_OFFLOAD: Field = Field::new(0, 4, 1);
    /// `ka6_offload:1` (`u8`)
    pub(crate) const KA6_OFFLOAD: Field = Field::new(0, 5, 1);
    /// `mdns_offload:1` (`u8`)
    pub(crate) const MDNS_OFFLOAD: Field = Field::new(0, 6, 1);
    /// `wake_on_ping:1` (`u8`)
    pub(crate) const WAKE_ON_PING: Field = Field::new(0, 7, 1);
    /// `wake_on_magic_packet:1` (`u8`)
    pub(crate) const WAKE_ON_MAGIC_PACKET: Field = Field::new(0, 8, 1);
    /// `wake_on_pattern:1` (`u8`)
    pub(crate) const WAKE_ON_PATTERN: Field = Field::new(0, 9, 1);
    /// `wake_on_timer:1` (`u8`)
    pub(crate) const WAKE_ON_TIMER: Field = Field::new(0, 10, 1);
    /// `wake_on_link:1` (`u8`)
    pub(crate) const WAKE_ON_LINK: Field = Field::new(0, 11, 1);
    /// `wake_patterns_count:4` (`u8`)
    pub(crate) const WAKE_PATTERNS_COUNT: Field = Field::new(0, 12, 4);
    /// `ipv4_count` (`u8`)
    pub(crate) const IPV4_COUNT: Field = Field::new(0, 16, 8);
    /// `ipv6_count` (`u8`)
    pub(crate) const IPV6_COUNT: Field = Field::new(0, 24, 8);
    /// `tcp_port_offload_count` (`u8`)
    pub(crate) const TCP_PORT_OFFLOAD_COUNT: Field = Field::new(1, 0, 8);
    /// `udp_port_offload_count` (`u8`)
    pub(crate) const UDP_PORT_OFFLOAD_COUNT: Field = Field::new(1, 8, 8);
    /// `tcp4_ka_count` (`u8`)
    pub(crate) const TCP4_KA_COUNT: Field = Field::new(1, 16, 8);
    /// `tcp6_ka_count` (`u8`)
    pub(crate) const TCP6_KA_COUNT: Field = Field::new(1, 24, 8);
    /// `igmp_offload:1` (`u8`)
    pub(crate) const IGMP_OFFLOAD: Field = Field::new(2, 0, 1);
    /// `mld_offload:1` (`u8`)
    pub(crate) const MLD_OFFLOAD: Field = Field::new(2, 1, 1);
    /// `rsvd:6` (`u8`)
    pub(crate) const RSVD: Field = Field::new(2, 2, 6);
    /// `rsvd2` (`u8`)
    pub(crate) const RSVD2: Field = Field::new(2, 8, 8);
    /// `rsvd3` (`u16`)
    pub(crate) const RSVD3: Field = Field::new(2, 16, 16);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct lkp_link_caps_s` (4 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct lkp_link_caps_s(pub(crate) [u32; 1]);

const _: () = assert!(core::mem::size_of::<lkp_link_caps_s>() == 4);

impl Default for lkp_link_caps_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl lkp_link_caps_s {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self([0; 1]);
    /// `rsvd:5` (`u8`)
    pub(crate) const RSVD: Field = Field::new(0, 0, 5);
    /// `rate_10M_hd:1` (`u8`)
    pub(crate) const RATE_10M_HD: Field = Field::new(0, 5, 1);
    /// `rate_100M_hd:1` (`u8`)
    pub(crate) const RATE_100M_HD: Field = Field::new(0, 6, 1);
    /// `rate_1G_hd:1` (`u8`)
    pub(crate) const RATE_1G_HD: Field = Field::new(0, 7, 1);
    /// `rate_10M:1` (`u8`)
    pub(crate) const RATE_10M: Field = Field::new(0, 8, 1);
    /// `rate_100M:1` (`u8`)
    pub(crate) const RATE_100M: Field = Field::new(0, 9, 1);
    /// `rate_1G:1` (`u8`)
    pub(crate) const RATE_1G: Field = Field::new(0, 10, 1);
    /// `rate_2P5G:1` (`u8`)
    pub(crate) const RATE_2P5G: Field = Field::new(0, 11, 1);
    /// `rate_N2P5G:1` (`u8`)
    pub(crate) const RATE_N2P5G: Field = Field::new(0, 12, 1);
    /// `rate_5G:1` (`u8`)
    pub(crate) const RATE_5G: Field = Field::new(0, 13, 1);
    /// `rate_N5G:1` (`u8`)
    pub(crate) const RATE_N5G: Field = Field::new(0, 14, 1);
    /// `rate_10G:1` (`u8`)
    pub(crate) const RATE_10G: Field = Field::new(0, 15, 1);
    /// `rsvd2:1` (`u8`)
    pub(crate) const RSVD2: Field = Field::new(0, 16, 1);
    /// `eee_100M:1` (`u8`)
    pub(crate) const EEE_100M: Field = Field::new(0, 17, 1);
    /// `eee_1G:1` (`u8`)
    pub(crate) const EEE_1G: Field = Field::new(0, 18, 1);
    /// `eee_2P5G:1` (`u8`)
    pub(crate) const EEE_2P5G: Field = Field::new(0, 19, 1);
    /// `rsvd3:1` (`u8`)
    pub(crate) const RSVD3: Field = Field::new(0, 20, 1);
    /// `eee_5G:1` (`u8`)
    pub(crate) const EEE_5G: Field = Field::new(0, 21, 1);
    /// `rsvd4:1` (`u8`)
    pub(crate) const RSVD4: Field = Field::new(0, 22, 1);
    /// `eee_10G:1` (`u8`)
    pub(crate) const EEE_10G: Field = Field::new(0, 23, 1);
    /// `pause_rx:1` (`u8`)
    pub(crate) const PAUSE_RX: Field = Field::new(0, 24, 1);
    /// `pause_tx:1` (`u8`)
    pub(crate) const PAUSE_TX: Field = Field::new(0, 25, 1);
    /// `rsvd5:6` (`u8`)
    pub(crate) const RSVD5: Field = Field::new(0, 26, 6);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct core_dump_s` (148 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct core_dump_s {
    /// `u32 reg0`
    pub(crate) reg0: u32,
    /// `u32 reg1`
    pub(crate) reg1: u32,
    /// `u32 reg2`
    pub(crate) reg2: u32,
    /// `u32 hi`
    pub(crate) hi: u32,
    /// `u32 lo`
    pub(crate) lo: u32,
    /// `u32 regs[32]`
    pub(crate) regs: [u32; 32],
}

const _: () = assert!(core::mem::size_of::<core_dump_s>() == 148);

impl Default for core_dump_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl core_dump_s {
    pub(crate) const SIZE: usize = 148;
    pub(crate) const DWORDS: usize = 37;
    pub(crate) const ZERO: Self = Self {
        reg0: 0,
        reg1: 0,
        reg2: 0,
        hi: 0,
        lo: 0,
        regs: [0; 32],
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            reg0: le_get(w, at, 4) as u32,
            reg1: le_get(w, at + 4, 4) as u32,
            reg2: le_get(w, at + 8, 4) as u32,
            hi: le_get(w, at + 12, 4) as u32,
            lo: le_get(w, at + 16, 4) as u32,
            regs: core::array::from_fn(|i0| le_get(w, at + 20 + i0 * 4, 4) as u32),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.reg0));
        le_put(w, at + 4, 4, u64::from(self.reg1));
        le_put(w, at + 8, 4, u64::from(self.reg2));
        le_put(w, at + 12, 4, u64::from(self.hi));
        le_put(w, at + 16, 4, u64::from(self.lo));
        {
            let a = self.regs;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 20 + i0 * 4, 4, u64::from(*v0));
            }
        }
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 37] {
        let mut w = [0u32; 37];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct trace_s` (2048 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct trace_s {
    /// `u32 sync_counter`
    pub(crate) sync_counter: u32,
    /// `u32 mem_buffer[511]`
    pub(crate) mem_buffer: [u32; 511],
}

const _: () = assert!(core::mem::size_of::<trace_s>() == 2048);

impl Default for trace_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl trace_s {
    pub(crate) const SIZE: usize = 2048;
    pub(crate) const DWORDS: usize = 512;
    pub(crate) const ZERO: Self = Self {
        sync_counter: 0,
        mem_buffer: [0; 511],
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            sync_counter: le_get(w, at, 4) as u32,
            mem_buffer: core::array::from_fn(|i0| le_get(w, at + 4 + i0 * 4, 4) as u32),
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.sync_counter));
        {
            let a = self.mem_buffer;
            for (i0, v0) in a.iter().enumerate() {
                le_put(w, at + 4 + i0 * 4, 4, u64::from(*v0));
            }
        }
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }
}

/// `struct cable_diag_control_s` (4 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct cable_diag_control_s(pub(crate) [u32; 1]);

const _: () = assert!(core::mem::size_of::<cable_diag_control_s>() == 4);

impl Default for cable_diag_control_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl cable_diag_control_s {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self([0; 1]);
    /// `toggle:1` (`u8`)
    pub(crate) const TOGGLE: Field = Field::new(0, 0, 1);
    /// `rsvd:7` (`u8`)
    pub(crate) const RSVD: Field = Field::new(0, 1, 7);
    /// `wait_timeout_sec` (`u8`)
    pub(crate) const WAIT_TIMEOUT_SEC: Field = Field::new(0, 8, 8);
    /// `rsvd2` (`u16`)
    pub(crate) const RSVD2: Field = Field::new(0, 16, 16);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct cable_diag_lane_data_s` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct cable_diag_lane_data_s {
    /// `u8 result_code`
    pub(crate) result_code: u8,
    /// `u8 dist`
    pub(crate) dist: u8,
    /// `u8 far_dist`
    pub(crate) far_dist: u8,
    /// `u8 rsvd`
    pub(crate) rsvd: u8,
}

const _: () = assert!(core::mem::size_of::<cable_diag_lane_data_s>() == 4);

impl Default for cable_diag_lane_data_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl cable_diag_lane_data_s {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self {
        result_code: 0,
        dist: 0,
        far_dist: 0,
        rsvd: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            result_code: le_get(w, at, 1) as u8,
            dist: le_get(w, at + 1, 1) as u8,
            far_dist: le_get(w, at + 2, 1) as u8,
            rsvd: le_get(w, at + 3, 1) as u8,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 1, u64::from(self.result_code));
        le_put(w, at + 1, 1, u64::from(self.dist));
        le_put(w, at + 2, 1, u64::from(self.far_dist));
        le_put(w, at + 3, 1, u64::from(self.rsvd));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 1] {
        let mut w = [0u32; 1];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct cable_diag_status_s` (20 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct cable_diag_status_s(pub(crate) [u32; 5]);

const _: () = assert!(core::mem::size_of::<cable_diag_status_s>() == 20);

impl Default for cable_diag_status_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl cable_diag_status_s {
    pub(crate) const SIZE: usize = 20;
    pub(crate) const DWORDS: usize = 5;
    pub(crate) const ZERO: Self = Self([0; 5]);
    pub(crate) const LANE_DATA_LEN: u32 = 4;
    pub(crate) const LANE_DATA_STRIDE: u32 = 32; // bits
    /// `lane_data[i].result_code` (`u8`)
    pub(crate) const LANE_DATA_RESULT_CODE: Field = Field::new(0, 0, 8);
    /// `lane_data[i].dist` (`u8`)
    pub(crate) const LANE_DATA_DIST: Field = Field::new(0, 8, 8);
    /// `lane_data[i].far_dist` (`u8`)
    pub(crate) const LANE_DATA_FAR_DIST: Field = Field::new(0, 16, 8);
    /// `lane_data[i].rsvd` (`u8`)
    pub(crate) const LANE_DATA_RSVD: Field = Field::new(0, 24, 8);
    /// `transact_id` (`u8`)
    pub(crate) const TRANSACT_ID: Field = Field::new(4, 0, 8);
    /// `status:4` (`u8`)
    pub(crate) const STATUS: Field = Field::new(4, 8, 4);
    /// `rsvd:4` (`u8`)
    pub(crate) const RSVD: Field = Field::new(4, 12, 4);
    /// `rsvd2` (`u16`)
    pub(crate) const RSVD2: Field = Field::new(4, 16, 16);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Member `lane_data[i]` (byte 0, stride 4).
    pub(crate) fn lane_data(&self, i: usize) -> cable_diag_lane_data_s {
        debug_assert!(i < 4);
        cable_diag_lane_data_s::from_le(&self.0, i * 4)
    }

    pub(crate) fn set_lane_data(&mut self, i: usize, v: &cable_diag_lane_data_s) {
        debug_assert!(i < 4);
        v.put_le(&mut self.0, i * 4)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct statistics_a0_s_link` (8 bytes).
/// Anonymous member type of `statistics_a0_s`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct statistics_a0_s_link {
    /// `u32 link_up`
    pub(crate) link_up: u32,
    /// `u32 link_down`
    pub(crate) link_down: u32,
}

const _: () = assert!(core::mem::size_of::<statistics_a0_s_link>() == 8);

impl Default for statistics_a0_s_link {
    fn default() -> Self {
        Self::ZERO
    }
}

impl statistics_a0_s_link {
    pub(crate) const SIZE: usize = 8;
    pub(crate) const DWORDS: usize = 2;
    pub(crate) const ZERO: Self = Self {
        link_up: 0,
        link_down: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            link_up: le_get(w, at, 4) as u32,
            link_down: le_get(w, at + 4, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 4, u64::from(self.link_up));
        le_put(w, at + 4, 4, u64::from(self.link_down));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 2] {
        let mut w = [0u32; 2];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct statistics_a0_s_msm` (96 bytes).
/// Anonymous member type of `statistics_a0_s`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct statistics_a0_s_msm {
    /// `u64 tx_unicast_octets`
    pub(crate) tx_unicast_octets: u64,
    /// `u64 tx_multicast_octets`
    pub(crate) tx_multicast_octets: u64,
    /// `u64 tx_broadcast_octets`
    pub(crate) tx_broadcast_octets: u64,
    /// `u64 rx_unicast_octets`
    pub(crate) rx_unicast_octets: u64,
    /// `u64 rx_multicast_octets`
    pub(crate) rx_multicast_octets: u64,
    /// `u64 rx_broadcast_octets`
    pub(crate) rx_broadcast_octets: u64,
    /// `u32 tx_unicast_frames`
    pub(crate) tx_unicast_frames: u32,
    /// `u32 tx_multicast_frames`
    pub(crate) tx_multicast_frames: u32,
    /// `u32 tx_broadcast_frames`
    pub(crate) tx_broadcast_frames: u32,
    /// `u32 tx_errors`
    pub(crate) tx_errors: u32,
    /// `u32 rx_unicast_frames`
    pub(crate) rx_unicast_frames: u32,
    /// `u32 rx_multicast_frames`
    pub(crate) rx_multicast_frames: u32,
    /// `u32 rx_broadcast_frames`
    pub(crate) rx_broadcast_frames: u32,
    /// `u32 rx_dropped_frames`
    pub(crate) rx_dropped_frames: u32,
    /// `u32 rx_error_frames`
    pub(crate) rx_error_frames: u32,
    /// `u32 tx_good_frames`
    pub(crate) tx_good_frames: u32,
    /// `u32 rx_good_frames`
    pub(crate) rx_good_frames: u32,
    /// `u32 reserve_fw_gap`
    pub(crate) reserve_fw_gap: u32,
}

const _: () = assert!(core::mem::size_of::<statistics_a0_s_msm>() == 96);

impl Default for statistics_a0_s_msm {
    fn default() -> Self {
        Self::ZERO
    }
}

impl statistics_a0_s_msm {
    pub(crate) const SIZE: usize = 96;
    pub(crate) const DWORDS: usize = 24;
    pub(crate) const ZERO: Self = Self {
        tx_unicast_octets: 0,
        tx_multicast_octets: 0,
        tx_broadcast_octets: 0,
        rx_unicast_octets: 0,
        rx_multicast_octets: 0,
        rx_broadcast_octets: 0,
        tx_unicast_frames: 0,
        tx_multicast_frames: 0,
        tx_broadcast_frames: 0,
        tx_errors: 0,
        rx_unicast_frames: 0,
        rx_multicast_frames: 0,
        rx_broadcast_frames: 0,
        rx_dropped_frames: 0,
        rx_error_frames: 0,
        tx_good_frames: 0,
        rx_good_frames: 0,
        reserve_fw_gap: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            tx_unicast_octets: le_get(w, at, 8),
            tx_multicast_octets: le_get(w, at + 8, 8),
            tx_broadcast_octets: le_get(w, at + 16, 8),
            rx_unicast_octets: le_get(w, at + 24, 8),
            rx_multicast_octets: le_get(w, at + 32, 8),
            rx_broadcast_octets: le_get(w, at + 40, 8),
            tx_unicast_frames: le_get(w, at + 48, 4) as u32,
            tx_multicast_frames: le_get(w, at + 52, 4) as u32,
            tx_broadcast_frames: le_get(w, at + 56, 4) as u32,
            tx_errors: le_get(w, at + 60, 4) as u32,
            rx_unicast_frames: le_get(w, at + 64, 4) as u32,
            rx_multicast_frames: le_get(w, at + 68, 4) as u32,
            rx_broadcast_frames: le_get(w, at + 72, 4) as u32,
            rx_dropped_frames: le_get(w, at + 76, 4) as u32,
            rx_error_frames: le_get(w, at + 80, 4) as u32,
            tx_good_frames: le_get(w, at + 84, 4) as u32,
            rx_good_frames: le_get(w, at + 88, 4) as u32,
            reserve_fw_gap: le_get(w, at + 92, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 8, self.tx_unicast_octets);
        le_put(w, at + 8, 8, self.tx_multicast_octets);
        le_put(w, at + 16, 8, self.tx_broadcast_octets);
        le_put(w, at + 24, 8, self.rx_unicast_octets);
        le_put(w, at + 32, 8, self.rx_multicast_octets);
        le_put(w, at + 40, 8, self.rx_broadcast_octets);
        le_put(w, at + 48, 4, u64::from(self.tx_unicast_frames));
        le_put(w, at + 52, 4, u64::from(self.tx_multicast_frames));
        le_put(w, at + 56, 4, u64::from(self.tx_broadcast_frames));
        le_put(w, at + 60, 4, u64::from(self.tx_errors));
        le_put(w, at + 64, 4, u64::from(self.rx_unicast_frames));
        le_put(w, at + 68, 4, u64::from(self.rx_multicast_frames));
        le_put(w, at + 72, 4, u64::from(self.rx_broadcast_frames));
        le_put(w, at + 76, 4, u64::from(self.rx_dropped_frames));
        le_put(w, at + 80, 4, u64::from(self.rx_error_frames));
        le_put(w, at + 84, 4, u64::from(self.tx_good_frames));
        le_put(w, at + 88, 4, u64::from(self.rx_good_frames));
        le_put(w, at + 92, 4, u64::from(self.reserve_fw_gap));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 24] {
        let mut w = [0u32; 24];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct statistics_a0_s` (112 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct statistics_a0_s {
    /// `struct statistics_a0_s_link link`
    pub(crate) link: statistics_a0_s_link,
    /// `struct statistics_a0_s_msm msm`
    pub(crate) msm: statistics_a0_s_msm,
    /// `u32 main_loop_cycles`
    pub(crate) main_loop_cycles: u32,
    /// `u32 reserve_fw_gap`
    pub(crate) reserve_fw_gap: u32,
}

const _: () = assert!(core::mem::size_of::<statistics_a0_s>() == 112);

impl Default for statistics_a0_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl statistics_a0_s {
    pub(crate) const SIZE: usize = 112;
    pub(crate) const DWORDS: usize = 28;
    pub(crate) const ZERO: Self = Self {
        link: statistics_a0_s_link::ZERO,
        msm: statistics_a0_s_msm::ZERO,
        main_loop_cycles: 0,
        reserve_fw_gap: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            link: statistics_a0_s_link::from_le(w, at),
            msm: statistics_a0_s_msm::from_le(w, at + 8),
            main_loop_cycles: le_get(w, at + 104, 4) as u32,
            reserve_fw_gap: le_get(w, at + 108, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        {
            let v = self.link;
            v.put_le(w, at);
        }
        {
            let v = self.msm;
            v.put_le(w, at + 8);
        }
        le_put(w, at + 104, 4, u64::from(self.main_loop_cycles));
        le_put(w, at + 108, 4, u64::from(self.reserve_fw_gap));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 28] {
        let mut w = [0u32; 28];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct statistics_b0_s` (116 bytes, `__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct statistics_b0_s {
    /// `u64 rx_good_octets`
    pub(crate) rx_good_octets: u64,
    /// `u64 rx_pause_frames`
    pub(crate) rx_pause_frames: u64,
    /// `u64 rx_good_frames`
    pub(crate) rx_good_frames: u64,
    /// `u64 rx_errors`
    pub(crate) rx_errors: u64,
    /// `u64 rx_unicast_frames`
    pub(crate) rx_unicast_frames: u64,
    /// `u64 rx_multicast_frames`
    pub(crate) rx_multicast_frames: u64,
    /// `u64 rx_broadcast_frames`
    pub(crate) rx_broadcast_frames: u64,
    /// `u64 tx_good_octets`
    pub(crate) tx_good_octets: u64,
    /// `u64 tx_pause_frames`
    pub(crate) tx_pause_frames: u64,
    /// `u64 tx_good_frames`
    pub(crate) tx_good_frames: u64,
    /// `u64 tx_errors`
    pub(crate) tx_errors: u64,
    /// `u64 tx_unicast_frames`
    pub(crate) tx_unicast_frames: u64,
    /// `u64 tx_multicast_frames`
    pub(crate) tx_multicast_frames: u64,
    /// `u64 tx_broadcast_frames`
    pub(crate) tx_broadcast_frames: u64,
    /// `u32 main_loop_cycles`
    pub(crate) main_loop_cycles: u32,
}

const _: () = assert!(core::mem::size_of::<statistics_b0_s>() == 116);

impl Default for statistics_b0_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl statistics_b0_s {
    pub(crate) const SIZE: usize = 116;
    pub(crate) const DWORDS: usize = 29;
    pub(crate) const ZERO: Self = Self {
        rx_good_octets: 0,
        rx_pause_frames: 0,
        rx_good_frames: 0,
        rx_errors: 0,
        rx_unicast_frames: 0,
        rx_multicast_frames: 0,
        rx_broadcast_frames: 0,
        tx_good_octets: 0,
        tx_pause_frames: 0,
        tx_good_frames: 0,
        tx_errors: 0,
        tx_unicast_frames: 0,
        tx_multicast_frames: 0,
        tx_broadcast_frames: 0,
        main_loop_cycles: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            rx_good_octets: le_get(w, at, 8),
            rx_pause_frames: le_get(w, at + 8, 8),
            rx_good_frames: le_get(w, at + 16, 8),
            rx_errors: le_get(w, at + 24, 8),
            rx_unicast_frames: le_get(w, at + 32, 8),
            rx_multicast_frames: le_get(w, at + 40, 8),
            rx_broadcast_frames: le_get(w, at + 48, 8),
            tx_good_octets: le_get(w, at + 56, 8),
            tx_pause_frames: le_get(w, at + 64, 8),
            tx_good_frames: le_get(w, at + 72, 8),
            tx_errors: le_get(w, at + 80, 8),
            tx_unicast_frames: le_get(w, at + 88, 8),
            tx_multicast_frames: le_get(w, at + 96, 8),
            tx_broadcast_frames: le_get(w, at + 104, 8),
            main_loop_cycles: le_get(w, at + 112, 4) as u32,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 8, self.rx_good_octets);
        le_put(w, at + 8, 8, self.rx_pause_frames);
        le_put(w, at + 16, 8, self.rx_good_frames);
        le_put(w, at + 24, 8, self.rx_errors);
        le_put(w, at + 32, 8, self.rx_unicast_frames);
        le_put(w, at + 40, 8, self.rx_multicast_frames);
        le_put(w, at + 48, 8, self.rx_broadcast_frames);
        le_put(w, at + 56, 8, self.tx_good_octets);
        le_put(w, at + 64, 8, self.tx_pause_frames);
        le_put(w, at + 72, 8, self.tx_good_frames);
        le_put(w, at + 80, 8, self.tx_errors);
        le_put(w, at + 88, 8, self.tx_unicast_frames);
        le_put(w, at + 96, 8, self.tx_multicast_frames);
        le_put(w, at + 104, 8, self.tx_broadcast_frames);
        le_put(w, at + 112, 4, u64::from(self.main_loop_cycles));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 29] {
        let mut w = [0u32; 29];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct statistics_s` (116 bytes), `__packed`: kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct statistics_s(pub(crate) [u32; 29]);

const _: () = assert!(core::mem::size_of::<statistics_s>() == 116);

impl Default for statistics_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl statistics_s {
    pub(crate) const SIZE: usize = 116;
    pub(crate) const DWORDS: usize = 29;
    pub(crate) const ZERO: Self = Self([0; 29]);
    /// `a0.link.link_up` (`u32`)
    pub(crate) const A0_LINK_LINK_UP: Field = Field::new(0, 0, 32);
    /// `a0.link.link_down` (`u32`)
    pub(crate) const A0_LINK_LINK_DOWN: Field = Field::new(1, 0, 32);
    /// `a0.msm.tx_unicast_octets` (`u64`)
    pub(crate) const A0_MSM_TX_UNICAST_OCTETS: Field = Field::new(2, 0, 64);
    /// `a0.msm.tx_multicast_octets` (`u64`)
    pub(crate) const A0_MSM_TX_MULTICAST_OCTETS: Field = Field::new(4, 0, 64);
    /// `a0.msm.tx_broadcast_octets` (`u64`)
    pub(crate) const A0_MSM_TX_BROADCAST_OCTETS: Field = Field::new(6, 0, 64);
    /// `a0.msm.rx_unicast_octets` (`u64`)
    pub(crate) const A0_MSM_RX_UNICAST_OCTETS: Field = Field::new(8, 0, 64);
    /// `a0.msm.rx_multicast_octets` (`u64`)
    pub(crate) const A0_MSM_RX_MULTICAST_OCTETS: Field = Field::new(10, 0, 64);
    /// `a0.msm.rx_broadcast_octets` (`u64`)
    pub(crate) const A0_MSM_RX_BROADCAST_OCTETS: Field = Field::new(12, 0, 64);
    /// `a0.msm.tx_unicast_frames` (`u32`)
    pub(crate) const A0_MSM_TX_UNICAST_FRAMES: Field = Field::new(14, 0, 32);
    /// `a0.msm.tx_multicast_frames` (`u32`)
    pub(crate) const A0_MSM_TX_MULTICAST_FRAMES: Field = Field::new(15, 0, 32);
    /// `a0.msm.tx_broadcast_frames` (`u32`)
    pub(crate) const A0_MSM_TX_BROADCAST_FRAMES: Field = Field::new(16, 0, 32);
    /// `a0.msm.tx_errors` (`u32`)
    pub(crate) const A0_MSM_TX_ERRORS: Field = Field::new(17, 0, 32);
    /// `a0.msm.rx_unicast_frames` (`u32`)
    pub(crate) const A0_MSM_RX_UNICAST_FRAMES: Field = Field::new(18, 0, 32);
    /// `a0.msm.rx_multicast_frames` (`u32`)
    pub(crate) const A0_MSM_RX_MULTICAST_FRAMES: Field = Field::new(19, 0, 32);
    /// `a0.msm.rx_broadcast_frames` (`u32`)
    pub(crate) const A0_MSM_RX_BROADCAST_FRAMES: Field = Field::new(20, 0, 32);
    /// `a0.msm.rx_dropped_frames` (`u32`)
    pub(crate) const A0_MSM_RX_DROPPED_FRAMES: Field = Field::new(21, 0, 32);
    /// `a0.msm.rx_error_frames` (`u32`)
    pub(crate) const A0_MSM_RX_ERROR_FRAMES: Field = Field::new(22, 0, 32);
    /// `a0.msm.tx_good_frames` (`u32`)
    pub(crate) const A0_MSM_TX_GOOD_FRAMES: Field = Field::new(23, 0, 32);
    /// `a0.msm.rx_good_frames` (`u32`)
    pub(crate) const A0_MSM_RX_GOOD_FRAMES: Field = Field::new(24, 0, 32);
    /// `a0.msm.reserve_fw_gap` (`u32`)
    pub(crate) const A0_MSM_RESERVE_FW_GAP: Field = Field::new(25, 0, 32);
    /// `a0.main_loop_cycles` (`u32`)
    pub(crate) const A0_MAIN_LOOP_CYCLES: Field = Field::new(26, 0, 32);
    /// `a0.reserve_fw_gap` (`u32`)
    pub(crate) const A0_RESERVE_FW_GAP: Field = Field::new(27, 0, 32);
    /// `b0.rx_good_octets` (`u64`)
    pub(crate) const B0_RX_GOOD_OCTETS: Field = Field::new(0, 0, 64);
    /// `b0.rx_pause_frames` (`u64`)
    pub(crate) const B0_RX_PAUSE_FRAMES: Field = Field::new(2, 0, 64);
    /// `b0.rx_good_frames` (`u64`)
    pub(crate) const B0_RX_GOOD_FRAMES: Field = Field::new(4, 0, 64);
    /// `b0.rx_errors` (`u64`)
    pub(crate) const B0_RX_ERRORS: Field = Field::new(6, 0, 64);
    /// `b0.rx_unicast_frames` (`u64`)
    pub(crate) const B0_RX_UNICAST_FRAMES: Field = Field::new(8, 0, 64);
    /// `b0.rx_multicast_frames` (`u64`)
    pub(crate) const B0_RX_MULTICAST_FRAMES: Field = Field::new(10, 0, 64);
    /// `b0.rx_broadcast_frames` (`u64`)
    pub(crate) const B0_RX_BROADCAST_FRAMES: Field = Field::new(12, 0, 64);
    /// `b0.tx_good_octets` (`u64`)
    pub(crate) const B0_TX_GOOD_OCTETS: Field = Field::new(14, 0, 64);
    /// `b0.tx_pause_frames` (`u64`)
    pub(crate) const B0_TX_PAUSE_FRAMES: Field = Field::new(16, 0, 64);
    /// `b0.tx_good_frames` (`u64`)
    pub(crate) const B0_TX_GOOD_FRAMES: Field = Field::new(18, 0, 64);
    /// `b0.tx_errors` (`u64`)
    pub(crate) const B0_TX_ERRORS: Field = Field::new(20, 0, 64);
    /// `b0.tx_unicast_frames` (`u64`)
    pub(crate) const B0_TX_UNICAST_FRAMES: Field = Field::new(22, 0, 64);
    /// `b0.tx_multicast_frames` (`u64`)
    pub(crate) const B0_TX_MULTICAST_FRAMES: Field = Field::new(24, 0, 64);
    /// `b0.tx_broadcast_frames` (`u64`)
    pub(crate) const B0_TX_BROADCAST_FRAMES: Field = Field::new(26, 0, 64);
    /// `b0.main_loop_cycles` (`u32`)
    pub(crate) const B0_MAIN_LOOP_CYCLES: Field = Field::new(28, 0, 32);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    pub(crate) const fn get64(&self, f: Field) -> u64 {
        f.get64(&self.0)
    }

    pub(crate) fn set64(&mut self, f: Field, v: u64) {
        f.set64(&mut self.0, v)
    }

    /// Member `a0` (byte 0).
    pub(crate) fn a0(&self) -> statistics_a0_s {
        statistics_a0_s::from_le(&self.0, 0)
    }

    pub(crate) fn set_a0(&mut self, v: &statistics_a0_s) {
        v.put_le(&mut self.0, 0)
    }

    /// Member `b0` (byte 0).
    pub(crate) fn b0(&self) -> statistics_b0_s {
        statistics_b0_s::from_le(&self.0, 0)
    }

    pub(crate) fn set_b0(&mut self, v: &statistics_b0_s) {
        v.put_le(&mut self.0, 0)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct filter_caps_s` (12 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct filter_caps_s(pub(crate) [u32; 3]);

const _: () = assert!(core::mem::size_of::<filter_caps_s>() == 12);

impl Default for filter_caps_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl filter_caps_s {
    pub(crate) const SIZE: usize = 12;
    pub(crate) const DWORDS: usize = 3;
    pub(crate) const ZERO: Self = Self([0; 3]);
    /// `l2_filters_base_index:6` (`u8`)
    pub(crate) const L2_FILTERS_BASE_INDEX: Field = Field::new(0, 0, 6);
    /// `flexible_filter_mask:2` (`u8`)
    pub(crate) const FLEXIBLE_FILTER_MASK: Field = Field::new(0, 6, 2);
    /// `l2_filter_count` (`u8`)
    pub(crate) const L2_FILTER_COUNT: Field = Field::new(0, 8, 8);
    /// `ethertype_filter_base_index` (`u8`)
    pub(crate) const ETHERTYPE_FILTER_BASE_INDEX: Field = Field::new(0, 16, 8);
    /// `ethertype_filter_count` (`u8`)
    pub(crate) const ETHERTYPE_FILTER_COUNT: Field = Field::new(0, 24, 8);
    /// `vlan_filter_base_index` (`u8`)
    pub(crate) const VLAN_FILTER_BASE_INDEX: Field = Field::new(1, 0, 8);
    /// `vlan_filter_count` (`u8`)
    pub(crate) const VLAN_FILTER_COUNT: Field = Field::new(1, 8, 8);
    /// `l3_ip4_filter_base_index:4` (`u8`)
    pub(crate) const L3_IP4_FILTER_BASE_INDEX: Field = Field::new(1, 16, 4);
    /// `l3_ip4_filter_count:4` (`u8`)
    pub(crate) const L3_IP4_FILTER_COUNT: Field = Field::new(1, 20, 4);
    /// `l3_ip6_filter_base_index:4` (`u8`)
    pub(crate) const L3_IP6_FILTER_BASE_INDEX: Field = Field::new(1, 24, 4);
    /// `l3_ip6_filter_count:4` (`u8`)
    pub(crate) const L3_IP6_FILTER_COUNT: Field = Field::new(1, 28, 4);
    /// `l4_filter_base_index:4` (`u8`)
    pub(crate) const L4_FILTER_BASE_INDEX: Field = Field::new(2, 0, 4);
    /// `l4_filter_count:4` (`u8`)
    pub(crate) const L4_FILTER_COUNT: Field = Field::new(2, 4, 4);
    /// `l4_flex_filter_base_index:4` (`u8`)
    pub(crate) const L4_FLEX_FILTER_BASE_INDEX: Field = Field::new(2, 8, 4);
    /// `l4_flex_filter_count:4` (`u8`)
    pub(crate) const L4_FLEX_FILTER_COUNT: Field = Field::new(2, 12, 4);
    /// `rslv_tbl_base_index` (`u8`)
    pub(crate) const RSLV_TBL_BASE_INDEX: Field = Field::new(2, 16, 8);
    /// `rslv_tbl_count` (`u8`)
    pub(crate) const RSLV_TBL_COUNT: Field = Field::new(2, 24, 8);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct request_policy_s` (4 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct request_policy_s(pub(crate) [u32; 1]);

const _: () = assert!(core::mem::size_of::<request_policy_s>() == 4);

impl Default for request_policy_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl request_policy_s {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self([0; 1]);
    /// `promisc.all:1` (`u8`)
    pub(crate) const PROMISC_ALL: Field = Field::new(0, 0, 1);
    /// `promisc.mcast:1` (`u8`)
    pub(crate) const PROMISC_MCAST: Field = Field::new(0, 1, 1);
    /// `promisc.rx_queue_tc_index:5` (`u8`)
    pub(crate) const PROMISC_RX_QUEUE_TC_INDEX: Field = Field::new(0, 2, 5);
    /// `promisc.queue_or_tc:1` (`u8`)
    pub(crate) const PROMISC_QUEUE_OR_TC: Field = Field::new(0, 7, 1);
    /// `bcast.accept:1` (`u8`)
    pub(crate) const BCAST_ACCEPT: Field = Field::new(0, 8, 1);
    /// `bcast.rsvd:1` (`u8`)
    pub(crate) const BCAST_RSVD: Field = Field::new(0, 9, 1);
    /// `bcast.rx_queue_tc_index:5` (`u8`)
    pub(crate) const BCAST_RX_QUEUE_TC_INDEX: Field = Field::new(0, 10, 5);
    /// `bcast.queue_or_tc:1` (`u8`)
    pub(crate) const BCAST_QUEUE_OR_TC: Field = Field::new(0, 15, 1);
    /// `mcast.accept:1` (`u8`)
    pub(crate) const MCAST_ACCEPT: Field = Field::new(0, 16, 1);
    /// `mcast.rsvd:1` (`u8`)
    pub(crate) const MCAST_RSVD: Field = Field::new(0, 17, 1);
    /// `mcast.rx_queue_tc_index:5` (`u8`)
    pub(crate) const MCAST_RX_QUEUE_TC_INDEX: Field = Field::new(0, 18, 5);
    /// `mcast.queue_or_tc:1` (`u8`)
    pub(crate) const MCAST_QUEUE_OR_TC: Field = Field::new(0, 23, 1);
    /// `rsvd:8` (`u8`)
    pub(crate) const RSVD: Field = Field::new(0, 24, 8);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct fw_interface_in` (2652 bytes = 663 dwords): Linux never builds one, it
/// addresses the shared buffer by `offsetof(struct fw_interface_in, member) / 4`.
/// Each const is that dword offset; the member types are the structs below.
#[derive(Clone, Copy, Debug)]
pub(crate) struct fw_interface_in;

impl fw_interface_in {
    pub(crate) const SIZE: usize = 2652;
    pub(crate) const DWORDS: u32 = 663;
    /// `u32 mtu` (1 dword)
    pub(crate) const MTU: u32 = 0;
    /// `u32 rsvd1` (1 dword)
    pub(crate) const RSVD1: u32 = 1;
    /// `struct mac_address_aligned_s mac_address` (2 dwords)
    pub(crate) const MAC_ADDRESS: u32 = 2;
    /// `struct link_control_s link_control` (1 dword)
    pub(crate) const LINK_CONTROL: u32 = 4;
    /// `u32 rsvd2` (1 dword)
    pub(crate) const RSVD2: u32 = 5;
    /// `struct link_options_s link_options` (1 dword)
    pub(crate) const LINK_OPTIONS: u32 = 6;
    /// `u32 rsvd3` (1 dword)
    pub(crate) const RSVD3: u32 = 7;
    /// `struct thermal_shutdown_s thermal_shutdown` (1 dword)
    pub(crate) const THERMAL_SHUTDOWN: u32 = 8;
    /// `u32 rsvd4` (1 dword)
    pub(crate) const RSVD4: u32 = 9;
    /// `struct sleep_proxy_s sleep_proxy` (598 dwords)
    pub(crate) const SLEEP_PROXY: u32 = 10;
    /// `u32 rsvd5` (1 dword)
    pub(crate) const RSVD5: u32 = 608;
    /// `struct pause_quanta_s pause_quanta[8]` (48 dwords)
    pub(crate) const PAUSE_QUANTA: u32 = 609;
    pub(crate) const PAUSE_QUANTA_LEN: u32 = 8;
    pub(crate) const PAUSE_QUANTA_STRIDE: u32 = 6; // dwords
    /// `struct cable_diag_control_s cable_diag_control` (1 dword)
    pub(crate) const CABLE_DIAG_CONTROL: u32 = 657;
    /// `u32 rsvd6` (1 dword)
    pub(crate) const RSVD6: u32 = 658;
    /// `struct data_buffer_status_s data_buffer_status` (2 dwords)
    pub(crate) const DATA_BUFFER_STATUS: u32 = 659;
    /// `u32 rsvd7` (1 dword)
    pub(crate) const RSVD7: u32 = 661;
    /// `struct request_policy_s request_policy` (1 dword)
    pub(crate) const REQUEST_POLICY: u32 = 662;
}

/// `struct transaction_counter_s` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct transaction_counter_s {
    /// `u16 transaction_cnt_a`
    pub(crate) transaction_cnt_a: u16,
    /// `u16 transaction_cnt_b`
    pub(crate) transaction_cnt_b: u16,
}

const _: () = assert!(core::mem::size_of::<transaction_counter_s>() == 4);

impl Default for transaction_counter_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl transaction_counter_s {
    pub(crate) const SIZE: usize = 4;
    pub(crate) const DWORDS: usize = 1;
    pub(crate) const ZERO: Self = Self {
        transaction_cnt_a: 0,
        transaction_cnt_b: 0,
    };

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self {
            transaction_cnt_a: le_get(w, at, 2) as u16,
            transaction_cnt_b: le_get(w, at + 2, 2) as u16,
        }
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        le_put(w, at, 2, u64::from(self.transaction_cnt_a));
        le_put(w, at + 2, 2, u64::from(self.transaction_cnt_b));
    }

    /// Decode from the dwords Linux moves (`w[0]` holds bytes 0..4).
    pub(crate) fn from_words(w: &[u32]) -> Self {
        Self::from_le(w, 0)
    }

    pub(crate) fn words(&self) -> [u32; 1] {
        let mut w = [0u32; 1];
        self.put_le(&mut w, 0);
        w
    }
}

/// `struct management_status_s` (32 bytes): kept as the little-endian dwords the
/// firmware sees; every member is a [`Field`] (dword, bit shift, width)
/// taken from the gcc layout of the Linux definition.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct management_status_s(pub(crate) [u32; 8]);

const _: () = assert!(core::mem::size_of::<management_status_s>() == 32);

impl Default for management_status_s {
    fn default() -> Self {
        Self::ZERO
    }
}

impl management_status_s {
    pub(crate) const SIZE: usize = 32;
    pub(crate) const DWORDS: usize = 8;
    pub(crate) const ZERO: Self = Self([0; 8]);
    pub(crate) const MAC_ADDRESS_MAC_ADDRESS_LEN: u32 = 6;
    pub(crate) const MAC_ADDRESS_MAC_ADDRESS_STRIDE: u32 = 8; // bits
    /// `mac_address.mac_address[i]` (`u8`)
    pub(crate) const MAC_ADDRESS_MAC_ADDRESS: Field = Field::new(0, 0, 8);
    /// `vlan` (`u16`)
    pub(crate) const VLAN: Field = Field::new(1, 16, 16);
    /// `flags.enable:1` (`u32`)
    pub(crate) const FLAGS_ENABLE: Field = Field::new(2, 0, 1);
    /// `flags.rsvd:31` (`u32`)
    pub(crate) const FLAGS_RSVD: Field = Field::new(2, 1, 31);
    /// `rsvd1` (`u32`)
    pub(crate) const RSVD1: Field = Field::new(3, 0, 32);
    /// `rsvd2` (`u32`)
    pub(crate) const RSVD2: Field = Field::new(4, 0, 32);
    /// `rsvd3` (`u32`)
    pub(crate) const RSVD3: Field = Field::new(5, 0, 32);
    /// `rsvd4` (`u32`)
    pub(crate) const RSVD4: Field = Field::new(6, 0, 32);
    /// `rsvd5` (`u32`)
    pub(crate) const RSVD5: Field = Field::new(7, 0, 32);

    pub(crate) const fn get(&self, f: Field) -> u32 {
        f.get(&self.0)
    }

    pub(crate) fn set(&mut self, f: Field, v: u32) {
        f.set(&mut self.0, v)
    }

    /// Member `mac_address` (byte 0).
    pub(crate) fn mac_address(&self) -> mac_address_s {
        mac_address_s::from_le(&self.0, 0)
    }

    pub(crate) fn set_mac_address(&mut self, v: &mac_address_s) {
        v.put_le(&mut self.0, 0)
    }

    /// Decode from little-endian dwords starting at byte `at`.
    pub(crate) fn from_le(w: &[u32], at: usize) -> Self {
        Self(core::array::from_fn(|i| le_get(w, at + 4 * i, 4) as u32))
    }

    /// Encode into little-endian dwords starting at byte `at`.
    pub(crate) fn put_le(&self, w: &mut [u32], at: usize) {
        for (i, v) in self.0.iter().enumerate() {
            le_put(w, at + 4 * i, 4, u64::from(*v));
        }
    }
}

/// `struct fw_interface_out` (4096 bytes = 1024 dwords, `__packed`): Linux never builds one, it
/// addresses the shared buffer by `offsetof(struct fw_interface_out, member) / 4`.
/// Each const is that dword offset; the member types are the structs below.
#[derive(Clone, Copy, Debug)]
pub(crate) struct fw_interface_out;

impl fw_interface_out {
    pub(crate) const SIZE: usize = 4096;
    pub(crate) const DWORDS: u32 = 1024;
    /// `struct transaction_counter_s transaction_id` (1 dword)
    pub(crate) const TRANSACTION_ID: u32 = 0;
    /// `struct version_s version` (4 dwords)
    pub(crate) const VERSION: u32 = 1;
    /// `struct link_status_s link_status` (1 dword)
    pub(crate) const LINK_STATUS: u32 = 5;
    /// `struct wol_status_s wol_status` (380 dwords)
    pub(crate) const WOL_STATUS: u32 = 6;
    /// `u32 rsvd` (1 dword)
    pub(crate) const RSVD: u32 = 386;
    /// `u32 rsvd2` (1 dword)
    pub(crate) const RSVD2: u32 = 387;
    /// `struct mac_health_monitor_s mac_health_monitor` (2 dwords)
    pub(crate) const MAC_HEALTH_MONITOR: u32 = 388;
    /// `u32 rsvd3` (1 dword)
    pub(crate) const RSVD3: u32 = 390;
    /// `u32 rsvd4` (1 dword)
    pub(crate) const RSVD4: u32 = 391;
    /// `struct phy_health_monitor_s phy_health_monitor` (2 dwords)
    pub(crate) const PHY_HEALTH_MONITOR: u32 = 392;
    /// `u32 rsvd5` (1 dword)
    pub(crate) const RSVD5: u32 = 394;
    /// `u32 rsvd6` (1 dword)
    pub(crate) const RSVD6: u32 = 395;
    /// `struct cable_diag_status_s cable_diag_status` (5 dwords)
    pub(crate) const CABLE_DIAG_STATUS: u32 = 396;
    /// `u32 rsvd7` (1 dword)
    pub(crate) const RSVD7: u32 = 401;
    /// `struct device_link_caps_s device_link_caps` (1 dword)
    pub(crate) const DEVICE_LINK_CAPS: u32 = 402;
    /// `u32 rsvd8` (1 dword)
    pub(crate) const RSVD8: u32 = 403;
    /// `struct sleep_proxy_caps_s sleep_proxy_caps` (3 dwords)
    pub(crate) const SLEEP_PROXY_CAPS: u32 = 404;
    /// `u32 rsvd9` (1 dword)
    pub(crate) const RSVD9: u32 = 407;
    /// `struct lkp_link_caps_s lkp_link_caps` (1 dword)
    pub(crate) const LKP_LINK_CAPS: u32 = 408;
    /// `u32 rsvd10` (1 dword)
    pub(crate) const RSVD10: u32 = 409;
    /// `struct core_dump_s core_dump` (37 dwords)
    pub(crate) const CORE_DUMP: u32 = 410;
    /// `u32 rsvd11` (1 dword)
    pub(crate) const RSVD11: u32 = 447;
    /// `struct statistics_s stats` (29 dwords)
    pub(crate) const STATS: u32 = 448;
    /// `struct filter_caps_s filter_caps` (3 dwords)
    pub(crate) const FILTER_CAPS: u32 = 477;
    /// `struct device_caps_s device_caps` (2 dwords)
    pub(crate) const DEVICE_CAPS: u32 = 480;
    /// `u32 rsvd13` (1 dword)
    pub(crate) const RSVD13: u32 = 482;
    /// `struct management_status_s management_status` (8 dwords)
    pub(crate) const MANAGEMENT_STATUS: u32 = 483;
    /// `u32 reserve[21]` (21 dwords)
    pub(crate) const RESERVE: u32 = 491;
    pub(crate) const RESERVE_LEN: u32 = 21;
    pub(crate) const RESERVE_STRIDE: u32 = 1; // dwords
    /// `struct trace_s trace` (512 dwords)
    pub(crate) const TRACE: u32 = 512;
}
