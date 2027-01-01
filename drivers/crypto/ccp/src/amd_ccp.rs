// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013-2019 Advanced Micro Devices, Inc.
// Linux sources for portions of this file:
// - include/linux/ccp.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/linux/ccp.h
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev.h
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev-v5.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev-v5.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-ops.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-ops.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes-xts.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes-xts.c
//   Original authors: Gary R Hook, Tom Lendacky (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/sp-pci.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/sp-pci.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-15.

//! AMD CCP (Crypto Co-Processor) v5 driver.
//!
//! The CCP is a hardware crypto engine embedded in AMD SoCs alongside the
//! PSP.  Both are exposed under the same PCI device (vendor 0x1022); the
//! CCP registers live at BAR2 offset 0x0000.  The PSP driver owns the
//! mailbox registers (BAR2 >= 0x10000); this driver touches only the queue
//! range at the base of BAR2.
//!
//! ## Hardware families
//!
//! | PCI device | Parts                                   | CCP ver |
//! |------------|-----------------------------------------|---------|
//! | 0x1456     | Zen 1/2 server and desktop (with PSP v1) | v5a    |
//! | 0x1468     | Zen 1/2 server, second CCP function     | v5b     |
//! | 0x1486     | Zen 2/3 server and desktop (with PSP v2) | v5a    |
//! | 0x15DF     | Raven / Renoir / Lucienne (with PSP v3) | v5a     |
//!
//! 0x1537 is a v3 CCP (different register map) and does not bind here.
//! 0x1649, 0x1134, 0x14CA, 0x15C7, 0x17E0 and friends expose only the PSP
//! ([`PSP_PCI_TABLE`]): they bind for the sake of system sleep alone.
//!
//! Reference: Linux `drivers/crypto/ccp/sp-pci.c` `sp_pci_table`,
//! `drivers/crypto/ccp/ccp-dev.h`, `drivers/crypto/ccp/ccp-dev-v5.c`
//! (GPL-2.0-or-later, cited per NARF relicense 2026-05-20).
//!
//! ## Queue register layout (per queue i, i = 0..4)
//!
//! Queue base = BAR2 + `CMD5_Q_STATUS_INCR` × (i + 1)  = 0x1000 × (i+1)
//!
//! | Offset from queue base | Name          | Linux constant                  |
//! |------------------------|---------------|---------------------------------|
//! | 0x0000                 | Q_CONTROL     | `CMD5_Q_CONTROL_BASE`           |
//! | 0x0004                 | Q_TAIL_LO     | `CMD5_Q_TAIL_LO_BASE`           |
//! | 0x0008                 | Q_HEAD_LO     | `CMD5_Q_HEAD_LO_BASE`           |
//! | 0x000C                 | Q_INT_ENABLE  | `CMD5_Q_INT_ENABLE_BASE`        |
//! | 0x0010                 | Q_INT_STATUS  | `CMD5_Q_INTERRUPT_STATUS_BASE`  |
//! | 0x0100                 | Q_STATUS      | `CMD5_Q_STATUS_BASE`            |
//! | 0x0104                 | Q_INT_STATUS2 | `CMD5_Q_INT_STATUS_BASE`        |
//!
//! ## Command descriptor (32 bytes / 8 × u32 LE words)
//!
//! Word 0 (`dw0`): soc[0] | ioc[1] | rsvd[2] | init[3] | eom[4] |
//!                  function[19:5] | engine[23:20] | prot[24] | rsvd[31:25]
//!
//! Word 1: data length in bytes
//! Word 2: source address lo (bits 31:0)
//! Word 3: src_hi[15:0] | src_mem[17:16] | lsb_cxt_id[25:18] | rsvd[30:26] | fixed[31]
//! Word 4: dst_lo  (or sha_len_lo for SHA)
//! Word 5: dst_hi[15:0] | dst_mem[17:16] | rsvd[30:18] | fixed[31]  (or sha_len_hi for SHA)
//! Word 6: key_lo
//! Word 7: key_hi[15:0] | key_mem[17:16] | rsvd[31:18]

#![allow(dead_code)]

// ── PCI identity table ─────────────────────────────────────────────────

/// PCI vendor / device pairs whose BAR2 hosts a CCP v5 engine.
/// Matches `sp_pci_table` in Linux `sp-pci.c`.
pub const CCP_PCI_TABLE: &[(u16, u16)] = &[
    (0x1022, 0x1456), // ccpv5a + pspv1
    (0x1022, 0x1468), // ccpv5b
    (0x1022, 0x1486), // ccpv5a + pspv2
    (0x1022, 0x15DF), // ccpv5a + pspv3
];

/// The other functions of `sp_pci_table`: a PSP without a CCP.
pub const PSP_PCI_TABLE: &[(u16, u16)] = &[
    (0x1022, 0x14CA), // pspv4
    (0x1022, 0x15C7), // pspv3
    (0x1022, 0x1649), // pspv3
    (0x1022, 0x1134), // pspv5
    (0x1022, 0x17E0), // pspv5
    (0x1022, 0x156E), // pspv6
    (0x1022, 0x17D8), // pspv6
    (0x1022, 0x115A), // pspv7
];

// ── CCP BAR2 queue register layout (Linux ccp-dev.h) ──────────────────

/// Address stride between consecutive queue register blocks.
/// Queue i base = BAR2_base + `Q_STRIDE` × (i + 1).
pub const Q_STRIDE: u32 = 0x1000; // CMD5_Q_STATUS_INCR

/// Queue control register offset from queue base.
pub const Q_CONTROL: u32 = 0x0000; // CMD5_Q_CONTROL_BASE
/// Queue tail pointer (low 32 bits of DMA address) offset.
pub const Q_TAIL_LO: u32 = 0x0004; // CMD5_Q_TAIL_LO_BASE
/// Queue head pointer (low 32 bits of DMA address) offset.
pub const Q_HEAD_LO: u32 = 0x0008; // CMD5_Q_HEAD_LO_BASE
/// Queue interrupt-enable register offset.
pub const Q_INT_ENABLE: u32 = 0x000C; // CMD5_Q_INT_ENABLE_BASE
/// Queue interrupt-status register offset (written to clear bits).
pub const Q_INT_STATUS: u32 = 0x0010; // CMD5_Q_INTERRUPT_STATUS_BASE
/// Queue operational status register offset.
pub const Q_STATUS: u32 = 0x0100; // CMD5_Q_STATUS_BASE
/// Queue interrupt status (second word) offset.
pub const Q_INT_STATUS2: u32 = 0x0104; // CMD5_Q_INT_STATUS_BASE

// Control register bit masks
/// Set in Q_CONTROL to start the queue running.
pub const Q_RUN: u32 = 0x1; // CMD5_Q_RUN
/// Set in Q_CONTROL to halt the queue.
pub const Q_HALT: u32 = 0x2; // CMD5_Q_HALT
/// Bit indicating queue DMA memory is system memory (not local).
pub const Q_MEM_LOCATION: u32 = 0x4; // CMD5_Q_MEM_LOCATION

/// Number of command slots per queue ring (Linux: COMMANDS_PER_QUEUE = 16).
pub const COMMANDS_PER_QUEUE: u32 = 16;
/// Size of one command descriptor in bytes (8 × u32 = 32).
pub const DESC_SIZE_BYTES: u32 = 32;
/// Total ring buffer size in bytes for one queue.
pub const Q_RING_BYTES: u32 = COMMANDS_PER_QUEUE * DESC_SIZE_BYTES;

// Queue size field: QUEUE_SIZE_VAL = (ffs(COMMANDS_PER_QUEUE) - 2) & 0x1F
// COMMANDS_PER_QUEUE=16 → ffs=5 → 5-2=3 → QUEUE_SIZE_VAL=3
pub const QUEUE_SIZE_VAL: u32 = 3;
/// Shift to place QUEUE_SIZE_VAL into the control register (CMD5_Q_SHIFT=3).
pub const Q_SIZE_SHIFT: u32 = 3;

/// Supported-interrupt mask: completion + error (Linux SUPPORTED_INTERRUPTS).
pub const INT_COMPLETION: u32 = 0x1;
pub const INT_ERROR: u32 = 0x2;
pub const SUPPORTED_INTERRUPTS: u32 = INT_COMPLETION | INT_ERROR;

// ── Engine identifiers (Linux enum ccp_engine, ccp.h) ─────────────────

pub const ENGINE_AES: u8 = 0;
pub const ENGINE_XTS_AES_128: u8 = 1;
pub const ENGINE_DES3: u8 = 2;
pub const ENGINE_SHA: u8 = 3;
pub const ENGINE_RSA: u8 = 4;
pub const ENGINE_PASSTHRU: u8 = 5;
/// `CCP_ENGINE_ZLIB_DECOMPRESS` (no NARF user).
pub const ENGINE_ZLIB: u8 = 6;
/// `CCP_ENGINE_ECC` (after ZLIB in `enum ccp_engine`).
pub const ENGINE_ECC: u8 = 7;

// ── Memory type selectors (CCP_MEMTYPE_*, ccp-dev.h) ──────────────────

pub const MEMTYPE_SYSTEM: u8 = 0; // external system DMA
pub const MEMTYPE_SB: u8 = 1; // Secure Block (LSB key store)
pub const MEMTYPE_LOCAL: u8 = 2; // on-chip local scratch

// ── AES type / mode / action (ccp.h enums) ────────────────────────────

/// AES key-size selector field (bits[1:0] of the `type` sub-field in dw0).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AesKeySize {
    Aes128 = 0,
    Aes192 = 1,
    Aes256 = 2,
}

/// AES block-cipher mode selector (bits[12:8] of the function field in dw0).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AesMode {
    Ecb = 0,
    Cbc = 1,
    Ofb = 2,
    Cfb = 3,
    Ctr = 4,
    Cmac = 5,
    /// GHASH over AAD (`CCP_AES_GHASHAAD`, the decrypt action) or the
    /// final length block (`CCP_AES_GHASHFINAL`, the encrypt action).
    Ghash = 6,
    /// GCM's counter mode, hashing the ciphertext as it goes.
    Gctr = 7,
    Gcm = 8,
}

/// AES encrypt (1) / decrypt (0) action.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AesAction {
    Decrypt = 0,
    Encrypt = 1,
}

// ── SHA type selector (ccp.h enum ccp_sha_type) ───────────────────────

/// SHA variant (type nibble in bits[13:10] of function field).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ShaType {
    Sha1 = 1,
    Sha224 = 2,
    Sha256 = 3,
    Sha384 = 4,
    Sha512 = 5,
}

// ── Key type ──────────────────────────────────────────────────────────

/// A symmetric key: AES-128, 192, or 256.
#[derive(Copy, Clone, Debug)]
pub enum Key {
    Aes128([u8; 16]),
    Aes192([u8; 24]),
    Aes256([u8; 32]),
}

impl Key {
    fn key_size(&self) -> AesKeySize {
        match self {
            Key::Aes128(_) => AesKeySize::Aes128,
            Key::Aes192(_) => AesKeySize::Aes192,
            Key::Aes256(_) => AesKeySize::Aes256,
        }
    }
}

// ── CCP v5 command descriptor ──────────────────────────────────────────
//
// 8 × u32 LE. See Linux `struct ccp5_desc` in ccp-dev.h.
// We pack/unpack fields manually so the struct is repr(C) and the
// compiler never inserts padding — matches exactly what the hardware
// reads from the ring buffer via DMA.

/// CCP v5 hardware command descriptor (32 bytes, 8 × little-endian u32).
///
/// Bit-field layout per Linux `ccp-dev.h`:
///
/// ```text
/// dw[0]  soc[0] ioc[1] rsvd[2] init[3] eom[4]
///          function[19:5]  engine[23:20]  prot[24]  rsvd[31:25]
/// dw[1]  data length in bytes
/// dw[2]  source address lo [31:0]
/// dw[3]  src_hi[15:0] src_mem[17:16] lsb_cxt_id[25:18] rsvd[30:26] fixed[31]
/// dw[4]  dst_lo [31:0]  (or sha_len_lo for SHA)
/// dw[5]  dst_hi[15:0] dst_mem[17:16] rsvd[30:18] fixed[31]  (or sha_len_hi)
/// dw[6]  key_lo [31:0]
/// dw[7]  key_hi[15:0] key_mem[17:16] rsvd[31:18]
/// ```
#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub struct Desc {
    /// Words 0-7, stored as raw little-endian u32.
    pub dw: [u32; 8],
}

impl Desc {
    /// Build a zero descriptor.
    pub const fn new() -> Self {
        Desc { dw: [0u32; 8] }
    }

    // ── dw[0] helpers ────────────────────────────────────────────────

    /// Set the engine field (bits[23:20] of dw[0]).
    pub fn set_engine(&mut self, engine: u8) {
        self.dw[0] = (self.dw[0] & !(0xF << 20)) | (((engine as u32) & 0xF) << 20);
    }
    /// Set the function field (bits[19:5] of dw[0]).
    pub fn set_function(&mut self, func: u16) {
        self.dw[0] = (self.dw[0] & !(0x7FFF << 5)) | (((func as u32) & 0x7FFF) << 5);
    }
    /// Set `soc` (bit 0 of dw[0]).
    pub fn set_soc(&mut self, v: bool) {
        if v {
            self.dw[0] |= 1 << 0;
        } else {
            self.dw[0] &= !(1 << 0);
        }
    }
    /// Set `ioc` interrupt-on-completion (bit 1 of dw[0]).
    pub fn set_ioc(&mut self, v: bool) {
        if v {
            self.dw[0] |= 1 << 1;
        } else {
            self.dw[0] &= !(1 << 1);
        }
    }
    /// Set `init` context-load bit (bit 3 of dw[0]).
    pub fn set_init(&mut self, v: bool) {
        if v {
            self.dw[0] |= 1 << 3;
        } else {
            self.dw[0] &= !(1 << 3);
        }
    }
    /// Set `eom` end-of-message bit (bit 4 of dw[0]).
    pub fn set_eom(&mut self, v: bool) {
        if v {
            self.dw[0] |= 1 << 4;
        } else {
            self.dw[0] &= !(1 << 4);
        }
    }
    /// Read the engine field (bits[23:20] of dw[0]).
    pub fn engine(&self) -> u8 {
        ((self.dw[0] >> 20) & 0xF) as u8
    }
    /// Read the function field (bits[19:5] of dw[0]).
    pub fn function(&self) -> u16 {
        ((self.dw[0] >> 5) & 0x7FFF) as u16
    }

    // ── dw[1] — data length ──────────────────────────────────────────

    pub fn set_length(&mut self, len: u32) {
        self.dw[1] = len;
    }
    pub fn length(&self) -> u32 {
        self.dw[1]
    }

    // ── dw[2/3] — source address ─────────────────────────────────────

    pub fn set_src(&mut self, addr: u64, mem_type: u8) {
        self.dw[2] = addr as u32;
        self.dw[3] = (self.dw[3] & !(0xFFFF | (0x3 << 16)))
            | ((addr >> 32) as u32 & 0xFFFF)
            | (((mem_type as u32) & 0x3) << 16);
    }
    pub fn src_lo(&self) -> u32 {
        self.dw[2]
    }
    pub fn src_hi(&self) -> u16 {
        (self.dw[3] & 0xFFFF) as u16
    }
    pub fn src_mem(&self) -> u8 {
        ((self.dw[3] >> 16) & 0x3) as u8
    }

    /// Set LSB context ID (bits[25:18] of dw[3]).
    pub fn set_lsb_cxt_id(&mut self, id: u8) {
        self.dw[3] = (self.dw[3] & !(0xFF << 18)) | (((id as u32) & 0xFF) << 18);
    }

    // ── dw[4/5] — destination address (AES/RSA) or SHA length ────────

    pub fn set_dst(&mut self, addr: u64, mem_type: u8) {
        self.dw[4] = addr as u32;
        self.dw[5] = (self.dw[5] & !(0xFFFF | (0x3 << 16)))
            | ((addr >> 32) as u32 & 0xFFFF)
            | (((mem_type as u32) & 0x3) << 16);
    }
    pub fn dst_lo(&self) -> u32 {
        self.dw[4]
    }
    pub fn dst_hi(&self) -> u16 {
        (self.dw[5] & 0xFFFF) as u16
    }
    pub fn dst_mem(&self) -> u8 {
        ((self.dw[5] >> 16) & 0x3) as u8
    }

    /// Set SHA message-length in bits (64-bit; split across dw[4] lo and dw[5] hi).
    pub fn set_sha_msg_bits(&mut self, msg_bits: u64) {
        self.dw[4] = msg_bits as u32;
        self.dw[5] = (msg_bits >> 32) as u32;
    }

    // ── dw[6/7] — key address ────────────────────────────────────────

    pub fn set_key(&mut self, addr: u64, mem_type: u8) {
        self.dw[6] = addr as u32;
        self.dw[7] = (self.dw[7] & !(0xFFFF | (0x3 << 16)))
            | ((addr >> 32) as u32 & 0xFFFF)
            | (((mem_type as u32) & 0x3) << 16);
    }
    pub fn key_lo(&self) -> u32 {
        self.dw[6]
    }
    pub fn key_hi(&self) -> u16 {
        (self.dw[7] & 0xFFFF) as u16
    }
    pub fn key_mem(&self) -> u8 {
        ((self.dw[7] >> 16) & 0x3) as u8
    }
}

// ── AES function-field encoder (dw[0] bits[19:5]) ─────────────────────
//
// AES sub-fields (Linux `union ccp_function aes`):
//   bits[6:0]  = size (CBC block counter; 0 for most modes)
//   bit[7]     = encrypt (1) / decrypt (0)
//   bits[12:8] = mode (ECB=0, CBC=1, CTR=4, ...)
//   bits[14:13]= type (128=0, 192=1, 256=2)

/// Encode the 15-bit function word for an AES descriptor.
#[inline]
pub fn aes_function(key_size: AesKeySize, mode: AesMode, action: AesAction) -> u16 {
    let size: u16 = 0; // block size counter; 0 for CBC/ECB/CTR
    let encrypt: u16 = action as u16; // bit 7
    let mode_val: u16 = mode as u16; // bits[12:8]
    let type_val: u16 = key_size as u16; // bits[14:13]
    (size & 0x7F) | (encrypt << 7) | (mode_val << 8) | (type_val << 13)
}

/// XTS data-unit size selector (`enum ccp_xts_aes_unit_size`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum XtsUnit {
    U16 = 0,
    U512 = 1,
    U1024 = 2,
    U2048 = 3,
    U4096 = 4,
}

impl XtsUnit {
    /// The unit for a request of exactly `len` bytes, if the engine
    /// has one (`xts_unit_sizes` in `ccp-crypto-aes-xts.c`).
    pub fn for_len(len: usize) -> Option<Self> {
        Some(match len {
            16 => XtsUnit::U16,
            512 => XtsUnit::U512,
            1024 => XtsUnit::U1024,
            2048 => XtsUnit::U2048,
            4096 => XtsUnit::U4096,
            _ => return None,
        })
    }

    /// Bytes per unit.
    pub fn bytes(self) -> usize {
        match self {
            XtsUnit::U16 => 16,
            XtsUnit::U512 => 512,
            XtsUnit::U1024 => 1024,
            XtsUnit::U2048 => 2048,
            XtsUnit::U4096 => 4096,
        }
    }
}

/// Function word for an XTS-AES descriptor (`ccp_function.aes_xts`:
/// size = unit selector in bits[6:0], encrypt in bit 7, type in
/// bits[14:13]; only AES-128 and AES-256).
#[inline]
pub fn xts_function(key_size: AesKeySize, action: AesAction, unit: XtsUnit) -> u16 {
    (unit as u16 & 0x7f) | ((action as u16) << 7) | ((key_size as u16) << 13)
}

/// 3DES mode (`enum ccp_des3_mode`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Des3Mode {
    Ecb = 0,
    Cbc = 1,
    Cfb = 2,
}

/// `CCP_DES3_TYPE_168`: three-key TDEA, the only type.
pub const DES3_TYPE_168: u16 = 1;

/// Function word for a 3DES descriptor (`ccp_function.des3`: encrypt
/// in bit 7, mode in bits[12:8], type in bits[14:13]).
#[inline]
pub fn des3_function(mode: Des3Mode, action: AesAction) -> u16 {
    ((action as u16) << 7) | ((mode as u16) << 8) | (DES3_TYPE_168 << 13)
}

/// Encode the 15-bit function word for a SHA descriptor.
/// SHA sub-fields (Linux `union ccp_function sha`):
///   bits[13:10] = type (SHA-1=1, SHA-256=3, ...)
#[inline]
pub fn sha_function(sha_type: ShaType) -> u16 {
    ((sha_type as u16) & 0xF) << 10
}

// ── Queue ring-index arithmetic ────────────────────────────────────────

/// Advance a ring index by 1, wrapping at `COMMANDS_PER_QUEUE`.
#[inline]
pub fn ring_next(idx: u32) -> u32 {
    (idx + 1) % COMMANDS_PER_QUEUE
}

// ── Queue register address helpers ────────────────────────────────────

/// Compute the BAR2 byte-offset of a queue-n register.
///
/// `queue_n` is 0-based (kernel uses queue 0).
#[inline]
pub fn queue_reg(queue_n: u32, reg_offset: u32) -> u32 {
    Q_STRIDE * (queue_n + 1) + reg_offset
}

// ── MMIO trait ────────────────────────────────────────────────────────

/// Caller-supplied MMIO accessor into CCP BAR2.
///
/// The real implementation maps BAR2 and does MMIO reads/writes.
/// Tests plug a `FakeMmio` backed by an array.
pub trait CcpMmio {
    fn read(&mut self, bar2_offset: u32) -> u32;
    fn write(&mut self, bar2_offset: u32, val: u32);
}

// ── Error type ────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CcpError {
    /// Hardware did not clear the busy bit within the poll budget.
    Timeout,
    /// Q_STATUS error bits were set after the command completed.
    HardwareError(u32),
    /// Caller supplied a data buffer length that is not block-aligned.
    UnalignedLength,
    /// IV was required but not supplied (or wrong length).
    BadIv,
    /// Key supplied does not match the declared mode.
    BadKey,
    /// Caller-supplied key/modulus/exponent exceeds maximum supported size.
    InvalidKeySize,
    /// No LSB slot is available (pool exhausted).
    LsbExhausted,
    /// ECC input parameter is out of range or missing.
    BadEccParam,
    /// The ECC engine finished without its success flag: the result
    /// is the point at infinity or an operand was invalid.
    EccFailed,
    /// The device's command list is full and the request may not wait
    /// in the backlog (`ccp_enqueue_cmd` without `CCP_CMD_MAY_BACKLOG`,
    /// `-ENOSPC`).
    QueueFull,
    /// The device is being removed; the request was not run.
    Stopped,
    /// An authentication tag did not match (`-EBADMSG`).
    AuthFailed,
}

// The register map, buffer layout and identity below moved here from
// `ccp.rs` so the loadable module's engine (`engine.rs`) shares them.

// ── Global (non-queue) registers, Linux ccp-dev.h ───────────────────

/// Available-queue bitmap (`Q_MASK_REG`).
pub const Q_MASK_REG: u32 = 0x000;
/// v5b queue mask (`CMD5_QUEUE_MASK_OFFSET`).
pub const CMD5_QUEUE_MASK: u32 = 0x00;
/// `CMD5_QUEUE_PRIO_OFFSET`.
pub const CMD5_QUEUE_PRIO: u32 = 0x04;
/// `CMD5_REQID_CONFIG_OFFSET`.
pub const CMD5_REQID_CONFIG: u32 = 0x08;
/// `TRNG_OUT_REG`.
pub const TRNG_OUT_REG: u32 = 0x0c;
/// `CMD5_CMD_TIMEOUT_OFFSET`.
pub const CMD5_CMD_TIMEOUT: u32 = 0x10;
/// `LSB_PUBLIC_MASK_LO_OFFSET`.
pub const LSB_PUBLIC_MASK_LO: u32 = 0x18;
/// `LSB_PUBLIC_MASK_HI_OFFSET`.
pub const LSB_PUBLIC_MASK_HI: u32 = 0x1c;
/// `LSB_PRIVATE_MASK_LO_OFFSET`.
pub const LSB_PRIVATE_MASK_LO: u32 = 0x20;
/// `LSB_PRIVATE_MASK_HI_OFFSET`.
pub const LSB_PRIVATE_MASK_HI: u32 = 0x24;
/// `CMD5_CONFIG_0_OFFSET`.
pub const CMD5_CONFIG_0: u32 = 0x6000;
/// `CMD5_TRNG_CTL_OFFSET`.
pub const CMD5_TRNG_CTL: u32 = 0x6008;
/// `CMD5_AES_MASK_OFFSET`.
pub const CMD5_AES_MASK: u32 = 0x6010;
/// `CMD5_CLK_GATE_CTL_OFFSET`.
pub const CMD5_CLK_GATE_CTL: u32 = 0x603c;

/// Hardware queues a v5 CCP can expose (`MAX_HW_QUEUES`).
pub const MAX_HW_QUEUES: u32 = 5;
/// LSB regions (`MAX_LSB_CNT`).
pub const MAX_LSB_CNT: u32 = 8;
/// Bits per LSB region in the access masks (`LSB_REGION_WIDTH`).
pub const LSB_REGION_WIDTH: u32 = 5;
/// Error code field of `Q_STATUS` (`CMD_Q_ERROR`).
pub const Q_STATUS_ERROR_MASK: u32 = 0x3f;
/// Requests that may wait for a command queue before further ones
/// go to the backlog (`MAX_CMD_QLEN`).
pub const MAX_CMD_QLEN: usize = 100;

/// Passthrough byte swap: none (`CCP_PASSTHRU_BYTESWAP_NOOP`).
pub const BYTESWAP_NOOP: u8 = 0;
/// Passthrough byte swap within each 32-byte unit
/// (`CCP_PASSTHRU_BYTESWAP_256BIT`).
pub const BYTESWAP_256BIT: u8 = 2;

/// Address bits the descriptors carry (32 low + 16 high); Linux
/// sets a 48-bit DMA mask in `sp_pci_probe`.
pub const DMA_MASK: u64 = (1u64 << 48) - 1;
/// Bounce buffer for request data, one per command queue.
pub const BOUNCE_BYTES: usize = 64 * 1024;

/// Staging buffer layout (bytes): keys, context loads, context
/// read-back, a zero area the scrub copies from, and room for small
/// operands (GCM's length block, CMAC's subkey context).
pub(crate) const ST_KEY: usize = 0;
pub(crate) const ST_CTX: usize = 64;
pub(crate) const ST_OUT: usize = 128;
pub(crate) const ST_ZERO: usize = 256;
pub(crate) const ST_MISC: usize = 512;
pub(crate) const STAGE_BYTES: usize = 1024;
/// LSB slots a flow may leave key material in: the key pair and the
/// context pair at the start of the queue's region.
pub(crate) const SCRUB_SLOTS: u32 = 4;

/// The BAR holding the CCP and PSP registers (`dev_vdata[].bar`).
pub const CCP_BAR: u8 = 2;
/// Bytes of BAR2 this driver touches (queue blocks up to queue 4 and
/// the 0x6000 configuration block).
pub const CCP_REG_SPAN: u64 = 0x7000;

// ── Device identity ─────────────────────────────────────────────────

/// Which v5 programming model a part needs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Variant {
    /// `ccpv5a`: shares the function with the PSP; firmware has
    /// configured the queues and LSB masks.
    V5a,
    /// `ccpv5b`: the second CCP on Zen 1 server parts, which the host
    /// configures itself (`ccp5other_config`).
    V5b,
}

/// The v5 variant behind an AMD device ID, per `sp_pci_table`.
pub fn variant_for(device_id: u16) -> Option<Variant> {
    match device_id {
        0x1456 | 0x1486 | 0x15DF => Some(Variant::V5a),
        0x1468 => Some(Variant::V5b),
        _ => None,
    }
}

/// LSB regions queue `q` may use, as a bitmask over regions
/// (`ccp_find_lsb_regions`: region 0 is never handed out).
pub fn lsb_regions_for(queue: u32, status: u64) -> u32 {
    let q_mask = 1u64 << queue;
    let mut status = status;
    let mut out = 0u32;
    for j in 1..MAX_LSB_CNT {
        if status & q_mask != 0 {
            out |= 1 << j;
        }
        status >>= LSB_REGION_WIDTH;
    }
    out
}

/// Where a passthrough operand lives.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Loc {
    /// System memory at a bus address.
    Sys(u64),
    /// LSB slot index (byte address `slot * 32`).
    Sb(u32),
}

impl Loc {
    pub(crate) fn set_src(self, d: &mut Desc) {
        match self {
            Loc::Sys(a) => d.set_src(a, MEMTYPE_SYSTEM),
            Loc::Sb(s) => d.set_src(u64::from(s * LSB_ITEM_BYTES), MEMTYPE_SB),
        }
    }
    pub(crate) fn set_dst(self, d: &mut Desc) {
        match self {
            Loc::Sys(a) => d.set_dst(a, MEMTYPE_SYSTEM),
            Loc::Sb(s) => d.set_dst(u64::from(s * LSB_ITEM_BYTES), MEMTYPE_SB),
        }
    }
}

// ── LSB (Local Storage Block) allocator ──────────────────────────────
//
// CCP v5: 8 LSBs × 16 items × 32 bytes per item.
// Linux constants: MAX_LSB_CNT=8, LSB_SIZE=16, LSB_ITEM_SIZE=32.
// Reference: ccp_lsb_alloc / ccp_lsb_free in ccp-dev-v5.c (GPL-2.0-or-later).
//
// NARF uses a flat 128-slot bitmap rather than Linux's per-queue private/shared
// split.  Slot n maps to hardware byte address n * LSB_ITEM_BYTES.

/// Number of LSB banks (MAX_LSB_CNT in Linux ccp-dev.h).
pub const LSB_COUNT: usize = 8;
/// Items per LSB bank (LSB_SIZE).
pub const LSB_ITEMS_PER_BANK: usize = 16;
/// Byte size of one LSB slot (LSB_ITEM_SIZE).
pub const LSB_ITEM_BYTES: u32 = 32;
/// Total 32-byte slots across all LSBs.
pub const LSB_TOTAL_SLOTS: usize = LSB_COUNT * LSB_ITEMS_PER_BANK; // 128

/// Flat 128-slot bitmap allocator over the CCP LSB address space.
///
/// Each allocated unit is one 32-byte slot.  Hardware byte address of
/// slot `n` is `n * LSB_ITEM_BYTES`.  The struct is `no_std`-compatible
/// with no heap allocation.
#[derive(Debug)]
pub struct LsbPool {
    /// 128-bit bitmap packed into two u64: bit i set means slot i is in use.
    map: [u64; 2],
}

impl Default for LsbPool {
    fn default() -> Self {
        Self::new()
    }
}

impl LsbPool {
    /// Create an empty pool (all 128 slots free).
    pub const fn new() -> Self {
        LsbPool { map: [0u64; 2] }
    }

    /// Allocate one 32-byte slot.  Returns `Some(slot_index)` or `None`.
    pub fn alloc(&mut self) -> Option<u32> {
        for word in 0..2usize {
            let w = self.map[word];
            if w != u64::MAX {
                let bit = w.trailing_ones() as usize;
                self.map[word] |= 1u64 << bit;
                return Some((word * 64 + bit) as u32);
            }
        }
        None
    }

    /// Free a previously allocated slot.
    pub fn free(&mut self, slot: u32) {
        let slot = slot as usize;
        if slot >= LSB_TOTAL_SLOTS {
            return;
        }
        self.map[slot / 64] &= !(1u64 << (slot % 64));
    }

    /// Return `true` if `slot` is currently allocated.
    pub fn is_allocated(&self, slot: u32) -> bool {
        let slot = slot as usize;
        if slot >= LSB_TOTAL_SLOTS {
            return false;
        }
        (self.map[slot / 64] >> (slot % 64)) & 1 == 1
    }

    /// Number of free slots remaining.
    pub fn free_count(&self) -> u32 {
        let used: u32 = self.map.iter().map(|w| w.count_ones()).sum();
        LSB_TOTAL_SLOTS as u32 - used
    }
}

// ── Passthru descriptor (system memory → LSB) ────────────────────────
//
// Linux: ccp5_perform_passthru in ccp-dev-v5.c (GPL-2.0-or-later).
// Copies up to LSB_ITEM_BYTES bytes from DMA to one LSB slot.

/// Encode the PASSTHRU function word.
/// Linux union ccp_function .pt: bits[1:0]=byteswap, bits[4:2]=bitwise.
/// NOOP values: byteswap=0, bitwise=0.
#[inline]
pub fn passthru_function(byteswap: u8, bitwise: u8) -> u16 {
    ((byteswap as u16) & 0x3) | (((bitwise as u16) & 0x7) << 2)
}

/// Submit a PASSTHRU descriptor to copy data from system memory into LSB.
///
/// `byte_count` must be > 0 and <= `LSB_ITEM_BYTES` (32).
/// `lsb_slot` is a slot index; hardware address = `lsb_slot * 32`.
pub fn passthru_to_lsb<M: CcpMmio>(
    mmio: &mut M,
    src_phys: u64,
    lsb_slot: u32,
    byte_count: u32,
    ring: &mut CmdRing<'_>,
) -> Result<(), CcpError> {
    if byte_count == 0 || byte_count > LSB_ITEM_BYTES {
        return Err(CcpError::InvalidKeySize);
    }
    let dst_addr = (lsb_slot * LSB_ITEM_BYTES) as u64;
    let mut desc = Desc::new();
    desc.set_engine(ENGINE_PASSTHRU);
    desc.set_function(passthru_function(0, 0));
    desc.set_ioc(true);
    desc.set_eom(true);
    desc.set_length(byte_count);
    desc.set_src(src_phys, MEMTYPE_SYSTEM);
    desc.set_dst(dst_addr, MEMTYPE_SB);
    submit_desc(mmio, 0, &desc, ring)
}

// ── RSA constants and function encoder ───────────────────────────────
//
// Reference: ccp_run_rsa_cmd + ccp5_perform_rsa in Linux
// drivers/crypto/ccp/{ccp-ops.c,ccp-dev-v5.c} (GPL-2.0-or-later).
//
// CCP v5 RSA function field (union ccp_function .rsa, bits[14:0]):
//   bits[2:0]  = mode (0 = MODEXP, only supported mode)
//   bits[14:3] = (key_size_bits + 7) / 8  [modulus byte count]
//
// Buffer sizing:
//   o_len = 32 * ceil(key_bits / 256)     [output / modulus / exp buf]
//   i_len = 2 * o_len                     [src = [mod | msg], both LE]

/// RSA mode: modular exponentiation (only mode on CCP hardware).
pub const RSA_MODE_MODEXP: u16 = 0;

/// Maximum RSA key size in bits supported by CCP v5 (CCP5_RSA_MAX_WIDTH=16384).
pub const RSA_MAX_BITS: u32 = 16384;

/// Round key_size_bits up to a 256-bit (32-byte) boundary; return byte count.
/// Matches Linux: `o_len = 32 * ((rsa->key_size + 255) / 256)`.
#[inline]
pub fn rsa_o_len(key_size_bits: u32) -> u32 {
    32 * key_size_bits.div_ceil(256)
}

/// Encode the RSA function word for a given key size.
/// Matches Linux: `CCP_RSA_SIZE(&function) = (op->u.rsa.mod_size + 7) >> 3`.
#[inline]
pub fn rsa_function(key_size_bits: u32) -> u16 {
    let byte_len = key_size_bits.div_ceil(8);
    RSA_MODE_MODEXP | ((byte_len as u16) << 3)
}

// ── RSA public API ────────────────────────────────────────────────────

/// Submit a CCP_ENGINE_RSA modular-exponentiation descriptor.
///
/// The caller must pre-fill three DMA-coherent buffers:
/// - `src_phys`  : `i_len = 2*o_len` bytes — `[LE_modulus | LE_message]`
/// - `dst_phys`  : `o_len` bytes — result written here by hardware
/// - `exp_phys`  : `o_len` bytes — little-endian exponent
///
/// Big-endian → little-endian reversal must be performed by the caller.
/// On success the hardware writes the result to `dst_phys`.
pub fn rsa_modexp_submit<M: CcpMmio>(
    mmio: &mut M,
    key_size_bits: u32,
    src_phys: u64,
    dst_phys: u64,
    exp_phys: u64,
    ring: &mut CmdRing<'_>,
) -> Result<(), CcpError> {
    if key_size_bits == 0 || key_size_bits > RSA_MAX_BITS {
        return Err(CcpError::InvalidKeySize);
    }
    let o_len = rsa_o_len(key_size_bits);
    let i_len = o_len * 2;
    let func = rsa_function(key_size_bits);
    let mut desc = Desc::new();
    desc.set_engine(ENGINE_RSA);
    desc.set_function(func);
    desc.set_ioc(true);
    desc.set_init(false);
    desc.set_eom(true);
    desc.set_length(i_len);
    desc.set_src(src_phys, MEMTYPE_SYSTEM);
    desc.set_dst(dst_phys, MEMTYPE_SYSTEM);
    desc.set_key(exp_phys, MEMTYPE_SYSTEM);
    submit_desc(mmio, 0, &desc, ring)
}

// ── ECC constants ─────────────────────────────────────────────────────
//
// Reference: ccp.h enum ccp_ecc_function, ccp-dev.h CCP_ECC_*, and
// ccp_run_ecc_pm_cmd + ccp5_perform_ecc in Linux
// drivers/crypto/ccp/{ccp-ops.c,ccp-dev-v5.c} (GPL-2.0-or-later).
//
// CCP ECC function codes live in union ccp_function .ecc.mode, bits
// [14:12] of the function word (after size[9:0] and type[11:10]):
//   MMUL=0, MADD=1, MINV=2, PADD=3, PMUL=4, PDBL=5
//
// PMUL (point multiplication) is used for ECDH scalar * base-point.
//
// PMUL input buffer (CCP_ECC_SRC_BUF_SIZE=448 = 7 * 64):
//   slot 0: modulus p     (48 bytes LE in 64-byte slot)
//   slot 1: P.x           (48 bytes LE in 64-byte slot)
//   slot 2: P.y           (48 bytes LE in 64-byte slot)
//   slot 3: P.z = 0x01   (1 byte at offset 0, rest zero)
//   slot 4: domain_a      (48 bytes LE in 64-byte slot)
//   slot 5: scalar k      (48 bytes LE in 64-byte slot)
//   slot 6: (zero padding)
//
// PMUL output buffer (CCP_ECC_DST_BUF_SIZE=192 = 3 * 64):
//   slot 0: R.x (LE)
//   slot 1: R.y (LE)
//   flags — CCP_ECC_RESULT_SUCCESS (0x0001) as a 16-bit LE word at
//   byte 60 of the buffer (inside R.x's slot, past its 48 bytes)

/// ECC function code: point multiplication (ECDH compute-shared-secret).
pub const ECC_FUNC_PMUL: u16 = 4; // CCP_ECC_FUNCTION_PMUL_384BIT
/// ECC function code: point addition.
pub const ECC_FUNC_PADD: u16 = 3; // CCP_ECC_FUNCTION_PADD_384BIT
/// ECC function code: point doubling.
pub const ECC_FUNC_PDBL: u16 = 5; // CCP_ECC_FUNCTION_PDBL_384BIT
/// ECC function code: modular multiplication.
pub const ECC_FUNC_MMUL: u16 = 0; // CCP_ECC_FUNCTION_MMUL_384BIT
/// ECC function code: modular addition.
pub const ECC_FUNC_MADD: u16 = 1; // CCP_ECC_FUNCTION_MADD_384BIT
/// ECC function code: modular inverse.
pub const ECC_FUNC_MINV: u16 = 2; // CCP_ECC_FUNCTION_MINV_384BIT

/// Bytes per ECC operand slot (CCP_ECC_OPERAND_SIZE=64).
pub const ECC_OPERAND_SIZE: usize = 64;
/// Total source buffer size for ECC point operations (CCP_ECC_SRC_BUF_SIZE=448).
pub const ECC_SRC_BUF_SIZE: usize = 448;
/// Total destination buffer size for ECC point operations (CCP_ECC_DST_BUF_SIZE=192).
pub const ECC_DST_BUF_SIZE: usize = 192;
/// Byte offset of the 16-bit result-flags field in the dst buffer (CCP_ECC_RESULT_OFFSET=60).
pub const ECC_RESULT_OFFSET: usize = 60;
/// Result flag bit: operation succeeded (CCP_ECC_RESULT_SUCCESS=0x0001).
pub const ECC_RESULT_SUCCESS: u16 = 0x0001;
/// Maximum ECC field size in bytes — 384 bits (CCP_ECC_MODULUS_BYTES=48).
pub const ECC_MODULUS_BYTES: usize = 48;

/// Encode the ECC function field: `ccp_function.ecc.mode`, bits
/// [14:12] (`ccp5_perform_ecc` sets nothing else).
#[inline]
pub fn ecc_function(mode: u16) -> u16 {
    (mode & 0x7) << 12
}

// ── ECC public API ────────────────────────────────────────────────────

/// Submit a CCP_ENGINE_ECC point-operation descriptor.
///
/// `ecc_mode` is one of `ECC_FUNC_PMUL`, `ECC_FUNC_PADD`, etc.
/// `src_phys` points to a 448-byte input buffer (pre-built by caller).
/// `dst_phys` points to a 192-byte output buffer.
pub fn ecc_point_op_submit<M: CcpMmio>(
    mmio: &mut M,
    ecc_mode: u16,
    src_phys: u64,
    src_len: u32,
    dst_phys: u64,
    ring: &mut CmdRing<'_>,
) -> Result<(), CcpError> {
    let func = ecc_function(ecc_mode);
    let mut desc = Desc::new();
    desc.set_engine(ENGINE_ECC);
    desc.set_function(func);
    desc.set_ioc(true);
    desc.set_init(false);
    desc.set_eom(true);
    desc.set_length(src_len);
    desc.set_src(src_phys, MEMTYPE_SYSTEM);
    desc.set_dst(dst_phys, MEMTYPE_SYSTEM);
    submit_desc(mmio, 0, &desc, ring)
}

// ── NIST P-256 / P-384 curve parameters (FIPS 186-4) ─────────────────

/// NIST P-256 prime p (big-endian).
pub const P256_P_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// NIST P-256 curve parameter a = p - 3 (big-endian).
pub const P256_A_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfc,
];

/// NIST P-384 prime p (big-endian).
pub const P384_P_BE: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];

/// NIST P-384 curve parameter a (big-endian).
pub const P384_A_BE: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xfc,
];

// ── ECC buffer helpers ────────────────────────────────────────────────

/// Copy a big-endian slice into a 64-byte LE operand slot, zero-padded.
fn write_ecc_operand_le(buf: &mut [u8; ECC_OPERAND_SIZE], src_be: &[u8]) {
    buf.fill(0);
    let n = src_be.len().min(ECC_MODULUS_BYTES);
    for (i, &b) in src_be[..n].iter().rev().enumerate() {
        buf[i] = b;
    }
}

/// Build the 448-byte PMUL source buffer for an ECC point multiplication.
///
/// All operands are supplied big-endian and converted to LE internally.
/// Layout: `[p | P.x | P.y | P.z=1 | domain_a | scalar_k | padding]`
pub fn build_ecc_pmul_src(
    p_be: &[u8],
    px_be: &[u8],
    py_be: &[u8],
    a_be: &[u8],
    k_be: &[u8],
) -> [u8; ECC_SRC_BUF_SIZE] {
    let mut buf = [0u8; ECC_SRC_BUF_SIZE];
    macro_rules! put {
        ($idx:expr, $src:expr) => {{
            let mut slot = [0u8; ECC_OPERAND_SIZE];
            write_ecc_operand_le(&mut slot, $src);
            buf[$idx * ECC_OPERAND_SIZE..($idx + 1) * ECC_OPERAND_SIZE].copy_from_slice(&slot);
        }};
    }
    put!(0, p_be);
    put!(1, px_be);
    put!(2, py_be);
    buf[3 * ECC_OPERAND_SIZE] = 0x01; // P.z = 1 (affine projective)
    put!(4, a_be);
    put!(5, k_be);
    // slot 6 stays zero (padding)
    buf
}

/// Extract X and Y coordinates from a 192-byte ECC result buffer.
///
/// Returns `(x_le[64], y_le[64])` where each is hardware LE.
/// Caller reverses bytes to obtain big-endian coordinates.
pub fn parse_ecc_pmul_dst(
    dst: &[u8; ECC_DST_BUF_SIZE],
) -> ([u8; ECC_OPERAND_SIZE], [u8; ECC_OPERAND_SIZE]) {
    let mut x = [0u8; ECC_OPERAND_SIZE];
    let mut y = [0u8; ECC_OPERAND_SIZE];
    x.copy_from_slice(&dst[0..ECC_OPERAND_SIZE]);
    y.copy_from_slice(&dst[ECC_OPERAND_SIZE..2 * ECC_OPERAND_SIZE]);
    (x, y)
}

/// Check the ECC result flags at byte offset 60 of the 192-byte dst buffer.
/// Returns `true` if bit 0 (CCP_ECC_RESULT_SUCCESS) is set.
pub fn ecc_result_ok(dst: &[u8; ECC_DST_BUF_SIZE]) -> bool {
    let flags = (dst[ECC_RESULT_OFFSET] as u16) | ((dst[ECC_RESULT_OFFSET + 1] as u16) << 8);
    (flags & ECC_RESULT_SUCCESS) != 0
}

// ── Simple blocking submit ────────────────────────────────────────────
//
// NARF does not yet have an async DMA layer.  We submit one descriptor
// to queue 0, set IOC, and spin-poll Q_INT_STATUS until the completion
// bit fires.  Suitable for early-boot / single-core bringup; a proper
// async path can replace this later without changing the descriptor API.

/// Maximum poll iterations before we declare timeout.
/// At ~1 ns/iteration (MMIO round-trip) this is about 5 ms.
pub const POLL_BUDGET: u32 = 5_000_000;

/// Borrowed view of a caller-managed CCP command-queue ring.
///
/// The three fields always travel together: the ring slot buffer, the
/// current tail index into it, and the physical (DMA) base address the
/// hardware reads descriptors from.  Bundling them keeps the submit-API
/// signatures small and ties the tail index to its backing buffer.
///
/// On real hardware `buf` is the kernel VA of the DMA-coherent allocation
/// whose physical base is `phys`.  For tests `phys = 0` is acceptable.
#[derive(Debug)]
pub struct CmdRing<'a> {
    /// Ring slot buffer: 16 descriptors × 8 words = 128 u32.
    pub buf: &'a mut [u32; 128],
    /// Current tail index (0..16); updated on successful submission.
    pub tail: &'a mut u32,
    /// Physical base address of the ring as seen by the hardware.
    pub phys: u64,
}

/// Submit one 32-byte descriptor to queue 0 and spin until complete.
///
/// The caller fills `desc` with the fully-formed descriptor.  This
/// function writes it to the ring at the current tail, advances tail,
/// kicks Q_RUN, then polls Q_INT_STATUS bit 0 (INT_COMPLETION).
///
/// `ring.buf` is a caller-managed 512-byte (16 × 32) buffer at the
/// physical address `ring.phys`.  `ring.tail` is updated on successful
/// submission.  See [`CmdRing`] for the full contract.
pub fn submit_desc<M: CcpMmio>(
    mmio: &mut M,
    queue_n: u32,
    desc: &Desc,
    ring: &mut CmdRing<'_>,
) -> Result<(), CcpError> {
    // Write descriptor words into the ring buffer at the current tail.
    let slot = *ring.tail as usize * 8;
    for (i, &w) in desc.dw.iter().enumerate() {
        ring.buf[slot + i] = w;
    }

    // Advance tail, compute new DMA address, write to Q_TAIL_LO.
    let old_tail = *ring.tail;
    *ring.tail = ring_next(old_tail);
    let new_tail_phys = ring.phys + (*ring.tail as u64 * DESC_SIZE_BYTES as u64);
    mmio.write(queue_reg(queue_n, Q_TAIL_LO), new_tail_phys as u32);

    // Kick the queue.
    let ctrl_off = queue_reg(queue_n, Q_CONTROL);
    let ctrl = mmio.read(ctrl_off);
    mmio.write(ctrl_off, ctrl | Q_RUN);

    // Poll INT_STATUS for completion (bit 0) or error (bit 1).
    let int_off = queue_reg(queue_n, Q_INT_STATUS);
    for _ in 0..POLL_BUDGET {
        let v = mmio.read(int_off);
        if v & INT_ERROR != 0 {
            // Clear by writing back.
            mmio.write(int_off, v);
            let status = mmio.read(queue_reg(queue_n, Q_STATUS));
            return Err(CcpError::HardwareError(status));
        }
        if v & INT_COMPLETION != 0 {
            mmio.write(int_off, v); // clear
            return Ok(());
        }
    }
    Err(CcpError::Timeout)
}

// ── Public API ────────────────────────────────────────────────────────

// The AES and SHA paths (key and context in the LSB, chained
// commands through a bounce buffer) live in `ccp.rs`.

/// Software SHA-256 fallback — pure Rust, no CCP.
///
/// Used when CCP is not available (e.g. boot before probe, or test).
/// This is the `sha256()` public API entry point documented in the spec.
/// The constant arrays are taken from FIPS 180-4.
pub fn sha256_soft(data: &[u8]) -> [u8; 32] {
    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let bit_len = (data.len() as u64) * 8;

    // Build padded message: append 0x80, zero bytes, then 8-byte big-endian bit length.
    // We need (data.len + 1 + pad_len + 8) % 64 == 0, i.e.
    // (data.len + 1 + pad_len) % 64 == 56, i.e. pad_len = (55 - data.len % 64) % 64.
    let pad_len = (55usize.wrapping_sub(data.len() % 64)) % 64;
    // Total padded length is always a multiple of 64.
    let total = data.len() + 1 + pad_len + 8;

    // We avoid heap allocation: work chunk-by-chunk over the virtual message.
    // Represent the padded message as a virtual buffer.
    let full_blocks = total / 64;

    let mut h = H0;

    for blk in 0..full_blocks {
        let mut w = [0u32; 64];
        // Fill 16 message words for this block.
        for (i, word) in w.iter_mut().enumerate().take(16) {
            let byte_off = blk * 64 + i * 4;
            let get = |off: usize| -> u8 {
                if off < data.len() {
                    data[off]
                } else if off == data.len() {
                    0x80
                } else if off >= total - 8 {
                    let bit_off = off - (total - 8);
                    ((bit_len >> (56 - bit_off * 8)) & 0xFF) as u8
                } else {
                    0x00
                }
            };
            *word = ((get(byte_off) as u32) << 24)
                | ((get(byte_off + 1) as u32) << 16)
                | ((get(byte_off + 2) as u32) << 8)
                | (get(byte_off + 3) as u32);
        }
        // Message schedule expansion.
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        // Compression.
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] =
            [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// SHA-256 public API: delegates to CCP if available, software fallback otherwise.
///
/// Always software. Offloaded hashing goes through the crypto API
/// (`narf_crypto::api::alloc_hash`), which picks the CCP when one
/// registered and passed its self-test.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_soft(data)
}

// The register-map fake and the smokes over it (built-in kernel-test
// builds; a `.ko` carries no tests).
#[cfg(feature = "builtin")]
#[path = "amd_ccp_smokes.rs"]
mod smokes;
#[cfg(feature = "builtin")]
pub use smokes::test_support;
