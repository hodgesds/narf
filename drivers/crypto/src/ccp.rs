// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD CCP v5 bound as a device: queue bring-up, the AES / SHA /
//! passthrough command flows, and the three consumers that make the
//! engine useful — the crypto API ([`register_algs`]), the DMA engine
//! ([`register_dma`]) and the PCI probe ([`register_pci_driver`]).
//!
//! The register layout and descriptor encoding live in
//! [`crate::amd_ccp`]; this module follows Linux's v5 driver for what
//! to put in them:
//!
//! - bring-up is `ccp5_config` / `ccp5other_config` + `ccp5_init`
//!   (`drivers/crypto/ccp/ccp-dev-v5.c`): queue mask, LSB (local
//!   storage block) private → public mask copy, ring base in
//!   `TAIL_LO` / `HEAD_LO` with the high address bits and the ring
//!   size in the queue control word;
//! - commands are `ccp5_do_cmd`: write the descriptor at the ring
//!   index, move the tail, set `Q_RUN`, wait, and on error move the
//!   head to the tail to flush;
//! - AES and SHA are `ccp_run_aes_cmd` / `ccp_run_sha_cmd`
//!   (`drivers/crypto/ccp/ccp-ops.c`): the key and the IV / hash
//!   state are loaded into the queue's LSB slots by a passthrough
//!   command with 256-bit byte swapping (the LSB holds them as
//!   little-endian numbers), the data is streamed with `INIT` on the
//!   first command and `EOM` on the last, and the hash state is read
//!   back the same way;
//! - memcpy is `ccp_run_passthru_nomap_cmd`, what
//!   `ccp-dmaengine.c` uses for `DMA_MEMCPY`.
//!
//! What is simpler than Linux: one command queue (the first with an
//! LSB it may use) instead of one kthread per queue, completion by
//! polling the queue's interrupt status and head pointer instead of
//! the MSI handler, and data staged through a 64 KiB coherent bounce
//! buffer because crypto API requests arrive as heap memory. XTS,
//! CMAC, GCM, RSA, ECC and the TRNG are not bound here.
//!
//! No emulator models the CCP, so the hardware path is checked
//! against a register-level model of the engine
//! (`ccp_model.rs`, kernel-test builds) and, on real parts, by the
//! crypto API's known-answer self-test at registration: an engine
//! that computes a wrong answer is registered as failed and never
//! selected.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::{BusDevice, BusDeviceCap, MatchKind, MmioRegion, PciMatch, ProbeError};
use narf_capabilities::{Cap, Write};
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::amd_ccp::{
    aes_function, passthru_function, queue_reg, sha_function, AesAction, AesKeySize, AesMode,
    CcpError, CcpMmio, Desc, ShaType, COMMANDS_PER_QUEUE, DESC_SIZE_BYTES, ENGINE_AES,
    ENGINE_PASSTHRU, ENGINE_SHA, INT_COMPLETION, INT_ERROR, LSB_ITEMS_PER_BANK, LSB_ITEM_BYTES,
    MEMTYPE_SB, MEMTYPE_SYSTEM, POLL_BUDGET, QUEUE_SIZE_VAL, Q_CONTROL, Q_HEAD_LO, Q_INT_ENABLE,
    Q_INT_STATUS, Q_INT_STATUS2, Q_RING_BYTES, Q_RUN, Q_SIZE_SHIFT, Q_STATUS, Q_TAIL_LO,
    SUPPORTED_INTERRUPTS,
};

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

/// Passthrough byte swap: none (`CCP_PASSTHRU_BYTESWAP_NOOP`).
pub const BYTESWAP_NOOP: u8 = 0;
/// Passthrough byte swap within each 32-byte unit
/// (`CCP_PASSTHRU_BYTESWAP_256BIT`).
pub const BYTESWAP_256BIT: u8 = 2;

/// Address bits the descriptors carry (32 low + 16 high); Linux
/// sets a 48-bit DMA mask in `sp_pci_probe`.
pub const DMA_MASK: u64 = (1u64 << 48) - 1;
/// Bounce buffer for request data.
pub const BOUNCE_BYTES: usize = 64 * 1024;
/// Staging buffer for keys, IVs and hash state (two LSB slots).
const STAGE_BYTES: usize = 2 * LSB_ITEM_BYTES as usize;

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

/// Where a passthrough operand lives.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Loc {
    /// System memory at a bus address.
    Sys(u64),
    /// LSB slot index (byte address `slot * 32`).
    Sb(u32),
}

// ── SHA parameters (ccp_run_sha_cmd, v5 branch) ─────────────────────

#[derive(Copy, Clone, Debug)]
struct ShaParams {
    block: usize,
    digest: usize,
    /// LSB slots the state occupies.
    slots: usize,
    /// Offset of the initial state in the staging buffer.
    ioffset: usize,
    /// Offset of the digest in the read-back buffer.
    ooffset: usize,
}

fn sha_params(ty: ShaType) -> ShaParams {
    match ty {
        ShaType::Sha1 => ShaParams {
            block: 64,
            digest: 20,
            slots: 1,
            ioffset: 12,
            ooffset: 12,
        },
        ShaType::Sha224 => ShaParams {
            block: 64,
            digest: 28,
            slots: 1,
            ioffset: 0,
            ooffset: 4,
        },
        ShaType::Sha256 => ShaParams {
            block: 64,
            digest: 32,
            slots: 1,
            ioffset: 0,
            ooffset: 0,
        },
        ShaType::Sha384 => ShaParams {
            block: 128,
            digest: 48,
            slots: 2,
            ioffset: 0,
            ooffset: 16,
        },
        ShaType::Sha512 => ShaParams {
            block: 128,
            digest: 64,
            slots: 2,
            ioffset: 0,
            ooffset: 0,
        },
    }
}

const SHA1_H: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
const SHA224_H: [u32; 8] = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
];
const SHA256_H: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const SHA384_H: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];
const SHA512_H: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// The initial state as big-endian bytes (`ccp_sha*_init`).
fn sha_init_be(ty: ShaType) -> Vec<u8> {
    match ty {
        ShaType::Sha1 => SHA1_H.iter().flat_map(|w| w.to_be_bytes()).collect(),
        ShaType::Sha224 => SHA224_H.iter().flat_map(|w| w.to_be_bytes()).collect(),
        ShaType::Sha256 => SHA256_H.iter().flat_map(|w| w.to_be_bytes()).collect(),
        ShaType::Sha384 => SHA384_H.iter().flat_map(|w| w.to_be_bytes()).collect(),
        ShaType::Sha512 => SHA512_H.iter().flat_map(|w| w.to_be_bytes()).collect(),
    }
}

// ── The device ──────────────────────────────────────────────────────

/// What bring-up chose; for logs and tests.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct QueueInfo {
    /// Hardware queue index (0..5).
    pub id: u32,
    /// LSB region the queue owns.
    pub lsb: u32,
    /// LSB slot holding the AES key (two slots reserved).
    pub sb_key: u32,
    /// LSB slot holding the AES IV / hash state (two slots).
    pub sb_ctx: u32,
    /// Bus address of the command ring.
    pub ring: u64,
    /// Queues the firmware exposed (`Q_MASK_REG`).
    pub available: u32,
}

struct Inner {
    mmio: Box<dyn CcpMmio + Send>,
    ring: DmaBuffer,
    bounce: DmaBuffer,
    stage: DmaBuffer,
    qidx: u32,
    qcontrol: u32,
    commands: u64,
    errors: u64,
}

/// One bound CCP.
pub struct CcpDevice {
    name: String,
    variant: Variant,
    queue: QueueInfo,
    inner: IrqSafeSpinLock<Inner>,
}

impl core::fmt::Debug for CcpDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CcpDevice")
            .field("name", &self.name)
            .field("variant", &self.variant)
            .field("queue", &self.queue)
            .finish_non_exhaustive()
    }
}

/// Why bring-up stopped.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InitError {
    /// `Q_MASK_REG` read all-ones: firmware has locked the host out
    /// (Linux: "you might be running a broken BIOS").
    NoAccess,
    /// No queue is exposed to the host.
    NoQueues,
    /// No exposed queue may use an LSB region.
    NoLsb,
    /// Ring or bounce buffer allocation failed.
    NoMemory,
}

fn alloc_dma(len: usize) -> Result<DmaBuffer, InitError> {
    narf_io::alloc_coherent_masked(len, DomainId::DRIVER_0, DMA_MASK)
        .map_err(|_| InitError::NoMemory)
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

impl CcpDevice {
    /// Bring the engine up over `mmio` (BAR2): the variant's
    /// configuration, then `ccp5_init` for the first queue that may
    /// use an LSB region.
    pub fn init(
        mut mmio: Box<dyn CcpMmio + Send>,
        variant: Variant,
        name: String,
    ) -> Result<Arc<Self>, InitError> {
        // ccp_dev_init: vdata->setup before perform->init.
        if variant == Variant::V5b {
            mmio.write(CMD5_TRNG_CTL, 0x0001_2D57);
            mmio.write(CMD5_CONFIG_0, 0x0000_0003);
            for _ in 0..12 {
                let rnd = mmio.read(TRNG_OUT_REG);
                mmio.write(CMD5_AES_MASK, rnd);
            }
            mmio.write(CMD5_QUEUE_MASK, 0x0000_001F);
            mmio.write(CMD5_QUEUE_PRIO, 0x0000_5B6D);
            mmio.write(CMD5_CMD_TIMEOUT, 0);
            mmio.write(LSB_PRIVATE_MASK_LO, 0x3FFF_FFFF);
            mmio.write(LSB_PRIVATE_MASK_HI, 0x0000_03FF);
            mmio.write(CMD5_CLK_GATE_CTL, 0x0010_8823);
        }
        // ccp5_config.
        mmio.write(CMD5_REQID_CONFIG, 0);

        let qmr = mmio.read(Q_MASK_REG);
        if qmr == 0xffff_ffff {
            return Err(InitError::NoAccess);
        }
        let available = qmr & ((1 << MAX_HW_QUEUES) - 1);
        if available == 0 {
            return Err(InitError::NoQueues);
        }

        // Turn every exposed queue off, interrupts masked and
        // acknowledged (ccp5_disable_queue_interrupts + the reset
        // loop in ccp5_init).
        for q in (0..MAX_HW_QUEUES).filter(|q| available & (1 << q) != 0) {
            mmio.write(queue_reg(q, Q_INT_ENABLE), 0);
            mmio.write(queue_reg(q, Q_CONTROL), 0);
            let _ = mmio.read(queue_reg(q, Q_INT_STATUS2));
            let _ = mmio.read(queue_reg(q, Q_STATUS));
            mmio.write(queue_reg(q, Q_INT_STATUS), SUPPORTED_INTERRUPTS);
        }

        // Copy the private LSB mask to the public registers.
        let lo = mmio.read(LSB_PRIVATE_MASK_LO);
        let hi = mmio.read(LSB_PRIVATE_MASK_HI);
        mmio.write(LSB_PUBLIC_MASK_LO, lo);
        mmio.write(LSB_PUBLIC_MASK_HI, hi);
        let status = (u64::from(hi) << 30) | u64::from(lo);

        let (id, lsb) = (0..MAX_HW_QUEUES)
            .filter(|q| available & (1 << q) != 0)
            .find_map(|q| {
                let regions = lsb_regions_for(q, status);
                (regions != 0).then(|| (q, regions.trailing_zeros()))
            })
            .ok_or(InitError::NoLsb)?;

        let ring = alloc_dma(Q_RING_BYTES as usize)?;
        let bounce = alloc_dma(BOUNCE_BYTES)?;
        let stage = alloc_dma(STAGE_BYTES)?;
        let ring_bus = ring.dma_addr().raw();

        // Ring base and size (ccp5_init's "configure size of each
        // virtual queue").
        let qcontrol =
            (QUEUE_SIZE_VAL << Q_SIZE_SHIFT) | ((((ring_bus >> 32) & 0xffff) as u32) << 16);
        mmio.write(queue_reg(id, Q_TAIL_LO), ring_bus as u32);
        mmio.write(queue_reg(id, Q_HEAD_LO), ring_bus as u32);
        mmio.write(queue_reg(id, Q_CONTROL), qcontrol);
        // Latch completion / error status (ccp5_enable_queue_interrupts).
        // The probe keeps the function's INTx disabled and no MSI is
        // set up, so this raises nothing; completions are polled.
        mmio.write(queue_reg(id, Q_INT_ENABLE), SUPPORTED_INTERRUPTS);

        let base = lsb * LSB_ITEMS_PER_BANK as u32;
        let queue = QueueInfo {
            id,
            lsb,
            sb_key: base,
            sb_ctx: base + 2,
            ring: ring_bus,
            available,
        };
        Ok(Arc::new(Self {
            name,
            variant,
            queue,
            inner: IrqSafeSpinLock::new(Inner {
                mmio,
                ring,
                bounce,
                stage,
                qidx: 0,
                qcontrol,
                commands: 0,
                errors: 0,
            }),
        }))
    }

    /// Device name (`ccp-<bus:dev.fn>`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Variant.
    pub fn variant(&self) -> Variant {
        self.variant
    }

    /// The queue bring-up chose.
    pub fn queue(&self) -> QueueInfo {
        self.queue
    }

    /// Commands issued and commands that reported an error.
    pub fn counters(&self) -> (u64, u64) {
        let g = self.inner.lock();
        (g.commands, g.errors)
    }

    /// Copy `len` bytes between system memory and LSB slots, or
    /// between two bus addresses (`ccp5_perform_passthru`).
    pub fn passthru(&self, src: Loc, dst: Loc, len: u32, byteswap: u8) -> Result<(), CcpError> {
        let mut g = self.inner.lock();
        self.passthru_locked(&mut g, src, dst, len, byteswap)
    }

    /// DMA-engine memcpy: `len` bytes from bus address `src` to `dst`.
    pub fn memcpy(&self, dst: u64, src: u64, len: u64) -> Result<(), CcpError> {
        let len32 = u32::try_from(len).map_err(|_| CcpError::UnalignedLength)?;
        if len == 0 || !bus_ok(src, len) || !bus_ok(dst, len) {
            return Err(CcpError::UnalignedLength);
        }
        self.passthru(Loc::Sys(src), Loc::Sys(dst), len32, BYTESWAP_NOOP)
    }

    /// AES in ECB, CBC or CTR mode over `data` (`ccp_run_aes_cmd`).
    /// ECB and CBC need whole blocks; CTR takes any length with a
    /// 128-bit big-endian counter in `iv`.
    pub fn aes(
        &self,
        key: &[u8],
        mode: AesMode,
        action: AesAction,
        iv: &[u8],
        data: &mut [u8],
    ) -> Result<(), CcpError> {
        let key_size = match key.len() {
            16 => AesKeySize::Aes128,
            24 => AesKeySize::Aes192,
            32 => AesKeySize::Aes256,
            _ => return Err(CcpError::BadKey),
        };
        match mode {
            AesMode::Ecb | AesMode::Cbc | AesMode::Ctr => {}
            _ => return Err(CcpError::BadKey),
        }
        if mode != AesMode::Ecb && iv.len() != 16 {
            return Err(CcpError::BadIv);
        }
        if mode != AesMode::Ctr && data.len() % 16 != 0 {
            return Err(CcpError::UnalignedLength);
        }
        if data.is_empty() {
            return Ok(());
        }

        let mut g = self.inner.lock();
        let q = self.queue;
        // Key: right-aligned in 32 bytes, swapped into the LSB.
        self.stage_load(&mut g, 32 - key.len(), key, q.sb_key, 1)?;
        if mode != AesMode::Ecb {
            self.stage_load(&mut g, 16, iv, q.sb_ctx, 1)?;
        }
        let size: u16 = if mode == AesMode::Ctr { 127 } else { 0 };
        let function = aes_function(key_size, mode, action) | size;

        let bounce_bus = g.bounce.dma_addr().raw();
        let total = data.len();
        let mut done = 0usize;
        let mut first = true;
        let result = loop {
            let n = (total - done).min(BOUNCE_BYTES);
            let last = done + n == total;
            // CTR's partial final block is padded to a whole block
            // and the pad discarded (ccp_prepare_data's queue buffer).
            let op_len = n.next_multiple_of(16);
            {
                let b = g.bounce.as_mut_slice();
                b[..n].copy_from_slice(&data[done..done + n]);
                b[n..op_len].fill(0);
            }
            let mut d = Desc::new();
            d.set_engine(ENGINE_AES);
            d.set_function(function);
            d.set_ioc(true);
            d.set_init(first && mode != AesMode::Ecb);
            d.set_eom(last);
            d.set_length(op_len as u32);
            d.set_src(bounce_bus, MEMTYPE_SYSTEM);
            d.set_dst(bounce_bus, MEMTYPE_SYSTEM);
            d.set_key(u64::from(q.sb_key * LSB_ITEM_BYTES), MEMTYPE_SB);
            d.set_lsb_cxt_id(q.sb_ctx as u8);
            if let Err(e) = self.run_locked(&mut g, &d) {
                break Err(e);
            }
            data[done..done + n].copy_from_slice(&g.bounce.as_slice()[..n]);
            done += n;
            first = false;
            if last {
                break Ok(());
            }
        };
        // Leave no key or data behind in the staging buffers.
        g.stage.as_mut_slice().fill(0);
        let len = total.min(BOUNCE_BYTES);
        g.bounce.as_mut_slice()[..len].fill(0);
        result
    }

    /// Digest `data` (`ccp_run_sha_cmd`, first and final).
    pub fn sha(&self, ty: ShaType, data: &[u8]) -> Result<Vec<u8>, CcpError> {
        let p = sha_params(ty);
        let init = sha_init_be(ty);
        let mut g = self.inner.lock();
        let q = self.queue;

        // Initial state into the context slots. SHA-384/512 span two
        // slots with the right half of the state first.
        {
            let s = g.stage.as_mut_slice();
            s.fill(0);
            if p.slots == 1 {
                s[p.ioffset..p.ioffset + init.len()].copy_from_slice(&init);
            } else {
                s[32..64].copy_from_slice(&init[..32]);
                s[..32].copy_from_slice(&init[32..]);
            }
        }
        let stage_bus = g.stage.dma_addr().raw();
        let ctx_len = (p.slots * LSB_ITEM_BYTES as usize) as u32;
        self.passthru_locked(
            &mut g,
            Loc::Sys(stage_bus),
            Loc::Sb(q.sb_ctx),
            ctx_len,
            BYTESWAP_256BIT,
        )?;

        let bounce_bus = g.bounce.dma_addr().raw();
        let msg_bits = (data.len() as u64) * 8;
        let mut done = 0usize;
        loop {
            // Whole blocks until the last command (BOUNCE_BYTES is a
            // multiple of both block sizes).
            let n = (data.len() - done).min(BOUNCE_BYTES);
            let last = done + n == data.len();
            debug_assert!(last || n % p.block == 0);
            g.bounce.as_mut_slice()[..n].copy_from_slice(&data[done..done + n]);
            let mut d = Desc::new();
            d.set_engine(ENGINE_SHA);
            d.set_function(sha_function(ty));
            d.set_ioc(true);
            d.set_init(true);
            d.set_eom(last);
            d.set_length(n as u32);
            d.set_src(bounce_bus, MEMTYPE_SYSTEM);
            d.set_lsb_cxt_id(q.sb_ctx as u8);
            d.set_sha_msg_bits(if last { msg_bits } else { 0 });
            self.run_locked(&mut g, &d)?;
            done += n;
            if last {
                break;
            }
        }
        let len = data.len().min(BOUNCE_BYTES);
        g.bounce.as_mut_slice()[..len].fill(0);

        // Read the state back, swapped to big-endian.
        self.passthru_locked(
            &mut g,
            Loc::Sb(q.sb_ctx),
            Loc::Sys(stage_bus),
            ctx_len,
            BYTESWAP_256BIT,
        )?;
        let s = g.stage.as_slice();
        let out = if p.slots == 1 {
            s[p.ooffset..p.ooffset + p.digest].to_vec()
        } else {
            let mut v = Vec::with_capacity(p.digest);
            v.extend_from_slice(&s[32 + p.ooffset..64]);
            v.extend_from_slice(&s[..32]);
            v
        };
        Ok(out)
    }

    /// Write `bytes` at `offset` of a zeroed staging area of `slots`
    /// LSB slots and copy it into the LSB at `slot` with 256-bit
    /// swapping (`ccp_copy_to_sb`).
    fn stage_load(
        &self,
        g: &mut Inner,
        offset: usize,
        bytes: &[u8],
        slot: u32,
        slots: u32,
    ) -> Result<(), CcpError> {
        {
            let s = g.stage.as_mut_slice();
            s.fill(0);
            s[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        let stage_bus = g.stage.dma_addr().raw();
        self.passthru_locked(
            g,
            Loc::Sys(stage_bus),
            Loc::Sb(slot),
            slots * LSB_ITEM_BYTES,
            BYTESWAP_256BIT,
        )
    }

    fn passthru_locked(
        &self,
        g: &mut Inner,
        src: Loc,
        dst: Loc,
        len: u32,
        byteswap: u8,
    ) -> Result<(), CcpError> {
        let mut d = Desc::new();
        d.set_engine(ENGINE_PASSTHRU);
        d.set_function(passthru_function(byteswap, 0));
        d.set_ioc(true);
        d.set_eom(true);
        d.set_length(len);
        match src {
            Loc::Sys(a) => d.set_src(a, MEMTYPE_SYSTEM),
            Loc::Sb(s) => d.set_src(u64::from(s * LSB_ITEM_BYTES), MEMTYPE_SB),
        }
        match dst {
            Loc::Sys(a) => d.set_dst(a, MEMTYPE_SYSTEM),
            Loc::Sb(s) => d.set_dst(u64::from(s * LSB_ITEM_BYTES), MEMTYPE_SB),
        }
        self.run_locked(g, &d)
    }

    /// `ccp5_do_cmd`, polled.
    fn run_locked(&self, g: &mut Inner, d: &Desc) -> Result<(), CcpError> {
        let q = self.queue.id;
        let int_off = queue_reg(q, Q_INT_STATUS);
        // Drop any status left from an earlier command so it cannot
        // read as this one's completion.
        let stale = g.mmio.read(int_off);
        if stale != 0 {
            g.mmio.write(int_off, stale);
        }

        let off = (g.qidx * DESC_SIZE_BYTES) as usize;
        {
            let ring = g.ring.as_mut_slice();
            for (i, w) in d.dw.iter().enumerate() {
                ring[off + i * 4..off + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        // The descriptor must be in memory before the tail moves (wmb).
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        g.qidx = (g.qidx + 1) % COMMANDS_PER_QUEUE;
        let tail = (self.queue.ring + u64::from(g.qidx * DESC_SIZE_BYTES)) as u32;
        g.mmio.write(queue_reg(q, Q_TAIL_LO), tail);
        let run = g.qcontrol | Q_RUN;
        g.mmio.write(queue_reg(q, Q_CONTROL), run);
        g.commands += 1;

        for _ in 0..POLL_BUDGET {
            let mut st = g.mmio.read(int_off);
            if st == 0 && g.mmio.read(queue_reg(q, Q_HEAD_LO)) == tail {
                // The head reached the tail; pick up the status the
                // completion latched, if any.
                st = g.mmio.read(int_off);
                if st == 0 {
                    return Ok(());
                }
            }
            if st == 0 {
                core::hint::spin_loop();
                continue;
            }
            g.mmio.write(int_off, st);
            if st & INT_ERROR != 0 {
                let code = g.mmio.read(queue_reg(q, Q_STATUS)) & Q_STATUS_ERROR_MASK;
                // Flush the failed command by moving the head.
                g.mmio.write(queue_reg(q, Q_HEAD_LO), tail);
                g.errors += 1;
                return Err(CcpError::HardwareError(code));
            }
            if st & INT_COMPLETION != 0 {
                return Ok(());
            }
        }
        // Stop the queue and flush what it was given.
        g.mmio.write(queue_reg(q, Q_CONTROL), g.qcontrol);
        g.mmio.write(queue_reg(q, Q_HEAD_LO), tail);
        g.errors += 1;
        Err(CcpError::Timeout)
    }
}

/// `[addr, addr + len)` is non-empty and inside the 48-bit DMA window.
fn bus_ok(addr: u64, len: u64) -> bool {
    len != 0 && addr.checked_add(len).is_some_and(|end| end - 1 <= DMA_MASK)
}

// ── Crypto API ──────────────────────────────────────────────────────

use narf_crypto::api::{
    self as capi, AlgInfo, CryptoError, CryptoFuture, Dir, HashImpl, Imp, Kind, SkcipherImpl,
};

fn crypto_err(e: CcpError) -> CryptoError {
    match e {
        CcpError::BadKey | CcpError::InvalidKeySize => CryptoError::BadKey,
        CcpError::BadIv => CryptoError::BadIv,
        CcpError::UnalignedLength => CryptoError::BadLength,
        _ => CryptoError::Hardware,
    }
}

struct CcpSkcipher {
    dev: Arc<CcpDevice>,
    mode: AesMode,
}

impl SkcipherImpl for CcpSkcipher {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let mut data = data;
        let action = match dir {
            Dir::Encrypt => AesAction::Encrypt,
            Dir::Decrypt => AesAction::Decrypt,
        };
        let r = self
            .dev
            .aes(key, self.mode, action, iv, &mut data)
            .map(|()| data)
            .map_err(crypto_err);
        capi::ready(r)
    }
}

struct CcpSha {
    dev: Arc<CcpDevice>,
    ty: ShaType,
}

impl HashImpl for CcpSha {
    fn digest(&self, _key: &[u8], data: Vec<u8>) -> CryptoFuture {
        capi::ready(self.dev.sha(self.ty, &data).map_err(crypto_err))
    }
}

/// The algorithms the CCP offers through the crypto API, named
/// `<mode>-aes-<suffix>` / `<hash>-<suffix>` as Linux's
/// `ccp-crypto` names them (`cbc-aes-ccp`, `sha256-ccp`).
pub fn algorithms(dev: &Arc<CcpDevice>, suffix: &str) -> Vec<(AlgInfo, Imp)> {
    let info = |name: &str, driver: String, kind, block, out, iv, keys: &[usize]| AlgInfo {
        name: String::from(name),
        driver,
        priority: capi::PRIORITY_OFFLOAD,
        kind,
        block_size: block,
        out_size: out,
        iv_size: iv,
        key_sizes: keys.to_vec(),
        offload: true,
    };
    let aes_keys: &[usize] = &[16, 24, 32];
    let mut out = Vec::new();
    for (name, mode, block, iv) in [
        ("ecb", AesMode::Ecb, 16, 0),
        ("cbc", AesMode::Cbc, 16, 16),
        ("ctr", AesMode::Ctr, 1, 16),
    ] {
        out.push((
            info(
                &format!("{name}(aes)"),
                format!("{name}-aes-{suffix}"),
                Kind::Skcipher,
                block,
                0,
                iv,
                aes_keys,
            ),
            Imp::Skcipher(Arc::new(CcpSkcipher {
                dev: dev.clone(),
                mode,
            })),
        ));
    }
    for (name, ty) in [
        ("sha1", ShaType::Sha1),
        ("sha224", ShaType::Sha224),
        ("sha256", ShaType::Sha256),
        ("sha384", ShaType::Sha384),
        ("sha512", ShaType::Sha512),
    ] {
        let p = sha_params(ty);
        out.push((
            info(
                name,
                format!("{name}-{suffix}"),
                Kind::Hash,
                p.block,
                p.digest,
                0,
                &[],
            ),
            Imp::Hash(Arc::new(CcpSha {
                dev: dev.clone(),
                ty,
            })),
        ));
    }
    out
}

/// Register [`algorithms`] with the crypto API; each runs its
/// known-answer self-test on the engine first. Returns the driver
/// names registered and those that failed their self-test (kept,
/// never selected). HMAC over these comes from the API's `hmac`
/// template.
pub fn register_algs(dev: &Arc<CcpDevice>, suffix: &str) -> (Vec<String>, Vec<String>) {
    let mut ok = Vec::new();
    let mut failed = Vec::new();
    for (info, imp) in algorithms(dev, suffix) {
        let driver = info.driver.clone();
        match capi::register(info, imp) {
            Ok(()) => ok.push(driver),
            Err(CryptoError::SelfTest) => failed.push(driver),
            Err(_) => {}
        }
    }
    (ok, failed)
}

/// Remove what [`register_algs`] registered under `suffix`, and any
/// `hmac(...)` instances the template built over its hashes.
pub fn unregister_algs(dev: &Arc<CcpDevice>, suffix: &str) {
    for (info, _) in algorithms(dev, suffix) {
        if info.kind == Kind::Hash {
            capi::unregister(&format!("hmac({})", info.driver));
        }
        capi::unregister(&info.driver);
    }
}

// ── DMA engine ──────────────────────────────────────────────────────

use narf_drivers_dma::{
    Caps, Directions, DmaDevice, DmaError, HwDesc, Provider, ProviderInfo, Started, Transfer,
};

struct CcpDma {
    dev: Arc<CcpDevice>,
}

impl Provider for CcpDma {
    fn prepare(&self, _ch: u32, xfer: &Transfer) -> Result<HwDesc, DmaError> {
        match *xfer {
            Transfer::Memcpy { dst, src, len } => {
                if !bus_ok(src, len) || !bus_ok(dst, len) {
                    return Err(DmaError::Invalid);
                }
                Ok(Box::new((dst, src, len)))
            }
            _ => Err(DmaError::Unsupported),
        }
    }

    fn start(&self, _ch: u32, desc: &mut HwDesc) -> Result<Started, DmaError> {
        let &(dst, src, len) = desc
            .downcast_ref::<(u64, u64, u64)>()
            .ok_or(DmaError::Invalid)?;
        Ok(Started::Done(
            self.dev
                .memcpy(dst, src, len)
                .map_err(|_| DmaError::Transfer),
        ))
    }

    fn stop(&self, _ch: u32) {
        // Commands complete inside `start`; nothing is left running.
    }
}

/// Register the CCP's passthrough engine as a one-channel memcpy
/// DMA device (`ccp_dmaengine_register`), named `name`.
pub fn register_dma(dev: &Arc<CcpDevice>, name: &str) -> Result<Arc<DmaDevice>, DmaError> {
    narf_drivers_dma::register(
        ProviderInfo {
            name: String::from(name),
            caps: Caps::MEMCPY,
            directions: Directions::of(&[]),
            channels: 1,
            max_segment: u64::from(u32::MAX),
            phandle: None,
        },
        Arc::new(CcpDma { dev: dev.clone() }),
    )
}

// ── PCI binding ─────────────────────────────────────────────────────

/// BAR2 MMIO.
struct BarMmio(MmioRegion);

impl CcpMmio for BarMmio {
    fn read(&mut self, off: u32) -> u32 {
        // SAFETY: the probe checked the BAR covers CCP_REG_SPAN and
        // every offset this driver uses is below it and 4-aligned.
        unsafe { self.0.read32(u64::from(off)) }
    }
    fn write(&mut self, off: u32, val: u32) {
        // SAFETY: as for `read`; the driver owns the CCP queue range.
        unsafe { self.0.write32(u64::from(off), val) }
    }
}

static PROBED: IrqSafeSpinLock<Vec<Arc<CcpDevice>>> = IrqSafeSpinLock::new(Vec::new());

/// CCPs bound so far.
pub fn probed() -> Vec<Arc<CcpDevice>> {
    PROBED.lock().clone()
}

fn log(args: core::fmt::Arguments<'_>) {
    let _ = core::fmt::write(&mut narf_console::Writer, args);
}

/// PCI probe (`sp_pci_probe` → `ccp_dev_init`). The PSP shares the
/// function; no NARF driver binds the PSP, and this one touches only
/// the CCP registers at the bottom of BAR2.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError> {
    let Some(variant) = variant_for(device.id.device) else {
        return Err(ProbeError::NotForThisDriver);
    };
    use narf_bus::pci::cmd;
    narf_bus::pci::set_command(
        &cap,
        &device,
        cmd::MEM_SPACE | cmd::BUS_MASTER | cmd::INTX_DISABLE,
    )
    .map_err(|_| ProbeError::BadDevice)?;
    // SAFETY: BAR2 is the CCP/PSP register window; mapping it has no
    // side effect and the driver only touches the CCP range.
    let bar = unsafe { narf_bus::map_bar(&device, CCP_BAR) }.map_err(|_| ProbeError::BadDevice)?;
    if bar.len < CCP_REG_SPAN {
        return Err(ProbeError::BadDevice);
    }
    let name = match device.kind {
        narf_bus::BusKind::Pcie { addr, .. } => {
            format!("ccp-{:02x}:{:02x}.{}", addr.bus, addr.device, addr.function)
        }
        _ => String::from("ccp"),
    };
    let dev = match CcpDevice::init(Box::new(BarMmio(bar)), variant, name.clone()) {
        Ok(d) => d,
        Err(InitError::NoAccess) => {
            log(format_args!(
                "  {name}: unable to access the CCP; firmware may be blocking it\n"
            ));
            return Err(ProbeError::BadDevice);
        }
        Err(InitError::NoMemory) => return Err(ProbeError::NoMemory),
        Err(e) => {
            log(format_args!("  {name}: CCP not usable ({e:?})\n"));
            return Err(ProbeError::BadDevice);
        }
    };
    let first = {
        let mut p = PROBED.lock();
        p.push(dev.clone());
        p.len() == 1
    };
    // Linux registers the algorithms once and spreads requests over
    // every CCP; here the first CCP serves them.
    let (ok, failed) = if first {
        register_algs(&dev, "ccp")
    } else {
        (Vec::new(), Vec::new())
    };
    // Like the crypto self-tests: the memcpy channel is offered only
    // after one copy through the engine checks out.
    let dma = memcpy_selftest(&dev) && register_dma(&dev, &name).is_ok();
    let q = dev.queue();
    log(format_args!(
        "  {name}: CCP {:?}, queue {} LSB {}, {} algorithms, {} failed self-test, dma memcpy {}\n",
        variant,
        q.id,
        q.lsb,
        ok.len(),
        failed.len(),
        if dma { "on" } else { "off" },
    ));
    for d in &failed {
        log(format_args!(
            "  {name}: {d} failed its self-test; not used\n"
        ));
    }
    Ok(())
}

/// Copy a 4 KiB pattern through the passthrough engine and compare,
/// leaving the guard bytes past the end untouched.
pub fn memcpy_selftest(dev: &CcpDevice) -> bool {
    const LEN: usize = 4096;
    let (Ok(mut src), Ok(mut dst)) = (alloc_dma(LEN), alloc_dma(LEN + 64)) else {
        return false;
    };
    for (i, b) in src.as_mut_slice().iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13) ^ 0x5a;
    }
    dst.as_mut_slice().fill(0xa5);
    let ok = dev
        .memcpy(dst.dma_addr().raw(), src.dma_addr().raw(), LEN as u64)
        .is_ok()
        && dst.as_slice()[..LEN] == src.as_slice()[..LEN]
        && dst.as_slice()[LEN..].iter().all(|&b| b == 0xa5);
    narf_io::free_coherent(src);
    narf_io::free_coherent(dst);
    ok
}

/// Register the PCI match entries for every v5 CCP.
pub fn register_pci_driver() {
    for &(vendor, device) in crate::amd_ccp::CCP_PCI_TABLE {
        narf_bus::register_pci_driver(PciMatch {
            name: "ccp",
            kind: MatchKind::VendorDevice { vendor, device },
            probe,
        });
    }
}
