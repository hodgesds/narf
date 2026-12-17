// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2019 Mellanox Technologies.
// Copyright (c) 2020, Mellanox Technologies inc. All rights reserved.
// Copyright (c) 2021, Mellanox Technologies inc. All rights reserved.
// Copyright (c) 2018 Mellanox Technologies. All rights reserved.
// Copyright (c) 2013-2015, Mellanox Technologies, Ltd.  All rights reserved.
// Linux sources for portions of this file:
// - drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls.c, ktls.h (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls.c
//   Original authors: Mellanox Technologies
//   tlsdev_ops, mlx5e_is_ktls_device / _tx / _rx, mlx5e_ktls_type_check,
//   mlx5e_ktls_build_netdev, mlx5_ktls_create_key.
// - drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_tx.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_tx.c
//   Original authors: Mellanox Technologies
//   The TLS TIS, the TX offload context, mlx5e_ktls_handle_tx_skb, the
//   out-of-order path (tx_sync_info_get, tx_post_resync_params, DUMP WQEs).
// - drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_rx.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_rx.c
//   Original authors: Mellanox Technologies
//   The TLS TIR, post_rx_param_wqes, mlx5e_ktls_handle_rx_skb, the GET_PSV
//   resync (resync_update_sn, mlx5e_ktls_handle_get_psv_completion,
//   mlx5e_ktls_rx_resync, the static-params repost).
// - drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_txrx.c, ktls_utils.h (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_txrx.c
//   Original authors: Mellanox Technologies
//   Static and progress parameter WQEs, the GET_PSV WQE, progress states.
// - drivers/net/ethernet/mellanox/mlx5/core/lib/crypto.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/lib/crypto.c
//   Original authors: Mellanox Technologies
//   mlx5_crypto_create_dek_key / mlx5_crypto_destroy_dek_key (one DEK per
//   key; the bulk pool is not ported).
// - drivers/net/ethernet/mellanox/mlx5/core/en/tir.c, en/txrx.h, cmd.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/en/tir.c
//   Original authors: Mellanox Technologies
//   The TLS TIR context, mlx5e_post_nop_fence, cmd_status_to_err.
// - drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_stats.c, en_stats.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_stats.c
//   Original authors: Mellanox Technologies
//   kTLS counter names.
// - include/linux/mlx5/mlx5_ifc.h, device.h, qp.h (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/linux/mlx5/mlx5_ifc.h
//   Original authors: Mellanox Technologies
//   cmd_hca_cap / tls_cap bits, general-object, encryption_key_obj,
//   create_tis_in / create_tir_in, tisc / tirc, tls_static_params,
//   tls_progress_params layouts; WQE segment layouts and opcodes.
// Related Linux source (v7.3-rc4): net/tls/tls_device.c.
// The mlx5 sources are dual-licensed; this file takes the GPL-2.0 option.
// Modified for NARF (Rust rewrite over narf_net::ktls::device; the command
// interface and send queues sit behind the KtlsHw trait). Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! mlx5 kTLS offload (`en_accel/ktls*.c`): ConnectX-6 Dx and later
//! encrypt and decrypt TLS 1.2 AES-GCM records for
//! [`narf_net::ktls::device`].
//!
//! [`Mlx5Ktls`] is the device's [`TlsDevOps`]. A connection's TX offload
//! is a DEK (`CREATE_GENERAL_OBJECT` of type `ENCRYPTION_KEY`, purpose
//! TLS) and a TIS with `tls_en`; the first segment posts the static
//! parameters (UMR WQE: key index, salt, record number) and progress
//! parameters (`SET_PSV`) ahead of it, and every TLS segment's send WQE
//! names the TIS. A retransmission (any segment not at the expected
//! sequence) reposts the parameters for its record and replays the
//! record's earlier bytes with `DUMP` WQEs, which the device consumes
//! without transmitting. RX offload is a DEK and a TLS TIR; the device
//! flags each completion decrypted, not decrypted, resync or error. On a
//! resync completion the driver starts an asynchronous resync request,
//! reads the device's record tracker with `GET_PSV`, and, once the core
//! confirms the record, reposts the TIR's static parameters.
//!
//! **Model-tested only.** The live built-in datapath does not post these
//! WQEs yet: [`KtlsHw`] is the seam (command execution and the TX SQ /
//! async ICOSQ), implemented by the firmware model in the tests
//! (`ktls_model.rs`). Flow steering of a connection to its TIR
//! (`mlx5e_accel_fs_add_sk`), the TIS pool, bulk DEKs and the
//! interrupt-driven ICOSQ completion path are not ported: the model
//! completes a WQE when it is posted, so the GET_PSV result is read right
//! after the post.

use alloc::{collections::BTreeMap, sync::Arc, vec, vec::Vec};
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::{errno, sync::IrqSafeSpinLock};
use narf_net::iface;
use narf_net::ktls::device::{
    self as kdev, OffloadDir, SyncType, TlsDevCtx, TlsDevOps, NETIF_F_HW_TLS_RX, NETIF_F_HW_TLS_TX,
};
use narf_net::ktls::{
    cipher_desc, Zeroizing, TLS_1_2_VERSION, TLS_CIPHER_AES_GCM_128, TLS_CIPHER_AES_GCM_256,
};

use super::bit_field::{read_bits_be, write_bits_be};

const EINVAL: i32 = errno::EINVAL as i32;
const EIO: i32 = errno::EIO as i32;
const EOPNOTSUPP: i32 = errno::EOPNOTSUPP as i32;

// ── Constants (mlx5_ifc.h, device.h, qp.h) ─────────────────────────

/// `MLX5_CAP_TLS`: the `QUERY_HCA_CAP` capability type of `tls_cap`.
pub const MLX5_CAP_TLS: u16 = 0x11;

pub const MLX5_CMD_OP_CREATE_TIR: u16 = 0x900;
pub const MLX5_CMD_OP_DESTROY_TIR: u16 = 0x902;
pub const MLX5_CMD_OP_CREATE_TIS: u16 = 0x912;
pub const MLX5_CMD_OP_DESTROY_TIS: u16 = 0x914;
pub const MLX5_CMD_OP_CREATE_GENERAL_OBJECT: u16 = 0xa00;
pub const MLX5_CMD_OP_DESTROY_GENERAL_OBJECT: u16 = 0xa03;

/// `MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY`.
pub const MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY: u16 = 0xc;
/// `MLX5_HCA_CAP_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY`.
pub const MLX5_HCA_CAP_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY: u64 = 1 << 0xc;
pub const MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_128: u8 = 0x0;
pub const MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_256: u8 = 0x1;
pub const MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_TLS: u8 = 0x1;

pub const MLX5_TIRC_DISP_TYPE_INDIRECT: u8 = 0x1;
pub const MLX5_RX_HASH_FN_INVERTED_XOR8: u8 = 0x1;
pub const MLX5_TIRC_SELF_LB_BLOCK_BLOCK_UNICAST: u8 = 0x1;
pub const MLX5_TIRC_SELF_LB_BLOCK_BLOCK_MULTICAST: u8 = 0x2;

pub const MLX5_OPCODE_NOP: u8 = 0x00;
pub const MLX5_OPCODE_SEND: u8 = 0x0a;
pub const MLX5_OPCODE_SET_PSV: u8 = 0x20;
pub const MLX5_OPCODE_GET_PSV: u8 = 0x21;
pub const MLX5_OPCODE_DUMP: u8 = 0x23;
pub const MLX5_OPCODE_UMR: u8 = 0x25;
pub const MLX5_OPC_MOD_TLS_TIS_STATIC_PARAMS: u8 = 0x1;
pub const MLX5_OPC_MOD_TLS_TIR_STATIC_PARAMS: u8 = 0x2;
pub const MLX5_OPC_MOD_TLS_TIS_PROGRESS_PARAMS: u8 = 0x1;
pub const MLX5_OPC_MOD_TLS_TIR_PROGRESS_PARAMS: u8 = 0x2;
pub const MLX5_UMR_INLINE: u8 = 1 << 7;
pub const MLX5_FENCE_MODE_INITIATOR_SMALL: u8 = 1 << 5;
pub const MLX5_SEND_WQE_DS: usize = 16;
pub const MLX5_SEND_WQE_BB: usize = 64;

/// `get_cqe_tls_offload` values.
pub const CQE_TLS_OFFLOAD_NOT_DECRYPTED: u8 = 0x0;
pub const CQE_TLS_OFFLOAD_DECRYPTED: u8 = 0x1;
pub const CQE_TLS_OFFLOAD_RESYNC: u8 = 0x2;
pub const CQE_TLS_OFFLOAD_ERROR: u8 = 0x3;

/// `MLX5E_TLS_PROGRESS_PARAMS_RECORD_TRACKER_STATE_*`.
pub const TRACKER_STATE_START: u8 = 0;
pub const TRACKER_STATE_TRACKING: u8 = 1;
pub const TRACKER_STATE_SEARCHING: u8 = 2;
/// `MLX5E_TLS_PROGRESS_PARAMS_AUTH_STATE_*`.
pub const AUTH_STATE_NO_OFFLOAD: u8 = 0;
pub const AUTH_STATE_OFFLOAD: u8 = 1;
pub const AUTH_STATE_AUTHENTICATION: u8 = 2;

/// `MLX5E_STATIC_PARAMS_CONTEXT_TLS_1_2`.
const STATIC_PARAMS_CONTEXT_TLS_1_2: u64 = 0x2;
/// `MLX5E_ENCRYPTION_STANDARD_TLS`.
const ENCRYPTION_STANDARD_TLS: u64 = 0x1;

// Structure sizes in bytes.
pub const CMD_HCA_CAP_LEN: usize = 0x100;
pub const TLS_CAP_LEN: usize = 0x100;
pub const GENERAL_OBJ_HDR_LEN: usize = 0x10;
pub const CMD_OUT_LEN: usize = 0x10;
pub const CREATE_ENCRYPTION_KEY_IN_LEN: usize = 0x210;
pub const CREATE_TIS_IN_LEN: usize = 0xc0;
pub const CREATE_TIR_IN_LEN: usize = 0x110;
pub const TLS_STATIC_PARAMS_LEN: usize = 0x40;
pub const TLS_PROGRESS_PARAMS_LEN: usize = 0xc;
/// `mlx5e_set_tls_static_params_wqe`: ctrl, UMR ctrl, mkey, params.
pub const STATIC_PARAMS_WQE_LEN: usize = 16 + 48 + 64 + TLS_STATIC_PARAMS_LEN;
/// `mlx5e_set_tls_progress_params_wqe`.
pub const PROGRESS_PARAMS_WQE_LEN: usize = 16 + 4 + TLS_PROGRESS_PARAMS_LEN;
/// `mlx5e_get_tls_progress_params_wqe`: ctrl and `mlx5_seg_get_psv`.
pub const GET_PSV_WQE_LEN: usize = 16 + 48;
/// `mlx5e_dump_wqe`: ctrl and one data segment.
pub const DUMP_WQE_LEN: usize = 32;
/// A send WQE of the TLS path: ctrl, eth segment, one data segment.
pub const SEND_WQE_LEN: usize = 48;
/// Offset of the static parameters in their WQE.
pub const STATIC_PARAMS_OFF: usize = 16 + 48 + 64;

// Bit offsets inside the structures (shared with the device model).
pub const HCA_CAP_GENERAL_OBJ_TYPES: usize = 0x400;
pub const HCA_CAP_TLS_TX: usize = 0x481;
pub const HCA_CAP_TLS_RX: usize = 0x482;
pub const HCA_CAP_LOG_MAX_DEK: usize = 0x5b3;
pub const OBJ_HDR_OBJ_TYPE: usize = 0x30;
pub const OBJ_HDR_OBJ_ID: usize = 0x40;
/// `create_encryption_key_in.encryption_key_object`.
pub const DEK_OBJ: usize = 0x80;
pub const DEK_KEY_SIZE: usize = 0x54;
pub const DEK_KEY_PURPOSE: usize = 0x5c;
pub const DEK_PD: usize = 0x68;
/// `encryption_key_obj.key` (bytes).
pub const DEK_KEY_BYTE: usize = 0x40;
/// `create_tis_in.ctx` / `create_tir_in.ctx`.
pub const CMD_CTX: usize = 0x100;
pub const TISC_TLS_EN: usize = 0x1;
pub const TISC_TRANSPORT_DOMAIN: usize = 0x128;
pub const TISC_PD: usize = 0x168;
pub const TIRC_DISP_TYPE: usize = 0x20;
pub const TIRC_TLS_EN: usize = 0x24;
pub const TIRC_INDIRECT_TABLE: usize = 0x108;
pub const TIRC_RX_HASH_FN: usize = 0x120;
pub const TIRC_SELF_LB_BLOCK: usize = 0x126;
pub const TIRC_TRANSPORT_DOMAIN: usize = 0x128;
/// `create_tis_out.tisn`, `create_tir_out.tirn`, `destroy_ti{s,r}_in.ti{s,r}n`;
/// `general_obj_{in,out}_cmd_hdr.obj_id` is at [`OBJ_HDR_OBJ_ID`].
pub const OUT_OBJN: usize = 0x48;

fn set(buf: &mut [u8], bit: usize, width: usize, value: u64) {
    write_bits_be(buf, bit, width, value);
}

fn be32(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

/// `before()` on TCP sequence numbers.
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// `cmd_status_to_err`.
pub fn cmd_status_to_err(status: u8) -> i32 {
    let e = match status {
        0x0 => return 0,
        0x1 | 0x4 | 0x50 | 0x51 => errno::EIO,
        0x2 | 0x3 | 0x5 | 0x9 | 0xa | 0x10 | 0x30 | 0x40 => errno::EINVAL,
        0x6 => errno::EBUSY,
        0x7 | 0xf => errno::EAGAIN,
        0x8 => errno::ENOMEM,
        _ => errno::EIO,
    };
    -(e as i32)
}

// ── Capabilities ───────────────────────────────────────────────────

/// The capability bits kTLS offload depends on: `cmd_hca_cap` (general)
/// and `tls_cap` (`MLX5_CAP_TLS`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KtlsCaps {
    pub tls_tx: bool,
    pub tls_rx: bool,
    pub log_max_dek: u8,
    pub general_obj_types: u64,
    pub tls_1_2_aes_gcm_128: bool,
    pub tls_1_3_aes_gcm_128: bool,
    pub tls_1_2_aes_gcm_256: bool,
    pub tls_1_3_aes_gcm_256: bool,
}

impl KtlsCaps {
    /// Decode the `capability` structs of `QUERY_HCA_CAP` for the general
    /// and the TLS capability types. Short structs are `EINVAL`.
    pub fn decode(general: &[u8], tls: &[u8]) -> Result<Self, i32> {
        if general.len() < CMD_HCA_CAP_LEN || tls.len() < TLS_CAP_LEN {
            return Err(EINVAL);
        }
        let bit = |b: &[u8], at: usize| read_bits_be(b, at, 1) != 0;
        Ok(Self {
            tls_tx: bit(general, HCA_CAP_TLS_TX),
            tls_rx: bit(general, HCA_CAP_TLS_RX),
            log_max_dek: read_bits_be(general, HCA_CAP_LOG_MAX_DEK, 5) as u8,
            general_obj_types: read_bits_be(general, HCA_CAP_GENERAL_OBJ_TYPES, 64),
            tls_1_2_aes_gcm_128: bit(tls, 0),
            tls_1_3_aes_gcm_128: bit(tls, 1),
            tls_1_2_aes_gcm_256: bit(tls, 2),
            tls_1_3_aes_gcm_256: bit(tls, 3),
        })
    }

    /// The inverse of [`KtlsCaps::decode`] (for a device model).
    pub fn encode(&self) -> (Vec<u8>, Vec<u8>) {
        let mut g = vec![0u8; CMD_HCA_CAP_LEN];
        let mut t = vec![0u8; TLS_CAP_LEN];
        set(&mut g, HCA_CAP_TLS_TX, 1, self.tls_tx.into());
        set(&mut g, HCA_CAP_TLS_RX, 1, self.tls_rx.into());
        set(
            &mut g,
            HCA_CAP_LOG_MAX_DEK,
            5,
            u64::from(self.log_max_dek & 0x1f),
        );
        set(
            &mut g,
            HCA_CAP_GENERAL_OBJ_TYPES,
            64,
            self.general_obj_types,
        );
        set(&mut t, 0, 1, self.tls_1_2_aes_gcm_128.into());
        set(&mut t, 1, 1, self.tls_1_3_aes_gcm_128.into());
        set(&mut t, 2, 1, self.tls_1_2_aes_gcm_256.into());
        set(&mut t, 3, 1, self.tls_1_3_aes_gcm_256.into());
        (g, t)
    }

    /// `mlx5e_is_ktls_device`.
    pub fn is_ktls_device(&self) -> bool {
        (self.tls_tx || self.tls_rx)
            && self.log_max_dek != 0
            && (self.tls_1_2_aes_gcm_128 || self.tls_1_2_aes_gcm_256)
    }

    /// `mlx5e_is_ktls_tx` (NARF has no socket-direct devices).
    pub fn is_ktls_tx(&self) -> bool {
        self.tls_tx
    }

    /// `mlx5e_is_ktls_rx`: the ICOSQ always has room for the parameter
    /// and GET_PSV WQEs (at most three WQEBBs).
    pub fn is_ktls_rx(&self) -> bool {
        self.tls_rx
    }

    /// `mlx5e_ktls_type_check`: TLS 1.2 with a supported AES-GCM key size.
    pub fn type_check(&self, crypto_info: &[u8]) -> bool {
        let Some(h) = crypto_info.get(..4) else {
            return false;
        };
        if u16::from_ne_bytes([h[0], h[1]]) != TLS_1_2_VERSION {
            return false;
        }
        match u16::from_ne_bytes([h[2], h[3]]) {
            TLS_CIPHER_AES_GCM_128 => self.tls_1_2_aes_gcm_128,
            TLS_CIPHER_AES_GCM_256 => self.tls_1_2_aes_gcm_256,
            _ => false,
        }
    }
}

// ── Commands ───────────────────────────────────────────────────────

/// `mlx5_crypto_create_dek_key`'s `create_encryption_key_in`: a TLS DEK
/// holding `key` (16 or 32 bytes; a 128-bit key sits in `key[1]`, the
/// reserved high half left zero). The caller drops the buffer right after
/// the command, which scrubs it (`memzero_explicit`).
pub fn create_dek_in(key: &[u8], pdn: u32) -> Result<Zeroizing<Vec<u8>>, i32> {
    let size = match key.len() {
        16 => MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_128,
        32 => MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_256,
        _ => return Err(EINVAL),
    };
    let mut b = Zeroizing::new(vec![0u8; CREATE_ENCRYPTION_KEY_IN_LEN]);
    set(&mut b, 0, 16, MLX5_CMD_OP_CREATE_GENERAL_OBJECT.into());
    set(
        &mut b,
        OBJ_HDR_OBJ_TYPE,
        16,
        MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY.into(),
    );
    set(
        &mut b,
        DEK_OBJ + DEK_KEY_PURPOSE,
        4,
        MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_TLS.into(),
    );
    set(&mut b, DEK_OBJ + DEK_PD, 24, u64::from(pdn & 0xff_ffff));
    set(&mut b, DEK_OBJ + DEK_KEY_SIZE, 4, size.into());
    let at = DEK_OBJ / 8 + DEK_KEY_BYTE + if key.len() == 16 { 16 } else { 0 };
    b[at..at + key.len()].copy_from_slice(key);
    Ok(b)
}

/// `mlx5_crypto_destroy_dek_key`'s `general_obj_in_cmd_hdr`.
pub fn destroy_dek_in(obj_id: u32) -> [u8; GENERAL_OBJ_HDR_LEN] {
    let mut b = [0u8; GENERAL_OBJ_HDR_LEN];
    set(&mut b, 0, 16, MLX5_CMD_OP_DESTROY_GENERAL_OBJECT.into());
    set(
        &mut b,
        OBJ_HDR_OBJ_TYPE,
        16,
        MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY.into(),
    );
    set(&mut b, OBJ_HDR_OBJ_ID, 32, obj_id.into());
    b
}

/// `mlx5e_ktls_create_tis`: a TIS with `tls_en` in the device's PD and
/// transport domain.
pub fn create_tis_in(pdn: u32, tdn: u32) -> Vec<u8> {
    let mut b = vec![0u8; CREATE_TIS_IN_LEN];
    set(&mut b, 0, 16, MLX5_CMD_OP_CREATE_TIS.into());
    set(&mut b, CMD_CTX + TISC_TLS_EN, 1, 1);
    set(&mut b, CMD_CTX + TISC_PD, 24, u64::from(pdn & 0xff_ffff));
    set(
        &mut b,
        CMD_CTX + TISC_TRANSPORT_DOMAIN,
        24,
        u64::from(tdn & 0xff_ffff),
    );
    b
}

/// `mlx5e_rx_res_tls_tir_create`: an indirect TIR over the channel's
/// direct RQT, hashed, with `tls_en` and self-loopback blocked.
pub fn create_tir_in(tdn: u32, rqtn: u32) -> Vec<u8> {
    let mut b = vec![0u8; CREATE_TIR_IN_LEN];
    set(&mut b, 0, 16, MLX5_CMD_OP_CREATE_TIR.into());
    set(
        &mut b,
        CMD_CTX + TIRC_TRANSPORT_DOMAIN,
        24,
        u64::from(tdn & 0xff_ffff),
    );
    set(
        &mut b,
        CMD_CTX + TIRC_DISP_TYPE,
        4,
        MLX5_TIRC_DISP_TYPE_INDIRECT.into(),
    );
    set(
        &mut b,
        CMD_CTX + TIRC_INDIRECT_TABLE,
        24,
        u64::from(rqtn & 0xff_ffff),
    );
    set(
        &mut b,
        CMD_CTX + TIRC_RX_HASH_FN,
        4,
        MLX5_RX_HASH_FN_INVERTED_XOR8.into(),
    );
    set(&mut b, CMD_CTX + TIRC_TLS_EN, 1, 1);
    set(
        &mut b,
        CMD_CTX + TIRC_SELF_LB_BLOCK,
        2,
        u64::from(MLX5_TIRC_SELF_LB_BLOCK_BLOCK_UNICAST | MLX5_TIRC_SELF_LB_BLOCK_BLOCK_MULTICAST),
    );
    b
}

/// `destroy_tis_in` / `destroy_tir_in`.
pub fn destroy_obj_in(opcode: u16, objn: u32) -> [u8; CMD_OUT_LEN] {
    let mut b = [0u8; CMD_OUT_LEN];
    set(&mut b, 0, 16, opcode.into());
    set(&mut b, OUT_OBJN, 24, u64::from(objn & 0xff_ffff));
    b
}

/// The status of a command output (`mlx5_cmd_check`) and the id at
/// `id_bit` (`obj_id`, `tisn` or `tirn`). Short output is `EIO`.
pub fn cmd_out(out: &[u8], id_bit: usize, id_width: usize) -> Result<u32, i32> {
    if out.len() < CMD_OUT_LEN {
        return Err(EIO);
    }
    match cmd_status_to_err(out[0]) {
        0 => Ok(read_bits_be(out, id_bit, id_width) as u32),
        e => Err(-e),
    }
}

// ── WQEs ───────────────────────────────────────────────────────────

/// `mlx5_wqe_ctrl_seg`.
#[allow(clippy::too_many_arguments)] // the segment's fields
fn ctrl_seg(
    w: &mut [u8],
    pc: u16,
    opcode: u8,
    opmod: u8,
    sqn: u32,
    ds: usize,
    fm_ce_se: u8,
    tis_tir_num: u32,
) {
    let word0 = (u32::from(opmod) << 24) | (u32::from(pc) << 8) | u32::from(opcode);
    w[0..4].copy_from_slice(&word0.to_be_bytes());
    w[4..8].copy_from_slice(&((sqn << 8) | ds as u32).to_be_bytes());
    w[11] = fm_ce_se;
    w[12..16].copy_from_slice(&tis_tir_num.to_be_bytes());
}

/// A decoded control segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ctrl {
    pub opcode: u8,
    pub opmod: u8,
    pub pc: u16,
    pub sqn: u32,
    pub ds: u8,
    pub fm_ce_se: u8,
    /// The raw `tis_tir_num` word (the TIS/TIR number sits above bit 8).
    pub tis_tir_num: u32,
}

impl Ctrl {
    /// Decode the control segment of `wqe`; `None` when the WQE is not
    /// exactly `ds` 16-byte segments long.
    pub fn decode(wqe: &[u8]) -> Option<Self> {
        if wqe.len() < 16 {
            return None;
        }
        let w0 = be32(wqe, 0);
        let w1 = be32(wqe, 4);
        let ds = (w1 & 0xff) as u8;
        if usize::from(ds) * MLX5_SEND_WQE_DS != wqe.len() {
            return None;
        }
        Some(Self {
            opcode: (w0 & 0xff) as u8,
            opmod: (w0 >> 24) as u8,
            pc: ((w0 >> 8) & 0xffff) as u16,
            sqn: w1 >> 8,
            ds,
            fm_ce_se: wqe[11],
            tis_tir_num: be32(wqe, 12),
        })
    }
}

fn wqebbs(len: usize) -> u16 {
    len.div_ceil(MLX5_SEND_WQE_BB) as u16
}

/// The TLS static parameters (`tls_static_params`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StaticParams {
    pub initial_record_number: [u8; 8],
    pub resync_tcp_sn: u32,
    /// The salt.
    pub gcm_iv: [u8; 4],
    pub dek_index: u32,
}

impl fmt::Debug for StaticParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticParams")
            .field(
                "initial_record_number",
                &u64::from_be_bytes(self.initial_record_number),
            )
            .field("resync_tcp_sn", &self.resync_tcp_sn)
            .field("dek_index", &self.dek_index)
            .finish_non_exhaustive()
    }
}

impl StaticParams {
    /// `fill_static_params`.
    pub fn encode(&self, ctx: &mut [u8]) {
        set(ctx, 0, 2, 2); // const_2
        set(ctx, 2, 4, STATIC_PARAMS_CONTEXT_TLS_1_2);
        set(ctx, 6, 2, 1); // const_1
        set(ctx, 0x1c, 4, ENCRYPTION_STANDARD_TLS);
        ctx[0x8..0x10].copy_from_slice(&self.initial_record_number);
        ctx[0x10..0x14].copy_from_slice(&self.resync_tcp_sn.to_be_bytes());
        ctx[0x14..0x18].copy_from_slice(&self.gcm_iv);
        set(ctx, 0x108, 24, u64::from(self.dek_index & 0xff_ffff));
    }

    /// Decode; `None` unless the constants say TLS 1.2 records.
    pub fn decode(ctx: &[u8]) -> Option<Self> {
        if ctx.len() < TLS_STATIC_PARAMS_LEN
            || read_bits_be(ctx, 0, 2) != 2
            || read_bits_be(ctx, 2, 4) != STATIC_PARAMS_CONTEXT_TLS_1_2
            || read_bits_be(ctx, 6, 2) != 1
            || read_bits_be(ctx, 0x1c, 4) != ENCRYPTION_STANDARD_TLS
        {
            return None;
        }
        let mut initial_record_number = [0u8; 8];
        initial_record_number.copy_from_slice(&ctx[0x8..0x10]);
        let mut gcm_iv = [0u8; 4];
        gcm_iv.copy_from_slice(&ctx[0x14..0x18]);
        Some(Self {
            initial_record_number,
            resync_tcp_sn: be32(ctx, 0x10),
            gcm_iv,
            dek_index: read_bits_be(ctx, 0x108, 24) as u32,
        })
    }
}

/// `tls_progress_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProgressParams {
    pub next_record_tcp_sn: u32,
    pub hw_resync_tcp_sn: u32,
    pub record_tracker_state: u8,
    pub auth_state: u8,
    pub hw_offset_record_number: u32,
}

impl ProgressParams {
    pub fn encode(&self, ctx: &mut [u8]) {
        ctx[0..4].copy_from_slice(&self.next_record_tcp_sn.to_be_bytes());
        ctx[4..8].copy_from_slice(&self.hw_resync_tcp_sn.to_be_bytes());
        set(ctx, 0x40, 2, u64::from(self.record_tracker_state & 3));
        set(ctx, 0x42, 2, u64::from(self.auth_state & 3));
        set(
            ctx,
            0x48,
            24,
            u64::from(self.hw_offset_record_number & 0xff_ffff),
        );
    }

    /// Decode; `None` when short.
    pub fn decode(ctx: &[u8]) -> Option<Self> {
        if ctx.len() < TLS_PROGRESS_PARAMS_LEN {
            return None;
        }
        Some(Self {
            next_record_tcp_sn: be32(ctx, 0),
            hw_resync_tcp_sn: be32(ctx, 4),
            record_tracker_state: read_bits_be(ctx, 0x40, 2) as u8,
            auth_state: read_bits_be(ctx, 0x42, 2) as u8,
            hw_offset_record_number: read_bits_be(ctx, 0x48, 24) as u32,
        })
    }
}

/// `mlx5e_ktls_build_static_params`: a UMR WQE carrying the static
/// parameters of TIS / TIR `tis_tir_num`. Holds the salt: scrubbed on drop.
#[allow(clippy::too_many_arguments)] // Linux's signature
pub fn static_params_wqe(
    pc: u16,
    sqn: u32,
    params: &StaticParams,
    tis_tir_num: u32,
    fence: bool,
    dir: OffloadDir,
) -> Zeroizing<Vec<u8>> {
    let mut w = Zeroizing::new(vec![0u8; STATIC_PARAMS_WQE_LEN]);
    let opmod = match dir {
        OffloadDir::Tx => MLX5_OPC_MOD_TLS_TIS_STATIC_PARAMS,
        OffloadDir::Rx => MLX5_OPC_MOD_TLS_TIR_STATIC_PARAMS,
    };
    ctrl_seg(
        &mut w,
        pc,
        MLX5_OPCODE_UMR,
        opmod,
        sqn,
        STATIC_PARAMS_WQE_LEN / MLX5_SEND_WQE_DS,
        if fence {
            MLX5_FENCE_MODE_INITIATOR_SMALL
        } else {
            0
        },
        tis_tir_num << 8,
    );
    // mlx5_wqe_umr_ctrl_seg: flags, then bsf_octowords at byte 6.
    w[16] = MLX5_UMR_INLINE;
    w[22..24].copy_from_slice(&((TLS_STATIC_PARAMS_LEN / 16) as u16).to_be_bytes());
    params.encode(&mut w[STATIC_PARAMS_OFF..]);
    w
}

/// `mlx5e_ktls_build_progress_params`: a `SET_PSV` WQE restarting the
/// record tracker at `next_record_tcp_sn`.
pub fn progress_params_wqe(
    pc: u16,
    sqn: u32,
    tis_tir_num: u32,
    fence: bool,
    next_record_tcp_sn: u32,
    dir: OffloadDir,
) -> [u8; PROGRESS_PARAMS_WQE_LEN] {
    let mut w = [0u8; PROGRESS_PARAMS_WQE_LEN];
    let opmod = match dir {
        OffloadDir::Tx => MLX5_OPC_MOD_TLS_TIS_PROGRESS_PARAMS,
        OffloadDir::Rx => MLX5_OPC_MOD_TLS_TIR_PROGRESS_PARAMS,
    };
    ctrl_seg(
        &mut w,
        pc,
        MLX5_OPCODE_SET_PSV,
        opmod,
        sqn,
        PROGRESS_PARAMS_WQE_LEN / MLX5_SEND_WQE_DS,
        if fence {
            MLX5_FENCE_MODE_INITIATOR_SMALL
        } else {
            0
        },
        0,
    );
    w[16..20].copy_from_slice(&tis_tir_num.to_be_bytes());
    ProgressParams {
        next_record_tcp_sn,
        record_tracker_state: TRACKER_STATE_START,
        auth_state: AUTH_STATE_NO_OFFLOAD,
        ..Default::default()
    }
    .encode(&mut w[20..]);
    w
}

/// `mlx5e_post_nop_fence`.
pub fn nop_fence_wqe(pc: u16, sqn: u32) -> [u8; 16] {
    let mut w = [0u8; 16];
    ctrl_seg(
        &mut w,
        pc,
        MLX5_OPCODE_NOP,
        0,
        sqn,
        1,
        MLX5_FENCE_MODE_INITIATOR_SMALL,
        0,
    );
    w
}

/// `tx_post_resync_dump`: replay `len` bytes of the record through TIS
/// `tisn` without transmitting them. The data segment's address is the
/// transport's to fill.
pub fn dump_wqe(pc: u16, sqn: u32, tisn: u32, len: u32, lkey: u32) -> [u8; DUMP_WQE_LEN] {
    let mut w = [0u8; DUMP_WQE_LEN];
    ctrl_seg(
        &mut w,
        pc,
        MLX5_OPCODE_DUMP,
        0,
        sqn,
        DUMP_WQE_LEN / MLX5_SEND_WQE_DS,
        0,
        tisn << 8,
    );
    w[16..20].copy_from_slice(&len.to_be_bytes());
    w[20..24].copy_from_slice(&lkey.to_be_bytes());
    w
}

/// `resync_post_get_progress_params`: read TIR `tirn`'s progress
/// parameters into the buffer the transport maps.
pub fn get_psv_wqe(pc: u16, sqn: u32, tirn: u32, lkey: u32) -> [u8; GET_PSV_WQE_LEN] {
    let mut w = [0u8; GET_PSV_WQE_LEN];
    ctrl_seg(
        &mut w,
        pc,
        MLX5_OPCODE_GET_PSV,
        MLX5_OPC_MOD_TLS_TIR_PROGRESS_PARAMS,
        sqn,
        GET_PSV_WQE_LEN / MLX5_SEND_WQE_DS,
        0,
        0,
    );
    // mlx5_seg_get_psv: num_psv (byte 19), l_key, va, psv_index[4].
    w[16 + 19] = 1 << 4;
    w[16 + 20..16 + 24].copy_from_slice(&lkey.to_be_bytes());
    w[16 + 32..16 + 36].copy_from_slice(&tirn.to_be_bytes());
    w
}

/// The TLS part of `mlx5e_sq_xmit_wqe`: a send WQE whose control segment
/// names TIS `tisn` (`mlx5e_ktls_handle_tx_wqe`), with one data segment for
/// the TCP payload. Headers (the eth segment's inline part) are the regular
/// datapath's.
pub fn send_wqe(pc: u16, sqn: u32, tisn: u32, len: u32, lkey: u32) -> [u8; SEND_WQE_LEN] {
    let mut w = [0u8; SEND_WQE_LEN];
    ctrl_seg(
        &mut w,
        pc,
        MLX5_OPCODE_SEND,
        0,
        sqn,
        SEND_WQE_LEN / MLX5_SEND_WQE_DS,
        0,
        tisn << 8,
    );
    w[32..36].copy_from_slice(&len.to_be_bytes());
    w[36..40].copy_from_slice(&lkey.to_be_bytes());
    w
}

// ── Driver ─────────────────────────────────────────────────────────

/// The send queue a kTLS WQE goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KtlsSq {
    /// The connection's TX SQ (parameters, DUMP and send WQEs).
    Tx,
    /// The channel's async ICOSQ (RX parameters and GET_PSV).
    Icosq,
}

/// What kTLS offload needs from the device: firmware commands and the send
/// queues. The live built-in driver does not implement it yet; the kTLS
/// firmware model in the tests does.
pub trait KtlsHw: Send + Sync {
    /// `mlx5_cmd_exec`: `input` in `mlx5_ifc` layout, `out_len` bytes of
    /// output back. `Err` is a transport failure; the command's own status
    /// is in the output.
    fn exec(&self, input: &[u8], out_len: usize) -> Result<Vec<u8>, i32>;

    /// Post `wqe` on `sq` and ring the doorbell. `data` is the buffer the
    /// WQE's data segment points at (the payload of a send or DUMP WQE,
    /// the result buffer of a GET_PSV WQE); the transport maps it and
    /// fills in the address. A model returns with the WQE executed.
    fn post(&self, sq: KtlsSq, wqe: &[u8], data: &mut [u8]) -> Result<(), i32>;
}

/// The device resources kTLS objects and WQEs refer to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KtlsRes {
    /// Protection domain (`hw_objs.pdn`).
    pub pdn: u32,
    /// Transport domain (`hw_objs.td.tdn`).
    pub tdn: u32,
    /// The direct RQT of the RX channel the TIRs steer to.
    pub rqtn: u32,
    /// TX SQ number.
    pub txq_sqn: u32,
    /// Async ICOSQ number.
    pub icosq_sqn: u32,
    /// Memory key of the data segments (`mkey_be`).
    pub mkey: u32,
    /// `sq->hw_mtu`: the largest DUMP.
    pub hw_mtu: u32,
}

macro_rules! ktls_stats {
    ($($name:ident),* $(,)?) => {
        /// The kTLS counters, under the names `ethtool -S` shows
        /// (`mlx5e_ktls_sw_stats_desc` and the `tx_tls_*` / `rx_tls_*`
        /// software stats summed from the rings).
        #[derive(Debug, Default)]
        pub struct KtlsStats {
            $(pub $name: AtomicU64,)*
        }

        impl KtlsStats {
            /// `(name, value)` in Linux's order.
            pub fn strings(&self) -> Vec<(&'static str, u64)> {
                vec![$((stringify!($name), self.$name.load(Ordering::Relaxed)),)*]
            }
        }
    };
}

ktls_stats!(
    tx_tls_ctx,
    tx_tls_del,
    rx_tls_ctx,
    rx_tls_del,
    tx_tls_encrypted_packets,
    tx_tls_encrypted_bytes,
    tx_tls_ooo,
    tx_tls_dump_packets,
    tx_tls_dump_bytes,
    tx_tls_resync_bytes,
    tx_tls_skip_no_sync_data,
    tx_tls_drop_no_sync_data,
    tx_tls_drop_bypass_req,
    rx_tls_decrypted_packets,
    rx_tls_decrypted_bytes,
    rx_tls_resync_req_pkt,
    rx_tls_resync_req_start,
    rx_tls_resync_req_end,
    rx_tls_resync_req_skip,
    rx_tls_resync_res_ok,
    rx_tls_resync_res_retry,
    rx_tls_resync_res_skip,
    rx_tls_err,
);

fn inc(c: &AtomicU64, n: u64) {
    c.fetch_add(n, Ordering::Relaxed);
}

/// The key, salt and record number of a `tls12_crypto_info_aes_gcm_*`.
struct GcmInfo {
    key: Zeroizing<Vec<u8>>,
    salt: Zeroizing<[u8; 4]>,
    rec_seq: [u8; 8],
}

fn parse_info(info: &[u8]) -> Result<GcmInfo, i32> {
    let hdr = info.get(..4).ok_or(EINVAL)?;
    if u16::from_ne_bytes([hdr[0], hdr[1]]) != TLS_1_2_VERSION {
        return Err(EOPNOTSUPP);
    }
    let d = cipher_desc(u16::from_ne_bytes([hdr[2], hdr[3]]))
        .filter(|d| d.offloadable())
        .ok_or(EOPNOTSUPP)?;
    if info.len() != d.info_len {
        return Err(EINVAL);
    }
    let mut salt = Zeroizing::new([0u8; 4]);
    salt.copy_from_slice(&info[d.salt_offset()..d.rec_seq_offset()]);
    let mut rec_seq = [0u8; 8];
    rec_seq.copy_from_slice(&info[d.rec_seq_offset()..d.rec_seq_offset() + 8]);
    Ok(GcmInfo {
        key: Zeroizing::new(info[d.key_offset()..d.salt_offset()].to_vec()),
        salt,
        rec_seq,
    })
}

/// `mlx5e_ktls_offload_context_tx`.
struct TxPriv {
    tisn: u32,
    dek: u32,
    expected_seq: u32,
    ctx_post_pending: bool,
    salt: Zeroizing<[u8; 4]>,
    /// The record number the last static parameters carried.
    rec_seq: [u8; 8],
}

/// `mlx5e_ktls_offload_context_rx`.
struct RxPriv {
    tirn: u32,
    dek: u32,
    salt: Zeroizing<[u8; 4]>,
    rec_seq: [u8; 8],
    /// `resync.seq`: the TCP sequence of the record the static parameters
    /// resynchronise on.
    resync_seq: u32,
}

/// `mlx5e_ktls_sync_retval`.
enum SyncRet {
    Done,
    Fail,
    SkipNoData,
}

/// A ConnectX device's kTLS offload: its `tlsdev_ops`.
pub struct Mlx5Ktls {
    hw: Arc<dyn KtlsHw>,
    res: KtlsRes,
    caps: KtlsCaps,
    tx: IrqSafeSpinLock<BTreeMap<u64, TxPriv>>,
    rx: IrqSafeSpinLock<BTreeMap<u64, RxPriv>>,
    /// The TX SQ's producer counter (`sq->pc`); held across a segment's
    /// WQEs like the SQ lock.
    txq_pc: IrqSafeSpinLock<u16>,
    /// The async ICOSQ's (`sq->lock`).
    icosq_pc: IrqSafeSpinLock<u16>,
    pub stats: KtlsStats,
}

impl fmt::Debug for Mlx5Ktls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mlx5Ktls")
            .field("res", &self.res)
            .field("caps", &self.caps)
            .field("tx", &self.tx.lock().len())
            .field("rx", &self.rx.lock().len())
            .finish_non_exhaustive()
    }
}

impl Mlx5Ktls {
    /// `mlx5e_ktls_init`: `EOPNOTSUPP` unless the capabilities make a kTLS
    /// device.
    pub fn new(hw: Arc<dyn KtlsHw>, res: KtlsRes, caps: KtlsCaps) -> Result<Arc<Self>, i32> {
        if !caps.is_ktls_device() {
            return Err(EOPNOTSUPP);
        }
        Ok(Arc::new(Self {
            hw,
            res,
            caps,
            tx: IrqSafeSpinLock::new(BTreeMap::new()),
            rx: IrqSafeSpinLock::new(BTreeMap::new()),
            txq_pc: IrqSafeSpinLock::new(0),
            icosq_pc: IrqSafeSpinLock::new(0),
            stats: KtlsStats::default(),
        }))
    }

    /// The capabilities in use.
    pub fn caps(&self) -> KtlsCaps {
        self.caps
    }

    /// `mlx5e_ktls_build_netdev` on interface `name`: install the ops, then
    /// set `tls-hw-tx-offload` (on) and `tls-hw-rx-offload` (off until
    /// enabled) as the capabilities allow. Replaces the interface's
    /// driver-owned feature bits. `false` when `name` is not registered.
    pub fn build_netdev(self: &Arc<Self>, name: &str) -> bool {
        let mut hw = 0;
        let mut on = 0;
        if self.caps.is_ktls_tx() {
            hw |= NETIF_F_HW_TLS_TX;
            on |= NETIF_F_HW_TLS_TX;
        }
        if self.caps.is_ktls_rx() {
            hw |= NETIF_F_HW_TLS_RX;
        }
        kdev::set_tlsdev_ops(name, self.clone()) && iface::set_hw_features(name, hw, on)
    }

    /// The TIR an RX-offloaded connection steers to (what
    /// `mlx5e_accel_fs_add_sk` would install a rule for).
    pub fn rx_tirn(&self, ctx: &TlsDevCtx) -> Option<u32> {
        self.rx.lock().get(&ctx.id()).map(|p| p.tirn)
    }

    /// The TIS of a TX-offloaded connection.
    pub fn tx_tisn(&self, ctx: &TlsDevCtx) -> Option<u32> {
        self.tx.lock().get(&ctx.id()).map(|p| p.tisn)
    }

    fn exec(&self, input: &[u8], id_bit: usize, id_width: usize) -> Result<u32, i32> {
        let out = self.hw.exec(input, CMD_OUT_LEN)?;
        cmd_out(&out, id_bit, id_width)
    }

    /// `mlx5_ktls_create_key` → `mlx5_crypto_create_dek_key`.
    fn create_key(&self, key: &[u8]) -> Result<u32, i32> {
        if self.caps.general_obj_types & MLX5_HCA_CAP_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY == 0 {
            return Err(EINVAL);
        }
        let input = create_dek_in(key, self.res.pdn)?;
        self.exec(&input, OBJ_HDR_OBJ_ID, 32)
    }

    fn destroy_key(&self, dek: u32) {
        let _ = self.hw.exec(&destroy_dek_in(dek), CMD_OUT_LEN);
    }

    fn destroy_obj(&self, opcode: u16, objn: u32) {
        let _ = self.hw.exec(&destroy_obj_in(opcode, objn), CMD_OUT_LEN);
    }

    /// `mlx5e_ktls_add_tx` (with a TIS of its own instead of the pool's).
    fn add_tx(&self, ctx: &TlsDevCtx, info: &[u8], start: u32) -> Result<(), i32> {
        let g = parse_info(info)?;
        let dek = self.create_key(&g.key)?;
        let tisn = match self.exec(&create_tis_in(self.res.pdn, self.res.tdn), OUT_OBJN, 24) {
            Ok(n) => n,
            Err(e) => {
                self.destroy_key(dek);
                return Err(e);
            }
        };
        self.tx.lock().insert(
            ctx.id(),
            TxPriv {
                tisn,
                dek,
                expected_seq: start,
                ctx_post_pending: true,
                salt: g.salt,
                rec_seq: g.rec_seq,
            },
        );
        inc(&self.stats.tx_tls_ctx, 1);
        Ok(())
    }

    /// `mlx5e_ktls_del_tx`.
    fn del_tx(&self, ctx: &TlsDevCtx) {
        let Some(p) = self.tx.lock().remove(&ctx.id()) else {
            return;
        };
        inc(&self.stats.tx_tls_del, 1);
        self.destroy_key(p.dek);
        self.destroy_obj(MLX5_CMD_OP_DESTROY_TIS, p.tisn);
    }

    /// `mlx5e_ktls_add_rx`.
    fn add_rx(&self, ctx: &TlsDevCtx, info: &[u8], start: u32) -> Result<(), i32> {
        let g = parse_info(info)?;
        let dek = self.create_key(&g.key)?;
        let tirn = match self.exec(&create_tir_in(self.res.tdn, self.res.rqtn), OUT_OBJN, 24) {
            Ok(n) => n,
            Err(e) => {
                self.destroy_key(dek);
                return Err(e);
            }
        };
        let p = RxPriv {
            tirn,
            dek,
            salt: g.salt,
            rec_seq: g.rec_seq,
            resync_seq: 0,
        };
        // The resync scheme: the device finds headers, the driver reads
        // their position back asynchronously.
        ctx.set_resync_type(SyncType::DriverReqAsync);
        if let Err(e) = self.post_rx_param_wqes(&p, start) {
            inc(&self.stats.rx_tls_resync_req_skip, 1);
            self.destroy_obj(MLX5_CMD_OP_DESTROY_TIR, tirn);
            self.destroy_key(dek);
            return Err(e);
        }
        self.rx.lock().insert(ctx.id(), p);
        inc(&self.stats.rx_tls_ctx, 1);
        Ok(())
    }

    /// `mlx5e_ktls_del_rx`.
    fn del_rx(&self, ctx: &TlsDevCtx) {
        let Some(p) = self.rx.lock().remove(&ctx.id()) else {
            return;
        };
        inc(&self.stats.rx_tls_del, 1);
        self.destroy_obj(MLX5_CMD_OP_DESTROY_TIR, p.tirn);
        self.destroy_key(p.dek);
    }

    fn rx_static_params(p: &RxPriv) -> StaticParams {
        StaticParams {
            initial_record_number: p.rec_seq,
            resync_tcp_sn: p.resync_seq,
            gcm_iv: *p.salt,
            dek_index: p.dek,
        }
    }

    /// `post_rx_param_wqes`: static then progress parameters on the ICOSQ.
    fn post_rx_param_wqes(&self, p: &RxPriv, next_record_tcp_sn: u32) -> Result<(), i32> {
        let mut pc = self.icosq_pc.lock();
        let sqn = self.res.icosq_sqn;
        let w = static_params_wqe(
            *pc,
            sqn,
            &Self::rx_static_params(p),
            p.tirn,
            false,
            OffloadDir::Rx,
        );
        self.hw.post(KtlsSq::Icosq, &w, &mut [])?;
        *pc = pc.wrapping_add(wqebbs(w.len()));
        let w = progress_params_wqe(*pc, sqn, p.tirn, false, next_record_tcp_sn, OffloadDir::Rx);
        self.hw.post(KtlsSq::Icosq, &w, &mut [])?;
        *pc = pc.wrapping_add(wqebbs(w.len()));
        Ok(())
    }

    /// `mlx5e_ktls_tx_post_param_wqes`.
    fn tx_post_param_wqes(
        &self,
        pc: &mut u16,
        p: &TxPriv,
        skip_static_post: bool,
        fence_first_post: bool,
    ) -> Result<(), i32> {
        let sqn = self.res.txq_sqn;
        let progress_fence = skip_static_post || !fence_first_post;
        if !skip_static_post {
            let params = StaticParams {
                initial_record_number: p.rec_seq,
                resync_tcp_sn: 0,
                gcm_iv: *p.salt,
                dek_index: p.dek,
            };
            let w = static_params_wqe(*pc, sqn, &params, p.tisn, fence_first_post, OffloadDir::Tx);
            self.hw.post(KtlsSq::Tx, &w, &mut [])?;
            *pc = pc.wrapping_add(wqebbs(w.len()));
        }
        let w = progress_params_wqe(*pc, sqn, p.tisn, progress_fence, 0, OffloadDir::Tx);
        self.hw.post(KtlsSq::Tx, &w, &mut [])?;
        *pc = pc.wrapping_add(wqebbs(w.len()));
        let w = nop_fence_wqe(*pc, sqn);
        self.hw.post(KtlsSq::Tx, &w, &mut [])?;
        *pc = pc.wrapping_add(1);
        Ok(())
    }

    /// `mlx5e_ktls_tx_handle_ooo`: repost the parameters of the record
    /// holding `seq` and replay its bytes before `seq`.
    fn tx_handle_ooo(
        &self,
        ctx: &TlsDevCtx,
        pc: &mut u16,
        seq: u32,
        datalen: u32,
    ) -> Result<SyncRet, i32> {
        // `tx_sync_info_get`.
        let Some(info) = ctx.tx_sync_info(seq) else {
            return Ok(SyncRet::Fail);
        };
        let ends_before = before(seq.wrapping_add(datalen).wrapping_sub(1), info.record_start);
        if info.before_offload {
            return Ok(if ends_before {
                SyncRet::SkipNoData
            } else {
                SyncRet::Fail
            });
        }
        // Already acknowledged (its record was released), or starting
        // before the record the core holds: nothing to resync from.
        if ends_before || before(seq, info.record_start) {
            return Ok(SyncRet::Fail);
        }
        // `tx_post_resync_params`.
        let rn_be = info.rcd_sn.to_be_bytes();
        let tisn = {
            let mut g = self.tx.lock();
            let p = g.get_mut(&ctx.id()).ok_or(EINVAL)?;
            let skip_static_post = p.rec_seq == rn_be;
            p.rec_seq = rn_be;
            self.tx_post_param_wqes(pc, p, skip_static_post, true)?;
            p.tisn
        };
        // DUMP WQEs, at most `hw_mtu` bytes each.
        let mtu = (self.res.hw_mtu.max(1)) as usize;
        let mut prefix = info.prefix;
        for chunk in prefix.chunks_mut(mtu) {
            let w = dump_wqe(
                *pc,
                self.res.txq_sqn,
                tisn,
                chunk.len() as u32,
                self.res.mkey,
            );
            self.hw.post(KtlsSq::Tx, &w, chunk)?;
            *pc = pc.wrapping_add(1);
            inc(&self.stats.tx_tls_dump_packets, 1);
            inc(&self.stats.tx_tls_dump_bytes, chunk.len() as u64);
        }
        Ok(SyncRet::Done)
    }

    /// `mlx5e_ktls_handle_tx_skb` and the send WQE: `payload` (TCP bytes
    /// from `seq`) leaves through the TIS; a model encrypts it in place.
    fn handle_tx(&self, ctx: &TlsDevCtx, seq: u32, payload: &mut [u8]) -> Result<(), i32> {
        if payload.is_empty() {
            return Ok(());
        }
        let datalen = payload.len() as u32;
        let mut pc = self.txq_pc.lock();
        let (expected, tisn) = {
            let mut g = self.tx.lock();
            let p = g.get_mut(&ctx.id()).ok_or(EINVAL)?;
            // `mlx5e_ktls_tx_offload_test_and_clear_pending`.
            if core::mem::take(&mut p.ctx_post_pending) {
                self.tx_post_param_wqes(&mut pc, p, false, false)?;
            }
            (p.expected_seq, p.tisn)
        };
        if expected != seq {
            inc(&self.stats.tx_tls_ooo, 1);
            match self.tx_handle_ooo(ctx, &mut pc, seq, datalen)? {
                SyncRet::Done => {}
                SyncRet::SkipNoData => {
                    // Bytes from before offload started: already
                    // encrypted by software, sent as they are.
                    inc(&self.stats.tx_tls_skip_no_sync_data, 1);
                    return Ok(());
                }
                SyncRet::Fail => {
                    inc(&self.stats.tx_tls_drop_no_sync_data, 1);
                    return Err(EIO);
                }
            }
        }
        if let Some(p) = self.tx.lock().get_mut(&ctx.id()) {
            p.expected_seq = seq.wrapping_add(datalen);
        }
        let w = send_wqe(*pc, self.res.txq_sqn, tisn, datalen, self.res.mkey);
        self.hw.post(KtlsSq::Tx, &w, payload)?;
        *pc = pc.wrapping_add(1);
        inc(&self.stats.tx_tls_encrypted_packets, 1);
        inc(&self.stats.tx_tls_encrypted_bytes, datalen.into());
        Ok(())
    }

    /// `mlx5e_ktls_handle_rx_skb`: the TLS field of the completion of the
    /// `len`-byte segment at TCP sequence `seq` of `ctx`'s flow.
    pub fn handle_rx_cqe(&self, ctx: &TlsDevCtx, tls_offload: u8, seq: u32, len: u32) {
        match tls_offload {
            CQE_TLS_OFFLOAD_NOT_DECRYPTED => {}
            CQE_TLS_OFFLOAD_DECRYPTED => {
                ctx.mark_decrypted(seq, len);
                inc(&self.stats.rx_tls_decrypted_packets, 1);
                inc(&self.stats.rx_tls_decrypted_bytes, len.into());
            }
            CQE_TLS_OFFLOAD_RESYNC => {
                inc(&self.stats.rx_tls_resync_req_pkt, 1);
                self.resync_update_sn(ctx, seq, len);
            }
            _ => inc(&self.stats.rx_tls_err, 1),
        }
    }

    /// `resync_update_sn` + `resync_handle_work`: the device found a
    /// candidate header in this segment; ask the core to log the record
    /// headers it parses here and read the device's tracker back.
    fn resync_update_sn(&self, ctx: &TlsDevCtx, seq: u32, len: u32) {
        let Some(tirn) = self.rx.lock().get(&ctx.id()).map(|p| p.tirn) else {
            return;
        };
        ctx.rx_resync_async_start(seq, len.min(u32::from(u16::MAX)) as u16);
        inc(&self.stats.rx_tls_resync_req_start, 1);
        let mut buf = [0u8; TLS_PROGRESS_PARAMS_LEN];
        let posted = {
            let mut pc = self.icosq_pc.lock();
            let w = get_psv_wqe(*pc, self.res.icosq_sqn, tirn, self.res.mkey);
            let r = self.hw.post(KtlsSq::Icosq, &w, &mut buf);
            *pc = pc.wrapping_add(1);
            r
        };
        if posted.is_err() {
            inc(&self.stats.rx_tls_resync_req_skip, 1);
            ctx.rx_resync_async_cancel();
            return;
        }
        self.get_psv_completion(ctx, &buf);
    }

    /// `mlx5e_ktls_handle_get_psv_completion`: a tracker following a
    /// candidate header the device has not been told about yet names that
    /// header's sequence number; anything else cancels the request.
    pub fn get_psv_completion(&self, ctx: &TlsDevCtx, buf: &[u8]) {
        let live = self.rx.lock().contains_key(&ctx.id());
        let pp = ProgressParams::decode(buf).filter(|pp| {
            pp.record_tracker_state == TRACKER_STATE_TRACKING
                && pp.auth_state == AUTH_STATE_NO_OFFLOAD
        });
        match pp {
            Some(pp) if live => {
                ctx.rx_resync_async_end(pp.hw_resync_tcp_sn);
                inc(&self.stats.rx_tls_resync_req_end, 1);
            }
            _ => {
                inc(&self.stats.rx_tls_resync_req_skip, 1);
                ctx.rx_resync_async_cancel();
            }
        }
    }

    /// `mlx5e_ktls_rx_resync` + `mlx5e_ktls_rx_handle_resync_list`: the
    /// record `rcd_sn` starts at `seq`; repost the TIR's static parameters.
    fn rx_resync(&self, ctx: &TlsDevCtx, seq: u32, rcd_sn: [u8; 8]) -> Result<(), i32> {
        let (w, tirn) = {
            let mut g = self.rx.lock();
            let Some(p) = g.get_mut(&ctx.id()) else {
                return Ok(());
            };
            p.rec_seq = rcd_sn;
            p.resync_seq = seq;
            (Self::rx_static_params(p), p.tirn)
        };
        let mut pc = self.icosq_pc.lock();
        let wqe = static_params_wqe(*pc, self.res.icosq_sqn, &w, tirn, false, OffloadDir::Rx);
        match self.hw.post(KtlsSq::Icosq, &wqe, &mut []) {
            Ok(()) => {
                *pc = pc.wrapping_add(wqebbs(wqe.len()));
                inc(&self.stats.rx_tls_resync_res_ok, 1);
                Ok(())
            }
            Err(e) => {
                inc(&self.stats.rx_tls_resync_res_retry, 1);
                Err(e)
            }
        }
    }
}

impl TlsDevOps for Mlx5Ktls {
    /// `mlx5e_ktls_add`.
    fn tls_dev_add(
        &self,
        _netdev: &str,
        ctx: &Arc<TlsDevCtx>,
        dir: OffloadDir,
        crypto_info: &[u8],
        start_tcp_sn: u32,
    ) -> Result<(), i32> {
        if !self.caps.type_check(crypto_info) {
            return Err(EOPNOTSUPP);
        }
        match dir {
            OffloadDir::Tx if self.caps.is_ktls_tx() => self.add_tx(ctx, crypto_info, start_tcp_sn),
            OffloadDir::Rx if self.caps.is_ktls_rx() => self.add_rx(ctx, crypto_info, start_tcp_sn),
            _ => Err(EOPNOTSUPP),
        }
    }

    /// `mlx5e_ktls_del`.
    fn tls_dev_del(&self, _netdev: &str, ctx: &Arc<TlsDevCtx>, dir: OffloadDir) {
        match dir {
            OffloadDir::Tx => self.del_tx(ctx),
            OffloadDir::Rx => self.del_rx(ctx),
        }
    }

    /// `mlx5e_ktls_resync`: RX only.
    fn tls_dev_resync(
        &self,
        _netdev: &str,
        ctx: &Arc<TlsDevCtx>,
        seq: u32,
        rcd_sn: [u8; 8],
        dir: OffloadDir,
    ) -> Result<(), i32> {
        match dir {
            OffloadDir::Rx => self.rx_resync(ctx, seq, rcd_sn),
            OffloadDir::Tx => Err(EOPNOTSUPP),
        }
    }

    fn tls_dev_xmit(
        &self,
        _netdev: &str,
        ctx: &Arc<TlsDevCtx>,
        seq: u32,
        payload: &mut [u8],
    ) -> Result<(), i32> {
        self.handle_tx(ctx, seq, payload)
    }
}
