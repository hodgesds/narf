// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2019 Mellanox Technologies.
// Copyright (c) 2013-2015, Mellanox Technologies, Ltd.  All rights reserved.
// Linux sources for portions of this file:
// - drivers/net/ethernet/mellanox/mlx5/core/lib/crypto.c, crypto.h (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/lib/crypto.c
//   Original authors: Mellanox Technologies
//   mlx5_create_encryption_key / mlx5_destroy_encryption_key and
//   mlx5_crypto_create_dek_key / mlx5_crypto_destroy_dek_key (one DEK per
//   key; the bulk pool is not ported), the key-purpose values.
// - include/linux/mlx5/mlx5_ifc.h (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/linux/mlx5/mlx5_ifc.h
//   Original authors: Mellanox Technologies
//   general_obj_in_cmd_hdr, encryption_key_obj, create_encryption_key_in.
// The mlx5 sources are dual-licensed; this file takes the GPL-2.0 option.
// Modified for NARF (Rust rewrite; moved out of the kTLS offload so kTLS
// and IPsec share it). Attribution updated 2026-12-17.
// Linux kernel credits: see LICENSES.md.

//! Data-encryption-key objects (`lib/crypto.c`): the `ENCRYPTION_KEY`
//! general object every mlx5 inline-crypto offload names its key by.
//!
//! kTLS ([`super::ktls`]) and IPsec ([`super::ipsec`]) both create one
//! DEK per key through [`create`] and release it through [`destroy`];
//! only the key purpose differs. The command buffer holding the key is
//! a `Zeroizing` buffer dropped right after the command, which scrubs it
//! (`memzero_explicit` in Linux).
//!
//! [`parse_create_in`] is the firmware side of the same layout, for the
//! device models of both offloads.

use alloc::{vec, vec::Vec};

use narf_lib::errno;
use narf_net::ktls::Zeroizing;

use super::bit_field::{read_bits_be, write_bits_be};

const EINVAL: i32 = errno::EINVAL as i32;

pub const MLX5_CMD_OP_CREATE_GENERAL_OBJECT: u16 = 0xa00;
pub const MLX5_CMD_OP_MODIFY_GENERAL_OBJECT: u16 = 0xa01;
pub const MLX5_CMD_OP_QUERY_GENERAL_OBJECT: u16 = 0xa02;
pub const MLX5_CMD_OP_DESTROY_GENERAL_OBJECT: u16 = 0xa03;

/// `MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY`.
pub const MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY: u16 = 0xc;
/// `MLX5_HCA_CAP_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY`.
pub const MLX5_HCA_CAP_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY: u64 = 1 << 0xc;
pub const MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_128: u8 = 0x0;
pub const MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_256: u8 = 0x1;
pub const MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_TLS: u8 = 0x1;
pub const MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_IPSEC: u8 = 0x2;

/// `general_obj_in_cmd_hdr` / `general_obj_out_cmd_hdr` length.
pub const GENERAL_OBJ_HDR_LEN: usize = 0x10;
pub const CREATE_ENCRYPTION_KEY_IN_LEN: usize = 0x210;
/// `general_obj_in_cmd_hdr.obj_type` (bit offset).
pub const OBJ_HDR_OBJ_TYPE: usize = 0x30;
/// `general_obj_{in,out}_cmd_hdr.obj_id` (bit offset).
pub const OBJ_HDR_OBJ_ID: usize = 0x40;
/// `create_encryption_key_in.encryption_key_object` (bit offset).
pub const DEK_OBJ: usize = 0x80;
pub const DEK_KEY_SIZE: usize = 0x54;
pub const DEK_KEY_PURPOSE: usize = 0x5c;
pub const DEK_PD: usize = 0x68;
/// `encryption_key_obj.key` (bytes).
pub const DEK_KEY_BYTE: usize = 0x40;

/// What a DEK is for (`MLX5_ACCEL_OBJ_*_KEY` → `key_purpose`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DekPurpose {
    Tls = MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_TLS,
    Ipsec = MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_IPSEC,
}

/// `mlx5_crypto_create_dek_key`'s `create_encryption_key_in`: a DEK
/// holding `key` (16 or 32 bytes; a 128-bit key sits in `key[1]`, the
/// reserved high half left zero). The caller drops the buffer right after
/// the command, which scrubs it.
pub fn create_dek_in(key: &[u8], pdn: u32, purpose: DekPurpose) -> Result<Zeroizing<Vec<u8>>, i32> {
    let size = match key.len() {
        16 => MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_128,
        32 => MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_256,
        _ => return Err(EINVAL),
    };
    let mut b = Zeroizing::new(vec![0u8; CREATE_ENCRYPTION_KEY_IN_LEN]);
    write_bits_be(&mut b, 0, 16, MLX5_CMD_OP_CREATE_GENERAL_OBJECT.into());
    write_bits_be(
        &mut b,
        OBJ_HDR_OBJ_TYPE,
        16,
        MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY.into(),
    );
    write_bits_be(&mut b, DEK_OBJ + DEK_KEY_PURPOSE, 4, purpose as u64);
    write_bits_be(&mut b, DEK_OBJ + DEK_PD, 24, u64::from(pdn & 0xff_ffff));
    write_bits_be(&mut b, DEK_OBJ + DEK_KEY_SIZE, 4, size.into());
    let at = DEK_OBJ / 8 + DEK_KEY_BYTE + if key.len() == 16 { 16 } else { 0 };
    b[at..at + key.len()].copy_from_slice(key);
    Ok(b)
}

/// `mlx5_crypto_destroy_dek_key`'s `general_obj_in_cmd_hdr`.
pub fn destroy_dek_in(obj_id: u32) -> [u8; GENERAL_OBJ_HDR_LEN] {
    let mut b = [0u8; GENERAL_OBJ_HDR_LEN];
    write_bits_be(&mut b, 0, 16, MLX5_CMD_OP_DESTROY_GENERAL_OBJECT.into());
    write_bits_be(
        &mut b,
        OBJ_HDR_OBJ_TYPE,
        16,
        MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY.into(),
    );
    write_bits_be(&mut b, OBJ_HDR_OBJ_ID, 32, obj_id.into());
    b
}

/// `mlx5_create_encryption_key`: run `create_encryption_key_in` through
/// `exec` (the command interface; it returns the command output) and
/// return the DEK's object id. `EINVAL` when the device has no
/// `ENCRYPTION_KEY` objects (`general_obj_types`).
pub fn create(
    exec: impl FnOnce(&[u8]) -> Result<Vec<u8>, i32>,
    general_obj_types: u64,
    pdn: u32,
    key: &[u8],
    purpose: DekPurpose,
) -> Result<u32, i32> {
    if general_obj_types & MLX5_HCA_CAP_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY == 0 {
        return Err(EINVAL);
    }
    let input = create_dek_in(key, pdn, purpose)?;
    let out = exec(&input)?;
    drop(input);
    obj_out(&out)
}

/// `mlx5_destroy_encryption_key`. Errors are not reported (Linux ignores
/// them too).
pub fn destroy(exec: impl FnOnce(&[u8]) -> Result<Vec<u8>, i32>, obj_id: u32) {
    let _ = exec(&destroy_dek_in(obj_id));
}

/// `general_obj_out_cmd_hdr`: the command status (`cmd_status_to_err`)
/// and `obj_id`. Short output is `EIO`.
pub fn obj_out(out: &[u8]) -> Result<u32, i32> {
    if out.len() < GENERAL_OBJ_HDR_LEN {
        return Err(errno::EIO as i32);
    }
    match super::ktls::cmd_status_to_err(out[0]) {
        0 => Ok(read_bits_be(out, OBJ_HDR_OBJ_ID, 32) as u32),
        e => Err(-e),
    }
}

/// The firmware side of [`create_dek_in`], for the device models: the
/// purpose and the key bytes of a well-formed `CREATE_GENERAL_OBJECT`
/// of type `ENCRYPTION_KEY`, or `None` when the layout is wrong (a
/// nonzero reserved half of a 128-bit key included).
pub fn parse_create_in(input: &[u8]) -> Option<(u8, Zeroizing<Vec<u8>>)> {
    if input.len() < CREATE_ENCRYPTION_KEY_IN_LEN
        || read_bits_be(input, OBJ_HDR_OBJ_TYPE, 16) as u16
            != MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY
    {
        return None;
    }
    let purpose = read_bits_be(input, DEK_OBJ + DEK_KEY_PURPOSE, 4) as u8;
    let at = DEK_OBJ / 8 + DEK_KEY_BYTE;
    let key = match read_bits_be(input, DEK_OBJ + DEK_KEY_SIZE, 4) as u8 {
        MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_128 => {
            if input[at..at + 16].iter().any(|&b| b != 0) {
                return None;
            }
            &input[at + 16..at + 32]
        }
        MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_256 => &input[at..at + 32],
        _ => return None,
    };
    Some((purpose, Zeroizing::new(key.to_vec())))
}
