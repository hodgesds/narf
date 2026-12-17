// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2017 Mellanox Technologies. All rights reserved.
// Copyright (c) 2017, Mellanox Technologies inc. All rights reserved.
// Copyright (c) 2020, Mellanox Technologies inc. All rights reserved.
// Copyright (c) 2022, NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// Copyright (c) 2013-2015, Mellanox Technologies, Ltd.  All rights reserved.
// Linux sources for portions of this file:
// - drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec.c, ipsec.h (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec.c
//   Original authors: Mellanox Technologies
//   mlx5e_xfrm_validate_state, mlx5e_ipsec_build_accel_xfrm_attrs,
//   mlx5e_ipsec_update_esn_state, mlx5e_ipsec_init_limits (one round),
//   mlx5e_xfrm_add_state / _del_state / _free_state, _advance_esn_state,
//   _update_stats, mlx5e_xfrm_validate_policy, the policy attrs and masks,
//   mlx5e_xfrm_add_policy / _del_policy, mlx5e_ipsec_build_netdev,
//   MLX5_IPSEC_CAP_*.
// - drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_offload.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_offload.c
//   Original authors: Mellanox Technologies
//   mlx5_ipsec_device_caps, mlx5e_ipsec_packet_setup, mlx5_create_ipsec_obj,
//   mlx5_destroy_ipsec_obj, mlx5_ipsec_create_sa_ctx, mlx5_modify_ipsec_obj,
//   the ASO update helpers, mlx5e_ipsec_handle_limits (one round),
//   mlx5e_ipsec_handle_event, mlx5e_ipsec_aso_query.
// - drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_fs.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_fs.c
//   Original authors: Mellanox Technologies
//   The RX (SA, status, policy) and TX (policy, SA, status) flow tables,
//   setup_fte_*, setup_modify_header, setup_pkt_transport_reformat,
//   rx_add_rule, rx_add_rule_drop_auth_trailer, tx_add_rule, tx_add_policy,
//   rx_add_policy, the status pass / drop-all rules, the counters and
//   mlx5e_accel_ipsec_fs_read_stats.
// - drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_rxtx.c, ipsec_rxtx.h (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_rxtx.c
//   Original authors: Mellanox Technologies
//   mlx5e_ipsec_remove_trailer, mlx5e_ipsec_set_swp, mlx5e_ipsec_tx_build_eseg,
//   mlx5e_ipsec_handle_tx_skb, mlx5e_ipsec_handle_tx_wqe,
//   mlx5e_ipsec_offload_handle_rx_skb, MLX5_IPSEC_METADATA_*.
// - drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_stats.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_stats.c
//   Original authors: Mellanox Technologies
//   The IPsec counter names.
// - drivers/net/ethernet/mellanox/mlx5/core/lib/aso.c, aso.h (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/mellanox/mlx5/core/lib/aso.c
//   Original authors: NVIDIA Corporation & affiliates
//   mlx5_aso_build_wqe, mlx5_wqe_aso_ctrl_seg, the ASO enums.
// - include/linux/mlx5/mlx5_ifc.h, qp.h, device.h (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/linux/mlx5/mlx5_ifc.h
//   Original authors: Mellanox Technologies
//   ipsec_cap, ipsec_obj, ipsec_aso, the cmd_hca_cap / ethernet / flow-table
//   capability bits, create_flow_table_in, create_flow_group_in, set_fte_in,
//   flow_context, fte_match_param, dest_format, set_action_in,
//   alloc_modify_header_context_in, alloc_packet_reformat_context_in, the
//   flow counter commands, mlx5_wqe_eth_seg and the trailer / SWP / FT
//   metadata bits.
// Related Linux source (v7.3-rc4): net/xfrm/xfrm_device.c.
// The mlx5 sources are dual-licensed; this file takes the GPL-2.0 option.
// Modified for NARF (Rust rewrite over narf_net::xfrm::device; the command
// interface, the TX SQ and the ASO SQ sit behind the IpsecHw trait).
// Attribution updated 2026-12-17.
// Linux kernel credits: see LICENSES.md.

//! mlx5 IPsec offload (`en_accel/ipsec*.c`): ConnectX-6 Dx and later
//! run ESP AES-GCM for [`narf_net::xfrm::device`], either per packet
//! (crypto offload: the stack builds the ESP packet, the device encrypts
//! or decrypts it) or whole (packet offload: the device also matches the
//! policy, adds or strips the ESP header and keeps the sequence numbers,
//! the replay window and the packet lifetime).
//!
//! An SA is a DEK ([`super::dek`], purpose IPsec), an IPsec general
//! object naming the DEK, the salt and (packet offload) an ASO context,
//! and one flow-table rule that matches the SA's packets and applies the
//! object. RX: SA table (decrypt, mark the packet's metadata with the
//! object id) → status table (pass on a clean syndrome, drop and count
//! the rest) → policy table (packet offload) → the TIR. The CQE's
//! `ft_metadata` hands the object id to [`Mlx5Ipsec::rx_handle`], which
//! finds the SA for the stack. TX: policy table (packet offload: set
//! `reg_c_4` to the template's reqid) → SA table (crypto offload: match
//! the `FT_META_IPSEC` the send WQE's Ethernet segment carries) → status
//! table (count).
//!
//! **Model-tested only.** As with kTLS, [`IpsecHw`] is the seam (command
//! execution, the TX SQ and the ASO SQ), implemented by the firmware model
//! in the tests (`ipsec_model.rs`); the live built-in datapath does not
//! post these WQEs yet. Not ported: UDP encapsulation and tunnel-mode
//! packet offload (the capabilities are not reported, so such SAs fail
//! as on a device without them), policy priorities (no chains), the RX SA
//! selector table, the replay-drop rule, the eswitch / RoCE / MPV paths,
//! ESP TX checksum and GSO, and lifetimes of 2^31 packets or more.

use alloc::{collections::BTreeMap, sync::Arc, vec, vec::Vec};
use core::fmt;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_lib::{errno, sync::IrqSafeSpinLock};
use narf_net::iface;
use narf_net::ktls::Zeroizing;
use narf_net::xfrm::device::{
    self as xdev, DevOffload, XfrmDevOps, XfrmRxOffload, XfrmTxOffload, CRYPTO_SUCCESS,
    NETIF_F_HW_ESP, XFRM_DEV_OFFLOAD_CRYPTO, XFRM_DEV_OFFLOAD_FLAG_ACQ, XFRM_DEV_OFFLOAD_IN,
    XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_PACKET,
};
use narf_net::xfrm::policy::XfrmPolicy;
use narf_net::xfrm::replay::Mode as ReplayMode;
use narf_net::xfrm::state::XfrmState;
use narf_net::xfrm::uapi::{
    XAddr, AF_INET, AF_INET6, IPPROTO_ESP, IPPROTO_IPV6, IPPROTO_TCP, IPPROTO_UDP, XFRM_INF,
    XFRM_MODE_TRANSPORT, XFRM_MODE_TUNNEL, XFRM_POLICY_ALLOW, XFRM_POLICY_BLOCK,
    XFRM_POLICY_TYPE_MAIN,
};

use super::bit_field::{read_bits_be, write_bits_be};
use super::dek::{
    self, DekPurpose, GENERAL_OBJ_HDR_LEN, MLX5_CMD_OP_CREATE_GENERAL_OBJECT,
    MLX5_CMD_OP_DESTROY_GENERAL_OBJECT, MLX5_CMD_OP_MODIFY_GENERAL_OBJECT,
    MLX5_CMD_OP_QUERY_GENERAL_OBJECT, OBJ_HDR_OBJ_ID, OBJ_HDR_OBJ_TYPE,
};
use super::ktls::cmd_status_to_err;

const EINVAL: i32 = errno::EINVAL as i32;
const EIO: i32 = errno::EIO as i32;
const ENOMEM: i32 = errno::ENOMEM as i32;
const EOPNOTSUPP: i32 = errno::EOPNOTSUPP as i32;

// ── Constants (mlx5_ifc.h, device.h, qp.h, ipsec*.h) ───────────────

/// `MLX5_CAP_ETHERNET_OFFLOADS`, `MLX5_CAP_FLOW_TABLE`, `MLX5_CAP_IPSEC`:
/// the `QUERY_HCA_CAP` capability types [`IpsecCaps::parse`] reads.
pub const MLX5_CAP_ETHERNET_OFFLOADS: u16 = 0x1;
pub const MLX5_CAP_FLOW_TABLE: u16 = 0x7;
pub const MLX5_CAP_IPSEC: u16 = 0x15;

pub const MLX5_IPSEC_CAP_CRYPTO: u32 = 1 << 0;
pub const MLX5_IPSEC_CAP_ESN: u32 = 1 << 1;
pub const MLX5_IPSEC_CAP_PACKET_OFFLOAD: u32 = 1 << 2;

/// `MLX5_GENERAL_OBJECT_TYPES_IPSEC`.
pub const MLX5_GENERAL_OBJECT_TYPES_IPSEC: u16 = 0x13;
pub const MLX5_HCA_CAP_GENERAL_OBJECT_TYPES_IPSEC: u64 = 1 << 0x13;
pub const MLX5_IPSEC_OBJECT_ICV_LEN_16B: u64 = 0;
pub const MLX5_IPSEC_ASO_REG_C_4_5: u64 = 0x2;
pub const MLX5_IPSEC_ASO_MODE: u64 = 0x0;
pub const MLX5_IPSEC_ASO_REPLAY_PROTECTION: u64 = 0x1;
pub const MLX5_IPSEC_ASO_INC_SN: u64 = 0x2;
pub const MLX5_MODIFY_IPSEC_BITMASK_ESN_OVERLAP: u64 = 1 << 0;
pub const MLX5_MODIFY_IPSEC_BITMASK_ESN_MSB: u64 = 1 << 1;
/// `MLX5E_IPSEC_ESN_SCOPE_MID`.
pub const ESN_SCOPE_MID: u32 = 0x8000_0000;

pub const MLX5_CMD_OP_CREATE_FLOW_TABLE: u16 = 0x930;
pub const MLX5_CMD_OP_DESTROY_FLOW_TABLE: u16 = 0x931;
pub const MLX5_CMD_OP_CREATE_FLOW_GROUP: u16 = 0x933;
pub const MLX5_CMD_OP_DESTROY_FLOW_GROUP: u16 = 0x934;
pub const MLX5_CMD_OP_SET_FLOW_TABLE_ENTRY: u16 = 0x936;
pub const MLX5_CMD_OP_DELETE_FLOW_TABLE_ENTRY: u16 = 0x938;
pub const MLX5_CMD_OP_ALLOC_FLOW_COUNTER: u16 = 0x939;
pub const MLX5_CMD_OP_DEALLOC_FLOW_COUNTER: u16 = 0x93a;
pub const MLX5_CMD_OP_QUERY_FLOW_COUNTER: u16 = 0x93b;
pub const MLX5_CMD_OP_ALLOC_PACKET_REFORMAT_CONTEXT: u16 = 0x93d;
pub const MLX5_CMD_OP_DEALLOC_PACKET_REFORMAT_CONTEXT: u16 = 0x93e;
pub const MLX5_CMD_OP_ALLOC_MODIFY_HEADER_CONTEXT: u16 = 0x940;
pub const MLX5_CMD_OP_DEALLOC_MODIFY_HEADER_CONTEXT: u16 = 0x941;

pub const MLX5_FLOW_TABLE_TYPE_NIC_RX: u8 = 0x0;
pub const MLX5_FLOW_TABLE_TYPE_NIC_TX: u8 = 0x1;

pub const MLX5_FLOW_CONTEXT_ACTION_ALLOW: u16 = 0x1;
pub const MLX5_FLOW_CONTEXT_ACTION_DROP: u16 = 0x2;
pub const MLX5_FLOW_CONTEXT_ACTION_FWD_DEST: u16 = 0x4;
pub const MLX5_FLOW_CONTEXT_ACTION_COUNT: u16 = 0x8;
pub const MLX5_FLOW_CONTEXT_ACTION_PACKET_REFORMAT: u16 = 0x10;
pub const MLX5_FLOW_CONTEXT_ACTION_MOD_HDR: u16 = 0x40;
pub const MLX5_FLOW_CONTEXT_ACTION_CRYPTO_DECRYPT: u16 = 0x1000;
pub const MLX5_FLOW_CONTEXT_ACTION_CRYPTO_ENCRYPT: u16 = 0x2000;

pub const MLX5_IFC_FLOW_DESTINATION_TYPE_FLOW_TABLE: u8 = 0x1;
pub const MLX5_IFC_FLOW_DESTINATION_TYPE_TIR: u8 = 0x2;

pub const MLX5_MATCH_OUTER_HEADERS: u8 = 1 << 0;
pub const MLX5_MATCH_MISC_PARAMETERS: u8 = 1 << 1;
pub const MLX5_MATCH_MISC_PARAMETERS_2: u8 = 1 << 3;

pub const MLX5_ACTION_TYPE_SET: u64 = 0x1;
pub const MLX5_ACTION_IN_FIELD_METADATA_REG_B: u64 = 0x50;
pub const MLX5_ACTION_IN_FIELD_METADATA_REG_C_2: u64 = 0x53;
pub const MLX5_ACTION_IN_FIELD_METADATA_REG_C_4: u64 = 0x55;

pub const MLX5_REFORMAT_TYPE_ADD_ESP_TRANSPORT_OVER_IPV4: u8 = 0x5;
pub const MLX5_REFORMAT_TYPE_DEL_ESP_TRANSPORT: u8 = 0x8;
pub const MLX5_REFORMAT_TYPE_ADD_ESP_TRANSPORT_OVER_IPV6: u8 = 0xb;
/// `MLX5_REFORMAT_TYPE_ADD_ESP_TRANSPORT_SIZE`.
pub const ADD_ESP_TRANSPORT_SIZE: usize = 16;

/// `MLX5_IPSEC_ASO_OK` / `MLX5_IPSEC_ASO_SW_CRYPTO_OFFLOAD`: the
/// `reg_c_4` values the status table passes.
pub const MLX5_IPSEC_ASO_OK: u64 = 0;
pub const MLX5_IPSEC_ASO_SW_CRYPTO_OFFLOAD: u64 = 0xaa;
/// `ipsec_syndrome` values the per-SA status rules drop.
pub const SYNDROME_BAD_AUTH: u64 = 1;
pub const SYNDROME_BAD_TRAILER: u64 = 2;

/// `MLX5_ETH_WQE_FT_META_IPSEC`.
pub const MLX5_ETH_WQE_FT_META_IPSEC: u32 = 1 << 8;
pub const MLX5_ETH_WQE_TRAILER_HDR_OUTER_IP_ASSOC: u32 = 1 << 26;
pub const MLX5_ETH_WQE_TRAILER_HDR_OUTER_L4_ASSOC: u32 = 1 << 27;
pub const MLX5_ETH_WQE_INSERT_TRAILER: u32 = 1 << 30;
pub const MLX5_ETH_WQE_SWP_INNER_L3_IPV6: u8 = 1 << 0;
pub const MLX5_ETH_WQE_SWP_INNER_L4_UDP: u8 = 1 << 1;
pub const MLX5_ETH_WQE_SWP_OUTER_L3_IPV6: u8 = 1 << 4;
pub const MLX5_ETH_WQE_SWP_OUTER_L4_UDP: u8 = 1 << 5;
/// `MLX5_INLINE_SEG`.
pub const MLX5_INLINE_SEG: u32 = 0x8000_0000;

pub const MLX5_OPCODE_SEND: u8 = 0x0a;
pub const MLX5_OPCODE_ACCESS_ASO: u8 = 0x2d;
pub const MLX5_ACCESS_ASO_OPC_MOD_IPSEC: u8 = 0x0;
/// `MLX5_WQE_CTRL_CQ_UPDATE`.
pub const MLX5_WQE_CTRL_CQ_UPDATE: u8 = 2 << 2;
pub const ASO_CTRL_READ_EN: u32 = 1;
pub const MLX5_ASO_ALWAYS_TRUE: u8 = 1;
pub const MLX5_ASO_DATA_MASK_MODE_BITWISE_64BIT: u8 = 0;
/// `MLX5_IPSEC_ASO_REMOVE_FLOW_PKT_CNT_OFFSET` / `_SOFT_LFT_OFFSET`
/// (dword offsets of the 64-bit word an ASO update writes).
pub const ASO_REMOVE_FLOW_PKT_CNT_OFFSET: u8 = 0;
pub const ASO_REMOVE_FLOW_SOFT_LFT_OFFSET: u8 = 1;

// Structure sizes in bytes.
pub const CMD_OUT_LEN: usize = 0x10;
pub const IPSEC_OBJ_LEN: usize = 0x80;
pub const CREATE_IPSEC_OBJ_IN_LEN: usize = GENERAL_OBJ_HDR_LEN + IPSEC_OBJ_LEN;
pub const QUERY_IPSEC_OBJ_OUT_LEN: usize = GENERAL_OBJ_HDR_LEN + IPSEC_OBJ_LEN;
/// `ipsec_aso`: the ASO context an ACCESS_ASO WQE reads back.
pub const ASO_CTX_LEN: usize = 0x40;
pub const FTE_MATCH_LEN: usize = 0x200;
pub const CREATE_FLOW_TABLE_IN_LEN: usize = 0x40;
pub const CREATE_FLOW_GROUP_IN_LEN: usize = 0x400;
/// `set_fte_in` without its destination list (8 bytes an entry).
pub const SET_FTE_IN_LEN: usize = 0x340;
pub const DEST_LEN: usize = 8;
pub const DELETE_FTE_IN_LEN: usize = 0x40;
pub const DESTROY_FLOW_GROUP_IN_LEN: usize = 0x40;
pub const DESTROY_FLOW_TABLE_IN_LEN: usize = 0x40;
/// `alloc_modify_header_context_in` without its actions (8 bytes each).
pub const ALLOC_MODIFY_HEADER_IN_LEN: usize = 0x10;
/// `alloc_packet_reformat_context_in` up to `reformat_data`.
pub const ALLOC_PACKET_REFORMAT_IN_LEN: usize = 0x22;
pub const DEALLOC_IN_LEN: usize = 0x10;
pub const QUERY_FLOW_COUNTER_IN_LEN: usize = 0x20;
pub const QUERY_FLOW_COUNTER_OUT_LEN: usize = 0x20;
/// `mlx5_aso_wqe`: control segment and `mlx5_wqe_aso_ctrl_seg`.
pub const ASO_WQE_LEN: usize = 64;
pub const ETH_SEG_LEN: usize = 16;

// Bit offsets (shared with the device model).
pub const HCA_CAP_IPSEC_OFFLOAD: usize = 0x46a;
pub const HCA_CAP_LOG_MAX_DEK: usize = 0x5b3;
pub const HCA_CAP_GENERAL_OBJ_TYPES: usize = 0x400;
pub const ETH_CAP_SWP: usize = 0x20;
pub const ETH_CAP_INSERT_TRAILER: usize = 0x2a;
pub const FT_RX_DECAP: usize = 0x208;
pub const FT_RX_IPSEC_DECRYPT: usize = 0x21d;
pub const FT_RX_REFORMAT_DEL_ESP_TRANSPORT: usize = 0x243;
pub const FT_TX_IPSEC_ENCRYPT: usize = 0x81c;
pub const FT_TX_REFORMAT_ADD_ESP_TRANSPORT: usize = 0x840;
pub const IPSEC_CAP_FULL_OFFLOAD: usize = 0x0;
pub const IPSEC_CAP_CRYPTO_OFFLOAD: usize = 0x1;
pub const IPSEC_CAP_ESN: usize = 0x2;
pub const IPSEC_CAP_GCM_256_ENCRYPT: usize = 0x3;
pub const IPSEC_CAP_GCM_128_ENCRYPT: usize = 0x4;
pub const IPSEC_CAP_GCM_256_DECRYPT: usize = 0x5;
pub const IPSEC_CAP_GCM_128_DECRYPT: usize = 0x6;
pub const IPSEC_CAP_LOG_MAX_OFFLOAD: usize = 0xb;
/// The capability pages [`IpsecCaps::encode`] writes.
pub const CAP_PAGE_LEN: usize = 0x200;

/// `create_ipsec_obj_in.ipsec_object`; fields relative to it.
pub const IPSEC_OBJ: usize = 0x80;
pub const OBJ_MODIFY_FIELD_SELECT: usize = 0x0;
pub const OBJ_FULL_OFFLOAD: usize = 0x40;
pub const OBJ_ESN_EN: usize = 0x42;
pub const OBJ_ESN_OVERLAP: usize = 0x43;
pub const OBJ_ICV_LENGTH: usize = 0x46;
pub const OBJ_ASO_RETURN_REG: usize = 0x4c;
pub const OBJ_ESN_MSB: usize = 0x60;
pub const OBJ_DEKN: usize = 0x88;
pub const OBJ_SALT: usize = 0xa0;
pub const OBJ_IMPLICIT_IV: usize = 0xc0;
pub const OBJ_ASO_ACCESS_PD: usize = 0x108;
pub const OBJ_ASO: usize = 0x200;
/// `ipsec_aso` fields, relative to it.
pub const ASO_VALID: usize = 0x0;
pub const ASO_MODE: usize = 0x2;
pub const ASO_WINDOW_SZ: usize = 0x4;
pub const ASO_SOFT_LFT_ARM: usize = 0x6;
pub const ASO_HARD_LFT_ARM: usize = 0x7;
pub const ASO_REMOVE_FLOW_ENABLE: usize = 0x8;
pub const ASO_ESN_EVENT_ARM: usize = 0x9;
pub const ASO_REMOVE_FLOW_PKT_CNT: usize = 0x20;
pub const ASO_REMOVE_FLOW_SOFT_LFT: usize = 0x40;
pub const ASO_MODE_PARAMETER: usize = 0xe0;

/// `create_flow_table_in` and friends.
pub const FT_TABLE_TYPE: usize = 0x80;
pub const FT_TABLE_ID: usize = 0xa8;
pub const FT_LEVEL: usize = 0xc8;
pub const FT_LOG_SIZE: usize = 0xd8;
pub const FG_START: usize = 0xe0;
pub const FG_END: usize = 0x120;
pub const FG_MATCH_ENABLE: usize = 0x1f8;
/// `create_flow_group_in.match_criteria` (bytes).
pub const FG_CRITERIA_BYTE: usize = 0x40;
pub const FG_GROUP_ID_IN: usize = 0xc0;
pub const FTE_FLOW_INDEX: usize = 0x100;
/// `set_fte_in.flow_context`; fields relative to it.
pub const FTE_CTX: usize = 0x200;
pub const FC_GROUP_ID: usize = 0x20;
pub const FC_ACTION: usize = 0x70;
pub const FC_CRYPTO_TYPE: usize = 0x84;
pub const FC_DEST_LIST_SIZE: usize = 0x88;
pub const FC_COUNTER_LIST_SIZE: usize = 0xa8;
pub const FC_PACKET_REFORMAT_ID: usize = 0xc0;
pub const FC_MODIFY_HEADER_ID: usize = 0xe0;
pub const FC_CRYPTO_OBJ_ID: usize = 0x120;
/// `flow_context.match_value` (bytes, from the start of `set_fte_in`).
pub const FTE_MATCH_VALUE_BYTE: usize = 0x80;
/// Output ids: `create_flow_table_out.table_id`, `create_flow_group_out.group_id`
/// (24 bits); `alloc_*_out` ids (32 bits).
pub const OUT_ID24: usize = 0x48;
pub const OUT_ID32: usize = 0x40;
pub const MODHDR_TABLE_TYPE: usize = 0x60;
pub const MODHDR_NUM_ACTIONS: usize = 0x78;
pub const REFORMAT_CTX: usize = 0xe0;
pub const REFORMAT_TYPE: usize = 0x0;
pub const REFORMAT_PARAM_0: usize = 0xc;
pub const REFORMAT_DATA_SIZE: usize = 0x16;
pub const QFC_COUNTER_ID: usize = 0xe0;
pub const QFC_PACKETS: usize = 0x80;
pub const QFC_OCTETS: usize = 0xc0;

/// `fte_match_param` fields.
pub const M_IP_PROTOCOL: usize = 0x80;
pub const M_FRAG: usize = 0x92;
pub const M_IP_VERSION: usize = 0x93;
pub const M_TCP_SPORT: usize = 0xa0;
pub const M_TCP_DPORT: usize = 0xb0;
pub const M_UDP_SPORT: usize = 0xe0;
pub const M_UDP_DPORT: usize = 0xf0;
pub const M_SRC_IP: usize = 0x100;
pub const M_DST_IP: usize = 0x180;
pub const M_OUTER_ESP_SPI: usize = 0x380;
pub const M_REG_C_4: usize = 0x6e0;
pub const M_REG_C_2: usize = 0x720;
pub const M_REG_A: usize = 0x780;
pub const M_IPSEC_SYNDROME: usize = 0x7b0;

/// Flow-table sizes: the SA and policy tables hold groups of
/// [`GROUP_SIZE`] rules; the last entries hold the fixed rules.
pub const TABLE_LOG_SIZE: u32 = 10;
pub const GROUP_SIZE: u32 = 64;
/// Flow-table levels (`MLX5E_ACCEL_FS_*_FT_LEVEL` order).
pub const LEVEL_RX_SA: u8 = 1;
pub const LEVEL_RX_STATUS: u8 = 2;
pub const LEVEL_RX_POL: u8 = 3;
pub const LEVEL_TX_POL: u8 = 0;
pub const LEVEL_TX_SA: u8 = 1;
pub const LEVEL_TX_STATUS: u8 = 2;

const AES_GCM_NAME: &str = "rfc4106(gcm(aes))";
const ICV_LEN: usize = 16;

fn set(buf: &mut [u8], bit: usize, width: usize, value: u64) {
    write_bits_be(buf, bit, width, value);
}

/// A capability bit, `false` past the end of a short page.
fn cap(buf: &[u8], bit: usize, width: usize) -> u64 {
    if (bit + width).div_ceil(8) > buf.len() {
        return 0;
    }
    read_bits_be(buf, bit, width)
}

fn cmd_out(out: &[u8], id_bit: usize, id_width: usize) -> Result<u32, i32> {
    if out.len() < CMD_OUT_LEN {
        return Err(EIO);
    }
    match cmd_status_to_err(out[0]) {
        0 => Ok(read_bits_be(out, id_bit, id_width) as u32),
        e => Err(-e),
    }
}

// ── Capabilities ───────────────────────────────────────────────────

/// The capability bits `mlx5_ipsec_device_caps` reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpsecCaps {
    pub ipsec_offload: bool,
    pub log_max_dek: u8,
    pub general_obj_types: u64,
    pub swp: bool,
    pub insert_trailer: bool,
    pub rx_ipsec_decrypt: bool,
    pub rx_decap: bool,
    pub rx_reformat_del_esp_transport: bool,
    pub tx_ipsec_encrypt: bool,
    pub tx_reformat_add_esp_transport: bool,
    pub full_offload: bool,
    pub crypto_offload: bool,
    pub esn: bool,
    pub gcm_128_encrypt: bool,
    pub gcm_128_decrypt: bool,
    pub gcm_256_encrypt: bool,
    pub gcm_256_decrypt: bool,
    pub log_max_ipsec_offload: u8,
}

impl IpsecCaps {
    /// From the current `cmd_hca_cap`, `per_protocol_networking_offload_caps`,
    /// `flow_table_nic_cap` and `ipsec_cap` pages.
    pub fn parse(general: &[u8], eth: &[u8], ft: &[u8], ipsec: &[u8]) -> Self {
        let b = |buf: &[u8], bit| cap(buf, bit, 1) != 0;
        Self {
            ipsec_offload: b(general, HCA_CAP_IPSEC_OFFLOAD),
            log_max_dek: cap(general, HCA_CAP_LOG_MAX_DEK, 5) as u8,
            general_obj_types: cap(general, HCA_CAP_GENERAL_OBJ_TYPES, 64),
            swp: b(eth, ETH_CAP_SWP),
            insert_trailer: b(eth, ETH_CAP_INSERT_TRAILER),
            rx_ipsec_decrypt: b(ft, FT_RX_IPSEC_DECRYPT),
            rx_decap: b(ft, FT_RX_DECAP),
            rx_reformat_del_esp_transport: b(ft, FT_RX_REFORMAT_DEL_ESP_TRANSPORT),
            tx_ipsec_encrypt: b(ft, FT_TX_IPSEC_ENCRYPT),
            tx_reformat_add_esp_transport: b(ft, FT_TX_REFORMAT_ADD_ESP_TRANSPORT),
            full_offload: b(ipsec, IPSEC_CAP_FULL_OFFLOAD),
            crypto_offload: b(ipsec, IPSEC_CAP_CRYPTO_OFFLOAD),
            esn: b(ipsec, IPSEC_CAP_ESN),
            gcm_128_encrypt: b(ipsec, IPSEC_CAP_GCM_128_ENCRYPT),
            gcm_128_decrypt: b(ipsec, IPSEC_CAP_GCM_128_DECRYPT),
            gcm_256_encrypt: b(ipsec, IPSEC_CAP_GCM_256_ENCRYPT),
            gcm_256_decrypt: b(ipsec, IPSEC_CAP_GCM_256_DECRYPT),
            log_max_ipsec_offload: cap(ipsec, IPSEC_CAP_LOG_MAX_OFFLOAD, 5) as u8,
        }
    }

    /// The four pages [`Self::parse`] reads (a device model's answer to
    /// `QUERY_HCA_CAP`).
    pub fn encode(&self) -> [Vec<u8>; 4] {
        let mut p = [
            vec![0u8; CAP_PAGE_LEN],
            vec![0u8; CAP_PAGE_LEN],
            vec![0u8; CAP_PAGE_LEN],
            vec![0u8; CAP_PAGE_LEN],
        ];
        let [g, e, f, i] = &mut p;
        set(g, HCA_CAP_IPSEC_OFFLOAD, 1, self.ipsec_offload.into());
        set(
            g,
            HCA_CAP_LOG_MAX_DEK,
            5,
            u64::from(self.log_max_dek & 0x1f),
        );
        set(g, HCA_CAP_GENERAL_OBJ_TYPES, 64, self.general_obj_types);
        set(e, ETH_CAP_SWP, 1, self.swp.into());
        set(e, ETH_CAP_INSERT_TRAILER, 1, self.insert_trailer.into());
        set(f, FT_RX_IPSEC_DECRYPT, 1, self.rx_ipsec_decrypt.into());
        set(f, FT_RX_DECAP, 1, self.rx_decap.into());
        set(
            f,
            FT_RX_REFORMAT_DEL_ESP_TRANSPORT,
            1,
            self.rx_reformat_del_esp_transport.into(),
        );
        set(f, FT_TX_IPSEC_ENCRYPT, 1, self.tx_ipsec_encrypt.into());
        set(
            f,
            FT_TX_REFORMAT_ADD_ESP_TRANSPORT,
            1,
            self.tx_reformat_add_esp_transport.into(),
        );
        set(i, IPSEC_CAP_FULL_OFFLOAD, 1, self.full_offload.into());
        set(i, IPSEC_CAP_CRYPTO_OFFLOAD, 1, self.crypto_offload.into());
        set(i, IPSEC_CAP_ESN, 1, self.esn.into());
        set(i, IPSEC_CAP_GCM_128_ENCRYPT, 1, self.gcm_128_encrypt.into());
        set(i, IPSEC_CAP_GCM_128_DECRYPT, 1, self.gcm_128_decrypt.into());
        set(i, IPSEC_CAP_GCM_256_ENCRYPT, 1, self.gcm_256_encrypt.into());
        set(i, IPSEC_CAP_GCM_256_DECRYPT, 1, self.gcm_256_decrypt.into());
        set(
            i,
            IPSEC_CAP_LOG_MAX_OFFLOAD,
            5,
            u64::from(self.log_max_ipsec_offload & 0x1f),
        );
        p
    }

    /// `mlx5_ipsec_device_caps`, without the capabilities NARF does not
    /// port (tunnel and UDP-encapsulated packet offload, priorities,
    /// RoCE): 0 when the device cannot offload IPsec.
    pub fn device_caps(&self) -> u32 {
        if !self.ipsec_offload
            || self.log_max_dek == 0
            || self.general_obj_types & MLX5_HCA_CAP_GENERAL_OBJECT_TYPES_IPSEC == 0
            || !self.tx_ipsec_encrypt
            || !self.rx_ipsec_decrypt
            || !self.gcm_128_encrypt
            || !self.gcm_128_decrypt
        {
            return 0;
        }
        let mut caps = 0;
        if self.crypto_offload && self.insert_trailer && self.swp {
            caps |= MLX5_IPSEC_CAP_CRYPTO;
        }
        if self.full_offload
            && self.tx_reformat_add_esp_transport
            && self.rx_reformat_del_esp_transport
            && self.rx_decap
        {
            caps |= MLX5_IPSEC_CAP_PACKET_OFFLOAD;
        }
        if caps != 0 && self.esn {
            caps |= MLX5_IPSEC_CAP_ESN;
        }
        caps
    }
}

// ── SA and policy attributes ───────────────────────────────────────

/// `mlx5e_ipsec_esn_state`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EsnState {
    pub esn: u32,
    pub esn_msb: u32,
    pub overlap: bool,
}

/// `struct upspec`: the selector's upper protocol and ports (host order).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Upspec {
    pub proto: u8,
    pub sport: u16,
    pub sport_mask: u16,
    pub dport: u16,
    pub dport_mask: u16,
}

/// `mlx5e_ipsec_addr`: addresses (network order, IPv4 in the first word)
/// and their masks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Addrs {
    pub family: u16,
    pub saddr: XAddr,
    pub smask: XAddr,
    pub daddr: XAddr,
    pub dmask: XAddr,
}

/// `mlx5_accel_esp_xfrm_attrs`. The key and salt scrub themselves.
struct SaAttrs {
    dir: u8,
    ty: u8,
    mode: u8,
    spi: u32,
    addrs: Addrs,
    key: Zeroizing<Vec<u8>>,
    salt: Zeroizing<[u8; 4]>,
    /// `replay_esn.trigger`.
    esn_on: bool,
    esn: EsnState,
    /// `MLX5_IPSEC_ASO_REPLAY_WIN_*` (packet offload inbound).
    replay_window: u8,
    reqid: u32,
    upspec: Upspec,
    /// The ASO's `remove_flow_pkt_cnt` / `remove_flow_soft_lft` (one
    /// round), `XFRM_INF` when unarmed.
    hard_packet_limit: u64,
    soft_packet_limit: u64,
}

impl fmt::Debug for SaAttrs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaAttrs")
            .field("dir", &self.dir)
            .field("ty", &self.ty)
            .field("spi", &self.spi)
            .field("esn", &self.esn)
            .finish_non_exhaustive()
    }
}

fn full_mask() -> XAddr {
    [0xff; 16]
}

/// `word_to_mask` over a prefix length (0 matches anything).
fn prefix_mask(family: u16, prefix: u8) -> XAddr {
    let bits = if family == AF_INET {
        usize::from(prefix.min(32))
    } else {
        usize::from(prefix.min(128))
    };
    let mut m = [0u8; 16];
    for (i, b) in m.iter_mut().enumerate() {
        let lo = i * 8;
        if bits >= lo + 8 {
            *b = 0xff;
        } else if bits > lo {
            *b = 0xffu8 << (8 - (bits - lo));
        }
    }
    m
}

fn masked(a: &XAddr, m: &XAddr) -> XAddr {
    core::array::from_fn(|i| a[i] & m[i])
}

/// `mlx5_accel_pol_xfrm_attrs`.
#[derive(Clone, Copy, Debug)]
struct PolAttrs {
    dir: u8,
    action: u8,
    reqid: u32,
    addrs: Addrs,
    upspec: Upspec,
}

// ── Match specifications (setup_fte_*) ─────────────────────────────

/// `mlx5_flow_spec`: enabled criteria, mask and value.
#[derive(Clone, PartialEq, Eq)]
pub struct Spec {
    pub enable: u8,
    pub criteria: Vec<u8>,
    pub value: Vec<u8>,
}

impl fmt::Debug for Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spec")
            .field("enable", &self.enable)
            .finish_non_exhaustive()
    }
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            enable: 0,
            criteria: vec![0; FTE_MATCH_LEN],
            value: vec![0; FTE_MATCH_LEN],
        }
    }
}

impl Spec {
    fn field(&mut self, enable: u8, bit: usize, width: usize, mask: u64, value: u64) {
        self.enable |= enable;
        set(&mut self.criteria, bit, width, mask);
        set(&mut self.value, bit, width, value & mask);
    }

    fn bytes(&mut self, enable: u8, byte: usize, mask: &[u8], value: &[u8]) {
        self.enable |= enable;
        for (i, (&m, &v)) in mask.iter().zip(value).enumerate() {
            self.criteria[byte + i] = m;
            self.value[byte + i] = v & m;
        }
    }

    /// `setup_fte_addr4` / `setup_fte_addr6`. Each address is matched
    /// under its own mask (Linux swaps the two IPv6 masks; harmless for
    /// SAs, whose masks are full).
    fn addrs(&mut self, a: &Addrs) {
        let v4 = a.family == AF_INET;
        let n = if v4 { 4 } else { 16 };
        let zero = |x: &XAddr| x[..n].iter().all(|&b| b == 0);
        if zero(&a.saddr) && zero(&a.daddr) {
            return;
        }
        let o = MLX5_MATCH_OUTER_HEADERS;
        self.field(o, M_IP_VERSION, 4, 0xf, if v4 { 4 } else { 6 });
        let off = if v4 { 12 } else { 0 };
        if !zero(&a.saddr) {
            self.bytes(o, M_SRC_IP / 8 + off, &a.smask[..n], &a.saddr[..n]);
        }
        if !zero(&a.daddr) {
            self.bytes(o, M_DST_IP / 8 + off, &a.dmask[..n], &a.daddr[..n]);
        }
    }

    /// `setup_fte_esp`.
    fn esp(&mut self) {
        self.field(
            MLX5_MATCH_OUTER_HEADERS,
            M_IP_PROTOCOL,
            8,
            0xff,
            IPPROTO_ESP.into(),
        );
    }

    /// `setup_fte_spi` (no encapsulation).
    fn spi(&mut self, spi: u32) {
        self.field(
            MLX5_MATCH_MISC_PARAMETERS,
            M_OUTER_ESP_SPI,
            32,
            0xffff_ffff,
            spi.into(),
        );
    }

    /// `setup_fte_no_frags`.
    fn no_frags(&mut self) {
        self.field(MLX5_MATCH_OUTER_HEADERS, M_FRAG, 1, 1, 0);
    }

    /// `setup_fte_reg_a`.
    fn reg_a(&mut self) {
        let m = MLX5_ETH_WQE_FT_META_IPSEC.into();
        self.field(MLX5_MATCH_MISC_PARAMETERS_2, M_REG_A, 32, m, m);
    }

    /// `setup_fte_reg_c4`.
    fn reg_c4(&mut self, v: u32) {
        self.field(
            MLX5_MATCH_MISC_PARAMETERS_2,
            M_REG_C_4,
            32,
            0xffff_ffff,
            v.into(),
        );
    }

    /// `setup_fte_upper_proto_match`.
    fn upspec(&mut self, u: &Upspec) {
        let (sp, dp) = match u.proto {
            IPPROTO_UDP => (M_UDP_SPORT, M_UDP_DPORT),
            IPPROTO_TCP => (M_TCP_SPORT, M_TCP_DPORT),
            _ => return,
        };
        let o = MLX5_MATCH_OUTER_HEADERS;
        if u.dport != 0 {
            self.field(o, dp, 16, u.dport_mask.into(), u.dport.into());
        }
        if u.sport != 0 {
            self.field(o, sp, 16, u.sport_mask.into(), u.sport.into());
        }
        self.field(o, M_IP_PROTOCOL, 8, 0xff, u.proto.into());
    }

    fn status(&mut self, syndrome: u64, reg_c4: Option<u64>, reg_c2: Option<u32>) {
        let m2 = MLX5_MATCH_MISC_PARAMETERS_2;
        self.field(m2, M_IPSEC_SYNDROME, 8, 0xff, syndrome);
        if let Some(v) = reg_c4 {
            self.field(m2, M_REG_C_4, 32, 0xffff_ffff, v);
        }
        if let Some(v) = reg_c2 {
            self.field(m2, M_REG_C_2, 32, 0xffff_ffff, v.into());
        }
    }
}

// ── Commands ───────────────────────────────────────────────────────

fn general_hdr(b: &mut [u8], opcode: u16, obj_id: u32) {
    set(b, 0, 16, opcode.into());
    set(
        b,
        OBJ_HDR_OBJ_TYPE,
        16,
        MLX5_GENERAL_OBJECT_TYPES_IPSEC.into(),
    );
    set(b, OBJ_HDR_OBJ_ID, 32, obj_id.into());
}

/// `mlx5_create_ipsec_obj` (with `mlx5e_ipsec_packet_setup` for packet
/// offload). The salt rides in the buffer, which scrubs itself.
fn create_ipsec_obj_in(a: &SaAttrs, dekn: u32, pdn: u32) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(vec![0u8; CREATE_IPSEC_OBJ_IN_LEN]);
    general_hdr(&mut b, MLX5_CMD_OP_CREATE_GENERAL_OBJECT, 0);
    let o = IPSEC_OBJ;
    let s = (o + OBJ_SALT) / 8;
    b[s..s + 4].copy_from_slice(&a.salt[..]);
    set(&mut b, o + OBJ_ICV_LENGTH, 2, MLX5_IPSEC_OBJECT_ICV_LEN_16B);
    // `implicit_iv` stays zero: the stack puts the sequence number in the
    // IV, which is what the device generates from a zero `seq_iv`.
    if a.esn_on {
        set(&mut b, o + OBJ_ESN_EN, 1, 1);
        set(&mut b, o + OBJ_ESN_MSB, 32, a.esn.esn_msb.into());
        set(&mut b, o + OBJ_ESN_OVERLAP, 1, a.esn.overlap.into());
    }
    set(&mut b, o + OBJ_DEKN, 24, u64::from(dekn & 0xff_ffff));
    if a.ty == XFRM_DEV_OFFLOAD_PACKET {
        let aso = o + OBJ_ASO;
        if a.esn_on {
            set(&mut b, aso + ASO_ESN_EVENT_ARM, 1, 1);
            if a.dir == XFRM_DEV_OFFLOAD_IN {
                set(&mut b, aso + ASO_WINDOW_SZ, 2, a.replay_window.into());
                set(&mut b, aso + ASO_MODE, 2, MLX5_IPSEC_ASO_REPLAY_PROTECTION);
            }
            set(&mut b, aso + ASO_MODE_PARAMETER, 32, a.esn.esn.into());
        }
        set(
            &mut b,
            o + OBJ_ASO_ACCESS_PD,
            24,
            u64::from(pdn & 0xff_ffff),
        );
        set(&mut b, o + OBJ_FULL_OFFLOAD, 1, 1);
        set(&mut b, aso + ASO_VALID, 1, 1);
        set(&mut b, o + OBJ_ASO_RETURN_REG, 4, MLX5_IPSEC_ASO_REG_C_4_5);
        if a.dir == XFRM_DEV_OFFLOAD_OUT {
            set(&mut b, aso + ASO_MODE, 2, MLX5_IPSEC_ASO_INC_SN);
            if !a.esn_on {
                set(&mut b, aso + ASO_MODE_PARAMETER, 32, a.esn.esn.into());
            }
        }
        if a.hard_packet_limit != XFRM_INF {
            set(
                &mut b,
                aso + ASO_REMOVE_FLOW_PKT_CNT,
                32,
                a.hard_packet_limit & 0xffff_ffff,
            );
            set(&mut b, aso + ASO_HARD_LFT_ARM, 1, 1);
            set(&mut b, aso + ASO_REMOVE_FLOW_ENABLE, 1, 1);
        }
        if a.soft_packet_limit != XFRM_INF {
            set(
                &mut b,
                aso + ASO_REMOVE_FLOW_SOFT_LFT,
                32,
                a.soft_packet_limit & 0xffff_ffff,
            );
            set(&mut b, aso + ASO_SOFT_LFT_ARM, 1, 1);
        }
    }
    b
}

/// `mlx5_destroy_ipsec_obj` / the query half of `mlx5_modify_ipsec_obj`.
pub fn ipsec_obj_hdr_in(opcode: u16, obj_id: u32) -> [u8; GENERAL_OBJ_HDR_LEN] {
    let mut b = [0u8; GENERAL_OBJ_HDR_LEN];
    general_hdr(&mut b, opcode, obj_id);
    b
}

/// The modify half of `mlx5_modify_ipsec_obj`: ESN MSB and overlap.
pub fn modify_ipsec_obj_in(obj_id: u32, esn: &EsnState) -> Vec<u8> {
    let mut b = vec![0u8; CREATE_IPSEC_OBJ_IN_LEN];
    general_hdr(&mut b, MLX5_CMD_OP_MODIFY_GENERAL_OBJECT, obj_id);
    let o = IPSEC_OBJ;
    set(
        &mut b,
        o + OBJ_MODIFY_FIELD_SELECT,
        64,
        MLX5_MODIFY_IPSEC_BITMASK_ESN_OVERLAP | MLX5_MODIFY_IPSEC_BITMASK_ESN_MSB,
    );
    set(&mut b, o + OBJ_ESN_MSB, 32, esn.esn_msb.into());
    set(&mut b, o + OBJ_ESN_OVERLAP, 1, esn.overlap.into());
    b
}

/// `mlx5_create_flow_table` (`create_flow_table_in`).
pub fn create_flow_table_in(ty: u8, level: u8, log_size: u32) -> Vec<u8> {
    let mut b = vec![0u8; CREATE_FLOW_TABLE_IN_LEN];
    set(&mut b, 0, 16, MLX5_CMD_OP_CREATE_FLOW_TABLE.into());
    set(&mut b, FT_TABLE_TYPE, 8, ty.into());
    set(&mut b, FT_LEVEL, 8, level.into());
    set(&mut b, FT_LOG_SIZE, 8, log_size.into());
    b
}

/// `create_flow_group_in` over `[start, end]`.
pub fn create_flow_group_in(ty: u8, table: u32, start: u32, end: u32, spec: &Spec) -> Vec<u8> {
    let mut b = vec![0u8; CREATE_FLOW_GROUP_IN_LEN];
    set(&mut b, 0, 16, MLX5_CMD_OP_CREATE_FLOW_GROUP.into());
    set(&mut b, FT_TABLE_TYPE, 8, ty.into());
    set(&mut b, FT_TABLE_ID, 24, u64::from(table & 0xff_ffff));
    set(&mut b, FG_START, 32, start.into());
    set(&mut b, FG_END, 32, end.into());
    set(&mut b, FG_MATCH_ENABLE, 8, spec.enable.into());
    b[FG_CRITERIA_BYTE..FG_CRITERIA_BYTE + FTE_MATCH_LEN].copy_from_slice(&spec.criteria);
    b
}

/// A destination of a rule (`mlx5_flow_destination`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dest {
    Table(u32),
    Tir(u32),
    Counter(u32),
}

/// `mlx5_flow_act`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Act {
    pub action: u16,
    pub modify_header: u32,
    pub reformat: u32,
    /// `crypto.obj_id` (type IPsec).
    pub crypto_obj: u32,
}

/// `mlx5_cmd_set_fte`: destinations first, then the counters.
pub fn set_fte_in(
    ty: u8,
    table: u32,
    index: u32,
    group: u32,
    spec: &Spec,
    act: &Act,
    dests: &[Dest],
) -> Vec<u8> {
    let fwd: Vec<_> = dests
        .iter()
        .filter(|d| !matches!(d, Dest::Counter(_)))
        .collect();
    let cnt: Vec<_> = dests
        .iter()
        .filter_map(|d| match d {
            Dest::Counter(c) => Some(*c),
            _ => None,
        })
        .collect();
    let mut b = vec![0u8; SET_FTE_IN_LEN + DEST_LEN * dests.len()];
    set(&mut b, 0, 16, MLX5_CMD_OP_SET_FLOW_TABLE_ENTRY.into());
    set(&mut b, FT_TABLE_TYPE, 8, ty.into());
    set(&mut b, FT_TABLE_ID, 24, u64::from(table & 0xff_ffff));
    set(&mut b, FTE_FLOW_INDEX, 32, index.into());
    let c = FTE_CTX;
    set(&mut b, c + FC_GROUP_ID, 32, group.into());
    set(&mut b, c + FC_ACTION, 16, act.action.into());
    set(
        &mut b,
        c + FC_MODIFY_HEADER_ID,
        32,
        act.modify_header.into(),
    );
    set(&mut b, c + FC_PACKET_REFORMAT_ID, 32, act.reformat.into());
    // `encrypt_decrypt_type` stays MLX5_FLOW_CONTEXT_ENCRYPT_DECRYPT_TYPE_IPSEC (0).
    set(&mut b, c + FC_CRYPTO_OBJ_ID, 32, act.crypto_obj.into());
    b[FTE_MATCH_VALUE_BYTE..FTE_MATCH_VALUE_BYTE + FTE_MATCH_LEN].copy_from_slice(&spec.value);
    let mut at = SET_FTE_IN_LEN * 8;
    if act.action & MLX5_FLOW_CONTEXT_ACTION_FWD_DEST != 0 {
        set(&mut b, c + FC_DEST_LIST_SIZE, 24, fwd.len() as u64);
        for d in &fwd {
            let (t, id) = match d {
                Dest::Table(id) => (MLX5_IFC_FLOW_DESTINATION_TYPE_FLOW_TABLE, *id),
                Dest::Tir(id) => (MLX5_IFC_FLOW_DESTINATION_TYPE_TIR, *id),
                Dest::Counter(_) => unreachable!(),
            };
            set(&mut b, at, 8, t.into());
            set(&mut b, at + 8, 24, u64::from(id & 0xff_ffff));
            at += DEST_LEN * 8;
        }
    }
    if act.action & MLX5_FLOW_CONTEXT_ACTION_COUNT != 0 {
        set(&mut b, c + FC_COUNTER_LIST_SIZE, 24, cnt.len() as u64);
        for id in &cnt {
            set(&mut b, at, 32, (*id).into());
            at += DEST_LEN * 8;
        }
    }
    b.truncate(at / 8);
    b
}

fn table_cmd_in(opcode: u16, len: usize, ty: u8, table: u32) -> Vec<u8> {
    let mut b = vec![0u8; len];
    set(&mut b, 0, 16, opcode.into());
    set(&mut b, FT_TABLE_TYPE, 8, ty.into());
    set(&mut b, FT_TABLE_ID, 24, u64::from(table & 0xff_ffff));
    b
}

fn id_cmd_in(opcode: u16, len: usize, bit: usize, id: u32) -> Vec<u8> {
    let mut b = vec![0u8; len];
    set(&mut b, 0, 16, opcode.into());
    set(&mut b, bit, 32, id.into());
    b
}

/// `mlx5_modify_header_alloc`: `SET` actions of whole registers.
pub fn alloc_modify_header_in(ty: u8, sets: &[(u64, u32)]) -> Vec<u8> {
    let mut b = vec![0u8; ALLOC_MODIFY_HEADER_IN_LEN + 8 * sets.len()];
    set(
        &mut b,
        0,
        16,
        MLX5_CMD_OP_ALLOC_MODIFY_HEADER_CONTEXT.into(),
    );
    set(&mut b, MODHDR_TABLE_TYPE, 8, ty.into());
    set(&mut b, MODHDR_NUM_ACTIONS, 8, sets.len() as u64);
    for (i, (field, data)) in sets.iter().enumerate() {
        let a = (ALLOC_MODIFY_HEADER_IN_LEN + 8 * i) * 8;
        set(&mut b, a, 4, MLX5_ACTION_TYPE_SET);
        set(&mut b, a + 4, 12, *field);
        // offset 0; length 32 is encoded as 0.
        set(&mut b, a + 0x20, 32, (*data).into());
    }
    b
}

/// `mlx5_packet_reformat_alloc`.
pub fn alloc_packet_reformat_in(ty: u8, param_0: u8, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; ALLOC_PACKET_REFORMAT_IN_LEN + data.len()];
    set(
        &mut b,
        0,
        16,
        MLX5_CMD_OP_ALLOC_PACKET_REFORMAT_CONTEXT.into(),
    );
    let r = REFORMAT_CTX;
    set(&mut b, r + REFORMAT_TYPE, 8, ty.into());
    set(&mut b, r + REFORMAT_PARAM_0, 4, param_0.into());
    set(&mut b, r + REFORMAT_DATA_SIZE, 10, data.len() as u64);
    b[ALLOC_PACKET_REFORMAT_IN_LEN..].copy_from_slice(data);
    b
}

// ── WQEs ───────────────────────────────────────────────────────────

/// `mlx5_wqe_aso_ctrl_seg`'s update fields (`mlx5e_ipsec_aso_update`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AsoUpdate {
    pub data_offset: u8,
    pub bitwise_data: u64,
    pub data_mask: u64,
}

/// `mlx5_aso_build_wqe` + `mlx5e_ipsec_aso_query`: an ACCESS_ASO WQE that
/// applies `upd` (if any) and reads the context back into the buffer the
/// transport maps (`va` is left for it to fill).
pub fn aso_wqe(
    pc: u16,
    sqn: u32,
    obj_id: u32,
    mkey: u32,
    upd: Option<&AsoUpdate>,
) -> [u8; ASO_WQE_LEN] {
    let mut w = [0u8; ASO_WQE_LEN];
    let op = (u32::from(MLX5_ACCESS_ASO_OPC_MOD_IPSEC) << 24)
        | (u32::from(pc) << 8)
        | u32::from(MLX5_OPCODE_ACCESS_ASO);
    w[0..4].copy_from_slice(&op.to_be_bytes());
    let ds = (ASO_WQE_LEN / 16) as u32;
    w[4..8].copy_from_slice(&((sqn << 8) | ds).to_be_bytes());
    w[11] = MLX5_WQE_CTRL_CQ_UPDATE;
    w[12..16].copy_from_slice(&obj_id.to_be_bytes());
    let a = &mut w[16..];
    a[4..8].copy_from_slice(&ASO_CTRL_READ_EN.to_be_bytes());
    a[8..12].copy_from_slice(&mkey.to_be_bytes());
    if let Some(u) = upd {
        a[12] = MLX5_ASO_DATA_MASK_MODE_BITWISE_64BIT << 6;
        a[13] = MLX5_ASO_ALWAYS_TRUE | (MLX5_ASO_ALWAYS_TRUE << 4);
        a[15] = u.data_offset;
        a[32..40].copy_from_slice(&u.bitwise_data.to_be_bytes());
        a[40..48].copy_from_slice(&u.data_mask.to_be_bytes());
    }
    w
}

/// What `mlx5e_ipsec_handle_tx_skb` and `mlx5e_ipsec_tx_build_eseg` add
/// to a crypto-offload send: the Ethernet segment fields and the ESP
/// trailer the device inserts from an inline segment.
#[derive(Clone, PartialEq, Eq)]
pub struct TxIpsec {
    pub eseg: [u8; ETH_SEG_LEN],
    /// Padding, pad length, next header and the zeroed ICV room.
    pub trailer: Vec<u8>,
}

impl fmt::Debug for TxIpsec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxIpsec")
            .field("eseg", &self.eseg)
            .field("trailer_len", &self.trailer.len())
            .finish()
    }
}

/// A send WQE: control, Ethernet segment, the inline trailer segment
/// when `ipsec` has one (`ds_cnt_ids`), and one data segment over the
/// `len` bytes the transport maps.
pub fn send_wqe(pc: u16, sqn: u32, mkey: u32, len: usize, ipsec: Option<&TxIpsec>) -> Vec<u8> {
    let tail = ipsec.map_or(0, |t| t.trailer.len());
    let ids = if tail != 0 {
        (4 + tail).div_ceil(16) * 16
    } else {
        0
    };
    let total = 16 + ETH_SEG_LEN + ids + 16;
    let mut w = vec![0u8; total];
    let op = (u32::from(pc) << 8) | u32::from(MLX5_OPCODE_SEND);
    w[0..4].copy_from_slice(&op.to_be_bytes());
    w[4..8].copy_from_slice(&((sqn << 8) | (total / 16) as u32).to_be_bytes());
    w[11] = MLX5_WQE_CTRL_CQ_UPDATE;
    if let Some(t) = ipsec {
        w[16..32].copy_from_slice(&t.eseg);
        if tail != 0 {
            let bc = tail as u32 | MLX5_INLINE_SEG;
            w[32..36].copy_from_slice(&bc.to_be_bytes());
            w[36..36 + tail].copy_from_slice(&t.trailer);
        }
    }
    let d = 32 + ids;
    w[d..d + 4].copy_from_slice(&(len as u32).to_be_bytes());
    w[d + 4..d + 8].copy_from_slice(&mkey.to_be_bytes());
    w
}

/// `MLX5_IPSEC_METADATA_MARKER`.
pub fn is_rx_flow(ft_metadata: u32) -> bool {
    (ft_metadata >> 30) & 0x3 == 0x2
}

/// `MLX5_IPSEC_METADATA_HANDLE`.
pub fn metadata_handle(ft_metadata: u32) -> u32 {
    ft_metadata & 0xff_ffff
}

// ── The device seam ────────────────────────────────────────────────

/// The command interface and send queues IPsec uses.
pub trait IpsecHw: Send + Sync {
    /// `mlx5_cmd_exec`: `input` in `mlx5_ifc` layout, `out_len` bytes of
    /// output back. `Err` is a transport failure; the command's own status
    /// is in the output.
    fn exec(&self, input: &[u8], out_len: usize) -> Result<Vec<u8>, i32>;

    /// Post a send WQE on the TX SQ; `data` is the buffer its data segment
    /// points at. A model returns with the WQE executed.
    fn post_send(&self, wqe: &[u8], data: &[u8]) -> Result<(), i32>;

    /// Post an ACCESS_ASO WQE on the IPsec ASO SQ and wait for its
    /// completion (`mlx5e_ipsec_aso_query`'s poll); `ctx` is the buffer the
    /// read lands in.
    fn post_aso(&self, wqe: &[u8], ctx: &mut [u8; ASO_CTX_LEN]) -> Result<(), i32>;
}

/// The device resources IPsec objects and rules refer to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpsecRes {
    /// Protection domain (`hw_objs.pdn`).
    pub pdn: u32,
    /// Memory key of the data and ASO buffers.
    pub mkey: u32,
    /// Where decrypted and non-IPsec packets go (the TTC's default).
    pub tirn: u32,
    /// TX SQ number.
    pub txq_sqn: u32,
    /// ASO SQ number (`ipsec->aso->aso`).
    pub aso_sqn: u32,
}

macro_rules! ipsec_stats {
    ($($name:ident),* $(,)?) => {
        /// `mlx5e_ipsec_sw_stats`.
        #[derive(Debug, Default)]
        pub struct IpsecSwStats {
            $(pub $name: AtomicU64,)*
        }

        impl IpsecSwStats {
            fn strings(&self, out: &mut Vec<(&'static str, u64)>) {
                $(out.push((stringify!($name), self.$name.load(Ordering::Relaxed)));)*
            }
        }
    };
}

ipsec_stats!(
    ipsec_rx_drop_sp_alloc,
    ipsec_rx_drop_sadb_miss,
    ipsec_tx_drop_bundle,
    ipsec_tx_drop_no_state,
    ipsec_tx_drop_not_ip,
    ipsec_tx_drop_trailer,
);

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

// ── Flow steering (ipsec_fs.c) ─────────────────────────────────────

/// An autogroup: rules sharing one set of match criteria.
#[derive(Debug)]
struct Group {
    id: u32,
    enable: u8,
    criteria: Vec<u8>,
    start: u32,
    used: Vec<bool>,
}

#[derive(Debug)]
struct Table {
    id: u32,
    ty: u8,
    /// Next index a new autogroup takes.
    next: u32,
    /// First index of the fixed tail.
    tail: u32,
    groups: Vec<Group>,
}

/// A rule's place: table, index and the group slot it took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RuleRef {
    ty: u8,
    table: u32,
    index: u32,
}

/// The RX tables and their fixed rules.
#[derive(Debug)]
struct RxFs {
    sa: Table,
    status: Table,
    pol: Table,
}

#[derive(Debug)]
struct TxFs {
    pol: Table,
    sa: Table,
    status: Table,
}

/// `mlx5e_ipsec_fc` of each direction, made at init.
#[derive(Clone, Copy, Debug, Default)]
struct Counters {
    rx_cnt: u32,
    rx_drop: u32,
    tx_cnt: u32,
    tx_drop: u32,
}

#[derive(Debug, Default)]
struct Fs {
    rx: Option<RxFs>,
    rx_users: u32,
    tx: Option<TxFs>,
    tx_users: u32,
}

/// The rules and contexts one SA added.
#[derive(Debug, Default)]
struct SaRule {
    rule: Option<RuleRef>,
    counter: u32,
    modify_header: Option<u32>,
    reformat: Option<u32>,
    /// RX: the status-table drops for a bad ICV and a bad trailer, with
    /// their counters.
    drops: Vec<(RuleRef, u32)>,
}

/// `mlx5e_ipsec_sa_entry`.
struct SaEntry {
    x: Arc<XfrmState>,
    attrs: SaAttrs,
    dek: u32,
    obj: u32,
    rule: SaRule,
    /// Last counter readings (`mlx5_fc_query_cached` deltas): rule,
    /// auth, trailer.
    last: [(u64, u64); 3],
    soft_limit_hit: bool,
}

/// `mlx5e_ipsec_pol_entry`.
#[derive(Debug)]
struct PolEntry {
    dir: u8,
    rule: RuleRef,
    modify_header: Option<u32>,
}

/// A ConnectX device's IPsec offload: its `xfrmdev_ops`.
pub struct Mlx5Ipsec {
    hw: Arc<dyn IpsecHw>,
    res: IpsecRes,
    caps: IpsecCaps,
    dcaps: u32,
    fc: Counters,
    fs: IrqSafeSpinLock<Fs>,
    /// Every offloaded SA by IPsec object id (`offload_handle`).
    sas: IrqSafeSpinLock<BTreeMap<u32, SaEntry>>,
    /// `ipsec->sadb`: the inbound SAs [`Self::rx_handle`] may name.
    sadb: IrqSafeSpinLock<BTreeMap<u32, Arc<XfrmState>>>,
    pols: IrqSafeSpinLock<BTreeMap<u32, PolEntry>>,
    next_pol: AtomicU32,
    /// The TX SQ and ASO SQ producer counters.
    txq_pc: IrqSafeSpinLock<u16>,
    aso_pc: IrqSafeSpinLock<u16>,
    pub stats: IpsecSwStats,
}

impl fmt::Debug for Mlx5Ipsec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mlx5Ipsec")
            .field("res", &self.res)
            .field("caps", &self.dcaps)
            .field("sas", &self.sas.lock().len())
            .field("pols", &self.pols.lock().len())
            .finish_non_exhaustive()
    }
}

impl Mlx5Ipsec {
    /// `mlx5e_ipsec_init` + `mlx5e_accel_ipsec_fs_init`'s counters:
    /// `EOPNOTSUPP` unless the capabilities make an IPsec device.
    pub fn new(hw: Arc<dyn IpsecHw>, res: IpsecRes, caps: IpsecCaps) -> Result<Arc<Self>, i32> {
        let dcaps = caps.device_caps();
        if dcaps == 0 {
            return Err(EOPNOTSUPP);
        }
        let mut made = Vec::new();
        for _ in 0..4 {
            let b = id_cmd_in(MLX5_CMD_OP_ALLOC_FLOW_COUNTER, DEALLOC_IN_LEN, OUT_ID32, 0);
            match hw
                .exec(&b, CMD_OUT_LEN)
                .and_then(|o| cmd_out(&o, OUT_ID32, 32))
            {
                Ok(id) => made.push(id),
                Err(e) => {
                    for id in made {
                        let _ = hw.exec(&dealloc_counter_in(id), CMD_OUT_LEN);
                    }
                    return Err(e);
                }
            }
        }
        Ok(Arc::new(Self {
            hw,
            res,
            caps,
            dcaps,
            fc: Counters {
                rx_cnt: made[0],
                rx_drop: made[1],
                tx_cnt: made[2],
                tx_drop: made[3],
            },
            fs: IrqSafeSpinLock::new(Fs::default()),
            sas: IrqSafeSpinLock::new(BTreeMap::new()),
            sadb: IrqSafeSpinLock::new(BTreeMap::new()),
            pols: IrqSafeSpinLock::new(BTreeMap::new()),
            next_pol: AtomicU32::new(1),
            txq_pc: IrqSafeSpinLock::new(0),
            aso_pc: IrqSafeSpinLock::new(0),
            stats: IpsecSwStats::default(),
        }))
    }

    /// `mlx5_ipsec_device_caps`.
    pub fn device_caps(&self) -> u32 {
        self.dcaps
    }

    /// The raw capabilities.
    pub fn caps(&self) -> IpsecCaps {
        self.caps
    }

    /// `mlx5e_ipsec_build_netdev` on interface `name`: install the ops and
    /// turn on `esp-hw-offload`. ESP TX checksum and GSO are not ported,
    /// so `esp-tx-csum-hw-offload` stays off. `false` when `name` is not
    /// registered.
    pub fn build_netdev(self: &Arc<Self>, name: &str) -> bool {
        xdev::set_xfrmdev_ops(name, self.clone())
            && iface::set_hw_features(name, NETIF_F_HW_ESP, NETIF_F_HW_ESP)
    }

    /// `mlx5e_ipsec_cleanup`: detach from `name` (every SA and policy goes
    /// first), then free the counters. Call once, after the last user.
    pub fn cleanup(&self, name: Option<&str>) {
        if let Some(n) = name {
            xdev::clear_xfrmdev_ops(n);
        }
        for id in [
            self.fc.rx_cnt,
            self.fc.rx_drop,
            self.fc.tx_cnt,
            self.fc.tx_drop,
        ] {
            let _ = self.hw.exec(&dealloc_counter_in(id), CMD_OUT_LEN);
        }
    }

    fn exec(&self, input: &[u8], bit: usize, width: usize) -> Result<u32, i32> {
        let out = self.hw.exec(input, CMD_OUT_LEN)?;
        cmd_out(&out, bit, width)
    }

    /// A command whose output carries only its status.
    fn exec_ok(&self, input: &[u8]) -> Result<(), i32> {
        let out = self.hw.exec(input, CMD_OUT_LEN)?;
        if out.len() < CMD_OUT_LEN {
            return Err(EIO);
        }
        match cmd_status_to_err(out[0]) {
            0 => Ok(()),
            e => Err(-e),
        }
    }

    fn exec_void(&self, input: &[u8]) {
        let _ = self.hw.exec(input, CMD_OUT_LEN);
    }

    // ── Tables ────────────────────────────────────────────────────

    fn table_create(&self, ty: u8, level: u8, log_size: u32, tail: u32) -> Result<Table, i32> {
        let id = self.exec(&create_flow_table_in(ty, level, log_size), OUT_ID24, 24)?;
        Ok(Table {
            id,
            ty,
            next: 0,
            tail: (1 << log_size) - tail,
            groups: Vec::new(),
        })
    }

    /// `mlx5_destroy_flow_table` after the rules still in it (the fixed
    /// ones `rx_destroy` / `tx_destroy` delete) and its groups.
    fn table_destroy(&self, t: Table) {
        for g in &t.groups {
            for (i, _) in g.used.iter().enumerate().filter(|(_, u)| **u) {
                let mut b = table_cmd_in(
                    MLX5_CMD_OP_DELETE_FLOW_TABLE_ENTRY,
                    DELETE_FTE_IN_LEN,
                    t.ty,
                    t.id,
                );
                set(&mut b, FTE_FLOW_INDEX, 32, u64::from(g.start + i as u32));
                self.exec_void(&b);
            }
            let mut b = table_cmd_in(
                MLX5_CMD_OP_DESTROY_FLOW_GROUP,
                DESTROY_FLOW_GROUP_IN_LEN,
                t.ty,
                t.id,
            );
            set(&mut b, FG_GROUP_ID_IN, 32, g.id.into());
            self.exec_void(&b);
        }
        self.exec_void(&table_cmd_in(
            MLX5_CMD_OP_DESTROY_FLOW_TABLE,
            DESTROY_FLOW_TABLE_IN_LEN,
            t.ty,
            t.id,
        ));
    }

    /// `mlx5_add_flow_rules` into an autogroup of `t` with the spec's
    /// criteria (a new group of [`GROUP_SIZE`] when none has room), or at
    /// the fixed tail index `fixed` (a group of its own).
    fn rule_add(
        &self,
        t: &mut Table,
        spec: &Spec,
        act: &Act,
        dests: &[Dest],
        fixed: Option<u32>,
    ) -> Result<RuleRef, i32> {
        let found = match fixed {
            Some(_) => None,
            None => t.groups.iter().position(|g| {
                g.enable == spec.enable && g.criteria == spec.criteria && g.used.iter().any(|u| !u)
            }),
        };
        let gi = match found {
            Some(i) => i,
            None => {
                let (start, n) = match fixed {
                    Some(i) => (i, 1),
                    None => {
                        if t.next + GROUP_SIZE > t.tail {
                            return Err(ENOMEM);
                        }
                        (t.next, GROUP_SIZE)
                    }
                };
                let id = self.exec(
                    &create_flow_group_in(t.ty, t.id, start, start + n - 1, spec),
                    OUT_ID24,
                    24,
                )?;
                if fixed.is_none() {
                    t.next += n;
                }
                t.groups.push(Group {
                    id,
                    enable: spec.enable,
                    criteria: spec.criteria.clone(),
                    start,
                    used: vec![false; n as usize],
                });
                t.groups.len() - 1
            }
        };
        let g = &mut t.groups[gi];
        let slot = g.used.iter().position(|u| !u).ok_or(ENOMEM)?;
        let index = g.start + slot as u32;
        self.exec_ok(&set_fte_in(t.ty, t.id, index, g.id, spec, act, dests))?;
        g.used[slot] = true;
        Ok(RuleRef {
            ty: t.ty,
            table: t.id,
            index,
        })
    }

    /// `mlx5_del_flow_rules`.
    fn rule_del(&self, t: &mut Table, r: RuleRef) {
        let mut b = table_cmd_in(
            MLX5_CMD_OP_DELETE_FLOW_TABLE_ENTRY,
            DELETE_FTE_IN_LEN,
            r.ty,
            r.table,
        );
        set(&mut b, FTE_FLOW_INDEX, 32, r.index.into());
        self.exec_void(&b);
        for g in &mut t.groups {
            if r.index >= g.start && r.index < g.start + g.used.len() as u32 {
                g.used[(r.index - g.start) as usize] = false;
            }
        }
    }

    /// `rx_create`: SA table (miss → TIR), status table (pass crypto →
    /// TIR, pass packet → policy table, the rest dropped), policy table
    /// (miss → TIR).
    fn rx_create(&self) -> Result<RxFs, i32> {
        let ty = MLX5_FLOW_TABLE_TYPE_NIC_RX;
        let tir = Dest::Tir(self.res.tirn);
        let mut pol = self.table_create(ty, LEVEL_RX_POL, TABLE_LOG_SIZE, 1)?;
        let mut status = match self.table_create(ty, LEVEL_RX_STATUS, TABLE_LOG_SIZE, 3) {
            Ok(t) => t,
            Err(e) => {
                self.table_destroy(pol);
                return Err(e);
            }
        };
        let mut sa = match self.table_create(ty, LEVEL_RX_SA, TABLE_LOG_SIZE, 1) {
            Ok(t) => t,
            Err(e) => {
                self.table_destroy(status);
                self.table_destroy(pol);
                return Err(e);
            }
        };
        let fwd = |d: &[Dest]| -> (Act, Vec<Dest>) {
            (
                Act {
                    action: MLX5_FLOW_CONTEXT_ACTION_FWD_DEST,
                    ..Act::default()
                },
                d.to_vec(),
            )
        };
        let end = 1u32 << TABLE_LOG_SIZE;
        let res = (|| {
            let (a, d) = fwd(&[tir]);
            self.rule_add(&mut pol, &Spec::default(), &a, &d, Some(end - 1))?;
            self.rule_add(&mut sa, &Spec::default(), &a, &d, Some(end - 1))?;
            let count_fwd = MLX5_FLOW_CONTEXT_ACTION_FWD_DEST | MLX5_FLOW_CONTEXT_ACTION_COUNT;
            let mut s = Spec::default();
            s.status(0, Some(MLX5_IPSEC_ASO_SW_CRYPTO_OFFLOAD), None);
            let a = Act {
                action: count_fwd,
                ..Act::default()
            };
            self.rule_add(
                &mut status,
                &s,
                &a,
                &[tir, Dest::Counter(self.fc.rx_cnt)],
                Some(end - 3),
            )?;
            let mut s = Spec::default();
            s.status(0, Some(MLX5_IPSEC_ASO_OK), None);
            self.rule_add(
                &mut status,
                &s,
                &a,
                &[Dest::Table(pol.id), Dest::Counter(self.fc.rx_cnt)],
                Some(end - 2),
            )?;
            let a = Act {
                action: MLX5_FLOW_CONTEXT_ACTION_DROP | MLX5_FLOW_CONTEXT_ACTION_COUNT,
                ..Act::default()
            };
            self.rule_add(
                &mut status,
                &Spec::default(),
                &a,
                &[Dest::Counter(self.fc.rx_drop)],
                Some(end - 1),
            )?;
            Ok(())
        })();
        if let Err(e) = res {
            self.table_destroy(sa);
            self.table_destroy(status);
            self.table_destroy(pol);
            return Err(e);
        }
        Ok(RxFs { sa, status, pol })
    }

    /// `tx_create`: policy table (miss → SA table), SA table, status table
    /// (count everything).
    fn tx_create(&self) -> Result<TxFs, i32> {
        let ty = MLX5_FLOW_TABLE_TYPE_NIC_TX;
        let mut status = self.table_create(ty, LEVEL_TX_STATUS, 2, 1)?;
        let sa = match self.table_create(ty, LEVEL_TX_SA, TABLE_LOG_SIZE, 0) {
            Ok(t) => t,
            Err(e) => {
                self.table_destroy(status);
                return Err(e);
            }
        };
        let mut pol = match self.table_create(ty, LEVEL_TX_POL, TABLE_LOG_SIZE, 1) {
            Ok(t) => t,
            Err(e) => {
                self.table_destroy(sa);
                self.table_destroy(status);
                return Err(e);
            }
        };
        let res = (|| {
            // `ipsec_counter_rule_tx`.
            let a = Act {
                action: MLX5_FLOW_CONTEXT_ACTION_ALLOW | MLX5_FLOW_CONTEXT_ACTION_COUNT,
                ..Act::default()
            };
            self.rule_add(
                &mut status,
                &Spec::default(),
                &a,
                &[Dest::Counter(self.fc.tx_cnt)],
                Some(3),
            )?;
            let a = Act {
                action: MLX5_FLOW_CONTEXT_ACTION_FWD_DEST,
                ..Act::default()
            };
            let end = 1u32 << TABLE_LOG_SIZE;
            self.rule_add(
                &mut pol,
                &Spec::default(),
                &a,
                &[Dest::Table(sa.id)],
                Some(end - 1),
            )?;
            Ok(())
        })();
        if let Err(e) = res {
            self.table_destroy(pol);
            self.table_destroy(sa);
            self.table_destroy(status);
            return Err(e);
        }
        Ok(TxFs { pol, sa, status })
    }

    /// `rx_get` / `tx_get`: the direction's tables, made on first use.
    fn fs_get(&self, fs: &mut Fs, dir: u8) -> Result<(), i32> {
        if dir == XFRM_DEV_OFFLOAD_IN {
            if fs.rx.is_none() {
                fs.rx = Some(self.rx_create()?);
            }
            fs.rx_users += 1;
        } else {
            if fs.tx.is_none() {
                fs.tx = Some(self.tx_create()?);
            }
            fs.tx_users += 1;
        }
        Ok(())
    }

    /// `rx_put` / `tx_put`: the last user destroys the tables.
    fn fs_put(&self, fs: &mut Fs, dir: u8) {
        if dir == XFRM_DEV_OFFLOAD_IN {
            fs.rx_users -= 1;
            if fs.rx_users == 0 {
                if let Some(rx) = fs.rx.take() {
                    self.table_destroy(rx.sa);
                    self.table_destroy(rx.status);
                    self.table_destroy(rx.pol);
                }
            }
        } else {
            fs.tx_users -= 1;
            if fs.tx_users == 0 {
                if let Some(tx) = fs.tx.take() {
                    self.table_destroy(tx.pol);
                    self.table_destroy(tx.sa);
                    self.table_destroy(tx.status);
                }
            }
        }
    }

    /// `setup_modify_header`.
    fn modify_header(&self, ty: u8, sets: &[(u64, u32)]) -> Result<u32, i32> {
        self.exec(&alloc_modify_header_in(ty, sets), OUT_ID32, 32)
    }

    fn free_modify_header(&self, id: u32) {
        self.exec_void(&id_cmd_in(
            MLX5_CMD_OP_DEALLOC_MODIFY_HEADER_CONTEXT,
            DEALLOC_IN_LEN,
            OUT_ID32,
            id,
        ));
    }

    fn free_reformat(&self, id: u32) {
        self.exec_void(&id_cmd_in(
            MLX5_CMD_OP_DEALLOC_PACKET_REFORMAT_CONTEXT,
            DEALLOC_IN_LEN,
            OUT_ID32,
            id,
        ));
    }

    fn counter(&self) -> Result<u32, i32> {
        self.exec(
            &id_cmd_in(MLX5_CMD_OP_ALLOC_FLOW_COUNTER, DEALLOC_IN_LEN, OUT_ID32, 0),
            OUT_ID32,
            32,
        )
    }

    /// `mlx5_fc_query`: packets and bytes.
    fn counter_query(&self, id: u32) -> Option<(u64, u64)> {
        let b = id_cmd_in(
            MLX5_CMD_OP_QUERY_FLOW_COUNTER,
            QUERY_FLOW_COUNTER_IN_LEN,
            QFC_COUNTER_ID,
            id,
        );
        let out = self.hw.exec(&b, QUERY_FLOW_COUNTER_OUT_LEN).ok()?;
        if out.len() < QUERY_FLOW_COUNTER_OUT_LEN || cmd_status_to_err(out[0]) != 0 {
            return None;
        }
        Some((
            read_bits_be(&out, QFC_PACKETS, 64),
            read_bits_be(&out, QFC_OCTETS, 64),
        ))
    }

    /// `mlx5e_accel_ipsec_fs_add_rule` (`rx_add_rule` / `tx_add_rule`).
    fn sa_rule_add(&self, a: &SaAttrs, obj: u32) -> Result<SaRule, i32> {
        let mut fs = self.fs.lock();
        self.fs_get(&mut fs, a.dir)?;
        let mut r = SaRule::default();
        let res = self.sa_rule_add_locked(&mut fs, a, obj, &mut r);
        if let Err(e) = res {
            self.sa_rule_free(&mut fs, a.dir, r);
            self.fs_put(&mut fs, a.dir);
            return Err(e);
        }
        Ok(r)
    }

    fn sa_rule_add_locked(
        &self,
        fs: &mut Fs,
        a: &SaAttrs,
        obj: u32,
        r: &mut SaRule,
    ) -> Result<(), i32> {
        let inbound = a.dir == XFRM_DEV_OFFLOAD_IN;
        let ty = if inbound {
            MLX5_FLOW_TABLE_TYPE_NIC_RX
        } else {
            MLX5_FLOW_TABLE_TYPE_NIC_TX
        };
        let mut spec = Spec::default();
        let mut act = Act {
            crypto_obj: obj,
            ..Act::default()
        };
        if inbound {
            spec.addrs(&a.addrs);
            spec.spi(a.spi);
            spec.esp();
            spec.no_frags();
            let mark = obj | 1 << 31;
            let mut sets = vec![
                (MLX5_ACTION_IN_FIELD_METADATA_REG_B, mark),
                (MLX5_ACTION_IN_FIELD_METADATA_REG_C_2, mark),
            ];
            if a.ty == XFRM_DEV_OFFLOAD_CRYPTO {
                sets.push((
                    MLX5_ACTION_IN_FIELD_METADATA_REG_C_4,
                    MLX5_IPSEC_ASO_SW_CRYPTO_OFFLOAD as u32,
                ));
            }
            let m = self.modify_header(ty, &sets)?;
            r.modify_header = Some(m);
            act.modify_header = m;
            act.action |= MLX5_FLOW_CONTEXT_ACTION_MOD_HDR;
        } else {
            spec.no_frags();
            spec.upspec(&a.upspec);
            if a.ty == XFRM_DEV_OFFLOAD_CRYPTO {
                spec.addrs(&a.addrs);
                spec.spi(a.spi);
                spec.esp();
                spec.reg_a();
            } else {
                spec.reg_c4(a.reqid);
            }
        }
        if a.ty == XFRM_DEV_OFFLOAD_PACKET {
            // `setup_pkt_transport_reformat`.
            let id = if inbound {
                self.exec(
                    &alloc_packet_reformat_in(MLX5_REFORMAT_TYPE_DEL_ESP_TRANSPORT, 0, &[]),
                    OUT_ID32,
                    32,
                )?
            } else {
                let t = if a.addrs.family == AF_INET {
                    MLX5_REFORMAT_TYPE_ADD_ESP_TRANSPORT_OVER_IPV4
                } else {
                    MLX5_REFORMAT_TYPE_ADD_ESP_TRANSPORT_OVER_IPV6
                };
                let mut data = [0u8; ADD_ESP_TRANSPORT_SIZE];
                data[..4].copy_from_slice(&a.spi.to_be_bytes());
                self.exec(
                    &alloc_packet_reformat_in(t, (ICV_LEN / 4) as u8, &data),
                    OUT_ID32,
                    32,
                )?
            };
            r.reformat = Some(id);
            act.reformat = id;
            act.action |= MLX5_FLOW_CONTEXT_ACTION_PACKET_REFORMAT;
        }
        r.counter = self.counter()?;
        act.action |= MLX5_FLOW_CONTEXT_ACTION_COUNT
            | MLX5_FLOW_CONTEXT_ACTION_FWD_DEST
            | if inbound {
                MLX5_FLOW_CONTEXT_ACTION_CRYPTO_DECRYPT
            } else {
                MLX5_FLOW_CONTEXT_ACTION_CRYPTO_ENCRYPT
            };
        if inbound {
            let rx = fs.rx.as_mut().ok_or(EINVAL)?;
            let dests = [Dest::Table(rx.status.id), Dest::Counter(r.counter)];
            r.rule = Some(self.rule_add(&mut rx.sa, &spec, &act, &dests, None)?);
            // `rx_add_rule_drop_auth_trailer`.
            for syndrome in [SYNDROME_BAD_AUTH, SYNDROME_BAD_TRAILER] {
                let c = self.counter()?;
                let mut s = Spec::default();
                s.status(syndrome, None, Some(obj | 1 << 31));
                let da = Act {
                    action: MLX5_FLOW_CONTEXT_ACTION_DROP | MLX5_FLOW_CONTEXT_ACTION_COUNT,
                    ..Act::default()
                };
                match self.rule_add(&mut rx.status, &s, &da, &[Dest::Counter(c)], None) {
                    Ok(rr) => r.drops.push((rr, c)),
                    Err(e) => {
                        self.exec_void(&dealloc_counter_in(c));
                        return Err(e);
                    }
                }
            }
        } else {
            let tx = fs.tx.as_mut().ok_or(EINVAL)?;
            let dests = [Dest::Table(tx.status.id), Dest::Counter(r.counter)];
            r.rule = Some(self.rule_add(&mut tx.sa, &spec, &act, &dests, None)?);
        }
        Ok(())
    }

    /// `mlx5e_accel_ipsec_fs_del_rule` (without the `put`).
    fn sa_rule_free(&self, fs: &mut Fs, dir: u8, r: SaRule) {
        if dir == XFRM_DEV_OFFLOAD_IN {
            if let Some(rx) = fs.rx.as_mut() {
                for (rr, c) in r.drops {
                    self.rule_del(&mut rx.status, rr);
                    self.exec_void(&dealloc_counter_in(c));
                }
                if let Some(rr) = r.rule {
                    self.rule_del(&mut rx.sa, rr);
                }
            }
        } else if let (Some(tx), Some(rr)) = (fs.tx.as_mut(), r.rule) {
            self.rule_del(&mut tx.sa, rr);
        }
        if r.counter != 0 {
            self.exec_void(&dealloc_counter_in(r.counter));
        }
        if let Some(m) = r.modify_header {
            self.free_modify_header(m);
        }
        if let Some(p) = r.reformat {
            self.free_reformat(p);
        }
    }

    // ── SAs ───────────────────────────────────────────────────────

    /// `mlx5e_xfrm_validate_state`.
    fn validate_state(&self, x: &XfrmState, xso: &DevOffload) -> Result<(), i32> {
        if x.auth.is_some() || x.crypt.is_some() || x.comp.is_some() {
            return Err(EINVAL);
        }
        if x.esn() && self.dcaps & MLX5_IPSEC_CAP_ESN == 0 {
            return Err(EINVAL);
        }
        if x.family != AF_INET && x.family != AF_INET6 {
            return Err(EINVAL);
        }
        if x.proto != IPPROTO_ESP {
            return Err(EINVAL);
        }
        let (encap, sel_proto, lft, replay) = {
            let d = x.dynm.lock();
            let replay =
                (d.replay.mode != ReplayMode::Legacy).then_some(d.replay.esn.replay_window);
            (d.encap.is_some(), d.sel.proto, d.lft, replay)
        };
        // No MLX5_IPSEC_CAP_ESPINUDP.
        if encap {
            return Err(EINVAL);
        }
        let a = x.aead.as_ref().ok_or(EINVAL)?;
        if a.name != AES_GCM_NAME || a.icv_bits != 128 {
            return Err(EINVAL);
        }
        match a.key_bits {
            160 => {}
            // Linux checks only the AES-GCM-128 capabilities.
            288 if self.caps.gcm_256_encrypt && self.caps.gcm_256_decrypt => {}
            _ => return Err(EINVAL),
        }
        if x.tfcpad != 0 {
            return Err(EINVAL);
        }
        if !matches!(sel_proto, 0 | IPPROTO_UDP | IPPROTO_TCP) {
            return Err(EINVAL);
        }
        if x.mode != XFRM_MODE_TRANSPORT && x.mode != XFRM_MODE_TUNNEL {
            return Err(EINVAL);
        }
        match xso.ty {
            XFRM_DEV_OFFLOAD_CRYPTO => {
                if self.dcaps & MLX5_IPSEC_CAP_CRYPTO == 0 {
                    return Err(EINVAL);
                }
            }
            XFRM_DEV_OFFLOAD_PACKET => {
                // No MLX5_IPSEC_CAP_TUNNEL.
                if self.dcaps & MLX5_IPSEC_CAP_PACKET_OFFLOAD == 0 || x.mode == XFRM_MODE_TUNNEL {
                    return Err(EINVAL);
                }
                if let Some(w) = replay {
                    if xso.dir == XFRM_DEV_OFFLOAD_IN && !matches!(w, 32 | 64 | 128 | 256) {
                        return Err(EINVAL);
                    }
                }
                if x.reqid == 0 {
                    return Err(EINVAL);
                }
                if (lft.soft_byte_limit >= lft.hard_byte_limit && lft.hard_byte_limit != XFRM_INF)
                    || lft.soft_byte_limit == 0
                    || lft.hard_byte_limit == 0
                    || (lft.soft_packet_limit >= lft.hard_packet_limit
                        && lft.hard_packet_limit != XFRM_INF)
                    || lft.soft_packet_limit == 0
                    || lft.hard_packet_limit == 0
                {
                    return Err(EINVAL);
                }
                // One ASO round: limits of 2^31 packets or more are not ported.
                if lft.hard_packet_limit != XFRM_INF && lft.hard_packet_limit >= 1 << 31 {
                    return Err(EINVAL);
                }
            }
            _ => return Err(EINVAL),
        }
        Ok(())
    }

    /// `mlx5e_ipsec_update_esn_state` (ipsec.c): whether the overlap bit
    /// changed.
    fn update_esn_state(x: &XfrmState, dir: u8, ty: u8, st: &mut EsnState) -> bool {
        let (esn, esn_msb, seq_bottom) = {
            let d = x.dynm.lock();
            let r = &d.replay;
            let (esn, mut esn_msb) = if dir == XFRM_DEV_OFFLOAD_IN {
                (r.esn.seq, r.esn.seq_hi)
            } else {
                (r.esn.oseq, r.esn.oseq_hi)
            };
            let win = r.esn.replay_window;
            let mut seq_bottom = 0;
            if win == 0 {
                seq_bottom = esn;
            } else {
                if esn >= win {
                    seq_bottom = esn - win + 1;
                }
                if ty == XFRM_DEV_OFFLOAD_CRYPTO {
                    esn_msb = r.seqhi(seq_bottom);
                }
            }
            (esn, esn_msb, seq_bottom)
        };
        st.esn = if st.esn_msb != 0 { esn } else { esn.max(1) };
        st.esn_msb = esn_msb;
        if st.overlap && seq_bottom < ESN_SCOPE_MID {
            st.overlap = false;
            return true;
        }
        if !st.overlap && seq_bottom >= ESN_SCOPE_MID {
            st.overlap = true;
            return true;
        }
        false
    }

    /// `mlx5e_ipsec_build_accel_xfrm_attrs` (+ `mlx5e_ipsec_init_limits`
    /// for one round).
    fn build_attrs(x: &XfrmState, xso: &DevOffload, esn: EsnState) -> Result<SaAttrs, i32> {
        let a = x.aead.as_ref().ok_or(EINVAL)?;
        let n = (a.key_bits as usize).div_ceil(8);
        let k = a.key.get(..n).ok_or(EINVAL)?;
        let key_len = n.checked_sub(4).ok_or(EINVAL)?;
        let mut salt = Zeroizing::new([0u8; 4]);
        salt.copy_from_slice(&k[key_len..]);
        let d = x.dynm.lock();
        let replay_window = match d.replay.esn.replay_window {
            32 => 0,
            64 => 1,
            128 => 2,
            256 => 3,
            _ => 0,
        };
        let (hard, soft) = if d.lft.soft_packet_limit == XFRM_INF {
            (d.lft.hard_packet_limit, XFRM_INF)
        } else {
            // One round: the counter starts at the hard limit and the soft
            // event fires when `hard - soft` remain.
            let h = d.lft.hard_packet_limit;
            (h, h.saturating_sub(d.lft.soft_packet_limit))
        };
        Ok(SaAttrs {
            dir: xso.dir,
            ty: xso.ty,
            mode: x.mode,
            spi: x.spi(),
            addrs: Addrs {
                family: x.family,
                saddr: x.saddr,
                smask: full_mask(),
                daddr: x.daddr,
                dmask: full_mask(),
            },
            key: Zeroizing::new(k[..key_len].to_vec()),
            salt,
            esn_on: x.esn(),
            esn,
            replay_window,
            reqid: x.reqid,
            upspec: Upspec {
                proto: d.sel.proto,
                sport: d.sel.sport,
                sport_mask: d.sel.sport_mask,
                dport: d.sel.dport,
                dport_mask: d.sel.dport_mask,
            },
            hard_packet_limit: hard,
            soft_packet_limit: soft,
        })
    }

    /// `mlx5_ipsec_create_sa_ctx`: the DEK and the IPsec object.
    fn create_sa_ctx(&self, a: &SaAttrs) -> Result<(u32, u32), i32> {
        let dek = dek::create(
            |input| self.hw.exec(input, CMD_OUT_LEN),
            self.caps.general_obj_types,
            self.res.pdn,
            &a.key,
            DekPurpose::Ipsec,
        )?;
        let input = create_ipsec_obj_in(a, dek, self.res.pdn);
        let obj = self.exec(&input, OBJ_HDR_OBJ_ID, 32);
        drop(input);
        match obj {
            Ok(obj) => Ok((dek, obj)),
            Err(e) => {
                dek::destroy(|input| self.hw.exec(input, CMD_OUT_LEN), dek);
                Err(e)
            }
        }
    }

    /// `mlx5_ipsec_free_sa_ctx`.
    fn free_sa_ctx(&self, dek: u32, obj: u32) {
        self.exec_void(&ipsec_obj_hdr_in(MLX5_CMD_OP_DESTROY_GENERAL_OBJECT, obj));
        dek::destroy(|input| self.hw.exec(input, CMD_OUT_LEN), dek);
    }

    /// `mlx5_modify_ipsec_obj`: query the object, check that it allows
    /// ESN changes, write them.
    fn modify_ipsec_obj(&self, obj: u32, esn: &EsnState) -> Result<(), i32> {
        if self.caps.general_obj_types & MLX5_HCA_CAP_GENERAL_OBJECT_TYPES_IPSEC == 0 {
            return Err(EINVAL);
        }
        let out = self.hw.exec(
            &ipsec_obj_hdr_in(MLX5_CMD_OP_QUERY_GENERAL_OBJECT, obj),
            QUERY_IPSEC_OBJ_OUT_LEN,
        )?;
        cmd_out(&out, OBJ_HDR_OBJ_ID, 32)?;
        if out.len() < QUERY_IPSEC_OBJ_OUT_LEN {
            return Err(EIO);
        }
        let sel = read_bits_be(&out, IPSEC_OBJ + OBJ_MODIFY_FIELD_SELECT, 64);
        let need = MLX5_MODIFY_IPSEC_BITMASK_ESN_OVERLAP | MLX5_MODIFY_IPSEC_BITMASK_ESN_MSB;
        if sel & need != need {
            return Err(EOPNOTSUPP);
        }
        self.exec_ok(&modify_ipsec_obj_in(obj, esn))
    }

    /// `mlx5e_ipsec_aso_query`: run an ACCESS_ASO on `obj`, return the
    /// context it read.
    fn aso_query(&self, obj: u32, upd: Option<&AsoUpdate>) -> Result<[u8; ASO_CTX_LEN], i32> {
        let mut pc = self.aso_pc.lock();
        let wqe = aso_wqe(*pc, self.res.aso_sqn, obj, self.res.mkey, upd);
        *pc = pc.wrapping_add(1);
        let mut ctx = [0u8; ASO_CTX_LEN];
        self.hw.post_aso(&wqe, &mut ctx)?;
        Ok(ctx)
    }

    /// `mlx5e_ipsec_handle_event` for the IPsec object `obj`
    /// (`MLX5_EVENT_TYPE_OBJECT_CHANGE`): read the ASO, report a packet
    /// lifetime (soft, then hard) to the stack, follow an ESN wrap.
    pub fn handle_event(&self, obj: u32) {
        let (x, esn_on, armed_lft) = {
            let sas = self.sas.lock();
            let Some(e) = sas.get(&obj) else {
                return;
            };
            (
                e.x.clone(),
                e.attrs.esn_on,
                e.attrs.soft_packet_limit != XFRM_INF,
            )
        };
        let Ok(ctx) = self.aso_query(obj, None) else {
            return;
        };
        let get = |bit, w| read_bits_be(&ctx, bit, w);
        if armed_lft {
            // `mlx5e_ipsec_handle_limits` (one round).
            let soft_fired = get(ASO_SOFT_LFT_ARM, 1) == 0;
            let hard_fired = get(ASO_HARD_LFT_ARM, 1) == 0;
            if soft_fired || hard_fired {
                let hard_cnt = get(ASO_REMOVE_FLOW_PKT_CNT, 32);
                let first_soft = {
                    let mut sas = self.sas.lock();
                    sas.get_mut(&obj)
                        .map(|e| !core::mem::replace(&mut e.soft_limit_hit, true))
                        .unwrap_or(false)
                };
                if hard_cnt == 0 || hard_fired || first_soft {
                    let _ = x.check_expire();
                }
            }
        }
        if esn_on && get(ASO_ESN_EVENT_ARM, 1) == 0 {
            // `mlx5e_ipsec_update_esn_state` (ipsec_offload.c).
            let mode_param = get(ASO_MODE_PARAMETER, 32) as u32;
            let esn = {
                let mut sas = self.sas.lock();
                let Some(e) = sas.get_mut(&obj) else {
                    return;
                };
                if mode_param < ESN_SCOPE_MID {
                    e.attrs.esn.esn_msb = e.attrs.esn.esn_msb.wrapping_add(1);
                    e.attrs.esn.overlap = false;
                } else {
                    e.attrs.esn.overlap = true;
                }
                e.attrs.esn
            };
            let upd = AsoUpdate {
                data_offset: ASO_REMOVE_FLOW_PKT_CNT_OFFSET,
                bitwise_data: 1 << 54,
                data_mask: 1 << 54,
            };
            let _ = self.aso_query(obj, Some(&upd));
            let _ = self.modify_ipsec_obj(obj, &esn);
        }
    }

    // ── Datapath ──────────────────────────────────────────────────

    /// `mlx5e_ipsec_offload_handle_rx_skb`: the SA a decrypted packet's
    /// CQE metadata names, for [`narf_net::xfrm::device::netif_receive_xfrm`].
    /// `None` (counted in `ipsec_rx_drop_sadb_miss`) when no inbound SA
    /// has that object id; the stack then sees the packet without a mark.
    pub fn rx_handle(&self, ft_metadata: u32) -> Option<XfrmRxOffload> {
        if !is_rx_flow(ft_metadata) {
            return None;
        }
        let handle = metadata_handle(ft_metadata);
        match self.sadb.lock().get(&handle) {
            Some(x) => Some(XfrmRxOffload {
                state: x.clone(),
                status: CRYPTO_SUCCESS,
            }),
            None => {
                bump(&self.stats.ipsec_rx_drop_sadb_miss);
                None
            }
        }
    }

    /// `mlx5e_ipsec_handle_tx_skb` + `mlx5e_ipsec_tx_build_eseg` for a
    /// crypto-offload frame (`frame` as the stack built it, with the ESP
    /// trailer and the zeroed ICV room at the end): take the trailer off
    /// the frame (fixing the IP length) and return the Ethernet segment
    /// and inline trailer. `None` drops the frame (counted). The trailer
    /// is the stack's, not one recomputed from the frame length as Linux
    /// does (that aligns the padding to the Ethernet frame, not the ESP
    /// payload).
    pub fn handle_tx(&self, frame: &mut Vec<u8>, xo: &XfrmTxOffload) -> Option<TxIpsec> {
        let (mode, family) = {
            let sas = self.sas.lock();
            match sas.get(&xo.handle) {
                Some(e) if e.attrs.dir == XFRM_DEV_OFFLOAD_OUT && e.attrs.ty == xo.ty => {
                    (e.attrs.mode, e.attrs.addrs.family)
                }
                _ => {
                    bump(&self.stats.ipsec_tx_drop_no_state);
                    return None;
                }
            }
        };
        let l2 = xdev::l2_len(frame);
        let ethertype = frame
            .get(l2.wrapping_sub(2)..l2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]));
        let v6 = match ethertype {
            Some(0x0800) if family == AF_INET => false,
            Some(0x86dd) if family == AF_INET6 => true,
            _ => {
                bump(&self.stats.ipsec_tx_drop_not_ip);
                return None;
            }
        };
        let esp = xo.esp_at(frame);
        // `mlx5e_ipsec_remove_trailer`.
        let n = frame.len();
        let body = esp + 16;
        let trailer_len = n
            .checked_sub(ICV_LEN + 2)
            .filter(|&p| p >= body)
            .map(|p| usize::from(frame[p]) + 2 + ICV_LEN)
            .filter(|&t| body + t <= n);
        let Some(trailer_len) = trailer_len else {
            bump(&self.stats.ipsec_tx_drop_trailer);
            return None;
        };
        let trailer = frame.split_off(n - trailer_len);
        if v6 {
            let p = u16::from_be_bytes([frame[l2 + 4], frame[l2 + 5]]);
            let p = p.wrapping_sub(trailer_len as u16);
            frame[l2 + 4..l2 + 6].copy_from_slice(&p.to_be_bytes());
        } else {
            let t = u16::from_be_bytes([frame[l2 + 2], frame[l2 + 3]]);
            let t = t.wrapping_sub(trailer_len as u16);
            frame[l2 + 2..l2 + 4].copy_from_slice(&t.to_be_bytes());
            ip_send_check(&mut frame[l2..]);
        }
        // `mlx5e_ipsec_set_swp`.
        let mut eseg = [0u8; ETH_SEG_LEN];
        eseg[1] = (l2 / 2) as u8;
        if v6 {
            eseg[5] |= MLX5_ETH_WQE_SWP_OUTER_L3_IPV6;
        }
        let inner = esp + 16;
        if mode == XFRM_MODE_TUNNEL {
            eseg[3] = (inner / 2) as u8;
            let (inner_v6, inner_proto, ihl) = match xo.proto {
                IPPROTO_IPV6 => (true, frame.get(inner + 6).copied().unwrap_or(0), 40),
                _ => (
                    false,
                    frame.get(inner + 9).copied().unwrap_or(0),
                    usize::from(frame.get(inner).copied().unwrap_or(0x45) & 0xf) * 4,
                ),
            };
            if inner_v6 {
                eseg[5] |= MLX5_ETH_WQE_SWP_INNER_L3_IPV6;
            }
            if inner_proto == IPPROTO_UDP {
                eseg[5] |= MLX5_ETH_WQE_SWP_INNER_L4_UDP;
            }
            if matches!(inner_proto, IPPROTO_UDP | IPPROTO_TCP) {
                eseg[2] = ((inner + ihl) / 2) as u8;
            }
        } else {
            if xo.proto == IPPROTO_UDP {
                eseg[5] |= MLX5_ETH_WQE_SWP_OUTER_L4_UDP;
            }
            if matches!(xo.proto, IPPROTO_UDP | IPPROTO_TCP) {
                eseg[0] = (inner / 2) as u8;
            }
        }
        eseg[8..12].copy_from_slice(&MLX5_ETH_WQE_FT_META_IPSEC.to_be_bytes());
        let l3_proto = if v6 { frame[l2 + 6] } else { frame[l2 + 9] };
        let mut t = MLX5_ETH_WQE_INSERT_TRAILER;
        t |= if l3_proto == IPPROTO_ESP {
            MLX5_ETH_WQE_TRAILER_HDR_OUTER_IP_ASSOC
        } else {
            MLX5_ETH_WQE_TRAILER_HDR_OUTER_L4_ASSOC
        };
        eseg[12..16].copy_from_slice(&t.to_be_bytes());
        Some(TxIpsec { eseg, trailer })
    }

    /// Transmit `frame` on the TX SQ: a crypto-offload frame (`xo`) goes
    /// through [`Self::handle_tx`]; a packet-offload or plain frame is sent
    /// as it is (steering does the rest). `EINVAL` when the frame was
    /// dropped.
    pub fn xmit(&self, frame: &[u8], xo: Option<&XfrmTxOffload>) -> Result<(), i32> {
        let mut f = frame.to_vec();
        let ipsec = match xo {
            Some(xo) if xo.ty == XFRM_DEV_OFFLOAD_CRYPTO => {
                Some(self.handle_tx(&mut f, xo).ok_or(EINVAL)?)
            }
            _ => None,
        };
        let mut pc = self.txq_pc.lock();
        let wqe = send_wqe(
            *pc,
            self.res.txq_sqn,
            self.res.mkey,
            f.len(),
            ipsec.as_ref(),
        );
        *pc = pc.wrapping_add(1);
        self.hw.post_send(&wqe, &f)
    }

    /// `mlx5e_ipsec_hw_stats` (`mlx5e_accel_ipsec_fs_read_stats`) and
    /// `mlx5e_ipsec_sw_stats`, under the names `ethtool -S` shows.
    pub fn stats_strings(&self) -> Vec<(&'static str, u64)> {
        let q = |id| self.counter_query(id).unwrap_or((0, 0));
        let (rx_pkts, rx_bytes) = q(self.fc.rx_cnt);
        let (rx_drop_pkts, rx_drop_bytes) = q(self.fc.rx_drop);
        let (tx_pkts, tx_bytes) = q(self.fc.tx_cnt);
        let (tx_drop_pkts, tx_drop_bytes) = q(self.fc.tx_drop);
        let mut out = vec![
            ("ipsec_rx_pkts", rx_pkts),
            ("ipsec_rx_bytes", rx_bytes),
            ("ipsec_rx_drop_pkts", rx_drop_pkts),
            ("ipsec_rx_drop_bytes", rx_drop_bytes),
            ("ipsec_rx_drop_mismatch_sa_sel", 0),
            ("ipsec_tx_pkts", tx_pkts),
            ("ipsec_tx_bytes", tx_bytes),
            ("ipsec_tx_drop_pkts", tx_drop_pkts),
            ("ipsec_tx_drop_bytes", tx_drop_bytes),
        ];
        self.stats.strings(&mut out);
        out
    }

    /// The SAs and policies the device holds.
    pub fn counts(&self) -> (usize, usize) {
        (self.sas.lock().len(), self.pols.lock().len())
    }

    // ── Policies ──────────────────────────────────────────────────

    /// `mlx5e_xfrm_validate_policy` + `mlx5e_ipsec_build_accel_pol_attrs`.
    fn policy_attrs(&self, p: &XfrmPolicy, xdo: &DevOffload) -> Result<PolAttrs, i32> {
        let sel = p.sel;
        if p.ptype != XFRM_POLICY_TYPE_MAIN || p.tmpls.len() > 1 {
            return Err(EINVAL);
        }
        if xdo.dir != XFRM_DEV_OFFLOAD_IN && xdo.dir != XFRM_DEV_OFFLOAD_OUT {
            return Err(EINVAL);
        }
        let reqid = p.tmpls.first().map_or(0, |t| t.reqid);
        let zero = |a: &XAddr| a.iter().all(|&b| b == 0);
        if reqid == 0 && sel.proto == 0 && zero(&sel.saddr) && zero(&sel.daddr) {
            return Err(EINVAL);
        }
        if xdo.ty != XFRM_DEV_OFFLOAD_PACKET {
            return Err(EINVAL);
        }
        if !matches!(sel.proto, 0 | IPPROTO_UDP | IPPROTO_TCP) {
            return Err(EINVAL);
        }
        // No MLX5_IPSEC_CAP_PRIO.
        if p.priority != 0 {
            return Err(EINVAL);
        }
        if self.dcaps & MLX5_IPSEC_CAP_PACKET_OFFLOAD == 0 {
            return Err(EINVAL);
        }
        if p.action != XFRM_POLICY_ALLOW && p.action != XFRM_POLICY_BLOCK {
            return Err(EINVAL);
        }
        let smask = prefix_mask(sel.family, sel.prefixlen_s);
        let dmask = prefix_mask(sel.family, sel.prefixlen_d);
        Ok(PolAttrs {
            dir: xdo.dir,
            action: p.action,
            reqid,
            addrs: Addrs {
                family: sel.family,
                saddr: masked(&sel.saddr, &smask),
                smask,
                daddr: masked(&sel.daddr, &dmask),
                dmask,
            },
            upspec: Upspec {
                proto: sel.proto,
                sport: sel.sport,
                sport_mask: sel.sport_mask,
                dport: sel.dport,
                dport_mask: sel.dport_mask,
            },
        })
    }

    /// `tx_add_policy` / `rx_add_policy`.
    fn policy_rule_add(&self, fs: &mut Fs, a: &PolAttrs) -> Result<PolEntry, i32> {
        let inbound = a.dir == XFRM_DEV_OFFLOAD_IN;
        let mut spec = Spec::default();
        spec.addrs(&a.addrs);
        spec.no_frags();
        spec.upspec(&a.upspec);
        let mut act = Act::default();
        let mut modify_header = None;
        let mut dests = Vec::new();
        let (drop_cnt, ty) = if inbound {
            (self.fc.rx_drop, MLX5_FLOW_TABLE_TYPE_NIC_RX)
        } else {
            (self.fc.tx_drop, MLX5_FLOW_TABLE_TYPE_NIC_TX)
        };
        if a.action == XFRM_POLICY_ALLOW {
            act.action |= MLX5_FLOW_CONTEXT_ACTION_FWD_DEST;
            if !inbound && a.reqid != 0 {
                let m =
                    self.modify_header(ty, &[(MLX5_ACTION_IN_FIELD_METADATA_REG_C_4, a.reqid)])?;
                modify_header = Some(m);
                act.modify_header = m;
                act.action |= MLX5_FLOW_CONTEXT_ACTION_MOD_HDR;
            }
        } else {
            act.action |= MLX5_FLOW_CONTEXT_ACTION_DROP | MLX5_FLOW_CONTEXT_ACTION_COUNT;
            dests.push(Dest::Counter(drop_cnt));
        }
        let res = if inbound {
            let rx = fs.rx.as_mut().ok_or(EINVAL)?;
            if a.action == XFRM_POLICY_ALLOW {
                dests.push(Dest::Tir(self.res.tirn));
            }
            self.rule_add(&mut rx.pol, &spec, &act, &dests, None)
        } else {
            let tx = fs.tx.as_mut().ok_or(EINVAL)?;
            if a.action == XFRM_POLICY_ALLOW {
                dests.push(Dest::Table(tx.sa.id));
            }
            self.rule_add(&mut tx.pol, &spec, &act, &dests, None)
        };
        match res {
            Ok(rule) => Ok(PolEntry {
                dir: a.dir,
                rule,
                modify_header,
            }),
            Err(e) => {
                if let Some(m) = modify_header {
                    self.free_modify_header(m);
                }
                Err(e)
            }
        }
    }
}

fn dealloc_counter_in(id: u32) -> Vec<u8> {
    id_cmd_in(
        MLX5_CMD_OP_DEALLOC_FLOW_COUNTER,
        DEALLOC_IN_LEN,
        OUT_ID32,
        id,
    )
}

/// `ip_send_check` on the IPv4 header at the start of `ip`.
fn ip_send_check(ip: &mut [u8]) {
    let ihl = usize::from(ip[0] & 0xf) * 4;
    if ip.len() < ihl || ihl < 20 {
        return;
    }
    ip[10] = 0;
    ip[11] = 0;
    let mut sum = 0u32;
    for w in ip[..ihl].chunks(2) {
        sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

impl XfrmDevOps for Mlx5Ipsec {
    /// `mlx5e_xfrm_add_state`. The handle is the IPsec object id (the one
    /// the RX metadata carries).
    fn state_add(&self, x: &Arc<XfrmState>, xso: &DevOffload) -> Result<u32, i32> {
        // An acquire-flow larval state takes no device resources.
        if xso.flags & XFRM_DEV_OFFLOAD_FLAG_ACQ != 0 {
            return Ok(0);
        }
        self.validate_state(x, xso)?;
        let mut esn = EsnState::default();
        if x.esn() {
            Self::update_esn_state(x, xso.dir, xso.ty, &mut esn);
        } else {
            esn.esn = 1;
        }
        let attrs = Self::build_attrs(x, xso, esn)?;
        let (dek, obj) = self.create_sa_ctx(&attrs)?;
        let rule = match self.sa_rule_add(&attrs, obj) {
            Ok(r) => r,
            Err(e) => {
                self.free_sa_ctx(dek, obj);
                return Err(e);
            }
        };
        if attrs.dir == XFRM_DEV_OFFLOAD_IN {
            self.sadb.lock().insert(obj, x.clone());
        }
        self.sas.lock().insert(
            obj,
            SaEntry {
                x: x.clone(),
                attrs,
                dek,
                obj,
                rule,
                last: [(0, 0); 3],
                soft_limit_hit: false,
            },
        );
        Ok(obj)
    }

    /// `mlx5e_xfrm_del_state`: inbound packets stop naming the SA.
    fn state_delete(&self, _x: &XfrmState, xso: &DevOffload) {
        if xso.flags & XFRM_DEV_OFFLOAD_FLAG_ACQ != 0 {
            return;
        }
        self.sadb.lock().remove(&xso.handle);
    }

    /// `mlx5e_xfrm_free_state`: the rule, the object and the DEK.
    fn state_free(&self, _x: &XfrmState, xso: &DevOffload) {
        if xso.flags & XFRM_DEV_OFFLOAD_FLAG_ACQ != 0 {
            return;
        }
        let Some(e) = self.sas.lock().remove(&xso.handle) else {
            return;
        };
        {
            let mut fs = self.fs.lock();
            self.sa_rule_free(&mut fs, e.attrs.dir, e.rule);
            self.fs_put(&mut fs, e.attrs.dir);
        }
        self.free_sa_ctx(e.dek, e.obj);
    }

    fn has_advance_esn(&self) -> bool {
        true
    }

    /// `mlx5e_xfrm_advance_esn_state` (the work runs inline).
    fn state_advance_esn(&self, x: &XfrmState, xso: &DevOffload) {
        let esn = {
            let mut sas = self.sas.lock();
            let Some(e) = sas.get_mut(&xso.handle) else {
                return;
            };
            if !Self::update_esn_state(x, e.attrs.dir, e.attrs.ty, &mut e.attrs.esn) {
                return;
            }
            e.attrs.esn
        };
        let _ = self.modify_ipsec_obj(xso.handle, &esn);
    }

    /// `mlx5e_xfrm_update_stats`: ICV and trailer failures into the SA's
    /// statistics; for packet offload the device's packet and byte counts
    /// into `curlft` (less the always-present headers).
    fn state_update_stats(&self, x: &XfrmState, xso: &DevOffload) {
        if xso.flags & XFRM_DEV_OFFLOAD_FLAG_ACQ != 0 {
            return;
        }
        let (ids, dir, ty, family) = {
            let sas = self.sas.lock();
            let Some(e) = sas.get(&xso.handle) else {
                return;
            };
            let d = |i: usize| e.rule.drops.get(i).map(|(_, c)| *c);
            (
                [Some(e.rule.counter), d(0), d(1)],
                e.attrs.dir,
                e.attrs.ty,
                e.attrs.addrs.family,
            )
        };
        let mut delta = [(0u64, 0u64); 3];
        {
            let reads: Vec<_> = ids
                .iter()
                .map(|id| id.and_then(|c| self.counter_query(c)))
                .collect();
            let mut sas = self.sas.lock();
            let Some(e) = sas.get_mut(&xso.handle) else {
                return;
            };
            for (i, r) in reads.into_iter().enumerate() {
                if let Some((p, b)) = r {
                    delta[i] = (p.wrapping_sub(e.last[i].0), b.wrapping_sub(e.last[i].1));
                    e.last[i] = (p, b);
                }
            }
        }
        let [(pk, by), (auth_p, auth_b), (tr_p, tr_b)] = delta;
        let mut d = x.dynm.lock();
        if dir == XFRM_DEV_OFFLOAD_IN {
            d.stats.integrity_failed = d.stats.integrity_failed.wrapping_add(auth_p as u32);
        }
        if ty != XFRM_DEV_OFFLOAD_PACKET {
            return;
        }
        let ok_p = pk.saturating_sub(auth_p + tr_p);
        let ok_b = by.saturating_sub(auth_b + tr_b);
        let headers = 14 + if family == AF_INET { 20 } else { 40 };
        d.curlft.packets += ok_p;
        d.curlft.bytes += ok_b.saturating_sub(headers * ok_p);
    }

    fn has_policy_ops(&self) -> bool {
        true
    }

    /// `mlx5e_xfrm_add_policy`.
    fn policy_add(&self, p: &XfrmPolicy, xdo: &DevOffload) -> Result<u32, i32> {
        let a = self.policy_attrs(p, xdo)?;
        let mut fs = self.fs.lock();
        self.fs_get(&mut fs, a.dir)?;
        let e = match self.policy_rule_add(&mut fs, &a) {
            Ok(e) => e,
            Err(e) => {
                self.fs_put(&mut fs, a.dir);
                return Err(e);
            }
        };
        drop(fs);
        let h = self.next_pol.fetch_add(1, Ordering::Relaxed);
        self.pols.lock().insert(h, e);
        Ok(h)
    }

    /// `mlx5e_xfrm_del_policy` (`mlx5e_accel_ipsec_fs_del_pol`).
    fn policy_delete(&self, _p: &XfrmPolicy, xdo: &DevOffload) {
        let Some(e) = self.pols.lock().remove(&xdo.handle) else {
            return;
        };
        let mut fs = self.fs.lock();
        let t = if e.dir == XFRM_DEV_OFFLOAD_IN {
            fs.rx.as_mut().map(|r| &mut r.pol)
        } else {
            fs.tx.as_mut().map(|t| &mut t.pol)
        };
        if let Some(t) = t {
            self.rule_del(t, e.rule);
        }
        if let Some(m) = e.modify_header {
            self.free_modify_header(m);
        }
        self.fs_put(&mut fs, e.dir);
    }
}
