// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Command and context encoders for the module engine.
//!
//! Every offset here was taken from the `struct mlx5_ifc_*_bits` layouts in
//! Linux `include/linux/mlx5/mlx5_ifc.h` (and the fixed C structures in
//! `include/linux/mlx5/device.h` / `qp.h`), using the `MLX5_SET` convention:
//! bit 0 is the most significant bit of byte 0 and every field is
//! big-endian. Fields are written with the shared [`crate::bit_field`]
//! helper. The built-in path keeps its own, older encoders; see
//! drivers/net/specification/mlx5.md for why the engine does not share them.

use crate::bit_field::{read_bits_be, write_bits_be};
use alloc::vec;
use alloc::vec::Vec;

/// One `mlx5_ifc` field: absolute bit offset (MSB-first) and width.
#[derive(Clone, Copy, Debug)]
pub struct Field(pub usize, pub usize);

/// `MLX5_SET` at `base` bytes into `buf`. Values wider than the field are
/// truncated to the field, as the C macro does.
pub fn set(buf: &mut [u8], base: usize, field: Field, value: u64) {
    let Field(bit, width) = field;
    let value = if width >= 64 {
        value
    } else {
        value & ((1u64 << width) - 1)
    };
    write_bits_be(buf, base * 8 + bit, width, value);
}

/// `MLX5_GET` at `base` bytes into `buf`.
pub fn get(buf: &[u8], base: usize, field: Field) -> u64 {
    let Field(bit, width) = field;
    read_bits_be(buf, base * 8 + bit, width)
}

pub fn put_be64(buf: &mut [u8], off: usize, value: u64) {
    buf[off..off + 8].copy_from_slice(&value.to_be_bytes());
}

pub fn put_be32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_be_bytes());
}

pub fn be32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

pub fn be16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

// ── Opcodes (mlx5_ifc.h, enum MLX5_CMD_OP_*) ──────────────────────────

pub const OP_QUERY_HCA_CAP: u16 = 0x100;
pub const OP_INIT_HCA: u16 = 0x102;
pub const OP_TEARDOWN_HCA: u16 = 0x103;
pub const OP_ENABLE_HCA: u16 = 0x104;
pub const OP_DISABLE_HCA: u16 = 0x105;
pub const OP_QUERY_PAGES: u16 = 0x107;
pub const OP_MANAGE_PAGES: u16 = 0x108;
pub const OP_SET_HCA_CAP: u16 = 0x109;
pub const OP_QUERY_ISSI: u16 = 0x10a;
pub const OP_SET_ISSI: u16 = 0x10b;
pub const OP_SET_DRIVER_VERSION: u16 = 0x10d;
pub const OP_CREATE_MKEY: u16 = 0x200;
pub const OP_DESTROY_MKEY: u16 = 0x202;
pub const OP_CREATE_EQ: u16 = 0x301;
pub const OP_DESTROY_EQ: u16 = 0x302;
pub const OP_CREATE_CQ: u16 = 0x400;
pub const OP_DESTROY_CQ: u16 = 0x401;
pub const OP_QUERY_VPORT_STATE: u16 = 0x750;
pub const OP_QUERY_NIC_VPORT_CONTEXT: u16 = 0x754;
pub const OP_MODIFY_NIC_VPORT_CONTEXT: u16 = 0x755;
pub const OP_ALLOC_PD: u16 = 0x800;
pub const OP_DEALLOC_PD: u16 = 0x801;
pub const OP_ALLOC_UAR: u16 = 0x802;
pub const OP_DEALLOC_UAR: u16 = 0x803;
pub const OP_ACCESS_REG: u16 = 0x805;
pub const OP_ALLOC_TRANSPORT_DOMAIN: u16 = 0x816;
pub const OP_DEALLOC_TRANSPORT_DOMAIN: u16 = 0x817;
pub const OP_CREATE_TIR: u16 = 0x900;
pub const OP_DESTROY_TIR: u16 = 0x902;
pub const OP_CREATE_SQ: u16 = 0x904;
pub const OP_MODIFY_SQ: u16 = 0x905;
pub const OP_DESTROY_SQ: u16 = 0x906;
pub const OP_QUERY_SQ: u16 = 0x907;
pub const OP_CREATE_RQ: u16 = 0x908;
pub const OP_MODIFY_RQ: u16 = 0x909;
pub const OP_DESTROY_RQ: u16 = 0x90a;
pub const OP_CREATE_TIS: u16 = 0x912;
pub const OP_DESTROY_TIS: u16 = 0x914;
pub const OP_SET_FLOW_TABLE_ROOT: u16 = 0x92f;
pub const OP_CREATE_FLOW_TABLE: u16 = 0x930;
pub const OP_DESTROY_FLOW_TABLE: u16 = 0x931;
pub const OP_CREATE_FLOW_GROUP: u16 = 0x933;
pub const OP_DESTROY_FLOW_GROUP: u16 = 0x934;
pub const OP_SET_FLOW_TABLE_ENTRY: u16 = 0x936;
pub const OP_DELETE_FLOW_TABLE_ENTRY: u16 = 0x938;

// ── Small enumerations ─────────────────────────────────────────────────

/// `HCA_CAP_OPMOD_GET_MAX` / `_GET_CUR` (bit 0 of the op_mod).
pub const CAP_GET_MAX: u16 = 0;
pub const CAP_GET_CUR: u16 = 1;
/// `MLX5_CAP_GENERAL` / `MLX5_CAP_ETHERNET_OFFLOADS` (op_mod bits 15:1).
pub const CAP_GENERAL: u16 = 0;
pub const CAP_ETHERNET_OFFLOADS: u16 = 1;
/// `MLX5_QUERY_PAGES_IN_OP_MOD_BOOT_PAGES` / `_INIT_PAGES`.
pub const PAGES_BOOT: u16 = 1;
pub const PAGES_INIT: u16 = 2;
/// `MLX5_PAGES_CANT_GIVE` / `_GIVE` / `_TAKE` (pagealloc.c).
pub const PAGES_CANT_GIVE: u16 = 0;
pub const PAGES_GIVE: u16 = 1;
pub const PAGES_TAKE: u16 = 2;
/// Register ids (`enum mlx5_reg_ids` in driver.h).
pub const REG_PMTU: u16 = 0x5003;
pub const REG_PTYS: u16 = 0x5004;
pub const REG_PAOS: u16 = 0x5006;
pub const REG_HOST_ENDIANNESS: u16 = 0x7004;
/// `enum mlx5_port_status` (driver.h): PAOS admin_status values.
pub const PORT_UP: u8 = 1;
pub const PORT_DOWN: u8 = 2;
/// `MLX5_PTYS_EN`.
pub const PTYS_EN: u64 = 1 << 2;
/// `MLX5_SQC_STATE_*` / `MLX5_RQC_STATE_*`.
pub const STATE_RST: u64 = 0;
pub const STATE_RDY: u64 = 1;
pub const STATE_ERR: u64 = 3;
/// `MLX5_CAP_INLINE_MODE_*` (vport.h).
pub const CAP_INLINE_L2: u8 = 0;
pub const CAP_INLINE_VPORT_CONTEXT: u8 = 1;
pub const CAP_INLINE_NOT_REQUIRED: u8 = 2;
/// `MLX5_INLINE_MODE_*` (device.h).
pub const INLINE_NONE: u8 = 0;
pub const INLINE_L2: u8 = 1;
pub const INLINE_IP: u8 = 2;
pub const INLINE_TCP_UDP: u8 = 3;
/// `MLX5_CAP_PORT_TYPE_ETH`.
pub const PORT_TYPE_ETH: u64 = 1;

// ── Command-queue entry (`struct mlx5_cmd_layout`, device.h) ──────────

pub const LAY_TYPE: usize = 0x00;
pub const LAY_INLEN: usize = 0x04;
pub const LAY_IN_PTR: usize = 0x08;
pub const LAY_IN: usize = 0x10;
pub const LAY_OUT: usize = 0x20;
pub const LAY_OUT_PTR: usize = 0x30;
pub const LAY_OUTLEN: usize = 0x38;
pub const LAY_TOKEN: usize = 0x3c;
pub const LAY_STATUS_OWN: usize = 0x3f;
pub const LAY_LEN: usize = 0x40;
/// `MLX5_PCI_CMD_XPORT`.
pub const CMD_XPORT_PCI: u8 = 7;
/// Bytes of input/output carried inline in the entry itself.
pub const INLINE_DATA: usize = 16;

// ── Mailbox block (`struct mlx5_cmd_prot_block`, device.h) ────────────

pub const BLOCK_DATA: usize = 512;
pub const BLOCK_NEXT: usize = 0x230;
pub const BLOCK_NUM: usize = 0x238;
pub const BLOCK_TOKEN: usize = 0x23d;
/// sizeof(mlx5_cmd_prot_block) is 576; Linux's dma_pool aligns each block
/// to the next power of two.
pub const BLOCK_STRIDE: usize = 1024;

/// Mailbox blocks needed for `len` bytes of command input or output.
pub fn blocks_for(len: usize) -> usize {
    len.saturating_sub(INLINE_DATA).div_ceil(BLOCK_DATA)
}

// ── Initialization segment (`struct mlx5_init_seg`, device.h) ─────────

pub const ISEG_FW_REV: u64 = 0x00;
pub const ISEG_CMDIF_REV_FW_SUB: u64 = 0x04;
pub const ISEG_CMDQ_ADDR_H: u64 = 0x10;
pub const ISEG_CMDQ_ADDR_L_SZ: u64 = 0x14;
pub const ISEG_CMD_DBELL: u64 = 0x18;
pub const ISEG_INITIALIZING: u64 = 0x1fc;
pub const ISEG_HEALTH: u64 = 0x200;
/// `struct health_buffer` is 64 bytes.
pub const HEALTH_DWORDS: u64 = 16;
/// `CMD_IF_REV`.
pub const CMD_IF_REV: u32 = 5;
/// `MLX5_MAX_COMMANDS`.
pub const MAX_COMMANDS: u32 = 32;

// ── UAR page offsets (doorbell.h, eq.h, cq.c) ─────────────────────────

pub const UAR_CQ_DOORBELL: u64 = 0x20;
pub const UAR_EQ_DOORBELL_NOARM: u64 = 0x48;
/// `MLX5_BF_OFFSET`.
pub const UAR_BF: u64 = 0x800;

// ── Command builders ───────────────────────────────────────────────────

const OPCODE: Field = Field(0x00, 16);
const OP_MOD: Field = Field(0x30, 16);

/// Allocate a zeroed command input with opcode and op_mod set.
pub fn input(len: usize, opcode: u16, op_mod: u16) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    set(&mut buf, 0, OPCODE, u64::from(opcode));
    set(&mut buf, 0, OP_MOD, u64::from(op_mod));
    buf
}

pub fn opcode_of(input: &[u8]) -> u16 {
    be16(input, 0)
}

/// Output header: status byte and BE32 syndrome.
pub fn out_status(out: &[u8]) -> (u8, u32) {
    (out[0], be32(out, 4))
}

/// 24-bit object number returned at bit 0x48 by every ALLOC_*/CREATE_*
/// output used here (uar, pd, transport_domain, mkey_index, cqn, tisn,
/// sqn, rqn, tirn, table_id, group_id).
pub fn out_object(out: &[u8]) -> u32 {
    get(out, 0, Field(0x48, 24)) as u32
}

/// `enable_hca_in` (function_id 0, this PF).
pub fn enable_hca() -> Vec<u8> {
    input(0x10, OP_ENABLE_HCA, 0)
}

/// `teardown_hca_in` with the graceful profile (`mlx5_cmd_teardown_hca`).
pub fn teardown_hca() -> Vec<u8> {
    input(0x10, OP_TEARDOWN_HCA, 0)
}

/// `disable_hca_in` (function_id 0, this PF).
pub fn disable_hca() -> Vec<u8> {
    input(0x10, OP_DISABLE_HCA, 0)
}

/// A DESTROY_* or DEALLOC_* command that names its object at bit 0x48, as
/// those of a UAR, PD, transport domain, mkey, CQ, SQ, RQ, TIR and TIS do.
pub fn destroy(opcode: u16, object: u32) -> Vec<u8> {
    let mut buf = input(0x10, opcode, 0);
    set(&mut buf, 0, Field(0x48, 24), u64::from(object));
    buf
}

/// `destroy_eq_in`: the number is a byte.
pub fn destroy_eq(eqn: u8) -> Vec<u8> {
    let mut buf = input(0x10, OP_DESTROY_EQ, 0);
    set(&mut buf, 0, Field(0x58, 8), u64::from(eqn));
    buf
}

pub fn query_issi() -> (Vec<u8>, usize) {
    (input(0x10, OP_QUERY_ISSI, 0), 0x70)
}

/// `query_issi_out.supported_issi_dw0`.
pub fn supported_issi(out: &[u8]) -> u32 {
    be32(out, 0x6c)
}

pub fn set_issi(issi: u16) -> Vec<u8> {
    let mut buf = input(0x10, OP_SET_ISSI, 0);
    set(&mut buf, 0, Field(0x50, 16), u64::from(issi));
    buf
}

pub fn query_pages(op_mod: u16) -> Vec<u8> {
    input(0x10, OP_QUERY_PAGES, op_mod)
}

/// `query_pages_out`: (function_id, num_pages as signed).
pub fn query_pages_out(out: &[u8]) -> (u16, i32) {
    (get(out, 0, Field(0x50, 16)) as u16, be32(out, 0x0c) as i32)
}

/// `manage_pages_in` header plus `pas[]` (one BE64 per 4 KiB page).
pub fn manage_pages(op_mod: u16, function_id: u16, count: u32, pas: &[u64]) -> Vec<u8> {
    let mut buf = input(0x10 + pas.len() * 8, OP_MANAGE_PAGES, op_mod);
    set(&mut buf, 0, Field(0x50, 16), u64::from(function_id));
    put_be32(&mut buf, 0x0c, count);
    for (i, &page) in pas.iter().enumerate() {
        put_be64(&mut buf, 0x10 + i * 8, page);
    }
    buf
}

/// `manage_pages_out`: output_num_entries and the returned `pas[i]`.
pub fn manage_pages_out_count(out: &[u8]) -> u32 {
    be32(out, 0x08)
}

/// `manage_pages_out.pas[i]` masked to its 4 KiB page, as `reclaim_pages`
/// → `free_4k` does with `MLX5_U64_4K_PAGE_MASK` (pagealloc.c) before the
/// lookup: the low bits are not part of the address.
pub fn manage_pages_out_page(out: &[u8], i: usize) -> u64 {
    let raw = u64::from_be_bytes(out[0x10 + i * 8..0x18 + i * 8].try_into().unwrap_or([0; 8]));
    raw & !0xfff
}

/// `access_register_in`: op_mod is `!write` (mlx5_access_reg).
pub fn access_reg(reg_id: u16, write: bool, data: &[u8]) -> (Vec<u8>, usize) {
    let mut buf = input(0x10 + data.len(), OP_ACCESS_REG, u16::from(!write));
    set(&mut buf, 0, Field(0x50, 16), u64::from(reg_id));
    buf[0x10..].copy_from_slice(data);
    (buf, 0x10 + data.len())
}

/// `struct mlx5_reg_host_endianness` (main.c): `he` byte then 15 reserved.
/// `MLX5_SET_HOST_ENDIANNESS` is 0 on little-endian hosts.
pub fn host_endianness_reg() -> [u8; 16] {
    [0; 16]
}

/// `pmtu_reg` with admin_mtu for local port 1.
pub fn pmtu_reg(admin_mtu: u16) -> [u8; 16] {
    let mut reg = [0u8; 16];
    set(&mut reg, 0, Field(0x08, 8), 1);
    set(&mut reg, 0, Field(0x40, 16), u64::from(admin_mtu));
    reg
}

/// `paos_reg`: admin_status with the admin-status-enable bit, port 1.
pub fn paos_reg(admin_status: u8) -> [u8; 16] {
    let mut reg = [0u8; 16];
    set(&mut reg, 0, Field(0x08, 8), 1);
    set(&mut reg, 0, Field(0x14, 4), u64::from(admin_status));
    set(&mut reg, 0, Field(0x20, 1), 1);
    reg
}

/// `ptys_reg` query for the Ethernet protocol of port 1.
pub fn ptys_query_reg() -> [u8; 0x40] {
    let mut reg = [0u8; 0x40];
    set(&mut reg, 0, Field(0x08, 8), 1);
    set(&mut reg, 0, Field(0x1d, 3), PTYS_EN);
    reg
}

/// (`ext_eth_proto_oper`, `eth_proto_oper`) from a PTYS register image.
pub fn ptys_oper(reg: &[u8]) -> (u32, u32) {
    (be32(reg, 0x20), be32(reg, 0x24))
}

/// Link speed in Mb/s from PTYS operational bits, using Linux's
/// `mlx5e_link_info` / `mlx5e_ext_link_info` tables (port.c). The extended
/// table is used whenever firmware reports an extended mode.
pub fn ptys_speed_mbps(ext_oper: u32, oper: u32) -> Option<u32> {
    const LEGACY: [(u32, u32); 26] = [
        (0, 1000),
        (1, 1000),
        (2, 10_000),
        (3, 10_000),
        (4, 10_000),
        (5, 20_000),
        (6, 40_000),
        (7, 40_000),
        (8, 56_000),
        (12, 10_000),
        (13, 10_000),
        (14, 10_000),
        (15, 40_000),
        (16, 40_000),
        (18, 50_000),
        (20, 100_000),
        (21, 100_000),
        (22, 100_000),
        (23, 100_000),
        (24, 100),
        (25, 1000),
        (26, 10_000),
        (27, 25_000),
        (28, 25_000),
        (29, 25_000),
        (30, 50_000),
    ];
    const EXTENDED: [(u32, u32); 20] = [
        (0, 100),
        (1, 1000),
        (3, 5000),
        (4, 10_000),
        (5, 40_000),
        (6, 25_000),
        (7, 50_000),
        (8, 50_000),
        (9, 100_000),
        (10, 100_000),
        (11, 100_000),
        (12, 200_000),
        (13, 200_000),
        (14, 200_000),
        (15, 400_000),
        (16, 400_000),
        (17, 400_000),
        (19, 800_000),
        (20, 800_000),
        (23, 1_600_000),
    ];
    // MLX5E_50GBASE_KR2 is bit 31 of the legacy mask.
    if ext_oper == 0 && oper & (1 << 31) != 0 {
        return Some(50_000);
    }
    let (table, bits): (&[(u32, u32)], u32) = if ext_oper != 0 {
        (&EXTENDED[..], ext_oper)
    } else {
        (&LEGACY[..], oper)
    };
    table
        .iter()
        .filter(|&&(bit, _)| bits & (1 << bit) != 0)
        .map(|&(_, speed)| speed)
        .max()
}

/// `query_hca_cap_in`; output carries the capability at byte 0x10.
pub fn query_hca_cap(cap_type: u16, mode: u16) -> (Vec<u8>, usize) {
    (
        input(0x10, OP_QUERY_HCA_CAP, (cap_type << 1) | mode),
        0x1010,
    )
}

pub const CAP_OFFSET: usize = 0x10;
/// sizeof(struct mlx5_ifc_cmd_hca_cap_bits).
pub const HCA_CAP_LEN: usize = 0x100;

/// `cmd_hca_cap` fields the engine reads or sets (offsets within the cap).
pub mod hca {
    use super::Field;
    pub const LOG_MAX_QP: Field = Field(0x9b, 5);
    pub const LOG_MAX_CQ_SZ: Field = Field(0xc8, 8);
    pub const LOG_MAX_EQ_SZ: Field = Field(0xe0, 8);
    pub const CACHE_LINE_128BYTE: Field = Field(0x164, 1);
    pub const PKEY_TABLE_SIZE: Field = Field(0x190, 16);
    pub const NIC_FLOW_TABLE: Field = Field(0x1a6, 1);
    pub const PORT_TYPE: Field = Field(0x1b6, 2);
    pub const CMDIF_CHECKSUM: Field = Field(0x210, 2);
    pub const ETH_NET_OFFLOADS: Field = Field(0x21c, 1);
    pub const DRIVER_VERSION: Field = Field(0x261, 1);
    pub const LOG_MAX_WQ_SZ: Field = Field(0x3db, 5);
    pub const LOG_UAR_PAGE_SZ: Field = Field(0x490, 16);
}

/// `per_protocol_networking_offload_caps.wqe_inline_mode`.
pub const ETH_WQE_INLINE_MODE: Field = Field(0x12, 2);

/// `set_hca_cap_in` for the general device capability (op_mod 0).
pub fn set_hca_cap(cap: &[u8]) -> Vec<u8> {
    let mut buf = input(0x1010, OP_SET_HCA_CAP, CAP_GENERAL << 1);
    let n = cap.len().min(HCA_CAP_LEN);
    buf[CAP_OFFSET..CAP_OFFSET + n].copy_from_slice(&cap[..n]);
    buf
}

/// Linux `handle_hca_cap`: start from the current capability, then apply
/// the fields it sets unconditionally on a 4 KiB-page, 64-byte-cache-line
/// host. Returns the 0x100-byte `cmd_hca_cap` to write back.
pub fn handled_hca_cap(cur: &[u8], max: &[u8]) -> [u8; HCA_CAP_LEN] {
    let mut cap = [0u8; HCA_CAP_LEN];
    let n = cur.len().min(HCA_CAP_LEN);
    cap[..n].copy_from_slice(&cur[..n]);
    // to_fw_pkey_sz(128) == 0.
    set(&mut cap, 0, hca::PKEY_TABLE_SIZE, 0);
    // Default profile: log_max_qp = min(18, MAX).
    let max_qp = get(max, 0, hca::LOG_MAX_QP).min(18);
    set(&mut cap, 0, hca::LOG_MAX_QP, max_qp);
    // The command interface never checksums (cmd->checksum_disabled).
    set(&mut cap, 0, hca::CMDIF_CHECKSUM, 0);
    // PAGE_SHIFT - 12; uar_4k stays as firmware left it (PAGE_SIZE == 4096).
    set(&mut cap, 0, hca::LOG_UAR_PAGE_SZ, 0);
    if get(max, 0, hca::CACHE_LINE_128BYTE) != 0 {
        // cache_line_size() is 64 bytes on the supported hosts.
        set(&mut cap, 0, hca::CACHE_LINE_128BYTE, 0);
    }
    cap
}

pub fn init_hca() -> Vec<u8> {
    input(0x20, OP_INIT_HCA, 0)
}

/// Bytes of `set_driver_version_in.driver_version` (64, NUL-terminated).
pub const DRIVER_VERSION_LEN: usize = 64;

/// `set_driver_version_in` (0x50 bytes): the string at byte 0x10, cut to
/// leave room for the NUL as `snprintf` does in `mlx5_set_driver_version`.
pub fn set_driver_version(version: &str) -> Vec<u8> {
    let mut buf = input(0x10 + DRIVER_VERSION_LEN, OP_SET_DRIVER_VERSION, 0);
    let n = version.len().min(DRIVER_VERSION_LEN - 1);
    buf[0x10..0x10 + n].copy_from_slice(&version.as_bytes()[..n]);
    buf
}

pub fn alloc(opcode: u16) -> Vec<u8> {
    input(0x10, opcode, 0)
}

/// Append BE64 page addresses (`pas[]`) of a physically contiguous buffer.
fn fill_pas(buf: &mut [u8], off: usize, base: u64, pages: usize) {
    for i in 0..pages {
        put_be64(buf, off + i * 8, base + (i as u64) * 4096);
    }
}

/// Async-event mask: `MLX5_ASYNC_EVENT_MASK` plus PAGE_REQUEST (Linux gives
/// page requests their own EQ; this polled engine has one EQ).
pub const EVENT_MASK: u64 = (1 << 0x01)
    | (1 << 0x02)
    | (1 << 0x03)
    | (1 << 0x04)
    | (1 << 0x05)
    | (1 << 0x07)
    | (1 << 0x10)
    | (1 << 0x11)
    | (1 << 0x09)
    | (1 << 0x12)
    | (1 << 0x13)
    | (1 << 0x14)
    | (1 << 0x0b);

/// Event types (`enum mlx5_event`).
pub const EVENT_CQ_ERROR: u8 = 0x04;
pub const EVENT_WQ_CATAS_ERROR: u8 = 0x05;
pub const EVENT_PORT_CHANGE: u8 = 0x09;
pub const EVENT_PAGE_REQUEST: u8 = 0x0b;
pub const EVENT_WQ_INVAL_REQ_ERROR: u8 = 0x10;
pub const EVENT_WQ_ACCESS_ERROR: u8 = 0x11;

/// `struct mlx5_eqe` (device.h): type byte, page-request data, owner.
pub const EQE_SIZE: usize = 64;
pub const EQE_TYPE: usize = 0x01;
pub const EQE_PAGE_FUNC_ID: usize = 0x22;
pub const EQE_PAGE_NUM: usize = 0x24;
pub const EQE_OWNER: usize = 0x3f;

/// `create_eq_in` with the eqc at 0x10, event_bitmask[0] at 0x58 and pas.
pub fn create_eq(uar: u32, log_size: u8, base: u64, pages: usize, mask: u64) -> Vec<u8> {
    let mut buf = input(0x110 + pages * 8, OP_CREATE_EQ, 0);
    set(&mut buf, 0x10, Field(0x63, 5), u64::from(log_size));
    set(&mut buf, 0x10, Field(0x68, 24), u64::from(uar));
    // intr 0 and log_page_size 0 (4 KiB): polled, never armed.
    put_be64(&mut buf, 0x58, mask);
    fill_pas(&mut buf, 0x110, base, pages);
    buf
}

pub fn eq_number(out: &[u8]) -> u8 {
    out[0x0b]
}

/// `create_mkey_in`: physical-address mkey as in `mlx5e_create_mkey`.
pub fn create_mkey_pa(pd: u32) -> Vec<u8> {
    let mut buf = input(0x110, OP_CREATE_MKEY, 0);
    let mkc = 0x10;
    set(&mut buf, mkc, Field(0x16, 2), 0); // access_mode_1_0 = PA
    set(&mut buf, mkc, Field(0x14, 1), 1); // lw
    set(&mut buf, mkc, Field(0x15, 1), 1); // lr
    set(&mut buf, mkc, Field(0x20, 24), 0xff_ffff); // qpn
    set(&mut buf, mkc, Field(0x60, 1), 1); // length64
    set(&mut buf, mkc, Field(0x68, 24), u64::from(pd));
    buf
}

/// mkey = mkey_7_0 | mkey_index << 8 (`mlx5_idx_to_mkey`).
pub fn mkey_from(input: &[u8], out: &[u8]) -> u32 {
    get(input, 0x10, Field(0x38, 8)) as u32 | (out_object(out) << 8)
}

/// `create_cq_in`: 64-byte CQEs, polled (never armed).
pub fn create_cq(log_size: u8, uar: u32, eqn: u8, dbr: u64, base: u64, pages: usize) -> Vec<u8> {
    let mut buf = input(0x110 + pages * 8, OP_CREATE_CQ, 0);
    let cqc = 0x10;
    set(&mut buf, cqc, Field(0x08, 3), 0); // cqe_sz: 64 bytes
    set(&mut buf, cqc, Field(0x63, 5), u64::from(log_size));
    set(&mut buf, cqc, Field(0x68, 24), u64::from(uar));
    set(&mut buf, cqc, Field(0xa0, 32), u64::from(eqn));
    set(&mut buf, cqc, Field(0xc3, 5), 0); // log_page_size: 4 KiB
    set(&mut buf, cqc, Field(0x1c0, 64), dbr);
    fill_pas(&mut buf, 0x110, base, pages);
    buf
}

/// `create_tis_in`: traffic class 0 in the given transport domain.
pub fn create_tis(td: u32) -> Vec<u8> {
    let mut buf = input(0xc0, OP_CREATE_TIS, 0);
    set(&mut buf, 0x20, Field(0x0c, 4), 0); // prio = tc << 1
    set(&mut buf, 0x20, Field(0x128, 24), u64::from(td));
    buf
}

/// Work-queue context (`struct mlx5_ifc_wq_bits`) fields.
pub mod wq {
    use super::Field;
    pub const WQ_TYPE: Field = Field(0x00, 4);
    pub const END_PADDING_MODE: Field = Field(0x05, 2);
    pub const PD: Field = Field(0x48, 24);
    pub const UAR_PAGE: Field = Field(0x68, 24);
    pub const DBR_ADDR: Field = Field(0x80, 64);
    pub const LOG_WQ_STRIDE: Field = Field(0x10c, 4);
    pub const LOG_WQ_PG_SZ: Field = Field(0x113, 5);
    pub const LOG_WQ_SZ: Field = Field(0x11b, 5);
    /// `pas[]` offset within the wq.
    pub const PAS: usize = 0xc0;
}

/// sqc/rqc both start at 0x20 in their create/modify inputs and hold the
/// wq at +0x30.
pub const QUEUE_CTX: usize = 0x20;
pub const QUEUE_WQ: usize = QUEUE_CTX + 0x30;

#[derive(Clone, Copy, Debug)]
pub struct SqParams {
    pub cqn: u32,
    pub tisn: u32,
    pub pd: u32,
    pub uar: u32,
    pub dbr: u64,
    pub log_size: u8,
    pub base: u64,
    pub pages: usize,
    /// `Some(mode)` only when the cap says VPORT_CONTEXT.
    pub min_inline: Option<u8>,
}

/// `create_sq_in` as built by `mlx5e_create_sq` + `mlx5e_build_sq_param`.
pub fn create_sq(p: &SqParams) -> Vec<u8> {
    let mut buf = input(QUEUE_WQ + wq::PAS + p.pages * 8, OP_CREATE_SQ, 0);
    let sqc = QUEUE_CTX;
    set(&mut buf, sqc, Field(0x03, 1), 1); // flush_in_error_en
    if let Some(mode) = p.min_inline {
        set(&mut buf, sqc, Field(0x05, 3), u64::from(mode));
    }
    set(&mut buf, sqc, Field(0x08, 4), STATE_RST);
    set(&mut buf, sqc, Field(0x48, 24), u64::from(p.cqn));
    set(&mut buf, sqc, Field(0x100, 16), 1); // tis_lst_sz
    set(&mut buf, sqc, Field(0x168, 24), u64::from(p.tisn));
    let w = QUEUE_WQ;
    set(&mut buf, w, wq::WQ_TYPE, 1); // MLX5_WQ_TYPE_CYCLIC
    set(&mut buf, w, wq::PD, u64::from(p.pd));
    set(&mut buf, w, wq::UAR_PAGE, u64::from(p.uar));
    set(&mut buf, w, wq::DBR_ADDR, p.dbr);
    set(&mut buf, w, wq::LOG_WQ_STRIDE, 6); // MLX5_SEND_WQE_BB
    set(&mut buf, w, wq::LOG_WQ_PG_SZ, 0);
    set(&mut buf, w, wq::LOG_WQ_SZ, u64::from(p.log_size));
    fill_pas(&mut buf, w + wq::PAS, p.base, p.pages);
    buf
}

/// `query_sq_in` (0x10 bytes, sqn at bit 0x48); `query_sq_out` is 0x110
/// bytes with the sqc at byte 0x20.
pub fn query_sq(sqn: u32) -> (Vec<u8>, usize) {
    let mut buf = input(0x10, OP_QUERY_SQ, 0);
    set(&mut buf, 0, Field(0x48, 24), u64::from(sqn));
    (buf, 0x110)
}

/// `query_sq_out.sq_context.state` (`mlx5_core_query_sq_state`).
pub fn query_sq_state(out: &[u8]) -> u64 {
    get(out, 0x20, Field(0x08, 4))
}

/// `modify_sq_in`: sq_state = current, ctx.state = next.
pub fn modify_sq(sqn: u32, current: u64, next: u64) -> Vec<u8> {
    let mut buf = input(0x110, OP_MODIFY_SQ, 0);
    set(&mut buf, 0, Field(0x40, 4), current);
    set(&mut buf, 0, Field(0x48, 24), u64::from(sqn));
    set(&mut buf, QUEUE_CTX, Field(0x08, 4), next);
    buf
}

#[derive(Clone, Copy, Debug)]
pub struct RqParams {
    pub cqn: u32,
    pub pd: u32,
    pub dbr: u64,
    pub log_size: u8,
    pub base: u64,
    pub pages: usize,
}

/// `create_rq_in` as built by `mlx5e_create_rq` + `mlx5e_build_rq_param`
/// for a cyclic RQ with one 16-byte data segment per WQE. VLAN stripping is
/// disabled (vsd) so tagged frames reach the stack unchanged.
pub fn create_rq(p: &RqParams) -> Vec<u8> {
    let mut buf = input(QUEUE_WQ + wq::PAS + p.pages * 8, OP_CREATE_RQ, 0);
    let rqc = QUEUE_CTX;
    set(&mut buf, rqc, Field(0x03, 1), 1); // vsd
    set(&mut buf, rqc, Field(0x08, 4), STATE_RST);
    set(&mut buf, rqc, Field(0x48, 24), u64::from(p.cqn));
    let w = QUEUE_WQ;
    set(&mut buf, w, wq::WQ_TYPE, 1);
    set(&mut buf, w, wq::END_PADDING_MODE, 1); // MLX5_WQ_END_PAD_MODE_ALIGN
    set(&mut buf, w, wq::PD, u64::from(p.pd));
    set(&mut buf, w, wq::DBR_ADDR, p.dbr);
    set(&mut buf, w, wq::LOG_WQ_STRIDE, 4);
    set(&mut buf, w, wq::LOG_WQ_PG_SZ, 0);
    set(&mut buf, w, wq::LOG_WQ_SZ, u64::from(p.log_size));
    fill_pas(&mut buf, w + wq::PAS, p.base, p.pages);
    buf
}

/// `modify_rq_in`: rq_state = current, ctx.state = next.
pub fn modify_rq(rqn: u32, current: u64, next: u64) -> Vec<u8> {
    let mut buf = input(0x110, OP_MODIFY_RQ, 0);
    set(&mut buf, 0, Field(0x40, 4), current);
    set(&mut buf, 0, Field(0x48, 24), u64::from(rqn));
    set(&mut buf, QUEUE_CTX, Field(0x08, 4), next);
    buf
}

/// `create_tir_in`: direct dispatch to one RQ (`mlx5e_tir_builder_build_direct`),
/// blocking self-loopback of unicast and multicast from our transport domain.
pub fn create_tir_direct(td: u32, rqn: u32) -> Vec<u8> {
    let mut buf = input(0x110, OP_CREATE_TIR, 0);
    let tirc = 0x20;
    set(&mut buf, tirc, Field(0x20, 4), 0); // disp_type DIRECT
    set(&mut buf, tirc, Field(0xe8, 24), u64::from(rqn));
    set(&mut buf, tirc, Field(0x120, 4), 0); // rx_hash_fn NONE
    set(&mut buf, tirc, Field(0x126, 2), 3); // self_lb_block UC | MC
    set(&mut buf, tirc, Field(0x128, 24), u64::from(td));
    buf
}

/// `create_flow_table_in`: NIC RX table, level 0, 2^log_size entries.
pub fn create_flow_table(log_size: u8) -> Vec<u8> {
    let mut buf = input(0x40, OP_CREATE_FLOW_TABLE, 0);
    set(&mut buf, 0, Field(0x80, 8), 0); // FS_FT_NIC_RX
    let ctx = 0x18;
    set(&mut buf, ctx, Field(0x08, 8), 0); // level
    set(&mut buf, ctx, Field(0x18, 8), u64::from(log_size));
    buf
}

/// Outer-header destination MAC inside an `fte_match_param`
/// (`fte_match_set_lyr_2_4.dmac_47_16` / `dmac_15_0`).
const DMAC_47_16: usize = 0x08;
const DMAC_15_0: usize = 0x0c;

fn put_dmac(buf: &mut [u8], param: usize, mac: [u8; 6]) {
    buf[param + DMAC_47_16..param + DMAC_47_16 + 4].copy_from_slice(&mac[..4]);
    buf[param + DMAC_15_0..param + DMAC_15_0 + 2].copy_from_slice(&mac[4..]);
}

/// `create_flow_group_in` matching outer dmac under `mask`.
pub fn create_flow_group(table_id: u32, start: u32, end: u32, mask: [u8; 6]) -> Vec<u8> {
    let mut buf = input(0x400, OP_CREATE_FLOW_GROUP, 0);
    set(&mut buf, 0, Field(0x80, 8), 0);
    set(&mut buf, 0, Field(0xa8, 24), u64::from(table_id));
    put_be32(&mut buf, 0x1c, start);
    put_be32(&mut buf, 0x24, end);
    buf[0x3f] = 1; // MLX5_MATCH_OUTER_HEADERS
    put_dmac(&mut buf, 0x40, mask);
    buf
}

/// `set_fte_in` forwarding `dmac` to one TIR (`MLX5_FLOW_CONTEXT_ACTION_FWD_DEST`).
pub fn set_fte_to_tir(
    table_id: u32,
    group_id: u32,
    index: u32,
    dmac: [u8; 6],
    tirn: u32,
) -> Vec<u8> {
    let mut buf = input(0x330 + 8, OP_SET_FLOW_TABLE_ENTRY, 0);
    set(&mut buf, 0, Field(0x80, 8), 0);
    set(&mut buf, 0, Field(0xa8, 24), u64::from(table_id));
    put_be32(&mut buf, 0x20, index);
    let fc = 0x40;
    put_be32(&mut buf, fc + 0x04, group_id);
    set(&mut buf, fc, Field(0x70, 16), 0x4); // action FWD_DEST
    set(&mut buf, fc, Field(0x88, 24), 1); // destination_list_size
    put_dmac(&mut buf, fc + 0x40, dmac);
    let dest = fc + 0x2f0;
    buf[dest] = 2; // MLX5_IFC_FLOW_DESTINATION_TYPE_TIR
    set(&mut buf, dest, Field(0x08, 24), u64::from(tirn));
    buf
}

/// `set_flow_table_root_in` for the NIC RX namespace.
pub fn set_flow_table_root(table_id: u32) -> Vec<u8> {
    let mut buf = input(0x40, OP_SET_FLOW_TABLE_ROOT, 0);
    set(&mut buf, 0, Field(0x80, 8), 0);
    set(&mut buf, 0, Field(0xa8, 24), u64::from(table_id));
    buf
}

/// `set_flow_table_root_in` with op_mod 1: no table is the root
/// (`mlx5_cmd_update_root_ft`, `disconnect`).
pub fn disconnect_flow_table_root() -> Vec<u8> {
    input(0x40, OP_SET_FLOW_TABLE_ROOT, 1)
}

/// `destroy_flow_table_in` for the NIC RX namespace.
pub fn destroy_flow_table(table_id: u32) -> Vec<u8> {
    let mut buf = input(0x40, OP_DESTROY_FLOW_TABLE, 0);
    set(&mut buf, 0, Field(0xa8, 24), u64::from(table_id));
    buf
}

/// `destroy_flow_group_in`.
pub fn destroy_flow_group(table_id: u32, group_id: u32) -> Vec<u8> {
    let mut buf = input(0x40, OP_DESTROY_FLOW_GROUP, 0);
    set(&mut buf, 0, Field(0xa8, 24), u64::from(table_id));
    put_be32(&mut buf, 0x18, group_id);
    buf
}

/// `delete_fte_in`.
pub fn delete_fte(table_id: u32, index: u32) -> Vec<u8> {
    let mut buf = input(0x40, OP_DELETE_FLOW_TABLE_ENTRY, 0);
    set(&mut buf, 0, Field(0xa8, 24), u64::from(table_id));
    put_be32(&mut buf, 0x20, index);
    buf
}

/// `query_nic_vport_context_in` for our own vport; output is 0x110 bytes.
pub fn query_nic_vport_context() -> (Vec<u8>, usize) {
    (input(0x10, OP_QUERY_NIC_VPORT_CONTEXT, 0), 0x110)
}

/// nic_vport_context starts at 0x10 of the query output.
const VPORT_OUT_CTX: usize = 0x10;

/// `permanent_address` (mac_address_layout: MAC in the last six bytes).
pub fn vport_permanent_mac(out: &[u8]) -> [u8; 6] {
    let off = VPORT_OUT_CTX + 0xf4 + 2;
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&out[off..off + 6]);
    mac
}

/// `nic_vport_context.min_wqe_inline_mode`.
pub fn vport_min_inline(out: &[u8]) -> u8 {
    get(out, VPORT_OUT_CTX, Field(0x05, 3)) as u8
}

/// nic_vport_context of `modify_nic_vport_context_in` starts at 0x100.
const VPORT_IN_CTX: usize = 0x100;
/// `field_select` dword at byte 0x0c.
const FIELD_SELECT: usize = 0x0c;

/// `mlx5_modify_nic_vport_mtu`.
pub fn modify_vport_mtu(mtu: u16) -> Vec<u8> {
    let mut buf = input(0x200, OP_MODIFY_NIC_VPORT_CONTEXT, 0);
    set(&mut buf, FIELD_SELECT, Field(0x19, 1), 1);
    set(&mut buf, VPORT_IN_CTX, Field(0x130, 16), u64::from(mtu));
    buf
}

/// `mlx5_modify_nic_vport_mac_list` with one unicast address.
pub fn modify_vport_uc_list(mac: [u8; 6]) -> Vec<u8> {
    let mut buf = input(0x200 + 8, OP_MODIFY_NIC_VPORT_CONTEXT, 0);
    set(&mut buf, FIELD_SELECT, Field(0x1d, 1), 1); // addresses_list
    set(&mut buf, VPORT_IN_CTX, Field(0x785, 3), 0); // MLX5_NVPRT_LIST_TYPE_UC
    set(&mut buf, VPORT_IN_CTX, Field(0x790, 16), 1); // allowed_list_size
    buf[0x200 + 2..0x200 + 8].copy_from_slice(&mac);
    buf
}

/// `mlx5_modify_nic_vport_promisc(mdev, 0, allmulti, promisc)`.
pub fn modify_vport_promisc(promisc_mc: bool) -> Vec<u8> {
    let mut buf = input(0x200, OP_MODIFY_NIC_VPORT_CONTEXT, 0);
    set(&mut buf, FIELD_SELECT, Field(0x1b, 1), 1);
    set(
        &mut buf,
        VPORT_IN_CTX,
        Field(0x781, 1),
        u64::from(promisc_mc),
    );
    buf
}

/// `query_vport_state_in` (VNIC vport); output 0x14 bytes.
pub fn query_vport_state() -> (Vec<u8>, usize) {
    (input(0x10, OP_QUERY_VPORT_STATE, 0), 0x14)
}

/// `query_vport_state_out.state` == VPORT_STATE_UP.
pub fn vport_state_up(out: &[u8]) -> bool {
    get(out, 0, Field(0x7c, 4)) == 1
}

// ── Datapath formats (qp.h, device.h) ──────────────────────────────────

/// `MLX5_SEND_WQE_BB` and `MLX5_SEND_WQE_DS`.
pub const WQEBB: usize = 64;
pub const WQE_DS: usize = 16;
pub const OPCODE_NOP: u32 = 0x00;
pub const OPCODE_SEND: u32 = 0x0a;
/// `MLX5_WQE_CTRL_CQ_UPDATE`.
pub const CTRL_CQ_UPDATE: u8 = 2 << 2;
/// `mlx5_wqe_ctrl_seg`: fm_ce_se byte.
pub const CTRL_FM_CE_SE: usize = 11;
/// `mlx5_wqe_eth_seg`: inline_hdr.sz and inline_hdr.start.
pub const ETH_INLINE_SZ: usize = 12;
pub const ETH_INLINE_START: usize = 14;
/// `MLX5_ETH_L2_INLINE_HEADER_SIZE`-independent start bytes kept in the eth seg.
pub const INLINE_HDR_START: usize = 2;

/// `struct mlx5_cqe64` / `struct mlx5_err_cqe`.
pub const CQE_SIZE: usize = 64;
pub const CQE_VENDOR_SYND: usize = 0x36;
pub const CQE_SYNDROME: usize = 0x37;
pub const CQE_BYTE_CNT: usize = 0x2c;
pub const CQE_WQE_COUNTER: usize = 0x3c;
pub const CQE_OP_OWN: usize = 0x3f;
pub const CQE_REQ: u8 = 0;
pub const CQE_RESP_SEND: u8 = 2;
pub const CQE_RESP_SEND_INV: u8 = 4;
pub const CQE_REQ_ERR: u8 = 13;
pub const CQE_RESP_ERR: u8 = 14;
/// `mlx5e_alloc_cq_common`: invalid opcode, hardware-owned phase.
pub const CQE_INIT_OP_OWN: u8 = 0xf1;
/// Doorbell record slots (`MLX5_RCV_DBR`, `MLX5_SND_DBR`), 4 bytes each.
pub const RCV_DBR: usize = 0;
pub const SND_DBR: usize = 4;
