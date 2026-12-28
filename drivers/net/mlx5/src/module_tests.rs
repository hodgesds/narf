// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host model of a ConnectX-5 PF behind the KABI test support.
//!
//! The model decodes commands, contexts, WQEs and doorbells with its own
//! byte/bit positions, taken from Linux `include/linux/mlx5/mlx5_ifc.h`
//! (`MLX5_SET` numbering), `device.h` and `qp.h` — never from the engine's
//! encoders — so a wrong encoder offset fails here.

use crate::engine::{self, ifc};
use crate::module_test_support as hw;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{LazyLock, Mutex};

const BAR0: u64 = 1;
const UAR: u32 = 5;
const PD: u32 = 3;
const TD: u32 = 7;
const MKEY_INDEX: u32 = 0x11;
const EQN: u8 = 9;
const TISN: u32 = 0x30;
const SQN: u32 = 0x40;
const RQN: u32 = 0x50;
const TIRN: u32 = 0x60;
const TABLE: u32 = 0x70;
const MAC: [u8; 6] = [0x00, 0x02, 0xc9, 0x11, 0x22, 0x33];
/// The model reports `log_sz` 5 and `log_stride` 6 (0x56): 32 entries of
/// 64 bytes, the last one reserved for MANAGE_PAGES (cmd.c `max_reg_cmds`).
const CMDQ_LAYOUT: u32 = 0x56;
const PAGE_SLOT: u64 = 31;
/// Low bits the model sets in reclaimed `pas[]` entries; the engine must
/// mask them off (pagealloc.c `MLX5_U64_4K_PAGE_MASK`).
const RECLAIM_LOW_BITS: u64 = 0xabc;

fn bits(buf: &[u8], bit: usize, width: usize) -> u64 {
    (bit..bit + width).fold(0, |v, i| {
        (v << 1) | u64::from((buf[i / 8] >> (7 - i % 8)) & 1)
    })
}
fn put_bits(buf: &mut [u8], bit: usize, width: usize, value: u64) {
    for i in 0..width {
        let at = bit + i;
        let on = (value >> (width - 1 - i)) & 1 != 0;
        let mask = 1u8 << (7 - at % 8);
        if on {
            buf[at / 8] |= mask;
        } else {
            buf[at / 8] &= !mask;
        }
    }
}
fn get16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn rd(m: &hw::Model, bus: u64, n: usize) -> Vec<u8> {
    let p = m.ptr(bus);
    let _ = m.ptr(bus + n as u64 - 1);
    // SAFETY: both ends lie in one live model DMA allocation.
    unsafe { core::slice::from_raw_parts(p, n) }.to_vec()
}
fn wr(m: &hw::Model, bus: u64, data: &[u8]) {
    let p = m.ptr(bus);
    let _ = m.ptr(bus + data.len() as u64 - 1);
    // SAFETY: both ends lie in one live model DMA allocation.
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len()) };
}
/// 32-bit MMIO raw value carrying a big-endian register value.
fn raw_be(value: u32) -> u32 {
    u32::from_le_bytes(value.to_be_bytes())
}
fn from_raw_be(raw: u32) -> u32 {
    u32::from_be_bytes(raw.to_le_bytes())
}

#[derive(Clone, Default)]
struct Ring {
    pages: Vec<u64>,
    log: u32,
    stride: usize,
    dbr: u64,
    pi: u32,
}
impl Ring {
    fn addr(&self, index: u32) -> u64 {
        let off = (index as usize & ((1 << self.log) - 1)) * self.stride;
        self.pages[off / 4096] + (off % 4096) as u64
    }
}

/// A regular command firmware has not completed yet.
struct Held {
    entry: u64,
    opcode: u16,
    op_mod: u16,
    input: Vec<u8>,
}

#[derive(Default)]
struct Dev {
    cmdq_h: u32,
    cmdq: u64,
    init_reads: u32,
    issi_mask: u32,
    boot_pages: i32,
    init_pages: i32,
    inline_cap: u8,
    vport_inline: u8,
    link_up: bool,
    vport_fail: bool,
    fail_opcode: Option<u16>,
    stuck_opcode: Option<u16>,
    stuck_mailboxes: Vec<u64>,
    /// Hold this regular command and raise a PAGE_REQUEST for this many
    /// pages; complete it once firmware holds them.
    hold_for_pages: Option<(u16, i32)>,
    held: Option<Held>,
    pages_wanted: usize,
    driver_version_cap: bool,
    commands: Vec<(u16, u16)>,
    inputs: Vec<Vec<u8>>,
    gives: Vec<usize>,
    last_give: Vec<u64>,
    takes: Vec<usize>,
    fw_pages: BTreeSet<u64>,
    reclaimed: Vec<u64>,
    health: [u32; 16],
    health_reads: usize,
    set_cap: Vec<u8>,
    eq: Option<Ring>,
    eq_mask: u64,
    eq_doorbell: Option<u32>,
    cqs: Vec<Ring>,
    sq: Option<Ring>,
    sq_ci: u16,
    sq_state: u64,
    rq: Option<Ring>,
    rq_ci: u16,
    rq_state: u64,
    tir_rqn: u32,
    groups: BTreeMap<u32, [u8; 6]>,
    ftes: Vec<(u32, [u8; 6], u8, u32)>,
    root: Option<u32>,
    sent: Vec<Vec<u8>>,
    inline_sizes: Vec<usize>,
    wqe_indexes: Vec<u16>,
    nops: usize,
    bf_low: u32,
    bf_writes: usize,
    tx_error_next: bool,
    /// Next send completes in error but the SQ stays RDY.
    tx_error_rdy: bool,
}

static DEV: LazyLock<Mutex<Dev>> = LazyLock::new(|| Mutex::new(Dev::default()));

fn read_hook(_m: &mut hw::Model, bar: u64, off: u64) -> Option<u32> {
    if bar != BAR0 {
        return None;
    }
    let mut d = DEV.lock().unwrap();
    let value = match off {
        0x000 => (35 << 16) | 16,
        0x004 => (5 << 16) | 1234,
        0x014 => (d.cmdq as u32 & 0xffff_f000) | CMDQ_LAYOUT,
        0x1fc => {
            if d.init_reads > 0 {
                d.init_reads -= 1;
                1 << 31
            } else {
                0
            }
        }
        0x200..=0x23f => {
            d.health_reads += 1;
            d.health[((off - 0x200) / 4) as usize]
        }
        _ => return None,
    };
    Some(raw_be(value))
}

fn write_hook(m: &mut hw::Model, bar: u64, off: u64, raw: u32) {
    assert_eq!(bar, BAR0, "mlx5 uses BAR0 only");
    let value = from_raw_be(raw);
    let mut d = DEV.lock().unwrap();
    let uar = u64::from(UAR) * 4096;
    match off {
        0x10 => d.cmdq_h = value,
        0x14 => {
            assert_eq!(
                value & 0x300,
                0,
                "nic_interface must select full driver mode"
            );
            assert_eq!(value & 0xfff, 0, "command queue must be 4 KiB aligned");
            d.cmdq = (u64::from(d.cmdq_h) << 32) | u64::from(value);
        }
        0x18 => {
            let slot = match value {
                1 => 0,
                v if v == 1 << PAGE_SLOT => PAGE_SLOT,
                v => panic!("doorbell {v:#x}: only entry 0 and the page slot are used"),
            };
            run_command(m, &mut d, slot);
        }
        o if o == uar + 0x48 => d.eq_doorbell = Some(value),
        o if o == uar + 0x40 => panic!("the polled EQ must never be armed"),
        o if o == uar + 0x800 => d.bf_low = raw,
        o if o == uar + 0x804 => {
            // Doorbell record first, then the control segment's first 8 bytes.
            let mut ctrl = d.bf_low.to_le_bytes().to_vec();
            ctrl.extend_from_slice(&raw.to_le_bytes());
            d.bf_writes += 1;
            run_tx(m, &mut d, &ctrl);
        }
        _ => panic!("unexpected MMIO write {off:#x}={value:#x}"),
    }
}

fn run_command(m: &mut hw::Model, d: &mut Dev, slot: u64) {
    // struct mlx5_cmd_layout at idx << log_stride (cmd.c get_inst)
    let entry = d.cmdq + (slot << (CMDQ_LAYOUT & 0xf));
    let lay = rd(m, entry, 64);
    assert_eq!(lay[0x3f] & 1, 1, "doorbell without hardware ownership");
    assert_eq!(lay[0], 7, "MLX5_PCI_CMD_XPORT");
    let inlen = hw::be32(&lay[4..]) as usize;
    let token = lay[0x3c];
    let mut input = lay[0x10..0x10 + inlen.min(16)].to_vec();
    let mut next = hw::be64(&lay[8..]);
    let mut blocks = Vec::new();
    let mut num = 0;
    while input.len() < inlen {
        // struct mlx5_cmd_prot_block
        assert_ne!(next, 0, "input mailbox chain too short");
        assert_eq!(next & 0x3ff, 0, "mailbox blocks are 1 KiB aligned");
        let block = rd(m, next, 576);
        assert_eq!(hw::be32(&block[0x238..]), num, "block_num");
        assert_eq!(block[0x23d], token, "block token");
        let take = (inlen - input.len()).min(512);
        input.extend_from_slice(&block[..take]);
        blocks.push(next);
        next = hw::be64(&block[0x230..]);
        num += 1;
    }
    assert_eq!(next, 0, "input chain longer than inlen");
    let opcode = get16(&input[0..]);
    let op_mod = get16(&input[6..]);
    assert_eq!(
        opcode == ifc::OP_MANAGE_PAGES,
        slot == PAGE_SLOT,
        "MANAGE_PAGES, and only it, uses the last entry"
    );
    if slot == 0 {
        assert!(d.held.is_none(), "one regular command at a time");
    }
    d.commands.push((opcode, op_mod));
    d.inputs.push(input.clone());
    if d.stuck_opcode == Some(opcode) {
        // Never completed: the entry and its mailboxes stay device-owned.
        let out_ptr = hw::be64(&lay[0x30..]);
        if out_ptr != 0 {
            blocks.push(out_ptr);
        }
        d.stuck_mailboxes = blocks;
        return;
    }
    if let Some((_, npages)) = d.hold_for_pages.take_if(|&mut (held, _)| held == opcode) {
        // Firmware wants pages before it finishes this command.
        d.pages_wanted = d.fw_pages.len() + npages as usize;
        d.held = Some(Held {
            entry,
            opcode,
            op_mod,
            input,
        });
        post_eqe(m, d, 0x0b, 0, npages);
        return;
    }
    complete(m, d, entry, opcode, op_mod, &input);
    let satisfied = opcode == ifc::OP_MANAGE_PAGES && d.fw_pages.len() >= d.pages_wanted;
    if let Some(held) = d.held.take_if(|_| satisfied) {
        complete(m, d, held.entry, held.opcode, held.op_mod, &held.input);
    }
}

/// Execute a decoded command and hand its entry back.
fn complete(m: &mut hw::Model, d: &mut Dev, entry: u64, opcode: u16, op_mod: u16, input: &[u8]) {
    let lay = rd(m, entry, 64);
    assert_eq!(lay[0x3f] & 1, 1, "entry still hardware-owned");
    let outlen = hw::be32(&lay[0x38..]) as usize;
    let token = lay[0x3c];
    let mut out = vec![0u8; outlen];
    if d.fail_opcode == Some(opcode) {
        out[0] = 0x04;
        out[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    } else {
        handle(m, d, opcode, op_mod, input, &mut out);
    }
    wr(m, entry + 0x20, &out[..outlen.min(16)]);
    let mut next = hw::be64(&lay[0x30..]);
    let mut off = 16;
    let mut num = 0;
    while off < outlen {
        let block = rd(m, next, 576);
        assert_eq!(hw::be32(&block[0x238..]), num, "output block_num");
        assert_eq!(block[0x23d], token, "output block token");
        let n = (outlen - off).min(512);
        wr(m, next, &out[off..off + n]);
        off += n;
        next = hw::be64(&block[0x230..]);
        num += 1;
    }
    // Delivery status 0, ownership back to software.
    wr(m, entry + 0x3f, &[0]);
}

fn object(out: &mut [u8], value: u32) {
    put_bits(out, 0x48, 24, u64::from(value));
}

fn queue_pages(input: &[u8], at: usize) -> Vec<u64> {
    input[at..].chunks(8).map(hw::be64).collect()
}

fn handle(m: &mut hw::Model, d: &mut Dev, opcode: u16, op_mod: u16, input: &[u8], out: &mut [u8]) {
    match opcode {
        ifc::OP_ENABLE_HCA | ifc::OP_INIT_HCA | ifc::OP_MODIFY_NIC_VPORT_CONTEXT => {}
        // The teardown: every object is named as it was created, and its
        // users are gone before it.
        ifc::OP_DELETE_FLOW_TABLE_ENTRY => {
            assert_eq!(bits(input, 0xa8, 24), u64::from(TABLE));
            assert!(d.root.is_some());
            assert_eq!(hw::be32(&input[0x20..]) as usize, d.ftes.len() - 1);
            d.ftes.pop();
        }
        ifc::OP_DESTROY_FLOW_GROUP => {
            assert_eq!(bits(input, 0xa8, 24), u64::from(TABLE));
            let id = hw::be32(&input[0x18..]);
            assert!(!d.ftes.iter().any(|fte| fte.0 == id));
            assert!(d.groups.remove(&id).is_some());
        }
        ifc::OP_DESTROY_FLOW_TABLE => {
            assert_eq!(bits(input, 0xa8, 24), u64::from(TABLE));
            assert!(d.root.is_none() && d.groups.is_empty());
        }
        ifc::OP_DESTROY_TIR => {
            assert_eq!(bits(input, 0x48, 24), u64::from(TIRN));
            d.tir_rqn = 0;
        }
        ifc::OP_DESTROY_RQ => {
            assert_eq!(bits(input, 0x48, 24), u64::from(RQN));
            assert_eq!(d.tir_rqn, 0, "the TIR no longer points at the RQ");
            (d.rq, d.rq_ci, d.rq_state) = (None, 0, 0);
        }
        ifc::OP_DESTROY_SQ => {
            assert_eq!(bits(input, 0x48, 24), u64::from(SQN));
            (d.sq, d.sq_ci, d.sq_state) = (None, 0, 0);
        }
        ifc::OP_DESTROY_CQ => {
            assert!(d.rq.is_none() && d.sq.is_none());
            d.cqs.pop();
            assert_eq!(bits(input, 0x48, 24), 0x80 + d.cqs.len() as u64);
        }
        ifc::OP_DESTROY_TIS => assert_eq!(bits(input, 0x48, 24), u64::from(TISN)),
        ifc::OP_DESTROY_MKEY => assert_eq!(bits(input, 0x48, 24), u64::from(MKEY_INDEX)),
        ifc::OP_DEALLOC_TRANSPORT_DOMAIN => assert_eq!(bits(input, 0x48, 24), u64::from(TD)),
        ifc::OP_DEALLOC_PD => assert_eq!(bits(input, 0x48, 24), u64::from(PD)),
        ifc::OP_DESTROY_EQ => {
            assert!(d.cqs.is_empty());
            assert_eq!(bits(input, 0x58, 8), u64::from(EQN));
            d.eq = None;
        }
        ifc::OP_DEALLOC_UAR => assert_eq!(bits(input, 0x48, 24), u64::from(UAR)),
        ifc::OP_TEARDOWN_HCA => {
            assert!(d.eq.is_none(), "torn down after the last object");
            assert_eq!(bits(input, 0x50, 16), 0, "graceful close");
        }
        ifc::OP_DISABLE_HCA => assert!(d.fw_pages.is_empty(), "every page came back"),
        ifc::OP_QUERY_ISSI => out[0x6c..0x70].copy_from_slice(&d.issi_mask.to_be_bytes()),
        ifc::OP_SET_ISSI => assert_eq!(bits(input, 0x50, 16), 1),
        ifc::OP_SET_DRIVER_VERSION => {
            // set_driver_version_in: 64-byte string at byte 0x10.
            assert!(d.driver_version_cap, "sent only when the cap allows it");
            assert_eq!(input.len(), 0x50);
            let want = concat!("narf,mlx5,", env!("CARGO_PKG_VERSION")).as_bytes();
            assert_eq!(&input[0x10..0x10 + want.len()], want);
            assert_eq!(input[0x10 + want.len()], 0, "NUL-terminated");
        }
        ifc::OP_QUERY_PAGES => {
            let n = match op_mod {
                1 => d.boot_pages,
                2 => d.init_pages,
                _ => panic!("QUERY_PAGES op_mod {op_mod}"),
            };
            out[0x0c..0x10].copy_from_slice(&n.to_be_bytes());
        }
        ifc::OP_MANAGE_PAGES => {
            let n = hw::be32(&input[0x0c..]) as usize;
            match op_mod {
                1 => {
                    assert_eq!(input.len(), 0x10 + n * 8, "pas[] matches input_num_entries");
                    d.last_give = queue_pages(input, 0x10);
                    for page in d.last_give.clone() {
                        assert_eq!(page & 0xfff, 0, "firmware page alignment");
                        let _ = m.ptr(page + 4095);
                        assert!(d.fw_pages.insert(page), "page {page:#x} given twice");
                    }
                    d.gives.push(n);
                }
                2 => {
                    d.takes.push(n);
                    for i in 0..n {
                        let page = d.fw_pages.pop_first().unwrap();
                        d.reclaimed.push(page);
                        let entry = page | RECLAIM_LOW_BITS;
                        out[0x10 + i * 8..0x18 + i * 8].copy_from_slice(&entry.to_be_bytes());
                    }
                    out[8..12].copy_from_slice(&(n as u32).to_be_bytes());
                }
                _ => panic!("MANAGE_PAGES op_mod {op_mod}"),
            }
        }
        ifc::OP_QUERY_HCA_CAP => {
            let cap = &mut out[0x10..];
            match op_mod >> 1 {
                0 => {
                    put_bits(cap, 0x1b6, 2, 1); // port_type ETH
                    put_bits(cap, 0x1a6, 1, 1); // nic_flow_table
                    put_bits(cap, 0x21c, 1, 1); // eth_net_offloads
                    put_bits(cap, 0x3db, 5, 16); // log_max_wq_sz
                    put_bits(cap, 0xc8, 8, 22); // log_max_cq_sz
                    put_bits(cap, 0xe0, 8, 22); // log_max_eq_sz
                    put_bits(cap, 0x261, 1, u64::from(d.driver_version_cap));
                    if op_mod & 1 == 0 {
                        put_bits(cap, 0x9b, 5, 24); // log_max_qp (MAX)
                        put_bits(cap, 0x164, 1, 1); // cache_line_128byte (MAX)
                    } else {
                        put_bits(cap, 0x190, 16, 3); // pkey_table_size
                        put_bits(cap, 0x210, 2, 1); // cmdif_checksum
                        put_bits(cap, 0x490, 16, 3); // log_uar_page_sz
                        put_bits(cap, 0x164, 1, 1);
                    }
                }
                1 => put_bits(cap, 0x12, 2, u64::from(d.inline_cap)),
                t => panic!("capability type {t}"),
            }
        }
        ifc::OP_SET_HCA_CAP => {
            assert_eq!(op_mod, 0);
            d.set_cap = input[0x10..0x110].to_vec();
        }
        ifc::OP_ACCESS_REG => {
            let reg = get16(&input[0x0a..]);
            if reg == 0x5004 && op_mod == 1 {
                // ptys_reg.eth_proto_oper: MLX5E_25GBASE_CR.
                out[0x10 + 0x24..0x10 + 0x28].copy_from_slice(&(1u32 << 27).to_be_bytes());
            }
        }
        ifc::OP_ALLOC_UAR => object(out, UAR),
        ifc::OP_ALLOC_PD => object(out, PD),
        ifc::OP_ALLOC_TRANSPORT_DOMAIN => object(out, TD),
        ifc::OP_CREATE_MKEY => object(out, MKEY_INDEX),
        ifc::OP_CREATE_EQ => {
            d.eq_mask = hw::be64(&input[0x58..]);
            d.eq = Some(Ring {
                pages: queue_pages(input, 0x110),
                log: bits(input, 0x80 + 0x63, 5) as u32,
                stride: 64,
                dbr: 0,
                pi: 0,
            });
            assert_eq!(bits(input, 0x80 + 0x68, 24), u64::from(UAR));
            out[0x0b] = EQN;
        }
        ifc::OP_CREATE_CQ => {
            let cqc = 0x80;
            assert_eq!(bits(input, cqc + 0x08, 3), 0, "64-byte CQEs");
            assert_eq!(bits(input, cqc + 0x68, 24), u64::from(UAR));
            assert_eq!(bits(input, cqc + 0xa0, 32), u64::from(EQN));
            assert_eq!(bits(input, cqc + 0xc3, 5), 0);
            let ring = Ring {
                pages: queue_pages(input, 0x110),
                log: bits(input, cqc + 0x63, 5) as u32,
                stride: 64,
                dbr: hw::be64(&input[0x10 + 0x38..]),
                pi: 0,
            };
            for i in 0..1u32 << ring.log {
                assert_eq!(rd(m, ring.addr(i) + 63, 1)[0], 0xf1, "CQE op_own init");
            }
            object(out, 0x80 + d.cqs.len() as u32);
            d.cqs.push(ring);
        }
        ifc::OP_CREATE_TIS => {
            assert_eq!(bits(input, 0x100 + 0x128, 24), u64::from(TD));
            object(out, TISN);
        }
        ifc::OP_CREATE_SQ => {
            let (sqc, wq) = (0x100, 0x100 + 0x180);
            assert_eq!(bits(input, sqc + 0x03, 1), 1, "flush_in_error_en");
            assert_eq!(
                bits(input, sqc + 0x05, 3),
                u64::from(d.vport_inline),
                "min_wqe_inline_mode"
            );
            assert_eq!(bits(input, sqc + 0x08, 4), 0, "created in RST");
            assert_eq!(bits(input, sqc + 0x48, 24), 0x80, "TX CQ");
            assert_eq!(bits(input, sqc + 0x100, 16), 1, "tis_lst_sz");
            assert_eq!(bits(input, sqc + 0x168, 24), u64::from(TISN));
            assert_eq!(bits(input, wq, 4), 1, "cyclic");
            assert_eq!(bits(input, wq + 0x48, 24), u64::from(PD));
            assert_eq!(bits(input, wq + 0x68, 24), u64::from(UAR));
            assert_eq!(bits(input, wq + 0x10c, 4), 6, "64-byte WQEBBs");
            assert_eq!(bits(input, wq + 0x113, 5), 0);
            d.sq = Some(Ring {
                pages: queue_pages(input, 0x110),
                log: bits(input, wq + 0x11b, 5) as u32,
                stride: 64,
                dbr: bits(input, wq + 0x80, 64),
                pi: 0,
            });
            d.sq_state = 0;
            object(out, SQN);
        }
        ifc::OP_QUERY_SQ => {
            // query_sq_in: sqn at bit 0x48; query_sq_out: sqc at 0x20.
            assert_eq!(input.len(), 0x10);
            assert_eq!(bits(input, 0x48, 24), u64::from(SQN));
            assert_eq!(out.len(), 0x110);
            put_bits(out, 0x100 + 0x08, 4, d.sq_state);
        }
        ifc::OP_MODIFY_SQ => {
            assert_eq!(bits(input, 0x48, 24), u64::from(SQN));
            assert_eq!(
                bits(input, 0x40, 4),
                d.sq_state,
                "sq_state names the current state"
            );
            d.sq_state = bits(input, 0x100 + 0x08, 4);
            if d.sq_state == 0 {
                d.sq_ci = 0;
            }
        }
        ifc::OP_CREATE_RQ => {
            let (rqc, wq) = (0x100, 0x100 + 0x180);
            assert_eq!(bits(input, rqc + 0x03, 1), 1, "vsd keeps VLAN tags");
            assert_eq!(bits(input, rqc + 0x08, 4), 0);
            assert_eq!(bits(input, rqc + 0x48, 24), 0x81, "RX CQ");
            assert_eq!(bits(input, wq, 4), 1);
            assert_eq!(bits(input, wq + 0x05, 2), 1, "end padding align");
            assert_eq!(bits(input, wq + 0x48, 24), u64::from(PD));
            assert_eq!(bits(input, wq + 0x10c, 4), 4, "one data segment per WQE");
            d.rq = Some(Ring {
                pages: queue_pages(input, 0x110),
                log: bits(input, wq + 0x11b, 5) as u32,
                stride: 16,
                dbr: bits(input, wq + 0x80, 64),
                pi: 0,
            });
            object(out, RQN);
        }
        ifc::OP_MODIFY_RQ => {
            assert_eq!(bits(input, 0x48, 24), u64::from(RQN));
            assert_eq!(bits(input, 0x40, 4), d.rq_state);
            d.rq_state = bits(input, 0x100 + 0x08, 4);
        }
        ifc::OP_CREATE_TIR => {
            let tirc = 0x100;
            assert_eq!(bits(input, tirc + 0x20, 4), 0, "direct dispatch");
            assert_eq!(bits(input, tirc + 0x128, 24), u64::from(TD));
            d.tir_rqn = bits(input, tirc + 0xe8, 24) as u32;
            object(out, TIRN);
        }
        ifc::OP_CREATE_FLOW_TABLE => {
            assert_eq!(input[0x10], 0, "NIC RX table");
            assert_eq!(input[0x19], 0, "level");
            assert!(1usize << input[0x1b] >= 3, "room for three entries");
            object(out, TABLE);
        }
        ifc::OP_CREATE_FLOW_GROUP => {
            assert_eq!(bits(input, 0xa8, 24), u64::from(TABLE));
            assert_eq!(input[0x3f], 1, "outer headers");
            let mut mask = [0u8; 6];
            mask[..4].copy_from_slice(&input[0x48..0x4c]);
            mask[4..].copy_from_slice(&input[0x4c..0x4e]);
            let id = TABLE + 1 + d.groups.len() as u32;
            d.groups.insert(id, mask);
            object(out, id);
        }
        ifc::OP_SET_FLOW_TABLE_ENTRY => {
            assert_eq!(bits(input, 0xa8, 24), u64::from(TABLE));
            let fc = 0x40;
            assert_eq!(get16(&input[fc + 0x0e..]), 0x4, "FWD_DEST");
            assert_eq!(bits(input, fc * 8 + 0x88, 24), 1, "one destination");
            let mut value = [0u8; 6];
            value[..4].copy_from_slice(&input[fc + 0x48..fc + 0x4c]);
            value[4..].copy_from_slice(&input[fc + 0x4c..fc + 0x4e]);
            let dest = fc + 0x2f0;
            let id = bits(input, dest * 8 + 8, 24) as u32;
            d.ftes
                .push((hw::be32(&input[fc + 4..]), value, input[dest], id));
        }
        ifc::OP_SET_FLOW_TABLE_ROOT => {
            assert_eq!(input[0x10], 0);
            d.root = (op_mod == 0).then(|| bits(input, 0xa8, 24) as u32);
        }
        ifc::OP_QUERY_NIC_VPORT_CONTEXT => {
            out[0x10 + 0xf6..0x10 + 0xfc].copy_from_slice(&MAC);
            put_bits(out, 0x80 + 0x05, 3, u64::from(d.vport_inline));
        }
        ifc::OP_QUERY_VPORT_STATE => {
            if d.vport_fail {
                out[0] = 0x03;
            } else {
                out[0x0f] = 0x10 | u8::from(d.link_up);
            }
        }
        _ => panic!("unexpected command {opcode:#x}"),
    }
}

fn post_cqe(m: &hw::Model, cq: &mut Ring, cqe: &mut [u8; 64], opcode: u8) {
    let consumer = hw::be32(&rd(m, cq.dbr, 4)) & 0xff_ffff;
    assert!(cq.pi - consumer < 1 << cq.log, "CQ overrun");
    cqe[63] = (opcode << 4) | ((cq.pi >> cq.log) & 1) as u8;
    wr(m, cq.addr(cq.pi), cqe);
    cq.pi += 1;
}

fn run_tx(m: &hw::Model, d: &mut Dev, ctrl8: &[u8]) {
    let sq = d.sq.clone().expect("SQ");
    let pc = hw::be32(&rd(m, sq.dbr + 4, 4)) as u16;
    let mut last_ctrl = Vec::new();
    while d.sq_ci != pc {
        let first = rd(m, sq.addr(u32::from(d.sq_ci)), 64);
        let word = hw::be32(&first);
        assert_eq!((word >> 8) as u16, d.sq_ci, "wqe index");
        assert_eq!(hw::be32(&first[4..]) >> 8, SQN);
        let ds = (hw::be32(&first[4..]) & 0x3f) as usize;
        let wqebbs = ds.div_ceil(4);
        last_ctrl = first[..8].to_vec();
        let mut wqe = Vec::new();
        for i in 0..wqebbs {
            wqe.extend(rd(m, sq.addr(u32::from(d.sq_ci) + i as u32), 64));
        }
        match word & 0xff {
            0x00 => {
                assert_eq!(ds, 1);
                d.nops += 1;
            }
            0x0a => {
                d.wqe_indexes.push(d.sq_ci);
                // mlx5_wqe_eth_seg.inline_hdr
                let sz = usize::from(get16(&wqe[16 + 12..]));
                let mut frame = wqe[30..30 + sz].to_vec();
                let inline_ds = if sz > 2 { (sz - 2).div_ceil(16) } else { 0 };
                for seg in 2 + inline_ds..ds {
                    let s = &wqe[seg * 16..seg * 16 + 16];
                    assert_eq!(hw::be32(&s[4..]), MKEY_INDEX << 8, "lkey");
                    let n = hw::be32(s) as usize;
                    frame.extend(rd(m, hw::be64(&s[8..]), n));
                }
                d.inline_sizes.push(sz);
                let mut cqe = [0u8; 64];
                cqe[0x3c..0x3e].copy_from_slice(&d.sq_ci.to_be_bytes());
                let keep_rdy = core::mem::take(&mut d.tx_error_rdy);
                let error = d.sq_state != 1 || core::mem::take(&mut d.tx_error_next) || keep_rdy;
                let cq = &mut d.cqs[0];
                if error {
                    cqe[0x37] = if d.sq_state == 1 { 0x01 } else { 0x05 };
                    if !keep_rdy {
                        d.sq_state = 3;
                    }
                    post_cqe(m, cq, &mut cqe, 13);
                } else {
                    assert_eq!(wqe[11] & 0x08, 0x08, "CQ_UPDATE");
                    post_cqe(m, cq, &mut cqe, 0);
                    d.sent.push(frame);
                }
            }
            op => panic!("TX opcode {op:#x}"),
        }
        d.sq_ci = d.sq_ci.wrapping_add(wqebbs as u16);
    }
    assert_eq!(
        last_ctrl, ctrl8,
        "BlueFlame carries the last posted control segment"
    );
}

/// Steer one frame with the programmed table; deliver it to the RQ if a
/// rule accepts it.
fn inject_rx(frame: &[u8]) -> bool {
    let m = hw::MODEL.lock().unwrap();
    let mut d = DEV.lock().unwrap();
    assert_eq!(d.root, Some(TABLE), "table is the NIC RX root");
    let dmac: [u8; 6] = frame[..6].try_into().unwrap();
    let hit = d.ftes.iter().any(|&(group, value, kind, id)| {
        let mask = d.groups[&group];
        (0..6).all(|i| dmac[i] & mask[i] == value[i] & mask[i]) && kind == 2 && id == TIRN
    });
    if !hit {
        return false;
    }
    assert_eq!(d.tir_rqn, RQN);
    assert_eq!(d.rq_state, 1, "RQ ready");
    let rq = d.rq.clone().unwrap();
    let produced = hw::be32(&rd(&m, rq.dbr, 4)) as u16;
    assert_ne!(produced, d.rq_ci, "RQ has a posted WQE");
    let wqe = rd(&m, rq.addr(u32::from(d.rq_ci)), 16);
    assert!(frame.len() <= hw::be32(&wqe) as usize);
    assert_eq!(hw::be32(&wqe[4..]), MKEY_INDEX << 8);
    wr(&m, hw::be64(&wqe[8..]), frame);
    let mut cqe = [0u8; 64];
    cqe[0x2c..0x30].copy_from_slice(&(frame.len() as u32).to_be_bytes());
    cqe[0x3c..0x3e].copy_from_slice(&d.rq_ci.to_be_bytes());
    d.rq_ci = d.rq_ci.wrapping_add(1);
    post_cqe(&m, &mut d.cqs[1], &mut cqe, 2);
    true
}

fn inject_eqe(kind: u8, function: u16, npages: i32) {
    let m = hw::MODEL.lock().unwrap();
    let mut d = DEV.lock().unwrap();
    post_eqe(&m, &mut d, kind, function, npages);
}

fn post_eqe(m: &hw::Model, d: &mut Dev, kind: u8, function: u16, npages: i32) {
    let eq = d.eq.as_mut().expect("EQ created");
    let mut eqe = [0u8; 64];
    eqe[1] = kind;
    eqe[0x22..0x24].copy_from_slice(&function.to_be_bytes());
    eqe[0x24..0x28].copy_from_slice(&npages.to_be_bytes());
    eqe[63] = ((eq.pi >> eq.log) & 1) as u8;
    wr(m, eq.addr(eq.pi), &eqe);
    eq.pi += 1;
}

fn fresh(dev: Dev) {
    hw::STEP.store(100, Ordering::Relaxed);
    let mut m = hw::MODEL.lock().unwrap();
    let probe = m.probe;
    let ids = core::mem::take(&mut m.pci_ids);
    *m = hw::Model::default();
    m.probe = probe;
    m.pci_ids = ids;
    m.vendor = 0x15b3;
    m.device = 0x1017;
    m.write_hook = Some(write_hook);
    m.read_hook = Some(read_hook);
    *DEV.lock().unwrap() = dev;
}

fn healthy(boot_pages: i32, init_pages: i32) -> Dev {
    Dev {
        init_reads: 3,
        issi_mask: 3,
        boot_pages,
        init_pages,
        inline_cap: 1,
        vport_inline: 1,
        link_up: true,
        driver_version_cap: true,
        ..Dev::default()
    }
}

fn commands() -> Vec<(u16, u16)> {
    DEV.lock().unwrap().commands.clone()
}

fn frame(dest: [u8; 6], len: usize, tag: u8) -> Vec<u8> {
    let mut f = vec![tag; len];
    f[..6].copy_from_slice(&dest);
    f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    f[12..14].copy_from_slice(&[0x08, 0x06]);
    f
}

#[test]
fn module_linux_pf_bringup_datapath_pages_and_failures() {
    use ifc::*;
    fresh(healthy(8193, 40));
    assert_eq!(crate::register(), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        for id in [0x1013, 0x1015, 0x1017, 0x1019, 0x101b, 0x101d] {
            assert!(m.pci_ids.contains(&(0x15b3, id)), "PF {id:#x} registered");
        }
        assert!(
            !m.pci_ids.iter().any(|&(_, id)| id == 0x1018),
            "VFs stay unclaimed"
        );
    }
    assert_eq!(hw::probe(1), 0);

    // Linux order: mlx5_function_enable, mlx5_function_open, mlx5_load, mlx5e.
    let mut want = vec![
        (OP_ENABLE_HCA, 0),
        (OP_QUERY_ISSI, 0),
        (OP_SET_ISSI, 0),
        (OP_QUERY_PAGES, 1),
    ];
    want.extend([(OP_MANAGE_PAGES, 1); 17]);
    want.extend([
        (OP_ACCESS_REG, 0),
        (OP_QUERY_HCA_CAP, 1),
        (OP_QUERY_HCA_CAP, 0),
        (OP_SET_HCA_CAP, 0),
        (OP_QUERY_PAGES, 2),
        (OP_MANAGE_PAGES, 1),
        (OP_INIT_HCA, 0),
        (OP_SET_DRIVER_VERSION, 0),
        (OP_QUERY_HCA_CAP, 1),
        (OP_QUERY_HCA_CAP, 0),
        (OP_QUERY_HCA_CAP, 3),
        (OP_QUERY_HCA_CAP, 2),
        (OP_QUERY_NIC_VPORT_CONTEXT, 0),
        (OP_ALLOC_UAR, 0),
        (OP_CREATE_EQ, 0),
        (OP_ALLOC_PD, 0),
        (OP_ALLOC_TRANSPORT_DOMAIN, 0),
        (OP_CREATE_MKEY, 0),
        (OP_CREATE_TIS, 0),
        (OP_ACCESS_REG, 0),
        (OP_ACCESS_REG, 0),
        (OP_MODIFY_NIC_VPORT_CONTEXT, 0),
        (OP_CREATE_CQ, 0),
        (OP_CREATE_CQ, 0),
        (OP_CREATE_SQ, 0),
        (OP_MODIFY_SQ, 0),
        (OP_CREATE_RQ, 0),
        (OP_MODIFY_RQ, 0),
        (OP_CREATE_TIR, 0),
        (OP_CREATE_FLOW_TABLE, 0),
        (OP_CREATE_FLOW_GROUP, 0),
        (OP_CREATE_FLOW_GROUP, 0),
        (OP_SET_FLOW_TABLE_ENTRY, 0),
        (OP_SET_FLOW_TABLE_ENTRY, 0),
        (OP_SET_FLOW_TABLE_ENTRY, 0),
        (OP_SET_FLOW_TABLE_ROOT, 0),
        (OP_MODIFY_NIC_VPORT_CONTEXT, 0),
        (OP_MODIFY_NIC_VPORT_CONTEXT, 0),
        (OP_ACCESS_REG, 0),
        (OP_QUERY_VPORT_STATE, 0),
        (OP_ACCESS_REG, 1),
    ]);
    assert_eq!(commands(), want);
    {
        let m = hw::MODEL.lock().unwrap();
        let d = DEV.lock().unwrap();
        let mut gives = vec![512; 16];
        gives.extend([1, 40]);
        assert_eq!(d.gives, gives, "8193 boot pages in mailbox-sized batches");
        assert_eq!(d.fw_pages.len(), 8233);
        assert!(m.retain, "DMA stays pinned on teardown");
        assert!(m.freed >= 24, "completed command mailboxes are freed");
        assert_eq!(
            d.health_reads, 0,
            "health buffer stays off the success path"
        );
        assert_eq!(d.eq_mask & (1 << 0x0b), 1 << 0x0b, "PAGE_REQUEST");
        assert_eq!(d.eq_mask & (1 << 0x09), 1 << 0x09, "PORT_CHANGE");
        assert_eq!(d.eq.as_ref().unwrap().log, 8);
        // handle_hca_cap: copy of CUR with Linux's unconditional fields.
        let cap = &d.set_cap;
        assert_eq!(
            bits(cap, 0x190, 16),
            0,
            "pkey_table_size = to_fw_pkey_sz(128)"
        );
        assert_eq!(bits(cap, 0x9b, 5), 18, "log_max_qp = min(18, MAX)");
        assert_eq!(bits(cap, 0x210, 2), 0, "cmdif_checksum");
        assert_eq!(bits(cap, 0x490, 16), 0, "log_uar_page_sz = PAGE_SHIFT - 12");
        assert_eq!(bits(cap, 0x164, 1), 0, "64-byte cache lines");
        assert_eq!(bits(cap, 0x1b6, 2), 1, "other CUR fields are preserved");
        // Registers written during bring-up.
        let regs: Vec<_> = d
            .inputs
            .iter()
            .filter(|i| get16(i) == OP_ACCESS_REG)
            .map(|i| (get16(&i[0x0a..]), i[0x10..].to_vec()))
            .collect();
        assert_eq!(regs[0].0, 0x7004, "HOST_ENDIANNESS before SET_HCA_CAP");
        // mlx5e_nic_enable: PAOS down, PMTU, then PAOS up in mlx5e_open.
        assert_eq!(regs[1].0, 0x5006);
        assert_eq!(
            (regs[1].1[1], regs[1].1[2] & 0x0f, regs[1].1[4] >> 7),
            (1, 2, 1),
            "PAOS admin down before the MTU"
        );
        assert_eq!(regs[2].0, 0x5003);
        assert_eq!(regs[2].1[1], 1, "PMTU local_port");
        assert_eq!(get16(&regs[2].1[8..]), 1522, "PMTU admin_mtu");
        assert_eq!(regs[3].0, 0x5006);
        assert_eq!(
            (regs[3].1[1], regs[3].1[2] & 0x0f, regs[3].1[4] >> 7),
            (1, 1, 1)
        );
        let mkey = d
            .inputs
            .iter()
            .find(|i| get16(i) == OP_CREATE_MKEY)
            .unwrap();
        assert_eq!(mkey[0x12] & 0x0f, 0x0c, "lw|lr, PA access mode");
        assert_eq!(&mkey[0x14..0x17], &[0xff; 3], "qpn 0xffffff");
        assert_eq!(mkey[0x1c] & 0x80, 0x80, "length64");
        assert_eq!(bits(mkey, 0x80 + 0x68, 24), u64::from(PD));
    }
    // First poll: carrier and speed come from bring-up's sample.
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier);
        assert_eq!((m.speed, m.duplex), (25_000, 2));
        assert!(m.tx_queue && m.budgeted);
        assert_eq!(
            m.tx_ring_len, 341,
            "L2 inline: up to 2 WQEBBs plus NOP padding"
        );
        assert!(m.rx.is_empty(), "an empty CQ fabricates nothing");
    }

    // Steering: own unicast, broadcast and multicast accepted; foreign
    // unicast rejected by the table itself.
    let own = frame(MAC, 60, 0xa1);
    let bcast = frame([0xff; 6], 64, 0xa2);
    let mcast = frame([0x01, 0x00, 0x5e, 0, 0, 1], 70, 0xa3);
    let foreign = frame([0x00, 0x11, 0x22, 0x33, 0x44, 0x55], 60, 0xa4);
    assert!(inject_rx(&own));
    assert!(inject_rx(&bcast));
    assert!(inject_rx(&mcast));
    assert!(!inject_rx(&foreign));
    assert_eq!(hw::poll(1), 1);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx, vec![own.clone(), bcast.clone(), mcast.clone()]);
        let d = DEV.lock().unwrap();
        let rq = d.rq.as_ref().unwrap();
        assert_eq!(hw::be32(&rd(&m, rq.dbr, 4)), 1024 + 3, "RX slots reposted");
        assert_eq!(hw::be32(&rd(&m, d.cqs[1].dbr, 4)), 3, "RX CQ consumer");
    }

    // TX with non-identity DMA: inline L2 header plus gathered payload.
    let tagged = {
        let mut f = frame([0x00, 0x11, 0x22, 0x33, 0x44, 0x66], 100, 0xb2);
        f[12..18].copy_from_slice(&[0x81, 0x00, 0x00, 0x05, 0x08, 0x00]);
        f
    };
    let big = frame(
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x77],
        engine::MAX_TX_FRAME,
        0xb3,
    );
    let small = frame([0x00, 0x11, 0x22, 0x33, 0x44, 0x88], 60, 0xb1);
    for f in [&small, &tagged, &big] {
        assert_eq!(hw::transmit(1, f), 0);
    }
    assert_eq!(
        hw::transmit(
            1,
            &frame(
                [0x00, 0x11, 0x22, 0x33, 0x44, 0x99],
                engine::MAX_TX_FRAME + 1,
                0
            )
        ),
        -90
    );
    {
        let m = hw::MODEL.lock().unwrap();
        let d = DEV.lock().unwrap();
        assert_eq!(d.sent, vec![small.clone(), tagged.clone(), big.clone()]);
        assert_eq!(d.inline_sizes, vec![18, 18, 18], "MLX5E_MIN_INLINE");
        assert_eq!(d.bf_writes, 3);
        assert_eq!(m.tx_pending.len(), 3);
    }
    assert_eq!(hw::poll(1), 1);
    {
        let m = hw::MODEL.lock().unwrap();
        let d = DEV.lock().unwrap();
        assert_eq!(m.tx_completed, 3);
        assert!(m.tx_pending.is_empty());
        assert_eq!(
            hw::be32(&rd(&m, d.cqs[0].dbr, 4)),
            3,
            "TX CQ consumer record"
        );
    }

    // Runtime firmware page requests, served from the poller.
    inject_eqe(0x0b, 0, 600);
    hw::poll(1);
    inject_eqe(0x0b, 0, -700);
    hw::poll(1);
    let live = {
        let m = hw::MODEL.lock().unwrap();
        let d = DEV.lock().unwrap();
        assert_eq!(&d.gives[18..], &[512, 88]);
        assert_eq!(d.takes, vec![512, 188]);
        assert_eq!(d.fw_pages.len(), 8233 + 600 - 700);
        for &page in &d.reclaimed {
            let _ = m.ptr(page); // reclaimed pages stay pinned
        }
        let doorbell = d.eq_doorbell.unwrap();
        assert_eq!(doorbell, (u32::from(EQN) << 24) | 2, "EQ consumer, no arm");
        m.dma.len()
    };
    inject_eqe(0x0b, 0, 300);
    hw::poll(1);
    {
        let m = hw::MODEL.lock().unwrap();
        let d = DEV.lock().unwrap();
        assert_eq!(d.gives.last(), Some(&300));
        assert!(
            d.last_give.iter().all(|page| d.reclaimed.contains(page)),
            "reclaimed pages are reused, not reallocated"
        );
        assert_eq!(m.dma.len(), live, "no new page chunk");
        assert_eq!(d.fw_pages.len(), 8233 + 200);
    }

    // Carrier: at most one sample per second; a failed sample keeps the
    // last good one.
    let samples = || {
        commands()
            .iter()
            .filter(|c| c.0 == OP_QUERY_VPORT_STATE)
            .count()
    };
    let before = samples();
    hw::poll(1);
    assert_eq!(samples(), before, "no resample within a second");
    DEV.lock().unwrap().vport_fail = true;
    hw::CLOCK.fetch_add(2_000_000_000, Ordering::Relaxed);
    hw::poll(1);
    assert_eq!(samples(), before + 1);
    assert!(
        hw::MODEL.lock().unwrap().carrier,
        "transient failure keeps carrier"
    );
    {
        let mut d = DEV.lock().unwrap();
        d.vport_fail = false;
        d.link_up = false;
    }
    hw::CLOCK.fetch_add(2_000_000_000, Ordering::Relaxed);
    hw::poll(1);
    assert!(!hw::MODEL.lock().unwrap().carrier);
    DEV.lock().unwrap().link_up = true;
    hw::CLOCK.fetch_add(2_000_000_000, Ordering::Relaxed);
    hw::poll(1);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier);
        assert_eq!(m.speed, 25_000);
    }

    // An error completion still retires its frame, then the SQ state is
    // queried and, being ERR, recovered ERR -> RST -> RDY from WQE 0.
    DEV.lock().unwrap().tx_error_next = true;
    let lost = frame([0x00, 0x11, 0x22, 0x33, 0x44, 0xaa], 80, 0xc1);
    assert_eq!(hw::transmit(1, &lost), 0);
    let issued = commands().len();
    hw::poll(1);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_completed, 4, "error completion reports its frame");
        assert!(m.tx_pending.is_empty());
    }
    assert_eq!(
        &commands()[issued..],
        &[(OP_QUERY_SQ, 0), (OP_MODIFY_SQ, 0), (OP_MODIFY_SQ, 0)],
        "QUERY_SQ, then ERR->RST->RDY"
    );
    {
        let d = DEV.lock().unwrap();
        let inputs = &d.inputs[d.inputs.len() - 2..];
        assert_eq!(
            (bits(&inputs[0], 0x40, 4), bits(&inputs[0], 0x108, 4)),
            (3, 0)
        );
        assert_eq!(
            (bits(&inputs[1], 0x40, 4), bits(&inputs[1], 0x108, 4)),
            (0, 1)
        );
    }
    let again = frame([0x00, 0x11, 0x22, 0x33, 0x44, 0xbb], 90, 0xc2);
    assert_eq!(hw::transmit(1, &again), 0);
    hw::poll(1);
    {
        let m = hw::MODEL.lock().unwrap();
        let d = DEV.lock().unwrap();
        assert_eq!(d.sent.last(), Some(&again));
        assert_eq!(
            d.wqe_indexes.last(),
            Some(&0),
            "counters restart after recovery"
        );
        assert_eq!(m.tx_completed, 5);
        assert_eq!(d.health_reads, 0);
    }

    // An error completion while the SQ is still RDY (transobj.c
    // mlx5_core_query_sq_state): no MODIFY_SQ, counters carry on.
    DEV.lock().unwrap().tx_error_rdy = true;
    let skipped = frame([0x00, 0x11, 0x22, 0x33, 0x44, 0xcc], 90, 0xc3);
    assert_eq!(hw::transmit(1, &skipped), 0);
    let issued = commands().len();
    hw::poll(1);
    assert_eq!(&commands()[issued..], &[(OP_QUERY_SQ, 0)], "no MODIFY_SQ");
    let resumed = frame([0x00, 0x11, 0x22, 0x33, 0x44, 0xdd], 90, 0xc4);
    assert_eq!(hw::transmit(1, &resumed), 0);
    hw::poll(1);
    {
        let m = hw::MODEL.lock().unwrap();
        let d = DEV.lock().unwrap();
        assert_eq!(d.sent.last(), Some(&resumed));
        assert_eq!(
            &d.wqe_indexes[d.wqe_indexes.len() - 3..],
            &[0, 1, 2],
            "no counter restart without a reset"
        );
        assert_eq!(m.tx_completed, 7);
        assert_eq!(d.health_reads, 0);
    }

    // A firmware status during recovery leaves TX stopped; the device,
    // its RX and its events keep running and nothing is retried.
    {
        let mut d = DEV.lock().unwrap();
        d.tx_error_next = true;
        d.fail_opcode = Some(OP_MODIFY_SQ);
    }
    let refused = frame([0x00, 0x11, 0x22, 0x33, 0x44, 0xee], 90, 0xc5);
    assert_eq!(hw::transmit(1, &refused), 0);
    let issued = commands().len();
    assert_eq!(hw::poll(1), 1);
    assert_eq!(
        &commands()[issued..],
        &[(OP_QUERY_SQ, 0), (OP_MODIFY_SQ, 0)]
    );
    assert_eq!(hw::transmit(1, &resumed), -11, "TX stays stopped");
    assert!(inject_rx(&own));
    assert_eq!(hw::poll(1), 1, "device still running");
    assert_eq!(commands().len(), issued + 2, "recovery is not retried");
    assert_eq!(hw::MODEL.lock().unwrap().rx.last(), Some(&own));

    // A command that never completes: bounded, terminal, mailbox pinned.
    let mut dev = healthy(1, 1);
    dev.stuck_opcode = Some(OP_CREATE_SQ);
    fresh(dev);
    hw::STEP.store(1_000_000, Ordering::Relaxed);
    let start = hw::CLOCK.load(Ordering::Relaxed);
    assert_eq!(hw::probe(2), -110);
    let elapsed = hw::CLOCK.load(Ordering::Relaxed) - start;
    assert!(
        elapsed < 70_000_000_000,
        "bounded by the 60 s command deadline"
    );
    {
        let m = hw::MODEL.lock().unwrap();
        let d = DEV.lock().unwrap();
        assert_eq!(
            d.commands.last().unwrap().0,
            OP_CREATE_SQ,
            "nothing after a timeout"
        );
        assert!(!d.stuck_mailboxes.is_empty());
        for &mailbox in &d.stuck_mailboxes {
            let _ = m.ptr(mailbox); // still mapped: never freed
        }
        assert_eq!(d.health_reads, 16, "one bounded health read");
        assert_eq!(m.tx, 0, "no interface published");
    }

    // A required command failing with a firmware status aborts the probe.
    // Without the driver_version capability SET_DRIVER_VERSION is skipped.
    let mut dev = healthy(1, 1);
    dev.fail_opcode = Some(OP_CREATE_TIR);
    dev.health[15] = 0x0001_0000;
    dev.driver_version_cap = false;
    fresh(dev);
    assert_eq!(hw::probe(3), -5);
    {
        let m = hw::MODEL.lock().unwrap();
        let d = DEV.lock().unwrap();
        assert_eq!(d.commands.last().unwrap().0, OP_CREATE_TIR);
        assert!(!d.commands.iter().any(|c| c.0 == OP_SET_DRIVER_VERSION));
        assert_eq!(d.health_reads, 16);
        assert_eq!(m.tx, 0);
    }

    // ISSI-0-only firmware is refused (the SQ/RQ/TIR objects need ISSI 1).
    let mut dev = healthy(1, 1);
    dev.issi_mask = 1;
    fresh(dev);
    assert_eq!(hw::probe(4), -95);
    assert_eq!(commands().last().unwrap().0, OP_QUERY_ISSI);

    // A runtime command timeout withdraws the carrier and stops the device.
    fresh(healthy(1, 1));
    assert_eq!(hw::probe(5), 0);
    assert_eq!(hw::poll(5), 0);
    assert!(hw::MODEL.lock().unwrap().carrier);
    DEV.lock().unwrap().stuck_opcode = Some(OP_QUERY_VPORT_STATE);
    hw::STEP.store(1_000_000, Ordering::Relaxed);
    hw::CLOCK.fetch_add(2_000_000_000, Ordering::Relaxed);
    hw::poll(5);
    assert!(
        !hw::MODEL.lock().unwrap().carrier,
        "terminal timeout withdraws carrier"
    );
    assert_eq!(
        DEV.lock().unwrap().health_reads,
        16,
        "timeout dumps health once"
    );
    let issued = commands().len();
    assert_eq!(hw::poll(5), -5);
    assert_eq!(hw::transmit(5, &own), -5);
    assert_eq!(commands().len(), issued, "no command after a timeout");
    hw::STEP.store(100, Ordering::Relaxed);

    // Firmware holds CREATE_SQ until a PAGE_REQUEST it raised meanwhile is
    // answered through the page slot (cmd.c's own MANAGE_PAGES entry); the
    // waiting command polls the EQ, and bring-up then completes. A failed
    // SET_DRIVER_VERSION is ignored, as in Linux.
    let mut dev = healthy(1, 1);
    dev.hold_for_pages = Some((OP_CREATE_SQ, 70));
    dev.fail_opcode = Some(OP_SET_DRIVER_VERSION);
    fresh(dev);
    assert_eq!(hw::probe(6), 0);
    {
        let d = DEV.lock().unwrap();
        let at = d.commands.iter().position(|c| c.0 == OP_CREATE_SQ).unwrap();
        assert_eq!(
            &d.commands[at..at + 3],
            &[(OP_CREATE_SQ, 0), (OP_MANAGE_PAGES, 1), (OP_MODIFY_SQ, 0)],
            "pages served while CREATE_SQ waits"
        );
        assert!(d.held.is_none(), "held command completed");
        assert_eq!(d.gives, vec![1, 1, 70]);
        assert_eq!(d.fw_pages.len(), 72);
        assert_eq!(
            d.eq_doorbell,
            Some((u32::from(EQN) << 24) | 1),
            "EQ consumed during bring-up"
        );
        assert_eq!(d.sq_state, 1);
        assert_eq!(d.health_reads, 0);
    }
    assert_eq!(hw::poll(6), 0);
    assert!(hw::MODEL.lock().unwrap().carrier);
    sleep_unloads_and_loads_the_function(&own);
}

/// `mlx5_suspend` and `mlx5_resume` around a sleep.
fn sleep_unloads_and_loads_the_function(own: &[u8]) {
    use ifc::*;
    fresh(healthy(600, 40));
    assert_eq!(hw::probe(7), 0);
    assert_eq!(hw::poll(7), 0);
    assert!(hw::MODEL.lock().unwrap().carrier);
    let loaded = commands();
    DEV.lock().unwrap().commands.clear();
    assert_eq!(hw::suspend(), 0);
    let want = [
        (OP_ACCESS_REG, 0),
        (OP_DELETE_FLOW_TABLE_ENTRY, 0),
        (OP_DELETE_FLOW_TABLE_ENTRY, 0),
        (OP_DELETE_FLOW_TABLE_ENTRY, 0),
        (OP_DESTROY_FLOW_GROUP, 0),
        (OP_DESTROY_FLOW_GROUP, 0),
        (OP_SET_FLOW_TABLE_ROOT, 1),
        (OP_DESTROY_FLOW_TABLE, 0),
        (OP_DESTROY_TIR, 0),
        (OP_DESTROY_RQ, 0),
        (OP_DESTROY_SQ, 0),
        (OP_DESTROY_CQ, 0),
        (OP_DESTROY_CQ, 0),
        (OP_DESTROY_TIS, 0),
        (OP_DESTROY_MKEY, 0),
        (OP_DEALLOC_TRANSPORT_DOMAIN, 0),
        (OP_DEALLOC_PD, 0),
        (OP_DESTROY_EQ, 0),
        (OP_DEALLOC_UAR, 0),
        (OP_TEARDOWN_HCA, 0),
        (OP_MANAGE_PAGES, 2),
        (OP_MANAGE_PAGES, 2),
        (OP_DISABLE_HCA, 0),
    ];
    assert_eq!(commands(), want);
    assert_eq!(DEV.lock().unwrap().takes, vec![512, 128]);
    assert!(!hw::MODEL.lock().unwrap().carrier);
    // Asleep: nothing reaches the device.
    hw::poll(7);
    assert_ne!(hw::transmit(7, own), 0);
    assert_eq!(commands(), want);

    // The link poll of the first pass waits a second, as after the probe.
    DEV.lock().unwrap().commands.clear();
    assert_eq!(hw::resume(), 0);
    assert_eq!(commands(), loaded, "the bring-up again");
    assert_eq!(hw::poll(7), 0);
    assert!(hw::MODEL.lock().unwrap().carrier);
    assert_eq!(hw::transmit(7, own), 0);
    assert_eq!(DEV.lock().unwrap().sent.last().unwrap(), own);
    assert!(inject_rx(own));
    assert_ne!(hw::poll(7), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx.last().unwrap(), own);

    // A teardown that the firmware refuses leaves the port down, and nothing
    // more is asked of it.
    DEV.lock().unwrap().fail_opcode = Some(OP_TEARDOWN_HCA);
    assert_eq!(hw::suspend(), 0);
    let issued = commands();
    assert_eq!(issued.last().unwrap().0, OP_TEARDOWN_HCA);
    assert_eq!(hw::resume(), 0);
    assert_eq!(commands(), issued);
    assert_eq!(hw::poll(7), -5);
    assert!(!hw::MODEL.lock().unwrap().carrier);
}

#[test]
fn ifc_offsets_match_linux() {
    use ifc::*;
    // Offsets below are mlx5_ifc.h MLX5_SET positions (bit 0 = MSB of
    // byte 0), written out by hand rather than taken from the encoders.
    let sq = create_sq(&SqParams {
        cqn: 0x12_3456,
        tisn: 0xab_cdef,
        pd: 0x11_2233,
        uar: 0x44_5566,
        dbr: 0x1122_3344_5566_7788,
        log_size: 10,
        base: 0x10_0000,
        pages: 2,
        min_inline: Some(INLINE_L2),
    });
    assert_eq!(sq.len(), 0x110 + 16);
    assert_eq!(
        sq[0x20],
        0x10 | 0x01,
        "flush_in_error_en, min_wqe_inline_mode"
    );
    assert_eq!(sq[0x21] >> 4, 0, "state RST");
    assert_eq!(&sq[0x29..0x2c], &[0x12, 0x34, 0x56]);
    assert_eq!(&sq[0x40..0x42], &[0, 1], "tis_lst_sz");
    assert_eq!(&sq[0x4d..0x50], &[0xab, 0xcd, 0xef]);
    assert_eq!(sq[0x50] >> 4, 1, "wq_type cyclic");
    assert_eq!(&sq[0x59..0x5c], &[0x11, 0x22, 0x33]);
    assert_eq!(&sq[0x5d..0x60], &[0x44, 0x55, 0x66]);
    assert_eq!(hw::be64(&sq[0x60..]), 0x1122_3344_5566_7788);
    assert_eq!(sq[0x71] & 0x0f, 6);
    assert_eq!(sq[0x72] & 0x1f, 0);
    assert_eq!(sq[0x73] & 0x1f, 10);
    assert_eq!(hw::be64(&sq[0x110..]), 0x10_0000);
    assert_eq!(hw::be64(&sq[0x118..]), 0x10_1000);

    let rq = create_rq(&RqParams {
        cqn: 0x77,
        pd: 2,
        dbr: 0x8000,
        log_size: 9,
        base: 0x20_0000,
        pages: 1,
    });
    assert_eq!(rq[0x20], 0x10, "vsd");
    assert_eq!(rq[0x2b], 0x77);
    assert_eq!(
        (rq[0x50] >> 4, (rq[0x50] >> 1) & 3),
        (1, 1),
        "cyclic, end padding align"
    );
    assert_eq!(rq[0x5b], 2);
    assert_eq!(hw::be64(&rq[0x60..]), 0x8000);
    assert_eq!(rq[0x71] & 0x0f, 4);
    assert_eq!(rq[0x73] & 0x1f, 9);
    assert_eq!(hw::be64(&rq[0x110..]), 0x20_0000);

    let msq = modify_sq(0x42, STATE_ERR, STATE_RST);
    assert_eq!(
        (msq[8] >> 4, &msq[9..0xc], msq[0x21] >> 4),
        (3, &[0, 0, 0x42][..], 0)
    );
    let (qsq, outlen) = query_sq(0x12_3456);
    assert_eq!(
        (qsq.len(), get16(&qsq[0..]), &qsq[9..0xc], outlen),
        (0x10, 0x907, &[0x12, 0x34, 0x56][..], 0x110)
    );
    let mut qsq_out = [0u8; 0x110];
    qsq_out[0x21] = 0x30; // sq_context.state = ERR
    assert_eq!(query_sq_state(&qsq_out), STATE_ERR);
    let mrq = modify_rq(0x43, STATE_RST, STATE_RDY);
    assert_eq!((mrq[8] >> 4, mrq[0xb], mrq[0x21] >> 4), (0, 0x43, 1));

    let cq = create_cq(10, 0x5, 0x9, 0xdead_b000, 0x30_0000, 16);
    assert_eq!(cq[0x11] >> 5, 0, "cqe_sz 64");
    assert_eq!(cq[0x1c] & 0x1f, 10);
    assert_eq!(&cq[0x1d..0x20], &[0, 0, 5]);
    assert_eq!(hw::be32(&cq[0x24..]), 9, "c_eqn");
    assert_eq!(cq[0x28] & 0x1f, 0, "log_page_size");
    assert_eq!(hw::be64(&cq[0x48..]), 0xdead_b000);
    assert_eq!(hw::be64(&cq[0x110 + 15 * 8..]), 0x30_f000);

    let eq = create_eq(0x5, 8, 0x40_0000, 4, EVENT_MASK);
    assert_eq!(eq[0x1c] & 0x1f, 8);
    assert_eq!(&eq[0x1d..0x20], &[0, 0, 5]);
    assert_eq!(hw::be64(&eq[0x58..]), EVENT_MASK);
    assert_eq!(hw::be64(&eq[0x110..]), 0x40_0000);

    let mkey = create_mkey_pa(0x33);
    assert_eq!(mkey[0x12], 0x0c, "lw, lr, access_mode PA");
    assert_eq!(&mkey[0x14..0x18], &[0xff, 0xff, 0xff, 0]);
    assert_eq!(mkey[0x1c], 0x80, "length64");
    assert_eq!(&mkey[0x1d..0x20], &[0, 0, 0x33]);
    let mut out = [0u8; 16];
    out[9..12].copy_from_slice(&[0, 0, 0x11]);
    assert_eq!(mkey_from(&mkey, &out), 0x1100);

    let tis = create_tis(0x0a_0b0c);
    assert_eq!(tis.len(), 0xc0);
    assert_eq!(&tis[0x45..0x48], &[0x0a, 0x0b, 0x0c]);
    let tir = create_tir_direct(0x07, 0x50);
    assert_eq!(tir[0x24] >> 4, 0, "disp_type direct");
    assert_eq!(&tir[0x3d..0x40], &[0, 0, 0x50], "inline_rqn");
    assert_eq!(tir[0x44], 0x03, "rx_hash_fn none, self_lb_block uc|mc");
    assert_eq!(&tir[0x45..0x48], &[0, 0, 7]);

    let ft = create_flow_table(2);
    assert_eq!((ft[0x10], ft[0x19], ft[0x1b]), (0, 0, 2));
    let fg = create_flow_group(0x70, 2, 2, [1, 0, 0, 0, 0, 0]);
    assert_eq!(&fg[0x15..0x18], &[0, 0, 0x70]);
    assert_eq!(
        (hw::be32(&fg[0x1c..]), hw::be32(&fg[0x24..]), fg[0x3f]),
        (2, 2, 1)
    );
    assert_eq!(&fg[0x48..0x4e], &[1, 0, 0, 0, 0, 0]);
    let fte = set_fte_to_tir(0x70, 0x71, 1, [0xff; 6], 0x60);
    assert_eq!(fte.len(), 0x338);
    assert_eq!(hw::be32(&fte[0x20..]), 1, "flow_index");
    assert_eq!(hw::be32(&fte[0x44..]), 0x71, "group_id");
    assert_eq!(get16(&fte[0x4e..]), 4, "action FWD_DEST");
    assert_eq!(&fte[0x51..0x54], &[0, 0, 1], "destination_list_size");
    assert_eq!(&fte[0x88..0x8e], &[0xff; 6], "outer dmac");
    assert_eq!(&fte[0x330..0x334], &[2, 0, 0, 0x60], "TIR destination");
    let root = set_flow_table_root(0x70);
    assert_eq!((root[0x10], root[0x17]), (0, 0x70));

    let give = manage_pages(PAGES_GIVE, 0, 2, &[0x1000, 0x2000]);
    assert_eq!((get16(&give[6..]), hw::be32(&give[0x0c..])), (1, 2));
    assert_eq!(hw::be64(&give[0x18..]), 0x2000);
    let mut taken = [0u8; 0x20];
    taken[0x18..0x20].copy_from_slice(&0x1234_5abcu64.to_be_bytes());
    assert_eq!(
        manage_pages_out_page(&taken, 1),
        0x1234_5000,
        "MLX5_U64_4K_PAGE_MASK"
    );
    let version = set_driver_version("narf,mlx5,0.1.0");
    assert_eq!((version.len(), get16(&version[0..])), (0x50, 0x10d));
    assert_eq!(&version[0x10..0x20], b"narf,mlx5,0.1.0\0");
    let long = set_driver_version(core::str::from_utf8(&[b'x'; 80]).unwrap());
    assert_eq!((long[0x4e], long[0x4f]), (b'x', 0), "room for the NUL");
    assert_eq!(&paos_reg(PORT_DOWN)[..5], &[0, 1, 2, 0, 0x80]);
    let (reg, outlen) = access_reg(REG_PAOS, true, &paos_reg(PORT_UP));
    assert_eq!(
        (get16(&reg[6..]), get16(&reg[0x0a..]), outlen),
        (0, 0x5006, 0x20)
    );
    assert_eq!(
        (reg[0x11], reg[0x12] & 0x0f, reg[0x14] & 0x80),
        (1, 1, 0x80)
    );
    let pmtu = pmtu_reg(1522);
    assert_eq!((pmtu[1], get16(&pmtu[8..])), (1, 1522));
    let (ptys, _) = access_reg(REG_PTYS, false, &ptys_query_reg());
    assert_eq!(
        (get16(&ptys[6..]), ptys[0x11], ptys[0x13] & 0x07),
        (1, 1, 4)
    );
    assert_eq!(ptys_speed_mbps(0, 1 << 27), Some(25_000));
    assert_eq!(ptys_speed_mbps(1 << 9, 0), Some(100_000));
    assert_eq!(ptys_speed_mbps(0, 0), None);

    let mtu = modify_vport_mtu(1522);
    assert_eq!((mtu[0x0f], get16(&mtu[0x126..])), (0x40, 1522));
    let uc = modify_vport_uc_list(MAC);
    assert_eq!(uc.len(), 0x208);
    assert_eq!(
        (uc[0x0f], get16(&uc[0x1f2..]), uc[0x1f0] & 0x07),
        (0x04, 1, 0)
    );
    assert_eq!(&uc[0x202..0x208], &MAC);
    let promisc = modify_vport_promisc(true);
    assert_eq!((promisc[0x0f], promisc[0x1f0]), (0x10, 0x40));

    let mut vport = vec![0u8; 0x110];
    vport[0x106..0x10c].copy_from_slice(&MAC);
    vport[0x10] = 0x02;
    assert_eq!(
        (vport_permanent_mac(&vport), vport_min_inline(&vport)),
        (MAC, 2)
    );
    let mut state = [0u8; 0x14];
    state[0x0f] = 0x21;
    assert!(vport_state_up(&state));

    let mut cur = [0u8; HCA_CAP_LEN];
    cur[0x32..0x34].copy_from_slice(&[0, 3]);
    cur[0x42] = 0xc0;
    cur[0x92..0x94].copy_from_slice(&[0, 3]);
    cur[0x36] = 0x01; // port_type ETH
    cur[0x4c] = 0x40; // driver_version, bit 0x261
    assert_eq!(get(&cur, 0, hca::DRIVER_VERSION), 1);
    let mut max = [0u8; HCA_CAP_LEN];
    max[0x13] = 24;
    max[0x2c] = 0x08;
    let cap = handled_hca_cap(&cur, &max);
    assert_eq!(&cap[0x32..0x34], &[0, 0]);
    assert_eq!(cap[0x13] & 0x1f, 18);
    assert_eq!(cap[0x42] >> 6, 0);
    assert_eq!(&cap[0x92..0x94], &[0, 0]);
    assert_eq!(cap[0x2c] & 0x08, 0);
    assert_eq!(cap[0x36], 0x01);
    let set = set_hca_cap(&cap);
    assert_eq!(
        (set.len(), get16(&set[6..]), set[0x10 + 0x13] & 0x1f),
        (0x1010, 0, 18)
    );
    assert_eq!(query_hca_cap(CAP_ETHERNET_OFFLOADS, CAP_GET_CUR).0[7], 3);

    // Command entry and mailbox geometry.
    assert_eq!(
        (blocks_for(16), blocks_for(17), blocks_for(16 + 4096)),
        (0, 1, 8)
    );
    assert_eq!(
        (
            BLOCK_NEXT,
            BLOCK_NUM,
            BLOCK_TOKEN,
            LAY_OUT_PTR,
            LAY_STATUS_OWN
        ),
        (0x230, 0x238, 0x23d, 0x30, 0x3f)
    );
    assert_eq!(
        (CQE_BYTE_CNT, CQE_WQE_COUNTER, CQE_SYNDROME, CQE_OP_OWN),
        (0x2c, 0x3c, 0x37, 0x3f)
    );
}

#[test]
fn min_inline_follows_mlx5e_calc_min_inline() {
    use engine::min_inline_len;
    use ifc::*;
    let mut tcp = vec![0u8; 80];
    tcp[12..14].copy_from_slice(&[0x08, 0x00]);
    tcp[14] = 0x45;
    tcp[23] = 6;
    tcp[34 + 12] = 0x50;
    assert_eq!(min_inline_len(&tcp, INLINE_NONE), 0);
    assert_eq!(min_inline_len(&tcp, INLINE_L2), 18);
    assert_eq!(min_inline_len(&tcp, INLINE_IP), 34);
    assert_eq!(min_inline_len(&tcp, INLINE_TCP_UDP), 54);
    let mut qinq = vec![0u8; 80];
    qinq[12..14].copy_from_slice(&[0x88, 0xa8]);
    qinq[16..18].copy_from_slice(&[0x81, 0x00]);
    qinq[20..22].copy_from_slice(&[0x08, 0x06]);
    assert_eq!(min_inline_len(&qinq, INLINE_L2), 22);
    assert_eq!(
        min_inline_len(&tcp[..14], INLINE_L2),
        14,
        "capped to the frame"
    );
    assert_eq!(
        engine::wqe_ds(18, 42),
        4,
        "one WQEBB for an L2-inlined frame"
    );
    assert_eq!(engine::wqe_ds(0, 60), 3);
}
