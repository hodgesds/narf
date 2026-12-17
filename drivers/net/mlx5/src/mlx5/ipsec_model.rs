// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): include/linux/mlx5/mlx5_ifc.h,
// drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_fs.c,
// drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_offload.c,
// drivers/net/ethernet/mellanox/mlx5/core/lib/aso.c.
// Linux kernel credits: see LICENSES.md.

//! A firmware and steering model of an IPsec-capable ConnectX, for the
//! IPsec kernel tests: the [`IpsecHw`] the driver in [`super::ipsec`]
//! talks to.
//!
//! Commands: IPsec-purpose DEKs and IPsec objects (`CREATE`, `QUERY`,
//! `MODIFY`, `DESTROY_GENERAL_OBJECT`), flow tables, groups and entries,
//! modify-header and packet-reformat contexts and flow counters, parsed
//! from their `mlx5_ifc` layouts. A malformed command, a rule whose value
//! sets bits outside its group's criteria, and a destroy of anything still
//! referenced fail with the PRM's status codes.
//!
//! Packets walk the tables the way the NIC does: the RX root is the
//! lowest-level receive table, the TX root the lowest-level transmit
//! table; the first matching entry applies its actions (count, modify
//! header, decrypt or encrypt with its IPsec object, add or remove the ESP
//! transport header, drop, forward). Decryption and encryption are real
//! AES-GCM (RFC 4106) with the DEK's key and the object's salt; a bad ICV
//! sets the IPsec syndrome. Packet-offload objects keep their ASO context:
//! the TX sequence number, the packet countdown and its soft and hard
//! arms.
//!
//! Keys live in `Zeroizing` buffers and leave with the command that
//! releases them; [`Mlx5IpsecModel::objects`] lets a test prove nothing is
//! left.

use alloc::{collections::BTreeMap, sync::Arc, vec, vec::Vec};
use core::fmt;

use narf_lib::sync::IrqSafeSpinLock;
use narf_net::ktls::Zeroizing;
use narf_net::xfrm::algo::AlgSpec;
use narf_net::xfrm::device::l2_len;
use narf_net::xfrm::state::{StateConfig, XfrmState};
use narf_net::xfrm::uapi::{UsersaInfo, XfrmId, AF_INET, IPPROTO_ESP, XFRM_MODE_TRANSPORT};

use super::bit_field::{read_bits_be, write_bits_be};
use super::dek::{
    self, GENERAL_OBJ_HDR_LEN, MLX5_CMD_OP_CREATE_GENERAL_OBJECT,
    MLX5_CMD_OP_DESTROY_GENERAL_OBJECT, MLX5_CMD_OP_MODIFY_GENERAL_OBJECT,
    MLX5_CMD_OP_QUERY_GENERAL_OBJECT, MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY,
    MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_IPSEC, OBJ_HDR_OBJ_ID, OBJ_HDR_OBJ_TYPE,
};
use super::ipsec::*;

const STAT_BAD_OP: u8 = 0x2;
const STAT_BAD_PARAM: u8 = 0x3;
const STAT_BAD_RES: u8 = 0x5;
const STAT_BAD_RES_STATE: u8 = 0x9;
const STAT_BAD_INP_LEN: u8 = 0x50;

fn get(b: &[u8], bit: usize, w: usize) -> u64 {
    read_bits_be(b, bit, w)
}

/// An IPsec object: the fields the datapath uses.
struct Obj {
    dek: u32,
    salt: Zeroizing<[u8; 4]>,
    esn_en: bool,
    esn_msb: u32,
    overlap: bool,
    full_offload: bool,
    aso: [u8; ASO_CTX_LEN],
    /// The AEAD the device runs (key ‖ salt).
    tfm: Arc<XfrmState>,
}

struct Group {
    start: u32,
    end: u32,
    enable: u8,
    criteria: Vec<u8>,
}

/// A flow table entry as `SET_FLOW_TABLE_ENTRY` gave it.
#[derive(Clone, Debug)]
pub struct Fte {
    pub group: u32,
    pub action: u16,
    pub modify_header: u32,
    pub reformat: u32,
    pub crypto_obj: u32,
    pub value: Vec<u8>,
    pub dests: Vec<(u8, u32)>,
    pub counters: Vec<u32>,
}

struct Table {
    ty: u8,
    level: u8,
    size: u32,
    groups: BTreeMap<u32, Group>,
    ftes: BTreeMap<u32, Fte>,
}

/// Packet metadata registers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    pub reg_a: u32,
    pub reg_b: u32,
    pub reg_c_2: u32,
    pub reg_c_4: u32,
    pub syndrome: u8,
}

/// Where a packet ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Out of the IPsec tables to the default path (no rule matched, or
    /// an `ALLOW`).
    Default,
    /// Forwarded to TIR `n`.
    Tir(u32),
    Dropped,
}

/// What the model did with a received frame.
#[derive(Clone, Debug)]
pub struct RxOut {
    pub frame: Vec<u8>,
    pub verdict: Verdict,
    /// The CQE's `ft_metadata` (`reg_b`).
    pub ft_metadata: u32,
}

#[derive(Default)]
struct Fw {
    next_id: u32,
    deks: BTreeMap<u32, (u8, Zeroizing<Vec<u8>>)>,
    objs: BTreeMap<u32, Obj>,
    tables: BTreeMap<u32, Table>,
    modhdrs: BTreeMap<u32, (u8, Vec<(u64, u32)>)>,
    reformats: BTreeMap<u32, (u8, u8, Vec<u8>)>,
    counters: BTreeMap<u32, (u64, u64)>,
    /// Opcodes in order.
    log: Vec<u16>,
    /// A command with this opcode fails with this status after this many
    /// more of them succeed.
    fail: Option<(u16, u32, u8)>,
    /// Frames that left the port.
    wire: Vec<Vec<u8>>,
    /// Object ids whose ASO raised an event.
    events: Vec<u32>,
    aso_wqes: Vec<[u8; ASO_WQE_LEN]>,
    modifies: u32,
}

/// The device model.
pub struct Mlx5IpsecModel {
    fw: IrqSafeSpinLock<Fw>,
}

impl fmt::Debug for Mlx5IpsecModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mlx5IpsecModel")
            .field("objects", &self.objects())
            .finish()
    }
}

/// An IPsec object's fields, without its salt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjView {
    pub dek: u32,
    pub esn_en: bool,
    pub esn_msb: u32,
    pub overlap: bool,
    pub full_offload: bool,
}

/// What [`Mlx5IpsecModel::objects`] counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Objects {
    pub deks: usize,
    pub ipsec: usize,
    pub tables: usize,
    pub groups: usize,
    pub ftes: usize,
    pub modhdrs: usize,
    pub reformats: usize,
    pub counters: usize,
}

/// The AEAD for `key ‖ salt` (an RFC 4106 key).
fn tfm(key: &[u8], salt: &[u8; 4]) -> Option<Arc<XfrmState>> {
    let mut k = Zeroizing::new(key.to_vec());
    k.extend_from_slice(salt);
    let bits = (k.len() * 8) as u32;
    let cfg = StateConfig {
        info: UsersaInfo {
            id: XfrmId {
                daddr: [0; 16],
                spi: 0x100,
                proto: IPPROTO_ESP,
            },
            family: AF_INET,
            mode: XFRM_MODE_TRANSPORT,
            ..Default::default()
        },
        aead: Some(AlgSpec {
            name: "rfc4106(gcm(aes))".into(),
            key: k,
            key_bits: bits,
            icv_bits: 128,
        }),
        ..Default::default()
    };
    XfrmState::build(0, cfg).ok()
}

/// IPv4 header checksum.
fn ip4_csum(ip: &mut [u8]) {
    let ihl = usize::from(ip[0] & 0xf) * 4;
    ip[10] = 0;
    ip[11] = 0;
    let mut s = 0u32;
    for w in ip[..ihl].chunks(2) {
        s += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    ip[10..12].copy_from_slice(&(!(s as u16)).to_be_bytes());
}

/// The L3 facts of an Ethernet frame: (l2, v6, l3 header length, proto).
fn l3(frame: &[u8]) -> Option<(usize, bool, usize, u8)> {
    let l2 = l2_len(frame);
    let et = frame.get(l2.checked_sub(2)?..l2)?;
    match u16::from_be_bytes([et[0], et[1]]) {
        0x0800 => {
            let ihl = usize::from(frame.get(l2)? & 0xf) * 4;
            (ihl >= 20 && frame.len() >= l2 + ihl).then(|| (l2, false, ihl, frame[l2 + 9]))
        }
        0x86dd => (frame.len() >= l2 + 40).then(|| (l2, true, 40, frame[l2 + 6])),
        _ => None,
    }
}

/// Add `delta` to the IP length field.
fn adjust_len(frame: &mut [u8], l2: usize, v6: bool, delta: isize) {
    let at = if v6 { l2 + 4 } else { l2 + 2 };
    let v = u16::from_be_bytes([frame[at], frame[at + 1]]) as isize + delta;
    frame[at..at + 2].copy_from_slice(&(v as u16).to_be_bytes());
    if !v6 {
        ip4_csum(&mut frame[l2..]);
    }
}

fn set_proto(frame: &mut [u8], l2: usize, v6: bool, p: u8) {
    if v6 {
        frame[l2 + 6] = p;
    } else {
        frame[l2 + 9] = p;
        ip4_csum(&mut frame[l2..]);
    }
}

/// The `fte_match_param` a frame and its registers present.
fn packet_param(frame: &[u8], r: &Regs) -> Vec<u8> {
    let mut p = vec![0u8; FTE_MATCH_LEN];
    if let Some((l2, v6, hl, proto)) = l3(frame) {
        let ip = &frame[l2..];
        write_bits_be(&mut p, M_IP_VERSION, 4, if v6 { 6 } else { 4 });
        write_bits_be(&mut p, M_IP_PROTOCOL, 8, proto.into());
        if v6 {
            p[M_SRC_IP / 8..M_SRC_IP / 8 + 16].copy_from_slice(&ip[8..24]);
            p[M_DST_IP / 8..M_DST_IP / 8 + 16].copy_from_slice(&ip[24..40]);
        } else {
            p[M_SRC_IP / 8 + 12..M_SRC_IP / 8 + 16].copy_from_slice(&ip[12..16]);
            p[M_DST_IP / 8 + 12..M_DST_IP / 8 + 16].copy_from_slice(&ip[16..20]);
            let frag = u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0;
            write_bits_be(&mut p, M_FRAG, 1, frag.into());
        }
        let l4 = &ip[hl..];
        let port = |o: usize| u64::from(u16::from_be_bytes([l4[o], l4[o + 1]]));
        match proto {
            IPPROTO_ESP if l4.len() >= 4 => {
                let spi = u32::from_be_bytes([l4[0], l4[1], l4[2], l4[3]]);
                write_bits_be(&mut p, M_OUTER_ESP_SPI, 32, spi.into());
            }
            6 if l4.len() >= 4 => {
                write_bits_be(&mut p, M_TCP_SPORT, 16, port(0));
                write_bits_be(&mut p, M_TCP_DPORT, 16, port(2));
            }
            17 if l4.len() >= 4 => {
                write_bits_be(&mut p, M_UDP_SPORT, 16, port(0));
                write_bits_be(&mut p, M_UDP_DPORT, 16, port(2));
            }
            _ => {}
        }
    }
    write_bits_be(&mut p, M_REG_A, 32, r.reg_a.into());
    write_bits_be(&mut p, M_REG_C_2, 32, r.reg_c_2.into());
    write_bits_be(&mut p, M_REG_C_4, 32, r.reg_c_4.into());
    write_bits_be(&mut p, M_IPSEC_SYNDROME, 8, r.syndrome.into());
    p
}

/// Criteria with the sections `enable` leaves out cleared.
fn effective(enable: u8, criteria: &[u8]) -> Vec<u8> {
    let mut c = criteria.to_vec();
    for (bit, range) in [
        (MLX5_MATCH_OUTER_HEADERS, 0..0x40),
        (MLX5_MATCH_MISC_PARAMETERS, 0x40..0x80),
        (0x4, 0x80..0xc0),
        (MLX5_MATCH_MISC_PARAMETERS_2, 0xc0..0x100),
    ] {
        if enable & bit == 0 {
            c[range].fill(0);
        }
    }
    c[0x100..].fill(0);
    c
}

impl Mlx5IpsecModel {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            fw: IrqSafeSpinLock::new(Fw {
                next_id: 0x10,
                ..Fw::default()
            }),
        })
    }

    /// What the device still holds.
    pub fn objects(&self) -> Objects {
        let fw = self.fw.lock();
        Objects {
            deks: fw.deks.len(),
            ipsec: fw.objs.len(),
            tables: fw.tables.len(),
            groups: fw.tables.values().map(|t| t.groups.len()).sum(),
            ftes: fw.tables.values().map(|t| t.ftes.len()).sum(),
            modhdrs: fw.modhdrs.len(),
            reformats: fw.reformats.len(),
            counters: fw.counters.len(),
        }
    }

    /// The opcodes run so far.
    pub fn log(&self) -> Vec<u16> {
        self.fw.lock().log.clone()
    }

    /// Fail a command with `opcode` with `status`, after `skip` more of
    /// them succeed.
    pub fn fail_next(&self, opcode: u16, skip: u32, status: u8) {
        self.fw.lock().fail = Some((opcode, skip, status));
    }

    /// The frames sent so far (taken).
    pub fn wire(&self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.fw.lock().wire)
    }

    /// The ASO events raised so far (taken).
    pub fn events(&self) -> Vec<u32> {
        core::mem::take(&mut self.fw.lock().events)
    }

    pub fn aso_wqes(&self) -> Vec<[u8; ASO_WQE_LEN]> {
        self.fw.lock().aso_wqes.clone()
    }

    pub fn modifies(&self) -> u32 {
        self.fw.lock().modifies
    }

    /// The purposes of the live DEKs.
    pub fn dek_purposes(&self) -> Vec<u8> {
        self.fw.lock().deks.values().map(|(p, _)| *p).collect()
    }

    /// An IPsec object's DEK, ESN fields and full-offload bit.
    pub fn obj(&self, id: u32) -> Option<ObjView> {
        let fw = self.fw.lock();
        let o = fw.objs.get(&id)?;
        Some(ObjView {
            dek: o.dek,
            esn_en: o.esn_en,
            esn_msb: o.esn_msb,
            overlap: o.overlap,
            full_offload: o.full_offload,
        })
    }

    /// Whether object `id` holds `salt` (the salt itself stays inside).
    pub fn salt_is(&self, id: u32, salt: &[u8]) -> bool {
        let fw = self.fw.lock();
        fw.objs.get(&id).is_some_and(|o| o.salt[..] == *salt)
    }

    /// An object's ASO context.
    pub fn aso(&self, id: u32) -> Option<[u8; ASO_CTX_LEN]> {
        self.fw.lock().objs.get(&id).map(|o| o.aso)
    }

    /// Change an object's ASO context (what the hardware would do on its
    /// own: count packets, fire arms).
    pub fn aso_edit(&self, id: u32, f: impl FnOnce(&mut [u8; ASO_CTX_LEN])) {
        if let Some(o) = self.fw.lock().objs.get_mut(&id) {
            f(&mut o.aso);
        }
    }

    /// The entries of the tables of type `ty` at `level`, by index.
    pub fn ftes(&self, ty: u8, level: u8) -> Vec<(u32, Fte)> {
        let fw = self.fw.lock();
        fw.tables
            .values()
            .filter(|t| t.ty == ty && t.level == level)
            .flat_map(|t| t.ftes.iter().map(|(i, f)| (*i, f.clone())))
            .collect()
    }

    /// A counter's packets and bytes.
    pub fn counter(&self, id: u32) -> Option<(u64, u64)> {
        self.fw.lock().counters.get(&id).copied()
    }

    /// Receive `frame` from the wire.
    pub fn rx(&self, frame: &[u8]) -> RxOut {
        let mut fw = self.fw.lock();
        let mut f = frame.to_vec();
        let mut regs = Regs::default();
        let verdict = Self::walk(&mut fw, MLX5_FLOW_TABLE_TYPE_NIC_RX, &mut f, &mut regs);
        RxOut {
            frame: f,
            verdict,
            ft_metadata: regs.reg_b,
        }
    }

    fn walk(fw: &mut Fw, ty: u8, f: &mut Vec<u8>, r: &mut Regs) -> Verdict {
        let Some(mut table) = fw
            .tables
            .iter()
            .filter(|(_, t)| t.ty == ty)
            .min_by_key(|(_, t)| t.level)
            .map(|(id, _)| *id)
        else {
            return Verdict::Default;
        };
        for _ in 0..8 {
            let param = packet_param(f, r);
            let Some(t) = fw.tables.get(&table) else {
                return Verdict::Default;
            };
            let hit = t.ftes.values().find(|e| {
                let Some(g) = t.groups.get(&e.group) else {
                    return false;
                };
                let c = effective(g.enable, &g.criteria);
                c.iter()
                    .zip(&param)
                    .zip(&e.value)
                    .all(|((m, p), v)| p & m == v & m)
            });
            let Some(e) = hit.cloned() else {
                return Verdict::Default;
            };
            let len = f.len() as u64;
            if e.action & MLX5_FLOW_CONTEXT_ACTION_COUNT != 0 {
                for c in &e.counters {
                    if let Some(v) = fw.counters.get_mut(c) {
                        v.0 += 1;
                        v.1 += len;
                    }
                }
            }
            if e.action & MLX5_FLOW_CONTEXT_ACTION_MOD_HDR != 0 {
                if let Some((_, sets)) = fw.modhdrs.get(&e.modify_header) {
                    for (field, data) in sets {
                        match *field {
                            MLX5_ACTION_IN_FIELD_METADATA_REG_B => r.reg_b = *data,
                            MLX5_ACTION_IN_FIELD_METADATA_REG_C_2 => r.reg_c_2 = *data,
                            MLX5_ACTION_IN_FIELD_METADATA_REG_C_4 => r.reg_c_4 = *data,
                            _ => {}
                        }
                    }
                }
            }
            let reformat = (e.action & MLX5_FLOW_CONTEXT_ACTION_PACKET_REFORMAT != 0)
                .then(|| fw.reformats.get(&e.reformat).cloned())
                .flatten();
            if e.action & MLX5_FLOW_CONTEXT_ACTION_CRYPTO_DECRYPT != 0 {
                if let Some(o) = fw.objs.get_mut(&e.crypto_obj) {
                    Self::decrypt(o, f, r, reformat.as_ref(), &mut fw.events, e.crypto_obj);
                }
            }
            if e.action & MLX5_FLOW_CONTEXT_ACTION_CRYPTO_ENCRYPT != 0 {
                if let Some(o) = fw.objs.get_mut(&e.crypto_obj) {
                    if !Self::encrypt(o, f, reformat.as_ref(), &mut fw.events, e.crypto_obj) {
                        return Verdict::Dropped;
                    }
                }
            }
            if e.action & MLX5_FLOW_CONTEXT_ACTION_DROP != 0 {
                return Verdict::Dropped;
            }
            if e.action & MLX5_FLOW_CONTEXT_ACTION_FWD_DEST != 0 {
                match e.dests.first() {
                    Some((MLX5_IFC_FLOW_DESTINATION_TYPE_FLOW_TABLE, id)) => {
                        table = *id;
                        continue;
                    }
                    Some((MLX5_IFC_FLOW_DESTINATION_TYPE_TIR, n)) => return Verdict::Tir(*n),
                    _ => return Verdict::Default,
                }
            }
            return Verdict::Default;
        }
        Verdict::Dropped
    }

    /// One packet against a packet-offload object's countdown. `false`
    /// once the hard limit removed the flow.
    fn lifetime(o: &mut Obj, events: &mut Vec<u32>, id: u32) -> bool {
        let a = &mut o.aso;
        if get(a, ASO_REMOVE_FLOW_ENABLE, 1) == 0 {
            return true;
        }
        let cnt = get(a, ASO_REMOVE_FLOW_PKT_CNT, 32);
        if cnt == 0 {
            return false;
        }
        let cnt = cnt - 1;
        write_bits_be(a, ASO_REMOVE_FLOW_PKT_CNT, 32, cnt);
        if get(a, ASO_SOFT_LFT_ARM, 1) == 1 && cnt == get(a, ASO_REMOVE_FLOW_SOFT_LFT, 32) {
            write_bits_be(a, ASO_SOFT_LFT_ARM, 1, 0);
            events.push(id);
        }
        if cnt == 0 && get(a, ASO_HARD_LFT_ARM, 1) == 1 {
            write_bits_be(a, ASO_HARD_LFT_ARM, 1, 0);
            events.push(id);
        }
        true
    }

    fn seq_hi(o: &Obj) -> Option<u32> {
        o.esn_en.then_some(o.esn_msb)
    }

    fn decrypt(
        o: &mut Obj,
        f: &mut Vec<u8>,
        r: &mut Regs,
        reformat: Option<&(u8, u8, Vec<u8>)>,
        events: &mut Vec<u32>,
        id: u32,
    ) {
        let Some((l2, v6, hl, IPPROTO_ESP)) = l3(f) else {
            r.syndrome = SYNDROME_BAD_TRAILER as u8;
            return;
        };
        let esp = l2 + hl;
        if f.len() < esp + 16 + 16 + 2 {
            r.syndrome = SYNDROME_BAD_TRAILER as u8;
            return;
        }
        let spi = u32::from_be_bytes([f[esp], f[esp + 1], f[esp + 2], f[esp + 3]]);
        let seq = u32::from_be_bytes([f[esp + 4], f[esp + 5], f[esp + 6], f[esp + 7]]);
        let Some(crypto) = o.tfm.esp.as_ref() else {
            r.syndrome = SYNDROME_BAD_AUTH as u8;
            return;
        };
        let body = &f[esp + 8..];
        let Ok(plain) = crypto.open(spi, seq, Self::seq_hi(o), body) else {
            r.syndrome = SYNDROME_BAD_AUTH as u8;
            return;
        };
        let start = esp + 16;
        let padlen = usize::from(plain.len().checked_sub(2).map_or(0xff, |i| plain[i]));
        if padlen + 2 > plain.len() {
            r.syndrome = SYNDROME_BAD_TRAILER as u8;
            return;
        }
        f[start..start + plain.len()].copy_from_slice(&plain);
        r.syndrome = 0;
        if o.full_offload {
            if !Self::lifetime(o, events, id) {
                r.syndrome = SYNDROME_BAD_AUTH as u8;
                return;
            }
            r.reg_c_4 = MLX5_IPSEC_ASO_OK as u32;
        }
        if let Some((MLX5_REFORMAT_TYPE_DEL_ESP_TRANSPORT, _, _)) = reformat {
            let next = plain[plain.len() - 1];
            let inner = plain.len() - 2 - padlen;
            let tail = start + inner;
            f.truncate(tail);
            f.drain(esp..start);
            let removed = 16 + 2 + padlen + 16;
            adjust_len(f, l2, v6, -(removed as isize));
            set_proto(f, l2, v6, next);
        }
    }

    /// Encrypt `f` with `o`; a packet-offload reformat adds the ESP
    /// transport header and trailer first.
    fn encrypt(
        o: &mut Obj,
        f: &mut Vec<u8>,
        reformat: Option<&(u8, u8, Vec<u8>)>,
        events: &mut Vec<u32>,
        id: u32,
    ) -> bool {
        let Some((l2, v6, hl, proto)) = l3(f) else {
            return false;
        };
        let esp = l2 + hl;
        if let Some((t, _, data)) = reformat {
            if *t != MLX5_REFORMAT_TYPE_ADD_ESP_TRANSPORT_OVER_IPV4
                && *t != MLX5_REFORMAT_TYPE_ADD_ESP_TRANSPORT_OVER_IPV6
            {
                return false;
            }
            if !Self::lifetime(o, events, id) {
                return false;
            }
            // INC_SN: the sequence number is the mode parameter.
            let seq = get(&o.aso, ASO_MODE_PARAMETER, 32) as u32;
            write_bits_be(
                &mut o.aso,
                ASO_MODE_PARAMETER,
                32,
                seq.wrapping_add(1).into(),
            );
            let payload = f.len() - esp;
            let clen = (payload + 2).div_ceil(4) * 4;
            let pad = clen - payload - 2;
            let mut hdr = Vec::with_capacity(16);
            hdr.extend_from_slice(&data[..4]);
            hdr.extend_from_slice(&seq.to_be_bytes());
            let seq64 = (u64::from(Self::seq_hi(o).unwrap_or(0)) << 32) | u64::from(seq);
            hdr.extend_from_slice(&seq64.to_be_bytes());
            f.splice(esp..esp, hdr);
            for i in 0..pad {
                f.push(i as u8 + 1);
            }
            f.push(pad as u8);
            f.push(proto);
            f.resize(f.len() + 16, 0);
            adjust_len(f, l2, v6, (16 + pad + 2 + 16) as isize);
            set_proto(f, l2, v6, IPPROTO_ESP);
        } else if proto != IPPROTO_ESP {
            return false;
        }
        if f.len() < esp + 16 + 16 + 2 {
            return false;
        }
        let spi = u32::from_be_bytes([f[esp], f[esp + 1], f[esp + 2], f[esp + 3]]);
        let seq = u32::from_be_bytes([f[esp + 4], f[esp + 5], f[esp + 6], f[esp + 7]]);
        let Some(crypto) = o.tfm.esp.as_ref() else {
            return false;
        };
        // The IV slot holds the sequence number; the plaintext runs from
        // after it to the ICV room.
        let plain = &f[esp + 16..f.len() - 16];
        let Ok(sealed) = crypto.seal(spi, seq, Self::seq_hi(o), plain) else {
            return false;
        };
        let at = esp + 8;
        f.truncate(at);
        f.extend_from_slice(&sealed);
        true
    }

    fn new_id(fw: &mut Fw) -> u32 {
        fw.next_id += 1;
        fw.next_id
    }

    fn command(fw: &mut Fw, input: &[u8]) -> Result<(usize, usize, u64, Vec<u8>), u8> {
        if input.len() < 8 {
            return Err(STAT_BAD_INP_LEN);
        }
        let opcode = get(input, 0, 16) as u16;
        fw.log.push(opcode);
        if let Some((op, skip, st)) = fw.fail {
            if op == opcode {
                if skip == 0 {
                    fw.fail = None;
                    return Err(st);
                }
                fw.fail = Some((op, skip - 1, st));
            }
        }
        let need = |n: usize| {
            if input.len() < n {
                Err(STAT_BAD_INP_LEN)
            } else {
                Ok(())
            }
        };
        let none = Vec::new();
        let obj_type = || get(input, OBJ_HDR_OBJ_TYPE, 16) as u16;
        match opcode {
            MLX5_CMD_OP_CREATE_GENERAL_OBJECT
                if obj_type() == MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY =>
            {
                let (purpose, key) = dek::parse_create_in(input).ok_or(STAT_BAD_PARAM)?;
                let id = Self::new_id(fw);
                fw.deks.insert(id, (purpose, key));
                Ok((OBJ_HDR_OBJ_ID, 32, id.into(), none))
            }
            MLX5_CMD_OP_DESTROY_GENERAL_OBJECT
                if obj_type() == MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY =>
            {
                need(GENERAL_OBJ_HDR_LEN)?;
                let id = get(input, OBJ_HDR_OBJ_ID, 32) as u32;
                if fw.objs.values().any(|o| o.dek == id) {
                    return Err(STAT_BAD_RES_STATE);
                }
                fw.deks.remove(&id).ok_or(STAT_BAD_RES)?;
                Ok((OBJ_HDR_OBJ_ID, 32, id.into(), none))
            }
            MLX5_CMD_OP_CREATE_GENERAL_OBJECT if obj_type() == MLX5_GENERAL_OBJECT_TYPES_IPSEC => {
                need(CREATE_IPSEC_OBJ_IN_LEN)?;
                let o = IPSEC_OBJ;
                let dek = get(input, o + OBJ_DEKN, 24) as u32;
                let key = match fw.deks.get(&dek) {
                    Some((MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_IPSEC, k)) => k,
                    _ => return Err(STAT_BAD_PARAM),
                };
                if get(input, o + OBJ_ICV_LENGTH, 2) != MLX5_IPSEC_OBJECT_ICV_LEN_16B {
                    return Err(STAT_BAD_PARAM);
                }
                let s = (o + OBJ_SALT) / 8;
                let mut salt = Zeroizing::new([0u8; 4]);
                salt.copy_from_slice(&input[s..s + 4]);
                let t = tfm(key, &salt).ok_or(STAT_BAD_PARAM)?;
                let mut aso = [0u8; ASO_CTX_LEN];
                let a = (o + OBJ_ASO) / 8;
                aso.copy_from_slice(&input[a..a + ASO_CTX_LEN]);
                let full = get(input, o + OBJ_FULL_OFFLOAD, 1) == 1;
                if full && get(input, o + OBJ_ASO_RETURN_REG, 4) != MLX5_IPSEC_ASO_REG_C_4_5 {
                    return Err(STAT_BAD_PARAM);
                }
                let id = Self::new_id(fw);
                fw.objs.insert(
                    id,
                    Obj {
                        dek,
                        salt,
                        esn_en: get(input, o + OBJ_ESN_EN, 1) == 1,
                        esn_msb: get(input, o + OBJ_ESN_MSB, 32) as u32,
                        overlap: get(input, o + OBJ_ESN_OVERLAP, 1) == 1,
                        full_offload: full,
                        aso,
                        tfm: t,
                    },
                );
                Ok((OBJ_HDR_OBJ_ID, 32, id.into(), none))
            }
            MLX5_CMD_OP_QUERY_GENERAL_OBJECT if obj_type() == MLX5_GENERAL_OBJECT_TYPES_IPSEC => {
                need(GENERAL_OBJ_HDR_LEN)?;
                let id = get(input, OBJ_HDR_OBJ_ID, 32) as u32;
                let ob = fw.objs.get(&id).ok_or(STAT_BAD_RES)?;
                let mut out = vec![0u8; QUERY_IPSEC_OBJ_OUT_LEN];
                let o = IPSEC_OBJ;
                write_bits_be(
                    &mut out,
                    o + OBJ_MODIFY_FIELD_SELECT,
                    64,
                    MLX5_MODIFY_IPSEC_BITMASK_ESN_OVERLAP | MLX5_MODIFY_IPSEC_BITMASK_ESN_MSB,
                );
                write_bits_be(&mut out, o + OBJ_ESN_EN, 1, ob.esn_en.into());
                write_bits_be(&mut out, o + OBJ_ESN_MSB, 32, ob.esn_msb.into());
                write_bits_be(&mut out, o + OBJ_ESN_OVERLAP, 1, ob.overlap.into());
                write_bits_be(&mut out, o + OBJ_DEKN, 24, ob.dek.into());
                Ok((OBJ_HDR_OBJ_ID, 32, id.into(), out))
            }
            MLX5_CMD_OP_MODIFY_GENERAL_OBJECT if obj_type() == MLX5_GENERAL_OBJECT_TYPES_IPSEC => {
                need(CREATE_IPSEC_OBJ_IN_LEN)?;
                let id = get(input, OBJ_HDR_OBJ_ID, 32) as u32;
                let o = IPSEC_OBJ;
                let sel = get(input, o + OBJ_MODIFY_FIELD_SELECT, 64);
                let ob = fw.objs.get_mut(&id).ok_or(STAT_BAD_RES)?;
                if sel
                    & !(MLX5_MODIFY_IPSEC_BITMASK_ESN_OVERLAP | MLX5_MODIFY_IPSEC_BITMASK_ESN_MSB)
                    != 0
                {
                    return Err(STAT_BAD_PARAM);
                }
                if sel & MLX5_MODIFY_IPSEC_BITMASK_ESN_MSB != 0 {
                    ob.esn_msb = get(input, o + OBJ_ESN_MSB, 32) as u32;
                }
                if sel & MLX5_MODIFY_IPSEC_BITMASK_ESN_OVERLAP != 0 {
                    ob.overlap = get(input, o + OBJ_ESN_OVERLAP, 1) == 1;
                }
                fw.modifies += 1;
                Ok((OBJ_HDR_OBJ_ID, 32, id.into(), none))
            }
            MLX5_CMD_OP_DESTROY_GENERAL_OBJECT if obj_type() == MLX5_GENERAL_OBJECT_TYPES_IPSEC => {
                need(GENERAL_OBJ_HDR_LEN)?;
                let id = get(input, OBJ_HDR_OBJ_ID, 32) as u32;
                let used = fw.tables.values().any(|t| {
                    t.ftes.values().any(|e| {
                        e.crypto_obj == id
                            && e.action
                                & (MLX5_FLOW_CONTEXT_ACTION_CRYPTO_DECRYPT
                                    | MLX5_FLOW_CONTEXT_ACTION_CRYPTO_ENCRYPT)
                                != 0
                    })
                });
                if used {
                    return Err(STAT_BAD_RES_STATE);
                }
                fw.objs.remove(&id).ok_or(STAT_BAD_RES)?;
                Ok((OBJ_HDR_OBJ_ID, 32, id.into(), none))
            }
            MLX5_CMD_OP_CREATE_FLOW_TABLE => {
                need(CREATE_FLOW_TABLE_IN_LEN)?;
                let ty = get(input, FT_TABLE_TYPE, 8) as u8;
                let log = get(input, FT_LOG_SIZE, 8) as u32;
                if ty > MLX5_FLOW_TABLE_TYPE_NIC_TX || log > 16 {
                    return Err(STAT_BAD_PARAM);
                }
                let id = Self::new_id(fw);
                fw.tables.insert(
                    id,
                    Table {
                        ty,
                        level: get(input, FT_LEVEL, 8) as u8,
                        size: 1 << log,
                        groups: BTreeMap::new(),
                        ftes: BTreeMap::new(),
                    },
                );
                Ok((OUT_ID24, 24, id.into(), none))
            }
            MLX5_CMD_OP_DESTROY_FLOW_TABLE => {
                need(DESTROY_FLOW_TABLE_IN_LEN)?;
                let id = get(input, FT_TABLE_ID, 24) as u32;
                let t = fw.tables.get(&id).ok_or(STAT_BAD_RES)?;
                let pointed = fw.tables.values().any(|o| {
                    o.ftes.values().any(|e| {
                        e.dests
                            .contains(&(MLX5_IFC_FLOW_DESTINATION_TYPE_FLOW_TABLE, id))
                    })
                });
                if !t.groups.is_empty() || !t.ftes.is_empty() || pointed {
                    return Err(STAT_BAD_RES_STATE);
                }
                fw.tables.remove(&id);
                Ok((OUT_ID24, 24, id.into(), none))
            }
            MLX5_CMD_OP_CREATE_FLOW_GROUP => {
                need(CREATE_FLOW_GROUP_IN_LEN)?;
                let tid = get(input, FT_TABLE_ID, 24) as u32;
                let start = get(input, FG_START, 32) as u32;
                let end = get(input, FG_END, 32) as u32;
                let t = fw.tables.get(&tid).ok_or(STAT_BAD_RES)?;
                if t.ty != get(input, FT_TABLE_TYPE, 8) as u8
                    || end < start
                    || end >= t.size
                    || t.groups.values().any(|g| start <= g.end && g.start <= end)
                {
                    return Err(STAT_BAD_PARAM);
                }
                let crit = input[FG_CRITERIA_BYTE..FG_CRITERIA_BYTE + FTE_MATCH_LEN].to_vec();
                let enable = get(input, FG_MATCH_ENABLE, 8) as u8;
                let id = Self::new_id(fw);
                let t = fw.tables.get_mut(&tid).ok_or(STAT_BAD_RES)?;
                t.groups.insert(
                    id,
                    Group {
                        start,
                        end,
                        enable,
                        criteria: crit,
                    },
                );
                Ok((OUT_ID24, 24, id.into(), none))
            }
            MLX5_CMD_OP_DESTROY_FLOW_GROUP => {
                need(DESTROY_FLOW_GROUP_IN_LEN)?;
                let tid = get(input, FT_TABLE_ID, 24) as u32;
                let gid = get(input, FG_GROUP_ID_IN, 32) as u32;
                let t = fw.tables.get_mut(&tid).ok_or(STAT_BAD_RES)?;
                if t.ftes.values().any(|e| e.group == gid) {
                    return Err(STAT_BAD_RES_STATE);
                }
                t.groups.remove(&gid).ok_or(STAT_BAD_RES)?;
                Ok((OUT_ID24, 24, gid.into(), none))
            }
            MLX5_CMD_OP_SET_FLOW_TABLE_ENTRY => {
                need(SET_FTE_IN_LEN)?;
                let tid = get(input, FT_TABLE_ID, 24) as u32;
                let index = get(input, FTE_FLOW_INDEX, 32) as u32;
                let c = FTE_CTX;
                let gid = get(input, c + FC_GROUP_ID, 32) as u32;
                let action = get(input, c + FC_ACTION, 16) as u16;
                let ndest = get(input, c + FC_DEST_LIST_SIZE, 24) as usize;
                let ncnt = get(input, c + FC_COUNTER_LIST_SIZE, 24) as usize;
                need(SET_FTE_IN_LEN + DEST_LEN * (ndest + ncnt))?;
                let value =
                    input[FTE_MATCH_VALUE_BYTE..FTE_MATCH_VALUE_BYTE + FTE_MATCH_LEN].to_vec();
                let mut dests = Vec::new();
                let mut at = SET_FTE_IN_LEN * 8;
                for _ in 0..ndest {
                    dests.push((get(input, at, 8) as u8, get(input, at + 8, 24) as u32));
                    at += DEST_LEN * 8;
                }
                let mut counters = Vec::new();
                for _ in 0..ncnt {
                    counters.push(get(input, at, 32) as u32);
                    at += DEST_LEN * 8;
                }
                let e = Fte {
                    group: gid,
                    action,
                    modify_header: get(input, c + FC_MODIFY_HEADER_ID, 32) as u32,
                    reformat: get(input, c + FC_PACKET_REFORMAT_ID, 32) as u32,
                    crypto_obj: get(input, c + FC_CRYPTO_OBJ_ID, 32) as u32,
                    value,
                    dests,
                    counters,
                };
                // References must exist.
                let fwd = action & MLX5_FLOW_CONTEXT_ACTION_FWD_DEST != 0;
                let crypto = action
                    & (MLX5_FLOW_CONTEXT_ACTION_CRYPTO_DECRYPT
                        | MLX5_FLOW_CONTEXT_ACTION_CRYPTO_ENCRYPT)
                    != 0;
                if fwd == e.dests.is_empty()
                    || (action & MLX5_FLOW_CONTEXT_ACTION_DROP != 0 && fwd)
                    || (crypto && !fw.objs.contains_key(&e.crypto_obj))
                    || (action & MLX5_FLOW_CONTEXT_ACTION_MOD_HDR != 0
                        && !fw.modhdrs.contains_key(&e.modify_header))
                    || (action & MLX5_FLOW_CONTEXT_ACTION_PACKET_REFORMAT != 0
                        && !fw.reformats.contains_key(&e.reformat))
                    || e.counters.iter().any(|c| !fw.counters.contains_key(c))
                    || e.dests.iter().any(|(t, id)| {
                        *t == MLX5_IFC_FLOW_DESTINATION_TYPE_FLOW_TABLE
                            && !fw.tables.contains_key(id)
                    })
                {
                    return Err(STAT_BAD_PARAM);
                }
                let t = fw.tables.get_mut(&tid).ok_or(STAT_BAD_RES)?;
                let g = t.groups.get(&gid).ok_or(STAT_BAD_PARAM)?;
                let crit = effective(g.enable, &g.criteria);
                if index < g.start
                    || index > g.end
                    || t.ftes.contains_key(&index)
                    || e.value.iter().zip(&crit).any(|(v, m)| v & !m != 0)
                {
                    return Err(STAT_BAD_PARAM);
                }
                t.ftes.insert(index, e);
                Ok((OUT_ID32, 0, 0, none))
            }
            MLX5_CMD_OP_DELETE_FLOW_TABLE_ENTRY => {
                need(DELETE_FTE_IN_LEN)?;
                let tid = get(input, FT_TABLE_ID, 24) as u32;
                let index = get(input, FTE_FLOW_INDEX, 32) as u32;
                let t = fw.tables.get_mut(&tid).ok_or(STAT_BAD_RES)?;
                t.ftes.remove(&index).ok_or(STAT_BAD_RES)?;
                Ok((OUT_ID32, 0, 0, none))
            }
            MLX5_CMD_OP_ALLOC_MODIFY_HEADER_CONTEXT => {
                need(ALLOC_MODIFY_HEADER_IN_LEN)?;
                let n = get(input, MODHDR_NUM_ACTIONS, 8) as usize;
                need(ALLOC_MODIFY_HEADER_IN_LEN + 8 * n)?;
                let mut sets = Vec::new();
                for i in 0..n {
                    let a = (ALLOC_MODIFY_HEADER_IN_LEN + 8 * i) * 8;
                    if get(input, a, 4) != MLX5_ACTION_TYPE_SET
                        || get(input, a + 0x13, 5) != 0
                        || get(input, a + 0x1b, 5) != 0
                    {
                        return Err(STAT_BAD_PARAM);
                    }
                    sets.push((get(input, a + 4, 12), get(input, a + 0x20, 32) as u32));
                }
                let id = Self::new_id(fw);
                fw.modhdrs
                    .insert(id, (get(input, MODHDR_TABLE_TYPE, 8) as u8, sets));
                Ok((OUT_ID32, 32, id.into(), none))
            }
            MLX5_CMD_OP_DEALLOC_MODIFY_HEADER_CONTEXT => {
                need(DEALLOC_IN_LEN)?;
                let id = get(input, OUT_ID32, 32) as u32;
                if fw.tables.values().any(|t| {
                    t.ftes.values().any(|e| {
                        e.action & MLX5_FLOW_CONTEXT_ACTION_MOD_HDR != 0 && e.modify_header == id
                    })
                }) {
                    return Err(STAT_BAD_RES_STATE);
                }
                fw.modhdrs.remove(&id).ok_or(STAT_BAD_RES)?;
                Ok((OUT_ID32, 32, id.into(), none))
            }
            MLX5_CMD_OP_ALLOC_PACKET_REFORMAT_CONTEXT => {
                need(ALLOC_PACKET_REFORMAT_IN_LEN)?;
                let r = REFORMAT_CTX;
                let n = get(input, r + REFORMAT_DATA_SIZE, 10) as usize;
                need(ALLOC_PACKET_REFORMAT_IN_LEN + n)?;
                let t = get(input, r + REFORMAT_TYPE, 8) as u8;
                let ok = match t {
                    MLX5_REFORMAT_TYPE_DEL_ESP_TRANSPORT => n == 0,
                    MLX5_REFORMAT_TYPE_ADD_ESP_TRANSPORT_OVER_IPV4
                    | MLX5_REFORMAT_TYPE_ADD_ESP_TRANSPORT_OVER_IPV6 => n == ADD_ESP_TRANSPORT_SIZE,
                    _ => false,
                };
                if !ok {
                    return Err(STAT_BAD_PARAM);
                }
                let id = Self::new_id(fw);
                fw.reformats.insert(
                    id,
                    (
                        t,
                        get(input, r + REFORMAT_PARAM_0, 4) as u8,
                        input[ALLOC_PACKET_REFORMAT_IN_LEN..ALLOC_PACKET_REFORMAT_IN_LEN + n]
                            .to_vec(),
                    ),
                );
                Ok((OUT_ID32, 32, id.into(), none))
            }
            MLX5_CMD_OP_DEALLOC_PACKET_REFORMAT_CONTEXT => {
                need(DEALLOC_IN_LEN)?;
                let id = get(input, OUT_ID32, 32) as u32;
                if fw.tables.values().any(|t| {
                    t.ftes.values().any(|e| {
                        e.action & MLX5_FLOW_CONTEXT_ACTION_PACKET_REFORMAT != 0 && e.reformat == id
                    })
                }) {
                    return Err(STAT_BAD_RES_STATE);
                }
                fw.reformats.remove(&id).ok_or(STAT_BAD_RES)?;
                Ok((OUT_ID32, 32, id.into(), none))
            }
            MLX5_CMD_OP_ALLOC_FLOW_COUNTER => {
                need(DEALLOC_IN_LEN)?;
                let id = Self::new_id(fw);
                fw.counters.insert(id, (0, 0));
                Ok((OUT_ID32, 32, id.into(), none))
            }
            MLX5_CMD_OP_DEALLOC_FLOW_COUNTER => {
                need(DEALLOC_IN_LEN)?;
                let id = get(input, OUT_ID32, 32) as u32;
                if fw
                    .tables
                    .values()
                    .any(|t| t.ftes.values().any(|e| e.counters.contains(&id)))
                {
                    return Err(STAT_BAD_RES_STATE);
                }
                fw.counters.remove(&id).ok_or(STAT_BAD_RES)?;
                Ok((OUT_ID32, 32, id.into(), none))
            }
            MLX5_CMD_OP_QUERY_FLOW_COUNTER => {
                need(QUERY_FLOW_COUNTER_IN_LEN)?;
                let id = get(input, QFC_COUNTER_ID, 32) as u32;
                let (p, b) = *fw.counters.get(&id).ok_or(STAT_BAD_RES)?;
                let mut out = vec![0u8; QUERY_FLOW_COUNTER_OUT_LEN];
                write_bits_be(&mut out, QFC_PACKETS, 64, p);
                write_bits_be(&mut out, QFC_OCTETS, 64, b);
                Ok((OUT_ID32, 0, 0, out))
            }
            _ => Err(STAT_BAD_OP),
        }
    }
}

impl IpsecHw for Mlx5IpsecModel {
    fn exec(&self, input: &[u8], out_len: usize) -> Result<Vec<u8>, i32> {
        let mut fw = self.fw.lock();
        let mut out = vec![0u8; out_len.max(CMD_OUT_LEN)];
        match Self::command(&mut fw, input) {
            Ok((bit, width, id, body)) => {
                if !body.is_empty() {
                    let n = body.len().min(out.len());
                    out[..n].copy_from_slice(&body[..n]);
                    out[0] = 0;
                }
                if width != 0 {
                    write_bits_be(&mut out, bit, width, id);
                }
            }
            Err(status) => out[0] = status,
        }
        Ok(out)
    }

    /// A send WQE: control, Ethernet segment, an optional inline trailer
    /// segment and one data segment. The trailer goes back on the frame
    /// (`INSERT_TRAILER`), the Ethernet segment's metadata into `reg_a`,
    /// and the frame through the TX tables.
    fn post_send(&self, wqe: &[u8], data: &[u8]) -> Result<(), i32> {
        if wqe.len() < 48 || wqe[3] != MLX5_OPCODE_SEND {
            return Err(errno_einval());
        }
        let ds = usize::from(wqe[7] & 0x3f);
        if ds * 16 != wqe.len() {
            return Err(errno_einval());
        }
        let be32 = |at: usize| {
            wqe.get(at..at + 4)
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
                .ok_or(errno_einval())
        };
        let meta = be32(24)?;
        let trailer_flags = be32(28)?;
        let mut at = 32;
        let mut trailer = Vec::new();
        let bc = be32(32)?;
        if bc & MLX5_INLINE_SEG != 0 {
            let n = (bc & !MLX5_INLINE_SEG) as usize;
            trailer.extend_from_slice(wqe.get(36..36 + n).ok_or(errno_einval())?);
            at += (4 + n).div_ceil(16) * 16;
        }
        let len = be32(at)? as usize;
        let mut f = data.get(..len).ok_or(errno_einval())?.to_vec();
        if trailer_flags & MLX5_ETH_WQE_INSERT_TRAILER != 0 {
            let Some((l2, v6, _, _)) = l3(&f) else {
                return Err(errno_einval());
            };
            f.extend_from_slice(&trailer);
            adjust_len(&mut f, l2, v6, trailer.len() as isize);
        }
        let mut fw = self.fw.lock();
        let mut regs = Regs {
            reg_a: meta,
            ..Regs::default()
        };
        if Self::walk(&mut fw, MLX5_FLOW_TABLE_TYPE_NIC_TX, &mut f, &mut regs) != Verdict::Dropped {
            fw.wire.push(f);
        }
        Ok(())
    }

    /// An ACCESS_ASO WQE on an IPsec object: apply the bitwise update to
    /// the 64-bit word at its dword offset, then read the context back.
    fn post_aso(&self, wqe: &[u8], ctx: &mut [u8; ASO_CTX_LEN]) -> Result<(), i32> {
        if wqe.len() != ASO_WQE_LEN
            || wqe[3] != MLX5_OPCODE_ACCESS_ASO
            || wqe[0] != MLX5_ACCESS_ASO_OPC_MOD_IPSEC
            || wqe[7] != 4
            || wqe[11] != MLX5_WQE_CTRL_CQ_UPDATE
        {
            return Err(errno_einval());
        }
        let mut w = [0u8; ASO_WQE_LEN];
        w.copy_from_slice(wqe);
        let id = u32::from_be_bytes([wqe[12], wqe[13], wqe[14], wqe[15]]);
        let a = &wqe[16..];
        let mut fw = self.fw.lock();
        fw.aso_wqes.push(w);
        let o = fw.objs.get_mut(&id).ok_or(errno_einval())?;
        let mask = u64::from_be_bytes(a[40..48].try_into().unwrap_or([0; 8]));
        if mask != 0 {
            let data = u64::from_be_bytes(a[32..40].try_into().unwrap_or([0; 8]));
            let at = usize::from(a[15]) * 4;
            if at + 8 > ASO_CTX_LEN {
                return Err(errno_einval());
            }
            let old = u64::from_be_bytes(o.aso[at..at + 8].try_into().unwrap_or([0; 8]));
            let new = (old & !mask) | (data & mask);
            o.aso[at..at + 8].copy_from_slice(&new.to_be_bytes());
        }
        if u32::from_be_bytes([a[4], a[5], a[6], a[7]]) & ASO_CTRL_READ_EN != 0 {
            *ctx = o.aso;
        }
        Ok(())
    }
}

fn errno_einval() -> i32 {
    narf_lib::errno::EINVAL as i32
}
