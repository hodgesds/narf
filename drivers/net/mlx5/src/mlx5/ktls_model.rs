// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): include/linux/mlx5/mlx5_ifc.h,
//   include/linux/mlx5/device.h, include/linux/mlx5/qp.h,
//   drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_tx.c,
//   drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_rx.c
// Linux kernel credits: see LICENSES.md.

//! A firmware and datapath model of a kTLS-capable ConnectX, for the
//! kTLS kernel tests: the [`KtlsHw`] the driver in [`super::ktls`] talks
//! to.
//!
//! Commands: `CREATE`/`DESTROY_GENERAL_OBJECT` (TLS encryption keys),
//! `CREATE`/`DESTROY_TIS` and `_TIR`, parsed from their `mlx5_ifc` layouts
//! and refused with the PRM's status codes when malformed. WQEs: static
//! parameters (UMR), progress parameters (`SET_PSV`), fence NOPs, `DUMP`,
//! TLS sends and `GET_PSV`, checked against their segment counts.
//!
//! TX: a TIS's record tracker encrypts the plaintext records of its sends
//! as they stream through, the tag once the record's data is complete;
//! DUMP bytes advance it without output. RX: a TIR's tracker decrypts
//! in-sequence segments in place (`CQE_TLS_OFFLOAD_DECRYPTED`), searches
//! for a record header after a gap and reports the segment holding one
//! (`CQE_TLS_OFFLOAD_RESYNC`), follows the records from there while
//! software confirms it (tracker TRACKING, auth NO_OFFLOAD in `GET_PSV`),
//! and resumes at the next record boundary once static parameters name
//! that header. Tags are not checked on RX.
//!
//! Key material lives in `Zeroizing` buffers and goes with the
//! `DESTROY_GENERAL_OBJECT` / `DESTROY_TIS` / `DESTROY_TIR` that releases
//! it; [`Mlx5KtlsModel::objects`] lets a test prove nothing is left.

use super::bit_field::read_bits_be;
use super::ktls::*;
use alloc::{collections::BTreeMap, sync::Arc, vec, vec::Vec};
use core::fmt;
use narf_lib::{errno, sync::IrqSafeSpinLock};
use narf_net::ktls::{
    cipher_desc, RecordCipher, Zeroizing, TLS_1_2_VERSION, TLS_CIPHER_AES_GCM_128,
    TLS_CIPHER_AES_GCM_256, TLS_HEADER_SIZE,
};

const EINVAL: i32 = errno::EINVAL as i32;
const EIO: i32 = errno::EIO as i32;

/// Header and explicit nonce.
const PRE: usize = TLS_HEADER_SIZE + 8;
const TAG: usize = 16;

// Command status codes (`MLX5_CMD_STAT_*`).
const STAT_BAD_OP: u8 = 0x2;
const STAT_BAD_PARAM: u8 = 0x3;
const STAT_BAD_RES: u8 = 0x5;
const STAT_BAD_INP_LEN: u8 = 0x50;

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn record_len(hdr: &[u8]) -> usize {
    TLS_HEADER_SIZE + usize::from(u16::from_be_bytes([hdr[3], hdr[4]]))
}

fn is_header(b: &[u8]) -> bool {
    b.len() >= TLS_HEADER_SIZE
        && (20..=23).contains(&b[0])
        && b[1] == 3
        && b[2] == 3
        && record_len(b) >= PRE + TAG
        && record_len(b) <= TLS_HEADER_SIZE + 16384 + 256
}

/// A TLS 1.2 AES-GCM record cipher for one record: explicit nonce `nonce`,
/// sequence number `sn`.
fn cipher(key: &[u8], salt: &[u8; 4], nonce: &[u8], sn: u64) -> Result<RecordCipher, i32> {
    let ct = match key.len() {
        16 => TLS_CIPHER_AES_GCM_128,
        32 => TLS_CIPHER_AES_GCM_256,
        _ => return Err(EINVAL),
    };
    let d = cipher_desc(ct).ok_or(EINVAL)?;
    let mut info = Zeroizing::new(Vec::with_capacity(d.info_len));
    info.extend_from_slice(&TLS_1_2_VERSION.to_ne_bytes());
    info.extend_from_slice(&ct.to_ne_bytes());
    info.extend_from_slice(nonce);
    info.extend_from_slice(key);
    info.extend_from_slice(salt);
    info.extend_from_slice(&sn.to_be_bytes());
    RecordCipher::new(d, &info)
}

/// The ciphertext of `rec[PRE..]` (data bytes, no tag): the GCM keystream
/// at their offsets XORed in.
fn ct_prefix(key: &[u8], salt: &[u8; 4], rec: &[u8]) -> Result<Zeroizing<Vec<u8>>, i32> {
    let c = cipher(key, salt, &rec[TLS_HEADER_SIZE..PRE], 0)?;
    let mut probe = Zeroizing::new(rec[..PRE].to_vec());
    probe.resize(rec.len() + TAG, 0);
    let ks = c.keystream(&probe)?;
    let mut out = Zeroizing::new(rec[PRE..].to_vec());
    for (o, k) in out.iter_mut().zip(ks.iter()) {
        *o ^= k;
    }
    Ok(out)
}

/// The data ciphertext and tag of the whole record `rec` (plaintext data,
/// placeholder tag) under sequence number `sn`.
fn seal(key: &[u8], salt: &[u8; 4], rec: &[u8], sn: u64) -> Result<Vec<u8>, i32> {
    let mut c = cipher(key, salt, &rec[TLS_HEADER_SIZE..PRE], sn)?;
    let s = c.seal(rec[0], &rec[PRE..rec.len() - TAG])?;
    Ok(s.wire[PRE..].to_vec())
}

/// One WQE the model executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Posted {
    pub sq: KtlsSq,
    pub opcode: u8,
    pub opmod: u8,
    pub fence: bool,
    /// The TIS / TIR the WQE names (control segment or parameters).
    pub objn: u32,
    /// Payload bytes (send, DUMP).
    pub bytes: usize,
}

/// The record a TIS is in the middle of.
struct TxCur {
    sn: u64,
    /// Plaintext bytes of the record so far.
    bytes: Zeroizing<Vec<u8>>,
}

/// A TIS's state. The static parameters are kept with their salt moved
/// out to `salt`, which is scrubbed when the TIS goes.
struct TxHw {
    sp: Option<StaticParams>,
    salt: Zeroizing<[u8; 4]>,
    next_sn: u64,
    cur: Option<TxCur>,
}

impl Default for TxHw {
    fn default() -> Self {
        Self {
            sp: None,
            salt: Zeroizing::new([0; 4]),
            next_sn: 0,
            cur: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RxState {
    /// Decrypting in sequence; the next byte is `expected`.
    Offload { expected: u32 },
    /// Lost: looking for a record header.
    Searching,
    /// Following the records from the header at `h`, which software has
    /// not confirmed: `next` is the next boundary, `seen` the end of the
    /// contiguous bytes.
    Tracking { h: u32, next: u32, seen: u32 },
    /// Confirmed: offload resumes at the boundary `next`.
    Resume { next: u32 },
}

/// A TIR's state; the salt as for [`TxHw`].
struct RxHw {
    sp: Option<StaticParams>,
    salt: Zeroizing<[u8; 4]>,
    state: RxState,
    /// Header and explicit nonce of the record being decrypted.
    hdr: Vec<u8>,
    /// Bytes of that record consumed.
    off: usize,
}

impl RxHw {
    fn new() -> Self {
        Self {
            sp: None,
            salt: Zeroizing::new([0; 4]),
            state: RxState::Searching,
            hdr: Vec::new(),
            off: 0,
        }
    }

    fn progress(&self) -> ProgressParams {
        let (tracker, auth, next, hw_resync) = match self.state {
            RxState::Offload { expected } => {
                (TRACKER_STATE_TRACKING, AUTH_STATE_OFFLOAD, expected, 0)
            }
            RxState::Searching => (TRACKER_STATE_SEARCHING, AUTH_STATE_NO_OFFLOAD, 0, 0),
            RxState::Tracking { h, next, .. } => {
                (TRACKER_STATE_TRACKING, AUTH_STATE_NO_OFFLOAD, next, h)
            }
            RxState::Resume { next } => (TRACKER_STATE_TRACKING, AUTH_STATE_OFFLOAD, next, 0),
        };
        ProgressParams {
            next_record_tcp_sn: next,
            hw_resync_tcp_sn: hw_resync,
            record_tracker_state: tracker,
            auth_state: auth,
            hw_offset_record_number: 0,
        }
    }

    fn restart_record(&mut self) {
        self.hdr.clear();
        self.off = 0;
    }

    /// Run `payload` through the record tracker; decrypt the data bytes
    /// in place when `write`. `Err` when the stream stops parsing.
    fn records(
        &mut self,
        key: &[u8],
        salt: &[u8; 4],
        payload: &mut [u8],
        write: bool,
    ) -> Result<(), i32> {
        let mut at = 0;
        while at < payload.len() {
            if self.off < PRE {
                let n = (PRE - self.off).min(payload.len() - at);
                self.hdr.extend_from_slice(&payload[at..at + n]);
                self.off += n;
                at += n;
                if self.hdr.len() >= TLS_HEADER_SIZE && !is_header(&self.hdr) {
                    return Err(EIO);
                }
                continue;
            }
            let len = record_len(&self.hdr);
            let n = (len - self.off).min(payload.len() - at);
            let (lo, hi) = (self.off, (self.off + n).min(len - TAG));
            if write && lo < hi {
                let mut probe = Zeroizing::new(self.hdr[..PRE].to_vec());
                probe.resize(hi, 0);
                let ks = ct_prefix(key, salt, &probe)?;
                for i in lo..hi {
                    payload[at + i - self.off] ^= ks[i - PRE];
                }
            }
            self.off += n;
            at += n;
            if self.off == len {
                self.restart_record();
            }
        }
        Ok(())
    }

    /// Follow record lengths from `next` through the contiguous segment
    /// `[seq, seq + payload.len())`; `None` when a header is cut by the
    /// segment's end (the thread is lost).
    fn follow(mut next: u32, seq: u32, payload: &[u8]) -> Option<u32> {
        let end = seq.wrapping_add(payload.len() as u32);
        while !before(next, seq) && before(next, end) {
            let off = next.wrapping_sub(seq) as usize;
            let h = payload.get(off..off + TLS_HEADER_SIZE)?;
            if !is_header(h) {
                return None;
            }
            next = next.wrapping_add(record_len(h) as u32);
        }
        Some(next)
    }

    /// Searching: a record header in this segment becomes the candidate
    /// (`CQE_TLS_OFFLOAD_RESYNC`).
    fn search(&mut self, seq: u32, payload: &[u8]) -> u8 {
        self.state = RxState::Searching;
        let Some(i) = (0..payload.len().saturating_sub(TLS_HEADER_SIZE - 1))
            .find(|&i| payload[i] == 23 && is_header(&payload[i..]))
        else {
            return CQE_TLS_OFFLOAD_NOT_DECRYPTED;
        };
        let h = seq.wrapping_add(i as u32);
        match Self::follow(h, seq, payload) {
            Some(next) => {
                self.state = RxState::Tracking {
                    h,
                    next,
                    seen: seq.wrapping_add(payload.len() as u32),
                };
                CQE_TLS_OFFLOAD_RESYNC
            }
            None => CQE_TLS_OFFLOAD_NOT_DECRYPTED,
        }
    }

    fn receive(
        &mut self,
        key: &[u8],
        salt: &[u8; 4],
        seq: u32,
        payload: &mut [u8],
        lost: &mut u32,
    ) -> u8 {
        let end = seq.wrapping_add(payload.len() as u32);
        match self.state {
            RxState::Offload { expected } if expected == seq => {
                // Decrypt into a copy: a segment that stops parsing leaves
                // untouched, flagged as an error.
                let mut out = Zeroizing::new(payload.to_vec());
                if self.records(key, salt, &mut out, true).is_err() {
                    self.restart_record();
                    self.state = RxState::Searching;
                    return CQE_TLS_OFFLOAD_ERROR;
                }
                payload.copy_from_slice(&out);
                self.state = RxState::Offload { expected: end };
                CQE_TLS_OFFLOAD_DECRYPTED
            }
            RxState::Offload { expected } if before(seq, expected) => CQE_TLS_OFFLOAD_NOT_DECRYPTED,
            RxState::Offload { .. } => {
                *lost += 1;
                self.restart_record();
                self.search(seq, payload)
            }
            RxState::Searching => self.search(seq, payload),
            RxState::Tracking { h, next, seen } if seen == seq => {
                match Self::follow(next, seq, payload) {
                    Some(next) => self.state = RxState::Tracking { h, next, seen: end },
                    None => self.state = RxState::Searching,
                }
                CQE_TLS_OFFLOAD_NOT_DECRYPTED
            }
            RxState::Tracking { seen, .. } if before(seq, seen) => CQE_TLS_OFFLOAD_NOT_DECRYPTED,
            RxState::Tracking { .. } => self.search(seq, payload),
            RxState::Resume { next } if next == seq => {
                self.restart_record();
                self.state = RxState::Offload { expected: seq };
                self.receive(key, salt, seq, payload, lost)
            }
            RxState::Resume { next } if before(seq, next) && before(next, end) => {
                // The boundary is inside this segment: follow the record
                // from there; decryption starts with the next segment.
                self.restart_record();
                let off = next.wrapping_sub(seq) as usize;
                if self.records(key, salt, &mut payload[off..], false).is_err() {
                    self.restart_record();
                    self.state = RxState::Searching;
                } else {
                    self.state = RxState::Offload { expected: end };
                }
                CQE_TLS_OFFLOAD_NOT_DECRYPTED
            }
            RxState::Resume { next } if !before(next, end) => CQE_TLS_OFFLOAD_NOT_DECRYPTED,
            RxState::Resume { .. } => self.search(seq, payload),
        }
    }
}

struct Fw {
    next_id: u32,
    /// TLS DEKs by object id.
    deks: BTreeMap<u32, Zeroizing<Vec<u8>>>,
    /// TIS number → `tls_en`.
    tis: BTreeMap<u32, bool>,
    /// TIR number → (`tls_en`, indirect table).
    tir: BTreeMap<u32, (bool, u32)>,
    tx: BTreeMap<u32, TxHw>,
    rx: BTreeMap<u32, RxHw>,
    posted: Vec<Posted>,
    fail: Option<(u16, u8)>,
    lost: u32,
}

/// The kTLS firmware / datapath model.
pub struct Mlx5KtlsModel {
    fw: IrqSafeSpinLock<Fw>,
}

impl fmt::Debug for Mlx5KtlsModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (deks, tis, tir) = self.objects();
        f.debug_struct("Mlx5KtlsModel")
            .field("deks", &deks)
            .field("tis", &tis)
            .field("tir", &tir)
            .finish_non_exhaustive()
    }
}

impl Mlx5KtlsModel {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            fw: IrqSafeSpinLock::new(Fw {
                next_id: 0x10,
                deks: BTreeMap::new(),
                tis: BTreeMap::new(),
                tir: BTreeMap::new(),
                tx: BTreeMap::new(),
                rx: BTreeMap::new(),
                posted: Vec::new(),
                fail: None,
                lost: 0,
            }),
        })
    }

    /// Fail the next command with `opcode` with `status`.
    pub fn fail_next(&self, opcode: u16, status: u8) {
        self.fw.lock().fail = Some((opcode, status));
    }

    /// Live DEKs, TISes and TIRs.
    pub fn objects(&self) -> (usize, usize, usize) {
        let fw = self.fw.lock();
        (fw.deks.len(), fw.tis.len(), fw.tir.len())
    }

    /// Whether TIS `tisn` exists with `tls_en`.
    pub fn tis_tls(&self, tisn: u32) -> bool {
        self.fw.lock().tis.get(&tisn).copied().unwrap_or(false)
    }

    /// TIR `tirn`'s `tls_en` and indirect table.
    pub fn tir(&self, tirn: u32) -> Option<(bool, u32)> {
        self.fw.lock().tir.get(&tirn).copied()
    }

    /// The WQEs executed so far, oldest first; clears the log.
    pub fn take_posted(&self) -> Vec<Posted> {
        core::mem::take(&mut self.fw.lock().posted)
    }

    /// RX segments that arrived out of sequence.
    pub fn lost(&self) -> u32 {
        self.fw.lock().lost
    }

    /// TIR `tirn`'s tracker, as `GET_PSV` reads it.
    pub fn rx_progress(&self, tirn: u32) -> Option<ProgressParams> {
        self.fw.lock().rx.get(&tirn).map(RxHw::progress)
    }

    /// A segment of TIR `tirn`'s flow arrives at TCP sequence `seq`:
    /// decrypt what the tracker can in place and return the completion's
    /// TLS field.
    pub fn receive(&self, tirn: u32, seq: u32, payload: &mut [u8]) -> u8 {
        let mut fw = self.fw.lock();
        let Fw { rx, deks, lost, .. } = &mut *fw;
        let Some(hw) = rx.get_mut(&tirn) else {
            return CQE_TLS_OFFLOAD_NOT_DECRYPTED;
        };
        let Some(sp) = hw.sp else {
            return CQE_TLS_OFFLOAD_NOT_DECRYPTED;
        };
        let Some(key) = deks.get(&sp.dek_index) else {
            return CQE_TLS_OFFLOAD_ERROR;
        };
        let salt = hw.salt.clone();
        hw.receive(key, &salt, seq, payload, lost)
    }

    fn command(fw: &mut Fw, input: &[u8]) -> Result<(usize, usize, u32), u8> {
        if input.len() < 8 {
            return Err(STAT_BAD_INP_LEN);
        }
        let opcode = read_bits_be(input, 0, 16) as u16;
        if let Some((op, st)) = fw.fail {
            if op == opcode {
                fw.fail = None;
                return Err(st);
            }
        }
        let need = |n: usize| {
            if input.len() < n {
                Err(STAT_BAD_INP_LEN)
            } else {
                Ok(())
            }
        };
        let obj_type = || read_bits_be(input, OBJ_HDR_OBJ_TYPE, 16) as u16;
        match opcode {
            MLX5_CMD_OP_CREATE_GENERAL_OBJECT => {
                need(CREATE_ENCRYPTION_KEY_IN_LEN)?;
                if obj_type() != MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY
                    || read_bits_be(input, DEK_OBJ + DEK_KEY_PURPOSE, 4)
                        != u64::from(MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_TLS)
                {
                    return Err(STAT_BAD_PARAM);
                }
                let at = DEK_OBJ / 8 + DEK_KEY_BYTE;
                let key = match read_bits_be(input, DEK_OBJ + DEK_KEY_SIZE, 4) as u8 {
                    MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_128 => {
                        // The high half of a 128-bit key is reserved.
                        if input[at..at + 16].iter().any(|&b| b != 0) {
                            return Err(STAT_BAD_PARAM);
                        }
                        &input[at + 16..at + 32]
                    }
                    MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_KEY_SIZE_256 => &input[at..at + 32],
                    _ => return Err(STAT_BAD_PARAM),
                };
                let id = fw.next_id;
                fw.next_id += 1;
                fw.deks.insert(id, Zeroizing::new(key.to_vec()));
                Ok((OBJ_HDR_OBJ_ID, 32, id))
            }
            MLX5_CMD_OP_DESTROY_GENERAL_OBJECT => {
                need(GENERAL_OBJ_HDR_LEN)?;
                if obj_type() != MLX5_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY {
                    return Err(STAT_BAD_PARAM);
                }
                let id = read_bits_be(input, OBJ_HDR_OBJ_ID, 32) as u32;
                fw.deks.remove(&id).ok_or(STAT_BAD_RES)?;
                Ok((OBJ_HDR_OBJ_ID, 32, id))
            }
            MLX5_CMD_OP_CREATE_TIS => {
                need(CREATE_TIS_IN_LEN)?;
                let id = fw.next_id;
                fw.next_id += 1;
                fw.tis
                    .insert(id, read_bits_be(input, CMD_CTX + TISC_TLS_EN, 1) != 0);
                Ok((OUT_OBJN, 24, id))
            }
            MLX5_CMD_OP_CREATE_TIR => {
                need(CREATE_TIR_IN_LEN)?;
                let id = fw.next_id;
                fw.next_id += 1;
                let tls = read_bits_be(input, CMD_CTX + TIRC_TLS_EN, 1) != 0;
                let rqt = read_bits_be(input, CMD_CTX + TIRC_INDIRECT_TABLE, 24) as u32;
                fw.tir.insert(id, (tls, rqt));
                Ok((OUT_OBJN, 24, id))
            }
            MLX5_CMD_OP_DESTROY_TIS => {
                need(CMD_OUT_LEN)?;
                let n = read_bits_be(input, OUT_OBJN, 24) as u32;
                fw.tis.remove(&n).ok_or(STAT_BAD_RES)?;
                fw.tx.remove(&n);
                Ok((OUT_OBJN, 24, 0))
            }
            MLX5_CMD_OP_DESTROY_TIR => {
                need(CMD_OUT_LEN)?;
                let n = read_bits_be(input, OUT_OBJN, 24) as u32;
                fw.tir.remove(&n).ok_or(STAT_BAD_RES)?;
                fw.rx.remove(&n);
                Ok((OUT_OBJN, 24, 0))
            }
            _ => Err(STAT_BAD_OP),
        }
    }

    fn tx_bytes(fw: &mut Fw, tisn: u32, payload: &mut [u8], write: bool) -> Result<(), i32> {
        let Fw { tx, deks, tis, .. } = fw;
        if !tis.get(&tisn).copied().unwrap_or(false) {
            return Err(EINVAL);
        }
        let hw = tx.get_mut(&tisn).ok_or(EINVAL)?;
        let sp = hw.sp.ok_or(EINVAL)?;
        let key = deks.get(&sp.dek_index).ok_or(EINVAL)?;
        let salt = &hw.salt.clone();
        let mut at = 0;
        while at < payload.len() {
            let next_sn = hw.next_sn;
            let cur = hw.cur.get_or_insert_with(|| TxCur {
                sn: next_sn,
                bytes: Zeroizing::new(Vec::new()),
            });
            let have = cur.bytes.len();
            if have < TLS_HEADER_SIZE {
                let n = (TLS_HEADER_SIZE - have).min(payload.len() - at);
                cur.bytes.extend_from_slice(&payload[at..at + n]);
                at += n;
                if cur.bytes.len() == TLS_HEADER_SIZE && !is_header(&cur.bytes) {
                    hw.cur = None;
                    return Err(EIO);
                }
                continue;
            }
            let len = record_len(&cur.bytes);
            let n = (len - have).min(payload.len() - at);
            cur.bytes.extend_from_slice(&payload[at..at + n]);
            if write {
                let ct = if cur.bytes.len() > len - TAG {
                    // Into the tag: the data is complete.
                    let mut full = Zeroizing::new(cur.bytes.to_vec());
                    full.resize(len, 0);
                    seal(key, salt, &full, cur.sn)?
                } else if cur.bytes.len() > PRE {
                    ct_prefix(key, salt, &cur.bytes)?.to_vec()
                } else {
                    Vec::new()
                };
                for i in have.max(PRE)..have + n {
                    payload[at + i - have] = ct[i - PRE];
                }
            }
            at += n;
            if cur.bytes.len() == len {
                hw.next_sn = cur.sn.wrapping_add(1);
                hw.cur = None;
            }
        }
        Ok(())
    }

    fn wqe(fw: &mut Fw, sq: KtlsSq, wqe: &[u8], data: &mut [u8]) -> Result<Posted, i32> {
        let c = Ctrl::decode(wqe).ok_or(EINVAL)?;
        let mut p = Posted {
            sq,
            opcode: c.opcode,
            opmod: c.opmod,
            fence: c.fm_ce_se & MLX5_FENCE_MODE_INITIATOR_SMALL != 0,
            objn: c.tis_tir_num >> 8,
            bytes: 0,
        };
        match (sq, c.opcode, c.opmod) {
            (KtlsSq::Tx, MLX5_OPCODE_UMR, MLX5_OPC_MOD_TLS_TIS_STATIC_PARAMS)
            | (KtlsSq::Icosq, MLX5_OPCODE_UMR, MLX5_OPC_MOD_TLS_TIR_STATIC_PARAMS) => {
                if wqe.len() != STATIC_PARAMS_WQE_LEN
                    || wqe[16] & MLX5_UMR_INLINE == 0
                    || u16::from_be_bytes([wqe[22], wqe[23]]) as usize != TLS_STATIC_PARAMS_LEN / 16
                {
                    return Err(EINVAL);
                }
                let mut sp = StaticParams::decode(&wqe[STATIC_PARAMS_OFF..]).ok_or(EINVAL)?;
                let salt = Zeroizing::new(sp.gcm_iv);
                sp.gcm_iv = [0; 4];
                if !fw.deks.contains_key(&sp.dek_index) {
                    return Err(EINVAL);
                }
                if sq == KtlsSq::Tx {
                    if !fw.tis.get(&p.objn).copied().unwrap_or(false) {
                        return Err(EINVAL);
                    }
                    let hw = fw.tx.entry(p.objn).or_default();
                    hw.sp = Some(sp);
                    hw.salt = salt;
                } else {
                    if !fw.tir.get(&p.objn).is_some_and(|t| t.0) {
                        return Err(EINVAL);
                    }
                    let hw = fw.rx.entry(p.objn).or_insert_with(RxHw::new);
                    if let RxState::Tracking { h, next, .. } = hw.state {
                        if sp.resync_tcp_sn == h {
                            hw.state = RxState::Resume { next };
                        }
                    }
                    hw.sp = Some(sp);
                    hw.salt = salt;
                }
            }
            (KtlsSq::Tx, MLX5_OPCODE_SET_PSV, MLX5_OPC_MOD_TLS_TIS_PROGRESS_PARAMS)
            | (KtlsSq::Icosq, MLX5_OPCODE_SET_PSV, MLX5_OPC_MOD_TLS_TIR_PROGRESS_PARAMS) => {
                if wqe.len() != PROGRESS_PARAMS_WQE_LEN {
                    return Err(EINVAL);
                }
                p.objn = be32(wqe, 16);
                let pp = ProgressParams::decode(&wqe[20..]).ok_or(EINVAL)?;
                if pp.record_tracker_state != TRACKER_STATE_START {
                    return Err(EINVAL);
                }
                if sq == KtlsSq::Tx {
                    let hw = fw.tx.get_mut(&p.objn).ok_or(EINVAL)?;
                    let sp = hw.sp.ok_or(EINVAL)?;
                    hw.next_sn = u64::from_be_bytes(sp.initial_record_number);
                    hw.cur = None;
                } else {
                    let hw = fw.rx.get_mut(&p.objn).ok_or(EINVAL)?;
                    hw.restart_record();
                    hw.state = RxState::Offload {
                        expected: pp.next_record_tcp_sn,
                    };
                }
            }
            (_, MLX5_OPCODE_NOP, 0) => {}
            (KtlsSq::Tx, MLX5_OPCODE_DUMP, 0) => {
                if wqe.len() != DUMP_WQE_LEN || be32(wqe, 16) as usize != data.len() {
                    return Err(EINVAL);
                }
                p.bytes = data.len();
                Self::tx_bytes(fw, p.objn, data, false)?;
            }
            (KtlsSq::Tx, MLX5_OPCODE_SEND, 0) => {
                if wqe.len() != SEND_WQE_LEN || be32(wqe, 32) as usize != data.len() {
                    return Err(EINVAL);
                }
                p.bytes = data.len();
                if p.objn != 0 {
                    Self::tx_bytes(fw, p.objn, data, true)?;
                }
            }
            (KtlsSq::Icosq, MLX5_OPCODE_GET_PSV, MLX5_OPC_MOD_TLS_TIR_PROGRESS_PARAMS) => {
                if wqe.len() != GET_PSV_WQE_LEN
                    || wqe[16 + 19] != 1 << 4
                    || data.len() < TLS_PROGRESS_PARAMS_LEN
                {
                    return Err(EINVAL);
                }
                p.objn = be32(wqe, 16 + 32);
                let hw = fw.rx.get(&p.objn).ok_or(EINVAL)?;
                hw.progress().encode(data);
            }
            _ => return Err(EINVAL),
        }
        Ok(p)
    }
}

impl KtlsHw for Mlx5KtlsModel {
    fn exec(&self, input: &[u8], out_len: usize) -> Result<Vec<u8>, i32> {
        let mut out = vec![0u8; out_len.max(CMD_OUT_LEN)];
        let mut fw = self.fw.lock();
        match Self::command(&mut fw, input) {
            Ok((bit, width, id)) => {
                super::bit_field::write_bits_be(&mut out, bit, width, u64::from(id));
            }
            Err(status) => out[0] = status,
        }
        Ok(out)
    }

    fn post(&self, sq: KtlsSq, wqe: &[u8], data: &mut [u8]) -> Result<(), i32> {
        let mut fw = self.fw.lock();
        let p = Self::wqe(&mut fw, sq, wqe, data)?;
        fw.posted.push(p);
        Ok(())
    }
}
