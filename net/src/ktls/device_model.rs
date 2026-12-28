// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/tls/tls_device.c, include/net/tls.h,
//   drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_tx.c,
//   drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_rx.c
// Linux kernel credits: see LICENSES.md.

//! A software model of a kTLS-offloading NIC, for the kernel tests.
//!
//! [`TxEngine`] encrypts a TLS 1.2 AES-GCM stream as a device does: in
//! TCP order, carrying its record state from segment to segment, and on an
//! out-of-order (retransmitted) segment fetching the record's earlier
//! bytes from the core ([`TlsDevCtx::tx_sync_info`], what a driver
//! dumps to the hardware). [`RxEngine`] decrypts in place while it tracks
//! the record stream, loses track on a sequence gap, then searches for a
//! record header and asks the core to confirm it
//! ([`TlsDevCtx::rx_resync_request`]) before decrypting again.
//! [`ModelNic`] is a [`TlsDevOps`] over both, with a call log. Keys live
//! in `Zeroizing` buffers and leave with `tls_dev_del`.

use super::device::{OffloadDir, TlsDevCtx, TlsDevOps};
use super::{Zeroizing, TLS_HEADER_SIZE};
use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use narf_crypto::api::{alloc_aead_sync, AeadTfm};
use narf_lib::{errno, sync::SharedRegistryLock};

const PRE: usize = TLS_HEADER_SIZE + 8;
const TAG: usize = 16;

fn record_len(hdr: &[u8]) -> usize {
    TLS_HEADER_SIZE + usize::from(u16::from_be_bytes([hdr[3], hdr[4]]))
}

/// Key, salt and AEAD of one offloaded direction.
struct Keys {
    aead: AeadTfm,
    salt: Zeroizing<[u8; 4]>,
}

impl Keys {
    fn new(key: &[u8], salt: &[u8]) -> Result<Self, i32> {
        let mut aead = alloc_aead_sync("gcm(aes)").map_err(|_| errno::ENOENT as i32)?;
        aead.setkey(key).map_err(|_| errno::EINVAL as i32)?;
        aead.set_tag_len(TAG).map_err(|_| errno::EINVAL as i32)?;
        let mut s = Zeroizing::new([0u8; 4]);
        s.copy_from_slice(salt.get(..4).ok_or(errno::EINVAL as i32)?);
        Ok(Self { aead, salt: s })
    }

    fn iv(&self, rec: &[u8]) -> Zeroizing<[u8; 12]> {
        let mut iv = Zeroizing::new([0u8; 12]);
        iv[..4].copy_from_slice(&self.salt[..]);
        iv[4..].copy_from_slice(&rec[TLS_HEADER_SIZE..PRE]);
        iv
    }

    /// Ciphertext of the data bytes `rec[PRE..]` (a record prefix: no
    /// tag needed, GCM's keystream does not depend on the AAD).
    fn ct_prefix(&self, rec: &[u8]) -> Zeroizing<Vec<u8>> {
        let data = &rec[PRE..];
        let mut out = Zeroizing::new(
            self.aead
                .seal_sync(&self.iv(rec)[..], &[], data)
                .unwrap_or_default(),
        );
        out.truncate(data.len());
        out
    }

    /// The whole record sealed (data and tag), `rec` holding its plaintext
    /// data and a placeholder tag.
    fn seal(&self, rec: &[u8], sn: u64) -> Zeroizing<Vec<u8>> {
        let pt = &rec[PRE..rec.len() - TAG];
        let mut aad = Vec::with_capacity(13);
        aad.extend_from_slice(&sn.to_be_bytes());
        aad.extend_from_slice(&rec[..3]);
        aad.extend_from_slice(&(pt.len() as u16).to_be_bytes());
        Zeroizing::new(
            self.aead
                .seal_sync(&self.iv(rec)[..], &aad, pt)
                .unwrap_or_default(),
        )
    }
}

/// The record a TX engine is in the middle of.
struct TxCur {
    sn: u64,
    /// Plaintext bytes of the record seen so far.
    bytes: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for TxEngine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TxEngine")
            .field("expected", &self.expected)
            .field("resyncs", &self.resyncs)
            .finish_non_exhaustive()
    }
}

/// A NIC's TLS TX crypto state for one connection.
pub struct TxEngine {
    keys: Keys,
    expected: u32,
    next_sn: u64,
    cur: Option<TxCur>,
    /// Out-of-order segments handled (`tx_ooo` / resync dumps).
    pub resyncs: u32,
}

impl TxEngine {
    /// State after `tls_dev_add`: the next record is `rec_seq` and starts
    /// at TCP sequence `start_seq`.
    pub fn new(key: &[u8], salt: &[u8], rec_seq: u64, start_seq: u32) -> Result<Self, i32> {
        Ok(Self {
            keys: Keys::new(key, salt)?,
            expected: start_seq,
            next_sn: rec_seq,
            cur: None,
            resyncs: 0,
        })
    }

    /// Resynchronise on the record `rcd_sn` starting at `record_start`, of
    /// which `prefix` was sent before the next segment (DUMP + progress
    /// params).
    pub fn resync(&mut self, record_start: u32, rcd_sn: u64, prefix: &[u8]) {
        self.cur = Some(TxCur {
            sn: rcd_sn,
            bytes: Zeroizing::new(prefix.to_vec()),
        });
        self.next_sn = rcd_sn.wrapping_add(1);
        self.expected = record_start.wrapping_add(prefix.len() as u32);
        if prefix.is_empty() {
            self.cur = None;
            self.next_sn = rcd_sn;
        }
        self.resyncs += 1;
    }

    /// Encrypt the segment `[seq, seq + payload.len())` in place,
    /// resynchronising through `ctx` when it is not the next one.
    pub fn xmit(&mut self, ctx: &TlsDevCtx, seq: u32, payload: &mut [u8]) -> Result<(), i32> {
        if seq != self.expected {
            let info = ctx.tx_sync_info(seq).ok_or(errno::EIO as i32)?;
            if info.before_offload {
                // Bytes sent before offload started go out untouched.
                return Ok(());
            }
            self.resync(info.record_start, info.rcd_sn, &info.prefix);
        }
        self.encrypt(payload);
        self.expected = seq.wrapping_add(payload.len() as u32);
        Ok(())
    }

    /// Encrypt the next bytes of the stream in place.
    pub fn encrypt(&mut self, payload: &mut [u8]) {
        let mut at = 0;
        while at < payload.len() {
            let cur = self.cur.get_or_insert_with(|| TxCur {
                sn: self.next_sn,
                bytes: Zeroizing::new(Vec::new()),
            });
            let have = cur.bytes.len();
            if have < TLS_HEADER_SIZE {
                let n = (TLS_HEADER_SIZE - have).min(payload.len() - at);
                cur.bytes.extend_from_slice(&payload[at..at + n]);
                at += n;
                continue;
            }
            let len = record_len(&cur.bytes);
            let n = (len - have).min(payload.len() - at);
            cur.bytes.extend_from_slice(&payload[at..at + n]);
            let done = cur.bytes.len() == len;
            let ct = if cur.bytes.len() > len - TAG {
                // Into the tag: the data is complete, the tag computable.
                let mut full = Zeroizing::new(cur.bytes.to_vec());
                full.resize(len, 0);
                self.keys.seal(&full, cur.sn)
            } else if cur.bytes.len() > PRE {
                self.keys.ct_prefix(&cur.bytes)
            } else {
                Zeroizing::new(Vec::new())
            };
            for i in have.max(PRE)..have + n {
                payload[at + i - have] = ct[i - PRE];
            }
            at += n;
            if done {
                self.next_sn = cur.sn.wrapping_add(1);
                self.cur = None;
            }
        }
    }
}

/// A header the RX engine found after losing track, and how far it has
/// followed the record stream from there.
#[derive(Clone, Copy)]
struct Cand {
    /// TCP sequence of the header.
    h: u32,
    /// First record boundary not yet passed.
    next: u32,
    /// End of the contiguous bytes seen since `h`.
    seen: u32,
}

enum RxState {
    /// Decrypting: the next byte is `expected`.
    Sync { expected: u32 },
    /// Lost; `cand` is a header whose confirmation is pending.
    Searching { cand: Option<Cand> },
    /// Confirmed: decrypting resumes at the record starting at `next`.
    Resynced { next: u32 },
}

fn seq_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

impl core::fmt::Debug for RxEngine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RxEngine")
            .field("lost", &self.lost)
            .field("resyncs", &self.resyncs)
            .finish_non_exhaustive()
    }
}

/// A NIC's TLS RX crypto state for one connection.
pub struct RxEngine {
    keys: Keys,
    state: RxState,
    cur: Zeroizing<Vec<u8>>,
    /// Segments that arrived out of sequence.
    pub lost: u32,
    /// Resynchronisations confirmed by the core.
    pub resyncs: u32,
}

impl RxEngine {
    /// State after `tls_dev_add`: a record starts at `start_seq`.
    pub fn new(key: &[u8], salt: &[u8], _rec_seq: u64, start_seq: u32) -> Result<Self, i32> {
        Ok(Self {
            keys: Keys::new(key, salt)?,
            state: RxState::Sync {
                expected: start_seq,
            },
            cur: Zeroizing::new(Vec::new()),
            lost: 0,
            resyncs: 0,
        })
    }

    /// `tls_dev_resync` (RX): the header ending at `seq` is a record's.
    pub fn resync(&mut self, seq: u32, _rcd_sn: u64) {
        if let RxState::Searching { cand: Some(c) } = self.state {
            if c.h.wrapping_add(TLS_HEADER_SIZE as u32 - 1) == seq {
                self.state = RxState::Resynced { next: c.next };
                self.cur.clear();
                self.resyncs += 1;
            }
        }
    }

    /// A segment arrives: decrypt in place what the engine can and mark
    /// it on `ctx` (`skb->decrypted`).
    pub fn receive(&mut self, ctx: &TlsDevCtx, seq: u32, payload: &mut [u8]) {
        let end = seq.wrapping_add(payload.len() as u32);
        let start_off = match self.state {
            RxState::Sync { expected } if expected == seq => Some(0),
            // The confirmed record starts inside this segment.
            RxState::Resynced { next } if !seq_before(next, seq) && seq_before(next, end) => {
                Some(next.wrapping_sub(seq) as usize)
            }
            // Still before it.
            RxState::Resynced { next } if !seq_before(next, end) => None,
            RxState::Resynced { .. } | RxState::Sync { .. } => {
                self.lost += 1;
                self.state = RxState::Searching { cand: None };
                self.cur.clear();
                None
            }
            RxState::Searching { .. } => None,
        };
        match start_off {
            Some(off) => {
                self.decrypt(&mut payload[off..]);
                ctx.mark_decrypted(seq.wrapping_add(off as u32), (payload.len() - off) as u32);
                self.state = RxState::Sync { expected: end };
            }
            None => self.search(ctx, seq, payload),
        }
    }

    fn search(&mut self, ctx: &TlsDevCtx, seq: u32, payload: &[u8]) {
        let c = match self.state {
            RxState::Searching { cand: Some(c) } if c.seen == seq => c,
            RxState::Searching { cand: None } => {
                let Some(i) = (0..payload.len())
                    .take_while(|i| i + TLS_HEADER_SIZE <= payload.len())
                    .find(|&i| payload[i] == 23 && payload[i + 1] == 3 && payload[i + 2] == 3)
                else {
                    return;
                };
                let h = seq.wrapping_add(i as u32);
                ctx.rx_resync_request(h.wrapping_add(TLS_HEADER_SIZE as u32 - 1));
                Cand {
                    h,
                    next: h,
                    seen: seq,
                }
            }
            _ => return,
        };
        // Follow the record lengths through the contiguous bytes.
        let end = seq.wrapping_add(payload.len() as u32);
        let mut c = c;
        while !seq_before(c.next, seq)
            && !seq_before(end, c.next.wrapping_add(TLS_HEADER_SIZE as u32))
        {
            let off = c.next.wrapping_sub(seq) as usize;
            c.next = c.next.wrapping_add(record_len(&payload[off..]) as u32);
        }
        c.seen = end;
        self.state = RxState::Searching {
            // A header cut by the segment end loses the thread.
            cand: (!seq_before(c.next, end)).then_some(c),
        };
    }

    fn decrypt(&mut self, payload: &mut [u8]) {
        let mut at = 0;
        while at < payload.len() {
            let have = self.cur.len();
            if have < PRE {
                let n = (PRE - have).min(payload.len() - at);
                self.cur.extend_from_slice(&payload[at..at + n]);
                at += n;
                continue;
            }
            let len = record_len(&self.cur);
            let n = (len - have).min(payload.len() - at);
            // Data bytes decrypt with the keystream at their offset; the
            // tag passes as it is (the device authenticated it).
            let data_end = len - TAG;
            let lo = have;
            let hi = (have + n).min(data_end);
            if lo < hi {
                let mut probe = Zeroizing::new(self.cur[..PRE].to_vec());
                probe.resize(hi, 0);
                let ks = self.keys.ct_prefix(&probe);
                for i in lo..hi {
                    payload[at + i - have] ^= ks[i - PRE];
                }
            }
            self.cur.extend_from_slice(&payload[at..at + n]);
            at += n;
            if self.cur.len() == len {
                self.cur.clear();
            }
        }
    }
}

/// One call [`ModelNic`] saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    /// `tls_dev_add(ctx id, dir, start_tcp_sn)`.
    Add(u64, OffloadDir, u32),
    /// `tls_dev_del(ctx id, dir)`.
    Del(u64, OffloadDir),
    /// `tls_dev_resync(ctx id, dir, seq, rcd_sn)`.
    Resync(u64, OffloadDir, u32, u64),
}

/// A kTLS NIC in software.
pub struct ModelNic {
    /// Calls in order.
    pub calls: SharedRegistryLock<Vec<Call>>,
    tx: SharedRegistryLock<BTreeMap<u64, TxEngine>>,
    rx: SharedRegistryLock<BTreeMap<u64, RxEngine>>,
    /// Make the next `tls_dev_add` fail with this errno.
    pub fail_add: core::sync::atomic::AtomicI32,
    /// The interface to take down while the next `tls_dev_add` runs, and
    /// whether it comes up again before that returns.
    pub down_in_add: SharedRegistryLock<Option<(String, bool)>>,
}

impl core::fmt::Debug for ModelNic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModelNic").finish_non_exhaustive()
    }
}

impl ModelNic {
    /// A NIC with no offloaded connection.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: SharedRegistryLock::new(Vec::new()),
            tx: SharedRegistryLock::new(BTreeMap::new()),
            rx: SharedRegistryLock::new(BTreeMap::new()),
            fail_add: core::sync::atomic::AtomicI32::new(0),
            down_in_add: SharedRegistryLock::new(None),
        })
    }

    /// Connections holding keys (TX, RX).
    pub fn keyed(&self) -> (usize, usize) {
        (self.tx.lock().len(), self.rx.lock().len())
    }

    /// Out-of-order TX segments the engine of `ctx` resynchronised on.
    pub fn tx_resyncs(&self, ctx: &TlsDevCtx) -> u32 {
        self.tx.lock().get(&ctx.id()).map_or(0, |e| e.resyncs)
    }

    /// The wire delivers a segment of `ctx`'s connection: RX processing.
    pub fn receive(&self, ctx: &TlsDevCtx, seq: u32, payload: &mut [u8]) {
        if let Some(e) = self.rx.lock().get_mut(&ctx.id()) {
            e.receive(ctx, seq, payload);
        }
    }
}

fn split_info(info: &[u8]) -> Result<(&[u8], &[u8], u64), i32> {
    // tls12_crypto_info_aes_gcm_{128,256}: header 4, iv 8, key, salt 4,
    // rec_seq 8.
    let key_len = match info.len() {
        40 => 16,
        56 => 32,
        _ => return Err(errno::EINVAL as i32),
    };
    let key = &info[12..12 + key_len];
    let salt = &info[12 + key_len..16 + key_len];
    let mut sn = [0u8; 8];
    sn.copy_from_slice(&info[16 + key_len..24 + key_len]);
    Ok((key, salt, u64::from_be_bytes(sn)))
}

impl TlsDevOps for ModelNic {
    fn tls_dev_add(
        &self,
        _netdev: &str,
        ctx: &Arc<TlsDevCtx>,
        dir: OffloadDir,
        crypto_info: &[u8],
        start_tcp_sn: u32,
    ) -> Result<(), i32> {
        let fail = self.fail_add.swap(0, core::sync::atomic::Ordering::AcqRel);
        if fail != 0 {
            return Err(fail);
        }
        let (key, salt, sn) = split_info(crypto_info)?;
        match dir {
            OffloadDir::Tx => {
                let e = TxEngine::new(key, salt, sn, start_tcp_sn)?;
                self.tx.lock().insert(ctx.id(), e);
            }
            OffloadDir::Rx => {
                let e = RxEngine::new(key, salt, sn, start_tcp_sn)?;
                self.rx.lock().insert(ctx.id(), e);
            }
        }
        self.calls
            .lock()
            .push(Call::Add(ctx.id(), dir, start_tcp_sn));
        let down = self.down_in_add.lock().take();
        if let Some((name, up_again)) = down {
            let _ = crate::iface::try_set_link_state(&name, false);
            if up_again {
                let _ = crate::iface::try_set_link_state(&name, true);
            }
        }
        Ok(())
    }

    fn tls_dev_del(&self, _netdev: &str, ctx: &Arc<TlsDevCtx>, dir: OffloadDir) {
        match dir {
            OffloadDir::Tx => drop(self.tx.lock().remove(&ctx.id())),
            OffloadDir::Rx => drop(self.rx.lock().remove(&ctx.id())),
        }
        self.calls.lock().push(Call::Del(ctx.id(), dir));
    }

    fn tls_dev_resync(
        &self,
        _netdev: &str,
        ctx: &Arc<TlsDevCtx>,
        seq: u32,
        rcd_sn: [u8; 8],
        dir: OffloadDir,
    ) -> Result<(), i32> {
        let sn = u64::from_be_bytes(rcd_sn);
        if dir == OffloadDir::Rx {
            if let Some(e) = self.rx.lock().get_mut(&ctx.id()) {
                e.resync(seq, sn);
            }
        }
        self.calls.lock().push(Call::Resync(ctx.id(), dir, seq, sn));
        Ok(())
    }

    fn tls_dev_xmit(
        &self,
        _netdev: &str,
        ctx: &Arc<TlsDevCtx>,
        seq: u32,
        payload: &mut [u8],
    ) -> Result<(), i32> {
        let mut g = self.tx.lock();
        let e = g.get_mut(&ctx.id()).ok_or(errno::EIO as i32)?;
        e.xmit(ctx, seq, payload)
    }
}
