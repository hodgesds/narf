// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2016-2017, Mellanox Technologies. All rights reserved.
// Copyright (c) 2016-2017, Dave Watson <davejwatson@fb.com>. All rights reserved.
// Copyright (c) 2016-2017, Lance Chao <lancerchao@fb.com>. All rights reserved.
// Copyright (c) 2016, Fridolin Pokorny <fridolin.pokorny@gmail.com>. All rights reserved.
// Copyright (c) 2016, Nikos Mavrogiannopoulos <nmav@gnutls.org>. All rights reserved.
// Copyright (c) 2018, Covalent IO, Inc. http://covalent.io
// Linux sources for portions of this file:
// - net/tls/tls_sw.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/tls/tls_sw.c
//   Original authors: Mellanox Technologies, Dave Watson, Lance Chao,
//   Fridolin Pokorny, Nikos Mavrogiannopoulos, Covalent IO
//   The asynchronous AEAD path: tls_encrypt_done / tls_decrypt_done,
//   encrypt_pending / decrypt_pending accounting, in-order transmission
//   of completed records (tx_ready, tls_tx_records), async_capable, the
//   TlsDecryptError count of failed completions and
//   tls_encrypt_async_wait / tls_decrypt_async_wait.
// tls_sw.c is dual-licensed; this file takes its GPL-2.0 option.
// Modified for NARF (Rust rewrite). Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! `tls_sw`'s asynchronous crypto path.
//!
//! An AEAD on an offload engine ([`super::RecordCipher::async_capable`])
//! returns its requests before they complete. Linux then keeps encrypting
//! records into `tx_list` while earlier ones are in flight
//! (`encrypt_pending`) and transmits them strictly in submission order as
//! their completions mark them `tx_ready`; on receive it submits the
//! decryption of every data record `recvmsg` can take and waits for all
//! of them before returning (`decrypt_pending`). A failed completion
//! latches its error on the socket (`async_wait.err`, `tls_err_abort`);
//! an authentication failure also counts `TlsDecryptError`.
//!
//! NARF's crypto requests are futures ([`narf_crypto::api::CryptoFuture`]):
//! the completion "callback" is the waker the queue polls them with, which
//! the socket layer points at its readiness notification (the stand-in for
//! Linux's `tx_work`). [`TxQueue::ready`] / [`RxBatch::wait`] collect
//! completions in order.

use super::{stats, Opened, PendingOpen, PendingSeal, RecordCipher};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::task::{Context, Waker};
use narf_lib::errno;

/// Records being encrypted (`tx_list` of a `tls_sw_context_tx` whose
/// AEAD is asynchronous).
pub struct TxQueue {
    recs: VecDeque<PendingSeal>,
    /// `async_wait.err`: the first failed completion's errno (positive).
    err: i32,
    waker: Waker,
}

impl core::fmt::Debug for TxQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TxQueue")
            .field("records", &self.recs.len())
            .field("err", &self.err)
            .finish_non_exhaustive()
    }
}

impl TxQueue {
    /// An empty queue whose requests wake `waker` when they complete.
    pub fn new(waker: Waker) -> Self {
        Self {
            recs: VecDeque::new(),
            err: 0,
            waker,
        }
    }

    /// `tls_push_record` → `tls_do_encryption`: submit the encryption of
    /// one record. Returns whether its sequence number was the last one.
    /// Fails with the latched error once a completion has failed.
    pub fn submit(
        &mut self,
        cipher: &mut RecordCipher,
        content_type: u8,
        data: &[u8],
    ) -> Result<bool, i32> {
        if self.err != 0 {
            return Err(self.err);
        }
        let mut rec = cipher.seal_async(content_type, data);
        let wrapped = rec.seq_wrapped;
        // The submission itself (`crypto_aead_encrypt`): a synchronous
        // implementation completes here.
        let mut cx = Context::from_waker(&self.waker);
        let _ = rec.poll(&mut cx);
        self.recs.push_back(rec);
        Ok(wrapped)
    }

    /// `encrypt_pending`: requests not yet completed.
    pub fn pending(&mut self) -> usize {
        let mut cx = Context::from_waker(&self.waker);
        self.recs
            .iter_mut()
            .map(|r| !r.poll(&mut cx))
            .filter(|&p| p)
            .count()
    }

    /// Records queued, completed or not.
    pub fn len(&self) -> usize {
        self.recs.len()
    }

    /// No record queued.
    pub fn is_empty(&self) -> bool {
        self.recs.is_empty()
    }

    /// The latched error (`async_wait.err`), 0 when none.
    pub fn error(&self) -> i32 {
        self.err
    }

    /// `tls_tx_records`: the wire bytes of the completed records at the
    /// head of the queue, in submission order; a record completed behind
    /// an in-flight one waits for it. A failed completion latches its
    /// errno, drops every queued record and is returned (`tls_err_abort`).
    pub fn ready(&mut self) -> Result<Vec<Vec<u8>>, i32> {
        if self.err != 0 {
            return Err(self.err);
        }
        let mut cx = Context::from_waker(&self.waker);
        for r in self.recs.iter_mut() {
            let _ = r.poll(&mut cx);
        }
        let mut out = Vec::new();
        while let Some(head) = self.recs.front_mut() {
            match head.take() {
                None => break,
                Some(Ok(wire)) => {
                    out.push(wire);
                    self.recs.pop_front();
                }
                Some(Err(e)) => {
                    self.err = e;
                    self.recs.clear();
                    return Err(e);
                }
            }
        }
        Ok(out)
    }

    /// `tls_encrypt_async_wait`: wait for every request in flight, then
    /// [`TxQueue::ready`]. Spins: the engine completes from its own
    /// interrupt or polling.
    pub fn wait(&mut self) -> Result<Vec<Vec<u8>>, i32> {
        while self.err == 0 && self.pending() != 0 {
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        }
        self.ready()
    }
}

/// Decryptions submitted by one `recvmsg` (`darg.async`).
pub struct RxBatch {
    recs: VecDeque<PendingOpen>,
    waker: Waker,
}

impl core::fmt::Debug for RxBatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RxBatch")
            .field("records", &self.recs.len())
            .finish_non_exhaustive()
    }
}

/// `tls_sw_ctx_rx->async_capable` for a direction: only TLS 1.2 records
/// decrypt asynchronously (TLS 1.3 must see the content type first), and
/// only on an asynchronous AEAD.
pub fn rx_async_capable(cipher: &RecordCipher) -> bool {
    cipher.async_capable() && !cipher.prot().tls13()
}

impl RxBatch {
    /// An empty batch whose requests wake `waker`.
    pub fn new(waker: Waker) -> Self {
        Self {
            recs: VecDeque::new(),
            waker,
        }
    }

    /// `tls_do_decryption` with `darg->async`: submit the decryption of
    /// one whole record; the cipher's sequence advances now.
    pub fn submit(&mut self, cipher: &mut RecordCipher, record: &[u8]) -> Result<(), i32> {
        let mut rec = cipher.open_async(record)?;
        let mut cx = Context::from_waker(&self.waker);
        let _ = rec.poll(&mut cx);
        self.recs.push_back(rec);
        Ok(())
    }

    /// `decrypt_pending`.
    pub fn pending(&mut self) -> usize {
        let mut cx = Context::from_waker(&self.waker);
        self.recs
            .iter_mut()
            .map(|r| !r.poll(&mut cx))
            .filter(|&p| p)
            .count()
    }

    /// Records submitted.
    pub fn len(&self) -> usize {
        self.recs.len()
    }

    /// Nothing submitted.
    pub fn is_empty(&self) -> bool {
        self.recs.is_empty()
    }

    /// `tls_decrypt_async_wait`: wait for every request, then return the
    /// results in submission order. Each `EBADMSG` counts `TlsDecryptError`
    /// in namespace `ns` (`tls_decrypt_done`).
    pub fn wait(&mut self, ns: u64) -> Vec<Result<Opened, i32>> {
        while self.pending() != 0 {
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        }
        self.recs
            .drain(..)
            .map(|mut r| {
                let res = r.take().unwrap_or(Err(errno::EIO as i32));
                if res.as_ref().err() == Some(&(errno::EBADMSG as i32)) {
                    stats::inc(ns, stats::Stat::DecryptError);
                }
                res
            })
            .collect()
    }
}
