// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/tls/tls_device.c,
//   net/tls/tls_device_fallback.c, net/tls/tls_main.c, net/core/dev.c
// Linux kernel credits: see LICENSES.md.

//! Kernel tests (`net/ktls/device`) for NIC kTLS offload against the
//! software NIC of [`super::device_model`]: context add/del with the
//! feature bits, TX bytes identical to the software record layer through
//! the device, the fallback and retransmissions, RX through a lost
//! segment and the resync that follows, and teardown when the device goes.
//! Keys and records here are NARF's own test values.

use super::device::{
    self, OffloadDir, RxVerdict, TlsDevCtx, TlsFlow, NETIF_F_HW_TLS_RX, NETIF_F_HW_TLS_TX,
};
use super::device_model::{Call, ModelNic};
use super::stats::{self, Stat};
use super::{cipher_desc, RecordCipher, TLS_CIPHER_AES_GCM_128, TLS_CIPHER_AES_GCM_256};
use crate::iface;
use alloc::{string::String, sync::Arc, vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

const EOPNOTSUPP: Result<(), i32> = Err(95);
const EINVAL: Result<(), i32> = Err(22);

/// A TLS 1.x AES-GCM crypto-info struct with fixed test keys.
fn gcm_info(version: u16, cipher: u16, seq: u64) -> Vec<u8> {
    let key_len = if cipher == TLS_CIPHER_AES_GCM_256 {
        32
    } else {
        16
    };
    let mut b = Vec::new();
    b.extend_from_slice(&version.to_ne_bytes());
    b.extend_from_slice(&cipher.to_ne_bytes());
    b.extend((0..8).map(|i| 0x40 + i as u8));
    b.extend((0..key_len).map(|i| (i as u8).wrapping_mul(29) ^ 0x5c));
    b.extend_from_slice(&[0xd1, 0xd2, 0xd3, 0xd4]);
    b.extend_from_slice(&seq.to_be_bytes());
    b
}

fn send(_: &[u8], _: crate::TxMeta) -> core::result::Result<(), ()> {
    Ok(())
}

/// Register an up interface with checksum offload and the TLS feature
/// bits, with `ops` as its `tlsdev_ops` when given.
fn tls_dev(pattern: &str, ops: Option<Arc<ModelNic>>) -> (String, iface::NetIfaceSnapshot) {
    // Boot does this in `tcp_stack::init`, which the test harness skips.
    device::tls_device_init();
    let name = iface::register(pattern, [2, 0x4b, 0x54, 0x4c, 0x53, 1], send);
    iface::set_offloads(
        &name,
        crate::OffloadCapabilities {
            tx_checksum: true,
            rx_checksum: true,
            ..Default::default()
        },
    );
    if let Some(ops) = ops {
        device::set_tlsdev_ops(&name, ops);
    }
    let tls = NETIF_F_HW_TLS_TX | NETIF_F_HW_TLS_RX;
    iface::set_hw_features(&name, tls, tls);
    let _ = iface::try_set_link_state(&name, true);
    let dev = iface::lookup(&name).expect("registered");
    (name, dev)
}

fn flow() -> TlsFlow {
    let mut f = TlsFlow {
        sport: 40000,
        dport: 443,
        ..Default::default()
    };
    f.saddr[..4].copy_from_slice(&[10, 9, 8, 1]);
    f.daddr[..4].copy_from_slice(&[10, 9, 8, 2]);
    f
}

/// `tls_set_device_offload{,_rx}` checks and errnos, `tls_dev_add` /
/// `tls_dev_del` with the TX/RX feature bits, the checksum dependency of
/// `netdev_fix_features`, and the `TlsTxDevice` / `TlsCurr*Device` counts.
fn ktls_device_offload_add_del() -> TestResult {
    let model = ModelNic::new();
    let (name, dev) = tls_dev("ktlsdev%d", None);
    let ns = dev.net_ns_id;
    let info = gcm_info(0x0303, TLS_CIPHER_AES_GCM_128, 7);
    let ctx = TlsDevCtx::new(ns, flow());
    let r = (|| {
        // No tlsdev_ops: not offloadable.
        kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 1000), EOPNOTSUPP);
        kt_assert!(device::set_tlsdev_ops(&name, model.clone()));
        // Feature bit off.
        iface::set_hw_features(&name, NETIF_F_HW_TLS_TX | NETIF_F_HW_TLS_RX, 0);
        kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 1000), EOPNOTSUPP);
        kt_assert_eq!(ctx.set_rx_offload(&dev, &info, 1000), EOPNOTSUPP);
        let both = NETIF_F_HW_TLS_TX | NETIF_F_HW_TLS_RX;
        iface::set_hw_features(&name, both, both);
        kt_assert_eq!(iface::active_features(&name).unwrap_or(0) & both, both);
        // TLS 1.3 and non-GCM ciphers stay in software.
        let v13 = gcm_info(0x0304, TLS_CIPHER_AES_GCM_128, 7);
        kt_assert_eq!(ctx.set_tx_offload(&dev, &v13, 1000), EOPNOTSUPP);
        kt_assert_eq!(ctx.set_rx_offload(&dev, &v13, 1000), EOPNOTSUPP);
        let mut ccm = info.clone();
        ccm[2..4].copy_from_slice(&53u16.to_ne_bytes());
        kt_assert_eq!(ctx.set_tx_offload(&dev, &ccm, 1000), EINVAL);
        // A down device takes no new flows.
        let _ = iface::try_set_link_state(&name, false);
        kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 1000), EINVAL);
        let _ = iface::try_set_link_state(&name, true);
        // The driver's refusal is the caller's.
        model
            .fail_add
            .store(12, core::sync::atomic::Ordering::Release);
        kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 1000), Err(12));
        kt_assert!(!ctx.tx_offloaded() && ctx.netdev().is_none());
        let tx0 = stats::get(ns, Stat::TxDevice);
        let cur0 = stats::get(ns, Stat::CurrTxDevice);
        kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 1000), Ok(()));
        kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 1000), Err(17));
        kt_assert_eq!(stats::get(ns, Stat::TxDevice), tx0 + 1);
        kt_assert_eq!(stats::get(ns, Stat::CurrTxDevice), cur0 + 1);
        let rx0 = stats::get(ns, Stat::CurrRxDevice);
        kt_assert_eq!(ctx.set_rx_offload(&dev, &info, 5000), Ok(()));
        kt_assert_eq!(stats::get(ns, Stat::CurrRxDevice), rx0 + 1);
        kt_assert_eq!(
            model.calls.lock().clone(),
            vec![
                Call::Add(ctx.id(), OffloadDir::Tx, 1000),
                Call::Add(ctx.id(), OffloadDir::Rx, 5000)
            ]
        );
        kt_assert_eq!(ctx.netdev().map(|d| d.0), Some(dev.ifindex));
        // `netdev_fix_features`: no TX checksum, no TLS TX offload.
        iface::set_offloads(
            &name,
            crate::OffloadCapabilities {
                rx_checksum: true,
                ..Default::default()
            },
        );
        let active = iface::active_features(&name).unwrap_or(0);
        kt_assert_eq!(active & both, NETIF_F_HW_TLS_RX);
        ctx.cleanup_tx();
        ctx.cleanup_rx();
        kt_assert_eq!(stats::get(ns, Stat::CurrTxDevice), cur0);
        kt_assert_eq!(stats::get(ns, Stat::CurrRxDevice), rx0);
        kt_assert_eq!(model.keyed(), (0, 0));
        kt_assert!(model.calls.lock().ends_with(&[
            Call::Del(ctx.id(), OffloadDir::Tx),
            Call::Del(ctx.id(), OffloadDir::Rx)
        ]));
        kt_assert!(ctx.netdev().is_none());
        TestResult::Pass
    })();
    iface::unregister(&name);
    r
}
kernel_test_in!("net/ktls/device", ktls_device_offload_add_del);

/// Record payload lengths of the TX / RX streams.
const MSGS: &[usize] = &[1, 200, 1371, 16384, 0, 3000, 911, 64, 2048];

fn payload(i: usize, n: usize) -> Vec<u8> {
    (0..n)
        .map(|j| (j as u8).wrapping_mul(7).wrapping_add(i as u8))
        .collect()
}

/// Cut `[0, len)` into segments of `mss` bytes.
fn segments(len: usize, mss: usize) -> Vec<(usize, usize)> {
    (0..len)
        .step_by(mss)
        .map(|at| (at, mss.min(len - at)))
        .collect()
}

/// TX through the model NIC: in order, with a retransmission, through
/// another device (route change: `tls_sw_fallback`), after an ACK, and
/// before offload started. Every path puts the bytes of the software
/// record layer on the wire. Also the driver-requested TX resync.
fn ktls_device_tx_matches_software() -> TestResult {
    for cipher in [TLS_CIPHER_AES_GCM_128, TLS_CIPHER_AES_GCM_256] {
        if let Err(e) = tx_case(cipher) {
            narf_console::klog!("ktls device tx: cipher {}: {}", cipher, e);
            return TestResult::Fail(e);
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/ktls/device", ktls_device_tx_matches_software);

fn tx_case(cipher: u16) -> Result<(), &'static str> {
    let model = ModelNic::new();
    let (name, dev) = tls_dev("ktlstx%d", Some(model.clone()));
    let (other, other_dev) = tls_dev("ktlsfb%d", None);
    let r = tx_flow(cipher, &model, &dev, &other_dev);
    iface::unregister(&name);
    iface::unregister(&other);
    kt_try(model.keyed() == (0, 0), "a key outlived the device")?;
    r
}

fn kt_try(ok: bool, what: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(what)
    }
}

fn tx_flow(
    cipher: u16,
    model: &Arc<ModelNic>,
    dev: &iface::NetIfaceSnapshot,
    other: &iface::NetIfaceSnapshot,
) -> Result<(), &'static str> {
    let info = gcm_info(0x0303, cipher, u64::MAX - 3);
    let desc = cipher_desc(cipher).ok_or("desc")?;
    // The stream starts just below the 32-bit sequence wrap.
    let start: u32 = 0xffff_d000;
    let ctx = TlsDevCtx::new(dev.net_ns_id, flow());
    ctx.set_tx_offload(dev, &info, start)
        .map_err(|_| "set_tx_offload")?;
    let mut tx = RecordCipher::new(desc, &info).map_err(|_| "cipher")?;
    let mut sw = RecordCipher::new(desc, &info).map_err(|_| "cipher")?;
    let mut plain = Vec::new();
    let mut wire = Vec::new();
    let mut ends = Vec::new();
    for (i, &n) in MSGS.iter().enumerate() {
        if i == 5 {
            // The driver lost the stream: the next record resyncs it.
            ctx.tx_resync_request(0, 0);
        }
        let data = payload(i, n);
        let (rec, _) = device::tx_push(&ctx, &mut tx, 23, &data).map_err(|_| "tx_push")?;
        plain.extend_from_slice(&rec);
        wire.extend_from_slice(&sw.seal(23, &data).map_err(|_| "seal")?.wire);
        ends.push(plain.len());
    }
    kt_try(plain.len() == wire.len(), "record sizes differ")?;
    let rec5_start = start.wrapping_add(ends[4] as u32);
    kt_try(
        model.calls.lock().contains(&Call::Resync(
            ctx.id(),
            OffloadDir::Tx,
            rec5_start,
            (u64::MAX - 3).wrapping_add(5),
        )),
        "TX resync not sent at the next record",
    )?;
    kt_try(!ctx.tx_resync_pending(), "TX resync still pending")?;
    let xmit =
        |via: &iface::NetIfaceSnapshot, at: usize, n: usize| -> Result<Vec<u8>, &'static str> {
            let seq = start.wrapping_add(at as u32);
            match ctx.validate_xmit(via, seq, &plain[at..at + n]) {
                Ok(Some(out)) => Ok(out),
                Ok(None) => Err("segment passed unencrypted"),
                Err(_) => Err("segment dropped"),
            }
        };
    // In order through the device.
    let segs = segments(plain.len(), 1448);
    for &(at, n) in &segs {
        kt_try(xmit(dev, at, n)? == wire[at..at + n], "device bytes differ")?;
    }
    kt_try(model.tx_resyncs(&ctx) == 0, "in-order stream resynced")?;
    // Retransmissions: the device resyncs from the record list.
    for &k in &[3usize, 0, segs.len() - 1, 7] {
        let (at, n) = segs[k];
        kt_try(
            xmit(dev, at, n)? == wire[at..at + n],
            "retransmitted bytes differ",
        )?;
    }
    kt_try(model.tx_resyncs(&ctx) >= 3, "retransmission did not resync")?;
    // A route change: the software fallback, with another segmentation.
    for &(at, n) in &segments(plain.len(), 1000) {
        kt_try(
            xmit(other, at, n)? == wire[at..at + n],
            "fallback bytes differ",
        )?;
    }
    // Bytes from before offload started bypass the fallback.
    let early = [0x55u8; 32];
    kt_try(
        ctx.validate_xmit(other, start.wrapping_sub(32), &early) == Ok(None),
        "pre-offload segment not passed through",
    )?;
    // An ACK frees the records it covers; an acknowledged segment that
    // still shows up is dropped.
    let before_ack = ctx.tx_records();
    ctx.clean_acked(start.wrapping_add(ends[2] as u32));
    kt_try(
        ctx.tx_records() == before_ack - 4,
        "clean_acked kept records",
    )?;
    kt_try(
        ctx.tx_sync_info(start.wrapping_add(10)).is_none(),
        "acked record still listed",
    )?;
    kt_try(
        ctx.validate_xmit(other, start.wrapping_add(10), &plain[10..100])
            .is_err(),
        "acknowledged segment not dropped",
    )?;
    let (at, n) = (ends[2], ends[3] - ends[2]);
    kt_try(
        xmit(other, at, n)? == wire[at..at + n],
        "fallback after ack differs",
    )?;
    ctx.cleanup_tx();
    kt_try(ctx.tx_records() == 0, "records kept after cleanup")?;
    Ok(())
}

/// RX through the model NIC with a lost segment (driver-requested
/// resync, `TLS_OFFLOAD_SYNC_TYPE_DRIVER_REQ`): records before the loss
/// arrive decrypted, the record cut by the loss is mixed and re-encrypted,
/// records until the core confirms the device's header guess decrypt in
/// software, and records after it arrive decrypted again. Every record
/// yields its plaintext.
fn ktls_device_rx_resync_after_loss() -> TestResult {
    let model = ModelNic::new();
    let (name, dev) = tls_dev("ktlsrx%d", Some(model.clone()));
    let r = rx_flow(&model, &dev);
    iface::unregister(&name);
    match r {
        Ok(()) if model.keyed() == (0, 0) => TestResult::Pass,
        Ok(()) => TestResult::Fail("a key outlived the device"),
        Err(e) => {
            narf_console::klog!("ktls device rx: {}", e);
            TestResult::Fail(e)
        }
    }
}
kernel_test_in!("net/ktls/device", ktls_device_rx_resync_after_loss);

fn rx_flow(model: &Arc<ModelNic>, dev: &iface::NetIfaceSnapshot) -> Result<(), &'static str> {
    let info = gcm_info(0x0303, TLS_CIPHER_AES_GCM_128, 100);
    let desc = cipher_desc(TLS_CIPHER_AES_GCM_128).ok_or("desc")?;
    let start: u32 = 0xffff_e000;
    let ctx = TlsDevCtx::new(dev.net_ns_id, flow());
    ctx.set_rx_offload(dev, &info, start)
        .map_err(|_| "set_rx_offload")?;
    let ns = dev.net_ns_id;
    let resync0 = stats::get(ns, Stat::RxDeviceResync);
    // Sixteen 1000-byte records (971 data bytes each) in 1500-byte
    // segments; segment 3 is lost and arrives after segment 4.
    let mut peer = RecordCipher::new(desc, &info).map_err(|_| "cipher")?;
    let mut wire = Vec::new();
    let mut plains = Vec::new();
    for i in 0..16 {
        let p = payload(i, 971);
        wire.extend_from_slice(&peer.seal(23, &p).map_err(|_| "seal")?.wire);
        plains.push(p);
    }
    let segs = segments(wire.len(), 1500);
    let mut order: Vec<usize> = (0..segs.len()).collect();
    order.swap(3, 4);
    let mut rx = RecordCipher::new(desc, &info).map_err(|_| "cipher")?;
    let mut sock: Vec<Option<u8>> = vec![None; wire.len()];
    let mut avail = 0usize;
    let mut pos = 0usize;
    let mut verdicts = Vec::new();
    for k in order {
        let (at, n) = segs[k];
        let mut bytes = wire[at..at + n].to_vec();
        model.receive(&ctx, start.wrapping_add(at as u32), &mut bytes);
        for (i, b) in bytes.into_iter().enumerate() {
            sock[at + i].get_or_insert(b);
        }
        while avail < sock.len() && sock[avail].is_some() {
            avail += 1;
        }
        // The record layer takes every whole record now readable.
        while avail - pos >= 1000 {
            let mut rec: Vec<u8> = sock[pos..pos + 1000]
                .iter()
                .map(|b| b.unwrap_or(0))
                .collect();
            let seq = start.wrapping_add(pos as u32);
            let inq = (avail - pos) as u32;
            ctx.rx_resync_new_rec(1000, seq, rx.rec_seq(), inq);
            let (opened, v) = device::rx_record(&ctx, &mut rx, seq, &mut rec, inq)
                .map_err(|_| "record failed")?;
            kt_try(opened.data == plains[verdicts.len()], "wrong plaintext")?;
            kt_try(opened.content_type == 23, "wrong content type")?;
            verdicts.push(v);
            pos += 1000;
        }
    }
    kt_try(verdicts.len() == 16, "records missing")?;
    let d = |i: usize| verdicts[i] == RxVerdict::Decrypted;
    let e = |i: usize| verdicts[i] == RxVerdict::Encrypted;
    kt_try((0..4).all(d), "records before the loss not decrypted")?;
    kt_try(
        matches!(verdicts[4], RxVerdict::Mixed(_)),
        "record across the loss not mixed",
    )?;
    kt_try((5..8).all(e), "records in the lost window decrypted")?;
    kt_try((8..16).all(d), "records after the resync not decrypted")?;
    kt_try(
        model.calls.lock().contains(&Call::Resync(
            ctx.id(),
            OffloadDir::Rx,
            start.wrapping_add(6004),
            106,
        )),
        "RX resync not sent for the confirmed header",
    )?;
    kt_try(
        stats::get(ns, Stat::RxDeviceResync) == resync0 + 1,
        "TlsRxDeviceResync",
    )?;
    ctx.cleanup_rx();
    Ok(())
}

/// The core next-record hint (`TLS_OFFLOAD_SYNC_TYPE_CORE_NEXT_HINT`): a
/// device that decrypts nothing is told where the next record starts
/// once more records than the interval failed
/// (`TLS_DEVICE_RESYNC_NH_START_IVAL`, doubling after each hint); a record
/// already followed by more data defers the hint to the next header that
/// is the last thing queued (`resync_nh_do_now`).
fn ktls_device_rx_core_next_hint() -> TestResult {
    let model = ModelNic::new();
    let (name, dev) = tls_dev("ktlsnh%d", Some(model.clone()));
    let r = (|| {
        let info = gcm_info(0x0303, TLS_CIPHER_AES_GCM_128, 0);
        let ctx = TlsDevCtx::new(dev.net_ns_id, flow());
        kt_assert_eq!(ctx.set_rx_offload(&dev, &info, 0), Ok(()));
        ctx.set_resync_type(device::SyncType::CoreNextHint);
        let hints = |m: &ModelNic| {
            m.calls
                .lock()
                .iter()
                .filter_map(|c| match *c {
                    Call::Resync(_, OffloadDir::Rx, seq, sn) => Some((seq, sn)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        // Records of 100 bytes, each alone in the socket.
        for i in 0..4u32 {
            let sn = (i as u64).to_be_bytes();
            ctx.rx_resync_new_rec(100, i * 100, sn, 100);
            kt_assert_eq!(
                ctx.rx_decrypted(i * 100, 100, sn, 100),
                RxVerdict::Encrypted
            );
        }
        // The first failure starts counting; the third is past the start
        // interval of 2: hint at record 3.
        kt_assert_eq!(hints(&model), vec![(300, 3)]);
        // The interval is 4 now: the fifth failure, with more data queued
        // behind it, schedules the hint for a later header.
        for i in 4..9u32 {
            let sn = (i as u64).to_be_bytes();
            ctx.rx_resync_new_rec(100, i * 100, sn, 300);
            kt_assert_eq!(
                ctx.rx_decrypted(i * 100, 100, sn, 300),
                RxVerdict::Encrypted
            );
        }
        kt_assert_eq!(hints(&model), vec![(300, 3)]);
        ctx.rx_resync_new_rec(100, 900, 9u64.to_be_bytes(), 100);
        kt_assert_eq!(hints(&model), vec![(300, 3), (1000, 10)]);
        ctx.cleanup_rx();
        TestResult::Pass
    })();
    iface::unregister(&name);
    r
}
kernel_test_in!("net/ktls/device", ktls_device_rx_core_next_hint);

/// `tls_device_down`: a device that goes down (and one that is
/// unregistered) loses its contexts: the driver's TX and RX contexts are
/// deleted, TX switches to the software fallback with the same wire
/// bytes, RX is degraded (no more resyncs) and the ops leave with the
/// device.
fn ktls_device_down_and_unregister() -> TestResult {
    let model = ModelNic::new();
    let (name, dev) = tls_dev("ktlsdn%d", Some(model.clone()));
    let r = (|| {
        let info = gcm_info(0x0303, TLS_CIPHER_AES_GCM_128, 1);
        let desc = cipher_desc(TLS_CIPHER_AES_GCM_128).ok_or("desc")?;
        let ctx = TlsDevCtx::new(dev.net_ns_id, flow());
        ctx.set_tx_offload(&dev, &info, 0).map_err(|_| "tx")?;
        ctx.set_rx_offload(&dev, &info, 0).map_err(|_| "rx")?;
        let mut tx = RecordCipher::new(desc, &info).map_err(|_| "cipher")?;
        let mut sw = RecordCipher::new(desc, &info).map_err(|_| "cipher")?;
        let (rec, _) = device::tx_push(&ctx, &mut tx, 23, &[7u8; 500]).map_err(|_| "push")?;
        let wire = sw.seal(23, &[7u8; 500]).map_err(|_| "seal")?.wire;
        let _ = iface::try_set_link_state(&name, false);
        kt_try(
            ctx.netdev().is_none(),
            "context still bound after NETDEV_DOWN",
        )?;
        kt_try(ctx.rx_degraded(), "RX not degraded")?;
        kt_try(model.keyed() == (0, 0), "driver contexts not deleted")?;
        kt_try(ctx.tx_offloaded(), "tx_conf left TLS_HW")?;
        // Same device, now down: the fallback encrypts.
        let out = ctx.validate_xmit(&dev, 0, &rec).map_err(|_| "dropped")?;
        kt_try(out.as_deref() == Some(&wire[..]), "fallback bytes differ")?;
        // No resync reaches a degraded context's driver.
        let calls = model.calls.lock().len();
        ctx.rx_resync_request(4);
        ctx.rx_resync_new_rec(100, 0, [0; 8], 100);
        kt_try(
            model.calls.lock().len() == calls,
            "resync after device down",
        )?;
        // A second context on the device, then unregister.
        let _ = iface::try_set_link_state(&name, true);
        let ctx2 = TlsDevCtx::new(dev.net_ns_id, flow());
        ctx2.set_tx_offload(&dev, &info, 0).map_err(|_| "tx2")?;
        kt_try(model.keyed() == (1, 0), "second context not keyed")?;
        iface::unregister(&name);
        kt_try(
            ctx2.netdev().is_none() && model.keyed() == (0, 0),
            "unregister kept the context",
        )?;
        let dev_after = iface::lookup(&name);
        kt_try(dev_after.is_none(), "device still registered")?;
        kt_try(!device::has_tlsdev_ops(&dev), "ops outlived the device")?;
        ctx.cleanup_tx();
        ctx.cleanup_rx();
        ctx2.cleanup_tx();
        Ok(())
    })();
    iface::unregister(&name);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("net/ktls/device", ktls_device_down_and_unregister);

/// What `device_offload_lock` guarantees: a device that goes down between
/// the check that it is up and the attach (while the driver installs the
/// keys), even one that is up again before the attach, does not keep the
/// context. The offload succeeds and is in software, each driver context
/// is deleted once, and the socket cannot offload its other direction any
/// more (`tls_device_can_attach`).
fn ktls_device_down_during_offload() -> TestResult {
    let model = ModelNic::new();
    let (name, dev) = tls_dev("ktlsrc%d", Some(model.clone()));
    let info = gcm_info(0x0303, TLS_CIPHER_AES_GCM_128, 1);
    let dels = |ctx: &TlsDevCtx, dir: OffloadDir| {
        model
            .calls
            .lock()
            .iter()
            .filter(|c| **c == Call::Del(ctx.id(), dir))
            .count()
    };
    let r = (|| {
        for up_again in [false, true] {
            let _ = iface::try_set_link_state(&name, true);
            let ctx = TlsDevCtx::new(dev.net_ns_id, flow());
            *model.down_in_add.lock() = Some((name.clone(), up_again));
            kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 0), Ok(()));
            kt_assert!(ctx.netdev().is_none(), "the context stayed on the device");
            kt_assert!(ctx.tx_offloaded() && ctx.rx_degraded());
            kt_assert_eq!(model.keyed(), (0, 0));
            let _ = iface::try_set_link_state(&name, true);
            kt_assert_eq!(ctx.set_rx_offload(&dev, &info, 0), EOPNOTSUPP);
            ctx.cleanup_tx();
            kt_assert_eq!(dels(&ctx, OffloadDir::Tx), 1);
        }
        // The second direction: the first one's context goes too.
        let ctx = TlsDevCtx::new(dev.net_ns_id, flow());
        kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 0), Ok(()));
        *model.down_in_add.lock() = Some((name.clone(), true));
        kt_assert_eq!(ctx.set_rx_offload(&dev, &info, 0), Ok(()));
        kt_assert!(ctx.netdev().is_none() && ctx.rx_offloaded());
        kt_assert_eq!(model.keyed(), (0, 0));
        ctx.cleanup_tx();
        ctx.cleanup_rx();
        kt_assert_eq!(dels(&ctx, OffloadDir::Tx), 1);
        kt_assert_eq!(dels(&ctx, OffloadDir::Rx), 1);
        // The feature of each direction is checked, also for the second.
        let ctx = TlsDevCtx::new(dev.net_ns_id, flow());
        kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 0), Ok(()));
        let both = NETIF_F_HW_TLS_TX | NETIF_F_HW_TLS_RX;
        iface::set_hw_features(&name, both, NETIF_F_HW_TLS_TX);
        kt_assert_eq!(ctx.set_rx_offload(&dev, &info, 0), EOPNOTSUPP);
        kt_assert!(ctx.netdev().is_some());
        ctx.cleanup_tx();
        kt_assert_eq!(model.keyed(), (0, 0));
        TestResult::Pass
    })();
    iface::unregister(&name);
    r
}
kernel_test_in!("net/ktls/device", ktls_device_down_during_offload);
