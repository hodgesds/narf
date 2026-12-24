// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4):
//   drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls.c,
//   drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_tx.c,
//   drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_rx.c,
//   drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_txrx.c,
//   include/linux/mlx5/mlx5_ifc.h, net/tls/tls_device.c
// Linux kernel credits: see LICENSES.md.

//! Kernel tests (`drivers/net/mlx5/ktls`) for the mlx5 kTLS offload
//! against the firmware model of [`super::ktls_model`]: capability and
//! layout encodings, offload contexts (DEK, TIS, TIR) through
//! `tls_set_device_offload{,_rx}` and their teardown, TX through the model
//! NIC giving the software record layer's bytes with retransmission
//! resyncs (DUMP WQEs), and RX through a lost segment with the GET_PSV
//! resync. Keys and records are NARF's own test values.

use super::ktls::*;
use super::ktls_model::{Mlx5KtlsModel, Posted};
use alloc::{string::String, sync::Arc, vec, vec::Vec};
use core::sync::atomic::Ordering;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_net::iface;
use narf_net::ktls::device::{
    self as kdev, OffloadDir, RxVerdict, TlsDevCtx, TlsFlow, NETIF_F_HW_TLS_RX, NETIF_F_HW_TLS_TX,
};
use narf_net::ktls::stats::{self, Stat};
use narf_net::ktls::{cipher_desc, RecordCipher, TLS_CIPHER_AES_GCM_128, TLS_CIPHER_AES_GCM_256};

const RES: KtlsRes = KtlsRes {
    pdn: 0x11,
    tdn: 0x22,
    rqtn: 0x33,
    txq_sqn: 0x101,
    icosq_sqn: 0x102,
    mkey: 0x4455,
    hw_mtu: 1500,
};

fn caps(gcm256: bool) -> KtlsCaps {
    KtlsCaps {
        tls_tx: true,
        tls_rx: true,
        log_max_dek: 8,
        general_obj_types: MLX5_HCA_CAP_GENERAL_OBJECT_TYPES_ENCRYPTION_KEY,
        tls_1_2_aes_gcm_128: true,
        tls_1_3_aes_gcm_128: true,
        tls_1_2_aes_gcm_256: gcm256,
        tls_1_3_aes_gcm_256: false,
    }
}

/// A `tls12_crypto_info_aes_gcm_*` with fixed test keys.
fn gcm_info(version: u16, cipher: u16, seq: u64) -> Vec<u8> {
    let key_len = if cipher == TLS_CIPHER_AES_GCM_256 {
        32
    } else {
        16
    };
    let mut b = Vec::new();
    b.extend_from_slice(&version.to_ne_bytes());
    b.extend_from_slice(&cipher.to_ne_bytes());
    b.extend((0..8).map(|i| 0x50 + i as u8));
    b.extend((0..key_len).map(|i| (i as u8).wrapping_mul(37) ^ 0xa5));
    b.extend_from_slice(&[0x5a, 0x4c, 0x58, 0x35]);
    b.extend_from_slice(&seq.to_be_bytes());
    b
}

fn payload(i: usize, n: usize) -> Vec<u8> {
    (0..n)
        .map(|j| (j as u8).wrapping_mul(13).wrapping_add(i as u8))
        .collect()
}

fn segments(len: usize, mss: usize) -> Vec<(usize, usize)> {
    (0..len)
        .step_by(mss)
        .map(|at| (at, mss.min(len - at)))
        .collect()
}

fn flow() -> TlsFlow {
    let mut f = TlsFlow {
        sport: 41000,
        dport: 443,
        ..Default::default()
    };
    f.saddr[..4].copy_from_slice(&[10, 7, 5, 1]);
    f.daddr[..4].copy_from_slice(&[10, 7, 5, 2]);
    f
}

fn kt_try(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(msg)
    }
}

fn stat(c: &core::sync::atomic::AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

fn send(_: &[u8], _: narf_net::TxMeta) -> core::result::Result<(), ()> {
    Ok(())
}

/// A registered, up interface with checksum offload whose kTLS side is
/// `drv` (`mlx5e_ktls_build_netdev`).
fn ktls_netdev(drv: &Arc<Mlx5Ktls>) -> (String, iface::NetIfaceSnapshot) {
    // Boot does this in `tcp_stack::init`, which the test harness skips.
    kdev::tls_device_init();
    let name = iface::register("mlx5kt%d", [2, 0x4d, 0x4c, 0x58, 0x35, 1], send);
    iface::set_offloads(
        &name,
        narf_net::OffloadCapabilities {
            tx_checksum: true,
            rx_checksum: true,
            ..Default::default()
        },
    );
    drv.build_netdev(&name);
    let _ = iface::try_set_link_state(&name, true);
    let dev = iface::lookup(&name).expect("registered");
    (name, dev)
}

/// Capability bits, command layouts and WQE layouts at the `mlx5_ifc`
/// offsets Linux uses.
fn smoke_mlx5_ktls_caps_and_layouts() -> TestResult {
    let c = caps(true);
    let (g, t) = c.encode();
    kt_assert_eq!(KtlsCaps::decode(&g, &t), Ok(c));
    kt_assert_eq!(KtlsCaps::decode(&g[..0x80], &t), Err(22));
    kt_assert_eq!(g[0x90], 0x60); // tls_tx, tls_rx
    kt_assert_eq!(g[0xb6] & 0x1f, 8); // log_max_dek
    kt_assert_eq!(g[0x86], 0x10); // general_obj_types bit 0xc
    kt_assert_eq!(t[0], 0xe0);
    kt_assert!(c.is_ktls_device());
    kt_assert!(!KtlsCaps {
        log_max_dek: 0,
        ..c
    }
    .is_ktls_device());
    kt_assert!(!KtlsCaps {
        tls_1_2_aes_gcm_128: false,
        tls_1_2_aes_gcm_256: false,
        ..c
    }
    .is_ktls_device());
    kt_assert!(!KtlsCaps {
        tls_tx: false,
        tls_rx: false,
        ..c
    }
    .is_ktls_device());
    kt_assert!(c.type_check(&gcm_info(0x0303, TLS_CIPHER_AES_GCM_128, 0)));
    kt_assert!(c.type_check(&gcm_info(0x0303, TLS_CIPHER_AES_GCM_256, 0)));
    kt_assert!(!caps(false).type_check(&gcm_info(0x0303, TLS_CIPHER_AES_GCM_256, 0)));
    kt_assert!(!c.type_check(&gcm_info(0x0304, TLS_CIPHER_AES_GCM_128, 0)));
    kt_assert!(!c.type_check(&gcm_info(0x0303, 53, 0)));
    kt_assert!(!c.type_check(&[3, 3]));

    // CREATE_GENERAL_OBJECT (ENCRYPTION_KEY, TLS).
    let key16: Vec<u8> = (0..16).map(|i| 0xc0 | i as u8).collect();
    let Ok(b) = create_dek_in(&key16, 0x12_3456, DekPurpose::Tls) else {
        return TestResult::Fail("create_dek_in(128)");
    };
    kt_assert_eq!(b.len(), 0x210);
    kt_assert_eq!(&b[0..2], &[0x0a, 0x00]);
    kt_assert_eq!(&b[6..8], &[0x00, 0x0c]);
    kt_assert_eq!(b[0x1a] & 0x0f, 0); // key_size 128
    kt_assert_eq!(b[0x1b] & 0x0f, 1); // key_purpose TLS
    kt_assert_eq!(&b[0x1d..0x20], &[0x12, 0x34, 0x56]);
    kt_assert!(b[0x50..0x60].iter().all(|&x| x == 0));
    kt_assert_eq!(&b[0x60..0x70], &key16[..]);
    let Ok(b) = create_dek_in(&[7u8; 32], 1, DekPurpose::Tls) else {
        return TestResult::Fail("create_dek_in(256)");
    };
    kt_assert_eq!(b[0x1a] & 0x0f, 1);
    kt_assert_eq!(&b[0x50..0x70], &[7u8; 32]);
    kt_assert_eq!(
        create_dek_in(&[0u8; 24], 1, DekPurpose::Tls).err(),
        Some(22)
    );
    let d = destroy_dek_in(0xdead_beef);
    kt_assert_eq!(&d[0..2], &[0x0a, 0x03]);
    kt_assert_eq!(&d[6..8], &[0x00, 0x0c]);
    kt_assert_eq!(&d[8..12], &[0xde, 0xad, 0xbe, 0xef]);
    // CREATE_TIS / CREATE_TIR with tls_en.
    let b = create_tis_in(0x11, 0x22);
    kt_assert_eq!((b.len(), &b[0..2]), (0xc0, &[0x09u8, 0x12][..]));
    kt_assert_eq!(b[0x20], 0x40);
    kt_assert_eq!(&b[0x45..0x48], &[0, 0, 0x22]);
    kt_assert_eq!(&b[0x4d..0x50], &[0, 0, 0x11]);
    let b = create_tir_in(0x22, 0x33);
    kt_assert_eq!((b.len(), &b[0..2]), (0x110, &[0x09u8, 0x00][..]));
    kt_assert_eq!(b[0x24], 0x18); // disp_type INDIRECT, tls_en
    kt_assert_eq!(&b[0x41..0x44], &[0, 0, 0x33]);
    kt_assert_eq!(b[0x44], 0x13); // rx_hash_fn, self_lb_block
    kt_assert_eq!(&b[0x45..0x48], &[0, 0, 0x22]);
    let d = destroy_obj_in(MLX5_CMD_OP_DESTROY_TIS, 0xabcdef);
    kt_assert_eq!(&d[0..2], &[0x09, 0x14]);
    kt_assert_eq!(&d[9..12], &[0xab, 0xcd, 0xef]);
    let mut out = [0u8; 16];
    out[8..12].copy_from_slice(&0x1234u32.to_be_bytes());
    kt_assert_eq!(cmd_out(&out, OBJ_HDR_OBJ_ID, 32), Ok(0x1234));
    out[0] = 0x3;
    kt_assert_eq!(cmd_out(&out, OBJ_HDR_OBJ_ID, 32), Err(22));
    out[0] = 0x8;
    kt_assert_eq!(cmd_out(&out, OBJ_HDR_OBJ_ID, 32), Err(12));
    kt_assert_eq!(cmd_out(&out[..8], OBJ_HDR_OBJ_ID, 32), Err(5));

    // Static parameters (UMR).
    let sp = StaticParams {
        initial_record_number: 0x0102_0304_0506_0708u64.to_be_bytes(),
        resync_tcp_sn: 0xa1b2_c3d4,
        gcm_iv: [0xd1, 0xd2, 0xd3, 0xd4],
        dek_index: 0x10,
    };
    let w = static_params_wqe(0x1234, 0x101, &sp, 0x77, true, OffloadDir::Tx);
    kt_assert_eq!(w.len(), 192);
    kt_assert_eq!(&w[0..4], &[0x01, 0x12, 0x34, 0x25]);
    kt_assert_eq!(&w[4..8], &[0x00, 0x01, 0x01, 12]);
    kt_assert_eq!(w[11], 0x20);
    kt_assert_eq!(&w[12..16], &[0, 0, 0x77, 0]);
    kt_assert_eq!(w[16], 0x80);
    kt_assert_eq!(&w[22..24], &[0, 4]);
    kt_assert_eq!(w[128], 0x89); // const_2, TLS 1.2, const_1
    kt_assert_eq!(w[131] & 0x0f, 1); // encryption_standard TLS
    kt_assert_eq!(&w[136..144], &sp.initial_record_number);
    kt_assert_eq!(&w[144..148], &[0xa1, 0xb2, 0xc3, 0xd4]);
    kt_assert_eq!(&w[148..152], &sp.gcm_iv);
    kt_assert_eq!(&w[161..164], &[0, 0, 0x10]);
    kt_assert_eq!(StaticParams::decode(&w[STATIC_PARAMS_OFF..]), Some(sp));
    kt_assert_eq!(Ctrl::decode(&w).map(|c| c.ds), Some(12));
    kt_assert_eq!(Ctrl::decode(&w[..100]), None);
    let w = static_params_wqe(1, 0x102, &sp, 0x78, false, OffloadDir::Rx);
    kt_assert_eq!((w[0], w[11]), (0x02, 0));
    // Progress parameters (SET_PSV).
    let w = progress_params_wqe(7, 0x102, 0x55, false, 0xfeed_f00d, OffloadDir::Rx);
    kt_assert_eq!(w.len(), 32);
    kt_assert_eq!(&w[0..4], &[0x02, 0x00, 0x07, 0x20]);
    kt_assert_eq!(w[7], 2);
    kt_assert_eq!(&w[16..20], &[0, 0, 0, 0x55]);
    kt_assert_eq!(&w[20..24], &[0xfe, 0xed, 0xf0, 0x0d]);
    kt_assert_eq!(w[28], 0); // tracker START, auth NO_OFFLOAD
    let pp = ProgressParams {
        next_record_tcp_sn: 1,
        hw_resync_tcp_sn: 2,
        record_tracker_state: TRACKER_STATE_TRACKING,
        auth_state: AUTH_STATE_NO_OFFLOAD,
        hw_offset_record_number: 0x12_3456,
    };
    let mut ctx = [0u8; TLS_PROGRESS_PARAMS_LEN];
    pp.encode(&mut ctx);
    kt_assert_eq!(ctx[8], 0x40);
    kt_assert_eq!(&ctx[9..12], &[0x12, 0x34, 0x56]);
    kt_assert_eq!(ProgressParams::decode(&ctx), Some(pp));
    kt_assert_eq!(ProgressParams::decode(&ctx[..8]), None);
    // GET_PSV, DUMP, fence NOP, TLS send.
    let w = get_psv_wqe(9, 0x102, 0x66, 0x4455);
    kt_assert_eq!(&w[0..4], &[0x02, 0x00, 0x09, 0x21]);
    kt_assert_eq!((w[7], w[35]), (4, 0x10));
    kt_assert_eq!(&w[36..40], &[0, 0, 0x44, 0x55]);
    kt_assert_eq!(&w[48..52], &[0, 0, 0, 0x66]);
    let w = dump_wqe(3, 0x101, 0x77, 900, 0x4455);
    kt_assert_eq!((w[3], w[7]), (0x23, 2));
    kt_assert_eq!(&w[12..16], &[0, 0, 0x77, 0]);
    kt_assert_eq!(&w[16..20], &900u32.to_be_bytes());
    let w = nop_fence_wqe(4, 0x101);
    kt_assert_eq!((w[3], w[7], w[11]), (0, 1, 0x20));
    let w = send_wqe(5, 0x101, 0x77, 1400, 0x4455);
    kt_assert_eq!((w[3], w[7]), (0x0a, 3));
    kt_assert_eq!(&w[12..16], &[0, 0, 0x77, 0]);
    kt_assert_eq!(&w[32..36], &1400u32.to_be_bytes());
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5/ktls", smoke_mlx5_ktls_caps_and_layouts);

/// `mlx5e_ktls_build_netdev`'s feature bits, `mlx5e_ktls_add_{tx,rx}`
/// (DEK, TIS / TIR, the RX parameter WQEs), refusals that leave nothing
/// behind, and deletion through device down, close and unregister.
fn smoke_mlx5_ktls_offload_add_del() -> TestResult {
    let model = Mlx5KtlsModel::new();
    kt_assert_eq!(
        Mlx5Ktls::new(model.clone(), RES, KtlsCaps::default()).err(),
        Some(95)
    );
    let Ok(drv) = Mlx5Ktls::new(model.clone(), RES, caps(false)) else {
        return TestResult::Fail("mlx5 kTLS init");
    };
    let (name, dev) = ktls_netdev(&drv);
    let r = (|| {
        let both = NETIF_F_HW_TLS_TX | NETIF_F_HW_TLS_RX;
        // TX on, RX offered but off.
        kt_assert_eq!(
            iface::active_features(&name).unwrap_or(0) & both,
            NETIF_F_HW_TLS_TX
        );
        let ns = dev.net_ns_id;
        let ctx = TlsDevCtx::new(ns, flow());
        let info = gcm_info(0x0303, TLS_CIPHER_AES_GCM_128, 7);
        kt_assert_eq!(ctx.set_rx_offload(&dev, &info, 5000), Err(95));
        // `ethtool -K tls-hw-rx-offload on`.
        iface::set_hw_features(&name, both, both);
        // A cipher the device lacks stays in software.
        let g256 = gcm_info(0x0303, TLS_CIPHER_AES_GCM_256, 7);
        kt_assert_eq!(ctx.set_tx_offload(&dev, &g256, 1000), Err(95));
        // Firmware refusing the DEK, then the TIS: nothing left behind.
        model.fail_next(MLX5_CMD_OP_CREATE_GENERAL_OBJECT, 0x3);
        kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 1000), Err(22));
        model.fail_next(MLX5_CMD_OP_CREATE_TIS, 0x8);
        kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 1000), Err(12));
        model.fail_next(MLX5_CMD_OP_CREATE_TIR, 0xf);
        kt_assert_eq!(ctx.set_rx_offload(&dev, &info, 5000), Err(11));
        kt_assert_eq!(model.objects(), (0, 0, 0));
        kt_assert_eq!(ctx.set_tx_offload(&dev, &info, 1000), Ok(()));
        kt_assert_eq!(ctx.set_rx_offload(&dev, &info, 5000), Ok(()));
        kt_assert_eq!(model.objects(), (2, 1, 1));
        let Some(tisn) = drv.tx_tisn(&ctx) else {
            return TestResult::Fail("no TIS");
        };
        let Some(tirn) = drv.rx_tirn(&ctx) else {
            return TestResult::Fail("no TIR");
        };
        kt_assert!(model.tis_tls(tisn));
        kt_assert_eq!(model.tir(tirn), Some((true, RES.rqtn)));
        // RX: static then progress parameters on the ICOSQ; TX posts its
        // parameters with the first segment.
        let posted = model.take_posted();
        kt_assert_eq!(posted.len(), 2);
        kt_assert_eq!(
            posted[0],
            Posted {
                sq: KtlsSq::Icosq,
                opcode: MLX5_OPCODE_UMR,
                opmod: MLX5_OPC_MOD_TLS_TIR_STATIC_PARAMS,
                fence: false,
                objn: tirn,
                bytes: 0,
            }
        );
        kt_assert_eq!(
            (posted[1].opcode, posted[1].opmod, posted[1].objn),
            (
                MLX5_OPCODE_SET_PSV,
                MLX5_OPC_MOD_TLS_TIR_PROGRESS_PARAMS,
                tirn
            )
        );
        kt_assert_eq!(
            model.rx_progress(tirn),
            Some(ProgressParams {
                next_record_tcp_sn: 5000,
                record_tracker_state: TRACKER_STATE_TRACKING,
                auth_state: AUTH_STATE_OFFLOAD,
                ..Default::default()
            })
        );
        kt_assert_eq!(
            (stat(&drv.stats.tx_tls_ctx), stat(&drv.stats.rx_tls_ctx)),
            (1, 1)
        );
        // NETDEV_DOWN: both contexts go (`tls_device_down`).
        let _ = iface::try_set_link_state(&name, false);
        kt_assert!(ctx.netdev().is_none());
        kt_assert_eq!(model.objects(), (0, 0, 0));
        kt_assert_eq!(
            (stat(&drv.stats.tx_tls_del), stat(&drv.stats.rx_tls_del)),
            (1, 1)
        );
        ctx.cleanup_tx();
        ctx.cleanup_rx();
        // Up again: a connection that closes, then one the unregister
        // takes.
        let _ = iface::try_set_link_state(&name, true);
        let c2 = TlsDevCtx::new(ns, flow());
        kt_assert_eq!(c2.set_tx_offload(&dev, &info, 1), Ok(()));
        kt_assert_eq!(c2.set_rx_offload(&dev, &info, 1), Ok(()));
        c2.cleanup_tx();
        c2.cleanup_rx();
        kt_assert_eq!(model.objects(), (0, 0, 0));
        let c3 = TlsDevCtx::new(ns, flow());
        kt_assert_eq!(c3.set_tx_offload(&dev, &info, 1), Ok(()));
        kt_assert_eq!(model.objects(), (1, 1, 0));
        iface::unregister(&name);
        kt_assert!(c3.netdev().is_none());
        kt_assert_eq!(model.objects(), (0, 0, 0));
        kt_assert!(!kdev::has_tlsdev_ops(&dev));
        c3.cleanup_tx();
        TestResult::Pass
    })();
    iface::unregister(&name);
    r
}
kernel_test_in!("drivers/net/mlx5/ktls", smoke_mlx5_ktls_offload_add_del);

/// TX through the model NIC: the wire carries exactly the software record
/// layer's bytes, in order and for retransmissions (static / progress
/// parameters, a fence and DUMPs of the record's earlier bytes, the static
/// post skipped when the record number has not changed); segments from
/// before offload pass, segments of acknowledged records are dropped.
fn smoke_mlx5_ktls_tx_matches_software() -> TestResult {
    for cipher in [TLS_CIPHER_AES_GCM_128, TLS_CIPHER_AES_GCM_256] {
        let model = Mlx5KtlsModel::new();
        let Ok(drv) = Mlx5Ktls::new(model.clone(), RES, caps(true)) else {
            return TestResult::Fail("mlx5 kTLS init");
        };
        let (name, dev) = ktls_netdev(&drv);
        let r = tx_flow(&model, &drv, &dev, cipher);
        iface::unregister(&name);
        if let Err(e) = r {
            narf_console::klog!("mlx5 ktls tx: {}", e);
            return TestResult::Fail(e);
        }
        kt_assert_eq!(model.objects(), (0, 0, 0));
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5/ktls", smoke_mlx5_ktls_tx_matches_software);

fn tx_flow(
    model: &Arc<Mlx5KtlsModel>,
    drv: &Arc<Mlx5Ktls>,
    dev: &iface::NetIfaceSnapshot,
    cipher: u16,
) -> Result<(), &'static str> {
    let info = gcm_info(0x0303, cipher, u64::MAX - 40);
    let desc = cipher_desc(cipher).ok_or("desc")?;
    // The TCP sequence wraps inside the stream.
    let start: u32 = 0xffff_f000;
    let ctx = TlsDevCtx::new(dev.net_ns_id, flow());
    ctx.set_tx_offload(dev, &info, start)
        .map_err(|_| "set_tx_offload")?;
    let tisn = drv.tx_tisn(&ctx).ok_or("no TIS")?;
    let mut tx = RecordCipher::new(desc, &info).map_err(|_| "cipher")?;
    let mut sw = RecordCipher::new(desc, &info).map_err(|_| "cipher")?;
    let mut plain = Vec::new();
    let mut wire = Vec::new();
    // Records: 329, 4029, 30, 9029, 1529, 93, 2929 bytes.
    for (i, &n) in [300usize, 4000, 1, 9000, 1500, 64, 2900].iter().enumerate() {
        let data = payload(i, n);
        let (rec, _) = kdev::tx_push(&ctx, &mut tx, 23, &data).map_err(|_| "tx_push")?;
        plain.extend_from_slice(&rec);
        wire.extend_from_slice(&sw.seal(23, &data).map_err(|_| "seal")?.wire);
    }
    kt_try(plain.len() == wire.len(), "record sizes differ")?;
    let xmit = |at: usize, n: usize| -> Result<Vec<u8>, i32> {
        let seg = &plain[at..at + n];
        ctx.validate_xmit(dev, start.wrapping_add(at as u32), seg)
            .map(|o| o.unwrap_or_else(|| seg.to_vec()))
    };
    let segs = segments(plain.len(), 1400);
    for &(at, n) in &segs {
        let out = xmit(at, n).map_err(|_| "in-order segment dropped")?;
        kt_try(
            out == wire[at..at + n],
            "in-order bytes differ from software",
        )?;
    }
    let s = &drv.stats;
    kt_try(
        stat(&s.tx_tls_encrypted_packets) == segs.len() as u64
            && stat(&s.tx_tls_encrypted_bytes) == plain.len() as u64
            && stat(&s.tx_tls_ooo) == 0,
        "in-order counters",
    )?;
    let posted = model.take_posted();
    kt_try(posted.len() == 3 + segs.len(), "in-order WQE count")?;
    kt_try(
        posted[0]
            == Posted {
                sq: KtlsSq::Tx,
                opcode: MLX5_OPCODE_UMR,
                opmod: MLX5_OPC_MOD_TLS_TIS_STATIC_PARAMS,
                fence: false,
                objn: tisn,
                bytes: 0,
            },
        "first WQE is not the TIS static parameters",
    )?;
    kt_try(
        posted[1].opcode == MLX5_OPCODE_SET_PSV && posted[1].fence && posted[1].objn == tisn,
        "progress parameters",
    )?;
    kt_try(
        posted[2].opcode == MLX5_OPCODE_NOP && posted[2].fence,
        "fence NOP",
    )?;
    kt_try(
        posted[3..]
            .iter()
            .all(|p| p.opcode == MLX5_OPCODE_SEND && p.objn == tisn),
        "sends without the TIS",
    )?;
    // Retransmissions: inside the 4029-byte record, twice inside the
    // 9029-byte one (several DUMPs; the second with the same record
    // number skips the static parameters), and the record start of the
    // 1529-byte one.
    let rec_start =
        |i: usize| -> usize { [329usize, 4029, 30, 9029, 1529, 93, 2929][..i].iter().sum() };
    let cases = [
        (2800usize, 1400usize, true),
        (rec_start(3) + 8000, 1000, true),
        (rec_start(3) + 6000, 1400, false),
        (rec_start(4), 1400, true),
    ];
    for &(at, n, static_post) in &cases {
        let dumps0 = stat(&s.tx_tls_dump_bytes);
        let out = xmit(at, n).map_err(|_| "retransmission dropped")?;
        kt_try(out == wire[at..at + n], "retransmitted bytes differ")?;
        let posted = model.take_posted();
        let umr = posted
            .iter()
            .filter(|p| p.opcode == MLX5_OPCODE_UMR)
            .count();
        kt_try(umr == usize::from(static_post), "static parameter post")?;
        let dumped: usize = posted
            .iter()
            .filter(|p| p.opcode == MLX5_OPCODE_DUMP)
            .map(|p| p.bytes)
            .sum();
        let rec = [0, 1, 2, 3, 4, 5, 6]
            .into_iter()
            .rev()
            .find(|&i| rec_start(i) <= at)
            .unwrap_or(0);
        kt_try(
            dumped == at - rec_start(rec),
            "DUMP bytes are not the record prefix",
        )?;
        kt_try(
            posted
                .iter()
                .filter(|p| p.opcode == MLX5_OPCODE_DUMP)
                .all(|p| p.bytes <= RES.hw_mtu as usize && p.objn == tisn),
            "DUMP larger than the MTU",
        )?;
        kt_try(
            stat(&s.tx_tls_dump_bytes) - dumps0 == dumped as u64,
            "tx_tls_dump_bytes",
        )?;
    }
    kt_try(stat(&s.tx_tls_ooo) == cases.len() as u64, "tx_tls_ooo")?;
    kt_try(
        stat(&s.tx_tls_dump_packets) >= cases.len() as u64,
        "tx_tls_dump_packets",
    )?;
    // Bytes sent before offload started leave as they are.
    let pre = vec![0xabu8; 100];
    let out = ctx
        .validate_xmit(dev, start.wrapping_sub(100), &pre)
        .map_err(|_| "pre-offload segment dropped")?;
    kt_try(
        out.as_deref().unwrap_or(&pre[..]) == &pre[..],
        "pre-offload bytes changed",
    )?;
    kt_try(
        stat(&s.tx_tls_skip_no_sync_data) == 1,
        "tx_tls_skip_no_sync_data",
    )?;
    // Records the peer acknowledged are gone: a late retransmission of one
    // is dropped.
    ctx.clean_acked(start.wrapping_add(rec_start(3) as u32));
    kt_try(
        ctx.validate_xmit(dev, start.wrapping_add(400), &plain[400..800])
            .is_err(),
        "segment of an acknowledged record not dropped",
    )?;
    kt_try(
        stat(&s.tx_tls_drop_no_sync_data) == 1,
        "tx_tls_drop_no_sync_data",
    )?;
    ctx.cleanup_tx();
    kt_try(model.objects() == (0, 0, 0), "close left the DEK or TIS")?;
    kt_try(stat(&s.tx_tls_del) == 1, "tx_tls_del")?;
    Ok(())
}

/// RX through the model NIC with a lost segment: records before the loss
/// arrive decrypted, the device finds a header after the gap (resync
/// completion), the driver reads its tracker with GET_PSV, the core
/// confirms the record, the driver reposts the TIR's static parameters and
/// decryption resumes at the next record boundary. A resync completion
/// with nothing to confirm is skipped; an error completion is counted.
fn smoke_mlx5_ktls_rx_resync() -> TestResult {
    let model = Mlx5KtlsModel::new();
    let Ok(drv) = Mlx5Ktls::new(model.clone(), RES, caps(true)) else {
        return TestResult::Fail("mlx5 kTLS init");
    };
    let (name, dev) = ktls_netdev(&drv);
    let both = NETIF_F_HW_TLS_TX | NETIF_F_HW_TLS_RX;
    iface::set_hw_features(&name, both, both);
    let r = rx_flow(&model, &drv, &dev);
    iface::unregister(&name);
    match r {
        Ok(()) if model.objects() == (0, 0, 0) => TestResult::Pass,
        Ok(()) => TestResult::Fail("an object outlived the device"),
        Err(e) => {
            narf_console::klog!("mlx5 ktls rx: {}", e);
            TestResult::Fail(e)
        }
    }
}
kernel_test_in!("drivers/net/mlx5/ktls", smoke_mlx5_ktls_rx_resync);

fn rx_flow(
    model: &Arc<Mlx5KtlsModel>,
    drv: &Arc<Mlx5Ktls>,
    dev: &iface::NetIfaceSnapshot,
) -> Result<(), &'static str> {
    let info = gcm_info(0x0303, TLS_CIPHER_AES_GCM_128, 100);
    let desc = cipher_desc(TLS_CIPHER_AES_GCM_128).ok_or("desc")?;
    let ns = dev.net_ns_id;
    let start: u32 = 0xffff_e000;
    let ctx = TlsDevCtx::new(ns, flow());
    ctx.set_rx_offload(dev, &info, start)
        .map_err(|_| "set_rx_offload")?;
    let tirn = drv.rx_tirn(&ctx).ok_or("no TIR")?;
    let _ = model.take_posted();
    let resync0 = stats::get(ns, Stat::RxDeviceResync);
    // Twenty-four 1000-byte records in 1500-byte segments; segment 3 is
    // lost and arrives after segment 4.
    let mut peer = RecordCipher::new(desc, &info).map_err(|_| "cipher")?;
    let mut wire = Vec::new();
    let mut plains = Vec::new();
    for i in 0..24 {
        let p = payload(i, 971);
        wire.extend_from_slice(&peer.seal(23, &p).map_err(|_| "seal")?.wire);
        plains.push(p);
    }
    let segs = segments(wire.len(), 1500);
    let mut order: Vec<usize> = (0..segs.len()).collect();
    order.swap(3, 4);
    let mut rx = RecordCipher::new(desc, &info).map_err(|_| "cipher")?;
    let mut sock: Vec<Option<u8>> = vec![None; wire.len()];
    let (mut avail, mut pos) = (0usize, 0usize);
    let mut verdicts = Vec::new();
    for k in order {
        let (at, n) = segs[k];
        let seq = start.wrapping_add(at as u32);
        let mut bytes = wire[at..at + n].to_vec();
        let v = model.receive(tirn, seq, &mut bytes);
        drv.handle_rx_cqe(&ctx, v, seq, n as u32);
        for (i, b) in bytes.into_iter().enumerate() {
            sock[at + i].get_or_insert(b);
        }
        while avail < sock.len() && sock[avail].is_some() {
            avail += 1;
        }
        while avail - pos >= 1000 {
            let mut rec: Vec<u8> = sock[pos..pos + 1000]
                .iter()
                .map(|b| b.unwrap_or(0))
                .collect();
            let rseq = start.wrapping_add(pos as u32);
            let inq = (avail - pos) as u32;
            ctx.rx_resync_new_rec(1000, rseq, rx.rec_seq(), inq);
            let (opened, v) =
                kdev::rx_record(&ctx, &mut rx, rseq, &mut rec, inq).map_err(|_| "record failed")?;
            kt_try(opened.data == plains[verdicts.len()], "wrong plaintext")?;
            verdicts.push(v);
            pos += 1000;
        }
    }
    kt_try(verdicts.len() == 24, "records missing")?;
    let d = |i: usize| verdicts[i] == RxVerdict::Decrypted;
    let e = |i: usize| verdicts[i] == RxVerdict::Encrypted;
    kt_try((0..4).all(d), "records before the loss not decrypted")?;
    kt_try(
        matches!(verdicts[4], RxVerdict::Mixed(_)),
        "record across the loss not mixed",
    )?;
    kt_try((5..9).all(e), "records before the resync point decrypted")?;
    kt_try((9..24).all(d), "records after the resync not decrypted")?;
    kt_try(model.lost() == 1, "the model did not see the gap")?;
    let s = &drv.stats;
    kt_try(
        stat(&s.rx_tls_resync_req_pkt) == 1
            && stat(&s.rx_tls_resync_req_start) == 1
            && stat(&s.rx_tls_resync_req_end) == 1
            && stat(&s.rx_tls_resync_res_ok) == 1
            && stat(&s.rx_tls_resync_req_skip) == 0,
        "resync counters",
    )?;
    kt_try(
        stat(&s.rx_tls_decrypted_packets) == segs.len() as u64 - 3,
        "rx_tls_decrypted_packets",
    )?;
    kt_try(
        stats::get(ns, Stat::RxDeviceResync) == resync0 + 1,
        "TlsRxDeviceResync",
    )?;
    let posted = model.take_posted();
    kt_try(
        posted
            .iter()
            .any(|p| p.opcode == MLX5_OPCODE_GET_PSV && p.objn == tirn),
        "no GET_PSV",
    )?;
    kt_try(
        posted.iter().any(|p| {
            p.opcode == MLX5_OPCODE_UMR
                && p.opmod == MLX5_OPC_MOD_TLS_TIR_STATIC_PARAMS
                && p.objn == tirn
        }),
        "no static parameter repost",
    )?;
    // A resync completion while the device decrypts: nothing to confirm.
    let end = start.wrapping_add(wire.len() as u32);
    drv.handle_rx_cqe(&ctx, CQE_TLS_OFFLOAD_RESYNC, end, 100);
    kt_try(
        stat(&s.rx_tls_resync_req_skip) == 1 && stat(&s.rx_tls_resync_req_end) == 1,
        "GET_PSV of an offloading tracker not skipped",
    )?;
    drv.handle_rx_cqe(&ctx, CQE_TLS_OFFLOAD_ERROR, end, 100);
    kt_try(stat(&s.rx_tls_err) == 1, "rx_tls_err")?;
    ctx.cleanup_rx();
    kt_try(model.objects() == (0, 0, 0), "close left the DEK or TIR")?;
    kt_try(stat(&s.rx_tls_del) == 1, "rx_tls_del")?;
    Ok(())
}
