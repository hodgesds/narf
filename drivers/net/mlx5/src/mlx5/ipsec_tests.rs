// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4):
// drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec.c,
// drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_offload.c,
// drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_fs.c,
// drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_rxtx.c,
// drivers/net/ethernet/mellanox/mlx5/core/lib/crypto.c,
// include/linux/mlx5/mlx5_ifc.h.
// Linux kernel credits: see LICENSES.md.

//! mlx5 IPsec offload against the firmware model: layouts, the
//! `xfrmdev_ops` refusals, crypto offload through real AES-GCM in both
//! directions, packet offload with policies and the ASO, ESN, statistics
//! and teardown with nothing left on the device.

use alloc::{sync::Arc, vec, vec::Vec};
use core::num::NonZeroU32;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_net::iface;
use narf_net::ktls::Zeroizing;
use narf_net::xfrm::algo::AlgSpec;
use narf_net::xfrm::device::{
    self as xdev, DevOffload, XfrmDevOps, XfrmTxOffload, CRYPTO_SUCCESS, NETIF_F_HW_ESP,
    XFRM_DEV_OFFLOAD_CRYPTO, XFRM_DEV_OFFLOAD_FLAG_ACQ, XFRM_DEV_OFFLOAD_IN, XFRM_DEV_OFFLOAD_OUT,
    XFRM_DEV_OFFLOAD_PACKET,
};
use narf_net::xfrm::policy::XfrmPolicy;
use narf_net::xfrm::state::{StateConfig, XfrmState};
use narf_net::xfrm::uapi::{
    EncapTmpl, LifetimeCfg, Mark, ReplayStateEsn, Selector, UserTmpl, UserpolicyInfo, UsersaInfo,
    XfrmId, AF_INET, IPPROTO_ESP, IPPROTO_UDP, UDP_ENCAP_ESPINUDP, XFRM_MODE_TRANSPORT,
    XFRM_MODE_TUNNEL, XFRM_POLICY_ALLOW, XFRM_POLICY_IN, XFRM_POLICY_OUT, XFRM_STATE_ESN,
};

use super::bit_field::{read_bits_be, write_bits_be};
use super::dek::{
    create_dek_in, DekPurpose, MLX5_CMD_OP_CREATE_GENERAL_OBJECT,
    MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_IPSEC,
};
use super::ipsec::*;
use super::ipsec_model::{Mlx5IpsecModel, ObjView, Objects, Verdict};

const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

/// AES-128 key and the RFC 4106 salt.
const KEY: [u8; 20] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0xa0, 0xa1, 0xa2, 0xa3,
];
const LOCAL: [u8; 4] = [192, 0, 2, 2];
const PEER: [u8; 4] = [198, 51, 100, 7];
const SPI_OUT: u32 = 0x1122_3344;
const SPI_IN: u32 = 0x5566_7788;
const RES: IpsecRes = IpsecRes {
    pdn: 0x11,
    mkey: 0x22,
    tirn: 0x33,
    txq_sqn: 0x44,
    aso_sqn: 0x55,
};

fn addr(a: [u8; 4]) -> [u8; 16] {
    let mut x = [0u8; 16];
    x[..4].copy_from_slice(&a);
    x
}

fn caps(crypto: bool, packet: bool) -> IpsecCaps {
    IpsecCaps {
        ipsec_offload: true,
        log_max_dek: 12,
        general_obj_types: MLX5_HCA_CAP_GENERAL_OBJECT_TYPES_IPSEC | (1 << 0xc),
        swp: true,
        insert_trailer: true,
        rx_ipsec_decrypt: true,
        rx_decap: true,
        rx_reformat_del_esp_transport: true,
        tx_ipsec_encrypt: true,
        tx_reformat_add_esp_transport: true,
        full_offload: packet,
        crypto_offload: crypto,
        esn: true,
        gcm_128_encrypt: true,
        gcm_128_decrypt: true,
        gcm_256_encrypt: false,
        gcm_256_decrypt: false,
        log_max_ipsec_offload: 16,
    }
}

/// How a test SA differs from a plain AES-GCM-128 transport SA.
#[derive(Clone, Copy, Default)]
struct SaOpt {
    inbound: bool,
    esn: bool,
    reqid: u32,
    /// Soft and hard packet limits.
    packets: Option<(u64, u64)>,
    tunnel: bool,
    auth: bool,
    tfcpad: bool,
    encap: bool,
    icv64: bool,
    key256: bool,
}

fn sa(o: SaOpt) -> Option<Arc<XfrmState>> {
    let (spi, src, dst) = if o.inbound {
        (SPI_IN, PEER, LOCAL)
    } else {
        (SPI_OUT, LOCAL, PEER)
    };
    let mut lft = LifetimeCfg::default();
    if let Some((s, h)) = o.packets {
        lft.soft_packet_limit = s;
        lft.hard_packet_limit = h;
    }
    let mut key = KEY.to_vec();
    if o.key256 {
        key = [&KEY[..16], &KEY[..16], &KEY[16..]].concat();
    }
    let key_bits = (key.len() * 8) as u32;
    let info = UsersaInfo {
        id: XfrmId {
            daddr: addr(dst),
            spi,
            proto: IPPROTO_ESP,
        },
        saddr: addr(src),
        family: AF_INET,
        mode: if o.tunnel {
            XFRM_MODE_TUNNEL
        } else {
            XFRM_MODE_TRANSPORT
        },
        reqid: o.reqid,
        flags: if o.esn { XFRM_STATE_ESN } else { 0 },
        replay_window: if o.esn { 0 } else { 32 },
        lft,
        sel: Selector {
            family: AF_INET,
            ..Default::default()
        },
        ..Default::default()
    };
    let cfg = StateConfig {
        info,
        aead: Some(AlgSpec {
            name: "rfc4106(gcm(aes))".into(),
            key: Zeroizing::new(key),
            key_bits,
            icv_bits: if o.icv64 { 64 } else { 128 },
        }),
        auth: o.auth.then(|| AlgSpec {
            name: "hmac(sha256)".into(),
            key: Zeroizing::new(vec![7; 32]),
            key_bits: 256,
            icv_bits: 128,
        }),
        tfcpad: if o.tfcpad { 16 } else { 0 },
        encap: o.encap.then(|| EncapTmpl {
            encap_type: UDP_ENCAP_ESPINUDP,
            sport: 4500,
            dport: 4500,
            ..Default::default()
        }),
        replay_esn: o.esn.then(|| ReplayStateEsn {
            bmp_len: 1,
            replay_window: 32,
            bmp: vec![0],
            ..Default::default()
        }),
        ..Default::default()
    };
    XfrmState::build(0, cfg).ok()
}

fn xso(dir: u8, ty: u8, handle: u32) -> DevOffload {
    DevOffload {
        dev: narf_net::iface::DevUid::from_raw(7),
        net_ns_id: 0,
        dir,
        ty,
        flags: 0,
        handle,
    }
}

/// Ethernet + IPv4 `src` → `dst` carrying `proto` and `l4`.
fn ip4_frame(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00];
    let tot = (20 + l4.len()) as u16;
    f.extend_from_slice(&[0x45, 0]);
    f.extend_from_slice(&tot.to_be_bytes());
    f.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    let mut s = 0u32;
    for w in f[14..34].chunks(2) {
        s += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    f[24..26].copy_from_slice(&(!(s as u16)).to_be_bytes());
    f.extend_from_slice(l4);
    f
}

/// A UDP datagram's bytes (no checksum).
fn udp(len: usize) -> Vec<u8> {
    let mut u = vec![0x13, 0x88, 0x13, 0x89];
    u.extend_from_slice(&((8 + len) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend((0..len).map(|i| i as u8));
    u
}

/// `payload` with the RFC 4303 trailer (next header UDP).
fn with_trailer(payload: &[u8]) -> Vec<u8> {
    let clen = (payload.len() + 2).div_ceil(4) * 4;
    let pad = clen - payload.len() - 2;
    let mut p = payload.to_vec();
    p.extend((0..pad).map(|i| i as u8 + 1));
    p.push(pad as u8);
    p.push(IPPROTO_UDP);
    p
}

/// What `esp_output` hands a crypto-offload device: SPI, sequence
/// number, the sequence number as IV, the payload and trailer in the
/// clear, a zeroed ICV.
fn crypto_tx_frame(seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut esp = SPI_OUT.to_be_bytes().to_vec();
    esp.extend_from_slice(&seq.to_be_bytes());
    esp.extend_from_slice(&u64::from(seq).to_be_bytes());
    esp.extend_from_slice(&with_trailer(payload));
    esp.resize(esp.len() + 16, 0);
    ip4_frame(LOCAL, PEER, IPPROTO_ESP, &esp)
}

/// A peer's ESP packet for the inbound SA, sealed in software.
fn sealed_rx_frame(x: &XfrmState, seq: u32, payload: &[u8]) -> Option<Vec<u8>> {
    let sealed = x
        .esp
        .as_ref()?
        .seal(SPI_IN, seq, None, &with_trailer(payload))
        .ok()?;
    let mut esp = SPI_IN.to_be_bytes().to_vec();
    esp.extend_from_slice(&seq.to_be_bytes());
    esp.extend_from_slice(&sealed);
    Some(ip4_frame(PEER, LOCAL, IPPROTO_ESP, &esp))
}

fn stat(drv: &Mlx5Ipsec, name: &str) -> u64 {
    drv.stats_strings()
        .iter()
        .find(|(n, _)| *n == name)
        .map_or(u64::MAX, |(_, v)| *v)
}

/// Capability parsing, the IPsec DEK and the command / WQE layouts at
/// the `mlx5_ifc` offsets Linux uses.
fn smoke_mlx5_ipsec_caps_and_layouts() -> TestResult {
    let c = caps(true, true);
    let [g, e, f, i] = c.encode();
    kt_assert_eq!(IpsecCaps::parse(&g, &e, &f, &i), c);
    kt_assert_eq!(
        c.device_caps(),
        MLX5_IPSEC_CAP_CRYPTO | MLX5_IPSEC_CAP_PACKET_OFFLOAD | MLX5_IPSEC_CAP_ESN
    );
    kt_assert_eq!(
        caps(true, false).device_caps(),
        MLX5_IPSEC_CAP_CRYPTO | MLX5_IPSEC_CAP_ESN
    );
    kt_assert_eq!(caps(false, false).device_caps(), 0);
    let mut no_trailer = c;
    no_trailer.insert_trailer = false;
    kt_assert_eq!(
        no_trailer.device_caps(),
        MLX5_IPSEC_CAP_PACKET_OFFLOAD | MLX5_IPSEC_CAP_ESN
    );
    let mut no_obj = c;
    no_obj.general_obj_types = 1 << 0xc;
    kt_assert_eq!(no_obj.device_caps(), 0);
    // ipsec_offload is cmd_hca_cap bit 0x46a; the ipsec_cap bits lead.
    kt_assert_eq!(g[0x46a / 8] & (0x80 >> (0x46a % 8)), 0x80 >> (0x46a % 8));
    // full, crypto, esn, gcm-128 encrypt and decrypt; no gcm-256.
    kt_assert_eq!(i[0], 0xea);

    // CREATE_GENERAL_OBJECT (ENCRYPTION_KEY, IPsec purpose).
    let Ok(b) = create_dek_in(&KEY[..16], 0x11, DekPurpose::Ipsec) else {
        return TestResult::Fail("create_dek_in(IPsec)");
    };
    kt_assert_eq!(
        b[0x1b] & 0x0f,
        MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_IPSEC
    );
    kt_assert_eq!(&b[0x60..0x70], &KEY[..16]);

    // A rule: destinations, then counters; the match value in place.
    let mut value = vec![0u8; FTE_MATCH_LEN];
    value[0x70] = 0xab;
    let s = Spec {
        enable: MLX5_MATCH_MISC_PARAMETERS,
        value,
        ..Spec::default()
    };
    let a = Act {
        action: MLX5_FLOW_CONTEXT_ACTION_FWD_DEST
            | MLX5_FLOW_CONTEXT_ACTION_COUNT
            | MLX5_FLOW_CONTEXT_ACTION_CRYPTO_DECRYPT,
        crypto_obj: 0x77,
        ..Act::default()
    };
    let b = set_fte_in(
        0,
        5,
        9,
        3,
        &s,
        &a,
        &[Dest::Counter(0x99), Dest::Table(0x42)],
    );
    kt_assert_eq!(b.len(), SET_FTE_IN_LEN + 16);
    kt_assert_eq!(&b[0..2], &[0x09, 0x36]);
    kt_assert_eq!(read_bits_be(&b, FTE_FLOW_INDEX, 32), 9);
    kt_assert_eq!(read_bits_be(&b, FTE_CTX + FC_ACTION, 16), 0x100c);
    kt_assert_eq!(read_bits_be(&b, FTE_CTX + FC_CRYPTO_OBJ_ID, 32), 0x77);
    kt_assert_eq!(b[FTE_MATCH_VALUE_BYTE + 0x70], 0xab);
    kt_assert_eq!(&b[0x340..0x344], &[0x01, 0, 0, 0x42]);
    kt_assert_eq!(&b[0x348..0x34c], &[0, 0, 0, 0x99]);

    // ACCESS_ASO: opcode 0x2d, 4 DS, CQ update, the object id, a read.
    let upd = AsoUpdate {
        data_offset: 1,
        bitwise_data: 5,
        data_mask: 0xffff_ffff,
    };
    let w = aso_wqe(3, 0x55, 0x1234, 0x22, Some(&upd));
    kt_assert_eq!(&w[0..4], &[0, 0, 3, 0x2d]);
    kt_assert_eq!(&w[4..8], &[0, 0, 0x55, 4]);
    kt_assert_eq!((w[11], &w[12..16]), (0x08, &[0u8, 0, 0x12, 0x34][..]));
    kt_assert_eq!((w[16 + 7], w[16 + 13], w[16 + 15]), (1, 0x11, 1));

    // A send with an inline trailer: ctrl, eth, inline, data.
    let t = TxIpsec {
        eseg: [1; ETH_SEG_LEN],
        trailer: vec![9; 20],
    };
    let w = send_wqe(1, 0x44, 0x22, 100, Some(&t));
    kt_assert_eq!(w.len(), 16 + 16 + 32 + 16);
    kt_assert_eq!(w[7], 5);
    kt_assert_eq!(&w[32..36], &[0x80, 0, 0, 20]);
    kt_assert_eq!(&w[64..68], &[0, 0, 0, 100]);

    kt_assert!(is_rx_flow(0x8000_1234));
    kt_assert!(!is_rx_flow(0xc000_1234));
    kt_assert_eq!(metadata_handle(0x8012_3456), 0x12_3456);
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5/ipsec", smoke_mlx5_ipsec_caps_and_layouts);

/// `mlx5e_xfrm_validate_state`'s refusals; a larval acquire state takes
/// nothing; a device without the capabilities is no IPsec device.
fn smoke_mlx5_ipsec_validate_state() -> TestResult {
    let model = Mlx5IpsecModel::new();
    kt_assert_eq!(
        Mlx5Ipsec::new(model.clone(), RES, caps(false, false)).err(),
        Some(EOPNOTSUPP)
    );
    let Ok(drv) = Mlx5Ipsec::new(model.clone(), RES, caps(true, false)) else {
        return TestResult::Fail("Mlx5Ipsec::new");
    };
    let out = |ty| xso(XFRM_DEV_OFFLOAD_OUT, ty, 0);
    let refused: [(&str, SaOpt, u8); 8] = [
        (
            "auth",
            SaOpt {
                auth: true,
                ..SaOpt::default()
            },
            XFRM_DEV_OFFLOAD_CRYPTO,
        ),
        (
            "tfcpad",
            SaOpt {
                tfcpad: true,
                ..SaOpt::default()
            },
            XFRM_DEV_OFFLOAD_CRYPTO,
        ),
        (
            "encap",
            SaOpt {
                encap: true,
                ..SaOpt::default()
            },
            XFRM_DEV_OFFLOAD_CRYPTO,
        ),
        (
            "icv64",
            SaOpt {
                icv64: true,
                ..SaOpt::default()
            },
            XFRM_DEV_OFFLOAD_CRYPTO,
        ),
        (
            "aes256 without the caps",
            SaOpt {
                key256: true,
                ..SaOpt::default()
            },
            XFRM_DEV_OFFLOAD_CRYPTO,
        ),
        (
            "packet without the caps",
            SaOpt {
                reqid: 1,
                ..SaOpt::default()
            },
            XFRM_DEV_OFFLOAD_PACKET,
        ),
        ("type 0", SaOpt::default(), 0),
        ("type 9", SaOpt::default(), 9),
    ];
    for (what, o, ty) in refused {
        let Some(x) = sa(o) else {
            return TestResult::Fail(what);
        };
        if drv.state_add(&x, &out(ty)) != Err(EINVAL) {
            return TestResult::Fail(what);
        }
    }
    // Packet offload's own refusals.
    let Ok(pdrv) = Mlx5Ipsec::new(model.clone(), RES, caps(true, true)) else {
        return TestResult::Fail("Mlx5Ipsec::new(packet)");
    };
    let refused: [(&str, SaOpt); 4] = [
        ("no reqid", SaOpt::default()),
        (
            "tunnel",
            SaOpt {
                reqid: 1,
                tunnel: true,
                ..SaOpt::default()
            },
        ),
        (
            "soft >= hard",
            SaOpt {
                reqid: 1,
                packets: Some((10, 10)),
                ..SaOpt::default()
            },
        ),
        (
            "two rounds",
            SaOpt {
                reqid: 1,
                packets: Some((10, 1 << 31)),
                ..SaOpt::default()
            },
        ),
    ];
    for (what, o) in refused {
        let Some(x) = sa(o) else {
            return TestResult::Fail(what);
        };
        if pdrv.state_add(&x, &out(XFRM_DEV_OFFLOAD_PACKET)) != Err(EINVAL) {
            return TestResult::Fail(what);
        }
    }
    // An acquire-flow state is accepted without touching the device.
    let Some(x) = sa(SaOpt::default()) else {
        return TestResult::Fail("sa");
    };
    let before = model.log().len();
    let mut acq = out(XFRM_DEV_OFFLOAD_PACKET);
    acq.flags = XFRM_DEV_OFFLOAD_FLAG_ACQ;
    kt_assert_eq!(pdrv.state_add(&x, &acq), Ok(0));
    pdrv.state_delete(&x, &acq);
    pdrv.state_free(&x, &acq);
    kt_assert_eq!(model.log().len(), before);
    // A failing IPsec object (the second CREATE_GENERAL_OBJECT, after the
    // DEK's) takes its DEK with it.
    model.fail_next(MLX5_CMD_OP_CREATE_GENERAL_OBJECT, 1, 0x3);
    kt_assert_eq!(
        drv.state_add(&x, &out(XFRM_DEV_OFFLOAD_CRYPTO)),
        Err(EINVAL)
    );
    kt_assert_eq!(model.objects().deks, 0);
    drv.cleanup(None);
    pdrv.cleanup(None);
    kt_assert_eq!(model.objects(), Objects::default());
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5/ipsec", smoke_mlx5_ipsec_validate_state);

/// Crypto offload both ways: the device's ESP is what software opens,
/// what software seals the device opens in place and names by its
/// object id; a bad ICV is dropped and counted against the SA.
fn smoke_mlx5_ipsec_crypto_offload() -> TestResult {
    let model = Mlx5IpsecModel::new();
    let Ok(drv) = Mlx5Ipsec::new(model.clone(), RES, caps(true, false)) else {
        return TestResult::Fail("Mlx5Ipsec::new");
    };
    let (Some(xo), Some(xi)) = (
        sa(SaOpt::default()),
        sa(SaOpt {
            inbound: true,
            ..SaOpt::default()
        }),
    ) else {
        return TestResult::Fail("sa");
    };
    let Ok(ho) = drv.state_add(&xo, &xso(XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_CRYPTO, 0)) else {
        return TestResult::Fail("state_add(out)");
    };
    let Ok(hi) = drv.state_add(&xi, &xso(XFRM_DEV_OFFLOAD_IN, XFRM_DEV_OFFLOAD_CRYPTO, 0)) else {
        return TestResult::Fail("state_add(in)");
    };
    let so = xso(XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_CRYPTO, ho);
    let si = xso(XFRM_DEV_OFFLOAD_IN, XFRM_DEV_OFFLOAD_CRYPTO, hi);
    // Two IPsec DEKs, two objects with the salt and their DEK.
    kt_assert_eq!(
        model.dek_purposes(),
        vec![MLX5_GENERAL_OBJECT_TYPE_ENCRYPTION_KEY_PURPOSE_IPSEC; 2]
    );
    let Some(o) = model.obj(ho) else {
        return TestResult::Fail("no TX object");
    };
    kt_assert_eq!((o.esn_en, o.full_offload), (false, false));
    kt_assert!(model.salt_is(ho, &KEY[16..]));
    // The TX SA rule: encrypt with the object, match FT_META_IPSEC.
    let tx = model.ftes(MLX5_FLOW_TABLE_TYPE_NIC_TX, LEVEL_TX_SA);
    kt_assert_eq!(tx.len(), 1);
    let (_, r) = &tx[0];
    kt_assert_eq!(r.crypto_obj, ho);
    kt_assert!(r.action & MLX5_FLOW_CONTEXT_ACTION_CRYPTO_ENCRYPT != 0);
    kt_assert_eq!(
        read_bits_be(&r.value, M_REG_A, 32),
        u64::from(MLX5_ETH_WQE_FT_META_IPSEC)
    );
    kt_assert_eq!(
        read_bits_be(&r.value, M_OUTER_ESP_SPI, 32),
        u64::from(SPI_OUT)
    );
    let sa_counter = r.counters.first().copied().unwrap_or(0);

    // TX: the device encrypts what the stack built; software opens it.
    let payload = udp(37);
    let frame = crypto_tx_frame(1, &payload);
    let txo = XfrmTxOffload {
        dev: NonZeroU32::MIN.saturating_add(6),
        handle: ho,
        esp_offset: 20,
        proto: IPPROTO_UDP,
        ty: XFRM_DEV_OFFLOAD_CRYPTO,
    };
    kt_assert_eq!(drv.xmit(&frame, Some(&txo)), Ok(()));
    let wire = model.wire();
    kt_assert_eq!(wire.len(), 1);
    let w = &wire[0];
    kt_assert_eq!(w.len(), frame.len());
    kt_assert_eq!(&w[..34 + 8], &frame[..34 + 8]);
    kt_assert!(w[50..] != frame[50..]);
    let Some(esp) = xo.esp.as_ref() else {
        return TestResult::Fail("no software ESP");
    };
    let Ok(plain) = esp.open(SPI_OUT, 1, None, &w[34 + 8..]) else {
        return TestResult::Fail("software cannot open the device's ESP");
    };
    kt_assert_eq!(plain, with_trailer(&payload));
    // The SA rule counted the frame as the stack built it.
    kt_assert_eq!(model.counter(sa_counter), Some((1, frame.len() as u64)));
    // A frame for an SA the device does not hold is dropped and counted.
    let bad = XfrmTxOffload {
        handle: 0xdead,
        ..txo
    };
    kt_assert_eq!(drv.xmit(&frame, Some(&bad)), Err(EINVAL));
    kt_assert_eq!(stat(&drv, "ipsec_tx_drop_no_state"), 1);

    // RX: decrypted in place, named by the object id.
    let Some(rx) = sealed_rx_frame(&xi, 5, &payload) else {
        return TestResult::Fail("seal");
    };
    let out = model.rx(&rx);
    kt_assert_eq!(out.verdict, Verdict::Tir(RES.tirn));
    kt_assert_eq!(out.ft_metadata, hi | 1 << 31);
    kt_assert_eq!(
        &out.frame[50..50 + with_trailer(&payload).len()],
        &with_trailer(&payload)[..]
    );
    let Some(m) = drv.rx_handle(out.ft_metadata) else {
        return TestResult::Fail("rx_handle");
    };
    kt_assert!(Arc::ptr_eq(&m.state, &xi));
    kt_assert_eq!(m.status, CRYPTO_SUCCESS);
    // A bad ICV: dropped by the SA's status rule, counted as an
    // integrity failure.
    let mut bad = rx.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    kt_assert_eq!(model.rx(&bad).verdict, Verdict::Dropped);
    drv.state_update_stats(&xi, &si);
    kt_assert_eq!(xi.dynm.lock().stats.integrity_failed, 1);
    drv.state_update_stats(&xi, &si);
    kt_assert_eq!(xi.dynm.lock().stats.integrity_failed, 1);
    // Non-IPsec traffic misses the SA table.
    let plainf = ip4_frame(PEER, LOCAL, IPPROTO_UDP, &payload);
    let o = model.rx(&plainf);
    kt_assert_eq!((o.verdict, o.ft_metadata), (Verdict::Tir(RES.tirn), 0));
    kt_assert_eq!(stat(&drv, "ipsec_rx_pkts"), 1);
    kt_assert_eq!(stat(&drv, "ipsec_tx_pkts"), 1);

    // Delete: the metadata no longer names an SA.
    drv.state_delete(&xi, &si);
    kt_assert!(drv.rx_handle(out.ft_metadata).is_none());
    kt_assert_eq!(stat(&drv, "ipsec_rx_drop_sadb_miss"), 1);
    drv.state_free(&xi, &si);
    drv.state_delete(&xo, &so);
    drv.state_free(&xo, &so);
    kt_assert_eq!(drv.counts(), (0, 0));
    drv.cleanup(None);
    kt_assert_eq!(model.objects(), Objects::default());
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5/ipsec", smoke_mlx5_ipsec_crypto_offload);

fn policy(dir: u8, reqid: u32) -> Arc<XfrmPolicy> {
    let (s, d) = if dir == XFRM_DEV_OFFLOAD_OUT {
        (LOCAL, PEER)
    } else {
        (PEER, LOCAL)
    };
    let p = UserpolicyInfo {
        sel: Selector {
            family: AF_INET,
            saddr: addr(s),
            daddr: addr(d),
            prefixlen_s: 32,
            prefixlen_d: 32,
            proto: IPPROTO_UDP,
            ..Default::default()
        },
        dir: if dir == XFRM_DEV_OFFLOAD_OUT {
            XFRM_POLICY_OUT
        } else {
            XFRM_POLICY_IN
        },
        action: XFRM_POLICY_ALLOW,
        ..Default::default()
    };
    let t = UserTmpl {
        id: XfrmId {
            daddr: addr(d),
            spi: 0,
            proto: IPPROTO_ESP,
        },
        family: AF_INET,
        reqid,
        mode: XFRM_MODE_TRANSPORT,
        ..Default::default()
    };
    XfrmPolicy::new(&p, &[t], 0, Mark::default(), 0)
}

/// Packet offload: an outbound policy sets the reqid the SA rule matches,
/// the device adds the ESP header, numbers and encrypts the packet; an
/// inbound SA strips it again. The ASO counts the packet lifetime, and
/// the device's counters reach the SA's `curlft`.
fn smoke_mlx5_ipsec_packet_offload() -> TestResult {
    let model = Mlx5IpsecModel::new();
    let Ok(drv) = Mlx5Ipsec::new(model.clone(), RES, caps(true, true)) else {
        return TestResult::Fail("Mlx5Ipsec::new");
    };
    let (Some(xo), Some(xi)) = (
        sa(SaOpt {
            reqid: 5,
            packets: Some((60, 100)),
            ..SaOpt::default()
        }),
        sa(SaOpt {
            inbound: true,
            reqid: 5,
            ..SaOpt::default()
        }),
    ) else {
        return TestResult::Fail("sa");
    };
    let pdev = |dir| xso(dir, XFRM_DEV_OFFLOAD_PACKET, 0);
    let Ok(ho) = drv.state_add(&xo, &pdev(XFRM_DEV_OFFLOAD_OUT)) else {
        return TestResult::Fail("state_add(out)");
    };
    let Ok(hi) = drv.state_add(&xi, &pdev(XFRM_DEV_OFFLOAD_IN)) else {
        return TestResult::Fail("state_add(in)");
    };
    let (po, pi) = (
        policy(XFRM_DEV_OFFLOAD_OUT, 5),
        policy(XFRM_DEV_OFFLOAD_IN, 5),
    );
    let Ok(hpo) = drv.policy_add(&po, &pdev(XFRM_DEV_OFFLOAD_OUT)) else {
        return TestResult::Fail("policy_add(out)");
    };
    let Ok(hpi) = drv.policy_add(&pi, &pdev(XFRM_DEV_OFFLOAD_IN)) else {
        return TestResult::Fail("policy_add(in)");
    };
    kt_assert_eq!(drv.counts(), (2, 2));
    // The ASO: full offload, INC_SN from 1, the countdown armed.
    kt_assert!(model.obj(ho).is_some_and(|o| o.full_offload));
    let Some(a) = model.aso(ho) else {
        return TestResult::Fail("no ASO");
    };
    let g = |bit, w| read_bits_be(&a, bit, w);
    kt_assert_eq!(g(ASO_VALID, 1), 1);
    kt_assert_eq!(g(ASO_MODE, 2), MLX5_IPSEC_ASO_INC_SN);
    kt_assert_eq!(g(ASO_MODE_PARAMETER, 32), 1);
    kt_assert_eq!(g(ASO_REMOVE_FLOW_PKT_CNT, 32), 100);
    kt_assert_eq!(g(ASO_REMOVE_FLOW_SOFT_LFT, 32), 40);
    kt_assert_eq!((g(ASO_HARD_LFT_ARM, 1), g(ASO_SOFT_LFT_ARM, 1)), (1, 1));

    // TX: a plain UDP packet leaves as ESP with sequence number 1.
    let payload = udp(21);
    let frame = ip4_frame(LOCAL, PEER, IPPROTO_UDP, &payload);
    let pxo = XfrmTxOffload {
        dev: NonZeroU32::MIN.saturating_add(6),
        handle: ho,
        esp_offset: 20,
        proto: IPPROTO_UDP,
        ty: XFRM_DEV_OFFLOAD_PACKET,
    };
    kt_assert_eq!(drv.xmit(&frame, Some(&pxo)), Ok(()));
    let wire = model.wire();
    kt_assert_eq!(wire.len(), 1);
    let w = &wire[0];
    kt_assert_eq!(w[23], IPPROTO_ESP);
    kt_assert_eq!(&w[34..42], &[0x11, 0x22, 0x33, 0x44, 0, 0, 0, 1]);
    let Some(esp) = xo.esp.as_ref() else {
        return TestResult::Fail("no software ESP");
    };
    let Ok(plain) = esp.open(SPI_OUT, 1, None, &w[42..]) else {
        return TestResult::Fail("software cannot open the device's ESP");
    };
    kt_assert_eq!(plain, with_trailer(&payload));
    let Some(a) = model.aso(ho) else {
        return TestResult::Fail("no ASO");
    };
    kt_assert_eq!(read_bits_be(&a, ASO_MODE_PARAMETER, 32), 2);
    kt_assert_eq!(read_bits_be(&a, ASO_REMOVE_FLOW_PKT_CNT, 32), 99);
    // The SA's lifetime follows the device's counter.
    drv.state_update_stats(&xo, &xso(XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_PACKET, ho));
    kt_assert_eq!(xo.dynm.lock().curlft.packets, 1);

    // RX: decapsulated, delivered with the object id.
    let Some(rx) = sealed_rx_frame(&xi, 1, &payload) else {
        return TestResult::Fail("seal");
    };
    let out = model.rx(&rx);
    kt_assert_eq!(out.verdict, Verdict::Tir(RES.tirn));
    kt_assert_eq!(out.ft_metadata, hi | 1 << 31);
    kt_assert_eq!(out.frame, ip4_frame(PEER, LOCAL, IPPROTO_UDP, &payload));
    kt_assert!(drv.rx_handle(out.ft_metadata).is_some());

    // The soft lifetime fires after 60 packets: the event re-reads the
    // ASO through an ACCESS_ASO WQE.
    model.aso_edit(ho, |a| {
        write_bits_be(a, ASO_REMOVE_FLOW_PKT_CNT, 32, 41);
    });
    kt_assert_eq!(drv.xmit(&frame, Some(&pxo)), Ok(()));
    kt_assert_eq!(model.events(), vec![ho]);
    let n = model.aso_wqes().len();
    drv.handle_event(ho);
    kt_assert_eq!(model.aso_wqes().len(), n + 1);

    drv.policy_delete(
        &po,
        &xso(XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_PACKET, hpo),
    );
    drv.policy_delete(&pi, &xso(XFRM_DEV_OFFLOAD_IN, XFRM_DEV_OFFLOAD_PACKET, hpi));
    for (x, s) in [
        (&xo, xso(XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_PACKET, ho)),
        (&xi, xso(XFRM_DEV_OFFLOAD_IN, XFRM_DEV_OFFLOAD_PACKET, hi)),
    ] {
        drv.state_delete(x, &s);
        drv.state_free(x, &s);
    }
    kt_assert_eq!(drv.counts(), (0, 0));
    drv.cleanup(None);
    kt_assert_eq!(model.objects(), Objects::default());
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5/ipsec", smoke_mlx5_ipsec_packet_offload);

/// ESN: a crypto SA moves its overlap bit when the window passes the
/// middle of the sequence space (`advance_esn` → MODIFY_GENERAL_OBJECT);
/// a packet SA's ESN event bumps the MSB and re-arms the ASO.
fn smoke_mlx5_ipsec_esn() -> TestResult {
    let model = Mlx5IpsecModel::new();
    let Ok(drv) = Mlx5Ipsec::new(model.clone(), RES, caps(true, true)) else {
        return TestResult::Fail("Mlx5Ipsec::new");
    };
    let Some(x) = sa(SaOpt {
        esn: true,
        ..SaOpt::default()
    }) else {
        return TestResult::Fail("sa(esn)");
    };
    let Ok(h) = drv.state_add(&x, &xso(XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_CRYPTO, 0)) else {
        return TestResult::Fail("state_add(esn)");
    };
    let s = xso(XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_CRYPTO, h);
    let esn = |o: ObjView| (o.esn_msb, o.overlap);
    kt_assert_eq!(model.obj(h).map(|o| o.esn_en), Some(true));
    kt_assert_eq!(model.obj(h).map(esn), Some((0, false)));
    // Below the middle: nothing to tell the device.
    drv.state_advance_esn(&x, &s);
    kt_assert_eq!(model.modifies(), 0);
    x.dynm.lock().replay.esn.oseq = ESN_SCOPE_MID + 40;
    drv.state_advance_esn(&x, &s);
    kt_assert_eq!(model.modifies(), 1);
    kt_assert_eq!(model.obj(h).map(esn), Some((0, true)));
    // Past the wrap: the window bottom is low again, in the next epoch.
    {
        let mut d = x.dynm.lock();
        d.replay.esn.oseq = 40;
        d.replay.esn.oseq_hi = 1;
        d.replay.esn.seq = 40;
        d.replay.esn.seq_hi = 1;
    }
    drv.state_advance_esn(&x, &s);
    kt_assert_eq!(model.modifies(), 2);
    kt_assert_eq!(model.obj(h).map(esn), Some((1, false)));
    drv.state_delete(&x, &s);
    drv.state_free(&x, &s);

    // Packet offload: the device raised its ESN event with the low half
    // past the wrap.
    let Some(y) = sa(SaOpt {
        esn: true,
        reqid: 9,
        ..SaOpt::default()
    }) else {
        return TestResult::Fail("sa(esn, packet)");
    };
    let Ok(hp) = drv.state_add(&y, &xso(XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_PACKET, 0)) else {
        return TestResult::Fail("state_add(esn, packet)");
    };
    model.aso_edit(hp, |a| {
        write_bits_be(a, ASO_ESN_EVENT_ARM, 1, 0);
        write_bits_be(a, ASO_MODE_PARAMETER, 32, 3);
    });
    drv.handle_event(hp);
    kt_assert_eq!(model.obj(hp).map(esn), Some((1, false)));
    kt_assert_eq!(
        model
            .aso(hp)
            .map(|a| read_bits_be(&a, ASO_ESN_EVENT_ARM, 1)),
        Some(1)
    );
    let sp = xso(XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_PACKET, hp);
    drv.state_delete(&y, &sp);
    drv.state_free(&y, &sp);
    drv.cleanup(None);
    kt_assert_eq!(model.objects(), Objects::default());
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5/ipsec", smoke_mlx5_ipsec_esn);

fn send(_: &[u8], _: narf_net::TxMeta) -> core::result::Result<(), ()> {
    Ok(())
}

/// `mlx5e_ipsec_build_netdev`: the ops and `esp-hw-offload` on the
/// interface; cleanup takes them away.
fn smoke_mlx5_ipsec_netdev() -> TestResult {
    let model = Mlx5IpsecModel::new();
    let Ok(drv) = Mlx5Ipsec::new(model.clone(), RES, caps(true, false)) else {
        return TestResult::Fail("Mlx5Ipsec::new");
    };
    let name = iface::register("mlx5ip%d", [2, 0x4d, 0x4c, 0x58, 0x35, 2], send);
    kt_assert!(drv.build_netdev(&name));
    let Some(dev) = iface::lookup(&name) else {
        return TestResult::Fail("lookup");
    };
    kt_assert!(iface::active_features(&name).unwrap_or(0) & NETIF_F_HW_ESP != 0);
    kt_assert!(xdev::xfrmdev_ops(dev.uid).is_some());
    drv.cleanup(Some(&name));
    kt_assert!(xdev::xfrmdev_ops(dev.uid).is_none());
    let _ = iface::unregister(&name);
    kt_assert_eq!(model.objects(), Objects::default());
    TestResult::Pass
}
kernel_test_in!("drivers/net/mlx5/ipsec", smoke_mlx5_ipsec_netdev);
