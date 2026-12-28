// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/net/ethernet/intel/ixgbe/ixgbe_ipsec.c, drivers/net/ethernet/intel/ixgbe/ixgbe_ipsec.h, drivers/net/ethernet/intel/ixgbe/ixgbe_sriov.c, drivers/net/ethernet/intel/ixgbe/ixgbe_main.c
// Linux kernel credits: see LICENSES.md.

//! ixgbe IPsec offload against the fixture's model of the security
//! block ([`super::IpsModel`]): the SA rows the device latched (keys,
//! salt, SPI, IP table, mode bits), the RX descriptors it writes back,
//! and the TX descriptors the driver posts. Every test ends with no key
//! in the model, its tables or its staging registers.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::num::NonZeroU32;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::ktls::Zeroizing;
use narf_net::xfrm::algo::AlgSpec;
use narf_net::xfrm::device::{
    DevOffload, XfrmDevOps, XfrmTxOffload, CRYPTO_SUCCESS, XFRM_DEV_OFFLOAD_CRYPTO,
    XFRM_DEV_OFFLOAD_IN, XFRM_DEV_OFFLOAD_OUT, XFRM_DEV_OFFLOAD_PACKET,
};
use narf_net::xfrm::state::{StateConfig, XfrmState};
use narf_net::xfrm::uapi::{
    UsersaInfo, XfrmId, AF_INET, AF_INET6, IPPROTO_ESP, XFRM_MODE_TRANSPORT, XFRM_MODE_TUNNEL,
};
use narf_net::TxMeta;

use super::super::ipsec::*;
use super::super::queues::RegBank;
use super::super::rxdesc::{rx_accept, AdvRxDescWb, ADV_RXD_STAT_DD, ADV_RXD_STAT_EOP};
use super::super::vmdq::{
    dispatch_vf_message_ipsec, pfmbmem, DispatchOutcome, VfTable, VF_IPSEC_ADD, VF_IPSEC_DEL,
    VF_RESET, VT_MSGTYPE_ACK, VT_MSGTYPE_NACK,
};
use super::super::{tx_plan, ADVTXD_DCMD_DEXT, ADVTXD_DTYP_CTXT, ADVTXD_MACLEN_SHIFT};
use super::FakeBank;

/// rfc4106 key material: a 128-bit AES key and the 32-bit salt.
const KEY: [u8; 20] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0xa0, 0xa1, 0xa2, 0xa3,
];
/// `KEY` as `IPS*KEY(0..4)` hold it (`cpu_to_be32(key[3 - i])`) and the
/// salt (`cpu_to_be32(key[4])`).
const KEY_REGS: [u32; 5] = [0x0c0d0e0f, 0x08090a0b, 0x04050607, 0x00010203, 0xa0a1a2a3];
/// 192.0.2.1.
const V4: [u8; 16] = [192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// 192.0.2.1 in the IP table: the last word, the address bytes as a
/// little-endian load.
const V4_ROW: [u32; 4] = [0, 0, 0, 0x0102_00c0];
/// 2001:db8::1.
const V6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const V6_ROW: [u32; 4] = [0xb80d_0120, 0, 0, 0x0100_0000];
const SPI: u32 = 0x1122_3344;
/// `SPI` in `IPSRXSPI` (`cpu_to_le32((__force u32)spi)`).
const SPI_REG: u32 = 0x4433_2211;

const EACCES: i32 = 13;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ENOSPC: i32 = 28;
const EOPNOTSUPP: i32 = 95;

static DELAYS: AtomicU32 = AtomicU32::new(0);

const ENV: Env = Env {
    link_up: true,
    udelay: |_| {
        DELAYS.fetch_add(1, Ordering::Relaxed);
    },
    vfs_veb: false,
};

/// A fixture bank whose security block reports ready (no drain wait).
fn ready_bank() -> FakeBank {
    let mut bank = FakeBank::new();
    bank.write32(REG_SECTXSTAT, SECTXSTAT_SECTX_RDY);
    bank.write32(REG_SECRXSTAT, SECRXSTAT_SECRX_RDY);
    bank
}

fn req<'a>(dir: u8, spi: u32, family: u16, daddr: [u8; 16], key: &'a [u8], bits: u32) -> SaReq<'a> {
    SaReq {
        dir,
        ty: XFRM_DEV_OFFLOAD_CRYPTO,
        proto: IPPROTO_ESP,
        mode: XFRM_MODE_TRANSPORT,
        family,
        spi,
        daddr,
        aead: Some(Aead {
            name: AES_GCM_NAME,
            icv_bits: 128,
            key_bits: bits,
            key,
        }),
        comp: false,
        encap: false,
        xs: None,
    }
}

fn engine_stopped(bank: &FakeBank) -> bool {
    bank.read32(REG_SECTXCTRL) == SECTXCTRL_SECTX_DIS
        && bank.read32(REG_SECRXCTRL) == SECRXCTRL_SECRX_DIS
        && bank.read32(REG_IPSTXIDX) & RXTXIDX_IPS_EN == 0
        && bank.read32(REG_IPSRXIDX) & RXTXIDX_IPS_EN == 0
        && bank.read32(REG_SECTXBUFFAF) == 0x250
        && bank.read32(REG_SECTXMINIFG) & 0xf == 1
}

fn engine_started(bank: &FakeBank) -> bool {
    bank.read32(REG_SECTXCTRL) == SECTXCTRL_STORE_FORWARD
        && bank.read32(REG_SECRXCTRL) == 0
        && bank.read32(REG_IPSTXIDX) & RXTXIDX_IPS_EN != 0
        && bank.read32(REG_IPSRXIDX) & RXTXIDX_IPS_EN != 0
        && bank.read32(REG_SECTXBUFFAF) & 0x3ff == 0x15
        && bank.read32(REG_SECTXMINIFG) & 0xf == 3
}

fn rx_row(bank: &FakeBank, idx: usize) -> [u32; 6] {
    bank.ips.rx_key.get(&idx).copied().unwrap_or([0; 6])
}

/// The end of every test: no key left in the model, then scrub it.
fn finish(mut bank: FakeBank, t: IpsecTables) -> TestResult {
    let (rx, tx) = t.counts();
    drop(t);
    let leaked = bank.ips_key_material();
    let bad = bank.ips.bad_index;
    bank.ips_scrub();
    if rx != 0 || tx != 0 {
        return TestResult::Fail("ipsec: SAs left in the tables");
    }
    if leaked {
        return TestResult::Fail("ipsec: key material left in the device tables");
    }
    if bad {
        return TestResult::Fail("ipsec: a latch named a row the table lacks");
    }
    TestResult::Pass
}

fn smoke_ixgbe_ipsec_sa_tables() -> TestResult {
    let mut bank = ready_bank();
    if !supported(&bank) {
        return TestResult::Fail("ipsec: ready security block reported absent");
    }
    let mut t = IpsecTables::new();
    t.init(&mut bank, ENV);
    if !engine_stopped(&bank) || t.enabled() {
        return TestResult::Fail("ipsec: init left the engine running");
    }
    // RX, IPv4: key row, SPI row, IP row, then the engine starts.
    if t.add_sa(
        &mut bank,
        ENV,
        req(XFRM_DEV_OFFLOAD_IN, SPI, AF_INET, V4, &KEY, 160),
    ) != Ok(0)
    {
        return TestResult::Fail("ipsec: first RX SA handle");
    }
    let esp_mode = RXMOD_VALID | RXMOD_PROTO_ESP | RXMOD_DECRYPT;
    let mut want = [0u32; 6];
    want[..5].copy_from_slice(&KEY_REGS);
    want[5] = esp_mode;
    if rx_row(&bank, 0) != want {
        return TestResult::Fail("ipsec: RX key row (key order, salt, mode)");
    }
    if bank.ips.rx_spi.get(&0) != Some(&(SPI_REG, 0)) {
        return TestResult::Fail("ipsec: RX SPI row");
    }
    if bank.ips.rx_ip.get(&0) != Some(&V4_ROW) {
        return TestResult::Fail("ipsec: RX IP row (IPv4 in the last word)");
    }
    if !engine_started(&bank) || !t.enabled() {
        return TestResult::Fail("ipsec: first SA did not start the engine");
    }
    // Same destination: the IP row is shared.
    if t.add_sa(
        &mut bank,
        ENV,
        req(XFRM_DEV_OFFLOAD_IN, SPI + 1, AF_INET, V4, &KEY, 160),
    ) != Ok(1)
    {
        return TestResult::Fail("ipsec: second RX SA handle");
    }
    if bank.ips.rx_spi.get(&1) != Some(&(u32::from_le_bytes((SPI + 1).to_be_bytes()), 0))
        || bank.ips.rx_ip.get(&1) != Some(&[0; 4])
    {
        return TestResult::Fail("ipsec: same destination did not share its IP row");
    }
    // IPv6: its own IP row and the IPV6 mode bit.
    if t.add_sa(
        &mut bank,
        ENV,
        req(XFRM_DEV_OFFLOAD_IN, SPI, AF_INET6, V6, &KEY, 160),
    ) != Ok(2)
    {
        return TestResult::Fail("ipsec: IPv6 RX SA handle");
    }
    if bank.ips.rx_ip.get(&1) != Some(&V6_ROW)
        || bank.ips.rx_spi.get(&2) != Some(&(SPI_REG, 1))
        || rx_row(&bank, 2)[5] != esp_mode | RXMOD_IPV6
    {
        return TestResult::Fail("ipsec: IPv6 RX rows");
    }
    // A 128-bit key carries no salt.
    let mut unsalted = KEY_REGS;
    unsalted[4] = 0;
    if t.add_sa(
        &mut bank,
        ENV,
        req(XFRM_DEV_OFFLOAD_IN, SPI + 2, AF_INET, V4, &KEY[..16], 128),
    ) != Ok(3)
        || rx_row(&bank, 3)[..5] != unsalted
    {
        return TestResult::Fail("ipsec: 128-bit key row");
    }
    // TX: handles start at 1024.
    if t.add_sa(
        &mut bank,
        ENV,
        req(XFRM_DEV_OFFLOAD_OUT, SPI, AF_INET, V4, &KEY, 160),
    ) != Ok(1024)
        || bank.ips.tx.get(&0) != Some(&KEY_REGS)
    {
        return TestResult::Fail("ipsec: TX SA row");
    }
    // Refusals, in `ixgbe_ipsec_add_sa`'s order.
    let refuse: [(&'static str, i32, SaReq<'_>); 10] = [
        ("ipsec: non-rfc4106 AEAD accepted", EINVAL, {
            let mut r = req(XFRM_DEV_OFFLOAD_IN, 9, AF_INET, V4, &KEY, 160);
            r.aead = Some(Aead {
                name: "gcm(aes)",
                icv_bits: 128,
                key_bits: 160,
                key: &KEY,
            });
            r
        }),
        ("ipsec: 96-bit ICV accepted", EINVAL, {
            let mut r = req(XFRM_DEV_OFFLOAD_IN, 9, AF_INET, V4, &KEY, 160);
            r.aead = Some(Aead {
                name: AES_GCM_NAME,
                icv_bits: 96,
                key_bits: 160,
                key: &KEY,
            });
            r
        }),
        (
            "ipsec: 224-bit key accepted",
            EINVAL,
            req(XFRM_DEV_OFFLOAD_OUT, 9, AF_INET, V4, &KEY, 224),
        ),
        (
            "ipsec: key shorter than its length accepted",
            EINVAL,
            req(XFRM_DEV_OFFLOAD_OUT, 9, AF_INET, V4, &KEY[..8], 160),
        ),
        ("ipsec: tunnel mode accepted", EINVAL, {
            let mut r = req(XFRM_DEV_OFFLOAD_IN, 9, AF_INET, V4, &KEY, 160);
            r.mode = XFRM_MODE_TUNNEL;
            r
        }),
        ("ipsec: packet offload accepted", EINVAL, {
            let mut r = req(XFRM_DEV_OFFLOAD_OUT, 9, AF_INET, V4, &KEY, 160);
            r.ty = XFRM_DEV_OFFLOAD_PACKET;
            r
        }),
        ("ipsec: IPComp SA accepted", EINVAL, {
            let mut r = req(XFRM_DEV_OFFLOAD_IN, 9, AF_INET, V4, &KEY, 160);
            r.proto = 108;
            r
        }),
        ("ipsec: RX SA with compression accepted", EINVAL, {
            let mut r = req(XFRM_DEV_OFFLOAD_IN, 9, AF_INET, V4, &KEY, 160);
            r.comp = true;
            r
        }),
        ("ipsec: SA without an AEAD accepted", EINVAL, {
            let mut r = req(XFRM_DEV_OFFLOAD_IN, 9, AF_INET, V4, &KEY, 160);
            r.aead = None;
            r
        }),
        ("ipsec: UDP-encapsulated SA not EOPNOTSUPP", EOPNOTSUPP, {
            let mut r = req(XFRM_DEV_OFFLOAD_OUT, 9, AF_INET, V4, &KEY, 160);
            r.encap = true;
            r
        }),
    ];
    for (what, errno, r) in refuse {
        if t.add_sa(&mut bank, ENV, r) != Err(errno) {
            return TestResult::Fail(what);
        }
    }
    let veb = Env {
        vfs_veb: true,
        ..ENV
    };
    if t.add_sa(
        &mut bank,
        veb,
        req(XFRM_DEV_OFFLOAD_OUT, 9, AF_INET, V4, &KEY, 160),
    ) != Err(EOPNOTSUPP)
    {
        return TestResult::Fail("ipsec: TX SA with VFs in VEB mode");
    }
    // A destination the management controller filters.
    let other = [198, 51, 100, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    bank.write32(0x05820, 1 << 24);
    bank.write32(0x05824, 1 << 16);
    bank.write32(0x058B0 + 0x30, u32::from_le_bytes([198, 51, 100, 7]));
    let clash = t.add_sa(
        &mut bank,
        ENV,
        req(XFRM_DEV_OFFLOAD_IN, 9, AF_INET, other, &KEY, 160),
    );
    bank.write32(0x05820, 0);
    bank.write32(0x05824, 0);
    bank.write32(0x058B0 + 0x30, 0);
    if clash != Err(EINVAL) {
        return TestResult::Fail("ipsec: management IP clash accepted");
    }
    if t.counts() != (4, 1) {
        return TestResult::Fail("ipsec: a refusal changed the tables");
    }
    // Deletes zero the rows; the shared IP row goes with its last user.
    t.del_sa(&mut bank, ENV, XFRM_DEV_OFFLOAD_IN, 0);
    if rx_row(&bank, 0) != [0; 6] || bank.ips.rx_spi.get(&0) != Some(&(0, 0)) {
        return TestResult::Fail("ipsec: deleted RX rows not zeroed");
    }
    if bank.ips.rx_ip.get(&0) != Some(&V4_ROW) {
        return TestResult::Fail("ipsec: IP row dropped while still shared");
    }
    t.del_sa(&mut bank, ENV, XFRM_DEV_OFFLOAD_IN, 1);
    t.del_sa(&mut bank, ENV, XFRM_DEV_OFFLOAD_IN, 3);
    if bank.ips.rx_ip.get(&0) != Some(&[0; 4]) {
        return TestResult::Fail("ipsec: IP row kept after its last SA");
    }
    // A handle the table does not hold is ignored.
    t.del_sa(&mut bank, ENV, XFRM_DEV_OFFLOAD_IN, 77);
    t.del_sa(&mut bank, ENV, XFRM_DEV_OFFLOAD_OUT, 5000);
    t.del_sa(&mut bank, ENV, XFRM_DEV_OFFLOAD_IN, 2);
    if !t.enabled() {
        return TestResult::Fail("ipsec: engine stopped with a TX SA left");
    }
    t.del_sa(&mut bank, ENV, XFRM_DEV_OFFLOAD_OUT, 1024);
    if t.enabled() || !engine_stopped(&bank) {
        return TestResult::Fail("ipsec: engine still running with no SA");
    }
    // 128 IP rows: a 129th destination has no row; a known one shares.
    let dst = |i: usize| {
        let mut a = [0u8; 16];
        a[..4].copy_from_slice(&[10, 0, (i >> 8) as u8, i as u8]);
        a
    };
    for i in 0..MAX_RX_IP {
        if t.add_sa(
            &mut bank,
            ENV,
            req(
                XFRM_DEV_OFFLOAD_IN,
                0x100 + i as u32,
                AF_INET,
                dst(i),
                &KEY,
                160,
            ),
        )
        .is_err()
        {
            return TestResult::Fail("ipsec: IP table holds fewer than 128 rows");
        }
    }
    if t.add_sa(
        &mut bank,
        ENV,
        req(
            XFRM_DEV_OFFLOAD_IN,
            0x900,
            AF_INET,
            dst(MAX_RX_IP),
            &KEY,
            160,
        ),
    ) != Err(ENOSPC)
    {
        return TestResult::Fail("ipsec: 129th destination accepted");
    }
    let shared = t.add_sa(
        &mut bank,
        ENV,
        req(XFRM_DEV_OFFLOAD_IN, 0x901, AF_INET, dst(5), &KEY, 160),
    );
    if shared != Ok(MAX_RX_IP as u32) || bank.ips.rx_spi.get(&MAX_RX_IP).map(|r| r.1) != Some(5) {
        return TestResult::Fail("ipsec: full IP table refused a known destination");
    }
    for h in 0..=MAX_RX_IP as u32 {
        t.del_sa(&mut bank, ENV, XFRM_DEV_OFFLOAD_IN, h);
    }
    // 1024 TX rows, then ENOSPC.
    for i in 0..MAX_SA {
        if t.add_sa(
            &mut bank,
            ENV,
            req(XFRM_DEV_OFFLOAD_OUT, i as u32, AF_INET, V4, &KEY, 160),
        ) != Ok(BASE_TX_INDEX + i as u32)
        {
            return TestResult::Fail("ipsec: TX table holds fewer than 1024 rows");
        }
    }
    if t.add_sa(
        &mut bank,
        ENV,
        req(XFRM_DEV_OFFLOAD_OUT, 0, AF_INET, V4, &KEY, 160),
    ) != Err(ENOSPC)
    {
        return TestResult::Fail("ipsec: 1025th TX SA accepted");
    }
    for i in 0..MAX_SA as u32 {
        t.del_sa(&mut bank, ENV, XFRM_DEV_OFFLOAD_OUT, BASE_TX_INDEX + i);
    }
    finish(bank, t)
}
kernel_test_in!("drivers/net/ixgbe/ipsec", smoke_ixgbe_ipsec_sa_tables);

/// `ixgbe_ipsec_stop_data` without link: loop the MAC back, wait at most
/// 21 x 10 ms for the block to drain, undo the loopback.
fn smoke_ixgbe_ipsec_stop_without_link() -> TestResult {
    let mut bank = FakeBank::new();
    let mut t = IpsecTables::new();
    let down = Env {
        link_up: false,
        ..ENV
    };
    let before = DELAYS.load(Ordering::Relaxed);
    t.init(&mut bank, down);
    let waits = DELAYS.load(Ordering::Relaxed) - before;
    // One 3 ms settle plus 21 polls (Linux `limit = 20; ... limit--`).
    if waits != 22 {
        return TestResult::Fail("ipsec: drain wait is not Linux's bound");
    }
    if bank.read32(0x04330) & 1 != 0 || bank.read32(0x04240) & 0x8000 != 0 {
        return TestResult::Fail("ipsec: MAC loopback left on");
    }
    if !engine_stopped(&bank) {
        return TestResult::Fail("ipsec: engine running after init");
    }
    finish(bank, t)
}
kernel_test_in!(
    "drivers/net/ixgbe/ipsec",
    smoke_ixgbe_ipsec_stop_without_link
);

/// The driver's port for these tests: the fixture bank and its tables.
struct Fixture {
    inner: IrqSafeSpinLock<Option<(FakeBank, IpsecTables)>>,
}

impl IpsecPort for Fixture {
    fn with_engine<R>(
        &self,
        f: impl FnOnce(&mut dyn RegBank, &mut IpsecTables, Env) -> R,
    ) -> Option<R> {
        let mut g = self.inner.lock();
        let (bank, t) = g.as_mut()?;
        Some(f(bank, t, ENV))
    }
}

fn state(spi: u32, family: u16, daddr: [u8; 16], replay_window: u8) -> Option<Arc<XfrmState>> {
    let info = UsersaInfo {
        id: XfrmId {
            daddr,
            spi,
            proto: IPPROTO_ESP,
        },
        family,
        mode: XFRM_MODE_TRANSPORT,
        replay_window,
        ..Default::default()
    };
    let cfg = StateConfig {
        info,
        aead: Some(AlgSpec {
            name: AES_GCM_NAME.into(),
            key: Zeroizing::new(KEY.to_vec()),
            key_bits: 160,
            icv_bits: 128,
        }),
        ..Default::default()
    };
    XfrmState::build(0, cfg).ok()
}

fn xso(dir: u8, handle: u32) -> DevOffload {
    DevOffload {
        dev: narf_net::iface::DevUid::from_raw(7),
        net_ns_id: 0,
        dir,
        ty: XFRM_DEV_OFFLOAD_CRYPTO,
        flags: 0,
        handle,
    }
}

/// An Ethernet + IPv4 (or IPv6) + ESP frame to `daddr`: header, IV,
/// `payload` bytes, the RFC 4303 trailer padded to 4, a zero ICV.
fn esp_frame(v6: bool, daddr: &[u8; 16], spi: u32, payload: usize) -> Vec<u8> {
    let clen = (payload + 2).div_ceil(4) * 4;
    let pad = clen - payload - 2;
    let esp_len = 8 + 8 + clen + 16;
    let mut f = alloc::vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2];
    if v6 {
        f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
        f.extend_from_slice(&(esp_len as u16).to_be_bytes());
        f.extend_from_slice(&[IPPROTO_ESP, 64]);
        f.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        f.extend_from_slice(daddr);
    } else {
        f.extend_from_slice(&[0x08, 0x00, 0x45, 0]);
        f.extend_from_slice(&((20 + esp_len) as u16).to_be_bytes());
        f.extend_from_slice(&[0, 0, 0x40, 0, 64, IPPROTO_ESP, 0, 0, 192, 0, 2, 2]);
        f.extend_from_slice(&daddr[..4]);
    }
    f.extend_from_slice(&spi.to_be_bytes());
    f.extend_from_slice(&1u32.to_be_bytes());
    f.extend_from_slice(&1u64.to_be_bytes());
    f.resize(f.len() + payload, 0x5a);
    for i in 0..pad {
        f.push(i as u8 + 1);
    }
    f.push(pad as u8);
    f.push(6);
    f.resize(f.len() + 16, 0);
    f
}

/// What the security block writes back for `frame`: `SECP` and the ESP
/// packet type when an enabled RX row matches (an IP row with the
/// destination, an SPI row naming it, a valid ESP key row of the
/// frame's family), plus the authentication-failure code if `bad_icv`.
fn model_rx(bank: &FakeBank, frame: &[u8], bad_icv: bool) -> AdvRxDescWb {
    let mut wb = AdvRxDescWb {
        status_error: ADV_RXD_STAT_DD | ADV_RXD_STAT_EOP,
        length: frame.len() as u16,
        ..Default::default()
    };
    let word = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let (v6, row, proto, l4) = match u16::from_be_bytes([frame[12], frame[13]]) {
        0x0800 => {
            let ihl = usize::from(frame[14] & 0xf) * 4;
            (false, [0, 0, 0, word(&frame[30..34])], frame[23], 14 + ihl)
        }
        0x86dd => {
            let a = &frame[38..54];
            (
                true,
                core::array::from_fn(|i| word(&a[4 * i..])),
                frame[20],
                54,
            )
        }
        _ => return wb,
    };
    wb.lo = if v6 {
        RXDADV_PKTTYPE_IPV6
    } else {
        RXDADV_PKTTYPE_IPV4
    };
    if proto != IPPROTO_ESP || bank.reg(REG_IPSRXIDX) & RXTXIDX_IPS_EN == 0 {
        return wb;
    }
    let spi = word(&frame[l4..]);
    let Some(ip) = bank
        .ips
        .rx_ip
        .iter()
        .find(|(_, r)| **r == row)
        .map(|(i, _)| *i)
    else {
        return wb;
    };
    let hit = bank.ips.rx_spi.iter().any(|(i, (s, ipi))| {
        *s == spi
            && *ipi as usize == ip
            && bank.ips.rx_key.get(i).is_some_and(|k| {
                k[5] & (RXMOD_VALID | RXMOD_PROTO_ESP) == RXMOD_VALID | RXMOD_PROTO_ESP
                    && (k[5] & RXMOD_IPV6 != 0) == v6
            })
    });
    if hit {
        wb.status_error |= RXDADV_STAT_SECP;
        wb.lo |= RXDADV_PKTTYPE_IPSEC_ESP;
        if bad_icv {
            wb.status_error |= RXDADV_ERR_IPSEC_AUTH_FAILED;
        }
    }
    wb
}

fn smoke_ixgbe_ipsec_xfrmdev_ops() -> TestResult {
    let mut bank = ready_bank();
    let mut t = IpsecTables::new();
    t.init(&mut bank, ENV);
    let fx = Fixture {
        inner: IrqSafeSpinLock::new(Some((bank, t))),
    };
    let ops = IxgbeXfrmOps::new(fx);
    let (Some(x_in), Some(x_out), Some(x_out2)) = (
        state(SPI, AF_INET, V4, 32),
        state(0x5566_7788, AF_INET, V4, 0),
        state(0x5566_7789, AF_INET, V4, 0),
    ) else {
        return TestResult::Fail("ipsec: could not build the rfc4106 SAs");
    };
    let r = ixgbe_ipsec_ops_body(&ops, &x_in, &x_out, &x_out2);
    let Some((mut bank, t)) = ops.port().inner.lock().take() else {
        return TestResult::Fail("ipsec: fixture lost its bank");
    };
    if !matches!(r, TestResult::Pass) {
        drop(t);
        bank.ips_scrub();
        return r;
    }
    finish(bank, t)
}
kernel_test_in!("drivers/net/ixgbe/ipsec", smoke_ixgbe_ipsec_xfrmdev_ops);

fn ixgbe_ipsec_ops_body(
    ops: &IxgbeXfrmOps<Fixture>,
    x_in: &Arc<XfrmState>,
    x_out: &Arc<XfrmState>,
    x_out2: &Arc<XfrmState>,
) -> TestResult {
    let h_in = match ops.state_add(x_in, &xso(XFRM_DEV_OFFLOAD_IN, 0)) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("ipsec: xdo_dev_state_add refused an RX SA"),
    };
    let (h_out, h_out2) = match (
        ops.state_add(x_out, &xso(XFRM_DEV_OFFLOAD_OUT, 0)),
        ops.state_add(x_out2, &xso(XFRM_DEV_OFFLOAD_OUT, 0)),
    ) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return TestResult::Fail("ipsec: xdo_dev_state_add refused a TX SA"),
    };
    if (h_in, h_out, h_out2) != (0, 1024, 1025) {
        return TestResult::Fail("ipsec: offload handles");
    }
    let r = {
        let mut g = ops.port().inner.lock();
        match g.as_mut() {
            Some((bank, t)) => rx_tx_checks(bank, t, x_in),
            None => TestResult::Fail("ipsec: fixture lost its bank"),
        }
    };
    if !matches!(r, TestResult::Pass) {
        return r;
    }
    ops.state_delete(x_in, &xso(XFRM_DEV_OFFLOAD_IN, h_in));
    ops.state_delete(x_out, &xso(XFRM_DEV_OFFLOAD_OUT, h_out));
    ops.state_delete(x_out2, &xso(XFRM_DEV_OFFLOAD_OUT, h_out2));
    // A device gone from under its ops.
    let gone = IxgbeXfrmOps::new(Fixture {
        inner: IrqSafeSpinLock::new(None),
    });
    if gone.state_add(x_in, &xso(XFRM_DEV_OFFLOAD_IN, 0)) != Err(ENODEV) {
        return TestResult::Fail("ipsec: add on a detached device");
    }
    TestResult::Pass
}

fn rx_tx_checks(bank: &mut FakeBank, t: &mut IpsecTables, x_in: &Arc<XfrmState>) -> TestResult {
    // The RX rows came from the SA's own AEAD.
    if bank.ips.rx_key.get(&0).map(|r| r[..5] == KEY_REGS) != Some(true)
        || bank.ips.rx_spi.get(&0) != Some(&(SPI_REG, 0))
        || bank.ips.rx_ip.get(&0) != Some(&V4_ROW)
    {
        return TestResult::Fail("ipsec: RX rows of an xfrm SA");
    }
    // RX: the device flags the frame; the driver finds the SA.
    let good = esp_frame(false, &V4, SPI, 40);
    let wb = model_rx(bank, &good, false);
    if wb.status_error & RXDADV_STAT_SECP == 0 || !rx_accept(&mut false, wb.status_error) {
        return TestResult::Fail("ipsec: model did not flag an offloaded frame");
    }
    match t.rx_mark(wb.lo & 0xffff, &good) {
        Some(m) if Arc::ptr_eq(&m.state, x_in) && m.status == CRYPTO_SUCCESS => {}
        _ => return TestResult::Fail("ipsec: RX mark does not name the SA"),
    }
    // An ICV failure is a frame error: dropped before the stack.
    let bad = model_rx(bank, &good, true);
    if rx_accept(&mut false, bad.status_error) {
        return TestResult::Fail("ipsec: frame with a failed ICV accepted");
    }
    // Other SPI / family / protocol: no SA.
    let other = esp_frame(false, &V4, SPI + 7, 40);
    let esp_v4 = RXDADV_PKTTYPE_IPV4 | RXDADV_PKTTYPE_IPSEC_ESP;
    if model_rx(bank, &other, false).status_error & RXDADV_STAT_SECP != 0
        || t.rx_mark(esp_v4, &other).is_some()
    {
        return TestResult::Fail("ipsec: frame with an unknown SPI matched");
    }
    let v6 = esp_frame(true, &V4, SPI, 40);
    if t.rx_mark(RXDADV_PKTTYPE_IPV6 | RXDADV_PKTTYPE_IPSEC_ESP, &v6)
        .is_some()
    {
        return TestResult::Fail("ipsec: IPv6 frame matched an IPv4 SA");
    }
    if t.rx_mark(RXDADV_PKTTYPE_IPV4 | RXDADV_PKTTYPE_IPSEC_AH, &good)
        .is_some()
        || t.rx_mark(RXDADV_PKTTYPE_IPV4, &good).is_some()
        || t.rx_mark(esp_v4, &good[..30]).is_some()
    {
        return TestResult::Fail("ipsec: RX mark without an ESP match");
    }
    // TX: the second TX SA (row 1), 9 payload bytes so one pad byte.
    let frame = esp_frame(false, &V4, 0x5566_7789, 9);
    let len = frame.len();
    let xo = XfrmTxOffload {
        dev: NonZeroU32::new(7).expect("device"),
        handle: 1025,
        esp_offset: 20,
        proto: 6,
        ty: XFRM_DEV_OFFLOAD_CRYPTO,
    };
    let Some(itd) = t.tx_data(&xo, true, Some(frame[len - 18])) else {
        return TestResult::Fail("ipsec: TX data for a live SA");
    };
    let mut meta = TxMeta::plain();
    meta.xfrm = Some(xo);
    let (ctxt, desc) = match tx_plan(0x1000, len, &frame, &meta, Some(itd)) {
        Ok((Some(c), d)) => (c, d),
        _ => return TestResult::Fail("ipsec: TX plan without a context descriptor"),
    };
    let tucmd = ADVTXD_DCMD_DEXT
        | ADVTXD_DTYP_CTXT
        | ADVTXD_TUCMD_IPSEC_TYPE_ESP
        | ADVTXD_TUCMD_IPSEC_ENCRYPT_EN
        | 0x800
        | 0x400
        | (16 + 2 + 1);
    if ctxt.seqnum_seed != 1
        || ctxt.type_tucmd_mlhl != tucmd
        || ctxt.vlan_macip_lens != 14 << ADVTXD_MACLEN_SHIFT
        || ctxt.mss_l4len_idx != 0
    {
        return TestResult::Fail("ipsec: TX context descriptor fields");
    }
    if desc.olinfo & TX_OLINFO != TX_OLINFO || desc.olinfo >> 14 != len as u32 {
        return TestResult::Fail("ipsec: TX data descriptor IPsec bits");
    }
    // The row the descriptor names holds the SA's key.
    let row = (ctxt.seqnum_seed & ADVTXD_IPSEC_SA_INDEX_MASK) as usize;
    if bank.ips.tx.get(&row) != Some(&KEY_REGS) {
        return TestResult::Fail("ipsec: TX descriptor names a row without the key");
    }
    if tx_plan(0x1000, len, &frame, &TxMeta::with_tso(1400), Some(itd)).is_ok() {
        return TestResult::Fail("ipsec: TSO of an ESP frame planned");
    }
    let stale = XfrmTxOffload {
        handle: 1024 + 9,
        ..xo
    };
    let rx_handle = XfrmTxOffload { handle: 3, ..xo };
    if t.tx_data(&stale, true, Some(0)).is_some() || t.tx_data(&rx_handle, true, Some(0)).is_some()
    {
        return TestResult::Fail("ipsec: TX data for an unused row");
    }
    TestResult::Pass
}

fn smoke_ixgbe_ipsec_restore() -> TestResult {
    let mut bank = ready_bank();
    let mut t = IpsecTables::new();
    // No engine yet: restore writes nothing.
    t.restore(&mut bank, ENV);
    if !bank.ips.tx.is_empty() || !bank.ips.rx_key.is_empty() {
        return TestResult::Fail("ipsec: restore of an idle engine wrote rows");
    }
    t.init(&mut bank, ENV);
    t.vf_ipsec = true;
    let pf = t.add_sa(
        &mut bank,
        ENV,
        req(XFRM_DEV_OFFLOAD_IN, SPI, AF_INET, V4, &KEY, 160),
    );
    let tx = t.add_sa(
        &mut bank,
        ENV,
        req(XFRM_DEV_OFFLOAD_OUT, SPI, AF_INET, V4, &KEY, 160),
    );
    let mut msg = vf_msg(XFRM_DEV_OFFLOAD_IN, SPI + 1, AF_INET6, &V6);
    let vf = t.vf_add_sa(&mut bank, ENV, true, 3, &mut msg);
    if pf != Ok(0) || tx != Ok(1024) || vf.is_err() || msg[1] != 1 {
        return TestResult::Fail("ipsec: restore setup");
    }
    // A reset clears the security block.
    bank.ips_scrub();
    for r in [REG_SECTXCTRL, REG_SECRXCTRL, REG_IPSTXIDX, REG_IPSRXIDX] {
        bank.write_raw(r, 0);
    }
    t.restore(&mut bank, ENV);
    let mut want = [0u32; 6];
    want[..5].copy_from_slice(&KEY_REGS);
    want[5] = RXMOD_VALID | RXMOD_PROTO_ESP | RXMOD_DECRYPT;
    if rx_row(&bank, 0) != want
        || bank.ips.rx_spi.get(&0) != Some(&(SPI_REG, 0))
        || bank.ips.rx_ip.get(&0) != Some(&V4_ROW)
        || bank.ips.tx.get(&0) != Some(&KEY_REGS)
    {
        return TestResult::Fail("ipsec: restore did not reload the PF rows");
    }
    // VF rows are dropped: the VF is reset too and asks again.
    if rx_row(&bank, 1) != [0; 6] || bank.ips.rx_ip.get(&1) != Some(&[0; 4]) || t.counts() != (1, 1)
    {
        return TestResult::Fail("ipsec: restore kept a VF SA");
    }
    if !engine_started(&bank) {
        return TestResult::Fail("ipsec: restore left the engine stopped");
    }
    t.del_sa(&mut bank, ENV, XFRM_DEV_OFFLOAD_IN, 0);
    t.del_sa(&mut bank, ENV, XFRM_DEV_OFFLOAD_OUT, 1024);
    finish(bank, t)
}
kernel_test_in!("drivers/net/ixgbe/ipsec", smoke_ixgbe_ipsec_restore);

/// `IXGBE_VF_IPSEC_ADD` carrying `struct sa_mbx_msg`.
fn vf_msg(dir: u8, spi: u32, family: u16, addr: &[u8; 16]) -> [u32; 16] {
    let mut m = [0u32; 16];
    m[0] = VF_IPSEC_ADD;
    m[1] = u32::from_le_bytes(spi.to_be_bytes());
    let f = family.to_le_bytes();
    m[2] = u32::from_le_bytes([dir, IPPROTO_ESP, f[0], f[1]]);
    for i in 0..4 {
        m[3 + i] = u32::from_le_bytes([
            addr[4 * i],
            addr[4 * i + 1],
            addr[4 * i + 2],
            addr[4 * i + 3],
        ]);
    }
    for i in 0..5 {
        m[7 + i] = u32::from_le_bytes([KEY[4 * i], KEY[4 * i + 1], KEY[4 * i + 2], KEY[4 * i + 3]]);
    }
    m
}

/// The PF's reply in VF `vf`'s mailbox memory.
fn reply(bank: &FakeBank, vf: usize) -> [u32; 16] {
    core::array::from_fn(|i| bank.read32(pfmbmem(vf) + 4 * i as u64))
}

fn smoke_ixgbe_ipsec_vf_mailbox() -> TestResult {
    let mut bank = ready_bank();
    let mut table = VfTable::new();
    let mut t = IpsecTables::new();
    t.init(&mut bank, ENV);
    let add = vf_msg(XFRM_DEV_OFFLOAD_IN, SPI, AF_INET, &V4);
    let nack = |bank: &FakeBank, vf: usize, errno: Option<i32>| {
        let r = reply(bank, vf);
        r[0] & VT_MSGTYPE_NACK != 0
            && errno.is_none_or(|e| r[1] == (-e) as u32)
            && r[7..12].iter().all(|w| *w == 0)
    };
    // No engine: the message type is not served.
    if dispatch_vf_message_ipsec(&mut bank, &mut table, None, 0, &add)
        != Ok(DispatchOutcome::Replied)
        || !nack(&bank, 0, None)
    {
        return TestResult::Fail("ipsec: VF add without an engine");
    }
    let mut ctx = VfIpsec {
        tables: &mut t,
        env: ENV,
    };
    // Untrusted VF, then trusted with `vf-ipsec` off: EACCES.
    let _ = dispatch_vf_message_ipsec(&mut bank, &mut table, Some(&mut ctx), 0, &add);
    if !nack(&bank, 0, Some(EACCES)) {
        return TestResult::Fail("ipsec: untrusted VF added an SA");
    }
    table.vfs[0].trusted = true;
    let _ = dispatch_vf_message_ipsec(&mut bank, &mut table, Some(&mut ctx), 0, &add);
    if !nack(&bank, 0, Some(EACCES)) {
        return TestResult::Fail("ipsec: VF added an SA with vf-ipsec off");
    }
    ctx.tables.vf_ipsec = true;
    let _ = dispatch_vf_message_ipsec(&mut bank, &mut table, Some(&mut ctx), 0, &add);
    let r = reply(&bank, 0);
    if r[0] & VT_MSGTYPE_ACK == 0 || r[1] != 0 || r[7..12].iter().any(|w| *w != 0) {
        return TestResult::Fail("ipsec: trusted VF add (ACK, handle, key scrubbed from reply)");
    }
    if bank.ips.rx_key.get(&0).map(|k| k[..5] == KEY_REGS) != Some(true)
        || bank.ips.rx_spi.get(&0) != Some(&(SPI_REG, 0))
    {
        return TestResult::Fail("ipsec: VF SA rows");
    }
    // A VF's RX SA is not the PF's: the RX path does not report it.
    let frame = esp_frame(false, &V4, SPI, 16);
    if ctx
        .tables
        .rx_mark(RXDADV_PKTTYPE_IPV4 | RXDADV_PKTTYPE_IPSEC_ESP, &frame)
        .is_some()
    {
        return TestResult::Fail("ipsec: PF RX path reported a VF SA");
    }
    // TX from a VF: EOPNOTSUPP.
    let tx = vf_msg(XFRM_DEV_OFFLOAD_OUT, SPI, AF_INET, &V4);
    let _ = dispatch_vf_message_ipsec(&mut bank, &mut table, Some(&mut ctx), 0, &tx);
    if !nack(&bank, 0, Some(EOPNOTSUPP)) {
        return TestResult::Fail("ipsec: VF TX SA accepted");
    }
    // Delete: another VF may not; untrusted may not; the owner may.
    let mut del = [0u32; 16];
    del[0] = VF_IPSEC_DEL;
    del[1] = 0;
    table.vfs[1].trusted = true;
    let _ = dispatch_vf_message_ipsec(&mut bank, &mut table, Some(&mut ctx), 1, &del);
    if !nack(&bank, 1, None) || ctx.tables.counts() != (1, 0) {
        return TestResult::Fail("ipsec: VF deleted another VF's SA");
    }
    table.vfs[2].trusted = false;
    let _ = dispatch_vf_message_ipsec(&mut bank, &mut table, Some(&mut ctx), 2, &del);
    if !nack(&bank, 2, None) || ctx.tables.counts() != (1, 0) {
        return TestResult::Fail("ipsec: untrusted VF deleted an SA");
    }
    let _ = dispatch_vf_message_ipsec(&mut bank, &mut table, Some(&mut ctx), 0, &del);
    if reply(&bank, 0)[0] & VT_MSGTYPE_ACK == 0 || ctx.tables.counts() != (0, 0) {
        return TestResult::Fail("ipsec: owner could not delete its SA");
    }
    // A handle past both tables.
    del[1] = 5000;
    let _ = dispatch_vf_message_ipsec(&mut bank, &mut table, Some(&mut ctx), 0, &del);
    if !nack(&bank, 0, None) {
        return TestResult::Fail("ipsec: out-of-range VF delete");
    }
    // A VF reset drops its SAs (`ixgbe_ipsec_vf_clear`).
    let _ = dispatch_vf_message_ipsec(&mut bank, &mut table, Some(&mut ctx), 0, &add);
    if ctx.tables.counts() != (1, 0) {
        return TestResult::Fail("ipsec: VF re-add");
    }
    let mut reset = [0u32; 16];
    reset[0] = VF_RESET;
    let _ = dispatch_vf_message_ipsec(&mut bank, &mut table, Some(&mut ctx), 0, &reset);
    if ctx.tables.counts() != (0, 0) {
        return TestResult::Fail("ipsec: VF reset kept its SAs");
    }
    finish(bank, t)
}
kernel_test_in!("drivers/net/ixgbe/ipsec", smoke_ixgbe_ipsec_vf_mailbox);
