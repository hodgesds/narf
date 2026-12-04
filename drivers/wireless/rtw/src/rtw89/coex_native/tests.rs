// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.

use super::*;
use alloc::{vec, vec::Vec};
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};
include!("golden.rs");
struct Model {
    bytes: Vec<u8>,
    lte: [u32; 64],
    hash: u64,
    count: u32,
    operations: usize,
    fail: Option<usize>,
    pending: Option<usize>,
    delays: usize,
    now: u64,
    denied: bool,
    stuck: bool,
    ignore: Option<u32>,
    rf_trace: Vec<(u8, u32, u32, u32)>,
}
impl Model {
    fn new(seed: u8) -> Self {
        Self {
            bytes: vec![seed; 0x20000],
            lte: [u32::from(seed) * 0x01010101; 64],
            hash: 14695981039346656037,
            count: 0,
            operations: 0,
            fail: None,
            pending: None,
            delays: 0,
            now: 0,
            denied: false,
            stuck: false,
            ignore: None,
            rf_trace: Vec::new(),
        }
    }
    fn access(&mut self) -> Result<(), power::Error> {
        let n = self.operations;
        self.operations += 1;
        if self.fail == Some(n) {
            Err(power::Error::Access)
        } else {
            Ok(())
        }
    }
    fn octet(&mut self, v: u8) {
        self.hash ^= u64::from(v);
        self.hash = self.hash.wrapping_mul(1099511628211);
    }
    fn values(&mut self, values: &[u32]) {
        self.count += 1;
        for v in values {
            for b in v.to_le_bytes() {
                self.octet(b);
            }
        }
    }
    fn write(&mut self, a: u32, b: &[u8]) -> Result<(), power::Error> {
        self.access()?;
        if self.ignore != Some(a) {
            self.bytes[a as usize..a as usize + b.len()].copy_from_slice(b);
        }
        let mut v = [0; 4];
        v[..b.len()].copy_from_slice(b);
        self.values(&[b.len() as u32, a, u32::from_le_bytes(v)]);
        Ok(())
    }
}
impl Io for Model {
    fn read8(&mut self, a: u32) -> Result<u8, power::Error> {
        self.access()?;
        Ok(self.bytes[a as usize] | if a == 0xdaf3 && !self.stuck { 32 } else { 0 })
    }
    fn read16(&mut self, a: u32) -> Result<u16, power::Error> {
        self.access()?;
        Ok(u16::from_le_bytes(
            self.bytes[a as usize..a as usize + 2].try_into().unwrap(),
        ))
    }
    fn read32(&mut self, a: u32) -> Result<u32, power::Error> {
        self.access()?;
        Ok(u32::from_le_bytes(
            self.bytes[a as usize..a as usize + 4].try_into().unwrap(),
        ))
    }
    fn write8(&mut self, a: u32, v: u8) -> Result<(), power::Error> {
        self.write(a, &[v])
    }
    fn write16(&mut self, a: u32, v: u16) -> Result<(), power::Error> {
        self.write(a, &v.to_le_bytes())
    }
    fn write32(&mut self, a: u32, v: u32) -> Result<(), power::Error> {
        self.write(a, &v.to_le_bytes())?;
        if a == 0xdaf0 && self.ignore != Some(a) {
            let i = (v & 255) as usize / 4;
            if v & 0x40000000 != 0 {
                self.lte[i] = u32::from_le_bytes(self.bytes[0xdaf4..0xdaf8].try_into().unwrap());
            } else {
                self.bytes[0xdaf8..0xdafc].copy_from_slice(&self.lte[i].to_le_bytes());
            }
        }
        Ok(())
    }
    fn now_us(&self) -> u64 {
        self.now
    }
    async fn delay_us(&mut self, u: u64) {
        let n = self.delays;
        self.delays += 1;
        if self.pending == Some(n) {
            core::future::pending::<()>().await;
        }
        self.now += u;
        self.values(&[8, u as u32, 0]);
    }
    async fn read_ecv(&mut self) -> Result<Option<u8>, power::Error> {
        Err(power::Error::Unsupported)
    }
}
impl Interface for Model {
    fn admit(&mut self) -> Result<(), Error> {
        if self.denied {
            Err(Error::Policy)
        } else {
            Ok(())
        }
    }
    async fn rf_write(&mut self, p: u8, a: u32, m: u32, v: u32) -> Result<(), Error> {
        self.access()?;
        self.rf_trace.push((p, a, m, v));
        self.values(&[16, u32::from(p), a, m, v]);
        Ok(())
    }
    async fn command(&mut self, f: u8, b: &[u8], done: bool) -> Result<(), Error> {
        self.access()?;
        self.values(&[32, u32::from(f), u32::from(done), b.len() as u32]);
        for byte in b {
            self.octet(*byte);
        }
        Ok(())
    }
}
fn ready<T>(f: impl Future<Output = T>) -> Option<T> {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}
fn smoke_rtw89_b_wlan_only_pta_matches_frozen_references() -> TestResult {
    for &(seed, rfe, count, hash) in CASES {
        let mut io = Model::new(seed);
        let mut owner = Coex::default();
        // SAFETY: inert owned bytes and explicit model qualification, with no RF/DMA.
        let result = ready(unsafe { owner.prepare(&mut io, rfe, 1, Protocol) });
        if result != Some(Ok(()))
            || owner.state() != State::WlanOnly
            || io.count != count
            || io.hash != hash
        {
            return TestResult::Fail(
                "B PTA/grant/TRX/firmware policy differs from the frozen reference",
            );
        }
    }
    for v in [[0, 29, 28, 255], [0, 29, 122, 0], [1, 0, 0, 0]] {
        if Protocol::for_version(v).is_some() {
            return TestResult::Fail("unsupported firmware coex ABI guessed");
        }
    }
    if Protocol::for_version([0, 29, 29, 18]).is_none() {
        return TestResult::Fail("real installed B protocol rejected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_wlan_only_pta_matches_frozen_references
);
fn smoke_rtw89_b_wlan_only_fault_cancel_and_ignored_grant_never_replay() -> TestResult {
    let mut baseline = Model::new(0);
    let mut owner = Coex::default();
    // SAFETY: same inert private byte/register model.
    if ready(unsafe { owner.prepare(&mut baseline, 1, 1, Protocol) }) != Some(Ok(())) {
        return TestResult::Fail("coex baseline");
    }
    for fail in 0..baseline.operations {
        let mut io = Model::new(0);
        io.fail = Some(fail);
        let mut owner = Coex::default();
        // SAFETY: injected actual access failure must retain Preparing.
        if ready(unsafe { owner.prepare(&mut io, 1, 1, Protocol) }).is_none()
            || owner.state() != State::Preparing
        {
            return TestResult::Fail("coex failure published readiness");
        }
        let n = io.operations;
        // SAFETY: retained failed owner must refuse before another access.
        if ready(unsafe { owner.prepare(&mut io, 1, 1, Protocol) }) != Some(Err(Error::Terminal))
            || io.operations != n
        {
            return TestResult::Fail("coex failure replayed");
        }
    }
    for pending in 0..baseline.delays {
        let mut io = Model::new(0);
        io.pending = Some(pending);
        let mut owner = Coex::default();
        // SAFETY: drop at the real source wait leaves Preparing.
        if ready(unsafe { owner.prepare(&mut io, 1, 1, Protocol) }).is_some()
            || owner.state() != State::Preparing
        {
            return TestResult::Fail("coex cancellation ready");
        }
    }
    for address in [0xdaf0, 0x73, 0xc67c] {
        let mut io = Model::new(0);
        io.ignore = Some(address);
        let mut owner = Coex::default();
        // SAFETY: ignored critical ownership programming cannot qualify RFK.
        if ready(unsafe { owner.prepare(&mut io, 1, 1, Protocol) })
            != Some(Err(Error::Register(power::Error::Access)))
        {
            return TestResult::Fail("ignored coex ownership accepted");
        }
    }
    let mut io = Model::new(0);
    io.denied = true;
    let mut owner = Coex::default();
    // SAFETY: denied model policy must reject before actual register publication.
    if ready(unsafe { owner.prepare(&mut io, 1, 1, Protocol) }) != Some(Err(Error::Policy))
        || io.operations != 0
    {
        return TestResult::Fail("coex policy denial reached hardware");
    }
    let mut io = Model::new(0);
    io.stuck = true;
    let mut owner = Coex::default();
    // SAFETY: private LTE model never becomes ready and must time out boundedly.
    if ready(unsafe { owner.prepare(&mut io, 1, 1, Protocol) })
        != Some(Err(Error::Register(power::Error::Timeout)))
        || io.now != 50_000
    {
        return TestResult::Fail("LTE grant wait unbounded");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_wlan_only_fault_cancel_and_ignored_grant_never_replay
);
fn smoke_rtw8852c_wlan_only_coex_init_follows_btc_init_cfg_and_gnt_v1() -> TestResult {
    if ProtocolC::for_version([0, 27, 129, 4]) != Some(ProtocolC::Tdma4)
        || ProtocolC::for_version([0, 27, 97, 0]) != Some(ProtocolC::Tdma4)
        || ProtocolC::for_version([0, 27, 56, 14]) != Some(ProtocolC::Tdma3)
        || [[0, 26, 255, 255], [0, 28, 0, 0], [0, 29, 29, 18]]
            .iter()
            .any(|v| ProtocolC::for_version(*v).is_some())
    {
        return TestResult::Fail("C BTC ABI rows differ from rtw89_btc_ver_defs");
    }
    let v4 = ProtocolC::Tdma4.off_policy();
    if v4.len() != 23
        || v4[..3] != [0, 4, 8]
        || v4[11..15] != [1, 2, 9, 0]
        || v4[15..17] != 100u16.to_le_bytes()
        || v4[17..19] != [0, 0]
        || v4[19..] != 0xe5555555u32.to_le_bytes()
        || ProtocolC::Tdma3.off_policy() != Protocol.off_policy()
        || ProtocolC::Tdma4.init(1, 2) != Protocol.init(1, 2)
    {
        return TestResult::Fail("C OFF_BT policy/init encoding differs");
    }
    for rfe in [1u8, 2] {
        let mut io = Model::new(0);
        let lte = io.lte;
        let mut owner = Coex::default();
        // SAFETY: inert owned bytes and explicit model qualification.
        if ready(unsafe { owner.prepare_c(&mut io, rfe, 2, ProtocolC::Tdma4) }) != Some(Ok(()))
            || owner.state() != State::WlanOnly
        {
            return TestResult::Fail("C coex owner did not reach WlanOnly");
        }
        let r32 = |a: usize| u32::from_le_bytes(io.bytes[a..a + 4].try_into().unwrap());
        let r16 = |a: usize| u16::from_le_bytes(io.bytes[a..a + 2].try_into().unwrap());
        if r32(0xda00) & 0x8301_0000 != 0x8001_0000
            || r32(0xda04) & 0xff != 5
            || r32(0xda10) & 3 != 3
            || r16(0xc340) & 0x220 != 0x20
            || r32(0xda24) & 0x40_0400 != 0x40_0400
            || r32(0xda44) != 0xf0ff_ffff
            || r32(0xda48) != 0x57ddf
            || r16(0xc67c) != 0x111
            || r32(0xd200) & 0x3ff != 0
            || r32(0xd220) & 0xffa != 0
            || r32(0xac) & 0x80ff_ffff != 0x8000_4003
        {
            return TestResult::Fail("C PTA/grant/break/power state differs from Linux");
        }
        // C has no LTE indirect grant path (cfg_gnt_v1, ctrl_path_v1 no-op).
        if io.lte != lte {
            return TestResult::Fail("C coex used the B LTE grant path");
        }
    }
    // An injected access failure never publishes readiness.
    let mut io = Model::new(0);
    io.fail = Some(3);
    let mut owner = Coex::default();
    // SAFETY: same inert model.
    if ready(unsafe { owner.prepare_c(&mut io, 1, 2, ProtocolC::Tdma4) }) == Some(Ok(()))
        || owner.state() == State::WlanOnly
    {
        return TestResult::Fail("C coex failure published readiness");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw8852c_wlan_only_coex_init_follows_btc_init_cfg_and_gnt_v1
);
/// Linux coex.c `_write_scbd(..., BTC_WSCB_WLRFK, state)`: the WLRFK
/// bit (`BIT(11)`) flips while every other scoreboard bit survives,
/// including the full-word init bits (ACTIVE|ON|BTLOG = 0x4003) and a
/// bit outside the init word (5GHICH, `BIT(6)`); the firmware-owned
/// high bits are preserved by `scoreboard`'s write. A set when already
/// set (and a clear when already clear) leaves the word unchanged.
fn smoke_rtw89_scoreboard_rmw_sets_and_clears_wlrfk_only() -> TestResult {
    let r32 = |io: &Model, a: usize| u32::from_le_bytes(io.bytes[a..a + 4].try_into().unwrap());
    // Seed R_AX_WL_SCBD (0xac): a firmware-owned high bit (BIT(25)) plus
    // the 0x4003 init word, then set WLRFK.
    let mut io = Model::new(0);
    io.bytes[0xac..0xb0].copy_from_slice(&0x0200_4003u32.to_le_bytes());
    if ready(scoreboard_set_bit(&mut io, WLRFK, true)) != Some(Ok(()))
        || r32(&io, 0xac) != 0x8300_4803
    {
        return TestResult::Fail("scoreboard RMW set clobbered other bits");
    }
    // Setting an already-set bit is a no-op on the word.
    if ready(scoreboard_set_bit(&mut io, WLRFK, true)) != Some(Ok(()))
        || r32(&io, 0xac) != 0x8300_4803
    {
        return TestResult::Fail("scoreboard RMW set was not idempotent");
    }
    // Clearing restores the init word, high bits intact.
    if ready(scoreboard_set_bit(&mut io, WLRFK, false)) != Some(Ok(()))
        || r32(&io, 0xac) != 0x8300_4003
    {
        return TestResult::Fail("scoreboard RMW clear clobbered other bits");
    }
    // Clearing an already-clear bit is a no-op on the word.
    if ready(scoreboard_set_bit(&mut io, WLRFK, false)) != Some(Ok(()))
        || r32(&io, 0xac) != 0x8300_4003
    {
        return TestResult::Fail("scoreboard RMW clear was not idempotent");
    }
    // A bit outside the init word (5GHICH, BIT(6)) survives both directions.
    let mut io = Model::new(0);
    io.bytes[0xac..0xb0].copy_from_slice(&0x4043u32.to_le_bytes());
    if ready(scoreboard_set_bit(&mut io, WLRFK, true)) != Some(Ok(()))
        || r32(&io, 0xac) != 0x8100_4843
    {
        return TestResult::Fail("scoreboard RMW set dropped the 5GHICH bit");
    }
    if ready(scoreboard_set_bit(&mut io, WLRFK, false)) != Some(Ok(()))
        || r32(&io, 0xac) != 0x8100_4043
    {
        return TestResult::Fail("scoreboard RMW clear dropped the 5GHICH bit");
    }
    // A read failure (u32::MAX = gone device) fails closed before any write.
    let mut io = Model::new(0);
    io.bytes[0xac..0xb0].copy_from_slice(&u32::MAX.to_le_bytes());
    if ready(scoreboard_set_bit(&mut io, WLRFK, true))
        != Some(Err(Error::Register(power::Error::Gone)))
    {
        return TestResult::Fail("scoreboard RMW accepted a gone device");
    }
    TestResult::Pass
}
fn smoke_rtw8852a_btc_abi_rows_follow_rtw89_btc_ver_defs() -> TestResult {
    if ProtocolA::for_version([0, 13, 37, 0]) != Some(ProtocolA::Tdma3)
        || ProtocolA::for_version([0, 13, 129, 4]) != Some(ProtocolA::Tdma3)
        || ProtocolA::for_version([0, 13, 36, 255]) != Some(ProtocolA::Tdma1)
        || ProtocolA::for_version([0, 13, 0, 0]) != Some(ProtocolA::Tdma1)
        || [[0, 12, 255, 255], [0, 14, 0, 0], [0, 29, 29, 0]]
            .iter()
            .any(|v| ProtocolA::for_version(*v).is_some())
        || ProtocolA::Tdma3.tag() != 3
        || ProtocolA::Tdma1.tag() != 1
    {
        return TestResult::Fail("A BTC ABI rows differ from rtw89_btc_ver_defs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_scoreboard_rmw_sets_and_clears_wlrfk_only
);
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw8852a_btc_abi_rows_follow_rtw89_btc_ver_defs
);
/// RTL8851B `rtw8851b_btc_set_rfe`/`rtw8851b_btc_init_cfg` on one RF path:
/// the cxinit encoding per antenna layout, path-A-only trx masks with the
/// group remap, no B-only PTA_WL_TX_EN/RSP_CHK_BTCCA write, and B's generic
/// AX `_set_ant(WONLY)` grant.
fn smoke_rtw8851b_wlan_only_coex_init_follows_rtw8851b_btc_init_cfg() -> TestResult {
    let p = Protocol51;
    if p.init(1, 2, 0x13) != Some([0, 12, 0, 1, 10, 0x10, 1, 2, 0x0a, 3, 6, 3, 0, 0])
        || p.init(3, 2, 1) != Some([0, 12, 1, 2, 10, 0x10, 3, 2, 0x04, 1, 6, 3, 0, 0])
        || p.init(2, 2, 1) != Some([0, 12, 1, 2, 10, 0x12, 2, 2, 0x04, 1, 6, 3, 0, 0])
        || p.init(5, 2, 1) != Some([0, 12, 1, 2, 10, 0x12, 5, 2, 0x04, 1, 6, 3, 0, 0])
        || p.init(0, 2, 1).is_some()
        || p.off_policy() != Protocol.off_policy()
    {
        return TestResult::Fail(
            "RTL8851B cxinit/policy encoding differs from rtw8851b_btc_set_rfe",
        );
    }
    for rfe in [1u8, 3, 2, 5] {
        let mut io = Model::new(0);
        let mut owner = Coex::default();
        // SAFETY: inert owned bytes and explicit model qualification.
        if ready(unsafe { owner.prepare_51(&mut io, rfe, 2, 1, p) }) != Some(Ok(()))
            || owner.state() != State::WlanOnly
        {
            return TestResult::Fail("RTL8851B coex owner did not reach WlanOnly");
        }
        let r32 = |a: usize| u32::from_le_bytes(io.bytes[a..a + 4].try_into().unwrap());
        if io.bytes[0xda20] & 2 != 0
            || io.bytes[0xcc07] & 2 != 0
            || r32(0xda30) & 8 == 0
            || r32(0xda10) & 0x100 == 0
            || r32(0xda2c) != 0xf0ff_ffff
            || r32(0xda40) & 0x10004 != 0x10004
            || io.lte[0x38 / 4] != 0x7700_7700
            || io.bytes[0x73] & 4 == 0
            || r32(0xac) & 0x80ff_ffff != 0x8000_4003
        {
            return TestResult::Fail("RTL8851B PTA/grant state differs from Linux");
        }
    }
    // The rfe 0 layout never touches the device.
    {
        let rfe = 0u8;
        let mut io = Model::new(0);
        let mut owner = Coex::default();
        // SAFETY: same inert model.
        if ready(unsafe { owner.prepare_51(&mut io, rfe, 2, 1, p) }) != Some(Err(Error::Profile))
            || io.operations != 0
            || owner.state() != State::New
        {
            return TestResult::Fail("RTL8851B coex admitted an unencoded antenna layout");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw8851b_wlan_only_coex_init_follows_rtw8851b_btc_init_cfg
);

fn smoke_rtw89_a_coex_init_and_off_policy_follow_rtw8852a() -> TestResult {
    // Shared RFE 1: ant shared, 2 antennas, BT at BTG.
    assert_eq!(
        ProtocolA::Tdma3.init(1, 1),
        [0, 12, 0, 2, 10, 0, 1, 1, 2, 0, 6, 3, 0, 0]
    );
    assert_eq!(
        ProtocolA::Tdma1.init(1, 1),
        [0, 12, 0, 2, 10, 0, 1, 1, 2, 0, 6, 3, 0, 0]
    );
    // Dedicated RFE 2: ant dedicated, 3 antennas, BT solo.
    assert_eq!(
        ProtocolA::Tdma3.init(2, 2),
        [0, 12, 1, 3, 10, 0, 2, 2, 0, 0, 6, 3, 0, 0]
    );
    // RFE 0 (no shared BT antenna): still valid, ant shared, 2 antennas.
    assert_eq!(
        ProtocolA::Tdma3.init(0, 1),
        [0, 12, 0, 2, 10, 0, 0, 1, 2, 0, 6, 3, 0, 0]
    );
    // Tdma3 OFF policy is B's 26 bytes; Tdma1 is the same OFF TDMA + slot
    // with the 8-byte v1 TDMA TLV (22 bytes).
    let (tdma3, len3) = ProtocolA::Tdma3.off_policy();
    assert_eq!(len3, 26);
    assert_eq!(
        tdma3,
        [
            0, 12, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 10, 1, 0, 100, 0, 0x55, 0x55, 0x55, 0xe5,
            0, 0
        ]
    );
    let (tdma1, len1) = ProtocolA::Tdma1.off_policy();
    assert_eq!(len1, 22);
    assert_eq!(
        tdma1[..22],
        [0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1, 10, 1, 0, 100, 0, 0x55, 0x55, 0x55, 0xe5, 0, 0]
    );
    TestResult::Pass
}

fn smoke_rtw89_a_wlan_only_coex_init_follows_rtw8852a() -> TestResult {
    for &(rfe, dedicated) in &[(1u8, false), (2u8, true)] {
        let mut io = Model::new(0);
        // The A TX-power step clears only the EN bits and keeps the
        // value fields the TX-power program set.
        io.bytes[0xd200..0xd204].copy_from_slice(&0x2ffu32.to_le_bytes());
        io.bytes[0xd220..0xd224].copy_from_slice(&0xffau32.to_le_bytes());
        let mut owner = Coex::default();
        // SAFETY: inert owned bytes and explicit model qualification, with no RF/DMA.
        let result = ready(unsafe { owner.prepare_a(&mut io, rfe, 1, ProtocolA::Tdma3) });
        if result != Some(Ok(())) || owner.state() != State::WlanOnly {
            return TestResult::Fail("A WLAN-only coex init did not complete");
        }
        let words =
            |a: u32| u32::from_le_bytes(io.bytes[a as usize..a as usize + 4].try_into().unwrap());
        if words(0xda30) & 8 != 8
            || words(0xda10) & 0x100 != 0x100
            || words(0xda2c) != 0xf0ff_ffff
            || words(0xda40) & 0x10004 != 0x10004
            || words(0xd200) & 0x200 != 0
            || words(0xd200) & 0x1ff != 0xff
            || words(0xd220) & 0x2 != 0
            || words(0xd220) & 0xff8 != 0xff8
            || words(0xac) != 0x8100_4003
        {
            return TestResult::Fail("A WLAN-only coex register state differs");
        }
        if io.lte[0x38 / 4] != 0x7700_7700 || io.bytes[0x73] & 4 != 4 {
            return TestResult::Fail("A WLAN-only GNT enforcement differs");
        }
        // The exact TRX-mask sequence: shared has the (path 0, TX) entry,
        // dedicated does not; neither has B's (path 1, TX) entry. Each
        // mask is a (LUTWA group, LUTWD0 value) pair in trace order.
        let mut got: Vec<(u8, u32, u32)> = Vec::new();
        let mut group: Option<(u8, u32)> = None;
        for (p, a, _, v) in &io.rf_trace {
            match a {
                0x33 => group = Some((*p, *v)),
                0x3f => {
                    if let Some((gp, gv)) = group.take() {
                        got.push((gp, gv, *v));
                    }
                }
                _ => {}
            }
        }
        let expected: &[(u8, u32, u32)] = if dedicated {
            &[(0, 0, 0x5df), (1, 0, 0x5df)]
        } else {
            &[(0, 0, 0x5ff), (1, 0, 0x5ff), (0, 2, 0x5ff)]
        };
        if got != expected {
            return TestResult::Fail("A TRX-mask sequence differs");
        }
    }
    // A second prepare on the same owner is terminal.
    let mut io = Model::new(0);
    let mut owner = Coex::default();
    // SAFETY: inert owned bytes and explicit model qualification, with no RF/DMA.
    let first = ready(unsafe { owner.prepare_a(&mut io, 1, 1, ProtocolA::Tdma3) });
    if first != Some(Ok(())) {
        return TestResult::Fail("A coex first prepare did not complete");
    }
    // SAFETY: same inert model; the owner is WlanOnly, so this must fail terminally.
    let second = ready(unsafe { owner.prepare_a(&mut io, 1, 1, ProtocolA::Tdma3) });
    if second != Some(Err(Error::Terminal)) {
        return TestResult::Fail("A coex double prepare is not terminal");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_a_coex_init_and_off_policy_follow_rtw8852a
);
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_a_wlan_only_coex_init_follows_rtw8852a
);
