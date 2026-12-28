// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

use super::*;
use alloc::{boxed::Box, vec, vec::Vec};
use core::{
    future::Future,
    task::{Context, Poll, Waker},
};
use narf_drivers_wireless_rtl_chip::ChipError;
use narf_kernel_test::{kernel_test_in, TestResult};
include!("golden.rs");
include!("dcf_golden.rs");
struct Confirm;
impl narf_capabilities::CapOp<narf_firmware::FirmwareBlob, narf_capabilities::Read> for Confirm {
    type Output = ();
    fn execute(
        self,
        _: &narf_capabilities::Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>,
    ) -> Result<(), narf_capabilities::CapError> {
        Ok(())
    }
}
struct Model {
    regs: Vec<u8>,
    commands: Vec<[u8; 8]>,
    pending: bool,
    cursor: u8,
    slots: Vec<u8>,
    ready_hold: bool,
    consumed_hold: bool,
    pause: bool,
    close: Option<Admission>,
    allowed: bool,
    ignore_write: Option<u16>,
    restrict_after: Option<u16>,
    writes: Vec<u16>,
    cap: narf_capabilities::Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>,
}
impl Model {
    fn new() -> Self {
        Self {
            regs: vec![0; 0x700],
            commands: Vec::new(),
            pending: false,
            cursor: 0,
            slots: Vec::new(),
            ready_hold: false,
            consumed_hold: false,
            pause: false,
            close: None,
            allowed: true,
            ignore_write: None,
            restrict_after: None,
            writes: Vec::new(),
            cap: narf_capabilities::Cap::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)"),
        }
    }
    fn word(&self, r: usize) -> u32 {
        u32::from_le_bytes(self.regs[r..r + 4].try_into().unwrap())
    }
}
#[async_trait::async_trait]
// SAFETY: isolated firmware register/mailbox model, never a physical BAR or
// DMA mapping. Actual current capability epochs authorize simulated controls.
unsafe impl Io for Model {
    fn claim_pristine(&mut self) -> Result<(), Error> {
        Err(Error::State)
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn read8(&mut self, r: u16) -> impl core::future::Future<Output = Result<u8, Error>> + Send {
        async move { Ok(self.regs[usize::from(r)]) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn read16(&mut self, r: u16) -> impl core::future::Future<Output = Result<u16, Error>> + Send {
        async move {
            let p = usize::from(r);
            Ok(u16::from_le_bytes(self.regs[p..p + 2].try_into().unwrap()))
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn read32(&mut self, r: u16) -> impl core::future::Future<Output = Result<u32, Error>> + Send {
        async move { Ok(self.word(usize::from(r))) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn write8(
        &mut self,
        r: u16,
        v: u8,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move {
            self.writes.push(r);
            if self.ignore_write != Some(r) {
                self.regs[usize::from(r)] = v;
            }
            Ok(())
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn write16(
        &mut self,
        r: u16,
        v: u16,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move {
            let p = usize::from(r);
            self.regs[p..p + 2].copy_from_slice(&v.to_le_bytes());
            Ok(())
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn write32(
        &mut self,
        r: u16,
        v: u32,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move {
            self.writes.push(r);
            let p = usize::from(r);
            if self.ignore_write != Some(r) {
                self.regs[p..p + 4].copy_from_slice(&v.to_le_bytes());
            }
            if self.restrict_after == Some(r) {
                self.allowed = false;
            }
            Ok(())
        }
    }
    async fn reserved_page(&mut self, _: &[u8]) -> Result<(), Error> {
        Err(Error::State)
    }
    async fn lte_backup(&mut self) -> Result<u32, Error> {
        Err(Error::State)
    }
    async fn lte_restore(&mut self, _: u32) -> Result<(), Error> {
        Err(Error::State)
    }
    async fn finish_dma(&mut self) -> Result<(), Error> {
        Err(Error::State)
    }
    fn station_allowed(&mut self) -> Result<(), Error> {
        if !self.allowed {
            return Err(Error::Power(crate::rtw88::power_policy::Error::Policy));
        }
        self.cap.invoke(Confirm).map_err(|_| Error::Access)
    }
    fn station_own(&mut self) -> Result<[u8; 6], Error> {
        self.station_allowed()?;
        Ok([2, 4, 6, 8, 10, 12])
    }
    fn mailbox_pending(&self) -> bool {
        self.pending
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn mailbox_ready(&mut self) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move {
            if self.pending {
                Err(Error::State)
            } else {
                Ok(!self.ready_hold)
            }
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn mailbox_submit(
        &mut self,
        words: [u8; 8],
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move {
            if !self.mailbox_ready().await? {
                return Err(Error::State);
            }
            if words != [1, 0, 0, 0, 0, 0, 0, 0] {
                self.station_allowed()?;
            }
            self.pending = true;
            self.commands.push(words);
            self.slots.push(self.cursor);
            Ok(())
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn mailbox_consumed(
        &mut self,
    ) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move {
            if !self.pending {
                return Err(Error::State);
            }
            if self.consumed_hold {
                return Ok(false);
            }
            self.pending = false;
            self.cursor = (self.cursor + 1) % 4;
            Ok(true)
        }
    }
    async fn delay_us(&mut self, _: u64) {
        if let Some(close) = self.close.take() {
            close.close();
        }
        if self.pause {
            core::future::pending::<()>().await;
        }
    }
}
fn smoke_rtw8822ce_station_controls_bind_source_port_peer_and_real_mailbox_consumption(
) -> TestResult {
    let mut io = Model::new();
    let admission = Admission::new();
    let peer = [2, 3, 5, 7, 11, 13];
    let result = narf_scheduler::block_on(async {
        prepare_initial(&mut io, [2, 4, 6, 8, 10, 12], &admission).await?;
        if io.regs[0x51b] != LINUX_INITIAL_SLOT {
            return Err(Error::Prerequisite);
        }
        for register in [0x500, 0x504, 0x508, 0x50c] {
            if io.word(register) != (LINUX_DCF[0][0] & 0x07ff_ffff) {
                return Err(Error::Prerequisite);
            }
        }
        prepare_peer(&mut io, peer, &admission).await?;
        commit_peer(&mut io, peer, 42, true, false, &admission).await
    });
    if result.is_err()
        || io.commands != LINUX_MAILBOX
        || io.slots != [0, 1, 2, 3, 0, 1]
        || io.regs[0x610..0x616] != [2, 4, 6, 8, 10, 12]
        || io.regs[0x618..0x61e] != peer
        || io.word(0x100) & 0x30000 != 2 << 16
        || io.word(0x6a8) & 0x7ff != 42
        || io.regs[0x550] & 8 != 0
        || io.regs[0x51b] != 9
        || [0x500, 0x504, 0x508, 0x50c]
            .iter()
            .any(|r| io.word(*r) != (LINUX_DCF[1][0] & 0x07ff_ffff))
        || io.pending
    {
        return TestResult::Fail(
            "retained port0/fixed peer/RA/media/defaultport differs from source",
        );
    }
    admission.close();
    if narf_scheduler::block_on(disconnect(&mut io, peer)).is_err()
        || io.commands.last() != Some(&[1, 0, 0, 0, 0, 0, 0, 0])
        || io.word(0x100) & 0x30000 != 0
        || io.word(0x6a8) & 0x7ff != 0
        || io.regs[0x618..0x61e] != [0; 6]
    {
        return TestResult::Fail("closed publication gate prevented bounded native disconnect");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88",
    smoke_rtw8822ce_station_controls_bind_source_port_peer_and_real_mailbox_consumption
);

fn smoke_rtw8822ce_station_dcf_matches_original_non_qos_defaults_and_fails_closed() -> TestResult {
    for (short, expected) in [false, true].into_iter().zip(LINUX_DCF) {
        let mut io = Model::new();
        for register in [0x500usize, 0x504, 0x508, 0x50c] {
            io.regs[register..register + 4].copy_from_slice(&0xf8ff_ffffu32.to_le_bytes());
        }
        if crate::rtw88::firmware_transport::now(configure_dcf(&mut io, short, &Admission::new()))
            .is_err()
            || [0x500, 0x504, 0x508, 0x50c]
                .into_iter()
                .zip(expected)
                .any(|(r, word)| io.word(r) != word)
            || io.regs[0x51b] != if short { 9 } else { 20 }
            || io.writes != [0x500, 0x504, 0x508, 0x50c, 0x51b]
        {
            return TestResult::Fail("non-QoS CCK DCF differs from original mac80211/rtw88 output");
        }
    }
    // 5GHz: rtw_aifsn_to_aifs SIFS16 and the mac80211 forced short slot,
    // whatever the AP's Short Slot Time bit says.
    for short in [false, true] {
        let mut io = Model::new();
        if crate::rtw88::firmware_transport::now(configure_dcf_in(
            &mut io,
            short,
            true,
            &Admission::new(),
        ))
        .is_err()
            || [0x500, 0x504, 0x508, 0x50c]
                .into_iter()
                .any(|r| io.word(r) & 0x07ff_ffff != (10 << 12) | (5 << 8) | 34)
            || io.regs[0x51b] != 9
        {
            return TestResult::Fail("5GHz DCF must use SIFS16 and the short slot");
        }
    }
    for lost in [0x500, 0x504, 0x508, 0x50c, 0x51b] {
        let mut io = Model::new();
        io.ignore_write = Some(lost);
        if crate::rtw88::firmware_transport::now(configure_dcf(&mut io, false, &Admission::new()))
            != Err(Error::Prerequisite)
            || io.writes.last() != Some(&lost)
            || !io.commands.is_empty()
        {
            return TestResult::Fail(
                "lost DCF/slot write fabricated readiness or published later controls",
            );
        }
    }
    let mut io = Model::new();
    let closed = Admission::new();
    closed.close();
    if crate::rtw88::firmware_transport::now(configure_dcf(&mut io, false, &closed))
        != Err(Error::State)
        || !io.writes.is_empty()
    {
        return TestResult::Fail("closed admission published new DCF parameters");
    }
    io.cap.revoke();
    if crate::rtw88::firmware_transport::now(configure_dcf(&mut io, false, &Admission::new()))
        != Err(Error::Access)
        || !io.writes.is_empty()
    {
        return TestResult::Fail("revoked calibration authority published DCF parameters");
    }
    let mut io = Model::new();
    io.restrict_after = Some(0x500);
    if crate::rtw88::firmware_transport::now(configure_dcf(&mut io, false, &Admission::new()))
        != Err(Error::Power(crate::rtw88::power_policy::Error::Policy))
        || io.writes != [0x500]
        || io.regs[0x51b] != 0
        || !io.commands.is_empty()
    {
        return TestResult::Fail("restricted current policy completed DCF/slot publication");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88",
    smoke_rtw8822ce_station_dcf_matches_original_non_qos_defaults_and_fails_closed
);
fn smoke_rtw8822ce_station_control_close_cancel_revocation_and_missing_receipts_stay_closed(
) -> TestResult {
    let peer = [2, 3, 5, 7, 11, 13];
    let admission = Admission::new();
    let mut io = Model::new();
    io.ready_hold = true;
    io.close = Some(admission.clone());
    if narf_scheduler::block_on(prepare_peer(&mut io, peer, &admission)) != Err(Error::State)
        || !io.commands.is_empty()
    {
        return TestResult::Fail(
            "close while waiting allowed a later connected mailbox publication",
        );
    }
    let admission = Admission::new();
    let mut io = Model::new();
    io.consumed_hold = true;
    io.close = Some(admission.clone());
    if narf_scheduler::block_on(commit_peer(&mut io, peer, 42, false, false, &admission))
        != Err(Error::State)
        || io.commands != [[1, 1, 0, 0, 0, 0, 0, 0]]
        || !io.pending
        || io.word(0x100) & 0x30000 != 0
    {
        return TestResult::Fail(
            "close during outstanding media receipt published association state",
        );
    }
    io.consumed_hold = false;
    if narf_scheduler::block_on(disconnect(&mut io, peer)).is_err()
        || io.pending
        || io.commands.len() != 2
    {
        return TestResult::Fail("terminal disconnect lost/drained wrong pending mailbox owner");
    }
    let admission = Admission::new();
    let mut io = Model::new();
    io.cap.revoke();
    if narf_scheduler::block_on(prepare_initial(&mut io, [2, 4, 6, 8, 10, 12], &admission))
        != Err(Error::Access)
        || !io.commands.is_empty()
        || io.regs.iter().any(|v| *v != 0)
    {
        return TestResult::Fail("revoked source authority mutated station controls");
    }
    for hold_ready in [true, false] {
        let admission = Admission::new();
        let mut io = Model::new();
        io.ready_hold = hold_ready;
        io.consumed_hold = !hold_ready;
        if narf_scheduler::block_on(prepare_peer(&mut io, peer, &admission)) != Err(Error::Timeout)
            || io.commands.len() != usize::from(!hold_ready)
            || io.pending == hold_ready
        {
            return TestResult::Fail("missing mailbox readiness/consumption fabricated success");
        }
    }
    let admission = Admission::new();
    let mut io = Model::new();
    io.consumed_hold = true;
    io.pause = true;
    let mut future = Box::pin(prepare_peer(&mut io, peer, &admission));
    if !matches!(
        future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ) {
        return TestResult::Fail("fixture did not suspend actual pending mailbox");
    }
    drop(future);
    admission.close();
    if !io.pending || io.commands.len() != 1 {
        return TestResult::Fail("cancellation forgot pending mailbox identity");
    }
    io.pause = false;
    io.consumed_hold = false;
    if narf_scheduler::block_on(disconnect(&mut io, peer)).is_err() || io.commands.len() != 2 {
        return TestResult::Fail("cancelled mailbox prevented safe terminal teardown");
    }
    let before = io.commands.len();
    if narf_scheduler::block_on(prepare_peer(&mut io, peer, &admission)) != Err(Error::State)
        || io.commands.len() != before
    {
        return TestResult::Fail("closed admission reopened peer firmware state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88",
    smoke_rtw8822ce_station_control_close_cancel_revocation_and_missing_receipts_stay_closed
);
fn smoke_rtw8822ce_disconnect_reservation_preserves_cleanup_then_cancel_allows_terminal_stop(
) -> TestResult {
    let admission = Admission::new();
    let disconnect = match admission.begin_disconnect() {
        Ok(g) => g,
        Err(_) => return TestResult::Fail("fresh disconnect reservation failed"),
    };
    if !admission.closed()
        || !admission.teardown_pending()
        || !matches!(admission.begin_disconnect(), Err(Error::State))
    {
        return TestResult::Fail(
            "disconnect failed to atomically close and retain one cleanup owner",
        );
    }
    admission.close();
    if !admission.teardown_pending() {
        return TestResult::Fail("generic close stole pending native teardown ownership");
    }
    let mut published = false;
    if admission.run(|| {
        published = true;
        Ok(())
    }) != Err(Error::State)
        || published
    {
        return TestResult::Fail("pending disconnect admitted another hardware publication");
    }
    // A worker preserves native controls while this explicit owner waits for
    // the lifecycle mutex. Dropping that owner represents cancellation there.
    let worker_stops = || admission.closed() && !admission.teardown_pending();
    if worker_stops() {
        return TestResult::Fail(
            "closed worker would poison native teardown before mutex acquisition",
        );
    }
    drop(disconnect);
    if !admission.closed() || !worker_stops() {
        return TestResult::Fail(
            "cancelled teardown reopened publication or stranded native shutdown",
        );
    }
    // A later explicit cleanup may reserve the still-closed terminal owner;
    // it cannot convert that cleanup into station/ring reuse.
    let next = admission.begin_disconnect().unwrap();
    if !admission.closed() || !admission.teardown_pending() {
        return TestResult::Fail("terminal cleanup reservation reopened station");
    }
    drop(next);
    if !admission.closed() || admission.teardown_pending() {
        return TestResult::Fail("completed cleanup reservation did not retire exactly once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88",
    smoke_rtw8822ce_disconnect_reservation_preserves_cleanup_then_cancel_allows_terminal_stop
);

fn smoke_rtl_chip_station_core_port_mac_dcf_byte_stream() -> TestResult {
    let own = [2, 4, 6, 8, 10, 12];
    let peer = [2, 3, 5, 7, 11, 13];
    let mut io = Model::new();
    // Pre-fill the DCF regs with garbage high bits (as the DCF smoke does)
    // so the masked write is proven, and MS/AID/beacon with set bits so the
    // clears are proven.
    for register in [0x500usize, 0x504, 0x508, 0x50c] {
        io.regs[register..register + 4].copy_from_slice(&0xf8ff_ffffu32.to_le_bytes());
    }
    io.regs[0x100..0x104].copy_from_slice(&0x0003_0000u32.to_le_bytes());
    io.regs[0x6a8..0x6ac].copy_from_slice(&0x0000_07ffu32.to_le_bytes());
    io.regs[0x550] = 0xff;
    if narf_scheduler::block_on(async {
        let mut b = bridge(&mut io);
        chip_station::prepare_initial(&mut b, own).await
    })
    .is_err()
        || io.regs[0x610..0x616] != own
        || io.regs[0x618..0x61e] != [0; 6]
        || io.word(0x100) & 0x30000 != 0
        || io.word(0x6a8) & 0x7ff != 0
        || io.regs[0x550] != 0xf7
        || [0x500, 0x504, 0x508, 0x50c]
            .iter()
            .any(|r| io.word(*r) != LINUX_DCF[0][0])
        || io.regs[0x51b] != LINUX_INITIAL_SLOT
    {
        return TestResult::Fail("chip station prepare_initial register stream differs");
    }
    if narf_scheduler::block_on(async {
        let mut b = bridge(&mut io);
        chip_station::prepare_peer(&mut b, peer).await
    })
    .is_err()
        || io.regs[0x618..0x61e] != peer
        || io.word(0x100) & 0x30000 != 0
        || io.word(0x6a8) & 0x7ff != 0
    {
        return TestResult::Fail("chip station prepare_peer register stream differs");
    }
    if narf_scheduler::block_on(async {
        let mut b = bridge(&mut io);
        chip_station::commit_peer_tail(&mut b, 42, true, false).await
    })
    .is_err()
        || io.word(0x6a8) & 0x7ff != 42
        || [0x500, 0x504, 0x508, 0x50c]
            .iter()
            .any(|r| io.word(*r) != LINUX_DCF[1][0])
        || io.regs[0x51b] != 9
        || io.word(0x100) & 0x30000 != 2 << 16
    {
        return TestResult::Fail("chip station commit_peer_tail register stream differs");
    }
    if narf_scheduler::block_on(async {
        let mut b = bridge(&mut io);
        chip_station::disconnect(&mut b).await
    })
    .is_err()
        || io.word(0x100) & 0x30000 != 0
        || io.word(0x6a8) & 0x7ff != 0
        || io.regs[0x618..0x61e] != [0; 6]
    {
        return TestResult::Fail("chip station disconnect register stream differs");
    }
    // Pure value checks: long/short slot and the 5 GHz SIFS16 + short slot.
    if chip_station::dcf_params(false, false) != (0xa532, 20)
        || chip_station::dcf_params(true, false) != (0xa51c, 9)
        || chip_station::dcf_params(false, true) != (0xa522, 9)
        || chip_station::dcf_params(true, true) != (0xa522, 9)
    {
        return TestResult::Fail("chip station DCF parameters differ from mac80211 defaults");
    }
    // Rejected inputs fail closed without touching registers.
    let mut io = Model::new();
    if narf_scheduler::block_on(async {
        let mut b = bridge(&mut io);
        chip_station::port_address(&mut b, [1, 2, 3, 4, 5, 6]).await
    }) != Err(ChipError::Prerequisite)
        || narf_scheduler::block_on(async {
            let mut b = bridge(&mut io);
            chip_station::port_address(&mut b, [0; 6]).await
        }) != Err(ChipError::Prerequisite)
        || narf_scheduler::block_on(async {
            let mut b = bridge(&mut io);
            chip_station::prepare_peer(&mut b, [3, 2, 3, 4, 5, 6]).await
        }) != Err(ChipError::Prerequisite)
        || narf_scheduler::block_on(async {
            let mut b = bridge(&mut io);
            chip_station::commit_peer_tail(&mut b, 0, false, false).await
        }) != Err(ChipError::Unsupported)
        || narf_scheduler::block_on(async {
            let mut b = bridge(&mut io);
            chip_station::commit_peer_tail(&mut b, 2008, false, false).await
        }) != Err(ChipError::Unsupported)
        || io.regs.iter().any(|v| *v != 0)
    {
        return TestResult::Fail("chip station rejected input mutated registers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88",
    smoke_rtl_chip_station_core_port_mac_dcf_byte_stream
);

fn smoke_rtl_chip_station_core_dcf_readback_and_idle_fail_closed() -> TestResult {
    for lost in [0x500, 0x504, 0x508, 0x50c, 0x51b] {
        let mut io = Model::new();
        io.ignore_write = Some(lost);
        if narf_scheduler::block_on(async {
            let mut b = bridge(&mut io);
            chip_station::configure_dcf(&mut b, false, false).await
        }) != Err(ChipError::Prerequisite)
            || io.writes.last() != Some(&lost)
        {
            return TestResult::Fail("lost chip DCF/slot write fabricated readiness");
        }
    }
    // 5 GHz DCF: SIFS16 and the forced short slot.
    let mut io = Model::new();
    if narf_scheduler::block_on(async {
        let mut b = bridge(&mut io);
        chip_station::configure_dcf(&mut b, false, true).await
    })
    .is_err()
        || [0x500, 0x504, 0x508, 0x50c]
            .iter()
            .any(|r| io.word(*r) & 0x07ff_ffff != 0xa522)
        || io.regs[0x51b] != 9
    {
        return TestResult::Fail("chip station 5 GHz DCF must use SIFS16 and the short slot");
    }
    // Port-idle poll: set bit, clear bit, vanished device.
    let mut io = Model::new();
    io.regs[0x604..0x608].copy_from_slice(&0x0000_0080u32.to_le_bytes());
    if narf_scheduler::block_on(async {
        let mut b = bridge(&mut io);
        chip_station::port_idle(&mut b).await
    }) != Ok(false)
    {
        return TestResult::Fail("chip station port_idle missed the busy bit");
    }
    io.regs[0x604..0x608].copy_from_slice(&0u32.to_le_bytes());
    if narf_scheduler::block_on(async {
        let mut b = bridge(&mut io);
        chip_station::port_idle(&mut b).await
    }) != Ok(true)
    {
        return TestResult::Fail("chip station port_idle missed the idle bit");
    }
    io.regs[0x604..0x608].copy_from_slice(&u32::MAX.to_le_bytes());
    if narf_scheduler::block_on(async {
        let mut b = bridge(&mut io);
        chip_station::port_idle(&mut b).await
    }) != Err(ChipError::Gone)
    {
        return TestResult::Fail("chip station port_idle missed the vanished device");
    }
    // Mask validation mirrors radio::mask: empty mask and out-of-field
    // values are Unsupported; a vanished device is Gone.
    let mut io = Model::new();
    if narf_scheduler::block_on(async {
        let mut b = bridge(&mut io);
        chip_station::mask(&mut b, 0x100, 0, 0).await
    }) != Err(ChipError::Unsupported)
        || narf_scheduler::block_on(async {
            let mut b = bridge(&mut io);
            chip_station::mask(&mut b, 0x100, 0x30000, 4).await
        }) != Err(ChipError::Unsupported)
        || narf_scheduler::block_on(async {
            let mut b = bridge(&mut io);
            chip_station::mask(&mut b, 0x100, 0x30000, 2).await
        }) != Ok(())
        || io.word(0x100) != 0x20000
    {
        return TestResult::Fail("chip station mask validation differs from radio::mask");
    }
    io.regs[0x100..0x104].copy_from_slice(&u32::MAX.to_le_bytes());
    if narf_scheduler::block_on(async {
        let mut b = bridge(&mut io);
        chip_station::mask(&mut b, 0x100, 0x30000, 0).await
    }) != Err(ChipError::Gone)
    {
        return TestResult::Fail("chip station mask missed the vanished device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88",
    smoke_rtl_chip_station_core_dcf_readback_and_idle_fail_closed
);
