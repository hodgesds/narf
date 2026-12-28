// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

use super::mac_tests::Model;
use super::*;
use crate::rtw88::{
    command, dack,
    efuse::Factory,
    power_policy::{Board, Permission},
    radio,
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    future::Future,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};
#[path = "retained_backend_tests.rs"]
mod retained_backend_tests;
include!("golden.rs");
pub(super) struct RadioIo {
    base: Model,
    expected_own: [u8; 6],
    radio: bool,
    commands: Vec<[u8; 32]>,
    pending: bool,
    polls: u16,
    finished: bool,
    hold_dma: bool,
    no_iqk: bool,
    stale_iqk: bool,
    cam_stuck: bool,
    awake_stuck: bool,
    bad_samples: bool,
    pause_command: bool,
    lost: Option<u16>,
    pub(super) packets: crate::rtw88::packet_core::tests::Model,
    core: Option<crate::rtw88::packet_core::Core>,
    gate: Option<crate::rtw88::power_policy::Gate>,
    extension: Option<Arc<crate::rtw88::station_profile::Grant>>,
    ht: Option<Arc<crate::rtw88::ht::Grant>>,
    rx_ba: Option<Arc<crate::rtw88::rx_ba_power::Grant>>,
    tx_ba: Option<Arc<crate::rtw88::tx_ba_power::Grant>>,
    protection: Option<Arc<crate::rtw88::protection::Grant>>,
    pub(super) continuation: Vec<Arc<crate::rtw88::qualification::Grant>>,
    pub(super) edca_writes: Arc<AtomicUsize>,
    /// Every byte written to port0 `REG_MACID` byte 0 (0x610).
    pub(super) port_writes: Vec<u8>,
    pub(super) before_publication: Option<Arc<dyn Fn() + Send + Sync>>,
    pub(super) clock: Arc<AtomicU64>,
    pub(super) policy: Arc<narf_lib::sync::IrqSafeSpinLock<narf_wireless::reg::RegulatoryDomain>>,
    pub(super) mailbox_ready_hold: Arc<AtomicBool>,
    pub(super) mailbox_done_hold: Arc<AtomicBool>,
    pub(super) mailbox_pause: Arc<AtomicBool>,
    pub(super) mailboxes: Vec<[u8; 8]>,
    mailbox_pending: bool,
    pub(super) mailbox_cursor: u8,
    /// RXDMA never reports idle after RW_RELEASE.
    pub(super) rx_dma_busy: bool,
    pub(super) reclaimed: bool,
    pub(super) quiesces: usize,
    /// A retune owns the radio: no frame is taken (`pci_packet.rs`).
    pub(super) retuning: bool,
    /// How many times a retune finds frames in the TX queues first.
    pub(super) retune_waits: u8,
}
impl RadioIo {
    pub(super) fn new() -> Self {
        Self::for_station([2, 4, 6, 8, 10, 12])
    }
    pub(super) fn for_station(own: [u8; 6]) -> Self {
        let mut base = Model::new(0, 3);
        base.regs[0x1208..0x120c].fill(0);
        base.regs[0x80..0x84].fill(0);
        Self {
            base,
            expected_own: own,
            radio: false,
            commands: Vec::new(),
            pending: false,
            polls: 0,
            finished: false,
            hold_dma: false,
            no_iqk: false,
            stale_iqk: false,
            cam_stuck: false,
            awake_stuck: false,
            bad_samples: false,
            pause_command: false,
            lost: None,
            packets: crate::rtw88::packet_core::tests::Model::new(),
            core: None,
            gate: None,
            extension: None,
            ht: None,
            rx_ba: None,
            tx_ba: None,
            protection: None,
            continuation: Vec::new(),
            edca_writes: Arc::new(AtomicUsize::new(0)),
            port_writes: Vec::new(),
            before_publication: None,
            clock: Arc::new(AtomicU64::new(0)),
            policy: Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
                super::power_policy_tests::domain(),
            )),
            mailbox_ready_hold: Arc::new(AtomicBool::new(false)),
            mailbox_done_hold: Arc::new(AtomicBool::new(false)),
            mailbox_pause: Arc::new(AtomicBool::new(false)),
            mailboxes: Vec::new(),
            mailbox_pending: false,
            mailbox_cursor: 0,
            rx_dma_busy: false,
            reclaimed: false,
            quiesces: 0,
            retuning: false,
            retune_waits: 0,
        }
    }
    pub(super) fn reference() -> Self {
        let mut io = Self::new();
        io.radio = true;
        for (i, v) in io.base.regs.iter_mut().enumerate() {
            *v = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        for reg in [0x3e3c, 0x4e3c] {
            io.base.regs[reg..reg + 4].copy_from_slice(&0x15678u32.to_le_bytes());
        }
        io
    }
    fn word(&self, r: usize) -> u32 {
        u32::from_le_bytes(self.base.regs[r..r + 4].try_into().unwrap())
    }
    pub(super) fn arm_calibration(&mut self) {
        self.radio = true;
        self.base.trace.clear();
        self.base.regs[0x670..0x674].fill(0);
        self.base.regs[0x3d9..0x3db].fill(0);
        self.base.regs[0x1d70..0x1d74].copy_from_slice(&0x30303030u32.to_le_bytes());
    }
    pub(super) fn extension_request(
        &self,
    ) -> Result<crate::rtw88::station_profile::Request, Error> {
        self.gate
            .as_ref()
            .and_then(crate::rtw88::power_policy::Gate::extension_request)
            .ok_or(Error::State)
    }
    pub(super) fn qualify_extension(
        &mut self,
        source: crate::rtw88::station_profile::Source,
    ) -> Result<(), Error> {
        self.extension = Some(source.load(self.gate.as_ref().ok_or(Error::State)?.clone())?);
        Ok(())
    }
    pub(super) fn register(&self, r: usize) -> u32 {
        self.word(r)
    }
    pub(super) fn qualify_ht(&mut self, s: crate::rtw88::ht::Source) -> Result<(), Error> {
        self.ht = Some(s.load(self.extension.as_ref().ok_or(Error::State)?.clone())?);
        Ok(())
    }
    pub(super) fn ht_request(&self) -> Result<crate::rtw88::ht::Request, Error> {
        crate::rtw88::ht::request(self.extension.as_ref().ok_or(Error::State)?)
    }
    pub(super) fn rx_ba_request(&self) -> Result<crate::rtw88::RxBaRequest, Error> {
        crate::rtw88::rx_ba_power::request(self.ht.as_ref().ok_or(Error::State)?)
    }
    pub(super) fn tx_base(&self) -> Result<crate::rtw88::tx_ba_power::Base, Error> {
        Ok(match &self.rx_ba {
            Some(r) => crate::rtw88::tx_ba_power::Base::R(r.clone()),
            None => {
                crate::rtw88::tx_ba_power::Base::H(self.ht.as_ref().ok_or(Error::State)?.clone())
            }
        })
    }
    pub(super) fn tx_ba_request(&self) -> Result<crate::rtw88::TxBaRequest, Error> {
        crate::rtw88::tx_ba_power::request(&self.tx_base()?)
    }
    pub(super) fn protection_base(&self) -> Result<crate::rtw88::protection::Base, Error> {
        Ok(if let Some(t) = &self.tx_ba {
            crate::rtw88::protection::Base::T(t.clone())
        } else if let Some(r) = &self.rx_ba {
            crate::rtw88::protection::Base::R(r.clone())
        } else {
            crate::rtw88::protection::Base::H(self.ht.as_ref().ok_or(Error::State)?.clone())
        })
    }
    pub(super) fn rts_request(&self) -> Result<crate::rtw88::RtsRequest, Error> {
        crate::rtw88::protection::request(&self.protection_base()?)
    }
    pub(super) fn qualify_protection(
        &mut self,
        s: crate::rtw88::protection::Source,
    ) -> Result<(), Error> {
        self.protection = Some(s.load(self.protection_base()?)?);
        Ok(())
    }
    pub(super) fn qualify_tx_ba(
        &mut self,
        s: crate::rtw88::tx_ba_power::Source,
    ) -> Result<(), Error> {
        self.tx_ba = Some(s.load(self.tx_base()?)?);
        Ok(())
    }
    pub(super) fn qualify_rx_ba(
        &mut self,
        s: crate::rtw88::rx_ba_power::Source,
    ) -> Result<(), Error> {
        self.rx_ba = Some(s.load(self.ht.as_ref().ok_or(Error::State)?.clone())?);
        Ok(())
    }
    pub(super) fn dm_request(&self) -> Result<crate::rtw88::ContinuationRequest, Error> {
        crate::rtw88::qualification::request(
            &crate::rtw88::dm::KIND,
            self.gate.as_ref().ok_or(Error::State)?,
        )
    }
    pub(super) fn qualify_dm(
        &mut self,
        s: crate::rtw88::qualification::Source,
    ) -> Result<(), Error> {
        let gate = self.gate.as_ref().ok_or(Error::State)?;
        let g = s.load(&crate::rtw88::dm::KIND, gate)?;
        self.continuation
            .retain(|old| !old.is(&crate::rtw88::dm::KIND));
        self.continuation.push(g);
        Ok(())
    }
    pub(super) fn kind_request(
        &self,
        kind: &'static crate::rtw88::qualification::Kind,
    ) -> Result<crate::rtw88::ContinuationRequest, Error> {
        crate::rtw88::qualification::request(kind, self.gate.as_ref().ok_or(Error::State)?)
    }
    /// Stage one continuation of `kind`, replacing an earlier one of it.
    pub(super) fn qualify(
        &mut self,
        kind: &'static crate::rtw88::qualification::Kind,
        s: crate::rtw88::qualification::Source,
    ) -> Result<(), Error> {
        let g = s.load(kind, self.gate.as_ref().ok_or(Error::State)?)?;
        self.continuation.retain(|old| !old.is(kind));
        self.continuation.push(g);
        Ok(())
    }
    pub(super) fn lose_write(&mut self, r: u16) {
        self.lost = Some(r);
    }
    fn packet_with<T>(
        &mut self,
        operation: impl FnOnce(
            &mut crate::rtw88::packet_core::Core,
            &mut crate::rtw88::packet_core::tests::Model,
        ) -> Result<T, crate::rtw88::packet_core::Error>,
    ) -> Result<T, crate::rtw88::packet_core::Error> {
        self.packets.now = self.clock.load(Ordering::Acquire).saturating_mul(1000);
        let mut core = self
            .core
            .take()
            .ok_or(crate::rtw88::packet_core::Error::State)?;
        let result = operation(&mut core, &mut self.packets);
        self.core = Some(core);
        result
    }
}
#[async_trait::async_trait]
// SAFETY: isolated same-owner register/receipt model. It never accesses a
// physical device; every firmware/MAC stage uses the actual retained owner.
unsafe impl Io for RadioIo {
    fn station_continuation(
        &mut self,
        kind: &'static crate::rtw88::qualification::Kind,
    ) -> Result<Option<Arc<crate::rtw88::qualification::Grant>>, Error> {
        self.station_allowed()?;
        Ok(self.continuation.iter().find(|g| g.is(kind)).cloned())
    }
    fn station_continuation_request(
        &mut self,
        kind: &'static crate::rtw88::qualification::Kind,
    ) -> Result<crate::rtw88::ContinuationRequest, Error> {
        self.station_allowed()?;
        crate::rtw88::qualification::request(kind, self.gate.as_ref().ok_or(Error::State)?)
    }
    fn station_gate(&mut self) -> Result<crate::rtw88::power_policy::Gate, Error> {
        self.station_allowed()?;
        self.gate.clone().ok_or(Error::State)
    }
    /// The PCI owner's retune of a base-only gate to its own channel.
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_retune_begin(
        &mut self,
        channel: u8,
        grant: Option<Arc<crate::rtw88::qualification::Grant>>,
    ) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move {
            self.station_allowed()?;
            if grant.is_some()
                || self.mailbox_pending
                || self
                    .gate
                    .as_ref()
                    .is_none_or(|gate| gate.channel() != channel)
            {
                return Err(Error::State);
            }
            self.retuning = true;
            self.base.regs[0x522] = 0xff;
            let quiet = self.retune_waits == 0;
            self.retune_waits = self.retune_waits.saturating_sub(1);
            Ok(quiet)
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_retune_finish(
        &mut self,
        channel: u8,
    ) -> impl core::future::Future<Output = Result<u64, Error>> + Send {
        async move {
            self.station_allowed()?;
            if !self.retuning
                || self.base.regs[0x522] != 0xff
                || self
                    .gate
                    .as_ref()
                    .is_none_or(|gate| gate.channel() != channel)
            {
                return Err(Error::State);
            }
            self.retuning = false;
            self.base.regs[0x522] = 0;
            Ok(1)
        }
    }
    fn station_rts_request(&mut self) -> Result<crate::rtw88::RtsRequest, Error> {
        self.station_allowed()?;
        self.rts_request()
    }
    fn station_protection_extension(
        &mut self,
    ) -> Result<Option<Arc<crate::rtw88::protection::Grant>>, Error> {
        self.station_allowed()?;
        Ok(self.protection.clone())
    }
    fn station_bind_protection(
        &mut self,
        g: Arc<crate::rtw88::protection::Grant>,
    ) -> Result<(), Error> {
        self.station_allowed()?;
        let gate = self
            .gate
            .as_ref()
            .ok_or(Error::State)?
            .with_protection(g.clone())?;
        let current = gate.clone();
        self.packets.authority = Some(Arc::new(move || current.current().is_ok()));
        self.packets.protection = Some(g);
        self.gate = Some(gate);
        Ok(())
    }
    fn station_bind_continuation(
        &mut self,
        g: Arc<crate::rtw88::qualification::Grant>,
    ) -> Result<(), Error> {
        self.station_allowed()?;
        let gate = self
            .gate
            .as_ref()
            .ok_or(Error::State)?
            .with_continuation(g)?;
        self.gate = Some(gate);
        Ok(())
    }
    fn station_tx_ba_extension(
        &mut self,
    ) -> Result<Option<Arc<crate::rtw88::tx_ba_power::Grant>>, Error> {
        self.station_allowed()?;
        Ok(self.tx_ba.clone())
    }
    fn station_bind_tx_ba(
        &mut self,
        g: Arc<crate::rtw88::tx_ba_power::Grant>,
    ) -> Result<(), Error> {
        self.station_allowed()?;
        let gate = self.gate.as_ref().ok_or(Error::State)?.with_tx_ba(g)?;
        let current = gate.clone();
        self.packets.authority = Some(Arc::new(move || current.current().is_ok()));
        self.packets.originator_ba = true;
        self.packets.originator_tids = gate.tx_grant().ok_or(Error::State)?.tids();
        let burst_gate = gate.clone();
        self.packets.batch_authority = Some(Arc::new(move |p| burst_gate.allows_profile(p)));
        self.gate = Some(gate);
        Ok(())
    }
    fn packet_aggregation(
        &mut self,
        cfg: Option<crate::rtw88::packet_format::Aggregation>,
    ) -> Result<(), Error> {
        self.station_allowed()?;
        if cfg.is_some_and(|c| {
            self.gate
                .as_ref()
                .and_then(crate::rtw88::power_policy::Gate::tx_grant)
                .is_none_or(|g| !g.allows(c))
        }) {
            return Err(Error::Prerequisite);
        }
        self.core
            .as_mut()
            .ok_or(Error::State)?
            .aggregation(cfg)
            .map_err(|_| Error::State)
    }
    fn packet_submit_batch(
        &mut self,
        b: &[Vec<u8>],
    ) -> Result<Vec<u64>, crate::rtw88::packet_core::Error> {
        self.station_allowed()
            .map_err(|_| crate::rtw88::packet_core::Error::Access)?;
        self.packet_with(|core, port| core.submit_batch(port, b))
    }
    fn station_rx_ba_extension(
        &mut self,
        _: Arc<crate::rtw88::ht::Grant>,
    ) -> Result<Option<Arc<crate::rtw88::rx_ba_power::Grant>>, Error> {
        self.station_allowed()?;
        Ok(self.rx_ba.clone())
    }
    fn station_bind_rx_ba(
        &mut self,
        g: Arc<crate::rtw88::rx_ba_power::Grant>,
    ) -> Result<(), Error> {
        self.station_allowed()?;
        let gate = self.gate.as_ref().ok_or(Error::State)?.with_rx_ba(g)?;
        let current = gate.clone();
        self.packets.authority = Some(Arc::new(move || current.current().is_ok()));
        self.packets.recipient_ba = true;
        self.gate = Some(gate);
        Ok(())
    }
    fn station_ht_facts(&self) -> Option<crate::rtw88::ht::Facts> {
        self.gate.as_ref()?.ht_facts()
    }
    fn station_ht_extension(
        &mut self,
        _: Arc<crate::rtw88::station_profile::Grant>,
    ) -> Result<Option<Arc<crate::rtw88::ht::Grant>>, Error> {
        self.station_allowed()?;
        Ok(self.ht.clone())
    }
    fn station_bind_ht(&mut self, g: Arc<crate::rtw88::ht::Grant>) -> Result<(), Error> {
        self.station_allowed()?;
        let gate = self.gate.as_ref().ok_or(Error::State)?.with_ht(g)?;
        let current = gate.clone();
        self.packets.authority = Some(Arc::new(move || current.current().is_ok()));
        self.gate = Some(gate);
        Ok(())
    }
    fn station_bind_host(
        &mut self,
        host: narf_net::native_emission::Lifetime,
    ) -> Result<(), Error> {
        self.station_allowed()?;
        if !self.packet_ready() || self.mailbox_pending {
            return Err(Error::State);
        }
        let gate = self.gate.as_ref().ok_or(Error::State)?.with_host(host)?;
        let current = gate.clone();
        let policy = self.policy.clone();
        self.packets.authority = Some(Arc::new(move || {
            current.current_with_policy_for_test(&policy.lock()).is_ok()
        }));
        self.gate = Some(gate);
        Ok(())
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_ht_program_quiet(
        &mut self,
    ) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move {
            self.station_allowed()?;
            if self.mailbox_pending {
                return Ok(false);
            }
            let core = self.core.as_ref().ok_or(Error::State)?;
            core.transmit_quiet(|r| crate::rtw88::packet_core::Port::index(&mut self.packets, r))
                .map_err(|_| Error::State)
        }
    }
    fn claim_pristine(&mut self) -> Result<(), Error> {
        self.base.claim_pristine()
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn read8(&mut self, r: u16) -> impl core::future::Future<Output = Result<u8, Error>> + Send {
        async move {
            if self.finished && !self.packets.live {
                return Err(Error::Access);
            }
            let old = self.base.read8(r).await?;
            if self.radio && r == 0x2d9c {
                return Ok(
                    if self.stale_iqk || (!self.no_iqk && !self.pending && self.commands.len() == 3)
                    {
                        0xaa
                    } else {
                        0
                    },
                );
            }
            Ok(old)
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn read16(&mut self, r: u16) -> impl core::future::Future<Output = Result<u16, Error>> + Send {
        async move {
            if self.finished && !self.packets.live {
                return Err(Error::Access);
            }
            if matches!(r, 0x232 | 0x236 | 0x23a | 0x23e)
                && self
                    .gate
                    .as_ref()
                    .is_some_and(|g| g.allows_tx_ba() || g.protection_grant().is_some())
            {
                if self.packets.controls.fifo_invalid.load(Ordering::Acquire) {
                    return Ok(u16::MAX);
                }
                if self.packets.controls.fifo_stuck.load(Ordering::Acquire) {
                    return Ok(0);
                }
                return Ok(64);
            }
            self.base.read16(r).await
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn read32(&mut self, r: u16) -> impl core::future::Future<Output = Result<u32, Error>> + Send {
        async move {
            if self.finished && !self.packets.live {
                return Err(Error::Access);
            }
            let v = self.base.read32(r).await?;
            if !self.radio {
                return Ok(v);
            }
            Ok(match r {
                // Native RX stop receipt is generated by the independent device
                // model only after RW_RELEASE; a lost write cannot fake idle.
                0x284 if v & (1 << 18) != 0 && !self.rx_dma_busy => v | (1 << 17),
                0x2dbc if self.bad_samples => 0x100100,
                0x2dbc => {
                    if self.word(0x1868) == 0x4010 || self.word(0x4168) == 0x4010 {
                        0x10010
                    } else {
                        0
                    }
                }
                0x2808 | 0x2834 | 0x4508 | 0x4534 => 0x7fff80,
                0x2824 | 0x2850 | 0x4524 | 0x4550 => 128 << 19,
                0x670 if !self.cam_stuck => v & !(1 << 31),
                _ => v,
            })
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn write8(
        &mut self,
        r: u16,
        v: u8,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move {
            if self.finished && !self.packets.live {
                return Err(Error::Access);
            }
            if self.finished && r == 0x522 {
                // The cold MAC model requires TXPAUSE throughout calibration.
                // This retained packet owner has since started the native rings.
                self.base.trace.push((1, 8, r, u32::from(v)));
                if self.lost != Some(r) {
                    self.base.regs[usize::from(r)] = v;
                }
                return Ok(());
            }
            self.base.write8(r, v).await?;
            if r == 0x610 {
                self.port_writes.push(v);
            }
            if self.radio && r == 0x3d9 && !self.awake_stuck {
                self.base.regs[0x3da] ^= 0x80;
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
            if self.finished && !self.packets.live {
                return Err(Error::Access);
            }
            self.base.write16(r, v).await
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn write32(
        &mut self,
        r: u16,
        v: u32,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move {
            if self.finished && matches!(r, 0x500 | 0x504 | 0x508 | 0x50c) {
                self.edca_writes.fetch_add(1, Ordering::AcqRel);
            }
            if self.finished && !self.packets.live {
                return Err(Error::Access);
            }
            let old = self.word(usize::from(r));
            self.base.write32(r, v).await?;
            if self.lost == Some(r) {
                self.base.regs[usize::from(r)..usize::from(r) + 4]
                    .copy_from_slice(&old.to_le_bytes());
            }
            if r == 0x1808 || r == 0x4108 {
                let target = if r == 0x1808 { 0x3c00 } else { 0x4c00 };
                self.base.regs[target..target + 4].copy_from_slice(&(v & 0xfffff).to_le_bytes());
            }
            Ok(())
        }
    }
    async fn reserved_page(&mut self, b: &[u8]) -> Result<(), Error> {
        self.base.reserved_page(b).await
    }
    async fn lte_backup(&mut self) -> Result<u32, Error> {
        self.base.lte_backup().await
    }
    async fn lte_restore(&mut self, v: u32) -> Result<(), Error> {
        self.base.lte_restore(v).await
    }
    async fn finish_dma(&mut self) -> Result<(), Error> {
        self.base.finish_dma().await
    }
    fn begin_mac(&mut self) -> Result<(), Error> {
        self.base.begin_mac()
    }
    fn finish_mac(&mut self) -> Result<(), Error> {
        self.base.finish_mac()
    }
    fn begin_phy(&mut self) -> Result<(), Error> {
        self.base.begin_phy()
    }
    fn finish_phy(&mut self) -> Result<(), Error> {
        self.base.finish_phy()
    }
    fn begin_commands(&mut self) -> Result<(), Error> {
        if !self.radio || self.pending || !self.commands.is_empty() {
            return Err(Error::State);
        }
        // Native H2C ring/memory ownership is tested separately. Here the
        // independent firmware model controls terminal and applied receipts.
        self.base.regs[0x100] = 0x33;
        Ok(())
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn submit_h2c(
        &mut self,
        p: &[u8; 32],
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move {
            if self.pending {
                return Err(Error::State);
            }
            self.commands.push(*p);
            self.pending = true;
            self.polls = 0;
            Ok(())
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn poll_h2c(&mut self) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move {
            if !self.pending {
                return Err(Error::State);
            }
            self.polls += 1;
            if self.hold_dma || self.polls == 1 {
                return Ok(false);
            }
            self.pending = false;
            Ok(true)
        }
    }
    fn finish_radio(&mut self, gate: crate::rtw88::power_policy::Gate) -> Result<(), Error> {
        if self.pending || self.commands.len() != 3 || gate.own() != self.expected_own {
            return Err(Error::State);
        }
        self.base.regs[0x100] = 0x30;
        self.gate = Some(gate);
        self.finished = true;
        Ok(())
    }
    fn station_own(&mut self) -> Result<[u8; 6], Error> {
        self.gate
            .as_ref()
            .map(|gate| gate.own())
            .ok_or(Error::State)
    }
    fn station_extension(
        &mut self,
    ) -> Result<Option<Arc<crate::rtw88::station_profile::Grant>>, Error> {
        self.station_allowed()?;
        Ok(self.extension.clone())
    }
    fn station_bind_extension(
        &mut self,
        grant: Arc<crate::rtw88::station_profile::Grant>,
    ) -> Result<(), Error> {
        self.station_allowed()?;
        let gate = self
            .gate
            .as_ref()
            .ok_or(Error::State)?
            .with_extension(grant)?;
        let current = gate.clone();
        let policy = self.policy.clone();
        self.packets.authority = Some(Arc::new(move || {
            current.current_with_policy_for_test(&policy.lock()).is_ok()
        }));
        self.gate = Some(gate);
        Ok(())
    }
    fn packet_profile(&mut self, p: crate::rtw88::packet_format::DataProfile) -> Result<(), Error> {
        self.station_allowed()?;
        if self.gate.as_ref().is_none_or(|g| !g.allows_profile(p)) {
            return Err(Error::Unsupported);
        }
        self.core
            .as_mut()
            .ok_or(Error::State)?
            .configure_data(p)
            .map_err(|_| Error::State)
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_profile_readback(
        &mut self,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move {
            self.station_allowed()?;
            if let Some(g) = self
                .gate
                .as_ref()
                .and_then(crate::rtw88::power_policy::Gate::ht_grant)
            {
                return crate::rtw88::firmware_transport::ready_now(
                    g.readback(crate::rtw88::firmware_transport::IoRead32(self)),
                );
            }
            let gains = self
                .gate
                .as_ref()
                .and_then(crate::rtw88::power_policy::Gate::cck_gains)
                .ok_or(Error::State)?;
            crate::rtw88::firmware_transport::ready_now(crate::rtw88::wmm::readback(
                crate::rtw88::firmware_transport::IoRead32(self),
                gains,
            ))
        }
    }
    fn station_allowed(&mut self) -> Result<(), Error> {
        if !self.finished || !self.packets.live || !self.packets.allowed {
            return Err(Error::Access);
        }
        self.gate
            .as_ref()
            .ok_or(Error::State)?
            .current_with_policy_for_test(&self.policy.lock())
            .map_err(Error::Power)
    }
    fn station_publication(&mut self) -> Result<crate::rtw88::publication::Publication, Error> {
        self.station_allowed()?;
        Ok(crate::rtw88::publication::Publication::model(
            self.gate.as_ref().ok_or(Error::State)?.clone(),
            Some(self.policy.clone()),
        )
        .before_invoke(self.before_publication.clone()))
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn mailbox_ready(&mut self) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move {
            if !self.packets.live {
                return Err(Error::Access);
            }
            Ok(!self.mailbox_pending && !self.mailbox_ready_hold.load(Ordering::Acquire))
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
            self.mailbox_pending = true;
            self.mailboxes.push(words);
            Ok(())
        }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn mailbox_consumed(
        &mut self,
    ) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move {
            if !self.packets.live {
                return Err(Error::Access);
            }
            if !self.mailbox_pending {
                return Err(Error::State);
            }
            if self.mailbox_done_hold.load(Ordering::Acquire) {
                return Ok(false);
            }
            self.mailbox_pending = false;
            self.mailbox_cursor = (self.mailbox_cursor + 1) % 4;
            Ok(true)
        }
    }
    fn mailbox_pending(&self) -> bool {
        self.mailbox_pending
    }
    fn packet_prepare(
        &mut self,
        own: [u8; 6],
        mac_id: u8,
    ) -> Result<(), crate::rtw88::packet_core::Error> {
        self.station_allowed()
            .map_err(|_| crate::rtw88::packet_core::Error::Access)?;
        if self.core.is_some() || Some(own) != self.gate.as_ref().map(|gate| gate.own()) {
            return Err(crate::rtw88::packet_core::Error::State);
        }
        let gate = self
            .gate
            .as_ref()
            .ok_or(crate::rtw88::packet_core::Error::State)?
            .clone();
        let policy = self.policy.clone();
        self.packets.authority = Some(Arc::new(move || {
            gate.current_with_policy_for_test(&policy.lock()).is_ok()
        }));
        self.core = Some(crate::rtw88::packet_core::Core::prepare(
            &mut self.packets,
            own,
            mac_id,
        )?);
        Ok(())
    }
    fn packet_start(&mut self) -> Result<(), crate::rtw88::packet_core::Error> {
        self.packet_with(|core, port| core.start(port))?;
        self.base.regs[0x522] = 0;
        self.base.regs[0x284..0x288].fill(0);
        Ok(())
    }
    fn packet_ready(&self) -> bool {
        self.packets.active
            && self
                .core
                .as_ref()
                .is_some_and(crate::rtw88::packet_core::Core::ready)
    }
    fn packet_submit(
        &mut self,
        frame: &[u8],
        report: bool,
    ) -> Result<u64, crate::rtw88::packet_core::Error> {
        if self.retuning {
            return Err(crate::rtw88::packet_core::Error::State);
        }
        self.station_allowed()
            .map_err(|_| crate::rtw88::packet_core::Error::Access)?;
        self.packet_with(|core, port| core.submit(port, frame, report))
    }
    fn packet_scan_address(
        &mut self,
        address: Option<[u8; 6]>,
    ) -> Result<(), crate::rtw88::packet_core::Error> {
        self.station_allowed()
            .map_err(|_| crate::rtw88::packet_core::Error::Access)?;
        self.packet_with(|core, _| core.set_scan(address))
    }
    fn packet_poll(
        &mut self,
    ) -> Result<crate::rtw88::packet_core::Step, crate::rtw88::packet_core::Error> {
        self.station_allowed()
            .map_err(|_| crate::rtw88::packet_core::Error::Access)?;
        self.packet_with(|core, port| core.poll(port))
    }
    async fn quiesce_dma(&mut self) -> Result<(), Error> {
        self.quiesces += 1;
        // Native quiesce: rtw_pci_stop (HIMRs, TXPAUSE, CR, BME) first.
        if self.core.is_some() {
            Io::packet_stop(self).map_err(|_| Error::Access)?;
        }
        self.packets.active = false;
        for reg in crate::rtw88::dma_stop::HIMR {
            let at = usize::from(reg);
            self.base.regs[at..at + 4].fill(0);
        }
        self.base.regs[0x522] = 0xff;
        self.base.regs[0x100] &= !0xcf;
        crate::rtw88::dma_stop::prove(&mut Teardown(self)).await?;
        if let Some(core) = self.core.as_mut() {
            core.release().map_err(|_| Error::State)?;
        }
        self.reclaimed = true;
        Ok(())
    }
    fn dma_reclaimable(&self) -> bool {
        self.reclaimed
    }
    fn packet_stop(&mut self) -> Result<(), crate::rtw88::packet_core::Error> {
        self.packet_with(|core, port| {
            // Match the actual PCI-only safe shutdown after RF source loss.
            let authority = port.authority.take();
            let allowed = port.allowed;
            port.allowed = true;
            let result = core.stop(port);
            port.authority = authority;
            port.allowed = allowed;
            result
        })
    }
    async fn delay_us(&mut self, us: u64) {
        self.base.delay_us(us).await;
        if self.pause_command && self.pending {
            core::future::pending::<()>().await;
        }
        if self.finished {
            self.clock.fetch_add(us.div_ceil(1000), Ordering::AcqRel);
            core::future::poll_fn(|cx| {
                if self.mailbox_pause.load(Ordering::Acquire) {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
        }
    }
}
fn seeded_dack() -> RadioIo {
    RadioIo::reference()
}
fn smoke_rtw8822ce_radio_dack_channel_trims_and_h2c_match_frozen_references() -> TestResult {
    let mut io = seeded_dack();
    let result = narf_scheduler::block_on(dack::calibrate(&mut io));
    if !matches!(
        result,
        Ok(dack::Info {
            adc: [0, 0],
            residual: [[0, 0], [0, 0]]
        })
    ) {
        return TestResult::Fail("fresh native ADC/DAC convergence failed");
    }
    let trace: Vec<_> = io.base.trace.iter().copied().filter(|v| v.0 != 0).collect();
    if trace != LINUX_DACK {
        return TestResult::Fail("DACK writes/delays diverged from the frozen reference");
    }
    let mut io = RadioIo::reference();
    let mut raw = [255; 768];
    raw[0x120..0x126].copy_from_slice(&[2, 4, 6, 8, 10, 12]);
    let trims = core::array::from_fn(|i| 0x21u8.wrapping_add(i as u8 * 7));
    let factory = Factory::for_test_with_trims(raw, trims).unwrap();
    let result = narf_scheduler::block_on(async {
        crate::rtw88::firmware_transport::now(radio::trx(&mut io))?;
        radio::channel(&mut io).await?;
        radio::trims(&mut io, &factory).await
    });
    if result.is_err() {
        return TestResult::Fail("source fixed TRX/channel/OTP rejected");
    }
    let trace: Vec<_> = io.base.trace.iter().copied().filter(|v| v.0 != 0).collect();
    if trace != LINUX_RADIO {
        return TestResult::Fail("TRX/channel/OTP diverged from the frozen reference");
    }
    let mut io = RadioIo::reference();
    if crate::rtw88::firmware_transport::now(radio::gains(&mut io, [36, 32])).is_err() {
        return TestResult::Fail("source response gain plan rejected");
    }
    let trace: Vec<_> = io.base.trace.iter().copied().filter(|v| v.0 != 0).collect();
    if trace != LINUX_GAIN {
        return TestResult::Fail("native response gain/RRSR plan diverged from source callbacks");
    }
    let mut io = RadioIo::reference();
    if crate::rtw88::firmware_transport::now(radio::receive_policy(&mut io)).is_err() {
        return TestResult::Fail("source fixed EDCCA rejected");
    }
    let trace: Vec<_> = io.base.trace.iter().copied().filter(|v| v.0 != 0).collect();
    if trace != LINUX_EDCCA {
        return TestResult::Fail("fixed IGI/EDCCA differs from source adaptive threshold");
    }
    let mac = crate::rtw88::mac::Info {
        cut: 3,
        reserved_boundary: 1938,
        h2c_page: 1986,
        firmware_tx_page: 1994,
    };
    let phy = crate::rtw88::phy::Info {
        cut: 3,
        rfe: 5,
        paths: 2,
        crystal: 0x33,
    };
    if [
        command::general(mac, 0).unwrap(),
        command::phydm(phy, 1).unwrap(),
        command::iqk(2),
    ] != LINUX_H2C
    {
        return TestResult::Fail("H2C packets diverged from original header/field functions");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88",
    smoke_rtw8822ce_radio_dack_channel_trims_and_h2c_match_frozen_references
);
fn smoke_rtw8822ce_h2c_native_ring_occupancy_wrap_and_exact_retirement() -> TestResult {
    let mut ring = command::Ring::default();
    let mut bytes = [0u8; 80];
    for ordinal in 0..1024u16 {
        let slot = ordinal % 128;
        let current = u32::from(slot);
        let (reserved, next) = match ring.reserve(current | current << 16) {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("exact empty H2C head did not reserve"),
        };
        if reserved != slot || next != (slot + 1) % 128 {
            return TestResult::Fail("H2C wrap selected wrong descriptor");
        }
        bytes.fill(ordinal as u8);
        let saved = bytes;
        // Production calls reserve before payload/BD copies. Busy and invalid
        // indices cannot authorize any mutation or consume the pending slot.
        if ring.reserve(u32::from(next) | u32::from(next) << 16) != Err(Error::State)
            || ring.poll(u32::from(next) | current << 16) != Ok(false)
            || bytes != saved
        {
            return TestResult::Fail("pending H2C command was reused before terminal DMA head");
        }
        let wrong = (u32::from(next) + 1) % 128;
        if ring.poll(u32::from(next) | wrong << 16) != Err(Error::Prerequisite) || !ring.pending() {
            return TestResult::Fail("foreign terminal H2C index released command ownership");
        }
        if ring.poll(u32::from(next) | u32::from(next) << 16) != Ok(true) || ring.pending() {
            return TestResult::Fail("exact H2C terminal DMA head did not retire");
        }
    }
    for index in [1, 1 << 16, 128 << 16, 0xfff << 16, u32::MAX] {
        let mut ring = command::Ring::default();
        if ring.reserve(index).is_ok() || ring.pending() {
            return TestResult::Fail("invalid initial H2C head committed occupancy");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88",
    smoke_rtw8822ce_h2c_native_ring_occupancy_wrap_and_exact_retirement
);
type Prepared = (
    Owner<RadioIo>,
    Factory,
    Permission,
    narf_wireless::reg::RegulatoryDomain,
    narf_capabilities::Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>,
);
fn prepared() -> Prepared {
    let mut owner = Owner::new(RadioIo::new(), 0xc822);
    narf_scheduler::block_on(owner.download(&super::mac_tests::firmware())).unwrap();
    narf_scheduler::block_on(owner.prepare_mac()).unwrap();
    let factory = super::power_policy_tests::make_factory(0, 60);
    narf_scheduler::block_on(owner.prepare_phy_tables(&factory)).unwrap();
    let board = Board::new(
        &factory,
        owner.phy_info().unwrap(),
        owner.hardware_info().unwrap(),
        owner.image_digest().unwrap(),
    )
    .unwrap();
    let policy = super::power_policy_tests::domain();
    let cap = narf_capabilities::Cap::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let source =
        super::power_policy_tests::source(super::power_policy_tests::image(board, &factory), cap);
    let permission = owner.qualify_with(&factory, &policy, source).unwrap();
    owner.io.radio = true;
    owner.io.base.trace.clear();
    owner.io.base.regs[0x670..0x674].fill(0);
    owner.io.base.regs[0x3d9..0x3db].fill(0);
    owner.io.base.regs[0x1d70..0x1d74].copy_from_slice(&0x30303030u32.to_le_bytes());
    (owner, factory, permission, policy, cap)
}
fn smoke_rtw8822ce_retained_firmware_to_calibrated_radio_requires_actual_receipts() -> TestResult {
    let (mut owner, factory, permission, policy, _) = prepared();
    let result =
        narf_scheduler::block_on(
            owner.prepare_radio_with_policy(&factory, permission, || Ok(policy.clone())),
        );
    if !matches!(
        result,
        Ok(radio::Info {
            channel: 1,
            gains: [36, 32],
            adc_dc: [0, 0],
            residual: [[0, 0], [0, 0]],
            ..
        })
    ) || owner.phase() != Phase::Calibrated
        || !owner.io.finished
        || owner.io.pending
        || owner.io.commands.len() != 3
        || owner.io.base.regs[0x100] & 0xcf != 0
        || owner.io.base.regs[0x101] & 2 != 0
        || owner.io.word(0x680) & 0xcf != 0
    {
        return TestResult::Fail(
            "actual retained firmware/PHY/qualification did not reach closed calibrated radio",
        );
    }
    let calls = owner.io.base.trace.len();
    if narf_scheduler::block_on(
        owner.prepare_radio_with_policy(&factory, permission, || Ok(policy.clone())),
    ) != Err(Error::State)
        || owner.io.base.trace.len() != calls
    {
        return TestResult::Fail("one-shot calibrated radio replayed");
    }
    for failure in 0..8 {
        let (mut owner, factory, permission, policy, _) = prepared();
        match failure {
            0 => owner.io.hold_dma = true,
            1 => owner.io.no_iqk = true,
            2 => owner.io.stale_iqk = true,
            3 => owner.io.cam_stuck = true,
            4 => owner.io.awake_stuck = true,
            5 => owner.io.bad_samples = true,
            6 => owner.io.lost = Some(0x18a0),
            _ => owner.io.lost = Some(0x440),
        }
        if narf_scheduler::block_on(
            owner.prepare_radio_with_policy(&factory, permission, || Ok(policy.clone())),
        )
        .is_ok()
            || owner.phase() != Phase::Failed
            || owner.io.finished
            || owner.radio_info().is_some()
        {
            return TestResult::Fail(
                "missing DMA/IQK/CAM/awake/DACK receipt fabricated calibration success",
            );
        }
        let calls = owner.io.base.trace.len();
        if narf_scheduler::block_on(
            owner.prepare_radio_with_policy(&factory, permission, || Ok(policy.clone())),
        ) != Err(Error::State)
            || owner.io.base.trace.len() != calls
        {
            return TestResult::Fail("failed radio owner retried ambiguous hardware");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88",
    smoke_rtw8822ce_retained_firmware_to_calibrated_radio_requires_actual_receipts
);
fn smoke_rtw8822ce_radio_current_policy_revocation_cancel_and_path_backup() -> TestResult {
    let mut io = seeded_dack();
    io.base.regs[0x3e3c..0x3e40].copy_from_slice(&0x12345u32.to_le_bytes());
    io.base.regs[0x4e3c..0x4e40].copy_from_slice(&0x56789u32.to_le_bytes());
    if narf_scheduler::block_on(dack::calibrate(&mut io)).is_err()
        || io.word(0x3e3c) & 0xfffff != 0x12345
        || io.word(0x4e3c) & 0xfffff != 0x56789
    {
        return TestResult::Fail("separate path originals aliased during DACK restoration");
    }
    let (mut owner, factory, permission, policy, cap) = prepared();
    cap.revoke();
    if narf_scheduler::block_on(
        owner.prepare_radio_with_policy(&factory, permission, || Ok(policy.clone())),
    ) != Err(Error::Power(crate::rtw88::power_policy::Error::Authority))
        || !owner.io.base.trace.is_empty()
    {
        return TestResult::Fail("revoked calibration asset touched radio");
    }
    let (mut owner, factory, permission, policy, _) = prepared();
    let calls = AtomicUsize::new(0);
    let result =
        narf_scheduler::block_on(owner.prepare_radio_with_policy(&factory, permission, || {
            let mut domain = policy.clone();
            if calls.fetch_add(1, Ordering::SeqCst) > 10 {
                domain.rules[0].max_power_dbm = 10;
            }
            Ok(domain)
        }));
    if result != Err(Error::Power(crate::rtw88::power_policy::Error::Policy))
        || owner.io.finished
        || !owner.io.commands.is_empty()
    {
        return TestResult::Fail("live isolated policy restriction allowed another radio stage");
    }
    let (mut owner, factory, permission, policy, _) = prepared();
    owner.io.pause_command = true;
    let mut future =
        alloc::boxed::Box::pin(
            owner.prepare_radio_with_policy(&factory, permission, || Ok(policy.clone())),
        );
    if !matches!(
        future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ) {
        return TestResult::Fail("fixture failed to suspend pending native command");
    }
    drop(future);
    if owner.phase() != Phase::Failed
        || !owner.io.pending
        || owner.io.commands.len() != 1
        || owner.io.finished
        || narf_scheduler::block_on(
            owner.prepare_radio_with_policy(&factory, permission, || Ok(policy.clone())),
        ) != Err(Error::State)
    {
        return TestResult::Fail("cancelled H2C dropped ownership or reopened radio calibration");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88",
    smoke_rtw8822ce_radio_current_policy_revocation_cancel_and_path_backup
);

fn smoke_rtw8822ce_staged_policy_preserves_phy_checkpoint_and_resumes_same_owner() -> TestResult {
    use crate::rtw88::firmware_lifecycle::{Lifecycle, Stage};
    use crate::rtw88::firmware_transport::Phase;
    let lifecycle = Lifecycle::new(0xc822);
    let allocations = AtomicUsize::new(0);
    narf_scheduler::block_on(lifecycle.initialize_bytes(
        || {
            allocations.fetch_add(1, Ordering::SeqCst);
            Ok(RadioIo::new())
        },
        super::mac_tests::firmware(),
    ))
    .unwrap();
    narf_scheduler::block_on(lifecycle.prepare_mac()).unwrap();
    let factory = super::power_policy_tests::make_factory(0, 60);
    narf_scheduler::block_on(lifecycle.prepare_phy_tables(&factory)).unwrap();
    let domain = super::power_policy_tests::domain();
    let (board, pointer, trace) = {
        let retained = lifecycle.retained.try_lock().unwrap();
        let owner = retained.as_ref().unwrap();
        (
            Board::new(
                &factory,
                owner.phy_info().unwrap(),
                owner.hardware_info().unwrap(),
                owner.image_digest().unwrap(),
            )
            .unwrap(),
            owner as *const _ as usize,
            owner.io.base.trace.clone(),
        )
    };
    let cap = narf_capabilities::Cap::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    if narf_scheduler::block_on(lifecycle.qualify_board_with_source(
        &factory,
        &domain,
        super::power_policy_tests::source(Vec::new(), cap),
    ))
    .is_ok()
        || lifecycle.status().stage != Stage::PhyTablesPrepared
    {
        return TestResult::Fail("invalid staged board artifact consumed PHY checkpoint");
    }
    let permission = narf_scheduler::block_on(lifecycle.qualify_board_with_source(
        &factory,
        &domain,
        super::power_policy_tests::source(super::power_policy_tests::image(board, &factory), cap),
    ))
    .unwrap();
    let error = Error::Power(crate::rtw88::power_policy::Error::Policy);
    if narf_scheduler::block_on(
        lifecycle.prepare_radio_with_policy(&factory, permission, || Err(error)),
    ) != Err(error)
        || lifecycle.status().stage != Stage::PhyTablesPrepared
    {
        return TestResult::Fail("pure current-policy failure consumed calibration attempt");
    }
    {
        let mut retained = lifecycle.retained.try_lock().unwrap();
        let owner = retained.as_mut().unwrap();
        if owner.phase() != Phase::PhyTablesPrepared
            || owner as *const _ as usize != pointer
            || owner.io.base.trace != trace
        {
            return TestResult::Fail("asset/policy staging touched/replaced native hardware owner");
        }
        owner.io.arm_calibration();
        *owner.io.policy.lock() = domain.clone();
    }
    if narf_scheduler::block_on(
        lifecycle.prepare_radio_with_policy(&factory, permission, || Ok(domain.clone())),
    )
    .is_err()
        || lifecycle.status().stage != Stage::Calibrated
        || allocations.load(Ordering::SeqCst) != 1
    {
        return TestResult::Fail("later valid policy could not continue actual retained radio");
    }
    let retained = lifecycle.retained.try_lock().unwrap();
    let owner = retained.as_ref().unwrap();
    if owner as *const _ as usize != pointer
        || owner.phase() != Phase::Calibrated
        || owner.radio_info().is_none()
        || !owner.io.finished
        || owner.io.packets.tx_publications != 0
    {
        return TestResult::Fail("resumed calibration reconstructed owner or published packets");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88",
    smoke_rtw8822ce_staged_policy_preserves_phy_checkpoint_and_resumes_same_owner
);

/// Teardown view of the radio model (`dma_stop::Quiesce`).
struct Teardown<'a>(&'a mut RadioIo);
#[async_trait::async_trait]
impl crate::rtw88::dma_stop::Quiesce for Teardown<'_> {
    fn bus_master_closed(&mut self) -> Result<bool, Error> {
        Ok(!self.0.packets.active)
    }
    fn read8(&mut self, reg: u16) -> Result<u8, Error> {
        Ok(self.0.base.regs[usize::from(reg)])
    }
    fn read32(&mut self, reg: u16) -> Result<u32, Error> {
        use crate::rtw88::dma_stop::{RW_RELEASE, RXDMA_IDLE, RXPKT_NUM};
        if let Some(index) = self.0.packets.raw_index(reg) {
            return Ok(index);
        }
        if reg == 0x132c || reg == 0x3b8 {
            // H2C: one descriptor outstanding while a command is pending.
            return Ok(u32::from(reg == 0x132c && self.0.pending));
        }
        let at = usize::from(reg);
        let mut value = u32::from_le_bytes(self.0.base.regs[at..at + 4].try_into().unwrap());
        if reg == RXPKT_NUM {
            value &= !RXDMA_IDLE;
            if value & RW_RELEASE != 0 && !self.0.rx_dma_busy {
                value |= RXDMA_IDLE;
            }
        }
        Ok(value)
    }
    fn write32(&mut self, reg: u16, value: u32) -> Result<(), Error> {
        let at = usize::from(reg);
        self.0.base.regs[at..at + 4].copy_from_slice(&value.to_le_bytes());
        Ok(())
    }
    async fn delay_us(&mut self, _: u64) {}
}
