// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

//! Persistent PCIe beacon-DMA reserved-page owner, Linux rtw88/{fw,pci,tx}.c.
use super::firmware_transport::{self, Error};
#[cfg(feature = "module")]
#[allow(unused_imports)]
use crate::rtw88::platform::{narf_net, narf_wireless};
use alloc::boxed::Box;
#[path = "runtime_ps_page.rs"]
mod runtime_ps_page;
const DESC: usize = 48;
const PAYLOAD: usize = 4096;
/// # Safety
/// Exclusive coherent CPU/device mappings; addresses belong to this device.
/// sync supplies cache maintenance and device (outer-shareable on ARM) order.
/// The enclosing owner alone decides when published memory can be reclaimed.
pub unsafe trait Memory: Send {
    fn address(&self) -> u64;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), Error>;
    fn sync(&self);
    /// Order the observed exact device completion before CPU buffer reuse.
    /// Requires a full outer-shareable device fence on aarch64.
    fn acquire(&self);
}
/// # Safety
/// Native implementation owns the exact current PCI authority plus all other
/// native rings/reset state. Claim configures this beacon base and enables
/// firmware-only DMA only after proving other queues/MAC/IRQs parked; no
/// inherited, unrelated or cached DMA mapping may remain runnable. Cancellation
/// and Drop retain every host mapping with uncertain device ownership.
#[async_trait::async_trait]
pub(super) unsafe trait Registers: Send {
    fn claim_firmware_dma(&mut self, beacon_base: u32) -> Result<(), Error>;
    fn read8(&mut self, reg: u16) -> Result<u8, Error>;
    fn read16(&mut self, reg: u16) -> Result<u16, Error>;
    fn read32(&mut self, reg: u16) -> Result<u32, Error>;
    fn write8(&mut self, reg: u16, value: u8) -> Result<(), Error>;
    fn write16(&mut self, reg: u16, value: u16) -> Result<(), Error>;
    fn write32(&mut self, reg: u16, value: u32) -> Result<(), Error>;
    async fn delay_us(&mut self, us: u64);
    async fn lte_backup(&mut self) -> Result<u32, Error>;
    async fn lte_restore(&mut self, value: u32) -> Result<(), Error>;
    async fn finish_dma(&mut self) -> Result<(), Error>;
    fn begin_mac(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn finish_mac(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn begin_phy(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn finish_phy(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn begin_calibration8821c(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn finish_calibration8821c(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn begin_operating8821c(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn finish_operating8821c(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn begin_station8821c(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn finish_station8821c(&mut self, _: super::power_policy::Gate) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn begin_commands(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn submit_h2c(&mut self, _: &[u8; 32]) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn poll_h2c(&mut self) -> Result<bool, Error> {
        Err(Error::Unsupported)
    }
    fn finish_radio(&mut self, _: super::power_policy::Gate) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn park_radio(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn parked_cpu<T>(&mut self, _: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        Err(Error::Unsupported)
    }

    fn station_allowed(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_publication(&mut self) -> Result<super::publication::Publication, Error> {
        Err(Error::Unsupported)
    }
    fn station_own(&mut self) -> Result<[u8; 6], Error> {
        Err(Error::Unsupported)
    }
    fn station_extension(
        &mut self,
    ) -> Result<Option<alloc::sync::Arc<super::station_profile::Grant>>, Error> {
        Ok(None)
    }
    fn station_bind_extension(
        &mut self,
        _: alloc::sync::Arc<super::station_profile::Grant>,
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn packet_profile(&mut self, _: super::packet_format::DataProfile) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_profile_readback(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_ht_facts(&self) -> Option<super::ht::Facts> {
        None
    }
    fn station_ht_extension(
        &mut self,
        _: alloc::sync::Arc<super::station_profile::Grant>,
    ) -> Result<Option<alloc::sync::Arc<super::ht::Grant>>, Error> {
        Ok(None)
    }
    fn station_bind_ht(&mut self, _: alloc::sync::Arc<super::ht::Grant>) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_bind_host(&mut self, _: narf_net::native_emission::Lifetime) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_ht_program_quiet(&mut self) -> Result<bool, Error> {
        Err(Error::Unsupported)
    }
    fn station_ps_rx_quiet(&mut self) -> Result<bool, Error> {
        Err(Error::Unsupported)
    }
    /// See `firmware_transport::Io::ps_mailbox_submit`.
    fn ps_mailbox_submit(
        &mut self,
        _: [u8; 8],
        _: &mut firmware_transport::PsScope<'_>,
    ) -> Result<firmware_transport::PsSubmit, Error> {
        Err(Error::Unsupported)
    }
    fn station_ht_request(&mut self) -> Result<super::ht::Request, Error> {
        Err(Error::Unsupported)
    }
    fn station_rx_ba_extension(
        &mut self,
        _: alloc::sync::Arc<super::ht::Grant>,
    ) -> Result<Option<alloc::sync::Arc<super::rx_ba_power::Grant>>, Error> {
        Ok(None)
    }
    fn station_bind_rx_ba(
        &mut self,
        _: alloc::sync::Arc<super::rx_ba_power::Grant>,
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_rx_ba_request(&mut self) -> Result<super::RxBaRequest, Error> {
        Err(Error::Unsupported)
    }
    fn station_tx_ba_extension(
        &mut self,
    ) -> Result<Option<alloc::sync::Arc<super::tx_ba_power::Grant>>, Error> {
        Ok(None)
    }
    fn station_protection_extension(
        &mut self,
    ) -> Result<Option<alloc::sync::Arc<super::protection::Grant>>, Error> {
        Ok(None)
    }
    fn station_bind_protection(
        &mut self,
        _: alloc::sync::Arc<super::protection::Grant>,
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// Bind an N2xC/N2xQ continuation into the retained station gate.
    fn station_power_tracking_request(
        &mut self,
        _: u8,
        _: Option<alloc::sync::Arc<super::qualification::Grant>>,
    ) -> Result<super::PowerTrackingRequest, Error> {
        Err(Error::Unsupported)
    }
    fn station_power_tracking_extension(
        &mut self,
        _: u8,
        _: Option<alloc::sync::Arc<super::qualification::Grant>>,
    ) -> Result<Option<alloc::sync::Arc<super::tracking8821c::Grant>>, Error> {
        Ok(None)
    }
    fn station_bind_power_tracking(
        &mut self,
        _: alloc::sync::Arc<super::tracking8821c::Grant>,
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_power_tracking_begin(
        &mut self,
        _: &alloc::sync::Arc<super::tracking8821c::Grant>,
        _: bool,
    ) -> Result<bool, Error> {
        Err(Error::Unsupported)
    }
    fn station_power_tracking_quiet(&mut self) -> Result<bool, Error> {
        Err(Error::Unsupported)
    }
    fn station_power_tracking_iqk(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_power_tracking_finish(
        &mut self,
        _: Option<super::tracking8821c::Program>,
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_bind_continuation(
        &mut self,
        _: alloc::sync::Arc<super::qualification::Grant>,
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_rts_request(&mut self) -> Result<super::RtsRequest, Error> {
        Err(Error::Unsupported)
    }
    /// Load the exact separately signed continuation `kind` over the
    /// current station gate (Registered source on real hardware).
    fn station_continuation(
        &mut self,
        _: &'static super::qualification::Kind,
    ) -> Result<Option<alloc::sync::Arc<super::qualification::Grant>>, Error> {
        Ok(None)
    }
    fn station_continuation_request(
        &mut self,
        _: &'static super::qualification::Kind,
    ) -> Result<super::ContinuationRequest, Error> {
        Err(Error::Unsupported)
    }
    /// A clone of the current retained station gate.
    fn station_gate(&mut self) -> Result<super::power_policy::Gate, Error> {
        Err(Error::Unsupported)
    }
    fn station_channel(&self) -> (u8, u64) {
        (1, 1)
    }
    fn station_band5_capability(
        &mut self,
        _: u8,
    ) -> Result<Option<super::vht::Band5Capability>, Error> {
        Ok(None)
    }
    fn station_channel_grant(
        &mut self,
        _: u8,
    ) -> Result<Option<alloc::sync::Arc<super::qualification::Grant>>, Error> {
        Ok(None)
    }
    fn station_regulatory(
        &self,
    ) -> Result<Option<alloc::sync::Arc<narf_wireless::reg::RegulatoryDomain>>, Error> {
        Ok(None)
    }
    fn station_passive_tx(
        &mut self,
        grant: Option<(u8, alloc::sync::Arc<narf_wireless::reg::RegulatoryDomain>)>,
    ) -> Result<(), Error> {
        match grant {
            None => Ok(()),
            Some(_) => Err(Error::Unsupported),
        }
    }
    fn station_retune_begin(
        &mut self,
        _: u8,
        _: Option<alloc::sync::Arc<super::qualification::Grant>>,
    ) -> Result<bool, Error> {
        Err(Error::Unsupported)
    }
    fn station_width_begin(&mut self) -> Result<bool, Error> {
        Err(Error::Unsupported)
    }
    fn station_retune_iqk(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_b22_iqk(&mut self, _: super::tracking8822b::Step) -> Result<bool, Error> {
        Err(Error::Unsupported)
    }
    fn station_retune_finish(&mut self, _: u8) -> Result<u64, Error> {
        Err(Error::Unsupported)
    }
    fn station_bind_tx_ba(
        &mut self,
        _: alloc::sync::Arc<super::tx_ba_power::Grant>,
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn station_tx_ba_request(&mut self) -> Result<super::TxBaRequest, Error> {
        Err(Error::Unsupported)
    }
    fn packet_aggregation(
        &mut self,
        _: Option<super::packet_format::Aggregation>,
    ) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn packet_submit_batch(
        &mut self,
        _: &[alloc::vec::Vec<u8>],
    ) -> Result<alloc::vec::Vec<u64>, super::packet_core::Error> {
        Err(super::packet_core::Error::State)
    }
    fn mailbox_ready(&mut self) -> Result<bool, Error> {
        Err(Error::Unsupported)
    }
    fn mailbox_submit(&mut self, _: [u8; 8]) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn mailbox_consumed(&mut self) -> Result<bool, Error> {
        Err(Error::Unsupported)
    }
    fn mailbox_pending(&self) -> bool {
        false
    }

    fn packet_prepare(&mut self, _: [u8; 6], _: u8) -> Result<(), super::packet_core::Error> {
        Err(super::packet_core::Error::State)
    }
    fn packet_start(&mut self) -> Result<(), super::packet_core::Error> {
        Err(super::packet_core::Error::State)
    }
    fn packet_ready(&self) -> bool {
        false
    }
    fn packet_submit(&mut self, _: &[u8], _: bool) -> Result<u64, super::packet_core::Error> {
        Err(super::packet_core::Error::State)
    }
    fn packet_scan_address(&mut self, _: Option<[u8; 6]>) -> Result<(), super::packet_core::Error> {
        Err(super::packet_core::Error::State)
    }
    fn packet_poll(&mut self) -> Result<super::packet_core::Step, super::packet_core::Error> {
        Err(super::packet_core::Error::State)
    }
    fn packet_stop(&mut self) -> Result<(), super::packet_core::Error> {
        Err(super::packet_core::Error::State)
    }
    /// Native `rtw_pci_stop` and DMA idle proof over every non-beacon ring.
    async fn quiesce_dma(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    fn dma_reclaimable(&self) -> bool {
        false
    }
    /// `pci.c::rtw_pci_stop`: reversible ring reset of a quiet packet owner.
    fn hci_stop(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// `pci.c::rtw_pci_setup` + `rtw_pci_start` after [`Registers::hci_stop`].
    fn hci_restart(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// `wow.c::rtw_wow_swap_fw` precondition on the live packet owner: TRX
    /// stopped and quiet, RX DMA released and idle. Re-claim inside an open
    /// swap window is allowed.
    fn claim_swap(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// The swapped image runs (`Owner::run` tail); stay in the swap window
    /// instead of parking as bring-up's `finish_dma` does.
    fn finish_swap(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
    /// Close the swap window and readmit packet producers.
    fn end_swap(&mut self) -> Result<(), Error> {
        Err(Error::Unsupported)
    }
}
/// `mac.c::rtw_set_trx_fifo_info` `rsvd_boundary` as station pages use it
/// (`runtime_ps_page`): the firmware swap restores this value, as Linux
/// `rtw_fw_write_data_rsvd_page` restores `fifo.rsvd_boundary`.
pub(super) fn station_boundary(did: u16) -> Option<u16> {
    match did {
        0xc821 => Some(460),
        0xc822 => Some(1938),
        _ => None,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PageState {
    Unclaimed,
    Idle,
    /// Successful firmware-to-MAC transfer: beacon ownership is complete,
    /// but it must never be republished as another firmware page.
    Continued,
    Terminal,
}
pub(super) struct Backend<R: Registers, M: Memory> {
    io: R,
    ring: Option<M>,
    frame: Option<M>,
    state: PageState,
    published: bool,
    boundary: u16,
    completed: bool,
    /// The completed beacon descriptor was zeroed under parked authority.
    disarmed: bool,
    /// `rtw_wow_swap_fw` window: the station boundary every swap page
    /// restores (`station_boundary`). `None` outside the window.
    swap: Option<u16>,
}
impl<R: Registers, M: Memory> core::fmt::Debug for Backend<R, M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rtw88ReservedPage")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}
fn address(memory: &impl Memory, needed: usize, alignment: u64) -> Result<u32, Error> {
    let base = memory.address();
    if memory.len() < needed
        || base & (alignment - 1) != 0
        || base
            .checked_add(needed as u64 - 1)
            .is_none_or(|end| end > u64::from(u32::MAX))
    {
        return Err(Error::Memory);
    }
    Ok(base as u32)
}
impl<R: Registers, M: Memory> Backend<R, M> {
    pub fn new(io: R, mut ring: M, mut frame: M, boundary: u16) -> Result<Self, Error> {
        let a = u64::from(address(&ring, 16, 256)?);
        let b = u64::from(address(&frame, DESC + PAYLOAD, 4)?);
        if a < b + (DESC + PAYLOAD) as u64 && b < a + 16 || boundary & !0xfff != 0 {
            return Err(Error::Memory);
        }
        // DMA may become enabled during claim: initialize and publish an
        // OWN-clear beacon descriptor before its base can reach hardware.
        ring.write(0, &[0; 16])?;
        ring.sync();
        frame.write(0, &[0; DESC])?;
        frame.sync();
        Ok(Self {
            io,
            ring: Some(ring),
            frame: Some(frame),
            state: PageState::Unclaimed,
            published: false,
            boundary,
            completed: false,
            disarmed: false,
            swap: None,
        })
    }
    fn word(memory: &mut M, offset: usize, value: u32) -> Result<(), Error> {
        memory.write(offset, &value.to_le_bytes())
    }
    async fn page(&mut self, data: &[u8]) -> Result<(), Error> {
        self.page_at(data, 0).await
    }
    /// Firmware page at `target` (0 for firmware sections; the station
    /// boundary for swap-window reserved pages, Linux
    /// `rtw_fw_download_rsvd_page`). Inside a swap window the completion
    /// restores the station boundary, `BCNQ_DL` and disarms the descriptor.
    async fn page_at(&mut self, data: &[u8], target: u16) -> Result<(), Error> {
        if self.state != PageState::Idle {
            return Err(Error::State);
        }
        if data.is_empty() || data.len() > PAYLOAD || target & !0xfff != 0 {
            return Err(Error::Image);
        }
        // Poison before MMIO, page or descriptor mutation. An outstanding TD
        // and a cancelled restoration sequence must never permit buffer reuse.
        self.state = PageState::Terminal;
        if self.swap.is_some() {
            self.disarmed = false;
        }
        let beacon = self.io.read8(0x550)?;
        self.io.write16(0x204, target | 1 << 15)?; // page + W1C prior beacon-valid
        if self.io.read16(0x204)? & 1 << 15 != 0 {
            return Err(Error::Prerequisite);
        }
        let cr = self.io.read8(0x101)?;
        self.io.write8(0x101, cr | 1)?;
        self.io.write8(0x550, beacon & !8 | 16)?;
        let queue = self.io.read8(0x422)?;
        self.io.write8(0x422, queue & !0x40)?;
        let ring = self.ring.as_mut().ok_or(Error::State)?;
        let frame = self.frame.as_mut().ok_or(Error::State)?;
        let base = address(frame, DESC + data.len(), 4)?;
        frame.write(0, &[0; DESC])?;
        frame.write(DESC, data)?;
        // Explicit firmware-only legacy descriptor: no MAC payload is emitted
        // because claim keeps MAC TX/RX closed. It mirrors the 2G1Mbps beacon
        // profile and avoids interpreting short firmware tails as 802.11 hdrs.
        let bmc = data.get(4).is_some_and(|byte| byte & 1 != 0);
        Self::word(
            frame,
            0,
            data.len() as u32 | 48 << 16 | u32::from(bmc) << 24 | 1 << 26 | 1 << 31,
        )?;
        Self::word(frame, 4, 16 << 8 | 8 << 16)?;
        Self::word(frame, 12, 1 << 8 | 1 << 10)?;
        Self::word(frame, 32, 1 << 15)?;
        frame.sync();
        let pages = (DESC + data.len()).div_ceil(128) as u32;
        // Segment0 carries the48-byte packet descriptor, segment1 its body.
        // Publish OWN last, with a device barrier before the actual doorbell.
        Self::word(ring, 0, 48)?;
        Self::word(ring, 4, base)?;
        Self::word(ring, 8, data.len() as u32)?;
        Self::word(ring, 12, base + 48)?;
        ring.sync();
        Self::word(ring, 0, 48 | (pages | 0x8000) << 16)?;
        ring.sync();
        let work = self.io.read8(0x383)?;
        self.io.write8(0x383, work | 0x10)?;
        let mut done = false;
        for _ in 0..1000 {
            let value = self.io.read32(0x204)?;
            if value == u32::MAX {
                return Err(Error::Gone);
            }
            if value & 1 << 15 != 0 {
                done = true;
                break;
            }
            self.io.delay_us(10).await;
        }
        if !done {
            return Err(Error::Timeout);
        }
        // MMIO's inner-shareable load ordering alone is insufficient on ARM.
        // Order the exact device completion before any restoration/reuse.
        ring.acquire();
        self.completed = true;
        frame.acquire();
        // Fresh beacon-valid proves the exact serially published page reached
        // device TXBUF. Only completed transfers restore registers/reopen reuse.
        let restore = self.swap.unwrap_or(self.boundary);
        self.io.write16(0x204, restore | 1 << 15)?;
        self.io.write8(0x550, beacon)?;
        self.io.write8(0x422, queue)?;
        self.io.write8(0x101, cr)?;
        if self.swap.is_some() {
            // runtime_ps_page tail: BCNQ_DL back to the station value and the
            // consumed descriptor zeroed, so the window never leaves an armed
            // beacon descriptor behind (hci_stop / sleep / failure).
            self.io.write8(0x383, work)?;
            if self.io.read8(0x383)? & 0x10 != 0 {
                return Err(Error::Prerequisite);
            }
            let ring = self.ring.as_mut().ok_or(Error::State)?;
            ring.write(0, &[0; 16])?;
            ring.sync();
            self.disarmed = true;
        }
        self.state = PageState::Idle;
        Ok(())
    }
}
#[async_trait::async_trait]
// SAFETY: Backend keeps the ring/frame live, claims exclusive firmware DMA
// before publication, poisons before mutation and reopens only on a fresh
// page completion; R's unsafe contract governs all other native queue state.
unsafe impl<R: Registers, M: Memory> firmware_transport::Io for Backend<R, M> {
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_power_tracking_request(
        &mut self,
        t: u8,
        d: Option<alloc::sync::Arc<super::qualification::Grant>>,
    ) -> impl core::future::Future<Output = Result<super::PowerTrackingRequest, Error>> + Send {
        async move { self.io.station_power_tracking_request(t, d) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_power_tracking_extension(
        &mut self,
        thermal: u8,
        dm: Option<alloc::sync::Arc<super::qualification::Grant>>,
    ) -> impl core::future::Future<
        Output = Result<Option<alloc::sync::Arc<super::tracking8821c::Grant>>, Error>,
    > + Send {
        async move { self.io.station_power_tracking_extension(thermal, dm) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_bind_power_tracking(
        &mut self,
        g: alloc::sync::Arc<super::tracking8821c::Grant>,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move { self.io.station_bind_power_tracking(g) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_power_tracking_begin(
        &mut self,
        g: &alloc::sync::Arc<super::tracking8821c::Grant>,
        restore: bool,
    ) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move { self.io.station_power_tracking_begin(g, restore) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_power_tracking_quiet(
        &mut self,
    ) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move { self.io.station_power_tracking_quiet() }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_power_tracking_iqk(
        &mut self,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move { self.io.station_power_tracking_iqk() }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_power_tracking_finish(
        &mut self,
        p: Option<super::tracking8821c::Program>,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move { self.io.station_power_tracking_finish(p) }
    }

    fn station_tx_ba_extension(
        &mut self,
    ) -> Result<Option<alloc::sync::Arc<super::tx_ba_power::Grant>>, Error> {
        self.io.station_tx_ba_extension()
    }
    fn station_protection_extension(
        &mut self,
    ) -> Result<Option<alloc::sync::Arc<super::protection::Grant>>, Error> {
        self.io.station_protection_extension()
    }
    fn station_bind_protection(
        &mut self,
        g: alloc::sync::Arc<super::protection::Grant>,
    ) -> Result<(), Error> {
        self.io.station_bind_protection(g)
    }
    fn station_bind_continuation(
        &mut self,
        g: alloc::sync::Arc<super::qualification::Grant>,
    ) -> Result<(), Error> {
        self.io.station_bind_continuation(g)
    }
    fn station_rts_request(&mut self) -> Result<super::RtsRequest, Error> {
        self.io.station_rts_request()
    }
    fn station_continuation(
        &mut self,
        kind: &'static super::qualification::Kind,
    ) -> Result<Option<alloc::sync::Arc<super::qualification::Grant>>, Error> {
        self.io.station_continuation(kind)
    }
    fn station_continuation_request(
        &mut self,
        kind: &'static super::qualification::Kind,
    ) -> Result<super::ContinuationRequest, Error> {
        self.io.station_continuation_request(kind)
    }
    fn station_gate(&mut self) -> Result<super::power_policy::Gate, Error> {
        self.io.station_gate()
    }
    fn station_channel(&self) -> (u8, u64) {
        self.io.station_channel()
    }
    fn station_band5_capability(
        &mut self,
        channel: u8,
    ) -> Result<Option<super::vht::Band5Capability>, Error> {
        self.io.station_band5_capability(channel)
    }
    fn station_channel_grant(
        &mut self,
        channel: u8,
    ) -> Result<Option<alloc::sync::Arc<super::qualification::Grant>>, Error> {
        self.io.station_channel_grant(channel)
    }
    fn station_regulatory(
        &self,
    ) -> Result<Option<alloc::sync::Arc<narf_wireless::reg::RegulatoryDomain>>, Error> {
        self.io.station_regulatory()
    }
    fn station_passive_tx(
        &mut self,
        grant: Option<(u8, alloc::sync::Arc<narf_wireless::reg::RegulatoryDomain>)>,
    ) -> Result<(), Error> {
        self.io.station_passive_tx(grant)
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_retune_begin(
        &mut self,
        channel: u8,
        grant: Option<alloc::sync::Arc<super::qualification::Grant>>,
    ) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move { self.io.station_retune_begin(channel, grant) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_width_begin(
        &mut self,
    ) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move { self.io.station_width_begin() }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_retune_iqk(
        &mut self,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move { self.io.station_retune_iqk() }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_b22_iqk(
        &mut self,
        step: super::tracking8822b::Step,
    ) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move { self.io.station_b22_iqk(step) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_retune_finish(
        &mut self,
        channel: u8,
    ) -> impl core::future::Future<Output = Result<u64, Error>> + Send {
        async move { self.io.station_retune_finish(channel) }
    }
    fn station_bind_tx_ba(
        &mut self,
        g: alloc::sync::Arc<super::tx_ba_power::Grant>,
    ) -> Result<(), Error> {
        self.io.station_bind_tx_ba(g)
    }
    fn station_tx_ba_request(&mut self) -> Result<super::TxBaRequest, Error> {
        self.io.station_tx_ba_request()
    }
    fn packet_aggregation(
        &mut self,
        cfg: Option<super::packet_format::Aggregation>,
    ) -> Result<(), Error> {
        self.io.packet_aggregation(cfg)
    }
    fn packet_submit_batch(
        &mut self,
        b: &[alloc::vec::Vec<u8>],
    ) -> Result<alloc::vec::Vec<u64>, super::packet_core::Error> {
        self.io.packet_submit_batch(b)
    }
    fn station_rx_ba_extension(
        &mut self,
        b: alloc::sync::Arc<super::ht::Grant>,
    ) -> Result<Option<alloc::sync::Arc<super::rx_ba_power::Grant>>, Error> {
        self.io.station_rx_ba_extension(b)
    }
    fn station_bind_rx_ba(
        &mut self,
        g: alloc::sync::Arc<super::rx_ba_power::Grant>,
    ) -> Result<(), Error> {
        self.io.station_bind_rx_ba(g)
    }
    fn station_rx_ba_request(&mut self) -> Result<super::RxBaRequest, Error> {
        self.io.station_rx_ba_request()
    }
    fn station_ht_facts(&self) -> Option<super::ht::Facts> {
        self.io.station_ht_facts()
    }
    fn station_ht_extension(
        &mut self,
        b: alloc::sync::Arc<super::station_profile::Grant>,
    ) -> Result<Option<alloc::sync::Arc<super::ht::Grant>>, Error> {
        self.io.station_ht_extension(b)
    }
    fn station_bind_ht(&mut self, g: alloc::sync::Arc<super::ht::Grant>) -> Result<(), Error> {
        self.io.station_bind_ht(g)
    }
    fn station_bind_host(
        &mut self,
        host: narf_net::native_emission::Lifetime,
    ) -> Result<(), Error> {
        self.io.station_bind_host(host)
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_ht_program_quiet(
        &mut self,
    ) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move { self.io.station_ht_program_quiet() }
    }
    fn station_ht_request(&mut self) -> Result<super::ht::Request, Error> {
        self.io.station_ht_request()
    }
    fn station_publication(&mut self) -> Result<super::publication::Publication, Error> {
        self.io.station_publication()
    }
    fn station_extension(
        &mut self,
    ) -> Result<Option<alloc::sync::Arc<super::station_profile::Grant>>, Error> {
        self.io.station_extension()
    }
    fn station_bind_extension(
        &mut self,
        grant: alloc::sync::Arc<super::station_profile::Grant>,
    ) -> Result<(), Error> {
        self.io.station_bind_extension(grant)
    }
    fn packet_profile(&mut self, profile: super::packet_format::DataProfile) -> Result<(), Error> {
        self.io.packet_profile(profile)
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn station_profile_readback(
        &mut self,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move { self.io.station_profile_readback() }
    }
    fn claim_pristine(&mut self) -> Result<(), Error> {
        if self.state != PageState::Unclaimed {
            return Err(Error::Prerequisite);
        }
        self.state = PageState::Terminal;
        let ring = self.ring.as_ref().ok_or(Error::State)?;
        let base = address(ring, 16, 256)?;
        // Retain before a potentially visible base/BME write, including errors.
        self.published = true;
        self.io.claim_firmware_dma(base)?;
        self.state = PageState::Idle;
        Ok(())
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn read8(&mut self, reg: u16) -> impl core::future::Future<Output = Result<u8, Error>> + Send {
        async move { self.io.read8(reg) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn read16(
        &mut self,
        reg: u16,
    ) -> impl core::future::Future<Output = Result<u16, Error>> + Send {
        async move { self.io.read16(reg) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn read32(
        &mut self,
        reg: u16,
    ) -> impl core::future::Future<Output = Result<u32, Error>> + Send {
        async move { self.io.read32(reg) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn write8(
        &mut self,
        reg: u16,
        value: u8,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move { self.io.write8(reg, value) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn write16(
        &mut self,
        reg: u16,
        value: u16,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move { self.io.write16(reg, value) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn write32(
        &mut self,
        reg: u16,
        value: u32,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move { self.io.write32(reg, value) }
    }
    async fn reserved_page(&mut self, data: &[u8]) -> Result<(), Error> {
        self.page(data).await
    }
    async fn station_reserved_page(
        &mut self,
        data: &[u8],
        boundary: u16,
        source: &super::runtime_ps_scope::Bound,
        admission: &super::station_control::Admission,
    ) -> Result<(), Error> {
        self.station_page(data, boundary, source, admission).await
    }
    async fn lte_backup(&mut self) -> Result<u32, Error> {
        self.io.lte_backup().await
    }
    async fn lte_restore(&mut self, value: u32) -> Result<(), Error> {
        self.io.lte_restore(value).await
    }
    async fn finish_dma(&mut self) -> Result<(), Error> {
        if self.swap.is_some() {
            // `rtw_wow_swap_fw`: the swapped image runs on the live station;
            // the window stays open instead of bring-up's park.
            if self.state != PageState::Idle || !self.disarmed {
                self.state = PageState::Terminal;
                return Err(Error::State);
            }
            let result = self.io.finish_swap();
            if result.is_err() {
                self.state = PageState::Terminal;
            }
            return result;
        }
        self.io.finish_dma().await
    }
    fn claim_swap(&mut self, boundary: u16) -> Result<(), Error> {
        if let Some(open) = self.swap {
            if self.state != PageState::Idle || !self.disarmed || open != boundary {
                return Err(Error::State);
            }
            let result = self.io.claim_swap();
            if result.is_err() {
                self.state = PageState::Terminal;
            }
            return result;
        }
        // Only the exact original mapping after a real completed and
        // disarmed transfer (radio handoff, or a finished station page) may
        // reopen; a poisoned/cancelled transfer stays retained and closed.
        if self.state != PageState::Terminal
            || !self.published
            || !self.completed
            || !self.disarmed
            || boundary & !0xfff != 0
        {
            return Err(Error::State);
        }
        let ring = self.ring.as_ref().ok_or(Error::State)?;
        let base = address(ring, 16, 256)?;
        if self.io.read32(0x308)? != base
            || self.io.read16(0x204)? & 0xfff != boundary
            || self.io.read8(0x383)? & 0x10 != 0
            || self.io.read8(0x550)? & 8 != 0
        {
            return Err(Error::Prerequisite);
        }
        self.io.claim_swap()?;
        self.swap = Some(boundary);
        self.state = PageState::Idle;
        Ok(())
    }
    async fn swap_page(&mut self, data: &[u8]) -> Result<(), Error> {
        let boundary = self.swap.ok_or(Error::State)?;
        self.page_at(data, boundary).await
    }
    fn end_swap(&mut self) -> Result<(), Error> {
        if self.swap.is_none() || self.state != PageState::Idle || !self.disarmed {
            return Err(Error::State);
        }
        // Back to the station-era closed channel: only runtime_ps_page may
        // reuse it (it requires Terminal + disarmed + completed).
        self.state = PageState::Terminal;
        self.io.end_swap()?;
        self.swap = None;
        Ok(())
    }
    fn begin_mac(&mut self) -> Result<(), Error> {
        if self.state != PageState::Idle {
            return Err(Error::State);
        }
        // Firmware pages may never overwrite the parked beacon owner during
        // a later MAC/packet continuation, including cancellation.
        self.state = PageState::Terminal;
        self.io.begin_mac()?;
        self.state = PageState::Continued;
        Ok(())
    }
    fn finish_mac(&mut self) -> Result<(), Error> {
        self.io.finish_mac()
    }
    fn begin_phy(&mut self) -> Result<(), Error> {
        self.io.begin_phy()
    }
    fn finish_phy(&mut self) -> Result<(), Error> {
        self.io.finish_phy()
    }
    fn begin_calibration8821c(&mut self) -> Result<(), Error> {
        self.io.begin_calibration8821c()
    }
    fn finish_calibration8821c(&mut self) -> Result<(), Error> {
        self.io.finish_calibration8821c()
    }
    fn begin_operating8821c(&mut self) -> Result<(), Error> {
        self.io.begin_operating8821c()
    }
    fn finish_operating8821c(&mut self) -> Result<(), Error> {
        self.io.finish_operating8821c()
    }
    fn begin_station8821c(&mut self) -> Result<(), Error> {
        self.io.begin_station8821c()
    }
    fn finish_station8821c(&mut self, gate: super::power_policy::Gate) -> Result<(), Error> {
        // C21 and B22 (`radio8822b::prepare_station`) both arrive parked.
        if self.state != PageState::Continued
            || !self.completed
            || !matches!(gate.did(), 0xc821 | 0xb822)
        {
            return Err(Error::State);
        }
        self.state = PageState::Terminal;
        // C21 arrived parked after IQK/power. There is no active command-DMA
        // ownership to park again; disarm only under actual parked authority.
        let ring = self.ring.as_mut().ok_or(Error::State)?;
        let frame = self.frame.as_mut().ok_or(Error::State)?;
        self.io.parked_cpu(|| {
            ring.write(0, &[0; 16])?;
            ring.sync();
            frame.write(0, &[0; DESC])?;
            frame.sync();
            Ok(())
        })?;
        let work = self.io.read8(0x383)?;
        self.io.write8(0x383, work & !0x10)?;
        let beacon = self.io.read8(0x550)?;
        self.io.write8(0x550, beacon & !8)?;
        if self.io.read8(0x383)? & 0x10 != 0 || self.io.read8(0x550)? & 8 != 0 {
            return Err(Error::Prerequisite);
        }
        self.disarmed = true;
        self.io.finish_station8821c(gate)
    }
    fn begin_commands(&mut self) -> Result<(), Error> {
        self.io.begin_commands()
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn submit_h2c(
        &mut self,
        packet: &[u8; 32],
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move { self.io.submit_h2c(packet) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn poll_h2c(&mut self) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move { self.io.poll_h2c() }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn park_radio(&mut self) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move {
            // The calibration-only continuation retains the completed beacon
            // mappings unchanged and never admits ordinary packet producers.
            self.io.park_radio()
        }
    }
    fn finish_radio(&mut self, gate: super::power_policy::Gate) -> Result<(), Error> {
        if self.state != PageState::Continued || !self.completed {
            return Err(Error::State);
        }
        // Poison before parking/disarming: any ambiguous native failure must
        // not reopen this one-shot transfer. Continued is never a generic
        // exception for a failed/uncertain firmware descriptor.
        self.state = PageState::Terminal;
        self.io.park_radio()?;
        // Only after the exact successful BCN_VALID receipt and native BMEoff
        // parking may the original completed beacon descriptor be disarmed.
        // Published mappings remain retained; this is not reclamation/reset.
        let ring = self.ring.as_mut().ok_or(Error::State)?;
        let frame = self.frame.as_mut().ok_or(Error::State)?;
        self.io.parked_cpu(|| {
            ring.write(0, &[0; 16])?;
            ring.sync();
            frame.write(0, &[0; DESC])?;
            frame.sync();
            Ok(())
        })?;
        let work = self.io.read8(0x383)?;
        self.io.write8(0x383, work & !0x10)?;
        let beacon = self.io.read8(0x550)?;
        self.io.write8(0x550, beacon & !8)?;
        if self.io.read8(0x383)? & 0x10 != 0 || self.io.read8(0x550)? & 8 != 0 {
            return Err(Error::Prerequisite);
        }
        self.state = PageState::Terminal;
        self.disarmed = true;
        self.io.finish_radio(gate)
    }

    fn station_allowed(&mut self) -> Result<(), Error> {
        self.io.station_allowed()
    }
    fn station_own(&mut self) -> Result<[u8; 6], Error> {
        self.io.station_own()
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn mailbox_ready(&mut self) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move { self.io.mailbox_ready() }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn mailbox_submit(
        &mut self,
        p: [u8; 8],
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        async move { self.io.mailbox_submit(p) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn ps_mailbox_submit(
        &mut self,
        p: [u8; 8],
        scope: &mut firmware_transport::PsScope<'_>,
    ) -> impl core::future::Future<Output = Result<firmware_transport::PsSubmit, Error>> + Send
    {
        async move { self.io.ps_mailbox_submit(p, scope) }
    }
    #[allow(clippy::manual_async_fn)] // `#[async_trait]` impl: an `async fn` here would be boxed
    fn mailbox_consumed(
        &mut self,
    ) -> impl core::future::Future<Output = Result<bool, Error>> + Send {
        async move { self.io.mailbox_consumed() }
    }
    fn mailbox_pending(&self) -> bool {
        self.io.mailbox_pending()
    }
    fn packet_prepare(
        &mut self,
        own: [u8; 6],
        mac_id: u8,
    ) -> Result<(), super::packet_core::Error> {
        self.io.packet_prepare(own, mac_id)
    }
    fn packet_start(&mut self) -> Result<(), super::packet_core::Error> {
        self.io.packet_start()
    }
    fn packet_ready(&self) -> bool {
        self.io.packet_ready()
    }
    fn packet_submit(
        &mut self,
        frame: &[u8],
        report: bool,
    ) -> Result<u64, super::packet_core::Error> {
        self.io.packet_submit(frame, report)
    }
    fn packet_scan_address(
        &mut self,
        address: Option<[u8; 6]>,
    ) -> Result<(), super::packet_core::Error> {
        self.io.packet_scan_address(address)
    }
    fn packet_poll(&mut self) -> Result<super::packet_core::Step, super::packet_core::Error> {
        self.io.packet_poll()
    }
    fn packet_stop(&mut self) -> Result<(), super::packet_core::Error> {
        self.io.packet_stop()
    }
    fn hci_stop(&mut self) -> Result<(), Error> {
        self.io.hci_stop()
    }
    fn hci_restart(&mut self) -> Result<(), Error> {
        self.io.hci_restart()
    }
    async fn quiesce_dma(&mut self) -> Result<(), Error> {
        // The beacon page must have completed (fresh BCN_VALID) or been
        // disarmed; a poisoned or cancelled transfer stays retained.
        if !self.published
            || !(matches!(self.state, PageState::Idle | PageState::Continued) || self.disarmed)
        {
            return Err(Error::State);
        }
        self.state = PageState::Terminal;
        self.io.quiesce_dma().await?;
        self.published = false;
        Ok(())
    }
    fn dma_reclaimable(&self) -> bool {
        !self.published && (self.state == PageState::Unclaimed || self.io.dma_reclaimable())
    }
    async fn delay_us(&mut self, us: u64) {
        self.io.delay_us(us).await;
    }
}
impl<R: Registers, M: Memory> Drop for Backend<R, M> {
    fn drop(&mut self) {
        if self.published {
            core::mem::forget(self.ring.take());
            core::mem::forget(self.frame.take());
        }
    }
}
#[cfg(any(test, feature = "kernel-test"))]
#[path = "reserved_page_tests.rs"]
mod tests;
